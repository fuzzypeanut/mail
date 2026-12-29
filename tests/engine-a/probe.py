"""Asks the engine for new work five times a second and writes down what it got, with the time (PRD 0093, E-29,
E-16: "a sign-in attempt every 200 ms"). Test code only; standard library only.

usage: python -I probe.py run LOG ACCOUNT STOP
         ACCOUNT: a file holding {"address": ..., "secret": ...}, waited for; a member's sign-in is tried with it.
         Until the file STOP exists: every 200 ms a new IMAP sign-in inside TLS (taken, refused, or no store to ask)
         and a look at one IMAP session that was opened once and is kept open (is it still there?), and every 1.25 s
         a new SMTP session (does the transport greet?). One JSON line for each observation: {"t": seconds, "what": ..., "got": ...}.
       python -I probe.py check LOG SINCE BOUND UNTIL WHAT...
         Fails unless, for each WHAT (smtp, sign-in, session): it was taken before SINCE; nothing was taken later than
         SINCE + BOUND and before UNTIL; and, when UNTIL is not 0, it was taken again after UNTIL.
The engine is named by the TARGET_* variables of target.env.
"""
import json, os, socket, ssl, sys, threading, time

EVERY, SMTP_EVERY = 0.2, 1.25
TAKEN = {"smtp": "greeted", "sign-in": "taken", "session": "open"}


def greeted(host, port):
    try:
        with socket.create_connection((host, port), timeout=2) as s:
            s.settimeout(2)
            return "greeted" if s.recv(200).startswith(b"220") else "no-greeting"
    except OSError:
        return "no-connection"


def imap(host, port, address, secret):
    """A signed-in session, or why there is none: 'refused' is the store's own answer to the credential."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    try:
        s = context.wrap_socket(socket.create_connection((host, port), timeout=2))
        s.settimeout(4)
        if not s.recv(400).startswith(b"* OK"):
            s.close()
            return "no-greeting", None
        s.sendall(('a LOGIN "%s" "%s"\r\n' % (address, secret)).encode())
        data = b""
        while b"\r\na " not in b"\r\n" + data:
            more = s.recv(4096)
            if not more:
                s.close()
                return "no-answer", None
            data += more
        answer = (b"\r\n" + data).rsplit(b"\r\na ", 1)[1]
        if answer.startswith(b"OK"):
            return "taken", s
        s.close()
        return ("refused" if answer.startswith(b"NO") else "no-answer"), None
    except (OSError, ssl.SSLError):
        return "no-connection", None


def run(log, account, stop):
    E = os.environ
    while not os.path.exists(account):
        if os.path.exists(stop):
            return
        time.sleep(0.1)
    with open(account) as file:
        member = json.load(file)
    out, lock = open(log, "a"), threading.Lock()

    def note(what, got, began):
        with lock:
            out.write(json.dumps({"t": began, "what": what, "got": got}) + "\n")
            out.flush()

    def each(what, attempt, every=EVERY):
        while not os.path.exists(stop):
            began = time.time()
            note(what, attempt(), began)
            time.sleep(max(0.0, every - (time.time() - began)))

    def sign_in():
        got, session = imap(E["TARGET_IMAP_HOST"], int(E["TARGET_IMAPS_PORT"]), member["address"], member["secret"])
        if session:
            session.close()
        return got

    held = [None]

    def session():
        # One session, opened when the store takes the sign-in and then only watched: a read that ends says it is over.
        if held[0] is None:
            got, held[0] = imap(E["TARGET_IMAP_HOST"], int(E["TARGET_IMAPS_PORT"]), member["address"], member["secret"])
            return "open" if held[0] else "none:" + got
        try:
            held[0].settimeout(0.05)
            if held[0].recv(4096) == b"":
                raise OSError
        except (socket.timeout, ssl.SSLWantReadError):
            return "open"
        except (OSError, ssl.SSLError):
            held[0].close()
            held[0] = None
            return "ended"
        return "open"

    # The transport limits how many sessions one client may open in a minute (60 in the settings fixture): the SMTP
    # sessions come more slowly than the sign-ins, so that a refusal is never that limit.
    threads = [threading.Thread(target=each, args=("smtp", lambda: greeted(E["TARGET_SMTP_HOST"], int(E["TARGET_SMTP_PORT"])), SMTP_EVERY)),
               threading.Thread(target=each, args=("sign-in", sign_in)), threading.Thread(target=each, args=("session", session))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()


def check(log, since, bound, until, kinds):
    with open(log) as file:
        seen = [json.loads(line) for line in file if line.strip()]
    failed, parts = [], []
    for what in kinds:
        mine = [entry for entry in seen if entry["what"] == what]
        taken = [entry["t"] for entry in mine if entry["got"] == TAKEN[what]]
        end = until or max([entry["t"] for entry in mine] + [since])
        if not any(t < since for t in taken):
            failed.append("%s: nothing was taken before, so a refusal afterwards shows nothing" % what)
        late = [t for t in taken if since + bound < t < end]
        if late:
            failed.append("%s: taken %.1f s after the moment, later than the %g s allowed" % (what, late[-1] - since, bound))
        asked = [entry for entry in mine if since + bound < entry["t"] < end]
        if not asked:
            failed.append("%s: nothing was asked between %g s after the moment and its end" % (what, bound))
        if until and not any(t > until for t in taken):
            failed.append("%s: not taken again afterwards" % what)
        last = max([t for t in taken if t <= since + bound and t >= since] or [since])
        parts.append("%s last taken %.2f s after it, then %d attempts none of which was taken%s" % (
            what, last - since, len(asked), ", and taken again afterwards" if until else ""))
    for line in failed:
        print("ERROR " + line, file=sys.stderr)
    if failed:
        sys.exit("FAIL the engine took new work when it should not, or the probe shows nothing")
    print("; ".join(parts))


if sys.argv[1] == "run":
    run(*sys.argv[2:5])
elif sys.argv[1] == "check":
    check(sys.argv[2], float(sys.argv[3]), float(sys.argv[4]), float(sys.argv[5]), sys.argv[6:])
else:
    sys.exit(__doc__)
