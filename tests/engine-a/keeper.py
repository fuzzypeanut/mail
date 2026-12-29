"""Stands where Mail stands for the agents' leases, for the parts of the harness that run without Mail (PRD 0093,
E-29). Test code only; standard library only.

A program of Engine A runs only under a lease that Mail renews: without one its agent starts nothing. The smoke
cases, the measurements and the Helm leg have no Mail. This keeper asks each agent what it has in force and renews
exactly that, once a second, with Mail's test certificate. It moves nothing and stages nothing: an agent whose
revision in force is not whole is not renewed. tests/engine-a/harness.sh stops it for every live case of Mail's own
adapter (harness.sh mail), which renews by itself, and for the cases that show what a program does without a lease.

usage: python -I keeper.py KEYS HOST... | python -I keeper.py KEYS @FILE | python -I keeper.py KEYS --report HOST...
  KEYS as for control.py. HOST is postfix, dovecot or rspamd, optionally as PROGRAM=ADDRESS. @FILE: a file with one
  HOST on each line, read again before every round (the Helm leg, where a pod that is replaced has a new address).
  KEEPER_DELAY=SECONDS: wait that long between the connection and the request of every renewal (a slow renewal).
  KEEPER_STOP=FILE: end as soon as that file exists (the Helm leg, where the keeper runs inside a pod).
"""
import json, os, socket, ssl, struct, sys, threading, time

PORT, EVERY = 2610, 1.0
keys, named = sys.argv[1], sys.argv[2:]
delay, stop = float(os.environ.get("KEEPER_DELAY", "0")), os.environ.get("KEEPER_STOP")
context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
context.minimum_version = ssl.TLSVersion.TLSv1_3
context.load_verify_locations(keys + "/control-ca/ca.pem")
context.load_cert_chain(keys + "/control/mail/cert.pem", keys + "/control/mail/key.pem")


def ask(program, address, request, wait=0.0):
    document = json.dumps(request).encode()
    try:
        with context.wrap_socket(socket.create_connection((address, PORT), timeout=3), server_hostname="%s.agent.mail-engine-a.internal" % program) as tls:
            if wait:
                time.sleep(wait)
            tls.sendall(struct.pack(">I", len(document)) + document)
            data = b""
            while len(data) < 4:
                more = tls.recv(4 - len(data))
                if not more:
                    return None
                data += more
            (length,) = struct.unpack(">I", data)
            body = b""
            while len(body) < length:
                more = tls.recv(length - len(body))
                if not more:
                    return None
                body += more
            return json.loads(body)
    except (OSError, ssl.SSLError, ValueError):
        return None


def hosts():
    if len(named) == 1 and named[0].startswith("@"):
        try:
            with open(named[0][1:]) as file:
                listed = file.read().split()
        except OSError:
            listed = []
    else:
        listed = named
    return dict((host.partition("=")[0], host.partition("=")[2] or host.partition("=")[0]) for host in listed)


said = {}


def say(program, what):
    if said.get(program) != what:
        said[program] = what
        print("KEEPER %s %s" % (program, what), flush=True)


def keep(program):
    known = None
    while True:
        began = time.monotonic()
        if stop and os.path.exists(stop):
            os._exit(0)
        address = hosts().get(program)
        if address is None:
            say(program, "has no address yet")
        else:
            if known is None:
                report = ask(program, address, {"verb": "report"})
                current = report and report["state"]["current"]
                if current and report["state"]["intact"]:
                    known = (current["revision"], current["hash"])
                else:
                    say(program, "has no whole revision in force" if report else "does not answer")
            if known is not None:
                answer = ask(program, address, {"verb": "renew", "revision": known[0], "hash": known[1]}, delay)
                if answer and answer.get("refused") is None and answer["state"]["leased"]:
                    say(program, "runs revision %d under a lease" % known[0])
                else:
                    say(program, "did not renew revision %d: %s" % (known[0], answer.get("refused") if answer else "no answer"))
                    known = None
        time.sleep(max(0.0, EVERY - (time.monotonic() - began)))


if named and named[0] == "--report":
    # What each agent reports now, on one line each, and nothing else: for the cases that count how often a program
    # was stopped for its lease.
    named = named[1:]
    for program, address in sorted(hosts().items()):
        report = ask(program, address, {"verb": "report"})
        state = report["state"] if report else {}
        print("%s running=%s leased=%s lapses=%s reads=%s current=%s" % (program, state.get("running"), state.get("leased"), state.get("lapses"), state.get("reads"),
              (state.get("current") or {}).get("revision")))
    sys.exit(0)
for program in ("postfix", "dovecot", "rspamd"):
    threading.Thread(target=keep, args=(program,), daemon=True).start()
while True:
    time.sleep(3600)
