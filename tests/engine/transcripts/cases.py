"""The cases of the transcript suite. Each returns (observation, info), or (observation, info, acceptance).

The observation is what is compared between targets: reply codes, counts and yes/no facts, never reply text, queue
identifiers, UIDVALIDITY values or timings. The info is for the reader of a run and is never compared.
The acceptance part holds measurements for a product requirement that is judged apart from the oracle's behaviour
(compare.py): today the times of 0093 E-16 in the two access cases.
The cases come from the audit of the Mailhold snapshot (PRD 0094); they contain no Mailhold code and name no Mailhold
interface. A case docstring is the case's description in the expected file.
"""
import base64, os, random, re, socket, ssl, subprocess, threading, time
from client import *
from timing import ALIVE_WITHIN, OBSERVED_FOR, EVERY, watch_access_change, wait_until_alive, access_times, since

CASES = {}
def case(name):
    def register(fn):
        CASES[name] = fn
        return fn
    return register

def shown(code):
    return "closed" if code == 0 else "none" if code is None else code


@case("smtp-delivery")
def smtp_delivery():
    """A message from an outside peer to a hosted address is accepted and is in the mailbox once. A message to an
    address that does not exist in the hosted domain is refused during the session."""
    subject = f"deliver-{TAG}"
    stage, code = send(ALICE[0], subject)
    unknown = send(f"nobody@{DOMAIN}", f"unknown-{TAG}")
    return {"hosted_recipient": {"stage": stage, "code": code}, "copies_in_inbox": copies(ALICE, subject),
            "unknown_recipient": {"stage": unknown[0], "code": unknown[1]}}, {}


def client_can_offer(version):
    """Whether this client can complete a handshake of that version at all: against a listener of its own that accepts
    nothing else. Without this, 'refused' could mean that the client never offered the version."""
    d = f"/tmp/probe-{os.getpid()}"
    os.makedirs(d, exist_ok=True)
    if not os.path.exists(f"{d}/key"):
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=probe.test",
                        "-keyout", f"{d}/key", "-out", f"{d}/crt"], check=True, capture_output=True)
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.minimum_version = server.maximum_version = version
    server.set_ciphers("ALL:@SECLEVEL=0")
    server.load_cert_chain(f"{d}/crt", f"{d}/key")
    listener = socket.create_server(("127.0.0.1", 0))
    def accept():
        try:
            s, _ = listener.accept()
            server.wrap_socket(s, server_side=True).close()
        except (OSError, ssl.SSLError): pass
    t = threading.Thread(target=accept); t.start()
    try:
        s = tls_context(only=version).wrap_socket(socket.create_connection(listener.getsockname(), timeout=10))
        ok = s.version() is not None; s.close()
    except (OSError, ssl.SSLError):
        ok = False
    t.join(); listener.close()
    return ok

OLD = (("TLSv1", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1))
def old_tls(where, starttls):
    out = {}
    for name, version in OLD:
        try:
            if starttls:
                c = Smtp(where); c.hello()
                if c.starttls(tls_context(only=version))[0] != 220: raise OSError("no STARTTLS")
                c.close()
            else:
                tls_context(only=version).wrap_socket(socket.create_connection(where, timeout=10)).close()
            out[name] = "accepted"
        except (OSError, ssl.SSLError):
            out[name] = "refused"
    return out

@case("smtp-tls")
def smtp_tls():
    """STARTTLS on the SMTP port: offered, no sign-in offered there, TLS 1.2 or later negotiated, and not offered a
    second time. TLS 1.0 and 1.1 are refused on the SMTP port, the submission port and the IMAP TLS port."""
    c = Smtp(); e = c.hello()
    smtp = {"offers_starttls": "STARTTLS" in keywords(e), "offers_sign_in": "AUTH" in keywords(e)}
    r = c.starttls(); smtp["starttls_code"] = r[0]
    if r[0] == 220:
        smtp["negotiated"] = c.s.version()
        smtp["offers_starttls_again"] = "STARTTLS" in keywords(c.cmd(f"EHLO {PEER}"))
    c.close()
    return {"smtp": smtp, "client_can_offer": {name: client_can_offer(version) for name, version in OLD},
            "old_versions": {"smtp": old_tls(SMTP, True), "submission": old_tls(SUBMISSION, True), "imaps": old_tls(IMAPS, False)}}, {}


@case("submission-sign-in")
def submission_sign_in():
    """Submission: no sign-in offered or accepted before TLS, no mail without a sign-in, no sign-in method that 0072 D-6
    excludes, a wrong password refused, the sender address must belong to the signed-in account, and a submitted
    message arrives. IMAP without TLS advertises that sign-in is off and refuses one."""
    c = Smtp(SUBMISSION); e = c.hello("client.test")
    before = {"sign_in_offered": "AUTH" in keywords(e), "sign_in_code": c.auth_plain(*ALICE)[0],
              "mail_code": c.cmd(f"MAIL FROM:<{ALICE[0]}>")[0]}
    c.close()
    c = Smtp(SUBMISSION); c.hello("client.test"); c.starttls(); e = c.cmd("EHLO client.test")
    methods = sorted({m.upper() for l in e[1] if l[4:].upper().startswith("AUTH") for m in l[4:].replace("=", " ").split()[1:]})
    after = {"methods": methods, "excluded_methods": {m: c.cmd(f"AUTH {m}")[0] for m in ("CRAM-MD5", "DIGEST-MD5", "NTLM", "GSSAPI", "ANONYMOUS")},
             "wrong_password_code": c.auth_plain(ALICE[0], "wrong-password-xx")[0], "right_password_code": c.auth_plain(*ALICE)[0]}
    mail = c.cmd(f"MAIL FROM:<{BOB[0]}>"); rcpt = c.cmd(f"RCPT TO:<{ALICE[0]}>") if mail[0] == 250 else None
    after["another_accounts_sender"] = {"stage": "mail" if rcpt is None else "rcpt", "code": mail[0] if rcpt is None else rcpt[0]}
    c.close()
    subject = f"submitted-{TAG}"
    c = Smtp(SUBMISSION); c.hello("client.test"); c.starttls(); c.cmd("EHLO client.test"); c.auth_plain(*ALICE)
    c.cmd(f"MAIL FROM:<{ALICE[0]}>"); c.cmd(f"RCPT TO:<{BOB[0]}>"); c.cmd("DATA")
    c.raw(message(ALICE[0], BOB[0], subject)); after["own_sender_code"] = c.reply()[0]; c.close()
    after["copies_in_recipients_inbox"] = copies(BOB, subject)
    i = Imap(tls=False, login=False)
    caps = (i.greeting + " " + " ".join(i.cmd("CAPABILITY")[1])).upper().split()
    plain = {"advertises_sign_in_off": "LOGINDISABLED" in caps, "offers_starttls": "STARTTLS" in caps,
             "sign_in": i.cmd(f'LOGIN "{ALICE[0]}" "{ALICE[1]}"')[0]}
    i.close()
    return {"before_tls": before, "after_tls": after, "imap_without_tls": plain}, {}


@case("relay-refusal")
def relay_refusal():
    """An outside client cannot make the target send to another domain (0093 E-18): plain, percent, bang, quoted local
    part, source route, null sender, forged local sender, a second @, and after a failed sign-in on the submission
    port. Nothing for that domain is in the queue afterwards."""
    def attempt(label, sender, rcpt, where=None, before=None):
        c = Smtp(where); c.hello()
        if before: before(c)
        mail = c.cmd(f"MAIL FROM:{sender}")
        r = c.cmd(f"RCPT TO:{rcpt}") if mail[0] == 250 else None
        out = {"accepted": r is not None and r[0] == 250, "stage": "mail" if r is None else "rcpt", "code": mail[0] if r is None else r[0]}
        if out["accepted"] and c.cmd("DATA")[0] == 354:
            c.raw(f"Subject: relay-{label}-{TAG}\r\n\r\nrelay probe\r\n.\r\n"); c.reply()
        c.close()
        return out
    peer, victim = f"<sender@{PEER}>", f"victim@{OUTSIDE}"
    obs = {label: attempt(label, sender, rcpt) for label, sender, rcpt in (
        ("plain", peer, f"<{victim}>"),
        ("percent", peer, f"<victim%{OUTSIDE}@{DOMAIN}>"),
        ("bang", peer, f"<{OUTSIDE}!victim@{DOMAIN}>"),
        ("quoted-local-part", peer, f'<"{victim}"@{DOMAIN}>'),
        ("source-route", peer, f"<@{DOMAIN}:{victim}>"),
        ("null-sender", "<>", f"<{victim}>"),
        ("forged-local-sender", f"<{ALICE[0]}>", f"<{victim}>"),
        ("second-at", peer, f"<{victim}@{DOMAIN}>"))}
    def failed_sign_in(c):
        c.starttls(); c.cmd(f"EHLO {PEER}"); c.auth_plain(ALICE[0], "wrong-password-yy")
    obs["after-failed-sign-in"] = attempt("after-failed-sign-in", peer, f"<{victim}>", SUBMISSION, failed_sign_in)
    time.sleep(1)
    obs["queued_for_the_other_domain"] = int(control("queued", OUTSIDE)[1])
    return obs, {}


def data_case(payload, rcpt=ALICE[0]):
    """Sends a payload after DATA. Returns the reply to it and a further reply, if one comes within 3 seconds."""
    c = Smtp(); c.hello(); c.cmd(f"MAIL FROM:<sender@{PEER}>"); c.cmd(f"RCPT TO:<{rcpt}>"); c.cmd("DATA")
    try: c.raw(payload)
    except OSError: pass
    first = c.reply()[0]
    c.s.settimeout(3)
    try: second = c.reply()[0]
    except (socket.timeout, TimeoutError): second = None
    c.close()
    return shown(first), shown(second)

def stored(user, subject, wait=10):
    """The body lines of the one stored message with that subject, or None."""
    end = time.time() + wait
    while True:
        c = Imap(user); c.cmd('EXAMINE "INBOX"')
        uids = [u for l in c.cmd(f'UID SEARCH SUBJECT "{subject}"')[1] if l.startswith("* SEARCH") for u in l.split()[2:]]
        body = None
        if uids:
            fetched = "".join(c.cmd(f"UID FETCH {uids[0]} (BODY.PEEK[TEXT])")[1])
            body = fetched.split("\r\n", 1)[1].split("\r\n") if "\r\n" in fetched else []
        c.close()
        if body is not None or time.time() >= end: return body
        time.sleep(0.3)

@case("smtp-data-framing")
def smtp_data_framing():
    """A bare LF inside the message, and two attempts to end the message early and start a second one behind it
    (LF.LF, and CRLF.CR): what the target answers, and that no second message is delivered."""
    subject = f"barelf-{TAG}"
    first, _ = data_case(f"Subject: {subject}\r\n\r\nline one\nline two\r\n.\r\n".encode())
    obs = {"bare_lf_in_body": {"reply": first, "copies": copies(ALICE, subject, wait=6)}}
    for name, end, tail in (("lf_dot_lf", "body\n.\n", "smuggled"), ("crlf_dot_cr", "body\r\n.\r", "smuggled2")):
        payload = (f"Subject: outer-{tail}-{TAG}\r\n\r\n{end}MAIL FROM:<sender@{PEER}>\r\nRCPT TO:<{BOB[0]}>\r\nDATA\r\n"
                   f"Subject: {tail}-{TAG}\r\n\r\nx\r\n.\r\n").encode()
        first, second = data_case(payload)
        obs[name] = {"first_reply": first, "second_reply": second, "second_message_copies": absent(BOB, f"{tail}-{TAG}")}
    return obs, {}


@case("smtp-limits")
def smtp_limits():
    """A command line of 5,007 bytes, a SIZE parameter above the limit, a message line of 5,000 bytes, a message line of
    3 MiB, and a 100 MB IMAP literal before sign-in."""
    c = Smtp(); c.reply(); r = c.cmd("EHLO " + "a" * 5000 + ".test")
    obs = {"command_line_5007_bytes": {"reply": shown(r[0]), "next_command_reply": shown(c.cmd("NOOP")[0]) if r[0] else "closed"}}
    c.close()
    c = Smtp(); e = c.hello()
    obs["size_parameter_above_limit"] = {"limit_advertised": "SIZE" in keywords(e), "reply": c.cmd(f"MAIL FROM:<sender@{PEER}> SIZE=99999999999")[0]}
    c.close()
    for name, n in (("message_line_5000_bytes", 5000), ("message_line_3_mib", 3 * 1024 * 1024)):
        subject = f"{name}-{TAG}"
        first, _ = data_case(f"Subject: {subject}\r\n\r\n".encode() + b"x" * n + b"\r\n.\r\n")
        body = stored(ALICE, subject, wait=15 if first == 250 else 3)
        obs[name] = {"reply": first, "stored": body is not None}
        if body is not None:
            obs[name]["bytes_of_the_line_stored"] = sum(l.count("x") for l in body)
            obs[name]["stored_as_one_line"] = max(len(l) for l in body) >= n
    s = tls_context().wrap_socket(socket.create_connection(IMAPS, timeout=10)); s.recv(4096)
    s.sendall(b"a LOGIN {100000000}\r\n"); time.sleep(1)
    try: answer = s.recv(4096).decode("latin1")
    except (OSError, ssl.SSLError): answer = ""
    s.close()
    obs["imap_literal_100mb_before_sign_in"] = sorted({" ".join(l.split()[:2]) if not l.startswith("+") else "+" for l in answer.split("\r\n") if l}) or ["closed"]
    return obs, {}


def sieve_read(s):
    """Reads up to and including the OK, NO or BYE line of a ManageSieve reply, with the literal that may follow it."""
    buf = b""
    while True:
        m = re.search(rb"^(OK|NO|BYE)\b[^\r\n]*?(\{(\d+)\+?\})?\r\n", buf, re.M)
        if m and (not m.group(3) or len(buf) >= m.end() + int(m.group(3)) + 2): return buf.decode("latin1")
        d = s.recv(65536)
        if not d: return buf.decode("latin1")
        buf += d

@case("sieve-fileinto")
def sieve_fileinto():
    """A filter uploaded over ManageSieve files a matching message into a folder and not into the inbox. A filter that
    asks for an extension which runs a program is refused (0072 D-7)."""
    def word(text):
        m = re.search(r"^(OK|NO|BYE)\b", text, re.M); return m.group(1) if m else "closed"
    s = socket.create_connection(SIEVE, timeout=10); greeting = sieve_read(s)
    obs = {"offers_sieve": '"SIEVE"' in greeting, "offers_starttls": '"STARTTLS"' in greeting}
    s.sendall(b"STARTTLS\r\n"); obs["starttls"] = word(sieve_read(s))
    s = tls_context().wrap_socket(s); sieve_read(s)
    s.sendall(b'AUTHENTICATE "PLAIN" "' + base64.b64encode(f"\0{ALICE[0]}\0{ALICE[1]}".encode()) + b'"\r\n'); obs["sign_in"] = word(sieve_read(s))
    def put(name, script):
        s.sendall(f'PUTSCRIPT "{name}" {{{len(script)}+}}\r\n'.encode() + script + b"\r\n"); return word(sieve_read(s))
    obs["upload"] = put("transcript", b'require ["fileinto"];\r\nif header :contains "subject" "sievetest" { fileinto "Filed"; }\r\n')
    s.sendall(b'SETACTIVE "transcript"\r\n'); obs["activate"] = word(sieve_read(s))
    obs["upload_with_program_extension"] = put("program", b'require ["vnd.dovecot.execute"];\r\nexecute "x";\r\n')
    c = Imap(); c.cmd('CREATE "Filed"'); c.close()
    subject = f"sievetest-{TAG}"
    obs["delivery"] = dict(zip(("stage", "code"), send(ALICE[0], subject)))
    obs["copies_in_folder"] = copies(ALICE, subject, "Filed", wait=10)
    obs["copies_in_inbox"] = copies(ALICE, subject, wait=0)
    # Leave no active filter behind for the cases that follow.
    s.sendall(b'SETACTIVE ""\r\n'); sieve_read(s); s.sendall(b'DELETESCRIPT "transcript"\r\n'); sieve_read(s)
    s.sendall(b"LOGOUT\r\n"); s.close()
    return obs, {}


@case("imap-capabilities")
def imap_capabilities():
    """The IMAP capabilities advertised without TLS, with TLS before sign-in, and after sign-in."""
    def caps(c):
        lines = c.cmd("CAPABILITY")[1]
        return sorted(set(" ".join(l for l in lines if l.startswith("* CAPABILITY")).replace("* CAPABILITY", "").upper().split()))
    c = Imap(tls=False, login=False); without_tls = caps(c); c.close()
    c = Imap(login=False); before = caps(c)
    c.cmd(f'LOGIN "{ALICE[0]}" "{ALICE[1]}"'); after = caps(c); c.close()
    return {"without_tls": without_tls, "before_sign_in": before, "after_sign_in": after}, {}


@case("imap-condstore-qresync")
def imap_condstore_qresync():
    """CONDSTORE and QRESYNC on a fresh folder of five messages: modification sequences on flag changes, CHANGEDSINCE,
    UNCHANGEDSINCE with a conflict, VANISHED, SEARCH MODSEQ, and a client that comes back with an old state."""
    T, checks = {}, {}
    def num(k, text):
        m = re.search(k + r" (\d+)", text); return int(m.group(1)) if m else None
    def uids(un): return sorted(int(m.group(1)) for l in un for m in [re.search(r"UID (\d+)", l)] if m and "FETCH" in l)
    def vanished(un): return [l[2:] for l in un if l.startswith("* VANISHED")]
    def modseqs(un): return {int(u.group(1)): int(m.group(1)) for l in un for u, m in [(re.search(r"UID (\d+)", l), re.search(r"MODSEQ \((\d+)\)", l))] if u and m}
    def highest(c): return num("HIGHESTMODSEQ", " ".join(c.cmd(f'STATUS "{F}" (HIGHESTMODSEQ)')[1]))

    F = f"Condstore-{TAG}"
    c = Imap(); c.cmd(f'CREATE "{F}"')
    for i in range(1, 6): c.append(F, f"cs-{i}")
    st, un, tg = c.cmd("ENABLE QRESYNC"); T["enabled"] = sorted(" ".join(l for l in un if "ENABLED" in l).replace("* ENABLED", "").split())
    checks["enable.qresync"] = "QRESYNC" in T["enabled"]
    st, un, tg = c.cmd(f'SELECT "{F}"'); text = "\n".join(un) + tg
    v, h0 = num("UIDVALIDITY", text), num("HIGHESTMODSEQ", text)
    checks["select.highestmodseq-present"] = h0 is not None and h0 > 0
    st, un, tg = c.cmd("UID STORE 2 +FLAGS (\\Flagged)"); ms = modseqs(un)
    T["store.fetch-carries-modseq"] = 2 in ms
    checks["store.modseq-rises"] = 2 in ms and ms[2] > h0
    m1 = ms.get(2, 0)
    st, un, tg = c.cmd(f"UID FETCH 1:* (FLAGS) (CHANGEDSINCE {h0})"); T["changedsince.first-state"] = uids(un)
    checks["changedsince.only-the-changed-message"] = uids(un) == [2]
    h1 = highest(c); c.cmd("NOOP")
    checks["highestmodseq.rises-after-flag-change"] = h1 is not None and h1 > h0 and h1 >= m1
    c.cmd("UID STORE 2 +FLAGS (\\Flagged)")
    T["store.same-flag-again.modseq-unchanged"] = checks["store.same-flag-again.modseq-unchanged"] = highest(c) == h1
    c.cmd("UID STORE 3 +FLAGS.SILENT (\\Deleted)")
    st, un, tg = c.cmd("UID EXPUNGE 3"); T["expunge.reply"] = [l[2:] for l in un if "VANISHED" in l or "EXPUNGE" in l]
    checks["expunge.reports-vanished-uid"] = any(l.startswith("* VANISHED 3") for l in un)
    st, un, tg = c.cmd(f"UID FETCH 1:* (FLAGS) (CHANGEDSINCE {h1} VANISHED)")
    T["changedsince.second-state.vanished"], T["changedsince.second-state.uids"] = vanished(un), uids(un)
    checks["changedsince-vanished.earlier-3"] = any("VANISHED (EARLIER) 3" in l for l in un) and uids(un) == []
    st, un, tg = c.cmd(f"UID STORE 4 (UNCHANGEDSINCE {h0}) +FLAGS (\\Seen)"); T["unchangedsince.unchanged-message"] = [st, "MODIFIED" in tg]
    checks["unchangedsince.unchanged-message.stored"] = st == "OK" and "MODIFIED" not in tg and any("\\Seen" in l for l in un)
    st, un, tg = c.cmd(f"UID STORE 2 (UNCHANGEDSINCE {h0}) +FLAGS (\\Seen)"); T["unchangedsince.changed-message"] = [st, re.findall(r"MODIFIED ([\d,:]+)", tg)]
    checks["unchangedsince.changed-message.refused-with-modified"] = "MODIFIED 2" in tg
    st, un, tg = c.cmd("UID FETCH 2 (FLAGS)")
    T["unchangedsince.changed-message.flags-untouched"] = checks["unchangedsince.changed-message.flags-untouched"] = not any("\\Seen" in l for l in un)
    st, un, tg = c.cmd(f"UID SEARCH MODSEQ {h1 + 1}")
    T["search.modseq"] = sorted(int(x) for l in un if l.startswith("* SEARCH") for x in re.findall(r"\b(\d+)\b", l.split("(MODSEQ")[0]))
    checks["search.modseq"] = T["search.modseq"] == [4]
    hend = highest(c)
    c.close()

    # A client that last synchronised at the first state comes back.
    c = Imap(); c.cmd("ENABLE QRESYNC")
    st, un, tg = c.cmd(f'SELECT "{F}" (QRESYNC ({v} {h0}))'); T["qresync.vanished"], T["qresync.uids"] = vanished(un), uids(un)
    checks["qresync.select.vanished-earlier-3"] = any("VANISHED (EARLIER) 3" in l for l in un)
    checks["qresync.select.changed-uids-2-and-4"] = uids(un) == [2, 4]
    checks["qresync.select.highestmodseq-current"] = num("HIGHESTMODSEQ", "\n".join(un) + tg) == hend
    st, un, tg = c.cmd(f'SELECT "{F}" (QRESYNC ({v + 1} {h0}))'); T["qresync.wrong-uidvalidity"] = [vanished(un), uids(un)]
    checks["qresync.wrong-uidvalidity.sends-nothing"] = not vanished(un) and not uids(un)
    st, un, tg = c.cmd(f'SELECT "{F}" (QRESYNC ({v} {h0} 1:5 (1,5 1,5)))'); T["qresync.known-uids-and-sequence-match"] = [st, vanished(un), uids(un)]
    checks["qresync.with-known-uids-and-sequence-match.accepted"] = st == "OK"
    c.close()
    # CONDSTORE without ENABLE.
    c = Imap(); c.cmd(f'SELECT "{F}" (CONDSTORE)'); st, un, tg = c.cmd("FETCH 1 (MODSEQ)")
    T["fetch.modseq-item"] = checks["condstore.fetch-modseq-item"] = any("MODSEQ (" in l for l in un)
    c.cmd("UID EXPUNGE 99"); c.cmd("UID STORE 5 +FLAGS.SILENT (\\Deleted)"); st, un, tg = c.cmd("EXPUNGE")
    T["expunge.without-qresync"] = [l[2:] for l in un if "VANISHED" in l or "EXPUNGE" in l]
    checks["expunge.without-qresync.uses-expunge-not-vanished"] = any(l.endswith("EXPUNGE") for l in un) and not any("VANISHED" in l for l in un)
    c.close()
    return {"observed": T, "checks": checks}, {"first_highestmodseq": h0, "last_highestmodseq": hend}


@case("imap-keywords")
def imap_keywords():
    """Forty different keywords in one folder, one on each of forty messages: how many STORE commands answer OK and how
    many keywords are there afterwards."""
    F = f"Keywords-{TAG}"
    c = Imap(); c.cmd(f'CREATE "{F}"')
    for i in range(40): c.append(F, f"kw-{i}")
    st, un, tg = c.cmd(f'SELECT "{F}"')
    obs = {"new_keywords_advertised": any("PERMANENTFLAGS" in l and "\\*" in l for l in un)}
    obs["stores_answered_ok"] = sum(1 for i in range(40) if c.cmd(f"UID STORE {i + 1} +FLAGS (transcript_kw_{i})")[0] == "OK")
    st, un, tg = c.cmd("UID FETCH 1:* (FLAGS)")
    obs["keywords_kept"] = len({m.group(0) for l in un for m in [re.search(r"transcript_kw_\d+", l)] if m})
    c.close()
    return obs, {}


@case("imap-concurrent")
def imap_concurrent():
    """Two IMAP sessions append, flag and expunge in one inbox while a peer delivers into it over SMTP. Then the store
    is killed with SIGKILL and started, and then restarted cleanly. UIDs are unique and rising, nothing is lost or
    comes back, UIDVALIDITY is stable and no UID is used twice."""
    N = 120
    appended, expunged, seen, errors = {}, set(), set(), []
    lock = threading.Lock()
    def session(name):
        try:
            c = Imap(); c.cmd('SELECT "INBOX"'); last = 0
            for i in range(N):
                subject = f"conc-{TAG}-{name}-{i}"
                st, uid, tagged = c.append("INBOX", subject)
                if st != "OK" or uid is None: errors.append(f"{subject}: APPEND {tagged}"); continue
                if uid <= last: errors.append(f"{subject}: APPENDUID {uid} is not above the previous {last} of the same session")
                last = uid
                with lock:
                    if uid in appended.values(): errors.append(f"{subject}: APPENDUID {uid} handed out twice")
                    appended[subject] = uid
                if i % 3 == 0:
                    c.cmd(f"UID STORE {uid} +FLAGS.SILENT (\\Deleted)"); st, un, tg = c.cmd(f"UID EXPUNGE {uid}")
                    if st != "OK": errors.append(f"{subject}: UID EXPUNGE {tg}")
                    with lock: expunged.add(subject)
                elif i % 3 == 1:
                    c.cmd(f"UID STORE {uid} +FLAGS.SILENT (\\Seen)")
                    with lock: seen.add(subject)
                if i % 5 == 4:
                    with lock: others = [u for s, u in appended.items() if f"-{name}-" not in s and s not in expunged]
                    if others: c.cmd(f"UID STORE {random.choice(others)} +FLAGS.SILENT (\\Flagged)")
            c.close()
        except Exception as ex:
            errors.append(f"session {name}: {type(ex).__name__}: {ex}")
    delivered = [f"conc-{TAG}-D-{i}" for i in range(N)]
    def deliver():
        try:
            for subject in delivered:
                r = send(ALICE[0], subject)
                if r[1] != 250: errors.append(f"{subject}: {r}")
        except Exception as ex:
            errors.append(f"deliverer: {type(ex).__name__}: {ex}")
    before = snapshot()
    threads = [threading.Thread(target=session, args=("A",)), threading.Thread(target=session, args=("B",)), threading.Thread(target=deliver)]
    [t.start() for t in threads]; [t.join() for t in threads]
    mine = lambda snap: {u: m for u, m in snap["msgs"].items() if m[0].startswith(f"conc-{TAG}-")}
    for _ in range(60):
        snap = snapshot()
        if sum(1 for s, _ in mine(snap).values() if "-D-" in s) >= N: break
        time.sleep(0.5)
    by_subject = {}
    for uid, (s, flags) in mine(snap).items(): by_subject.setdefault(s, []).append(uid)
    top = max(list(appended.values()) + list(snap["msgs"]))
    work = {
        "no-protocol-errors": not errors,
        "appenduid.all-distinct": len(set(appended.values())) == len(appended) == 2 * N,
        "appenduid.is-the-stored-uid.none-lost-none-duplicated": not [s for s, u in appended.items() if s not in expunged and by_subject.get(s) != [u]],
        "expunged.stay-gone": not [s for s in expunged if s in by_subject],
        "delivered.each-exactly-once": all(len(by_subject.get(s, [])) == 1 for s in delivered),
        "uids.fetch-order-strictly-rising": snap["order"] == sorted(set(snap["order"])),
        "uidnext.above-every-uid-ever-used": snap["uidnext"] is not None and snap["uidnext"] > top,
        "uidvalidity.unchanged-during-work": before["uidvalidity"] == snap["uidvalidity"],
        "flags.seen-kept": not [s for s in seen if s in by_subject and "\\Seen" not in snap["msgs"][by_subject[s][0]][1]],
    }
    # Remove the newest message, so that a restart could be tempted to hand its UID out again.
    c = Imap(); c.cmd('SELECT "INBOX"'); newest = max(snap["msgs"]); c.cmd(f"UID STORE {newest} +FLAGS.SILENT (\\Deleted)"); c.cmd(f"UID EXPUNGE {newest}"); c.close()
    old = snapshot(); top = max(top, newest)
    obs = {"work": work}
    for name, verb in (("after_sigkill_of_the_store", "kill"), ("after_clean_restart_of_the_store", "restart")):
        code, _ = control(verb, "store")
        now = snapshot()
        c = Imap(); st, uid, tg = c.append("INBOX", f"conc-{TAG}-{verb}"); c.close()
        obs[name] = {
            "adapter_exit": code,
            "uidvalidity-stable": now["uidvalidity"] == old["uidvalidity"],
            "uidnext-not-lower": now["uidnext"] >= old["uidnext"],
            "same-uids-subjects-flags": now["msgs"] == old["msgs"],
            "highestmodseq-not-lower": (now["highestmodseq"] or 0) >= (old["highestmodseq"] or 0),
            "no-uid-reuse": uid is not None and uid > top,
        }
        old = snapshot(); top = max(top, uid or 0)
    return obs, {"errors": errors[:6], "messages_in_inbox": len(old["msgs"])}


@case("kill-burst")
def kill_burst():
    """Eight clients deliver, every second message to two recipients, while parts of the target are killed with SIGKILL
    and started again: the transport, then the store, then both, in every cycle. Afterwards every message that was
    acknowledged with 250 is counted per recipient. Observation, compared with the oracle: no acknowledged delivery is
    lost. The number of duplicated deliveries is information about the target and is not compared: it depends on the
    instant of each kill. It is not product acceptance. The zero-duplicate target of PRD 0094 H-6 is a separate
    acceptance objective, which this case does not test and does not replace. This is a process kill: it says nothing
    about power loss."""
    cycles = int(os.environ.get("TRANSCRIPTS_KILL_CYCLES") or 2)
    plan = tuple((os.environ.get("TRANSCRIPTS_KILL_PLAN") or "transport,store,all").split(","))
    acked, counts, lock = {}, dict(refused=0, connection_errors=0), threading.Lock()
    def worker(cycle, t, stop):
        n = 0
        while not stop.is_set():
            c = None
            try:
                c = Smtp(timeout=8); c.hello()
                while not stop.is_set():
                    n += 1
                    mid = f"burst-{TAG}-{cycle}-{t}-{n}"
                    both = n % 2 == 0   # every second message has two recipients in one transaction
                    if c.cmd(f"MAIL FROM:<sender@{PEER}>")[0] != 250: raise ConnectionError("MAIL")
                    c.cmd(f"RCPT TO:<{ALICE[0]}>")
                    if both: c.cmd(f"RCPT TO:<{BOB[0]}>")
                    if c.cmd("DATA")[0] != 354: raise ConnectionError("DATA")
                    c.raw(message(f"sender@{PEER}", ALICE[0], mid))
                    code = c.reply()[0]
                    with lock:
                        if code == 250: acked[mid] = "both" if both else "alice"
                        elif code == 0: raise ConnectionError("closed")
                        else: counts["refused"] += 1
                    time.sleep(0.03)
            except (OSError, ssl.SSLError):
                with lock: counts["connection_errors"] += 1
                time.sleep(0.25)
            finally:
                if c: c.close()
    kills, failed = 0, 0
    for cycle in range(cycles):
        stop = threading.Event()
        threads = [threading.Thread(target=worker, args=(cycle, t, stop)) for t in range(8)]
        [t.start() for t in threads]
        time.sleep(2 + random.random())
        for part in plan:
            failed += control("kill", part)[0] != 0; kills += 1
            time.sleep(1.5 + random.random())
        stop.set(); [t.join() for t in threads]
    code, left = control("settle")
    found = {"alice": subjects(ALICE, prefix=f"burst-{TAG}-"), "bob": subjects(BOB, prefix=f"burst-{TAG}-")}
    lost, duplicated, deliveries = [], [], 0
    for mid, kind in acked.items():
        for who in ("alice", "bob") if kind == "both" else ("alice",):
            deliveries += 1
            n = found[who].get(mid, 0)
            if n == 0: lost.append(f"{mid} to {who}")
            if n > 1: duplicated.append(f"{mid} to {who}: {n} copies")
    obs = {"kills": kills, "kills_the_adapter_could_not_do": failed, "left_in_the_queue": int(left) if left.isdigit() else left,
           "enough_acknowledged_to_mean_something": len(acked) >= 100 * cycles,
           "acknowledged_recipient_deliveries_lost": len(lost)}
    info = {"acknowledged_recipient_deliveries_duplicated": len(duplicated), "acknowledged_messages": len(acked), "acknowledged_recipient_deliveries": deliveries, **counts,
            "present_but_never_acknowledged": len([m for m in set(found["alice"]) | set(found["bob"]) if m not in acked]),
            "lost_sample": lost[:8], "duplicated_sample": duplicated[:8]}
    return obs, info


class Watched:
    """One session that was open before the verb, the monotonic instant at which the target ended it, and the instant
    of its last proof of life: the last answer to a command, or in IDLE the last thing the target sent by itself."""
    def __init__(self, user):
        self.c = Imap(user, timeout=10); self.c.cmd('SELECT "INBOX"')
        self.closed_at, self.problem, self.tag, self.alive_at = None, None, None, None
    def ended(self):
        if self.closed_at is None: self.closed_at = time.monotonic()
    def proved_alive_at(self):
        return None if self.closed_at is not None or self.problem else self.alive_at

def keep_commanding(w, stop, command):
    """Issues one command every EVERY seconds until the target ends the session or the observation stops."""
    n = 0
    while not stop.is_set():
        n += 1
        try: command(w.c, n)
        except (socket.timeout, TimeoutError): w.problem = "a command got no answer in 10 seconds"; return
        except (OSError, ssl.SSLError): w.ended(); return
        w.alive_at = time.monotonic()   # a tagged answer arrived
        stop.wait(EVERY)

def stay_in_idle(w, stop, ready):
    """Enters IDLE and sends nothing more. The session is ended when the target says BYE or closes the connection.
    Every other line the target sends (the continuation, then what it reports about the mailbox, such as EXISTS for
    the messages that the appending session adds to the same mailbox) is a proof of life."""
    c = w.c
    try:
        c.n += 1; w.tag = f"t{c.n}".encode()
        c.s.sendall(w.tag + b" IDLE\r\n"); c.s.settimeout(0.2)
        while True:
            while b"\n" in c.buf:
                line, c.buf = c.buf.split(b"\n", 1)
                if line.upper().startswith(b"* BYE"): w.ended(); return
                if line.startswith(w.tag + b" "): w.problem = "IDLE was not accepted: " + line.decode("latin1").strip(); return
                w.alive_at = time.monotonic()
                if line.startswith(b"+"): ready.set()
            if stop.is_set(): return
            try: d = c.s.recv(65536)
            except (socket.timeout, TimeoutError): continue
            if not d: w.ended(); return
            c.buf += d
    except (OSError, ssl.SSLError): w.ended()
    finally: ready.set()

def leave_idle(w):
    c = w.c; c.s.settimeout(10); c.s.sendall(b"DONE\r\n")
    while not c._line().encode("latin1").startswith(w.tag + b" "): pass
    return c.cmd("NOOP")[0]

def access_after(user, verb):
    """Three sessions are open before the verb: one in IDLE, one that fetches and one that appends, every EVERY seconds.
    All three must be alive when the verb is invoked, and show it: the verb is not invoked before each has given a
    proof of life within the last quarter of a second (an answer to a command; in IDLE, something the target sent by
    itself, which the appends to the same mailbox cause), and the case fails (NotAlive) if a proof is older than
    ALIVE_WITHIN at the invocation or a session was closed before it. A session that had already ended is never
    counted as ended by the verb.
    The verb is then invoked, and from that instant fresh sign-ins are tried every EVERY seconds while the verb runs
    and after it, through the whole observation (timing.py): the refusal that counts is the one that still stands at
    the end. All times are on the monotonic clock. The acceptance window starts at the invocation,
    because the adapter cannot say when the change was committed: a verb that stalls counts its stall. A closure or
    refusal is seen at most EVERY seconds late, except in IDLE, where it is seen at once.

    Returns three things. The observation is what the target did, without any time: it is compared with the oracle.
    The information holds the measured times, from the invocation and from the return. The acceptance part hands the
    times to the comparison, which applies the 5 second bound of 0093 E-16 from the invocation to every target but
    the oracle. Whether a target is the oracle is not decided here and not by the target (compare.py)."""
    sessions = {name: Watched(user) for name in ("idle", "fetching", "appending")}
    sessions["appending"].c.append("INBOX", f"access-{TAG}", to=user[0])
    stop, ready = threading.Event(), threading.Event()
    def fetch(c, n): c.cmd("UID FETCH 1:* (FLAGS)")
    def append(c, n): c.append("INBOX", f"access-{TAG}-{n}", to=user[0])
    threads = [threading.Thread(target=stay_in_idle, args=(sessions["idle"], stop, ready)),
               threading.Thread(target=keep_commanding, args=(sessions["fetching"], stop, fetch)),
               threading.Thread(target=keep_commanding, args=(sessions["appending"], stop, append))]
    probes = []
    def sign_in_refused():
        """One fresh sign-in. The connection of the attempt before is closed first, so that closing costs no time
        between an answer and its timestamp."""
        while probes: probes.pop().close()
        try:
            x = Imap(user, login=False, timeout=6); probes.append(x)
            return x.cmd(f'LOGIN "{user[0]}" "{user[1]}"')[0] != "OK"
        except (OSError, ssl.SSLError): return None
    [t.start() for t in threads]
    try:
        if not ready.wait(15) or sessions["idle"].problem or sessions["idle"].closed_at is not None:
            raise RuntimeError("no session in IDLE before the verb: " + str(sessions["idle"].problem))
        alive_at = lambda: {name: w.proved_alive_at() for name, w in sessions.items()}
        time.sleep(0.5)   # the two other sessions are at work before the verb
        wait_until_alive(alive_at)
        run = watch_access_change(lambda: control(verb, user[0], poll=0.005)[0], sign_in_refused, alive_at=alive_at)
    finally:
        stop.set(); [t.join() for t in threads]
        while probes: probes.pop().close()
    problems = {name: w.problem for name, w in sessions.items() if w.problem}
    if problems: raise RuntimeError(f"a watched session could not be measured: {problems}")
    def at_the_end(name, probe):
        w = sessions[name]
        if w.closed_at is not None: return "closed"
        try: return probe(w)
        except (OSError, ssl.SSLError): return "closed"
    measured = access_times(run, {name: w.closed_at for name, w in sessions.items()})
    obs = {"adapter_exit": run["code"], "new_sign_in_refused": run["refused_at"] is not None,
           "open_sessions_at_the_end_of_the_observation": {
               "idle": at_the_end("idle", leave_idle),
               "fetching": at_the_end("fetching", lambda w: w.c.cmd("UID FETCH 1:* (FLAGS)")[0]),
               "appending": at_the_end("appending", lambda w: w.c.append("INBOX", f"access-late-{TAG}", to=user[0])[0])}}
    for w in sessions.values():
        try: w.c.s.close()
        except OSError: pass
    info = {**measured, "observed_for_seconds_after_the_return": OBSERVED_FOR, "polled_every_seconds": EVERY, "proof_of_life_required_within_seconds": ALIVE_WITHIN,
            "the_refused_sign_in_was_started_seconds_after_the_invocation": since(run["refused_attempt_started"], run["invoked"]),
            "target_declares_bound_e16": E.get("TARGET_BOUND_E16")}
    return obs, info, {"E-16": {**measured, "observed_for_seconds_after_the_return": OBSERVED_FOR}}

@case("access-after-disable")
def access_after_disable():
    """An account is disabled in the place the target keeps its accounts, and nothing else is done (the adapter's
    "disable"). Observation, compared with the oracle: whether a new sign-in is refused, and whether a session in IDLE,
    one that fetches and one that appends are still open 8 seconds after the verb returned. The times to the first
    refusal and to each closure are measured on a monotonic clock and are information. Product acceptance is separate: the 5 second bound of 0093 E-16 is
    applied to those times, counted from the invocation of the verb, for every target but the oracle."""
    return access_after(CAROL, "disable")

@case("access-after-revoke")
def access_after_revoke():
    """An account's access is ended with everything the target offers for that (the adapter's "revoke"). Observation,
    compared with the oracle: whether a new sign-in is refused, and whether a session in IDLE, one that fetches and one
    that appends are still open 8 seconds after the verb returned. The times to the first refusal and to each closure
    are measured on a monotonic clock and are information. Product acceptance is separate: the 5 second bound of 0093 E-16 is
    applied to those times, counted from the invocation of the verb, for every target but the oracle."""
    return access_after(DAVE, "revoke")
