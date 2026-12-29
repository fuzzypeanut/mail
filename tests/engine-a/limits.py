"""The limits of the rendered revision, each exceeded by one (PRD 0093, E-21), and the sign-in methods that decision D-6
excludes, each tried (E-19). Against the pinned transport and store with a rendered revision; run by
tests/engine-render.sh. Test code only; synthetic accounts and names only.

  python -I limits.py methods   on both listeners that take a sign-in, inside TLS: only PLAIN is offered, and every other
                                method the pinned store's inventory knows (TRIED_METHODS) is refused when it is asked for,
                                with a member's correct credential where the method can carry one in its first line.
                                Before TLS the transport offers no sign-in and takes none.
  python -I limits.py limits    from one address and within one minute: recipients of one message, recipients in a minute,
                                messages in a minute and connections in a minute, each up to its limit taken and the next
                                one refused with a temporary error. Then, a minute later, the address is served again, and
                                the size of a message: announced at the limit it is taken, announced one byte over it is
                                refused before it is sent, and an unannounced message over the limit is refused after it.
                                And the sessions of one member at the store: up to the limit taken, the next one refused,
                                and taken again when one has ended.

The limits come from the revision (LIMIT_* variables, set by the runner), so what is held to is what was rendered.
Credentials are never written."""
import base64, os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))   # python -I leaves the script's directory out
from client import *

CASE = sys.argv[1] if len(sys.argv) == 2 else ""
if CASE not in ("methods", "limits"): sys.exit("usage: python -I limits.py methods|limits")
MEMBER = (E["MEMBER"], E["MEMBER_CREDENTIAL"])
failed = []


def judged(holds, text):
    if not holds: failed.append(text)
    print("%s %s" % ("HOLDS" if holds else "FAILS", text), flush=True)


def encoded(text): return base64.b64encode(text.encode()).decode()


# The first line of the methods that can carry the credential, or a claim of who signs in, in it. The others are asked
# for by their name alone: a program that has the method answers with a challenge.
FIRST = {
    "EXTERNAL": encoded(MEMBER[0]),
    "ANONYMOUS": encoded("anonymous"),
    "XOAUTH2": encoded("user=%s\x01auth=Bearer %s\x01\x01" % MEMBER),
    "OAUTHBEARER": encoded("n,a=%s,\x01auth=Bearer %s\x01\x01" % MEMBER),
}


def submission():
    s = Smtp(SUBMISSION, timeout=30)
    if s.reply()[0] != 220: raise IOError("the submission port did not greet")
    return s


def methods():
    tried = E["TRIED_METHODS"].split()
    judged(len(tried) >= 14 and "PLAIN" not in tried and "LOGIN" in tried, "%d methods other than PLAIN are tried" % len(tried))
    # Before TLS.
    s = submission()
    hello = s.cmd("EHLO client.test")
    judged(hello[0] == 250 and "AUTH" not in keywords(hello), "submission without TLS offers no sign-in")
    code = s.auth_plain(*MEMBER)[0]
    judged(code >= 500, "submission without TLS refuses PLAIN with a correct credential (%d)" % code)
    s.close()
    # Submission inside TLS. The transport counts every AUTH of an address, so no more are asked for within a minute
    # than it counts: a refusal here is of the method and not of the number.
    budget, began = int(E["LIMIT_SIGN_INS"]), time.time()
    used = 0
    for method in tried:
        if used == budget:
            time.sleep(max(0, 61 - (time.time() - began)))
            used, began = 0, time.time()
        s = submission()
        s.cmd("EHLO client.test")
        if s.starttls()[0] != 220: raise IOError("no TLS on the submission port")
        hello = s.cmd("EHLO client.test")
        offered = sorted({word.upper() for line in hello[1] if line[4:8].upper() == "AUTH" for word in line[8:].replace("=", " ").split()})
        code, lines = s.cmd(("AUTH %s %s" % (method, FIRST.get(method, ""))).strip())
        used += 1
        # 334 would be a challenge and 235 a sign-in; 450 would be the count of sign-ins, which says nothing of the method.
        judged(offered == ["PLAIN"] and code in (504, 535), "submission inside TLS offers %s and refuses %s: %s" % (" ".join(offered), method, " ".join(lines)[:90]))
        code = s.cmd("MAIL FROM:<%s>" % MEMBER[0])[0]
        if code == 250: code = s.cmd("RCPT TO:<billing@%s>" % OUTSIDE)[0]
        judged(code >= 500, "after it the session sends nothing (%d)" % code)
        s.close()
    time.sleep(max(0, 61 - (time.time() - began)))
    s = submission()
    s.cmd("EHLO client.test"); s.starttls(); s.cmd("EHLO client.test")
    code = s.auth_plain(*MEMBER)[0]
    judged(code == 235, "the same credential signs in with PLAIN inside TLS (%d)" % code)
    s.close()
    # The store. There is no listener without TLS.
    for method in tried:
        c = Imap(None, login=False)
        offered = sorted({word[5:].upper() for word in " ".join(c.cmd("CAPABILITY")[1]).split() if word.upper().startswith("AUTH=")})
        c.s.sendall(("m1 AUTHENTICATE %s %s" % (method, FIRST.get(method, ""))).strip().encode() + b"\r\n")
        line = c._line()
        while line.startswith("* "): line = c._line()
        judged(offered == ["PLAIN"] and line.startswith(("m1 NO", "m1 BAD")), "the store offers %s and refuses %s: %s" % (" ".join(offered), method, line[:90]))
        word = c.cmd("SELECT INBOX")[0]
        judged(word in ("NO", "BAD"), "after it no mailbox opens (%s)" % word)
        c.s.close()
    c = Imap(None, login=False)
    c.s.sendall(("m1 AUTHENTICATE PLAIN %s\r\n" % encoded("\0%s\0%s" % MEMBER)).encode())
    line = c._line()
    while line.startswith("* "): line = c._line()
    judged(line.startswith("m1 OK"), "the same credential signs in to the store with PLAIN")
    c.close()


def limits():
    per_message, recipients, messages, connections, size, sessions = (int(E["LIMIT_" + name]) for name in ("PER_MESSAGE", "RECIPIENTS", "MESSAGES", "CONNECTIONS", "SIZE", "SESSIONS"))
    if not (per_message < recipients <= 1000 and recipients // per_message + 2 < messages <= 300 and 2 < connections <= 200):
        sys.exit("the limits of this revision can not each be exceeded within one minute")
    began, asked, begun = time.time(), 0, 0
    s = Smtp(SMTP, timeout=30)
    opened = 1
    if s.hello()[0] != 250: raise IOError("the transport did not greet")

    def transaction():
        # EHLO ends the transaction before it. The program counts it as a command without a use, as it does RSET, and
        # takes 100 of them in a session, so the messages below are begun in several sessions.
        s.cmd("EHLO " + PEER)
        return s.cmd("MAIL FROM:<billing@%s>" % PEER)

    def recipient(): return s.cmd("RCPT TO:<%s>" % MEMBER[0])

    # Recipients of one message.
    begun += 1
    ok = transaction()[0] == 250
    within = [recipient()[0] for _ in range(per_message)]
    over = recipient()
    asked += per_message + 1
    judged(ok and within == [250] * per_message, "%d recipients of one message are taken" % per_message)
    judged(over[0] == 452, "the next one is refused: %s" % " ".join(over[1])[:90])
    # Recipients in a minute, over several messages.
    codes = []
    while asked < recipients:
        begun += 1
        if transaction()[0] != 250: break
        for _ in range(min(per_message, recipients - asked)):
            codes.append(recipient()[0]); asked += 1
    begun += 1
    ok = transaction()[0] == 250
    over = recipient()
    judged(ok and asked == recipients and set(codes) == {250}, "%d recipients in a minute from one address are answered as recipients (%d of them the one over a message's own limit)" % (recipients, 1))
    judged(over[0] == 450 and "too many recipients" in " ".join(over[1]), "the next one is refused: %s" % " ".join(over[1])[:90])
    # Messages in a minute.
    codes = []
    while begun < messages:
        if len(codes) % 50 == 0:
            s.close()
            s = Smtp(SMTP, timeout=30)
            opened += 1
            s.reply()
        begun += 1
        codes.append(transaction()[0])
    over = transaction()
    judged(set(codes) == {250}, "%d messages in a minute from one address are begun" % messages)
    judged(over[0] == 450 and "too much mail" in " ".join(over[1]), "the next one is refused: %s" % " ".join(over[1])[:90])
    s.close()
    # Connections in a minute.
    codes = []
    while opened < connections:
        c = Smtp(SMTP, timeout=30)
        opened += 1
        codes.append(c.reply()[0])
        c.cmd("QUIT"); c.close()
    c = Smtp(SMTP, timeout=30)
    over = c.reply()
    c.close()
    judged(set(codes) == {220}, "%d connections in a minute from one address are greeted" % connections)
    judged(over[0] == 421 and "too many connections" in " ".join(over[1]), "the next one is refused: %s" % " ".join(over[1])[:90])
    seconds = time.time() - began
    judged(seconds < 55, "all of it was within one minute (%.1f s)" % seconds)
    # A minute later. And the size of a message.
    time.sleep(62)
    s = Smtp(SMTP, timeout=120)
    hello = s.hello()
    judged(hello[0] == 250 and any(line[4:] == "SIZE %d" % size for line in hello[1]), "a minute later the address is served again, and the transport announces its limit of %d bytes" % size)
    code = s.cmd("MAIL FROM:<billing@%s> SIZE=%d" % (PEER, size))[0]
    judged(code == 250, "a message announced at the limit is begun (%d)" % code)
    s.cmd("EHLO " + PEER)
    over = s.cmd("MAIL FROM:<billing@%s> SIZE=%d" % (PEER, size + 1))
    judged(over[0] == 552, "one byte more is refused before it is sent: %s" % " ".join(over[1])[:90])
    s.cmd("EHLO " + PEER)
    ok = s.cmd("MAIL FROM:<billing@%s>" % PEER)[0] == 250 and recipient()[0] == 250 and s.cmd("DATA")[0] == 354
    subject = "limits-over-" + TAG
    s.raw("From: <billing@%s>\r\nTo: <%s>\r\nSubject: %s\r\n\r\n" % (PEER, MEMBER[0], subject))
    line = b"x" * 998 + b"\r\n"
    for _ in range(size // len(line) // 1000 + 2): s.raw(line * 1000)
    s.raw(".\r\n")
    over = s.reply()
    judged(ok and over[0] == 552, "an unannounced message over the limit is refused when it has been sent: %s" % " ".join(over[1])[:90])
    s.cmd("QUIT"); s.close()
    judged(copies(MEMBER, subject, wait=0) == 0, "nothing of it is in the mailbox")
    # The sessions of one member at the store.
    held = [Imap(MEMBER) for _ in range(sessions)]
    judged(all(c.cmd("NOOP")[0] == "OK" for c in held), "%d sessions of one member are open at once" % sessions)
    extra = Imap(MEMBER, login=False)
    word, _, rest = extra.cmd('LOGIN "%s" "%s"' % MEMBER)
    judged(word == "NO", "the next one is refused: %s" % rest[:90])
    extra.s.close()
    held.pop().close()
    time.sleep(1)
    again = Imap(MEMBER, login=False)
    judged(again.cmd('LOGIN "%s" "%s"' % MEMBER)[0] == "OK", "when one has ended the member opens another")
    for c in held + [again]: c.close()


try:
    methods() if CASE == "methods" else limits()
except Exception as error:
    failed.append("the case did not run to its end: %r" % (error,))
if failed:
    print("FAIL %d of the judgements do not hold:" % len(failed))
    for text in failed: print("  " + text)
    sys.exit(1)
print("PASS " + CASE)
