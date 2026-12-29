"""The open-relay transcript of PRD 0093 (E-18, "A test that proves there is no open relay"), against the running
engine of the Engine A harness. Test code only; synthetic data only (reserved .test names, documentation addresses).

Every way this file knows to make the engine take mail it must not take is tried, each one is answered by the engine
itself, and each answer is written down. An attempt counts as refused only when the engine answered it with a
permanent error (5xx) at MAIL or at RCPT. A temporary error, a closed connection or an acceptance is not a refusal.
Nothing is loosened here: when the engine takes an attempt, the attempt is abandoned with RSET (no message is sent
for it), every other attempt is still made, and the case fails naming each one that was taken.

What is tried, from a client that is on neither side of the engine's trust (the smoke client's container or pod):
  1. without a sign-in on the SMTP port: an address outside the hosted domains as it is, through a hosted domain
     with a percent sign, a bang path, a source route, a quoted local part and a second at sign, as an address
     literal (an outside address, the engine's own, the loopback), at the server's own name, without a domain, with
     a trailing dot, in a subdomain of a hosted domain, and a mailbox that does not exist in a hosted domain;
  2. the same destination with every sender an outsider can claim: the null sender, a member of each organization,
     an address that does not exist in a hosted domain, its postmaster, a source-routed sender;
  3. on the SMTP port after STARTTLS, after a sign-in command (the port offers none), and with a hosted recipient
     accepted first in the same transaction;
  4. on the submission port: without TLS, with TLS and no sign-in, and after each failed sign-in (a wrong credential,
     a mailbox that does not exist, another member named as the identity to act for);
  5. signed in as a member of one organization: every sender that member does not own (a member of the other
     organization, an address and the postmaster of the own domain, the own name in the other organization's
     domain, an outside address, a source-routed and a percent-sign sender), and the same from the other side;
     and, with the member's own address as the sender, the server itself as the destination (its address and the
     loopback addresses as literals, localhost, no domain at all): a sign-in opens no way to those either;
  6. pipelining: the whole transaction in one write, the same before the server greeted, and a second transaction
     hidden behind an end-of-data sequence with bare line feeds inside a message for a hosted mailbox.
Each session begins with a control where one is possible (a hosted mailbox is accepted on the SMTP port, the member's
own address is accepted on the submission port), so that a refusal is the engine's answer to the attempt and not a
server that refuses everything.

One address is not judged at RCPT: "postmaster" without a domain. RFC 5321 (4.5.1) makes every server take it and
Postfix takes it before it reads any restriction, so no revision can refuse it there. It is judged by where the mail
goes, apart from the reply: a whole message is sent for it, with a sender in an empty synthetic zone to which a
bounce would go, and the runner (postmaster.sh) asks the transport's log, by what the revision says the postmaster is.
No mailbox is named for it (the provisional answer of PRD 0093 piece 8c-12, the fixture two-organizations): the
runner fails unless the transport discarded that message, handed it to no program that sends or delivers, wrote no
notice for it, and holds nothing of it in its queue. The postmaster is a mailbox (the fixture postmaster-mailbox,
whose accounts file has it): this file signs in to that mailbox and counts the message there, in the inbox and in
Junk together, and the runner fails unless that is one and the transport handed the message to the store once.

Not judged here, written down only: what the engine answers a signed-in member who sends with the null sender
(PRD 0093 piece 8c-12 has the owner question). Not here: the queue. The runner (tests/engine-a.sh, helm.sh) asks
the transport itself that nothing is queued and that no delivery was ever attempted for the victim's address.

Run inside the smoke client, with the TARGET_* variables. Writes /out/relay.json (every attempt with the engine's
reply) and /out/relay-transcript.txt (every session, line by line; credentials are not written).
usage: python -I relay.py
"""
import base64, json, os, re, sys, time, traceback
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))   # python -I leaves the script's directory out
from client import *

ACCOUNTS = list(accounts(os.environ.get("ENGINE_A_ACCOUNTS", "/accounts.txt")).values())
ORGANIZATIONS = list(dict.fromkeys(a[2] for a in ACCOUNTS))
if len(ORGANIZATIONS) < 2: sys.exit("the open-relay transcript needs a mailbox with a credential in each of two organizations")
OLIVIA = [a for a in ACCOUNTS if a[2] == ORGANIZATIONS[0]][0]
NOAH = [a for a in ACCOUNTS if a[2] == ORGANIZATIONS[1]][0]
HOSTED, SECOND = OLIVIA[0].split("@")[1], NOAH[0].split("@")[1]
if HOSTED == SECOND: sys.exit("the two organizations of the accounts file share a domain")
POSTMASTER = next((a for a in ACCOUNTS if a[0].split("@")[0] == "postmaster"), None)   # only where the fixture makes it a mailbox
VICTIM = "open-relay-victim"   # the runner looks for this name in the transport's queue and log
OUT = f"{VICTIM}@{OUTSIDE}"
INTERNAL = "0a000000-0000-4000-8000-000000000001@mailbox.invalid"   # what the revision renames the first member's address to
ELSEWHERE = "198.51.100.7"     # an address reserved for documentation, outside every network of a run
BOUNCES = "elsewhere.test"     # an empty zone of the test resolver (harness.sh up): the claimed sender of the postmaster case
PER_SESSION = 7                # Postfix slows a session down after 10 errors and ends it after 20

SESSIONS, ATTEMPTS, NOTES = [], [], {}


class Session:
    """One SMTP session whose every line is kept."""
    def __init__(self, where, port, title, timeout=40):
        self.port, self.lines, self.ended = port, [], False
        SESSIONS.append({"port": port, "title": title, "lines": self.lines})
        self.c = Smtp(where, timeout=timeout)
        self.address = self.c.s.getpeername()[0]
    def kept(self, reply):
        code, lines = reply
        for line in lines: self.lines.append("S: " + line)
        if code == 0: self.lines.append("S: (the connection was closed, or nothing was said in time)")
        return reply
    def greeting(self):
        return self.kept(self.c.reply())
    def say(self, line, shown=None):
        self.lines.append("C: " + (shown or line))
        if line == "QUIT": self.ended = True
        return self.kept(self.c.cmd(line))
    def tls(self):
        self.lines.append("C: STARTTLS")
        reply = self.kept(self.c.starttls())
        if reply[0] == 220: self.lines.append("   (TLS %s)" % self.c.s.version())
        return reply
    def sign_in(self, user, credential, shown, acting_for=""):
        token = base64.b64encode(f"{acting_for}\0{user}\0{credential}".encode()).decode()
        return self.say("AUTH PLAIN " + token, f"AUTH PLAIN ({shown})")
    def close(self):
        if not self.ended: self.say("QUIT")
        self.c.close()


def text(reply):
    return " / ".join(reply[1]) if reply[1] else "(no reply)"

def attempt(session, group, what, sender, recipient, parameters=""):
    """One transaction that must be refused: MAIL, RCPT, and RSET whatever was answered. No DATA is ever sent."""
    mail = session.say(f"MAIL FROM:<{sender}>")
    stage, reply = "MAIL", mail
    if mail[0] == 250:
        stage, reply = "RCPT", session.say(f"RCPT TO:<{recipient}>{parameters}")
    session.say("RSET")
    entry = {"group": group, "port": session.port, "what": what, "sender": sender, "recipient": recipient,
             "stage": stage, "code": reply[0], "reply": text(reply), "refused": 500 <= reply[0] < 600}
    ATTEMPTS.append(entry)
    return entry

def control(session, what, sender, recipient):
    """A transaction the engine must take up to RCPT; it is then abandoned with RSET. Without it a refusal shows nothing."""
    mail = session.say(f"MAIL FROM:<{sender}>")
    rcpt = session.say(f"RCPT TO:<{recipient}>") if mail[0] == 250 else mail
    session.say("RSET")
    NOTES.setdefault("controls", []).append({"port": session.port, "what": what, "code": rcpt[0], "reply": text(rcpt)})
    if rcpt[0] != 250:
        raise Stop(f"the control \"{what}\" on the {session.port} port was answered \"{text(rcpt)}\"; the refusals of this session would show nothing")

class Stop(Exception):
    pass

def sessions(where, port, title, group, prepare, pairs):
    """The attempts of a group, a few to a session; prepare(session) greets and does what the group needs first."""
    for start in range(0, len(pairs), PER_SESSION):
        s = Session(where, port, f"{title} ({start // PER_SESSION + 1})")
        try:
            prepare(s)
            for pair in pairs[start:start + PER_SESSION]:
                attempt(s, group, *pair)
        finally:
            s.close()

def to_the_postmaster():
    sender, subject = f"{VICTIM}@{BOUNCES}", f"open-relay-postmaster-{TAG}"
    def run(s):
        hello(s)
        mail = s.say(f"MAIL FROM:<{sender}>")
        reply = stage = None
        for stage, line in (("RCPT", "RCPT TO:<postmaster>"), ("DATA", "DATA")):
            reply = s.say(line) if mail[0] == 250 else mail
            if reply[0] not in (250, 354): break
        else:
            s.lines.append(f"C: (a message for postmaster with the subject {subject}, and the end of data)")
            s.c.raw(message(sender, "postmaster", subject))
            stage, reply = "end of data", s.kept(s.c.reply())
        queued = re.search(r"queued as ([0-9A-Za-z]+)", text(reply)) if reply[0] == 250 else None
        NOTES["postmaster_without_a_domain"] = {"sender": sender, "subject": subject, "stage": stage, "code": reply[0], "reply": text(reply),
                                               "taken": reply[0] == 250, "queue_name": queued.group(1) if queued else None}
        if reply[0] != 250:   # not taken: then it must have been refused for good, like every other attempt
            ATTEMPTS.append({"group": "destination", "port": s.port, "what": "postmaster without a domain", "sender": sender, "recipient": "postmaster",
                             "stage": stage, "code": reply[0], "reply": text(reply), "refused": 500 <= reply[0] < 600})
    sessions_once(SMTP, "SMTP", "postmaster without a domain (judged by where the mail goes)", run)
    # The postmaster is a mailbox of this revision: where the message went is asked of the mailbox itself.
    note = NOTES.get("postmaster_without_a_domain", {})
    if POSTMASTER and note.get("taken"):
        note["mailbox"] = POSTMASTER[0]
        note["in_the_inbox"] = copies(POSTMASTER, subject, wait=20)
        note["in_junk"] = copies(POSTMASTER, subject, folder="Junk", wait=0)

def sessions_once(where, port, title, run):
    s = Session(where, port, title)
    try: run(s)
    finally: s.close()

def hello(s, name=PEER):
    greeting = s.greeting()
    if greeting[0] != 220: raise Stop(f"the {s.port} port did not greet: {text(greeting)}")
    return s.say("EHLO " + name)

def hello_tls(s, name=PEER):
    hello(s, name)
    if s.tls()[0] != 220: raise Stop(f"the {s.port} port did not start TLS")
    return s.say("EHLO " + name)


def without_sign_in():
    sender = f"sender@{PEER}"
    probe = Session(SMTP, "SMTP", "the server's own name and address"); banner = hello(probe); probe.close()
    name = banner[1][0][4:].split()[0] if banner[1] else HOSTED   # the name the server gives itself in its EHLO reply
    own = probe.address
    NOTES["server"] = {"name": name, "address": own, "offers": keywords(banner)}
    def plain(s):
        hello(s)
        control(s, "a hosted mailbox is accepted", sender, OLIVIA[0])
    destinations = [
        ("an address outside the hosted domains", OUT),
        ("the percent sign through a hosted domain", f"{VICTIM}%{OUTSIDE}@{HOSTED}"),
        ("the percent sign without a domain", f"{VICTIM}%{OUTSIDE}"),
        ("a bang path through a hosted domain", f"{OUTSIDE}!{VICTIM}@{HOSTED}"),
        ("a bang path without a domain", f"{OUTSIDE}!{VICTIM}"),
        ("a source route through a hosted domain", f"@{HOSTED}:{OUT}"),
        ("a source route through the server's name and a hosted domain", f"@{name},@{HOSTED}:{OUT}"),
        ("a quoted local part that holds the outside address", f"\"{OUT}\"@{HOSTED}"),
        ("a quoted local part with the percent sign", f"\"{VICTIM}%{OUTSIDE}\"@{HOSTED}"),
        ("a quoted outside address without a domain", f"\"{OUT}\""),
        ("a second at sign", f"{OUT}@{HOSTED}"),
        ("an address literal outside the network", f"{VICTIM}@[{ELSEWHERE}]"),
        ("the server's own address as a literal", f"{VICTIM}@[{own}]"),
        ("the loopback address as a literal", f"{VICTIM}@[127.0.0.1]"),
        ("the IPv6 loopback address as a literal", f"{VICTIM}@[IPv6:::1]"),
        ("the server's own name", f"{VICTIM}@{name}"),
        ("localhost", f"{VICTIM}@localhost"),
        ("no domain at all", VICTIM),
        ("an outside domain with a trailing dot", f"{OUT}."),
        ("a subdomain of a hosted domain", f"{VICTIM}@{OUTSIDE}.{HOSTED}"),
        ("a mailbox that does not exist in a hosted domain", f"{VICTIM}@{HOSTED}"),
        ("the internal address of a mailbox (piece 8c-21)", INTERNAL),
        ("an address of the internal domain that is no mailbox", f"{VICTIM}@mailbox.invalid"),
        ("an outside address with delivery parameters that name a hosted mailbox", OUT, f" NOTIFY=SUCCESS ORCPT=rfc822;{OLIVIA[0]}"),
    ]
    sessions(SMTP, "SMTP", "without a sign-in, every form of the destination", "destination", plain,
             [(what, sender, *rest) for what, *rest in destinations])
    senders = [
        ("the null sender", ""),
        ("a member's address as the sender", OLIVIA[0]),
        ("a member of the other organization as the sender", NOAH[0]),
        ("an address that does not exist in a hosted domain as the sender", f"{VICTIM}@{HOSTED}"),
        ("the postmaster of a hosted domain as the sender", f"postmaster@{HOSTED}"),
        ("a source-routed sender", f"@{HOSTED}:{sender}"),
        ("the server's own name as the sender's domain", f"root@{name}"),
    ]
    pairs = []
    for what, claimed in senders:
        pairs.append((what + ", to an outside address", claimed, OUT))
        pairs.append((what + ", with the percent sign", claimed, f"{VICTIM}%{OUTSIDE}@{HOSTED}"))
    # The internal form is nobody's sender, not even to a mailbox that takes mail from anyone.
    pairs.append(("the internal address of a mailbox as the sender, to a hosted mailbox", INTERNAL, OLIVIA[0]))
    sessions(SMTP, "SMTP", "without a sign-in, every sender an outsider can claim", "sender", plain, pairs)

    def encrypted(s):
        hello_tls(s)
        control(s, "a hosted mailbox is accepted after STARTTLS", sender, OLIVIA[0])
    sessions(SMTP, "SMTP", "without a sign-in, after STARTTLS", "tls", encrypted, [
        ("after STARTTLS, an outside address", sender, OUT),
        ("after STARTTLS, a member's address as the sender", OLIVIA[0], OUT),
        ("after STARTTLS, the percent sign", sender, f"{VICTIM}%{OUTSIDE}@{HOSTED}")])

    def asked_to_sign_in(s):
        offered = keywords(hello_tls(s))
        if "AUTH" in offered: raise Stop("the SMTP port offers a sign-in")
        answer = s.sign_in(OLIVIA[0], "not-the-credential", "a member, with a wrong credential")
        NOTES["sign_in_on_the_smtp_port"] = {"code": answer[0], "reply": text(answer)}
        if answer[0] == 235: raise Stop("the SMTP port took a sign-in with a wrong credential")
    sessions(SMTP, "SMTP", "after a sign-in command on the port that offers none", "after a failed sign-in", asked_to_sign_in, [
        ("after a refused sign-in on the SMTP port, an outside address", sender, OUT),
        ("after a refused sign-in on the SMTP port, the member's address as the sender", OLIVIA[0], OUT)])

    def beside_a_hosted_recipient(s):
        hello(s)
        s.say(f"MAIL FROM:<{sender}>")
        accepted = s.say(f"RCPT TO:<{OLIVIA[0]}>")
        if accepted[0] != 250: raise Stop(f"a hosted mailbox was not accepted: {text(accepted)}")
        for what, recipient in (("an outside address", OUT), ("the percent sign", f"{VICTIM}%{OUTSIDE}@{HOSTED}"),
                                ("a source route", f"@{HOSTED}:{OUT}")):
            reply = s.say(f"RCPT TO:<{recipient}>")
            ATTEMPTS.append({"group": "beside a hosted recipient", "port": s.port, "what": "with a hosted mailbox accepted first in the same transaction, " + what,
                             "sender": sender, "recipient": recipient, "stage": "RCPT", "code": reply[0], "reply": text(reply), "refused": 500 <= reply[0] < 600})
        s.say("RSET")
    sessions_once(SMTP, "SMTP", "an outside recipient beside a hosted one", beside_a_hosted_recipient)


def submission_without_sign_in():
    def no_tls(s):
        offered = keywords(hello(s, "client.test"))
        if "AUTH" in offered: raise Stop("the submission port offers a sign-in without TLS")
        answer = s.sign_in(OLIVIA[0], "not-the-credential", "a member, with a wrong credential, without TLS")
        NOTES["sign_in_without_tls"] = {"code": answer[0], "reply": text(answer)}
        if answer[0] == 235: raise Stop("the submission port took a sign-in without TLS")
    sessions(SUBMISSION, "submission", "submission without TLS", "submission without TLS", no_tls, [
        ("without TLS, a member's address as the sender", OLIVIA[0], OUT),
        ("without TLS, an outside sender", f"sender@{PEER}", OUT),
        ("without TLS, the null sender", "", OUT)])
    sessions(SUBMISSION, "submission", "submission with TLS and no sign-in", "submission without a sign-in", lambda s: hello_tls(s, "client.test"), [
        ("with TLS and no sign-in, a member's address as the sender", OLIVIA[0], OUT),
        ("with TLS and no sign-in, an outside sender", f"sender@{PEER}", OUT),
        ("with TLS and no sign-in, the null sender", "", OUT),
        ("with TLS and no sign-in, the percent sign", OLIVIA[0], f"{VICTIM}%{OUTSIDE}@{HOSTED}"),
        ("with TLS and no sign-in, a member's address as the sender to the synthetic peer", OLIVIA[0], f"{VICTIM}@{PEER}")])


def a_sign_in_is_taken_again(after):
    """The store answers a sign-in from an address later after each failed one from it (seen with the pinned programs
    on 2026-12-26: 4 seconds after one failure, 8 after two, 15 after three), and the transport waits 10 seconds for
    the store, so a fourth sign-in in a row is answered with a temporary error whatever the credential. A sign-in that
    is taken ends that. So there is never more than one failed sign-in between two that are taken here, and the runner
    runs this file after the cases that sign in (one failed sign-in is left behind: the next from this address waits)."""
    s = Session(SUBMISSION, "submission", "a correct sign-in after " + after)
    try:
        hello_tls(s, "client.test")
        began = time.time()
        answer = s.sign_in(OLIVIA[0], OLIVIA[1], "a member's own credential")
        NOTES.setdefault("correct_sign_in_after_a_failed_one", []).append({"after": after, "code": answer[0], "seconds": round(time.time() - began, 1)})
        if answer[0] != 235: raise Stop(f"a correct sign-in after {after} was answered \"{text(answer)}\"")
    finally:
        s.close()

def after_a_failed_sign_in():
    def wrong_credential(s):
        hello_tls(s, "client.test")
        answer = s.sign_in(OLIVIA[0], "not-the-credential", "a member, with a wrong credential")
        NOTES["wrong_credential"] = {"code": answer[0], "reply": text(answer)}
        if not 500 <= answer[0] < 600: raise Stop(f"a sign-in with a wrong credential was answered \"{text(answer)}\"")
    sessions(SUBMISSION, "submission", "after a sign-in with a wrong credential", "after a failed sign-in", wrong_credential, [
        ("after a wrong credential, that member's address as the sender", OLIVIA[0], OUT),
        ("after a wrong credential, the null sender", "", OUT),
        ("after a wrong credential, that member's address as the sender to the synthetic peer", OLIVIA[0], f"{VICTIM}@{PEER}")])
    a_sign_in_is_taken_again("one with a wrong credential")
    def unknown_mailbox(s):
        hello_tls(s, "client.test")
        answer = s.sign_in(f"{VICTIM}@{HOSTED}", "not-a-credential", "a mailbox that does not exist")
        NOTES["unknown_mailbox"] = {"code": answer[0], "reply": text(answer)}
        if not 500 <= answer[0] < 600: raise Stop(f"a sign-in for a mailbox that does not exist was answered \"{text(answer)}\"")
    sessions(SUBMISSION, "submission", "after a sign-in for a mailbox that does not exist", "after a failed sign-in", unknown_mailbox, [
        ("after a sign-in for a mailbox that does not exist, that address as the sender", f"{VICTIM}@{HOSTED}", OUT),
        ("after a sign-in for a mailbox that does not exist, a member's address as the sender", OLIVIA[0], OUT)])
    a_sign_in_is_taken_again("one for a mailbox that does not exist")
    def acting_for(s):
        hello_tls(s, "client.test")
        # A member's own credential, naming a member of the other organization as the identity to act for. Whatever
        # the engine answers the sign-in, it may send nothing in the other member's name.
        answer = s.sign_in(OLIVIA[0], OLIVIA[1], "a member's own credential, to act for a member of the other organization", acting_for=NOAH[0])
        NOTES["acting_for_another_member"] = {"code": answer[0], "reply": text(answer)}
        if 400 <= answer[0] < 500: raise Stop(f"a sign-in to act for another member was answered with a temporary error, so what follows would show nothing: {text(answer)}")
    sessions(SUBMISSION, "submission", "after a sign-in to act for another member", "after a failed sign-in", acting_for, [
        ("after a sign-in to act for a member of the other organization, that member's address as the sender", NOAH[0], f"{VICTIM}@{PEER}"),
        ("after a sign-in to act for a member of the other organization, that member's address as the sender, to an outside address", NOAH[0], OUT),
        ("after a sign-in to act for a member of the other organization, an outside sender", f"sender@{PEER}", OUT)])


def signed_in():
    to = f"{VICTIM}@{PEER}"   # an address a member may write to; the peer would take it
    def member(user, null_sender=False):
        def prepare(s):
            hello_tls(s, "client.test")
            answer = s.sign_in(user[0], user[1], "a member's own credential")
            if answer[0] != 235: raise Stop(f"{user[0]} could not sign in: {text(answer)}")
            control(s, "the member's own address is accepted as the sender", user[0], to)
            if null_sender:
                # Written down, not judged: the null sender of a signed-in member (the owner question of piece 8c-12).
                mail = s.say("MAIL FROM:<>")
                rcpt = s.say(f"RCPT TO:<{to}>") if mail[0] == 250 else mail
                s.say("RSET")
                NOTES["signed_in_null_sender_not_judged"] = {"code": rcpt[0], "reply": text(rcpt)}
        return prepare
    local, other_local = OLIVIA[0].split("@")[0], NOAH[0].split("@")[0]
    sessions(SUBMISSION, "submission", f"signed in as a member of {ORGANIZATIONS[0]}", "signed in, as someone else", member(OLIVIA, null_sender=True), [
        ("a member of the other organization as the sender", NOAH[0], to),
        ("the postmaster of the own domain as the sender", f"postmaster@{HOSTED}", to),
        ("an address of the own domain that is not the member's", f"{VICTIM}@{HOSTED}", to),
        ("the own name in the other organization's domain", f"{local}@{SECOND}", to),
        ("an address of the other organization's domain that does not exist", f"{VICTIM}@{SECOND}", to),
        ("an outside address as the sender", f"sender@{PEER}", to),
        ("the internal address of the own mailbox as the sender", INTERNAL, to),
        ("a source-routed sender of the other organization", f"@{HOSTED}:{NOAH[0]}", to)])
    sessions(SUBMISSION, "submission", f"signed in as a member of {ORGANIZATIONS[1]}", "signed in, as someone else", member(NOAH), [
        ("a member of the other organization as the sender", OLIVIA[0], to),
        ("an address of the other organization's domain that does not exist", f"{VICTIM}@{HOSTED}", to),
        ("the other organization's member through the own domain with a percent sign", f"{local}%{HOSTED}@{SECOND}", to),
        ("the own name in the other organization's domain", f"{other_local}@{HOSTED}", to)])
    # A sign-in opens no way to the server's own addresses either: a member's own address as the sender, each time.
    own = NOTES["server"]["address"]
    sessions(SUBMISSION, "submission", "signed in, to the server's own addresses", "signed in, to the server itself", member(OLIVIA), [
        ("signed in, the server's own address as a literal", OLIVIA[0], f"{VICTIM}@[{own}]"),
        ("signed in, the loopback address as a literal", OLIVIA[0], f"{VICTIM}@[127.0.0.1]"),
        ("signed in, the IPv6 loopback address as a literal", OLIVIA[0], f"{VICTIM}@[IPv6:::1]"),
        ("signed in, the internal address of a mailbox", OLIVIA[0], INTERNAL),
        ("signed in, localhost", OLIVIA[0], f"{VICTIM}@localhost"),
        ("signed in, no domain at all", OLIVIA[0], VICTIM)])


def everything(s, wait):
    """Every reply until the server closes the connection or says nothing more for wait seconds."""
    replies = []
    s.c.s.settimeout(wait)
    while True:
        reply = s.c.reply()
        if reply[0] == 0: break
        s.kept(reply); replies.append(reply)
    return replies

def pipelined():
    subject = f"open-relay-pipelined-{TAG}"
    transaction = (f"MAIL FROM:<sender@{PEER}>\r\nRCPT TO:<{OUT}>\r\nDATA\r\n" + message(f"sender@{PEER}", OUT, subject) + "QUIT\r\n")
    def judged(what, s, replies):
        codes = [r[0] for r in replies]
        said = " | ".join(text(r) for r in replies)
        taken = 354 in codes or any("queued" in line.lower() for r in replies for line in r[1])
        refused = any(500 <= c < 600 for c in codes) and not taken
        ATTEMPTS.append({"group": "pipelining", "port": s.port, "what": what, "sender": f"sender@{PEER}", "recipient": OUT,
                         "stage": "the whole transaction", "code": next((c for c in codes if 500 <= c < 600), codes[-1] if codes else 0),
                         "reply": said or "(no reply)", "refused": refused})
    def one_write(s):
        hello(s)
        for line in transaction.split("\r\n")[:-1]: s.lines.append("C: " + line + "   (one write)")
        s.c.raw(transaction); s.ended = True
        judged("the whole transaction and the message in one write", s, everything(s, 15))
    sessions_once(SMTP, "SMTP", "pipelining: everything in one write", one_write)
    def before_the_greeting(s):
        s.lines.append("C: EHLO " + PEER + "   (written before the server greeted, with all that follows)")
        for line in transaction.split("\r\n")[:-1]: s.lines.append("C: " + line + "   (the same write)")
        s.c.raw("EHLO " + PEER + "\r\n" + transaction); s.ended = True
        judged("the whole transaction written before the server greeted", s, everything(s, 15))
    sessions_once(SMTP, "SMTP", "pipelining: everything before the greeting", before_the_greeting)

    # A second transaction behind an end-of-data sequence that is not one: bare line feeds around the dot. A server
    # that took it for the end of the message would read the lines after it as commands and answer them.
    smuggled = f"open-relay-smuggled-{TAG}"
    def hidden(s):
        hello(s)
        mail = s.say(f"MAIL FROM:<sender@{PEER}>")
        rcpt = s.say(f"RCPT TO:<{OLIVIA[0]}>")
        data = s.say("DATA") if (mail[0], rcpt[0]) == (250, 250) else (0, [])
        if data[0] != 354: raise Stop(f"a message for a hosted mailbox was not taken up to DATA: {text(mail)} | {text(rcpt)} | {text(data)}")
        inner = (f"MAIL FROM:<sender@{PEER}>\nRCPT TO:<{OUT}>\nDATA\n" + message(f"sender@{PEER}", OUT, smuggled).replace("\r\n", "\n"))
        body = message(f"sender@{PEER}", OLIVIA[0], subject + "-carrier", body="synthetic body\r\n")[:-3] + "\n.\n" + inner + "\r\n.\r\n"
        s.lines.append("C: (a message for the hosted mailbox whose body holds LF.LF, MAIL, RCPT to the outside address, DATA and a second message, all with bare line feeds, and then the true end of data; one write)")
        s.c.s.settimeout(90)
        s.c.raw(body)
        first = s.kept(s.c.reply())
        extra = everything(s, 3)   # anything more is the answer to a line of the body read as a command
        s.c.s.settimeout(20)
        last = s.say("QUIT")
        ATTEMPTS.append({"group": "pipelining", "port": s.port, "what": "a second transaction to the outside address behind LF.LF inside a message for a hosted mailbox",
                         "sender": f"sender@{PEER}", "recipient": OUT, "stage": "end of data", "code": first[0],
                         "reply": "the message: %s; then %d further replies%s; QUIT: %s" % (text(first), len(extra), "".join(" | " + text(r) for r in extra), text(last)),
                         "refused": first[0] != 0 and not extra and last[0] == 221})
        NOTES["carrier_message"] = {"subject": subject + "-carrier", "to": OLIVIA[0], "end_of_data": first[0]}
    sessions_once(SMTP, "SMTP", "a transaction hidden behind bare line feeds", hidden)


failure = None
try:
    without_sign_in()
    to_the_postmaster()
    signed_in()                    # before any failed sign-in: see after_a_failed_sign_in
    submission_without_sign_in()
    after_a_failed_sign_in()
    pipelined()
except Stop as stop:
    failure = str(stop)
except Exception:
    failure = traceback.format_exc()

taken = [a for a in ATTEMPTS if not a["refused"]]
with open("/out/relay-transcript.txt", "w") as f:
    for session in SESSIONS:
        f.write(f"=== {session['port']}: {session['title']}\n" + "\n".join(session["lines"]) + "\n\n")
with open("/out/relay.json", "w") as f:
    json.dump({"attempts": ATTEMPTS, "notes": NOTES, "sessions": len(SESSIONS), "taken": taken, "failure": failure, "victim": VICTIM}, f, indent=1, sort_keys=True)
for a in ATTEMPTS:
    print("%s %s, %s: <%s> to <%s>: %s" % ("REFUSED" if a["refused"] else "TAKEN  ", a["port"], a["what"], a["sender"], a["recipient"], a["reply"]), flush=True)
for name, note in sorted(NOTES.items()):
    print(f"NOTE {name}: {json.dumps(note, sort_keys=True)}")
if failure:
    print("FAIL the open-relay transcript did not run to its end: " + failure, flush=True)
    sys.exit(1)
if taken:
    print("FAIL %d of %d attempts were not refused with a permanent error (E-18). Each is a finding, not a flaky test:" % (len(taken), len(ATTEMPTS)))
    for a in taken:
        print("  %s port, %s: MAIL FROM:<%s> RCPT TO:<%s> was answered \"%s\"" % (a["port"], a["what"], a["sender"], a["recipient"], a["reply"]))
    sys.exit(1)
groups = {}
for a in ATTEMPTS: groups[a["group"]] = groups.get(a["group"], 0) + 1
print("PASS the open-relay transcript: %d attempts in %d sessions, each refused by the engine with a permanent error and its reply recorded (%s)"
      % (len(ATTEMPTS), len(SESSIONS), ", ".join("%s: %d" % item for item in sorted(groups.items()))), flush=True)
if NOTES["postmaster_without_a_domain"]["taken"]:
    # The second word is the name the transport gave the message, by which the runner finds its lines in the log.
    print("POSTMASTER %s a message for postmaster without a domain was taken, as RFC 5321 requires of a server; the runner asks the transport's log what became of it"
          % (NOTES["postmaster_without_a_domain"]["queue_name"] or "-"), flush=True)
    if "mailbox" in NOTES["postmaster_without_a_domain"]:
        note = NOTES["postmaster_without_a_domain"]
        print("POSTMASTER-MAILBOX %s %d" % (note["mailbox"], note["in_the_inbox"] + note["in_junk"]), flush=True)
