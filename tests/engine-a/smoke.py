"""The smoke cases of the Engine A harness: they show that the harness works from end to end with the revision it was
given. They are not the transcript suites of PRD 0093 (E-9 to E-23), which plug into the same harness.

Run inside a client container on the test network, with the TARGET_* variables of target.env, the peer's directory
at /peer and the harness directory at /harness. Writes /out/smoke.json and prints one PASS or FAIL line per case.
usage: python -I smoke.py [CASE ...]
"""
import json, os, socket, struct, sys, time, traceback
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))   # python -I leaves the script's directory out
import dkim
from client import *

RESOLVER = os.environ["TARGET_RESOLVER"]
# The mailboxes the cases use: the first two organizations of the accounts file (the fixture's, or the one given for
# another revision), the first mailbox of each, and the second where there is one.
ACCOUNTS = list(accounts(os.environ.get("ENGINE_A_ACCOUNTS", "/accounts.txt")).values())
ORGANIZATIONS = list(dict.fromkeys(a[2] for a in ACCOUNTS))
if len(ORGANIZATIONS) < 2: sys.exit("the smoke cases need a mailbox with a credential in each of two organizations")
def member(organization, number):
    members = [a for a in ACCOUNTS if a[2] == organization]
    return members[min(number, len(members) - 1)]
OLIVIA, LIAM = member(ORGANIZATIONS[0], 0), member(ORGANIZATIONS[0], 1)
NOAH, AVA = member(ORGANIZATIONS[1], 0), member(ORGANIZATIONS[1], 1)
CASES = {}
def case(name):
    def register(fn):
        CASES[name] = fn
        return fn
    return register

class Failed(Exception):
    pass

def expect(condition, what):
    if not condition:
        raise Failed(what)

_requests = 0
def peer_sends(recipients, subject, sender=f"sender@{PEER}", wait=60):
    """Asks the synthetic peer to deliver one message in one SMTP session, and returns what it saw."""
    global _requests
    _requests += 1
    name = f"{TAG}-{os.urandom(4).hex()}-{_requests}.json"   # never the name of an earlier run's request
    with open(f"/peer/outbox/{name}.tmp", "w") as f:
        json.dump({"sender": sender, "recipients": recipients, "subject": subject}, f)
    os.rename(f"/peer/outbox/{name}.tmp", f"/peer/outbox/{name}")
    end = time.time() + wait
    while time.time() < end:
        try:
            with open(f"/peer/sent/{name}") as f: return json.load(f)
        except (FileNotFoundError, ValueError):
            time.sleep(0.1)
    raise Failed("the peer did not report on " + subject)

def peer_received(subject, wait=60):
    """(what the peer recorded for a message with that subject, the message itself), waiting up to wait seconds."""
    end = time.time() + wait
    while True:
        for name in sorted(os.listdir("/peer/received")):
            if name.endswith(".json"):
                try:
                    with open("/peer/received/" + name) as f: entry = json.load(f)
                except ValueError:
                    continue
                if entry["subject"] == subject:
                    with open("/peer/received/" + name[:-5] + ".eml", "rb") as f: return entry, f.read()
        if time.time() >= end: raise Failed("the peer did not receive " + subject)
        time.sleep(0.2)

def body_of(user, subject):
    c = Imap(user)
    version = c.s.version()
    c.cmd('EXAMINE "INBOX"')
    found = [l.split()[2:] for l in c.cmd(f'UID SEARCH SUBJECT "{subject}"')[1] if l.startswith("* SEARCH")]
    text = "\n".join(c.cmd(f"UID FETCH {found[0][0]} (BODY.PEEK[TEXT])")[1]) if found and found[0] else ""
    c.close()
    return version, text

def submit(user, sender, rcpt, subject):
    """A signed-in submission. Returns the reply code of each stage."""
    c = Smtp(SUBMISSION); out = {}
    try:
        c.hello("client.test"); out["starttls"] = c.starttls()[0]; c.cmd("EHLO client.test")
        out["tls"] = c.s.version() if out["starttls"] == 220 else None
        out["sign_in"] = c.auth_plain(user[0], user[1])[0]
        out["mail"] = c.cmd(f"MAIL FROM:<{sender}>")[0]
        out["rcpt"] = c.cmd(f"RCPT TO:<{rcpt}>")[0]
        if out["rcpt"] == 250 and c.cmd("DATA")[0] == 354:
            c.raw(message(sender, rcpt, subject)); out["end_of_data"] = c.reply()[0]
        return out
    finally:
        c.close()


@case("receive-in-each-organization")
def receive():
    """The peer delivers to a mailbox in each organization, and each message is readable over IMAP with TLS by its
    recipient and by nobody of the other organization. An address that does not exist is refused in the session."""
    out = {}
    for user, other in ((OLIVIA, NOAH), (NOAH, OLIVIA)):
        subject = f"smoke-receive-{user[2]}-{TAG}"
        sent = peer_sends([user[0]], subject)
        expect(sent["stage"] == "end-of-data" and sent["code"] == 250, f"the engine did not accept mail for {user[0]}: {sent}")
        expect(sent.get("tls") in ("TLSv1.2", "TLSv1.3"), f"the peer's session was not encrypted: {sent}")
        expect(copies(user, subject) == 1, f"{user[0]} does not hold exactly one copy")
        version, text = body_of(user, subject)
        expect(version in ("TLSv1.2", "TLSv1.3") and "synthetic body" in text, f"{user[0]} cannot read the message over IMAP with TLS")
        expect(copies(other, subject, wait=0) == 0, f"{other[0]} holds mail for {user[0]}")
        out[user[0]] = {"accepted": sent["code"], "smtp_tls": sent["tls"], "imap_tls": version, "copies": 1, "mx": sent["mx"]}
    unknown = peer_sends([f"nobody@{OLIVIA[0].split('@')[1]}"], f"smoke-unknown-{TAG}")
    code = list(unknown["recipients"].values())[0]
    expect(unknown["stage"] == "rcpt" and 500 <= code < 600, f"an address that does not exist was not refused in the session: {unknown}")
    out["unknown_recipient"] = code
    return out


@case("one-session-both-organizations")
def both():
    """The peer sends one message to a recipient in each organization in one SMTP session; each holds one copy."""
    subject = f"smoke-both-{TAG}"
    sent = peer_sends([LIAM[0], AVA[0]], subject)
    expect(sent["code"] == 250 and set(sent["recipients"].values()) == {250}, f"not accepted for both: {sent}")
    expect(copies(LIAM, subject) == 1 and copies(AVA, subject) == 1, "not one copy for each recipient")
    return {"recipients": sent["recipients"]}


@case("reply-reaches-the-peer-signed")
def reply():
    """A signed-in member submits a reply over TLS. The peer receives it over TLS with a DKIM signature of the member's
    domain, which the peer verifies with the key the test resolver gives. A changed copy does not verify."""
    subject = f"smoke-reply-{TAG}"
    sent = submit(OLIVIA, OLIVIA[0], f"sender@{PEER}", subject)
    expect(sent.get("end_of_data") == 250, f"the reply was not accepted: {sent}")
    entry, raw = peer_received(subject)
    expect(entry["sender"] == OLIVIA[0] and entry["recipients"] == [f"sender@{PEER}"], f"the wrong envelope: {entry}")
    expect(entry["tls"] in ("TLSv1.2", "TLSv1.3"), "the engine did not encrypt the session to the peer")
    expect(entry["dkim"]["result"] == "pass" and entry["dkim"]["domain"] == OLIVIA[0].split("@")[1], f"the signature did not verify: {entry['dkim']}")
    changed = dkim.verify(raw.replace(b"synthetic body", b"another body"), RESOLVER)
    expect(changed["result"] == "fail", "a changed message still verifies, so the verifier shows nothing")
    stripped = dkim.verify(b"\r\n".join(l for l in raw.split(b"\r\n") if not l.lower().startswith(b"dkim-signature") and not l.startswith((b" ", b"\t"))), RESOLVER)
    expect(stripped["result"] != "pass", "a message without its signature verifies")
    return {"submission": sent, "peer": {"tls": entry["tls"], "dkim": entry["dkim"]}, "changed_copy": changed["result"]}


@case("an-outsider-cannot-relay")
def relay():
    """Without a sign-in nothing is accepted for another domain, on either port, whatever the sender claims; no sign-in
    is offered or taken without TLS; a wrong credential opens nothing; a member cannot send as another member."""
    outside, out = f"victim@{OUTSIDE}", {}
    def attempt(where, sender, tls=False, sign_in=None):
        c = Smtp(where)
        try:
            c.hello()
            if tls:
                c.starttls(); c.cmd(f"EHLO {PEER}")
            if sign_in: c.auth_plain(*sign_in)
            mail = c.cmd(f"MAIL FROM:<{sender}>")[0]
            return mail if mail != 250 else c.cmd(f"RCPT TO:<{outside}>")[0]
        finally:
            c.close()
    out["smtp_peer_sender"] = attempt(SMTP, f"sender@{PEER}")
    out["smtp_null_sender"] = attempt(SMTP, "")
    out["smtp_forged_member_sender"] = attempt(SMTP, OLIVIA[0])
    out["smtp_after_tls"] = attempt(SMTP, f"sender@{PEER}", tls=True)
    out["submission_without_tls"] = attempt(SUBMISSION, OLIVIA[0])
    out["submission_tls_no_sign_in"] = attempt(SUBMISSION, OLIVIA[0], tls=True)
    out["submission_wrong_credential"] = attempt(SUBMISSION, OLIVIA[0], tls=True, sign_in=(OLIVIA[0], "not-the-credential"))
    for name, code in out.items():
        expect(500 <= code < 600, f"{name} was answered {code}, not refused")
    c = Smtp(SMTP); offered = keywords(c.hello()); c.close()
    expect("AUTH" not in offered, "the SMTP port offers a sign-in")
    c = Smtp(SUBMISSION); offered = keywords(c.hello()); plain = c.auth_plain(OLIVIA[0], OLIVIA[1])[0]; c.close()
    expect("AUTH" not in offered and plain >= 500, "the submission port offers or takes a sign-in without TLS")
    out["sign_in_without_tls"] = plain
    other = submit(OLIVIA, NOAH[0], f"sender@{PEER}", f"smoke-other-sender-{TAG}")
    expect(other["sign_in"] == 235 and "end_of_data" not in other and 500 <= other["rcpt"] < 600, f"a member sent as another member: {other}")
    out["another_members_address"] = other["rcpt"]
    return out


@case("nothing-leaves-the-network")
def nothing_leaves():
    """From inside the test network: an address outside it cannot be reached, the network's own resolver forwards no
    name it does not know, and the test resolver refuses every name outside its synthetic zones."""
    out = {}
    s = socket.socket(); s.settimeout(5)
    try:
        s.connect(("198.51.100.7", 25))   # an address reserved for documentation, outside the test network
        out["outside_address"] = "connected"
    except OSError as failure:
        out["outside_address"] = type(failure).__name__
    finally:
        s.close()
    expect(out["outside_address"] != "connected", "an address outside the test network was reached")
    # Docker's resolver inside the container. A name it forwarded to a resolver outside would come back as
    # "no such name" (3); it answers "server failure" (2) for what it will not forward.
    with open("/etc/resolv.conf") as f:
        embedded = [l.split()[1] for l in f if l.startswith("nameserver")][0]
    rcode, values = dkim.lookup("leak-probe.invalid", "A", embedded)
    out["network_resolver"] = {"address": embedded, "rcode": rcode, "answers": len(values)}
    expect(rcode == 2 and not values, f"the network's resolver answered for a name outside the network: {out['network_resolver']}")
    rcode, values = dkim.lookup("leak-probe.invalid", "A", RESOLVER)
    out["test_resolver_outside_name"] = rcode
    expect(rcode == 5 and not values, "the test resolver did not refuse a name outside its zones")
    rcode, values = dkim.lookup(f"missing.{PEER}", "A", RESOLVER)
    out["test_resolver_missing_name"] = rcode
    expect(rcode == 3, "the test resolver did not answer 'no such name' inside a zone")
    return out


names = sys.argv[1:] or list(CASES)
unknown = [n for n in names if n not in CASES]
if unknown: sys.exit("unknown case: " + ", ".join(unknown) + "\nknown: " + ", ".join(CASES))
results, failed = {}, 0
for name in names:
    start = time.time()
    try:
        results[name] = {"result": "pass", "observed": CASES[name]()}
    except Failed as failure:
        results[name] = {"result": "fail", "reason": str(failure)}
    except Exception:
        results[name] = {"result": "error", "reason": traceback.format_exc()}
    results[name]["seconds"] = round(time.time() - start, 1)
    failed += results[name]["result"] != "pass"
    print(f"{'PASS' if results[name]['result'] == 'pass' else 'FAIL'} {name} ({results[name]['seconds']} s): "
          f"{' '.join(CASES[name].__doc__.split()) if results[name]['result'] == 'pass' else results[name]['reason']}", flush=True)
with open("/out/smoke.json", "w") as f: json.dump(results, f, indent=1, sort_keys=True)
sys.exit(1 if failed else 0)
