"""The smoke cases of the Engine A harness: they show that the harness works from end to end with the revision it was
given. They are not the transcript suites of PRD 0093 (E-9 to E-23), which plug into the same harness.

Run inside a client container on the test network, with the TARGET_* variables of target.env, the peer's directory
at /peer and the harness directory at /harness. Writes /out/smoke.json and prints one PASS or FAIL line per case.
usage: python -I smoke.py [CASE ...]
"""
import json, os, re, socket, struct, sys, time, traceback
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))   # python -I leaves the script's directory out
import dkim
from client import *

RESOLVER = os.environ["TARGET_RESOLVER"]
FORGED = "forged.test"   # tool.py publishes it: no host may send for it, and its policy is to reject
UNREACHABLE = "unreachable.test"   # tool.py makes the test resolver fail every query for it
# The mailboxes the cases use: the first two organizations of the accounts file of the settings fixture that was
# rendered, the first mailbox of each, and the second where there is one.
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
def peer_sends(recipients, subject, sender=f"sender@{PEER}", wait=60, **more):
    """Asks the synthetic peer to deliver one message in one SMTP session, and returns what it saw. The peer signs
    mail of its own domain; mail in another domain's name leaves it unsigned. headers=[...] are header fields the
    sender writes itself, and from_address=... a From address other than the envelope sender."""
    global _requests
    _requests += 1
    name = f"{TAG}-{os.urandom(4).hex()}-{_requests}.json"   # never the name of an earlier run's request
    with open(f"/peer/outbox/{name}.tmp", "w") as f:
        json.dump({"sender": sender, "recipients": recipients, "subject": subject, **more}, f)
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

def held(user, subject, folder):
    """(the flags, the X-Spam header field) of the one copy of a subject in a folder, or None."""
    c = Imap(user)
    try:
        if c.cmd(f'EXAMINE "{folder}"')[0] != "OK": return None
        found = [l.split()[2:] for l in c.cmd(f'UID SEARCH SUBJECT "{subject}"')[1] if l.startswith("* SEARCH")]
        if not found or len(found[0]) != 1: return None
        text = "\n".join(c.cmd(f"UID FETCH {found[0][0]} (FLAGS BODY.PEEK[HEADER.FIELDS (X-SPAM)])")[1])
        flags = re.search(r"FLAGS \(([^)]*)\)", text)
        header = re.search(r"^X-Spam:[ \t]*(.*?)[ \t\r]*$", text, re.M | re.I)
        return (flags.group(1).split() if flags else []), (header.group(1) if header else None)
    finally:
        c.close()

def spam_headers(user, subject, folder):
    """Every X-Spam header field of the one copy of a subject in a folder, as the store holds it."""
    c = Imap(user)
    try:
        c.cmd(f'EXAMINE "{folder}"')
        found = [l.split()[2:] for l in c.cmd(f'UID SEARCH SUBJECT "{subject}"')[1] if l.startswith("* SEARCH")]
        text = "\n".join(c.cmd(f"UID FETCH {found[0][0]} (BODY.PEEK[HEADER])")[1])
        return [value.strip() for value in re.findall(r"^X-Spam[ \t]*:(.*)$", text, re.M | re.I)]
    finally:
        c.close()

def note_subject(name, subject):
    """Leaves a subject for the runner, which asks the filter's log what the filter decided for that message."""
    with open(f"/out/subject-{name}.txt", "w") as f: f.write(subject + "\n")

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
    name it does not know, and the test resolver refuses every name outside its synthetic zones. (On K3s the client's
    pod has no resolver but the test resolver.)"""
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
    if embedded == RESOLVER:
        # A pod of the K3s leg: its only resolver is the test resolver, which the next lines ask.
        out["network_resolver"] = {"address": embedded, "is": "the test resolver"}
    else:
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


@case("forged-mail-is-filed-as-junk")
def forged():
    """Mail in the name of a synthetic domain that publishes "nobody sends for us" (SPF) and a reject policy (DMARC),
    sent unsigned by a host that domain does not name, is accepted and filed in the recipient's Junk folder with the
    filter's header and Mail's spam keyword, not in the inbox. The runner reads the cause from the filter's log."""
    subject = f"smoke-forged-{TAG}"
    sent = peer_sends([OLIVIA[0]], subject, sender=f"billing@{FORGED}")
    expect(sent["stage"] == "end-of-data" and sent["code"] == 250 and not sent.get("signed"), f"the forged message was not taken for filing: {sent}")
    expect(copies(OLIVIA, subject, folder="Junk") == 1, "the forged message is not in Junk exactly once")
    expect(copies(OLIVIA, subject, wait=0) == 0, "the forged message is in the inbox")
    flags, header = held(OLIVIA, subject, "Junk")
    expect(header == "Yes", f"the filed message does not carry the filter's header: {header!r}")
    expect("$fp_spam" in flags, f"the filed message does not carry Mail's spam keyword: {flags}")
    note_subject("forged", subject)
    return {"accepted": sent["code"], "folder": "Junk", "flags": flags, "x_spam": header, "subject": subject}


@case("mail-of-a-domain-whose-lookups-fail-is-filed-as-junk")
def unreachable():
    """Mail in the name of a synthetic domain whose name servers do not answer (the test resolver fails every query
    for it), so that neither SPF nor DMARC can be decided, is not delivered as if nothing spoke against it: it is
    accepted and filed in Junk with the filter's header and the spam keyword. The runner reads the cause from the
    filter's log, and that the resolver did answer "server failure"."""
    subject = f"smoke-unreachable-{TAG}"
    sent = peer_sends([NOAH[0]], subject, sender=f"billing@{UNREACHABLE}")
    expect(sent["stage"] == "end-of-data" and sent["code"] == 250 and not sent.get("signed"), f"the message was not taken for filing: {sent}")
    expect(copies(NOAH, subject, folder="Junk") == 1, "mail of a domain whose lookups fail is not in Junk exactly once")
    expect(copies(NOAH, subject, wait=0) == 0, "mail of a domain whose lookups fail is in the inbox")
    flags, header = held(NOAH, subject, "Junk")
    expect(header == "Yes" and "$fp_spam" in flags, f"the filed message carries {header!r} and {flags}")
    note_subject("unreachable", subject)
    return {"accepted": sent["code"], "folder": "Junk", "flags": flags, "x_spam": header, "subject": subject}


@case("signed-peer-mail-reaches-the-inbox")
def signed():
    """Mail the peer signs for its own domain, from the address its SPF record names, under its own reject policy,
    is delivered to the inbox without the filter's header or the spam keyword. The runner reads the filter's log."""
    subject = f"smoke-signed-{TAG}"
    sent = peer_sends([NOAH[0]], subject)
    expect(sent["stage"] == "end-of-data" and sent["code"] == 250 and sent.get("signed") is True, f"the signed message was not accepted: {sent}")
    expect(copies(NOAH, subject) == 1, "the signed message is not in the inbox exactly once")
    expect(copies(NOAH, subject, folder="Junk", wait=0) == 0, "the signed message is in Junk")
    flags, header = held(NOAH, subject, "INBOX")
    expect(header is None and "$fp_spam" not in flags, f"a correctly signed message was marked: {header!r} {flags}")
    c = Imap(NOAH); c.cmd('EXAMINE "INBOX"')
    found = [l.split()[2:] for l in c.cmd(f'UID SEARCH SUBJECT "{subject}"')[1] if l.startswith("* SEARCH")]
    raw = "\n".join(c.cmd(f"UID FETCH {found[0][0]} (BODY.PEEK[HEADER.FIELDS (DKIM-SIGNATURE)])")[1]); c.close()
    expect(f"d={PEER}" in raw, "the delivered message does not carry the peer's signature")
    note_subject("signed", subject)
    return {"accepted": sent["code"], "folder": "INBOX", "flags": flags, "x_spam": header, "subject": subject}


@case("a-senders-own-spam-header-decides-nothing")
def own_header():
    """The header the filter marks spam with means something only when the filter wrote it. Correctly signed mail
    whose sender wrote "X-Spam: Yes" itself, in several spellings, reaches the inbox without that header and without
    the spam keyword. Forged mail whose sender wrote "X-Spam: No" is filed in Junk with the filter's one "Yes"."""
    subject = f"smoke-own-yes-{TAG}"
    sent = peer_sends([NOAH[0]], subject, headers=["X-Spam: Yes", "x-spam: yes", "X-SPAM : Yes", "X-Spam:", " Yes"])
    expect(sent["stage"] == "end-of-data" and sent["code"] == 250 and sent.get("signed") is True, f"the signed message was not accepted: {sent}")
    expect(copies(NOAH, subject) == 1, "signed mail with the sender's own spam header is not in the inbox exactly once")
    expect(copies(NOAH, subject, folder="Junk", wait=0) == 0, "signed mail was filed in Junk because its sender wrote the spam header")
    flags, _ = held(NOAH, subject, "INBOX")
    clean = spam_headers(NOAH, subject, "INBOX")
    expect(not clean and "$fp_spam" not in flags, f"the sender's own spam header reached the store: {clean} {flags}")
    forged = f"smoke-own-no-{TAG}"
    sent = peer_sends([OLIVIA[0]], forged, sender=f"billing@{FORGED}", headers=["X-Spam: No", "x-spam: no"])
    expect(sent["stage"] == "end-of-data" and sent["code"] == 250 and not sent.get("signed"), f"the forged message was not taken for filing: {sent}")
    expect(copies(OLIVIA, forged, folder="Junk") == 1 and copies(OLIVIA, forged, wait=0) == 0, "forged mail that says it is no spam is not filed in Junk")
    flags, _ = held(OLIVIA, forged, "Junk")
    marked = spam_headers(OLIVIA, forged, "Junk")
    expect(marked == ["Yes"] and "$fp_spam" in flags, f"the filed message carries {marked} and {flags}, not the filter's one header")
    return {"signed_with_own_yes": {"folder": "INBOX", "x_spam": clean}, "forged_with_own_no": {"folder": "Junk", "x_spam": marked, "flags": flags}}


@case("blocked-senders-are-filed-by-each-recipients-lists")
def blocked():
    """For each blocked sender of the settings fixture the peer sends one message to a recipient in each organization
    in one SMTP session. A copy whose recipient has the sender on the server's, the organization's or the own list is
    in Junk once, with the keyword of every level that blocks the sender for that recipient and no other (PRD 0067
    B-8: three levels, two or one); a copy whose recipient's lists do not name the sender is in the inbox, whatever the
    other organization's lists say."""
    out, levels = {}, {"$fp_blocked_server", "$fp_blocked_organization", "$fp_blocked_personal", "$fp_spam"}
    known = {a[0]: a for a in ACCOUNTS}
    with open("/senders.txt") as f:
        lines = [l.split() for l in f if l.strip() and not l.startswith("#")]
    expect(lines, "the settings fixture has no list of blocked senders (senders.txt)")
    for number, (sender, *wanted) in enumerate(lines):
        wanted = dict(w.split("=", 1) for w in wanted)
        subject = f"smoke-blocked-{number}-{TAG}"
        sent = peer_sends(list(wanted), subject, sender=sender)
        expect(sent["stage"] == "end-of-data" and sent["code"] == 250 and set(sent["recipients"].values()) == {250}, f"mail from {sender} was not taken: {sent}")
        for address, keyword in wanted.items():
            folder, other = ("INBOX", "Junk") if keyword == "-" else ("Junk", "INBOX")
            expect(copies(known[address], subject, folder=folder) == 1, f"{address} does not hold the mail of {sender} in {folder}")
            expect(copies(known[address], subject, folder=other, wait=0) == 0, f"{address} holds the mail of {sender} in {other} too")
            flags, header = held(known[address], subject, folder)
            expect(levels & set(flags) == (set(keyword.split(",")) - {"-"}), f"the copy of {address} from {sender} carries {flags}, expected {keyword}")
            out[f"{sender} -> {address}"] = f"{folder} {keyword}"
    return out


@case("without-the-filter-mail-is-deferred")
def filter_down():
    """Run by the runner while the filter is stopped: the transport answers the peer and a signed-in member with a
    temporary error, accepts nothing, delivers nothing and sends nothing. It fails closed."""
    subject, out = f"smoke-nofilter-{TAG}", {}
    sent = peer_sends([OLIVIA[0]], subject + "-in")
    codes = [c for c in [sent.get("code")] + list(sent.get("recipients", {}).values()) if c]
    expect(not (sent["stage"] == "end-of-data" and sent["code"] == 250), f"mail was accepted without the filter: {sent}")
    expect(codes and 400 <= codes[-1] < 500, f"the peer was not answered with a temporary error: {sent}")
    out["inbound"] = {"stage": sent["stage"], "code": codes[-1]}
    own = submit(OLIVIA, OLIVIA[0], f"sender@{PEER}", subject + "-out")
    # The transport answers every command with the temporary error, STARTTLS included, so no sign-in is even possible.
    refusals = [own[k] for k in ("starttls", "mail", "rcpt", "end_of_data") if own.get(k) not in (None, 220, 250)]
    expect(own.get("end_of_data") != 250 and refusals and 400 <= refusals[0] < 500, f"a submission was not deferred without the filter: {own}")
    out["submission"] = own
    time.sleep(3)
    for folder in ("INBOX", "Junk"):
        expect(copies(OLIVIA, subject + "-in", folder=folder, wait=0) == 0, f"mail reached {folder} without the filter")
    try:
        peer_received(subject + "-out", wait=0)
        raise Failed("the peer received mail that the filter never saw")
    except Failed as failure:
        expect("did not receive" in str(failure), str(failure))
    return out


@case("without-the-resolver-mail-is-deferred")
def resolver_down():
    """Run by the runner while the test resolver is stopped, after a case that delivered to the same domain: mail the
    peer signs for its own domain, which is filed nowhere while the resolver answers, is answered with a temporary
    error at the end of the message and reaches neither the inbox nor Junk. The loss of the resolver defers mail;
    it does not file it."""
    subject = f"smoke-noresolver-{TAG}"
    sent = peer_sends([OLIVIA[0]], subject, wait=90)
    expect(sent.get("remembered") is True, f"the peer still got an answer from the resolver, or had no address to use: {sent}")
    expect(not (sent["stage"] == "end-of-data" and sent["code"] == 250), f"mail was accepted while no lookup was answered: {sent}")
    expect(sent["stage"] == "end-of-data" and 400 <= (sent["code"] or 0) < 500, f"the peer was not answered with a temporary error at the end of the message: {sent}")
    time.sleep(3)
    for folder in ("INBOX", "Junk"):
        expect(copies(OLIVIA, subject, folder=folder, wait=0) == 0, f"mail reached {folder} while no lookup was answered")
    return {"stage": sent["stage"], "code": sent["code"], "subject": subject}


# Cases that need the runner to change the harness first are run by name only.
BY_NAME_ONLY = {"without-the-filter-mail-is-deferred", "without-the-resolver-mail-is-deferred"}
names = sys.argv[1:] or [n for n in CASES if n not in BY_NAME_ONLY]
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
# One record for the run: a later call adds its cases to those of the earlier ones.
try:
    with open("/out/smoke.json") as f: results = {**json.load(f), **results}
except (FileNotFoundError, ValueError):
    pass
with open("/out/smoke.json", "w") as f: json.dump(results, f, indent=1, sort_keys=True)
sys.exit(1 if failed else 0)
