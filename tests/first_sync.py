"""Old mail of an Inbox whose first synchronization takes several passes. Run by tests/first-sync.sh.

Synthetic data only. The rule stars every message here, and mail from pest@blocked.test is blocked. Both may touch only what
arrives after the first synchronization began."""
import imaplib
import sys
from uuid import uuid4

from mail import account_status, api, greenmail, load_state, other_actor, save_state, server_tls, wait

LOGIN = "first-sync@example.test"
WHO = dict(who=other_actor)
# More than one pass takes.
OLD = 5040

def login():
    connection = imaplib.IMAP4_SSL("mail", 3993, ssl_context=server_tls())
    connection.login(LOGIN, "synthetic")
    return connection

def raw(subject, blocked):
    sender = "pest@blocked.test" if blocked else "bob@example.test"
    return (f"From: {sender}\r\nTo: {LOGIN}\r\nSubject: {subject}\r\nMessage-ID: <{uuid4()}@example.test>\r\n"
            f"Date: Tue, 15 Dec 2026 10:00:00 +0000\r\n\r\nText\r\n").encode()

def append(messages):
    connection = login()
    for message in messages:
        status, answer = connection.append("INBOX", None, None, message)
        assert status == "OK", answer
    connection.logout()

def prepare():
    """The mailbox is connected at once, so the first synchronization begins here. Its rule is there before that ends."""
    greenmail("POST", "/api/user", dict(email=LOGIN, login=LOGIN, password="synthetic"))
    append(raw(f"First sync {n}", n % 10 == 1) for n in range(1, OLD + 1))
    account = api("POST", "/accounts", dict(displayName="First", email=LOGIN, provider="fixture", username=LOGIN, password="synthetic"), expected=201, **WHO)["id"]
    rule = dict(id=str(uuid4()), name="Star", conditions=[dict(field="subject", op="contains", value="First sync")], actions=dict(star=True))
    api("PUT", "/rules", dict(rules=[rule]), params={"account": account}, headers={"If-Match": '"0"'}, **WHO)
    save_state(first=account, first_round=0)

def arrive():
    """Mail that arrives while the first synchronization goes on."""
    round = load_state()["first_round"] + 1
    append([raw(f"First sync arrived {round}", False), raw(f"First sync blocked {round}", True)])
    save_state(first_round=round)

def subjects(connection, folder, search):
    status, _ = connection.select(folder, readonly=True)
    if status != "OK":
        return []
    found = connection.search(None, search)[1][0].split()
    if not found:
        return []
    return sorted(part[1].decode().strip().removeprefix("Subject: ")
                  for part in connection.fetch(b",".join(found), "(BODY.PEEK[HEADER.FIELDS (SUBJECT)])")[1] if isinstance(part, tuple))

def check():
    """The mail that arrived has its star or is in Junk, and no old message was touched."""
    round = load_state()["first_round"]
    connection = login()
    try:
        wait(lambda: subjects(connection, "INBOX", "FLAGGED") and len(subjects(connection, "Junk", "ALL")) >= round, "the rule and the blocked sender on mail that arrived", 180)
        starred, junk = subjects(connection, "INBOX", "FLAGGED"), subjects(connection, "Junk", "ALL")
        assert starred == [f"First sync arrived {round}"], (len(starred), starred[:5])
        assert junk == [f"First sync blocked {n}" for n in range(1, round + 1)], (len(junk), junk[:5])
        connection.select("INBOX")
        assert len(connection.search(None, "ALL")[1][0].split()) == OLD + round
        # Without the star again: a rule that ran on it a second time would show.
        connection.store(connection.search(None, "FLAGGED")[1][0].split()[0], "-FLAGS", "(\\Flagged)")
    finally:
        connection.logout()
    assert account_status(load_state()["first"], **WHO)["status"] != "error"

def remove():
    account = load_state()["first"]
    api("DELETE", "/accounts", params={"id": account}, headers={"If-Match": f'"{account_status(account, **WHO)["revision"]}"'}, expected=(200, 204), **WHO)

if __name__ == "__main__":
    dict(prepare=prepare, arrive=arrive, check=check, remove=remove)[sys.argv[1]]()
