"""Messages whose values the database or the cleaner can not take (tests/received-bounds.sh)."""
import base64
import concurrent.futures
import random
import sys
import time

from mail import (alice_actor, api, account_status, dovecot_login, folder, health_answers, imap_login, load_state, ready, save_state,  # noqa: F401
                  settled, wait)

LARGE = 48 * 1024 * 1024

def header(subject, *more, address="sender@example.test"):
    return "\r\n".join([f"From: Sender <{address}>", "To: alice@example.test", f"Subject: {subject}", "Date: Tue, 15 Dec 2026 10:00:00 +0000", *more]) + "\r\n"

def append(messages):
    connection = imap_login("alice")
    for raw in messages:
        status, answer = connection.append("INBOX", None, None, raw.encode())
        assert status == "OK", answer
    connection.logout()

def listed(account):
    inbox = folder(account, role="inbox")["id"]
    items, cursor = [], None
    while True:
        page = api("GET", "/messages", params={"folder": inbox, "limit": 100, **({"cursor": cursor} if cursor else {})})
        items += page["items"]
        cursor = page["nextCursor"]
        if not cursor:
            return items

def values():
    account = load_state()["account"]
    settled(account)
    before = {m["id"] for m in listed(account)}
    # Characters that no compression makes shorter, each of more than one byte.
    letters = random.Random(7)
    word = lambda n: "".join(chr(letters.randrange(0x4E00, 0x9FA5)) for _ in range(n))
    names = ", ".join(f'"{word(60)}" <{letters.randbytes(24).hex()}@{letters.randbytes(8).hex()}.example.test>' for _ in range(1000))
    text = "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n"
    encoded = lambda value: base64.encodebytes(value.encode()).decode().replace("\n", "\r\n")
    append([
        header("Received first", "Message-ID: <first@example.test>") + "\r\nOrdinary\r\n",
        header("Received identifier", f"Message-ID: <{word(890)}@example.test>") + "\r\nLong identifier\r\n",
        header("Received reference", "Message-ID: <reference@example.test>", f"References: <{word(890)}@example.test>") + "\r\nLong reference\r\n",
        header("Received null", "Message-ID: <null@example.test>") + text + encoded("Before\0after quokka"),
        header("Received recipients", "Message-ID: <recipients@example.test>", f"Cc: {names}") + "\r\nMany recipients\r\n",
        header("Received refused header", "Message-ID: <refused-header@example.test>") + "\r\nHeader wombat\r\n",
        header("Received refused content", "Message-ID: <refused-content@example.test>") + "\r\nRefused content numbat\r\n",
        header("Received last", "Message-ID: <last@example.test>") + "\r\nOrdinary\r\n"])
    settled(account)
    new = wait(lambda: (lambda found: found if len(found) == 8 else None)([m for m in listed(account) if m["id"] not in before]), "all eight messages", 60)
    subjects = sorted(m["subject"] for m in new)
    assert subjects == ["", "Received first", "Received identifier", "Received last", "Received null", "Received recipients",
                        "Received reference", "Received refused content"], subjects
    status = account_status(account)
    assert status["status"] == "connected", status
    by = {m["subject"]: m for m in new}
    for subject, words in {"": "wombat", "Received refused content": "numbat", "Received null": "quokka", "Received identifier": "Long identifier",
                           "Received reference": "Long reference", "Received recipients": "Many recipients"}.items():
        body = api("GET", "/message", params={"id": by[subject]["id"]})["body"]
        assert words in body["text"], (subject, body["text"][:200])
    # Lists hold the first recipients only; reading the message shows the first 500 of each field, as before.
    kept = by["Received recipients"]["recipients"]["cc"]
    assert 50 < len(kept) < 500, len(kept)
    assert len(api("GET", "/message", params={"id": by["Received recipients"]["id"]})["body"]["cc"]) == 500
    found = lambda q: [m["subject"] for m in api("GET", "/messages", params={"view": "all", "q": q})["items"]]
    wait(lambda: found("quokka") == ["Received null"], "the content with a null character in the search", 60)
    # What was set aside is not asked for again and again.
    append([header("Received after", "Message-ID: <after@example.test>") + "\r\nOrdinary\r\n"])
    settled(account)
    wait(lambda: "Received after" in [m["subject"] for m in listed(account)], "a message after all of them", 60)

def costly():
    account = load_state()["account"]
    html = "MIME-Version: 1.0\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>Readable</p>"
    append([header("Received costly", "Message-ID: <costly@example.test>") + html + "<div>\r\n" * 150_000,
            header("Received layout", "Message-ID: <layout@example.test>") + html + "<table><tr><td>" * 10 + "<b>Cell</b>" + "</td></tr></table>" * 10])
    settled(account)
    by = {m["subject"]: m["id"] for m in listed(account)}
    read = lambda subject: api("GET", "/message", params={"id": by[subject]})["body"]
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        started = time.time()
        answers = [pool.submit(read, "Received costly") for _ in range(4)]
        slowest = 0
        while not all(a.done() for a in answers):
            _, took = health_answers()
            slowest = max(slowest, took)
        assert slowest < 1, slowest
        for answer in answers:
            body = answer.result()
            assert body["html"] is None and "Readable" in body["text"] and "<div>" not in body["text"], body["text"][:200]
        print(f"MEASURED four costly messages at once: {time.time() - started:.1f} s, the slowest answer to another request {slowest:.2f} s")
    assert "<b>Cell</b>" in read("Received layout")["html"]

{f.__name__: f for f in (values, costly)}[sys.argv[1]]()
