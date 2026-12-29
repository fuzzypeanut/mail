"""Messages whose values the database or the cleaner can not take, and large messages (tests/received-bounds.sh)."""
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

def large():
    """Two messages of almost 50 MiB in a mailbox of Dovecot."""
    connection = dovecot_login("load00@example.test")
    line = base64.b64encode(random.Random(3).randbytes(57)).decode() + "\r\n"
    for n in range(2):
        raw = (header(f"Received large {n}", f"Message-ID: <large{n}@example.test>", "MIME-Version: 1.0", "Content-Type: multipart/mixed; boundary=b")
               + "\r\n--b\r\nContent-Type: text/plain\r\n\r\nLarge\r\n--b\r\nContent-Type: application/octet-stream; name=a.bin\r\nContent-Transfer-Encoding: base64\r\n\r\n"
               + line * (LARGE // len(line)) + "--b--\r\n")
        assert connection.append("INBOX", None, None, raw.encode())[0] == "OK"
    connection.logout()
    account = api("POST", "/accounts", dict(displayName="Large", email="load00@example.test", provider="dovecot", username="load00@example.test",
                  password="perf-secret", sentCopy="server"), expected=201)["id"]
    settled(account)
    save_state(large_read=sorted(m["id"] for m in listed(account)))
    assert len(load_state()["large_read"]) == 2

def read(times):
    wait(ready, "Mail")
    ids = load_state()["large_read"]
    again = []
    def ask(path, params):
        # A request that finds no room within 20 seconds is refused, and a client asks again. How long the others take depends
        # on the machine.
        while True:
            answer = api("GET", path, params=params, expected={200, 503})
            if "code" not in answer:
                return answer
            assert answer["code"] == "MAIL_UNAVAILABLE" and time.time() < started + 240, answer
            again.append(path)
    def message(n):
        return ask("/message", {"id": ids[n % 2]})["body"]["text"].strip() == "Large"
    def part(n):
        answer = ask("/attachment", {"message": ids[n % 2], "index": 0, "offset": 2 * 1024 * 1024 * n})
        return len(base64.b64decode(answer["data"])) == 2 * 1024 * 1024
    started = time.time()
    with concurrent.futures.ThreadPoolExecutor(times) as pool:
        assert all(pool.map(lambda n: (message if n % 2 == 0 else part)(n // 2), range(times)))
    print(f"MEASURED {times} readers at once: {time.time() - started:.1f} s, {len(again)} requests refused for want of room and asked again")

def read_one():
    read(1)

def read_many():
    read(8)

def read_while_sending():
    """The eight messages of the largest size that the phase 'largest' of mail.py queued leave while eight readers ask."""
    wait(ready, "Mail")
    time.sleep(max(0, load_state()["large_due"] + 1 - time.time()))
    read(8)

{f.__name__: f for f in (values, costly, large, read_one, read_many, read_while_sending)}[sys.argv[1]]()
