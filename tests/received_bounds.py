"""Messages whose values the database or the cleaner can not take, and large messages (tests/received-bounds.sh)."""
import base64
import concurrent.futures
import http.client
import random
import ssl
import sys
import time
from email.utils import formatdate
from urllib.parse import urlencode, urlsplit

from mail import (LOAD_ACTORS, alice_actor, api, account_status, base, dovecot_login, folder, gateway_of, health_answers, imap_login, load_state,  # noqa: F401
                  policy, ready, save_state, root, settled, token, wait, write)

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
    # GreenMail leaves out a space in its answer with a part of a message.
    line = base64.b64encode(random.Random(4).randbytes(57)).decode() + "\r\n"
    append([header("Received in parts", "Message-ID: <parts@example.test>") + "\r\nBegin\r\n" + line * 80_000 + "End\r\n"])
    settled(account)
    parts = next(m["id"] for m in listed(account) if m["subject"] == "Received in parts")
    text = api("GET", "/message", params={"id": parts})["body"]["text"]
    assert text.startswith("Begin"), text[:100]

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

def patiently(started, again, *request, **options):
    """A request that finds no room is refused after a while, and a client asks again. How long the others take depends on the
    machine."""
    while True:
        answer = api(*request, expected={200, 503}, **options)
        if "code" not in answer:
            return answer
        assert answer["code"] == "MAIL_UNAVAILABLE" and time.time() < started + 480, answer
        again.append(request[1])
        time.sleep(1)

def read(times):
    wait(ready, "Mail")
    ids = load_state()["large_read"]
    again = []
    def message(n):
        return patiently(started, again, "GET", "/message", params={"id": ids[n % 2]})["body"]["text"].strip() == "Large"
    def part(n):
        answer = patiently(started, again, "GET", "/attachment", params={"message": ids[n % 2], "index": 0, "offset": 2 * 1024 * 1024 * n})
        return len(base64.b64decode(answer["data"])) == 2 * 1024 * 1024
    started = time.time()
    with concurrent.futures.ThreadPoolExecutor(times) as pool:
        assert all(pool.map(lambda n: (message if n % 2 == 0 else part)(n // 2), range(times)))
    print(f"MEASURED {times} readers at once: {time.time() - started:.1f} s, {len(again)} requests refused for want of room and asked again")

def read_one():
    read(1)

def read_many():
    read(8)

MEMBERS = LOAD_ACTORS[:10]

def unread(path, params, who):
    """Ask, and take nothing of the answer."""
    tls = ssl.create_default_context(cafile=root / "ca.crt")
    tls.load_cert_chain(root / "tls.crt", root / "tls.key")
    host = urlsplit(base)
    connection = http.client.HTTPSConnection(host.hostname, host.port, context=tls, timeout=120)
    connection.request("GET", f"{host.path}{path}?{urlencode(params)}", headers={"Authorization": "Bearer " + token("org-first", who, gateway_of(path))})
    return connection

def members():
    write("policy-org-first-members", policy("org-first", [alice_actor, *MEMBERS]))

def mixed_prepare():
    """Ten members share both mailboxes. One has 110 messages with very many recipients. Each member has a draft."""
    account, letters = load_state()["account"], random.Random(5)
    many = lambda: ", ".join(f"{letters.randbytes(24).hex()}@{letters.randbytes(8).hex()}.example.test" for _ in range(900))
    # Newer than every other message, so that they are the first in the list.
    append([header(f"Received many {n}", f"Message-ID: <many{n}@example.test>", f"Cc: {many()}").replace("Tue, 15 Dec 2026 10:00:00 +0000", formatdate())
            + "\r\nMany\r\n" for n in range(110)])
    settled(account)
    settled(account)
    first = api("GET", "/messages", params={"folder": folder(account, role="inbox")["id"], "limit": 100})["items"]
    assert all(m["subject"].startswith("Received many") and len(m["recipients"]["cc"]) > 300 for m in first), [(m["subject"], len(m["recipients"]["cc"])) for m in first]
    large = next(a["id"] for a in api("GET", "/accounts")["items"] if a["email"] == "load00@example.test")
    for shared, level in ((account, "full"), (large, "read")):
        api("PUT", "/accounts/access", dict(shared=level), params={"account": shared})
    attachments = {}
    for who in MEMBERS:
        draft = api("POST", "/drafts", dict(account=account, fields=dict(to=[], subject="Mixed", html="<p>x</p>")), who=who, expected=201)["id"]
        attachments[who] = [api("POST", "/draft/attachments", dict(name=f"{n}.bin", contentType="application/octet-stream", size=10 * 1024 * 1024),
                                params={"draft": draft}, who=who)["id"] for n in range(2)]
    save_state(mixed=attachments)

def mixed():
    """Everything that takes much memory at once: the eight messages of the largest size that the phase 'largest' of mail.py
    queued leave while ten members upload attachments, list messages with very many recipients and read messages of almost
    50 MiB, and some of them don't take their answers."""
    wait(ready, "Mail")
    state, again, small = load_state(), [], []
    inbox = folder(state["account"], role="inbox")["id"]
    chunk = random.Random(9).randbytes(2 * 1024 * 1024)
    listing = {"folder": inbox, "limit": 100}
    def upload(who, n):
        for offset in range(0, 10 * 1024 * 1024, len(chunk)):
            patiently(started, again, "PUT", "/draft/attachment", dict(data=base64.b64encode(chunk).decode()), who=who,
                      params={"id": state["mixed"][who][n], "offset": offset})
    def lists(who, n):
        for _ in range(4):
            page = patiently(started, again, "GET", "/messages", params=listing, who=who)["items"]
            assert len(page) == 100 and sum(len(m["recipients"]["cc"]) for m in page) > 30_000, (len(page), sum(len(m["recipients"]["cc"]) for m in page))
    def large(who, n):
        if n:
            data = patiently(started, again, "GET", "/attachment", params={"message": state["large_read"][1], "index": 0, "offset": 0}, who=who)["data"]
            assert len(base64.b64decode(data)) == 2 * 1024 * 1024
        else:
            assert patiently(started, again, "GET", "/message", params={"id": state["large_read"][0]}, who=who)["body"]["text"].strip() == "Large"
    time.sleep(max(0, state["large_due"] + 1 - time.time()))
    started = time.time()
    stalled = [unread("/messages", listing, who) for who in MEMBERS[:3] for _ in range(2)]
    with concurrent.futures.ThreadPoolExecutor(len(MEMBERS) * 6) as pool:
        work = [pool.submit(kind, who, n) for n in range(2) for who in MEMBERS for kind in (upload, lists, large)]
        while not all(w.done() for w in work):
            # What is small is answered meanwhile, never refused.
            asked = time.time()
            api("GET", "/messages", params={"folder": inbox, "limit": 1, "q": "Ordinary"}, repeat=5)
            small.append(time.time() - asked)
            time.sleep(0.2)
        for w in work:
            w.result()
    for connection in stalled:
        connection.close()
    print(f"MEASURED ten members' uploads, long lists and large messages while eight of the largest messages are sent: {time.time() - started:.1f} s, "
          f"{len(again)} requests refused for want of room and asked again, a small request took {sorted(small)[len(small) // 2]:.2f} s in the middle, {max(small):.2f} s at most")

{f.__name__: f for f in (values, costly, large, read_one, read_many, members, mixed_prepare, mixed)}[sys.argv[1]]()
