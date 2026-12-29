"""Messages whose values the database or the cleaner can not take, and large messages (tests/received-bounds.sh)."""
import base64
import concurrent.futures
import http.client
import json
import random
import ssl
import sys
import time
from email.utils import formatdate
from urllib.parse import urlencode, urlsplit
from uuid import uuid4

from mail import (BLOCKED, LOAD_ACTORS, alice_actor, api, account_status, base, dovecot_login, folder, gateway_of, health_answers, imap_login, load_state,  # noqa: F401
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

def long_headers():
    """Three messages whose headers are over the limits, each larger than Mail could hold when it is taken apart."""
    line = lambda text, size: text * (size // len(text))
    return {
        "Received long authors": "\r\n".join(["Subject: Received long authors", "Date: Tue, 15 Dec 2026 10:00:00 +0000", "To: alice@example.test",
                                              "From: " + line("a@b,\r\n ", 3 * 1024 * 1024) + "c@d", "", "Text", ""]),
        "Received long fields": header("Received long fields") + line("a:\r\n", 3 * 1024 * 1024) + "\r\nText\r\n",
        "Received long part": header("Received long part", "MIME-Version: 1.0", "Content-Type: multipart/mixed; boundary=b") + "\r\n--b\r\n"
            + line("a:\r\n", 3 * 1024 * 1024) + "\r\nText\r\n--b--\r\n"}

NOT_SHOWN = "This message can't be shown, because its header is too large."

def headers():
    wait(ready, "Mail")
    account = load_state()["account"]
    rule = dict(id=str(uuid4()), name="Star", conditions=[dict(field="subject", op="contains", value="received")], actions=dict(star=True))
    api("PUT", "/rules", dict(rules=[rule]), params={"account": account}, headers={"If-Match": '"0"'})
    known = {m["id"] for m in listed(account)}
    append(list(long_headers().values()))
    append([header("Received next", "Message-ID: <next@example.test>") + "\r\nOrdinary\r\n"])
    settled(account)
    new = wait(lambda: (lambda found: found if len(found) == 4 else None)({m["subject"]: m for m in listed(account) if m["id"] not in known}), "the messages with long headers and the next one", 120)
    assert set(new) == {*long_headers(), "Received next"}, set(new)
    settled(account)
    # The rule marks messages on the server. The header of the message with a long part is short, so the rule applies to it.
    connection = imap_login("alice")
    connection.select("INBOX", readonly=True)
    marked = connection.search(None, "FLAGGED")[1][0].split()
    subjects = [connection.fetch(n, "(BODY.PEEK[HEADER.FIELDS (SUBJECT)])")[1][0][1].decode().strip() for n in marked]
    connection.logout()
    assert sorted(subjects) == ["Subject: Received long part", "Subject: Received next"], subjects
    assert account_status(account)["status"] == "connected"

def headers_after():
    """After Mail was restarted: the messages are still there and new ones still arrive. They can be read about, downloaded, moved
    and deleted."""
    wait(ready, "Mail")
    account = load_state()["account"]
    append([header("Received after a restart", "Message-ID: <restart@example.test>") + "\r\nOrdinary\r\n"])
    settled(account)
    wait(lambda: "Received after a restart" in [m["subject"] for m in listed(account)], "a message after the restart", 60)
    by = {m["subject"]: m["id"] for m in listed(account)}
    for subject, raw in long_headers().items():
        message = api("GET", "/message", params={"id": by[subject]})
        assert message["body"]["text"].startswith(NOT_SHOWN) and message["body"]["html"] is None, message["body"]["text"][:200]
        assert [(a["index"], a["contentType"]) for a in message["body"]["attachments"]] == [(0, "message/rfc822")], message["body"]["attachments"]
        content = b""
        while True:
            part = api("GET", "/attachment", params={"message": by[subject], "index": 0, "offset": len(content)})
            content += base64.b64decode(part["data"])
            if part["done"]:
                break
        assert content.strip() == raw.encode().strip(), (subject, len(content), len(raw))
    ids = [by[subject] for subject in long_headers()]
    assert sorted(api("POST", "/messages/move", dict(ids=ids, role="archive"))["moved"]) == sorted(ids)
    settled(account)
    box = folder(account, role="archive")["id"]
    moved = wait(lambda: (lambda found: found if len(found) == 3 else None)([m["id"] for m in api("GET", "/messages", params={"folder": box, "limit": 100})["items"] if m["subject"] in long_headers()]), "the moved messages", 120)
    assert sorted(api("POST", "/messages/move", dict(ids=moved, role="trash"))["moved"]) == sorted(moved)
    settled(account)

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
# A page of ordinary messages, as the web client asks for it.
PLAIN = {"limit": 100, "q": "Plain"}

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
    """Ten members share both mailboxes. One has 100 messages with as many of the shortest recipients as Mail keeps, which take
    the most memory for their size, 100 with long ones, and 100 ordinary ones. Each member has a draft."""
    account, letters = load_state()["account"], random.Random(5)
    shortest = "To: " + ",".join(["a@b"] * 600), "Cc: " + ",".join(["c@d"] * 600)
    many = lambda: ", ".join(f"{letters.randbytes(24).hex()}@{letters.randbytes(8).hex()}.example.test" for _ in range(900))
    # The first two kinds are newer than every other message, so that they are the first in the list, a page of each.
    def dated(ago, subject, *fields):
        lines = header(subject, *fields).replace("Tue, 15 Dec 2026 10:00:00 +0000", formatdate(time.time() - ago)).split("\r\n")
        # One To field only, the last.
        last = max((n for n, line in enumerate(lines) if line.startswith("To: ")), default=None)
        return "\r\n".join(line for n, line in enumerate(lines) if n == last or not line.startswith("To: "))
    append([dated(0, f"Received shortest {n}", f"Message-ID: <shortest{n}@example.test>", *shortest) + "\r\nMany\r\n" for n in range(100)])
    append([dated(30, f"Received many {n}", f"Message-ID: <many{n}@example.test>", f"Cc: {many()}") + "\r\nMany\r\n" for n in range(100)])
    append([dated(7200, f"Plain {n}", f"Message-ID: <plain{n}@example.test>") + "\r\nPlain\r\n" for n in range(100)])
    settled(account)
    settled(account)
    inbox = folder(account, role="inbox")["id"]
    first = api("GET", "/messages", params={"folder": inbox, "limit": 100})
    second_page = api("GET", "/messages", params={"folder": inbox, "limit": 100, "cursor": first["nextCursor"]})
    save_state(second_page=first["nextCursor"])
    seen = lambda page: [(m["subject"], len(m["recipients"]["to"]), len(m["recipients"]["cc"])) for m in page["items"]]
    assert all(subject.startswith("Received shortest") and to == cc == 500 for subject, to, cc in seen(first)), seen(first)
    assert all(subject.startswith("Received many") and cc > 300 for subject, _, cc in seen(second_page)), seen(second_page)
    assert len(api("GET", "/messages", params=dict(PLAIN, folder=inbox))["items"]) == 100
    large = next(a["id"] for a in api("GET", "/accounts")["items"] if a["email"] == "load00@example.test")
    for shared, level in ((account, "full"), (large, "read")):
        api("PUT", "/accounts/access", dict(shared=level), params={"account": shared})
    attachments = {}
    for who in MEMBERS:
        draft = api("POST", "/drafts", dict(account=account, fields=dict(to=[], subject="Mixed", html="<p>x</p>")), who=who, expected=201)["id"]
        attachments[who] = [api("POST", "/draft/attachments", dict(name=f"{n}.bin", contentType="application/octet-stream", size=10 * 1024 * 1024),
                                params={"draft": draft}, who=who)["id"] for n in range(2)]
    save_state(mixed=attachments)

def shapes():
    """What takes the most memory for its size, from ten members at once: settings whose values are only nesting, which are
    refused, and pages of messages with the shortest recipients."""
    wait(ready, "Mail")
    state, again = load_state(), []
    listing = {"folder": folder(state["account"], role="inbox")["id"], "limit": 100}
    size = 4 * 1024 * 1024 - 1024
    def nested(who, n):
        value = 0
        for _ in range(100):
            value = {"": value} if n else [value]
        # As `api` writes it, with a space after each separator.
        body = dict(revision=0, requestId=str(uuid4()), values={BLOCKED: [value] * ((size - 200) // (len(json.dumps(value)) + 2))})
        while True:
            answer = api("PUT", "/settings/personal", body, who=who, expected={400, 503})
            if answer["code"] == "INVALID_REQUEST":
                return
            assert answer["code"] == "MAIL_UNAVAILABLE" and time.time() < started + 480, answer
            time.sleep(1)
    def lists(who, n):
        page = patiently(started, again, "GET", "/messages", params=listing, who=who)["items"]
        assert len(page) == 100 and all(len(m["recipients"]["cc"]) == 500 for m in page)
    started = time.time()
    with concurrent.futures.ThreadPoolExecutor(len(MEMBERS) * 2) as pool:
        for kind in (nested, lists):
            for work in [pool.submit(kind, who, n) for n in range(2) for who in MEMBERS]:
                work.result()
    print(f"MEASURED twenty nested settings and twenty pages with the shortest recipients: {time.time() - started:.1f} s, {len(again)} lists refused for want of room and asked again")

def mixed():
    """Everything that takes much memory at once: the eight messages of the largest size that the phase 'largest' of mail.py
    queued leave while ten members upload attachments, list messages with very many recipients, save and read long lists of
    settings and read messages of almost 50 MiB, and some of them don't take their answers."""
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
            params = dict(listing, cursor=state["second_page"]) if n else listing
            page = patiently(started, again, "GET", "/messages", params=params, who=who)["items"]
            assert len(page) == 100 and sum(len(m["recipients"]["cc"]) for m in page) > 30_000, (len(page), sum(len(m["recipients"]["cc"]) for m in page))
    def large(who, n):
        if n:
            data = patiently(started, again, "GET", "/attachment", params={"message": state["large_read"][1], "index": 0, "offset": 0}, who=who)["data"]
            assert len(base64.b64decode(data)) == 2 * 1024 * 1024
        else:
            assert patiently(started, again, "GET", "/message", params={"id": state["large_read"][0]}, who=who)["body"]["text"].strip() == "Large"
    entries = [f"{n:05}{'x' * 50}.{'y' * 60}.{'z' * 60}.example" for n in range(10_000)]
    def settings(who, n):
        if n == 0:
            saved = patiently(started, again, "PUT", "/settings/personal", dict(revision=0, requestId=str(uuid4()), values={BLOCKED: entries}), who=who)
            assert saved["values"][BLOCKED] == entries
        assert isinstance(patiently(started, again, "GET", "/settings/effective", who=who)["values"][BLOCKED], list)
    time.sleep(max(0, state["large_due"] + 1 - time.time()))
    started = time.time()
    stalled = [unread("/messages", listing, who) for who in MEMBERS[:3] for _ in range(2)]
    with concurrent.futures.ThreadPoolExecutor(len(MEMBERS) * 8) as pool:
        work = [pool.submit(kind, who, n) for n in range(2) for who in MEMBERS for kind in (upload, lists, large, settings)]
        while not all(w.done() for w in work):
            # What is ordinary is answered meanwhile, never refused.
            asked = time.time()
            assert len(api("GET", "/messages", params=dict(PLAIN, folder=inbox))["items"]) == 100
            small.append(time.time() - asked)
            time.sleep(0.2)
        for w in work:
            w.result()
    for connection in stalled:
        connection.close()
    print(f"MEASURED ten members' uploads, long lists and large messages while eight of the largest messages are sent: {time.time() - started:.1f} s, "
          f"{len(again)} requests refused for want of room and asked again, an ordinary page took {sorted(small)[len(small) // 2]:.2f} s in the middle, {max(small):.2f} s at most")

{f.__name__: f for f in (values, costly, headers, headers_after, large, read_one, read_many, members, mixed_prepare, shapes, mixed)}[sys.argv[1]]()
