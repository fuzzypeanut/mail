"""Test-only TLS SMTP relay. It forwards to the fixture server and, for the first submission, drops the
client connection after the message terminator has been delivered upstream but before the reply is
returned. This produces a genuinely ambiguous outcome: the server accepted the message, the client
cannot know.

It also relays IMAP and counts, by login name, the logins and the Sent-copy lookups (a search by Message-ID,
which only reconciliation makes), and the number of SMTP connections. GET /counts on port 3080 returns them.

Recipients control delays: "slow8-x@example.test" holds that RCPT command for 8 seconds, and "body8-x@example.test"
holds the message body. "gate-x@example.test" holds that RCPT command for as long as the gate is closed: GET /gate closes
it, GET /pass opens it and GET /drop ends the connection that waits, and the session's event "held" says that the command, or the body of "body8-", has arrived and
waits. A test that must
do something while a delivery is under way and before its body uses the gate, because a delay of a fixed length is over
when the machine is slow. A message to "sink-x@example.test" is accepted by the relay itself and dropped, so that large
messages do not fill the mail server. GET /events lists [seconds, sender, event] for each SMTP session: "start" at MAIL FROM, "body"
when the complete body has arrived, and "end" at QUIT or a lost connection. GET /taken lists [seconds, sender, recipients] for
each complete body, in the order in which they arrived here. GET /imap/stall makes every IMAP connection
hang after its login, and /imap/resume ends that. GET /hold/LOGIN keeps the logins of one user waiting at SMTP and IMAP
before the server sees them (counts["heldSmtp"] and counts["heldImap"] count these), and /release/LOGIN ends that. /pass/LOGIN lets that user's later logins
through while those that already wait go on waiting for /release/LOGIN. The mail server ends a session that says nothing for 30 seconds,
so a login that waits has no session there: the relay opens a new one when the wait is over, and counts["refusedSmtp"] and
counts["refusedImap"] count the logins that the server then refused. /refuse/LOGIN ends the wait too, but the relay itself refuses the
SMTP logins that were waiting. GET /imap/nomove/LOGIN hides the MOVE capability from that user's later IMAP sessions
until /imap/move/LOGIN, and
/imap/holdcopy/LOGIN holds their next UID COPY before the server sees it until /imap/releasecopy/LOGIN; the commands
that user sends after that COPY are listed in counts[LOGIN]["afterCopy"]. GET /imap/revalidate/LOGIN makes the server
appear to have rebuilt the Inbox: when one of that user's sessions selects INBOX again after another folder, the reply
carries a different UIDVALIDITY, and the commands after it are listed in counts[LOGIN]["afterRevalidate"].
/imap/norevalidate/LOGIN ends that. GET /imap/refusejunk/LOGIN makes the relay itself refuse that user's CREATE, MOVE and COPY
commands that name Junk, as a provider that refuses the folder would, until /imap/acceptjunk/LOGIN; GET /imap/stuck/LOGIN makes
it refuse that user's SELECT of the folder Stuck except directly after a STATUS of it, until /imap/unstuck/LOGIN, and counts[LOGIN]["stuck"]
counts those refusals; counts[LOGIN]["refused"] counts
them. GET /imap/cutcopy/LOGIN passes that user's next UID MOVE or UID COPY to the server and then cuts both connections
before the client sees the answer; counts[LOGIN]["cut"] counts that. GET /imap/nouidplus/LOGIN hides the UIDPLUS capability
from that user's later IMAP sessions until /imap/uidplus/LOGIN; counts[LOGIN]["expunges"] counts the EXPUNGE commands that
user sends, which remove every message marked deleted, and never UID EXPUNGE. GET /imap/shortread/LOGIN makes the relay
itself answer that user's fetch of a whole message in Junk with a single byte, as a server that returns less than the size
it reported, until /imap/fullread/LOGIN; counts[LOGIN]["short"] counts those answers."""
import asyncio
import base64
import json
import re
import ssl
import time

state = {"cut": False}
counts = {}
events = []
taken = []
held = {}
parked = {}
passing = asyncio.Event()
passing.set()
refusing = set()
nomove = set()
revalidate = set()
refuse_junk = set()
stuck = set()
cut_copy = set()
no_uidplus = set()
short_read = set()
copy_hold = {}
released = {}
imap_open = asyncio.Event()
imap_open.set()

def contexts():
    server = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    server.load_cert_chain("/certs/relay.crt", "/certs/relay.key")
    client = ssl.create_default_context(cafile="/certs/ca.crt")
    return server, client

async def wait_for_release(login, name):
    if login in held:
        counts[name] = counts.get(name, 0) + 1
        await held[login].wait()

async def connect(port, client_hello=b""):
    """A session with the mail server, with its greeting read. `client_hello` is said, and its reply read, for a client that has
    said it on another session."""
    _, upstream_tls = contexts()
    reader, writer = await asyncio.open_connection("mail", port, ssl=upstream_tls, server_hostname="mail")
    await reader.readline()
    if client_hello:
        writer.write(client_hello)
        while (await reader.readline())[3:4] == b"-":
            pass
    return reader, writer

def refusal(data, waited):
    """Counts the server's refusal of a login that had waited here."""
    if waited["login"]:
        if refused := re.match(rb"(535 )|\S+ (?:NO|BAD) ", data):
            name = "refusedSmtp" if refused[1] else "refusedImap"
            counts[name] = counts.get(name, 0) + 1
        waited["login"] = False
    return data

async def waiting(server_reader, server_writer, until):
    """Waits for `until` before a command goes on, and meanwhile speaks to the mail server, which ends a quiet session."""
    until = asyncio.ensure_future(until)
    while not (await asyncio.wait([until], timeout=10))[0]:
        server_writer.write(b"NOOP\r\n")
        await server_reader.readline()

async def pipe_server_to_client(reader, writer, gate, rewrite=lambda data: data):
    while data := await reader.read(65536):
        if gate.is_set():
            return
        writer.write(rewrite(data))
        await writer.drain()

async def handle(client_reader, client_writer):
    counts["smtp"] = counts.get("smtp", 0) + 1
    _, upstream_tls = contexts()
    server_reader, server_writer = await asyncio.open_connection("mail", 3465, ssl=upstream_tls, server_hostname="mail")
    gate = asyncio.Event()
    waited = {"login": False}
    downstream = asyncio.create_task(pipe_server_to_client(server_reader, client_writer, gate))
    in_data = False
    tail = b""
    sender, recipients, hold_body, sink = None, [], 0, False
    def note(event):
        if sender and not (event == "end" and events_of[-1:] == ["end"]):
            events_of.append(event)
            events.append([time.time(), sender, event])
    events_of = []
    async def held_back(until):
        nonlocal downstream
        downstream.cancel()
        await asyncio.wait([downstream])
        await waiting(server_reader, server_writer, until)
        downstream = asyncio.create_task(pipe_server_to_client(server_reader, client_writer, gate))
    try:
        while data := await client_reader.read(65536):
            if not in_data:
                if found := re.match(rb"AUTH PLAIN (\S+)", data, re.I):
                    login = base64.b64decode(found[1]).split(b"\0")[1].decode()
                    if login in held:
                        downstream.cancel()
                        server_writer.transport.abort()
                        await wait_for_release(login, "heldSmtp")
                        server_reader, server_writer = await connect(3465, b"EHLO relay\r\n")
                        waited["login"] = True
                        downstream = asyncio.create_task(pipe_server_to_client(server_reader, client_writer, gate, lambda data: refusal(data, waited)))
                    if login in refusing:
                        refusing.discard(login)
                        client_writer.write(b"535 5.7.8 Refused\r\n")
                        await client_writer.drain()
                        continue
                if found := re.search(rb"MAIL FROM:<([^>]+)>", data, re.I):
                    sender = found[1].decode()
                    recipients = []
                    note("start")
                recipients += [r.decode() for r in re.findall(rb"RCPT TO:<([^>]+)>", data, re.I)]
                if found := re.search(rb"RCPT TO:<slow(\d+)-", data, re.I):
                    await held_back(asyncio.sleep(int(found[1])))
                if re.search(rb"RCPT TO:<gate-", data, re.I):
                    note("held")
                    await held_back(passing.wait())
                    if state.pop("drop", False):
                        break
                if found := re.search(rb"RCPT TO:<body(\d+)-", data, re.I):
                    hold_body = int(found[1])
                sink = sink or b"RCPT TO:<SINK-" in data.upper()
                if data.upper().startswith(b"QUIT"):
                    note("end")
            elif hold_body:
                note("held")
                await asyncio.sleep(hold_body)
                hold_body = 0
            if in_data and b"\r\n.\r\n" in tail[-4:] + data:
                note("body")
                taken.append([time.time(), sender, recipients])
                in_data = False
                ended = True
            else:
                ended = False
            if not in_data and not ended and b"DATA\r\n" in (tail + data).upper():
                in_data = True
            if sink and (in_data or ended):
                tail = (tail + data)[-8:]
                if b"DATA\r\n" in data.upper()[:6]:
                    client_writer.write(b"354 Go ahead\r\n")
                elif ended:
                    sink = False
                    client_writer.write(b"250 Dropped\r\n")
                await client_writer.drain()
                continue
            if ended and not state["cut"]:
                state["cut"] = True
                gate.set()
                server_writer.write(data)
                await server_writer.drain()
                await asyncio.sleep(1.5)  # The upstream server accepts the message meanwhile.
                break
            tail = (tail + data)[-8:]
            server_writer.write(data)
            await server_writer.drain()
    finally:
        note("end")
        downstream.cancel()
        for w in (client_writer, server_writer):
            try:
                w.transport.abort()
            except Exception:
                pass

async def handle_imap(client_reader, client_writer):
    _, upstream_tls = contexts()
    writers = [client_writer]
    downstream = None
    try:
        server_reader, server_writer = await asyncio.open_connection("mail", 3993, ssl=upstream_tls, server_hostname="mail")
        writers.append(server_writer)
        session = {"nomove": False, "nouidplus": False, "selected": b"", "copied": False, "elsewhere": False, "bump": False, "bumped": False}
        def rewrite(data):
            if session["nomove"]:
                data = re.sub(rb" MOVE(?=[ \]\r])", b"", data)
            if session["nouidplus"]:
                data = re.sub(rb" UIDPLUS(?=[ \]\r])", b"", data)
            if session["bump"] and (found := re.search(rb"\[UIDVALIDITY (\d+)\]", data)):
                session["bump"], session["bumped"] = False, True
                counts[user]["revalidated"] = counts[user].get("revalidated", 0) + 1
                data = data.replace(found[0], b"[UIDVALIDITY %d]" % (int(found[1]) + 1000))
            return data
        waited = {"login": False}
        def pipe():
            task = asyncio.create_task(pipe_server_to_client(server_reader, client_writer, asyncio.Event(), lambda data: rewrite(refusal(data, waited))))
            task.add_done_callback(lambda ended: ended.cancelled() or client_writer.close())
            return task
        # When the server has ended the connection, for example after LOGOUT, the client's side ends too. Otherwise the
        # client waits for the end until its own time limit, and every synchronization through the relay lasts that long.
        downstream = pipe()
        user, partial = None, b""
        while data := await client_reader.read(65536):
            # Only complete lines go on to the server: a client may send a command in several pieces, such as its tag
            # first, and the relay must have seen the whole command before it decides to answer it itself.
            *lines, partial = (partial + data).split(b"\n")
            forward = []
            cut = False
            for command in lines:
                if user in refuse_junk and re.match(rb'(\S+) (?:UID (?:MOVE|COPY) \S+|CREATE) "?Junk"?\r?$', command, re.I):
                    counts[user]["refused"] = counts[user].get("refused", 0) + 1
                    client_writer.write(command.split(b" ", 1)[0] + b" NO [CANNOT] Refused by the fixture\r\n")
                    await client_writer.drain()
                    continue
                # A folder that the provider lists and counts but does not open: SELECT "Stuck" is refused unless it follows
                # STATUS "Stuck" directly, which is how Mail reads a folder's new headers. Its bodies can never be read.
                if user in stuck:
                    named = re.match(rb'(\S+) (SELECT|EXAMINE|STATUS) "?Stuck"?[ \r]', command, re.I)
                    after_status, session["status_stuck"] = session.get("status_stuck", False), bool(named and named[2].upper() == b"STATUS")
                    if named and named[2].upper() != b"STATUS" and not after_status:
                        counts[user]["stuck"] = counts[user].get("stuck", 0) + 1
                        client_writer.write(named[1] + b" NO [NOPERM] Refused by the fixture\r\n")
                        await client_writer.drain()
                        continue
                if user in short_read and session["selected"] == b"JUNK" and (fetch := re.match(rb"(\S+) UID FETCH (\d+) \(UID BODY\.PEEK\[\]\)\r?$", command, re.I)):
                    counts[user]["short"] = counts[user].get("short", 0) + 1
                    client_writer.write(b"* 1 FETCH (UID %s BODY[] {1}\r\nx)\r\n%s OK Answered by the fixture\r\n" % (fetch[2], fetch[1]))
                    await client_writer.drain()
                    continue
                forward.append(command + b"\n")
                if user and re.match(rb"\S+ EXPUNGE\r?$", command, re.I):
                    counts[user]["expunges"] = counts[user].get("expunges", 0) + 1
                if select := re.match(rb'\S+ (?:SELECT|EXAMINE) "?([^" \r]+)', command, re.I):
                    session["selected"] = select[1].upper()
                if user in cut_copy and re.match(rb"\S+ UID (?:MOVE|COPY) ", command, re.I):
                    cut_copy.discard(user)
                    counts[user]["cut"] = counts[user].get("cut", 0) + 1
                    cut = True
                login = re.match(rb'\S+ LOGIN "?([^" ]+)"? ', command, re.I)
                if login:
                    user = login[1].decode()
                    counts.setdefault(user, dict(logins=0, lookups=0))["logins"] += 1
                    session["nomove"] = user in nomove
                    session["nouidplus"] = user in no_uidplus
                    if user in held:
                        downstream.cancel()
                        server_writer.transport.abort()
                        await wait_for_release(user, "heldImap")
                        server_reader, server_writer = await connect(3993)
                        writers.append(server_writer)
                        waited["login"] = True
                        downstream = pipe()
                    if not imap_open.is_set():
                        counts["stalled"] = counts.get("stalled", 0) + 1
                        await imap_open.wait()
                elif user and re.search(rb"SEARCH .*HEADER Message-ID ", command, re.I):
                    counts[user]["lookups"] += 1
                elif user and session["bumped"]:
                    counts[user]["afterRevalidate"].append(" ".join(command.decode(errors="replace").split()[1:3]).upper())
                elif user in revalidate and (select := re.match(rb'\S+ (?:SELECT|EXAMINE) "?([^" \r]+)', command, re.I)):
                    if select[1].upper() != b"INBOX":
                        session["elsewhere"] = True
                    elif session["elsewhere"]:
                        counts[user]["afterRevalidate"] = []
                        session["bump"] = True
                elif user and session["copied"]:
                    counts[user]["afterCopy"].append(" ".join(command.decode(errors="replace").split()[1:3]).upper())
                elif user in copy_hold and re.match(rb"\S+ UID COPY ", command, re.I):
                    counts[user]["afterCopy"] = []
                    counts[user]["copies"] = counts[user].get("copies", 0) + 1
                    await copy_hold.pop(user).wait()
                    session["copied"] = True
            server_writer.write(b"".join(forward))
            await server_writer.drain()
            if cut:
                await asyncio.sleep(1.5)  # The server carries out the command meanwhile.
                break
    except OSError:
        pass
    finally:
        if downstream:
            downstream.cancel()
        for w in writers:
            try:
                w.transport.abort()
            except Exception:
                pass

async def handle_counts(reader, writer):
    path = (await reader.readuntil(b"\r\n\r\n")).split(b" ")[1]
    if path == b"/imap/stall":
        imap_open.clear()
    elif path == b"/imap/resume":
        imap_open.set()
    elif path == b"/gate":
        passing.clear()
    elif path == b"/pass":
        passing.set()
    elif path == b"/drop":
        state["drop"] = True
        passing.set()
    elif path.startswith(b"/hold/"):
        held[path[6:].decode()] = asyncio.Event()
    elif path.startswith(b"/release/"):
        login = path[9:].decode()
        (parked.pop(login, None) or held.pop(login)).set()
    elif path.startswith(b"/pass/"):
        parked[path[6:].decode()] = held.pop(path[6:].decode())
    elif path.startswith(b"/imap/nomove/"):
        nomove.add(path[13:].decode())
    elif path.startswith(b"/imap/move/"):
        nomove.discard(path[11:].decode())
    elif path.startswith(b"/imap/revalidate/"):
        revalidate.add(path[17:].decode())
    elif path.startswith(b"/imap/norevalidate/"):
        revalidate.discard(path[19:].decode())
    elif path.startswith(b"/imap/holdcopy/"):
        copy_hold[path[15:].decode()] = released[path[15:].decode()] = asyncio.Event()
    elif path.startswith(b"/imap/releasecopy/"):
        released[path[18:].decode()].set()
    elif path.startswith(b"/imap/refusejunk/"):
        refuse_junk.add(path[17:].decode())
    elif path.startswith(b"/imap/acceptjunk/"):
        refuse_junk.discard(path[17:].decode())
    elif path.startswith(b"/imap/stuck/"):
        stuck.add(path[12:].decode())
    elif path.startswith(b"/imap/unstuck/"):
        stuck.discard(path[14:].decode())
    elif path.startswith(b"/imap/cutcopy/"):
        cut_copy.add(path[14:].decode())
    elif path.startswith(b"/imap/nouidplus/"):
        no_uidplus.add(path[16:].decode())
    elif path.startswith(b"/imap/uidplus/"):
        no_uidplus.discard(path[14:].decode())
    elif path.startswith(b"/imap/shortread/"):
        short_read.add(path[16:].decode())
    elif path.startswith(b"/imap/fullread/"):
        short_read.discard(path[15:].decode())
    elif path.startswith(b"/refuse/"):
        refusing.add(path[8:].decode())
        held.pop(path[8:].decode()).set()
    body = json.dumps(events if path == b"/events" else taken if path == b"/taken" else counts).encode()
    writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
    await writer.drain()
    writer.close()

async def main():
    server_tls, _ = contexts()
    await asyncio.gather(*[(await started).serve_forever() for started in (
        asyncio.start_server(handle, "0.0.0.0", 3465, ssl=server_tls),
        asyncio.start_server(handle_imap, "0.0.0.0", 3993, ssl=server_tls),
        asyncio.start_server(handle_counts, "0.0.0.0", 3080))])

asyncio.run(main())
