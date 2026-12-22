"""Test-only TLS SMTP relay. It forwards to the fixture server and, for the first submission, drops the
client connection after the message terminator has been delivered upstream but before the reply is
returned. This produces a genuinely ambiguous outcome: the server accepted the message, the client
cannot know.

It also relays IMAP and counts, by login name, the logins and the Sent-copy lookups (a search by Message-ID,
which only reconciliation makes), and the number of SMTP connections. GET /counts on port 3080 returns them."""
import asyncio
import json
import re
import ssl

state = {"cut": False}
counts = {}

def contexts():
    server = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    server.load_cert_chain("/certs/relay.crt", "/certs/relay.key")
    client = ssl.create_default_context(cafile="/certs/ca.crt")
    return server, client

async def pipe_server_to_client(reader, writer, gate):
    while data := await reader.read(65536):
        if gate.is_set():
            return
        writer.write(data)
        await writer.drain()

async def handle(client_reader, client_writer):
    counts["smtp"] = counts.get("smtp", 0) + 1
    _, upstream_tls = contexts()
    server_reader, server_writer = await asyncio.open_connection("mail", 3465, ssl=upstream_tls, server_hostname="mail")
    gate = asyncio.Event()
    downstream = asyncio.create_task(pipe_server_to_client(server_reader, client_writer, gate))
    in_data = False
    tail = b""
    try:
        while data := await client_reader.read(65536):
            if not in_data and b"DATA\r\n" in (tail + data).upper():
                in_data = True
            if in_data and b"\r\n.\r\n" in tail[-4:] + data and not state["cut"]:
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
        downstream = asyncio.create_task(pipe_server_to_client(server_reader, client_writer, asyncio.Event()))
        user, line = None, b""
        while data := await client_reader.read(65536):
            *lines, line = (line + data).split(b"\n")
            line = line[-4096:]
            for command in lines:
                login = re.match(rb'\S+ LOGIN "?([^" ]+)"? ', command, re.I)
                if login:
                    user = login[1].decode()
                    counts.setdefault(user, dict(logins=0, lookups=0))["logins"] += 1
                elif user and re.search(rb"SEARCH .*HEADER Message-ID ", command, re.I):
                    counts[user]["lookups"] += 1
            server_writer.write(data)
            await server_writer.drain()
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
    await reader.readuntil(b"\r\n\r\n")
    body = json.dumps(counts).encode()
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
