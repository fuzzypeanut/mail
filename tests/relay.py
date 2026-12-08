"""Test-only TLS SMTP relay. It forwards to the fixture server and, for the first submission, drops the
client connection after the message terminator has been delivered upstream but before the reply is
returned. This produces a genuinely ambiguous outcome: the server accepted the message, the client
cannot know."""
import asyncio
import ssl

state = {"cut": False}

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

async def main():
    server_tls, _ = contexts()
    server = await asyncio.start_server(handle, "0.0.0.0", 3465, ssl=server_tls)
    async with server:
        await server.serve_forever()

asyncio.run(main())
