"""Engine A as the mail provider of Mail's service suite (PRD 0093, E-11). Test code only; standard library only.

The service suite (tests/run.sh, tests/mail.py) knows one provider: a host called "mail" with IMAP and SMTP inside TLS on
3993 and 3465, and a small HTTP interface on 8080 that adds and removes logins, which are GreenMail's. This stands at that
name when the suite runs with Engine A and gives the suite the pinned programs instead:

  3993  every byte passed through to the store's IMAP listener. The TLS session is Mail's with the store itself.
  3465  TLS ends here, and a second session is opened to the transport's submission listener with STARTTLS (the engine
        has no listener with TLS from the first byte). After that every byte is passed through both ways.
  3025  every byte passed through to the transport's listener for mail from other servers.
  8080  POST /api/user {"email","login","password"} adds a hosted mailbox with that credential, DELETE /api/user/LOGIN
        removes the mailbox, GET /api/user lists them. A change is a revision: Mail's own renderer writes it from the
        settings, the three agents check and stage it, and it is switched in force, as Mail's adapter does it; after a
        removal the store is asked to end the user's sessions. The answer is given when that has happened.

Nothing here answers for the engine: no IMAP or SMTP reply is made or changed by this file. An address with no mailbox
is refused by the transport (GreenMail makes one for it), so the recipients the suite names without adding them are
mailboxes of the settings at the start.

usage: python -I provider.py start SETTINGS REVISION
       python -I provider.py serve KEYS SETTINGS WORK SMTP_PORT SUBMISSION_PORT IMAPS_PORT
  start  writes the settings the suite begins with to the file SETTINGS, and the revision made from them to REVISION.
  serve  KEYS as for control.py. SETTINGS is the file of "start"; its revision is in force. WORK is an empty directory. /renderer is Mail's unit-test binary (src/engine/a/render/tests.rs, the entry point
  write_a_settings_revision). /certs holds the suite's certificates.
"""
import asyncio, base64, importlib.util, json, os, pathlib, ssl, subprocess, sys, threading, time, uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote

PROGRAMS = ("rspamd", "dovecot", "postfix")
LOGINS = ("alice", "bob", "carol", "dave", "erin", "grace", "perf")
ROUTES = tuple("route%d" % n for n in range(6))   # the organizations' mailboxes of PRD 0099 (src/routing/tests.rs)
RECIPIENTS = ("slow5-a", *("slow6-" + c for c in "abcde"), "slow8-a", "slow15-a", "slow16-a", "slow16-b", "slow18-a", "slow20-a", "slow40-a", "body12-a", "body18-a", "body25-a", "gate-a")


def credential(secret):
    """The hash Mail keeps of a credential (src/hosting/mod.rs): Argon2id, 64 MiB, three passes, one lane."""
    salt = os.urandom(16)
    made = subprocess.run(["openssl", "kdf", "-binary", "-keylen", "32", "-kdfopt", "pass:" + secret, "-kdfopt", "hexsalt:" + salt.hex(), "-kdfopt", "lanes:1",
                           "-kdfopt", "iter:3", "-kdfopt", "memcost:65536", "ARGON2ID"], check=True, capture_output=True).stdout
    plain = lambda data: base64.b64encode(data).decode().rstrip("=")
    return "{ARGON2ID}$argon2id$v=19$m=65536,t=3,p=1$%s$%s" % (plain(salt), plain(made))


def render(settings, out):
    """The revision Mail's renderer gives for these settings, written to the directory out."""
    source = out.with_suffix(".json")
    source.write_text(json.dumps(settings))
    ran = subprocess.run(["/renderer", "--ignored", "--exact", "engine::a::render::tests::write_a_settings_revision"], capture_output=True, text=True,
                         env={"MAIL_RENDER_SETTINGS": str(source), "MAIL_RENDER_OUT": str(out)})
    if ran.returncode or not (out / "revision.sha256").is_file():
        raise RuntimeError("the renderer refused the settings: " + (ran.stdout + ran.stderr)[-600:])


def start():
    """The settings at the start: the logins GreenMail is started with (tests/run.sh), the recipients that make the relay
    wait (tests/relay.py), and the two domains the suite's mailboxes are in. The limits are those of the fixture
    two-organizations. No level blocks a sender here: the suite sets blocked senders in Mail, for Mail's client to apply."""
    fixture = {"messageBytes": 26214400, "connectionsPerMinute": 60, "messagesPerMinute": 120, "recipientsPerMinute": 600, "signInsPerMinute": 12,
               "recipientsPerMessage": 100, "connectionsPerMailbox": 10, "signInDelaySeconds": 2}
    mailbox = lambda name, secret: {"id": str(uuid.uuid4()), "address": name + "@example.test", "enabled": True, "credential": secret and credential(secret), "blocked": []}
    return {"deployment": {"hostname": "mail.example.test", "transport": "postfix", "store": "dovecot", "filter": "rspamd", "resolver": "192.0.2.53", "mail": "192.0.2.40"},
            "limits": fixture, "sensitivity": "medium", "blocked": [], "organizations": [
                {"id": "org-first", "blocked": [], "domains": [{"domain": "example.test", "state": "active", "dkim": "example-test-2026"}],
                 "mailboxes": [mailbox(name, name + "-secret") for name in LOGINS] + [mailbox(name, "perf-secret") for name in ROUTES] + [mailbox(name, None) for name in RECIPIENTS]},
                {"id": "org-private", "blocked": [], "domains": [{"domain": "private.test", "state": "active", "dkim": None}], "mailboxes": []}]}


class Engine:
    """The settings, and the revision made from them that the three programs run."""
    def __init__(self, keys, settings, work):
        found = importlib.util.spec_from_file_location("revise", "/harness/revise.py")
        self.revise = importlib.util.module_from_spec(found)
        found.loader.exec_module(self.revise)
        self.link = self.revise.Link(keys, PROGRAMS)
        self.settings, self.work = json.loads(pathlib.Path(settings).read_text()), pathlib.Path(work)
        self.number, self.lock, self.secrets = 0, threading.Lock(), {}
        self.torn = None   # why it is not known what the programs run, once a switch did not reach all of them

    def mailboxes(self):
        return [mailbox for organization in self.settings["organizations"] for mailbox in organization["mailboxes"]]

    def whole(self):
        """The settings are those in force in all three programs. After a switch that did not reach all of them nobody can say
        so of the old settings or the new, and nothing is answered any more: the run is over (review of pull request 93)."""
        if self.torn:
            raise RuntimeError("the programs do not run one revision: " + self.torn)

    def put(self, settings):
        """These settings in force in all three programs, or an error. If no program was asked to switch, the settings of
        before are in force; if one was, see whole."""
        self.whole()
        began, number = time.monotonic(), self.number + 1
        directory = self.work / ("revision-%d" % number)
        render(settings, directory)
        self.number = number
        parts = self.revise.read(directory)
        name = self.revise.whole(parts)
        for program in PROGRAMS:
            files = [{"path": path, "content": base64.b64encode(data).decode()} for path, data in parts[program]]
            answer = self.link.ask(program, {"verb": "stage", "revision": number, "hash": name, "part": self.revise.digest(parts[program]), "files": files})
            if self.revise.said(answer) != "done":
                raise RuntimeError("%s did not stage revision %d: %s" % (program, number, self.revise.said(answer)))
        self.torn = "revision %d was not put in force everywhere" % number
        for program in PROGRAMS:
            answer = self.link.ask(program, {"verb": "switch", "revision": number, "hash": name})
            state = answer and answer["state"]
            if self.revise.said(answer) != "done" or not state["current"] or state["current"]["hash"] != name:
                self.torn = "%s did not put revision %d in force: %s" % (program, number, self.revise.said(answer))
                raise RuntimeError(self.torn)
        self.settings, self.torn = settings, None
        print("PROVIDER revision %d in force in %.1f s" % (number, time.monotonic() - began), flush=True)

    def change(self, change):
        settings = json.loads(json.dumps(self.settings))
        change(settings)
        self.put(settings)

    def add(self, address, secret):
        def change(settings):
            for organization in settings["organizations"]:
                if any(domain["domain"] == address.split("@")[1] for domain in organization["domains"]):
                    organization["mailboxes"] = [m for m in organization["mailboxes"] if m["address"] != address]
                    organization["mailboxes"].append({"id": str(uuid.uuid4()), "address": address, "enabled": True, "credential": credential(secret), "blocked": []})
                    return
            raise RuntimeError("no organization hosts the domain of " + address)
        # GreenMail leaves a login that is there as it is; so does this, unless the secret is another one.
        if self.secrets.get(address) != secret:
            self.change(change)
            self.secrets[address] = secret

    def remove(self, address):
        def change(settings):
            for organization in settings["organizations"]:
                organization["mailboxes"] = [m for m in organization["mailboxes"] if m["address"] != address]
        self.change(change)
        self.secrets.pop(address, None)
        answer = self.link.ask("dovecot", {"verb": "end-sessions", "user": address})
        if self.revise.said(answer) != "done" or answer["sessions"]:
            raise RuntimeError("the store did not end the sessions of %s: %r" % (address, answer))


def interface(engine):
    class Interface(BaseHTTPRequestHandler):
        def answer(self, status, body):
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def handled(self, work):
            try:
                with engine.lock:
                    engine.whole()
                    self.answer(200, work())
            except Exception as error:   # reported to the suite, which fails, and kept in this container's log
                print("PROVIDER FAIL %s %s: %s" % (self.command, self.path, error), flush=True)
                self.answer(503, {"message": str(error)})

        def do_GET(self):
            self.handled(lambda: [{"email": m["address"], "login": m["address"]} for m in engine.mailboxes() if m["credential"]])

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if self.path != "/api/user" or body["email"] != body["login"]:
                return self.answer(400, {"message": "a member signs in to a hosted mailbox with its address"})
            self.handled(lambda: engine.add(body["email"], body["password"]) or {"email": body["email"]})

        def do_DELETE(self):
            address = unquote(self.path.rpartition("/")[2])
            if not engine.torn and address not in [m["address"] for m in engine.mailboxes()]:
                return self.answer(404, {"message": "no such mailbox"})
            self.handled(lambda: engine.remove(address) or {"removed": address})

        def log_message(self, *_):
            pass
    return Interface


async def pipe(reader, writer):
    """One direction, to its end. The end of one side is passed on; an aborted connection aborts the other."""
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    finally:
        writer.close()


async def joined(client, server):
    """Both directions, until one ends: a mail session is over when either side has closed it."""
    ways = [asyncio.create_task(pipe(client[0], server[1])), asyncio.create_task(pipe(server[0], client[1]))]
    try:
        await asyncio.wait(ways, return_when=asyncio.FIRST_COMPLETED)
        await asyncio.wait(ways, timeout=2)
    finally:
        for way in ways:
            way.cancel()
        await asyncio.gather(*ways, return_exceptions=True)
        for _, writer in (client, server):
            writer.close()


def through(host, port):
    async def handle(reader, writer):
        try:
            server = await asyncio.open_connection(host, port)
        except OSError:
            writer.transport.abort()
            return
        await joined((reader, writer), server)
    return handle


async def reply(reader):
    """A whole SMTP reply."""
    lines = b""
    while line := await reader.readline():
        lines += line
        if line[3:4] != b"-":
            return lines
    raise ConnectionError("the transport ended the connection")


def submission(port, trust):
    async def handle(reader, writer):
        try:
            server = await asyncio.open_connection("postfix", port)
            greeting = await reply(server[0])
            for command, expected in ((b"EHLO provider.test\r\n", b"250"), (b"STARTTLS\r\n", b"220")):
                server[1].write(command)
                if not (await reply(server[0])).startswith(expected):
                    raise ConnectionError("the transport refused " + command.decode().strip())
            await server[1].start_tls(trust, server_hostname="postfix")
        except OSError as error:
            print("PROVIDER submission: %r" % error, flush=True)
            writer.transport.abort()
            return
        writer.write(greeting)   # the transport's own; a client that began TLS at once has not seen it
        await joined((reader, writer), server)
    return handle


async def main(arguments):
    keys, settings, work, smtp, submit, imaps = arguments
    engine = Engine(keys, settings, work)
    own = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    own.load_cert_chain("/certs/mail.crt", "/certs/mail.key")
    trust = ssl.create_default_context(cafile="/certs/ca.crt")
    threading.Thread(target=ThreadingHTTPServer(("0.0.0.0", 8080), interface(engine)).serve_forever, daemon=True).start()
    servers = [await asyncio.start_server(through("dovecot", int(imaps)), "0.0.0.0", 3993),
               await asyncio.start_server(through("postfix", int(smtp)), "0.0.0.0", 3025),
               await asyncio.start_server(submission(int(submit), trust), "0.0.0.0", 3465, ssl=own)]
    print("PROVIDER ready", flush=True)
    await asyncio.gather(*(server.serve_forever() for server in servers))

if __name__ == "__main__":
    if sys.argv[1:2] == ["start"] and len(sys.argv) == 4:
        settings = start()
        pathlib.Path(sys.argv[2]).write_text(json.dumps(settings, indent=1))
        render(settings, pathlib.Path(sys.argv[3]))
    elif sys.argv[1:2] == ["serve"] and len(sys.argv) == 8:
        asyncio.run(main(sys.argv[2:]))
    else:
        sys.exit("usage:" + __doc__.split("usage:")[1])
