"""The synthetic peer mail server of the Engine A harness (PRD 0093, first slice: "a synthetic peer server").

It stands for another mail server on the test network, under the synthetic domain peer.test:

  receives  mail for addresses in peer.test on port 25, with STARTTLS. Each message is kept with its envelope and
            the result of checking its DKIM signature against the test resolver (dkim.py).
  sends     a message for each request left in its outbox directory: it asks the test resolver for the MX of the
            recipient's domain, as another server would, and delivers there on the port the harness names, because
            the engine has no capability to listen on port 25. Mail from its own domain is signed with its DKIM key,
            which the test resolver publishes. A request may name another sender: such mail is sent unsigned, as a
            host that forges a domain would send it.

It relays nothing and connects only to addresses the test resolver gave it. Standard library only.

usage: python -I peer.py DIRECTORY RESOLVER TARGET_PORT CERTIFICATE KEY DKIM_KEY DKIM_SELECTOR
DIRECTORY/outbox/NAME.json {"sender", "recipients", "subject"[, "headers", "from"]} -> DIRECTORY/sent/NAME.json; received mail goes to
DIRECTORY/received/N.eml and N.json.
"""
import json, os, socket, socketserver, ssl, sys, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))   # python -I leaves the script's directory out
import dkim

DOMAIN = "peer.test"
directory, resolver, target_port, certificate, key = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5]
dkim_key, dkim_selector = sys.argv[6], sys.argv[7]
for name in ("outbox", "sent", "received"):
    os.makedirs(os.path.join(directory, name), exist_ok=True)
server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
server_tls.minimum_version = ssl.TLSVersion.TLSv1_2
server_tls.load_cert_chain(certificate, key)
client_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
client_tls.check_hostname = False              # the engine's certificate is a run-time test certificate
client_tls.verify_mode = ssl.CERT_NONE
client_tls.minimum_version = ssl.TLSVersion.TLSv1_2
lock, counter, silenced = threading.Lock(), [0], set()


def write_json(path, value):
    with open(path + ".tmp", "w") as f:
        json.dump(value, f, indent=1, sort_keys=True)
    os.rename(path + ".tmp", path)


class Session(socketserver.StreamRequestHandler):
    timeout = 60

    def say(self, text):
        self.wfile.write(text.encode() + b"\r\n")

    def handle(self):
        tls, sender, recipients = False, None, []
        self.say("220 mx.peer.test ESMTP synthetic peer")
        while True:
            try:
                line = self.rfile.readline(4096)
            except (OSError, ssl.SSLError):
                return
            if not line:
                return
            text = line.decode("latin1").rstrip("\r\n")
            verb = text.split(" ", 1)[0].upper()
            if verb in ("EHLO", "HELO"):
                sender, recipients = None, []
                self.wfile.write(b"250-mx.peer.test\r\n" + (b"" if tls else b"250-STARTTLS\r\n") + b"250 SIZE 10485760\r\n")
            elif verb == "STARTTLS" and not tls:
                self.say("220 ready")
                try:
                    self.connection = server_tls.wrap_socket(self.connection, server_side=True)
                except (OSError, ssl.SSLError):
                    return
                self.rfile, self.wfile = self.connection.makefile("rb"), self.connection.makefile("wb", 0)
                tls = True
            elif verb == "MAIL":
                sender, recipients = text.split(":", 1)[1].split()[0].strip("<>") if ":" in text else "", []
                self.say("250 ok")
            elif verb == "RCPT":
                recipient = text.split(":", 1)[1].split()[0].strip("<>").lower() if ":" in text else ""
                if sender is None:
                    self.say("503 MAIL first")
                elif recipient.startswith(("later-", "carry-", "again-")) and not os.path.exists(os.path.join(directory, "accepts-" + recipient.split("-")[0])):
                    # Put off until the runner lets it in (the requests peer-accepts-later, E-22, peer-accepts-carry and peer-accepts-again, E-33).
                    self.say("451 4.3.0 the synthetic peer takes this recipient later")
                elif recipient.endswith("@" + DOMAIN):
                    recipients.append(recipient)
                    self.say("250 ok")
                else:
                    self.say("550 5.7.1 the synthetic peer relays nothing")
            elif verb == "DATA":
                if not recipients:
                    self.say("503 no recipient")
                    continue
                self.say("354 go on")
                data = b""
                while True:
                    line = self.rfile.readline()
                    if not line:
                        return
                    if line in (b".\r\n", b".\n"):
                        break
                    data += line[1:] if line.startswith(b"..") else line
                with lock:
                    counter[0] += 1
                    number = counter[0]
                with open(os.path.join(directory, "received", "%d.eml" % number), "wb") as f:
                    f.write(data)
                subject = next((l.split(b":", 1)[1].strip().decode("latin1") for l in data.split(b"\r\n") if l.lower().startswith(b"subject:")), "")
                write_json(os.path.join(directory, "received", "%d.json" % number), {
                    "sender": sender, "recipients": recipients, "subject": subject, "tls": self.connection.version() if tls else None,
                    "from_address": self.client_address[0], "dkim": dkim.verify(data, resolver),
                    "delivery": next((l.split(b":", 1)[1].strip().decode("latin1") for l in data.split(b"\r\n\r\n")[0].split(b"\r\n") if l.lower().startswith(b"x-fp-delivery-id:")), "")})
                if any(recipient.startswith("silent-") for recipient in recipients) and subject not in silenced and not os.path.exists(os.path.join(directory, "accepts-silent")):
                    # The message is kept and nobody is told: the connection ends in the place of the reply. Once for
                    # each subject, so that a second attempt would be answered (E-33).
                    silenced.add(subject)
                    return
                self.say("250 2.0.0 kept as %d" % number)
                sender, recipients = None, []
            elif verb == "RSET":
                sender, recipients = None, []
                self.say("250 ok")
            elif verb == "NOOP":
                self.say("250 ok")
            elif verb == "QUIT":
                self.say("221 bye")
                return
            else:
                self.say("502 not offered")


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def reply(f):
    lines = []
    while True:
        line = f.readline().decode("latin1").rstrip("\r\n")
        lines.append(line)
        if len(line) < 4 or line[3] != "-":
            return (int(line[:3]) if line[:3].isdigit() else 0), lines


REMEMBERED = {}   # the last address the test resolver gave for the exchanger of a domain


def deliver(request):
    """One SMTP session to the MX of the first recipient's domain, with every recipient of the request."""
    sender, recipients, subject = request["sender"], request["recipients"], request["subject"]
    out = {"subject": subject, "stage": "resolve", "code": None, "recipients": {}}
    domain = recipients[0].split("@")[1]
    try:
        rcode, exchangers = dkim.lookup(domain, "MX", resolver)
        out["mx"] = sorted(exchangers)
        if not exchangers:
            return out
        host = sorted(exchangers)[0][1]
        rcode, addresses = dkim.lookup(host, "A", resolver)
    except OSError:
        # The test resolver does not answer (the runner took it away): the address it gave for this domain before,
        # and no other. Without one the request fails as it did.
        if domain not in REMEMBERED:
            raise
        addresses, out["remembered"] = [REMEMBERED[domain]], True
    out["address"] = addresses[:1]
    if not addresses:
        return out
    REMEMBERED[domain] = addresses[0]
    s = socket.create_connection((addresses[0], target_port), timeout=30)
    f = s.makefile("rwb", 0)
    def cmd(line):
        f.write(line.encode() + b"\r\n")
        return reply(f)
    try:
        out["stage"], out["code"] = "greeting", reply(f)[0]
        code, lines = cmd("EHLO mx.peer.test")
        if request.get("starttls", True) and any(l[4:].upper() == "STARTTLS" for l in lines):
            if cmd("STARTTLS")[0] == 220:
                s = client_tls.wrap_socket(s)
                f = s.makefile("rwb", 0)
                out["tls"] = s.version()
                cmd("EHLO mx.peer.test")
        out["stage"], out["code"] = "mail", cmd("MAIL FROM:<%s>" % sender)[0]
        if out["code"] != 250:
            return out
        for recipient in recipients:
            out["recipients"][recipient] = cmd("RCPT TO:<%s>" % recipient)[0]
        out["stage"] = "rcpt"
        if 250 not in out["recipients"].values():
            return out
        out["stage"], out["code"] = "data", cmd("DATA")[0]
        if out["code"] != 354:
            return out
        # A request may name header fields of its own, as a sender that writes what it likes would, and a From address
        # other than the envelope sender.
        extra = "".join(line + "\r\n" for line in request.get("headers", []))
        message = ("From: <%s>\r\nTo: %s\r\nSubject: %s\r\nMessage-ID: <%s@%s>\r\nDate: Fri, 25 Dec 2026 12:00:00 +0000\r\n%s\r\n%s\r\n"
                   % (request.get("from", sender), ", ".join("<%s>" % r for r in recipients), subject, subject, DOMAIN, extra, request.get("body", "synthetic body"))).encode()
        # The peer signs for its own domain only. Mail in another domain's name leaves as a forger would send it.
        out["signed"] = sender.endswith("@" + DOMAIN) and request.get("sign", True)
        if out["signed"]:
            message = dkim.sign(message, DOMAIN, dkim_selector, dkim_key)
        f.write(message + b".\r\n")
        out["stage"], out["code"] = "end-of-data", reply(f)[0]
        cmd("QUIT")
        return out
    finally:
        s.close()


def outbox():
    while True:
        for name in sorted(os.listdir(os.path.join(directory, "outbox"))):
            if not name.endswith(".json"):
                continue
            path = os.path.join(directory, "outbox", name)
            try:
                with open(path) as f:
                    request = json.load(f)
                result = deliver(request)
            except Exception as failure:   # the request's author reads the failure in the result
                result = {"stage": "error", "code": None, "error": repr(failure)}
            os.remove(path)
            write_json(os.path.join(directory, "sent", name), result)
        time.sleep(0.1)


threading.Thread(target=outbox, daemon=True).start()
with Server(("0.0.0.0", 25), Session) as server:
    server.serve_forever()
