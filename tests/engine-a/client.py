"""Raw SMTP and IMAP clients for the Engine A harness.

The Smtp and Imap classes follow tests/engine/transcripts/client.py of the transcript suite (PRD 0094, on its own
branch when this was written): the same names, methods and return values, and the same TARGET_* variables for where
the target listens, so that the cases of that suite can run against this harness. When both are on main, import that
file instead of keeping this one. Exact bytes stay under the caller's control, which is why this does not use smtplib
or imaplib. Synthetic data only: reserved .test names.
"""
import base64, os, re, socket, ssl, time

E = os.environ
SMTP = (E["TARGET_SMTP_HOST"], int(E["TARGET_SMTP_PORT"]))
SUBMISSION = (E["TARGET_SUBMISSION_HOST"], int(E["TARGET_SUBMISSION_PORT"]))
IMAPS = (E["TARGET_IMAP_HOST"], int(E["TARGET_IMAPS_PORT"]))
PEER, OUTSIDE = "peer.test", "outside.test"
TAG = format(time.time_ns() // 1000000, "x")   # keeps one run's subjects apart from an earlier run's


def accounts(path):
    """address -> (address, credential, organization) from the fixture's accounts.txt."""
    found = {}
    with open(path) as f:
        for line in f:
            if line.strip() and not line.startswith("#"):
                address, credential, organization = line.split()
                found[address] = (address, credential, organization)
    return found


def tls_context():
    """The harness certificates are made at run time and are not checked; the cases test the protocol, not the PKI.
    Nothing below TLS 1.2 is offered."""
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c.check_hostname = False
    c.verify_mode = ssl.CERT_NONE
    c.minimum_version = ssl.TLSVersion.TLSv1_2
    return c


class Smtp:
    def __init__(self, where=None, timeout=20):
        self.s = socket.create_connection(where or SMTP, timeout=timeout)
        self.buf = b""
    def raw(self, data):
        self.s.sendall(data if isinstance(data, bytes) else data.encode())
    def reply(self):
        """One reply, which may have several lines: (code, lines). Code 0 means the server closed the connection."""
        lines = []
        while True:
            while b"\n" not in self.buf:
                try: d = self.s.recv(65536)
                except (ConnectionError, ssl.SSLError, socket.timeout): d = b""
                if not d: return (0, lines)
                self.buf += d
            line, self.buf = self.buf.split(b"\n", 1)
            line = line.rstrip(b"\r").decode("latin1")
            lines.append(line)
            if len(line) < 4 or line[3] != "-": break
        try: return (int(lines[-1][:3]), lines)
        except ValueError: return (-1, lines)
    def cmd(self, line):
        try: self.raw(line + "\r\n")
        except (ConnectionError, ssl.SSLError): return (0, [])
        return self.reply()
    def hello(self, name=PEER):
        self.reply()
        return self.cmd("EHLO " + name)
    def starttls(self, context=None):
        r = self.cmd("STARTTLS")
        if r[0] == 220:
            self.s = (context or tls_context()).wrap_socket(self.s)
            self.buf = b""
        return r
    def auth_plain(self, user, password):
        return self.cmd("AUTH PLAIN " + base64.b64encode(f"\0{user}\0{password}".encode()).decode())
    def close(self):
        try: self.s.close()
        except OSError: pass


def keywords(ehlo):
    """The EHLO keywords of a reply, upper case, without their parameters."""
    return sorted({l[4:].split()[0].split("=")[0].upper() for l in ehlo[1][1:] if len(l) > 4})

def message(sender, rcpt, subject, body="synthetic body\r\n", extra=""):
    return (f"From: <{sender}>\r\nTo: <{rcpt}>\r\nSubject: {subject}\r\nMessage-ID: <{subject}@{sender.split('@')[1]}>\r\n"
            f"Date: Fri, 25 Dec 2026 12:00:00 +0000\r\n{extra}\r\n{body}.\r\n")


class Imap:
    """IMAP over TLS only: Engine A has no IMAP listener without TLS. Returns every untagged line of a command."""
    def __init__(self, user, login=True, timeout=30):
        self.s = tls_context().wrap_socket(socket.create_connection(IMAPS, timeout=timeout))
        self.buf, self.n = b"", 0
        self.greeting = self._line()
        if login:
            r = self.cmd(f'LOGIN "{user[0]}" "{user[1]}"')
            if r[0] != "OK": raise IOError(f"sign-in refused: {r[2]}")
    def _fill(self):
        d = self.s.recv(65536)
        if not d: raise ConnectionError("connection closed")
        self.buf += d
    def _line(self):
        out = b""
        while True:
            while b"\n" not in self.buf: self._fill()
            line, self.buf = self.buf.split(b"\n", 1)
            line += b"\n"; out += line
            m = re.search(rb"\{(\d+)\}\r\n$", line)
            if not m: return out.decode("latin1").rstrip("\r\n")
            n = int(m.group(1))
            while len(self.buf) < n: self._fill()
            out += self.buf[:n]; self.buf = self.buf[n:]
    def cmd(self, text):
        """(status word, untagged lines, tagged line without its tag)."""
        self.n += 1; tag = f"t{self.n}"
        self.s.sendall(f"{tag} {text}\r\n".encode())
        untagged = []
        while True:
            l = self._line()
            if l.startswith(tag + " "):
                rest = l[len(tag) + 1:]
                return rest.split(" ", 1)[0], untagged, rest
            untagged.append(l)
    def close(self):
        try: self.cmd("LOGOUT")
        except (OSError, ssl.SSLError): pass
        try: self.s.close()
        except OSError: pass


def copies(user, subject, folder="INBOX", wait=20, want=1):
    """How many copies of a subject a folder holds, waiting up to wait seconds for the wanted number."""
    end = time.time() + wait
    while True:
        c = Imap(user); n = 0
        if c.cmd(f'EXAMINE "{folder}"')[0] == "OK":
            n = sum(len(l.split()) - 2 for l in c.cmd(f'UID SEARCH SUBJECT "{subject}"')[1] if l.startswith("* SEARCH"))
        c.close()
        if n >= want or time.time() >= end: return n
        time.sleep(0.3)
