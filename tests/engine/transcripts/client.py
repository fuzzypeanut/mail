"""Raw SMTP and IMAP clients for the transcript suite, and the control channel to the target's adapter.

The target is given by host and port in TARGET_* variables (see README.md). Exact bytes are under the case's control,
which is why this does not use smtplib or imaplib. Synthetic data only: reserved .test names.
"""
import base64, os, re, socket, ssl, time

E = os.environ
SMTP = (E["TARGET_SMTP_HOST"], int(E["TARGET_SMTP_PORT"]))
SUBMISSION = (E["TARGET_SUBMISSION_HOST"], int(E["TARGET_SUBMISSION_PORT"]))
IMAP = (E["TARGET_IMAP_HOST"], int(E["TARGET_IMAP_PORT"]))
IMAPS = (E["TARGET_IMAP_HOST"], int(E["TARGET_IMAPS_PORT"]))
SIEVE = (E["TARGET_SIEVE_HOST"], int(E["TARGET_SIEVE_PORT"]))
DOMAIN, PEER, OUTSIDE = "example.test", "peer.test", "outside.test"
ACCOUNTS = dict(line.split() for line in open(os.path.join(os.path.dirname(__file__), "accounts.txt"))
                if line.strip() and not line.startswith("#"))
def account(name): return (f"{name}@{DOMAIN}", ACCOUNTS[f"{name}@{DOMAIN}"])
ALICE, BOB, CAROL, DAVE = account("alice"), account("bob"), account("carol"), account("dave")
TAG = format(time.time_ns() // 1000000, "x")   # keeps one run's subjects and folders apart from an earlier run's


def tls_context(only=None):
    """The fixture certificates are made at run time and are not checked; the suite tests the protocol, not the PKI."""
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c.check_hostname = False
    c.verify_mode = ssl.CERT_NONE
    if only:
        c.minimum_version = c.maximum_version = only
        c.set_ciphers("ALL:@SECLEVEL=0")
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
                except (ConnectionError, ssl.SSLError): d = b""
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
    return (f"From: <{sender}>\r\nTo: <{rcpt}>\r\nSubject: {subject}\r\nMessage-ID: <{subject}@{PEER}>\r\n"
            f"Date: Thu, 24 Dec 2026 12:00:00 +0000\r\n{extra}\r\n{body}.\r\n")

def send(rcpt, subject, sender=f"sender@{PEER}"):
    """One message from an outside peer on the SMTP port. Returns (stage that gave the final reply, code)."""
    c = Smtp()
    try:
        c.hello()
        for stage, line, want in (("mail", f"MAIL FROM:<{sender}>", 250), ("rcpt", f"RCPT TO:<{rcpt}>", 250), ("data", "DATA", 354)):
            r = c.cmd(line)
            if r[0] != want: return (stage, r[0])
        c.raw(message(sender, rcpt, subject))
        return ("end-of-data", c.reply()[0])
    finally:
        c.close()


class Imap:
    """Returns every untagged line of a command, so that a case can read exact server data."""
    def __init__(self, user=ALICE, tls=True, login=True, timeout=30):
        s = socket.create_connection(IMAPS if tls else IMAP, timeout=timeout)
        self.s = tls_context().wrap_socket(s) if tls else s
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
    def cmd(self, text, literal=None):
        """(status word, untagged lines, tagged line without its tag)."""
        self.n += 1; tag = f"t{self.n}"
        self.s.sendall(f"{tag} {text}\r\n".encode())
        untagged = []
        while True:
            l = self._line()
            if l.startswith("+") and literal is not None:
                self.s.sendall(literal + b"\r\n"); literal = None; continue
            if l.startswith(tag + " "):
                rest = l[len(tag) + 1:]
                return rest.split(" ", 1)[0], untagged, rest
            untagged.append(l)
    def append(self, folder, subject, flags="", to=ALICE[0]):
        msg = (f"From: <a@{PEER}>\r\nTo: <{to}>\r\nSubject: {subject}\r\nMessage-ID: <{subject}@{PEER}>\r\n"
               f"Date: Thu, 24 Dec 2026 12:00:00 +0000\r\n\r\nbody {subject}\r\n").encode()
        st, un, tagged = self.cmd(f'APPEND "{folder}" ({flags}) {{{len(msg)}}}', literal=msg)
        m = re.search(r"APPENDUID (\d+) (\d+)", tagged)
        return st, (int(m.group(2)) if m else None), tagged
    def close(self):
        try: self.cmd("LOGOUT")
        except (OSError, ssl.SSLError): pass
        try: self.s.close()
        except OSError: pass


def subjects(user, folder="INBOX", prefix=""):
    """subject -> number of copies in one folder, read through a fresh session."""
    c = Imap(user); found = {}
    st, un, tagged = c.cmd(f'EXAMINE "{folder}"')
    if st == "OK" and not any(l == "* 0 EXISTS" for l in un):
        st, un, tagged = c.cmd("UID FETCH 1:* (BODY.PEEK[HEADER.FIELDS (SUBJECT)])")
        for l in un:
            m = re.search(r"Subject: (\S+)", l)
            if m and m.group(1).startswith(prefix): found[m.group(1)] = found.get(m.group(1), 0) + 1
    c.close()
    return found

def copies(user, subject, folder="INBOX", wait=15, want=1):
    """How many copies of a subject a folder holds, waiting up to wait seconds for the wanted number."""
    end = time.time() + wait
    while True:
        c = Imap(user); n = 0
        if c.cmd(f'EXAMINE "{folder}"')[0] == "OK":
            n = sum(len(l.split()) - 2 for l in c.cmd(f'UID SEARCH SUBJECT "{subject}"')[1] if l.startswith("* SEARCH"))
        c.close()
        if n >= want or time.time() >= end: return n
        time.sleep(0.3)

def absent(user, subject, folder="INBOX", secs=3):
    """Copies of a subject after giving a delivery that should not happen secs seconds to happen."""
    time.sleep(secs)
    return copies(user, subject, folder, wait=0)

def snapshot(folder="INBOX", user=ALICE):
    """UIDVALIDITY, UIDNEXT, HIGHESTMODSEQ and uid -> (subject, flags) of a folder, through a fresh session."""
    c = Imap(user)
    st, un, tagged = c.cmd(f'SELECT "{folder}" (CONDSTORE)')
    text = "\n".join(un) + "\n" + tagged
    def g(k):
        m = re.search(k + r" (\d+)", text); return int(m.group(1)) if m else None
    m = re.search(r"\* (\d+) EXISTS", text)
    info = dict(uidvalidity=g("UIDVALIDITY"), uidnext=g("UIDNEXT"), highestmodseq=g("HIGHESTMODSEQ"), exists=int(m.group(1)) if m else None)
    msgs, order = {}, []
    if info["exists"]:
        st, un, tagged = c.cmd("UID FETCH 1:* (UID FLAGS BODY.PEEK[HEADER.FIELDS (SUBJECT)])")
        for l in un:
            mu = re.search(r"UID (\d+)", l); ms = re.search(r"Subject: (\S+)", l); mf = re.search(r"FLAGS \(([^)]*)\)", l)
            if mu:
                uid = int(mu.group(1)); order.append(uid)
                msgs[uid] = (ms.group(1) if ms else "", sorted(f for f in (mf.group(1).split() if mf else []) if f != "\\Recent"))
    c.close()
    info["msgs"], info["order"] = msgs, order
    return info


_requests = 0
def control(*words, timeout=180, poll=0.05):
    """Asks the runner on the host to call the adapter (kill, restart, disable, revoke, settle, queued).
    Returns (exit code, output). The client container has no access to Docker; the runner checks every word.
    The answer is looked for every poll seconds, so the verb's return is seen at most that much late."""
    global _requests
    _requests += 1
    n = f"{os.getpid()}-{_requests}"
    with open(f"/ctl/tmp.{n}", "w") as f: f.write(" ".join(words) + "\n")
    os.rename(f"/ctl/tmp.{n}", f"/ctl/req.{n}")
    end = time.time() + timeout
    while time.time() < end:
        try:
            with open(f"/ctl/rsp.{n}") as f: lines = f.read().split("\n")
            return int(lines[0]), "\n".join(lines[1:]).strip()
        except (FileNotFoundError, ValueError):
            time.sleep(poll)
    raise TimeoutError("the adapter did not answer: " + " ".join(words))
