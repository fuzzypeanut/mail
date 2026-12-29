"""The conformance harness of PRD 0093, E-24: one transcript file, two targets, and for each transcript PASS, FAIL or
an approved difference with the decision it cites. Test code only; standard library only.

A transcript is a recorded exchange with its expected results: what is sent to a listener, line by line, and the
status each line must be answered with. The first target is the one whose behaviour is the expected one (Engine A).

  - It must give every status the transcript records. If it does not, the transcript or the target's configuration
    is defective, and the transcript blocks both targets (PRD 0093, "How Engine B replaces Engine A").
  - The second target must give, at every step, exactly what the first gave: the status and, where a step says
    "keep", the words the answer announces.
  - A difference passes only when the approved list names the second target, the transcript, the step and exactly
    what was observed, with a decision of PRD 0093's register. An entry whose difference does not appear is an error:
    the list describes nothing that is not there.

usage: python -I conformance.py run TRANSCRIPTS TARGET_ENV ACCOUNTS NAME OUT
       python -I conformance.py judge TRANSCRIPTS DIFFERENCES PRD FIRST_OUT SECOND_OUT

"run" is done once beside each target, on that target's own network, and writes what it observed. TARGET_ENV is the
target.env of tests/engine-a/harness.sh; ACCOUNTS holds "address credential organization" lines, of which the first
is the member of the transcripts. "judge" needs no target.
"""
import base64, json, pathlib, re, socket, ssl, sys

LISTENERS = {"receive": ("SMTP", "smtp"), "submission": ("SUBMISSION", "smtp"), "imap": ("IMAP", "imap")}
WITHIN = 30


def fail(message):
    sys.exit("FAIL " + message)


def load(path):
    """The transcripts, refused unless every one of them says what it expects."""
    document = json.loads(pathlib.Path(path).read_text())
    if document.get("version") != 1 or not document.get("transcripts"):
        fail("%s is not a transcript file of version 1" % path)
    seen = set()
    for transcript in document["transcripts"]:
        if set(transcript) != {"id", "what", "listener", "steps"} or transcript["listener"] not in LISTENERS or not re.fullmatch(r"[a-z0-9-]+", transcript["id"]):
            fail("a transcript has an identifier, what it shows, a listener of %s and steps: %r" % (", ".join(LISTENERS), transcript.get("id")))
        if transcript["id"] in seen or not transcript["steps"]:
            fail("the transcript %s is there twice or has no step" % transcript["id"])
        seen.add(transcript["id"])
        for step in transcript["steps"]:
            if not set(step) <= {"send", "tls", "expect", "keep"} or not isinstance(step.get("expect"), str) or ("send" in step and "tls" in step):
                fail("%s: a step sends one text or starts TLS, and says what status it expects: %r" % (transcript["id"], step))
    return document["transcripts"]


class Session:
    """One connection. A status is the reply code of SMTP, or OK, NO, BAD or BYE of IMAP; "closed" when the target
    closed the connection instead of answering."""

    def __init__(self, protocol, host, port):
        self.protocol, self.tag = protocol, 0
        self.socket = socket.create_connection((host, port), timeout=WITHIN)
        if protocol == "imap":
            self.secure()
        self.file = self.socket.makefile("rb")

    def secure(self):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)   # the run's own test certificate: the protocol is asked here, not the PKI
        context.check_hostname, context.verify_mode, context.minimum_version = False, ssl.CERT_NONE, ssl.TLSVersion.TLSv1_2
        self.socket = context.wrap_socket(self.socket)

    def line(self):
        try:
            return self.file.readline(1 << 20).decode("latin1").rstrip("\r\n")
        except (OSError, ssl.SSLError):
            return ""

    def reply(self, greeting=False):
        lines = []
        while True:
            line = self.line()
            if not line:
                return "closed", lines
            lines.append(line)
            if self.protocol == "smtp":
                if len(line) < 4 or line[3] != "-":
                    return line[:3], lines
            elif greeting or line.startswith("a%d " % self.tag) or line.startswith("+"):
                words = line.split(" ")
                return "+" if words[0] == "+" else (words[1].upper() if len(words) > 1 else ""), lines

    def send(self, text):
        if self.protocol == "imap" and not text.startswith("="):
            self.tag += 1
            text = "a%d %s" % (self.tag, text)
        text = text.removeprefix("=")   # a line of its own, without a tag
        try:
            self.socket.sendall(text.replace("\n", "\r\n").encode() + b"\r\n")
        except (OSError, ssl.SSLError):
            return "closed", []
        return self.reply()


def words(kind, protocol, lines):
    """What an answer announces: the names of its extensions or capabilities, in no order; or, of the untagged lines, which kinds."""
    if kind == "announced":
        if protocol == "smtp":
            return sorted(line[4:].upper() for line in lines[1:])
        return sorted({word.upper() for line in lines if line.upper().startswith("* CAPABILITY ") for word in line.split(" ")[2:]})
    if kind == "untagged":
        found = {}
        for line in lines:
            if line.startswith("* "):
                name = next((word for word in line[2:].split(" ") if not word.isdigit()), "").upper()
                found[name] = found.get(name, 0) + 1
        return found
    fail("a step keeps announced or untagged, not %r" % kind)


def run(transcripts, target_env, accounts, name, out):
    target = dict(line.split("=", 1) for line in pathlib.Path(target_env).read_text().splitlines() if "=" in line)
    member = next(line.split() for line in pathlib.Path(accounts).read_text().splitlines() if line.strip() and not line.startswith("#"))
    values = {"{member}": member[0], "{secret}": member[1], "{domain}": member[0].split("@")[1],
              "{plain}": base64.b64encode(("\0%s\0%s" % (member[0], member[1])).encode()).decode(), "{wrong}": base64.b64encode(("\0%s\0synthetic-wrong-guess" % member[0]).encode()).decode()}
    observed = {}
    for transcript in load(transcripts):
        listener, protocol = LISTENERS[transcript["listener"]]
        steps = observed.setdefault(transcript["id"], [])
        try:
            session = Session(protocol, target["TARGET_%s_HOST" % listener], int(target["TARGET_IMAPS_PORT" if protocol == "imap" else "TARGET_%s_PORT" % listener]))
        except (OSError, ssl.SSLError):
            steps.append({"status": "closed"})
            continue
        for step in transcript["steps"]:
            if step.get("tls"):
                status, lines = session.send("STARTTLS")
                if status == "220":
                    session.secure()
                    session.file = session.socket.makefile("rb")
            elif "send" in step:
                text = step["send"]
                for name_, value in values.items():
                    text = text.replace(name_, value)
                status, lines = session.send(text)
            else:
                status, lines = session.reply(greeting=True)
            steps.append(dict({"status": status}, **({"kept": words(step["keep"], protocol, lines)} if "keep" in step else {})))
            if status == "closed":
                break
        session.socket.close()
    pathlib.Path(out).write_text(json.dumps({"target": name, "observed": observed}, indent=1, sort_keys=True) + "\n")
    print("OBSERVED %s: %d transcripts" % (name, len(observed)))


def decisions(prd):
    """The numbers of the owner decision register."""
    register = pathlib.Path(prd).read_text().split("## Owner decision register", 1)
    return {int(number) for number in re.findall(r"^(\d+)\. \*\*", register[1].split("\n## ", 1)[0], re.M)} if len(register) == 2 else set()


def judge(transcripts, differences, prd, first, second):
    transcripts = load(transcripts)
    first, second = (json.loads(pathlib.Path(path).read_text()) for path in (first, second))
    if first["target"] == second["target"]:
        fail("both observations are of %s: two targets are compared" % first["target"])
    known, approved = decisions(prd), {}
    for entry in json.loads(pathlib.Path(differences).read_text()):
        if set(entry) != {"target", "transcript", "step", "observed", "decision", "why"} or not entry["why"]:
            fail("an approved difference names the target, the transcript, the step, what is observed, the decision and why: %r" % entry)
        if entry["decision"] not in known:
            fail("the difference in %s cites decision %r, which is not in the register" % (entry["transcript"], entry["decision"]))
        if entry["target"] == second["target"]:
            approved[(entry["transcript"], entry["step"])] = entry
    counts = {"PASS": 0, "FAIL": 0, "APPROVED DIFFERENCE": 0}
    for transcript in transcripts:
        name, steps = transcript["id"], transcript["steps"]
        ours, theirs = first["observed"].get(name, []), second["observed"].get(name, [])
        wrong, cited = [], []
        for at, step in enumerate(steps):
            mine, other = (seen[at] if at < len(seen) else None for seen in (ours, theirs))
            if mine is None or mine["status"] != step["expect"]:
                wrong.append("step %d: %s, whose behaviour is the expected one, gave %s and not %s: the transcript or its configuration is defective, for both targets" % (at + 1, first["target"], mine, step["expect"]))
                break
            if mine != other:
                entry = approved.pop((name, at + 1), None)
                if entry is not None and entry["observed"] == other:
                    cited.append("step %d: decision %d (%s)" % (at + 1, entry["decision"], entry["why"]))
                else:
                    wrong.append("step %d: %s gave %s, %s gave %s" % (at + 1, first["target"], mine, second["target"], other))
        verdict = "FAIL" if wrong else "APPROVED DIFFERENCE" if cited else "PASS"
        counts[verdict] += 1
        print("%s %s%s" % (verdict, name, ": " + "; ".join(wrong or cited) if wrong or cited else ""))
    for name, step in sorted(approved):
        print("ERROR the approved difference in %s, step %d, is not there" % (name, step))
    print("SUMMARY %s against %s: %d passed, %d approved differences, %d failed" % (second["target"], first["target"], counts["PASS"], counts["APPROVED DIFFERENCE"], counts["FAIL"]))
    if counts["FAIL"] or approved:
        sys.exit(1)


if __name__ == "__main__":
    command, arguments = (sys.argv[1] if len(sys.argv) > 1 else ""), sys.argv[2:]
    if (command, len(arguments)) not in (("run", 5), ("judge", 5)):
        sys.exit(__doc__.split("\n\n")[-2])
    {"run": run, "judge": judge}[command](*arguments)
