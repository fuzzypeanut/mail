"""A revision put to the agents of Engine A over their control link, without Mail's code (PRD 0093, E-7 and E-29 on
K3s, piece 8c-17). Test code only; standard library only.

Mail's adapter does not run on K3s: the chart opens no route from Mail to the agents. What an agent does with a
revision can still be asked there, from the client's pod, with Mail's test certificate: this file says what Mail's
adapter says (src/engine/a/wire.rs), one request and one answer for each connection, and reads the answers. It renders
nothing. The revisions it sends are the rendered one of the run and two copies of it with one change each ("make"),
which are no revisions of Mail's renderer and are never in force anywhere but on the test node.

usage: python -I revise.py make BASE OUT comment|refused|second
       python -I revise.py KEYS stage NUMBER DIRECTORY [--refused PROGRAM=WHY] HOST...
       python -I revise.py KEYS switch NUMBER DIRECTORY [--unanswered PROGRAM] HOST...
       python -I revise.py KEYS renew NUMBER DIRECTORY --refused PROGRAM=WHY HOST...
       python -I revise.py KEYS holds NUMBER DIRECTORY running|idle|any HOST...
  KEYS as for control.py. HOST is PROGRAM or PROGRAM=ADDRESS. DIRECTORY is a revision directory as the renderer's
  writer leaves it; NUMBER is the revision's number, 0 for the one an operator restored into the volumes.

  make     copies BASE to OUT with one change. comment: one comment line more at the end of each program's
           configuration file, so that every program's part is another and every program must read it. refused: the
           one line of the store's configuration that Mail's own live case replaces (mod.rs, CHECKER_REFUSES): a
           boolean that is no boolean, which the store's checker refuses. second: the test network's addresses
           (192.0.2.0/24) become those of the second installation's network (198.51.100.0/24), and nothing else.
  stage    every agent is asked to check and stage its part. All must take it and report it as staged, with what is
           in force unchanged. With --refused: that program must refuse for that reason and the others take it; the
           revision is then discarded where it was staged, as Mail does, a switch to it is asked of every agent and
           must be refused as not staged, and every agent must report exactly what it reported before.
  switch   puts the revision in force wherever it is not, in the order of the HOSTs: a switch where another revision
           is in force, a renewal where this one is. Every agent must do it and report the revision as the one its
           program runs. With --unanswered: that program is asked last, without being asked for a report first, and
           must give no answer within 4 seconds of the connection (an agent that is stopped where it stands).
  renew    one renewal of the lease that names this revision, at every agent, as Mail renews: one revision, the one
           it puts in force. The named program must refuse it for that reason and run nothing; the others must take
           it and run under it.
  holds    every agent must report this revision as the one in force, whole. running: its program runs it under a
           lease, at the latest 15 seconds from now (the keeper may just have been started). idle: no program runs
           and there is no lease. any: whether a program runs is not asked.
"""
import base64, hashlib, json, pathlib, shutil, socket, ssl, struct, sys, time

PORT = 2610
PROGRAMS = ("postfix", "dovecot", "rspamd")
CONFIGURATION = {"postfix": "main.cf", "dovecot": "dovecot.conf", "rspamd": "rspamd.conf"}
COMMENT = b"# tests/engine-a/revise.py: one line that sets nothing, so that this file is another\n"
FIRST, SECOND = b"192.0.2.", b"198.51.100."   # the test networks of the two installations of a move
REFUSED = ("dovecot", b"auth_allow_cleartext = no\n", b"auth_allow_cleartext = perhaps\n")
HANDSHAKE, ANSWER, REPORTS_WITHIN, RUNS_WITHIN = 4, 120, 30, 15


def fail(message):
    sys.exit("FAIL " + message)


def digest(files):
    """wire::digest: SHA-256 over every path and its bytes, each with its length, in path order."""
    found = hashlib.sha256()
    for path, data in sorted(files):
        name = path.encode()
        found.update(struct.pack(">Q", len(name)) + name + struct.pack(">Q", len(data)) + data)
    return found.hexdigest()


def read(directory):
    """Each program's files of a revision directory, by their paths below the program's own directory."""
    parts = {}
    for program in PROGRAMS:
        home = pathlib.Path(directory, program)
        parts[program] = sorted((path.relative_to(home).as_posix(), path.read_bytes()) for path in home.rglob("*") if path.is_file())
        if not parts[program]:
            fail("%s holds no file of %s" % (directory, program))
    return parts


def whole(parts):
    """Revision::hash: the same over every file of the three programs, by its path in the revision."""
    return digest((program + "/" + path, data) for program in PROGRAMS for path, data in parts[program])


def make(base, out, change):
    base, out = pathlib.Path(base), pathlib.Path(out)
    if out.exists():
        shutil.rmtree(out)
    shutil.copytree(base, out)
    if change == "comment":
        for program, name in CONFIGURATION.items():
            path = out / program / name
            data = path.read_bytes()
            path.write_bytes(data + (b"" if data.endswith(b"\n") else b"\n") + COMMENT)
    elif change == "refused":
        program, old, new = REFUSED
        path = out / program / CONFIGURATION[program]
        data = path.read_bytes()
        if data.count(old) != 1:
            fail("%s does not hold the one line this replaces" % path)
        path.write_bytes(data.replace(old, new))
    elif change == "second":
        found = [path for path in out.rglob("*") if path.is_file() and FIRST in path.read_bytes()]
        for path in found:
            path.write_bytes(path.read_bytes().replace(FIRST, SECOND))
        if not found:
            fail("%s names no address of the test network" % base)
    else:
        fail("make BASE OUT comment|refused|second")
    before, after = read(base), read(out)
    if any(digest(before[program]) == digest(after[program]) for program in {"comment": PROGRAMS, "refused": REFUSED[:1], "second": ("rspamd",)}[change]):
        fail("the change left a part as it was")
    (out / "revision.sha256").write_text(whole(after) + "\n")
    print("MADE %s from %s (%s): revision %s" % (out, base, change, whole(after)))


class Link:
    def __init__(self, keys, hosts):
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_3
        self.context.load_verify_locations(keys + "/control-ca/ca.pem")
        self.context.load_cert_chain(keys + "/control/mail/cert.pem", keys + "/control/mail/key.pem")
        self.hosts = [(host.partition("=")[0], host.partition("=")[2] or host.partition("=")[0]) for host in hosts]
        if not self.hosts or any(program not in PROGRAMS for program, _ in self.hosts) or len(dict(self.hosts)) != len(self.hosts):
            fail("HOST is postfix, dovecot or rspamd, each at most once, optionally as PROGRAM=ADDRESS")

    def ask(self, program, request):
        """One request on one connection. None: no answer (nobody connected, no handshake within HANDSHAKE seconds of
        the connection, or no whole answer within ANSWER seconds of it)."""
        document = json.dumps(request).encode()
        raw = None
        try:
            raw = socket.create_connection((dict(self.hosts)[program], PORT), timeout=HANDSHAKE)
            with self.context.wrap_socket(raw, server_hostname="%s.agent.mail-engine-a.internal" % program) as tls:
                raw = None
                tls.settimeout(ANSWER)
                tls.sendall(struct.pack(">I", len(document)) + document)
                data = b""
                while len(data) < 4:
                    more = tls.recv(4 - len(data))
                    if not more:
                        return None
                    data += more
                (length,) = struct.unpack(">I", data)
                body = b""
                while len(body) < length:
                    more = tls.recv(min(65536, length - len(body)))
                    if not more:
                        return None
                    body += more
                return json.loads(body)
        except (OSError, ssl.SSLError, ValueError):
            return None
        finally:
            if raw is not None:
                raw.close()

    def report(self, program):
        """What the agent reports. An agent that started a moment ago may not listen yet: it is asked again, for at
        most REPORTS_WITHIN seconds."""
        began = time.monotonic()
        while True:
            answer = self.ask(program, {"verb": "report"})
            if answer is not None and answer.get("refused") is None and answer["state"]["program"] == program:
                return answer["state"]
            if time.monotonic() - began > REPORTS_WITHIN:
                fail("the agent of %s gave no report within %d seconds: %r" % (program, REPORTS_WITHIN, answer))
            time.sleep(0.5)

    def renew(self, program, number, name):
        """A renewal that is to be taken. An agent starts nothing while the watcher of the lease may still be ending
        the program whose lease was over, and answers "failed" until then: it is asked again, for at most 10 seconds."""
        began = time.monotonic()
        while True:
            answer = self.ask(program, {"verb": "renew", "revision": number, "hash": name})
            if said(answer) != "failed" or time.monotonic() - began > 10:
                return answer
            time.sleep(0.5)

    def reports(self):
        return dict((program, self.report(program)) for program, _ in self.hosts)


def said(answer):
    return "no answer" if answer is None else (answer.get("refused") or "done")


def line(program, state):
    current = state["current"] or {}
    return "%s current=%s hash=%s running=%s leased=%s lapses=%s staged=%s" % (
        program, current.get("revision"), (current.get("hash") or "")[:12], state["running"], state["leased"], state["lapses"],
        ",".join(str(named["revision"]) for named in state["staged"]) or "none")


def expectation(arguments, option):
    """--refused PROGRAM=WHY or --unanswered PROGRAM, taken out of the arguments."""
    if option not in arguments:
        return None, arguments
    at = arguments.index(option)
    if at + 1 >= len(arguments):
        fail("%s needs a value" % option)
    return arguments[at + 1], arguments[:at] + arguments[at + 2:]


def main(argv):
    if len(argv) == 5 and argv[1] == "make":
        return make(argv[2], argv[3], argv[4])
    if len(argv) < 6 or argv[2] not in ("stage", "switch", "renew", "holds") or not argv[3].isdigit():
        sys.exit("usage:" + __doc__.split("usage:")[1])
    keys, command, number, directory, rest = argv[1], argv[2], int(argv[3]), argv[4], argv[5:]
    parts = read(directory)
    name = whole(parts)
    recorded = pathlib.Path(directory, "revision.sha256")
    if recorded.is_file() and recorded.read_text().strip() != name:
        fail("%s names the revision %s, its files are %s" % (recorded, recorded.read_text().strip(), name))
    named = dict((program, {"revision": number, "hash": name, "part": digest(parts[program])}) for program in PROGRAMS)
    refused, rest = expectation(rest, "--refused")
    unanswered, rest = expectation(rest, "--unanswered")
    state = None
    if command == "holds":
        state, rest = rest[0], rest[1:]
        if state not in ("running", "idle", "any"):
            fail("holds NUMBER DIRECTORY running|idle|any HOST...")
    link = Link(keys, rest)
    programs = [program for program, _ in link.hosts]
    if refused is not None and (refused.partition("=")[0] not in programs or not refused.partition("=")[2]):
        fail("--refused names one of the HOSTs and a reason")
    if unanswered is not None and unanswered not in programs:
        fail("--unanswered names one of the HOSTs")
    errors = []

    if command == "holds":
        # "running" is asked when the keeper has just been started: a program whose first lease, the one its switch
        # gave it, was over before the keeper's first renewal is started again by that renewal. So the agents are
        # asked until all three run the revision under a lease, for at most RUNS_WITHIN seconds; then what they
        # report is judged. "idle" and "any" are judged at once.
        began = time.monotonic()
        while True:
            reports = link.reports()
            if state != "running" or time.monotonic() - began > RUNS_WITHIN or all(
                    found["running"] and found["leased"] and found["loaded"] == named[program] for program, found in reports.items()):
                break
            time.sleep(0.5)
        for program, found in reports.items():
            print("HOLDS " + line(program, found))
            if found["current"] != named[program] or not found["intact"]:
                errors.append("%s: revision %d (%s) is not in force whole: %s" % (program, number, name[:12], line(program, found)))
            elif state == "running" and not (found["running"] and found["leased"] and found["loaded"] == named[program]):
                errors.append("%s: its program does not run revision %d under a lease: %s, loaded %r" % (program, number, line(program, found), found["loaded"]))
            elif state == "idle" and (found["running"] or found["leased"]):
                errors.append("%s: a program runs, or there is a lease, although nobody renews: %s" % (program, line(program, found)))

    elif command == "stage":
        before = link.reports()
        answers = {}
        for program in programs:
            files = [{"path": path, "content": base64.b64encode(data).decode()} for path, data in parts[program]]
            answers[program] = link.ask(program, dict(named[program], verb="stage", files=files))
            print("STAGE %s revision %d: %s" % (program, number, said(answers[program])))
        if refused is None:
            for program in programs:
                found = answers[program] and answers[program]["state"]
                if said(answers[program]) != "done":
                    errors.append("%s did not stage revision %d: %s" % (program, number, said(answers[program])))
                elif found["current"] != before[program]["current"]:
                    errors.append("%s: staging changed what is in force: %s" % (program, line(program, found)))
                elif named[program] not in found["staged"] and found["current"] != named[program]:
                    errors.append("%s does not report revision %d as staged: %s" % (program, number, line(program, found)))
        else:
            who, _, why = refused.partition("=")
            for program in programs:
                expected = why if program == who else "done"
                if said(answers[program]) != expected:
                    errors.append("%s answered \"%s\" to the stage of revision %d, expected \"%s\"" % (program, said(answers[program]), number, expected))
            # Mail discards a revision that not every agent staged, and never asks for a switch to it. Here the switch
            # is asked all the same: no agent holds the revision, so none can put it in force.
            for program in programs:
                if program != who:
                    answer = link.ask(program, {"verb": "discard", "revision": number, "hash": name})
                    print("DISCARD %s revision %d: %s" % (program, number, said(answer)))
                    if said(answer) != "done":
                        errors.append("%s did not discard revision %d: %s" % (program, number, said(answer)))
            for program in programs:
                answer = link.ask(program, {"verb": "switch", "revision": number, "hash": name})
                print("SWITCH %s revision %d: %s" % (program, number, said(answer)))
                if said(answer) != "not-staged":
                    errors.append("%s answered \"%s\" to a switch to the refused revision %d, expected \"not-staged\"" % (program, said(answer), number))
            after = link.reports()
            for program in programs:
                print("AFTER " + line(program, after[program]))
                if after[program] != before[program]:
                    errors.append("%s reports something else after the refused revision: %r, before %r" % (program, after[program], before[program]))

    elif command == "switch":
        order = [program for program in programs if program != unanswered] + ([unanswered] if unanswered else [])
        for program in order:
            if program == unanswered:
                answer = link.ask(program, {"verb": "switch", "revision": number, "hash": name})
                print("SWITCH %s revision %d: %s" % (program, number, said(answer)))
                if answer is not None:
                    errors.append("%s answered the switch although its agent is stopped where it stands: %s" % (program, said(answer)))
                continue
            verb = "renew" if link.report(program)["current"] == named[program] else "switch"
            answer = link.renew(program, number, name) if verb == "renew" else link.ask(program, {"verb": verb, "revision": number, "hash": name})
            print("%s %s revision %d: %s" % (verb.upper(), program, number, said(answer)))
            found = answer and answer["state"]
            if said(answer) != "done":
                errors.append("%s did not put revision %d in force (%s): %s" % (program, number, verb, said(answer)))
            elif found["current"] != named[program] or not found["intact"]:
                errors.append("%s: revision %d is not in force whole after the %s: %s" % (program, number, verb, line(program, found)))
            # A program whose lease before was over while it switched is stopped and started again by its agent, and
            # may not run at the moment of the answer; what runs must run this revision, and a renewal starts it.
            elif (found["running"] or verb == "renew") and not (found["running"] and found["loaded"] == named[program]):
                errors.append("%s: its program does not run revision %d after the %s: %s, loaded %r" % (program, number, verb, line(program, found), found["loaded"]))

    elif command == "renew":
        if refused is None:
            fail("renew NUMBER DIRECTORY --refused PROGRAM=WHY HOST...")
        who, _, why = refused.partition("=")
        for program in programs:
            answer = link.renew(program, number, name) if program != who else link.ask(program, {"verb": "renew", "revision": number, "hash": name})
            print("RENEW %s revision %d: %s" % (program, number, said(answer)))
            found = answer and answer["state"]
            if said(answer) != (why if program == who else "done"):
                errors.append("%s answered \"%s\" to a renewal of revision %d, expected \"%s\"" % (program, said(answer), number, why if program == who else "done"))
            elif program == who and (found["running"] or found["leased"] or found["current"] == named[program]):
                errors.append("%s runs a program, or holds a lease, after it refused the renewal: %s" % (program, line(program, found)))
            elif program != who and not (found["running"] and found["leased"] and found["loaded"] == named[program]):
                errors.append("%s does not run revision %d under the lease it took: %s" % (program, number, line(program, found)))

    for error in errors:
        print("ERROR " + error)
    if errors:
        fail("%d departures (%s of revision %d)" % (len(errors), command, number))


if __name__ == "__main__":
    main(sys.argv)
