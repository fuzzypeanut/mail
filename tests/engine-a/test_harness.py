"""Self-tests of the Engine A harness's own parts, without a network: the test resolver, the DKIM verifier and the
signer the peer uses, the reading of a revision directory and of the filter's log, and the reachability test's probe
and judgement (E-20: a published port fails it). Each has a case that must fail. Run by tests/engine-a.sh in the pinned Python image.
usage: python -I -B test_harness.py
"""
import base64, contextlib, http.client, importlib, http.server, io, json, os, pathlib, shutil, socket, subprocess, sys, tempfile, threading, time, types, unittest
from unittest import mock
HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parents[1] / "tools/engine"))
import definitions, dkim, dns, provider, reach, revise, tool

ZONE = {"zones": ["example.test", "peer.test", "unreachable.test"], "failing": ["unreachable.test"], "records": {
    "unreachable.test": {"TXT": ["v=spf1 -all"]},
    "example.test": {"MX": [[10, "mail.example.test"]]}, "mail.example.test": {"A": ["192.0.2.7"]},
    "long._domainkey.example.test": {"TXT": ["v=DKIM1; k=rsa; p=" + "A" * 400]}}}


class Resolver(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.work = tempfile.mkdtemp()
        pathlib.Path(cls.work, "zone.json").write_text(json.dumps(ZONE))
        thread = threading.Thread(target=dns.main, args=(["dns.py", cls.work + "/zone.json", cls.work + "/queries.log", "127.0.0.1"],), daemon=True)
        thread.start()
        for _ in range(50):
            try:
                dkim.lookup("example.test", "MX", "127.0.0.1", timeout=0.2)
                break
            except OSError:
                time.sleep(0.1)

    def test_answers_inside_its_zones(self):
        self.assertEqual(dkim.lookup("example.test", "MX", "127.0.0.1"), (0, [(10, "mail.example.test")]))
        self.assertEqual(dkim.lookup("mail.example.test", "A", "127.0.0.1"), (0, ["192.0.2.7"]))
        self.assertEqual(dkim.lookup("long._domainkey.example.test", "TXT", "127.0.0.1"), (0, ["v=DKIM1; k=rsa; p=" + "A" * 400]))
        self.assertEqual(dkim.lookup("mail.example.test", "MX", "127.0.0.1"), (0, []))
        self.assertEqual(dkim.lookup("missing.example.test", "A", "127.0.0.1"), (3, []))

    def test_fails_every_query_for_a_failing_zone(self):
        # Whatever the zone holds: the asker learns nothing, as from name servers that do not answer.
        for name, kind in (("unreachable.test", "TXT"), ("_dmarc.unreachable.test", "TXT"), ("unreachable.test", "MX"), ("sel._domainkey.unreachable.test", "TXT")):
            self.assertEqual(dkim.lookup(name, kind, "127.0.0.1"), (2, []), name)
        self.assertEqual(dkim.lookup("notunreachable.test", "TXT", "127.0.0.1"), (5, []))
        log = [json.loads(line) for line in pathlib.Path(self.work, "queries.log").read_text().splitlines()]
        self.assertIn({"answers": 0, "from": "127.0.0.1", "name": "_dmarc.unreachable.test", "rcode": "SERVFAIL", "type": "TXT"}, log)

    def test_refuses_every_other_name_and_logs_it(self):
        for name in ("example.invalid", "test", "notexample.test", "example.test.invalid"):
            self.assertEqual(dkim.lookup(name, "A", "127.0.0.1"), (5, []), name)
        log = [json.loads(line) for line in pathlib.Path(self.work, "queries.log").read_text().splitlines()]
        self.assertIn({"answers": 0, "from": "127.0.0.1", "name": "example.invalid", "rcode": "REFUSED", "type": "A"}, log)

    def test_has_no_way_to_ask_another_server(self):
        source = (HERE / "dns.py").read_text()
        self.assertEqual(source.count("socket.socket("), 1)       # the listener, and nothing else
        self.assertNotIn("connect", source)


class Verifier(unittest.TestCase):
    def test_a_message_without_a_signature_is_not_passed(self):
        self.assertEqual(dkim.verify(b"From: <a@peer.test>\r\n\r\nbody\r\n", "127.0.0.1")["result"], "none")

    def test_a_signature_it_cannot_check_fails(self):
        for header in (b"v=1; a=rsa-sha1; d=example.test; s=x; h=from; bh=AAAA; b=AAAA",
                       b"v=1; a=rsa-sha256; d=example.test; s=x; h=to; bh=AAAA; b=AAAA",
                       b"v=1; a=rsa-sha256; d=example.test; s=x; h=from; bh=AAAA; b=AAAA"):
            result = dkim.verify(b"DKIM-Signature: " + header + b"\r\nFrom: <a@example.test>\r\n\r\nbody\r\n", "127.0.0.1")
            self.assertEqual(result["result"], "fail", header)

    def test_relaxed_forms(self):
        self.assertEqual(dkim._relaxed_field(b"SUBJect:  a \t b\r\n\t c  "), b"subject:a b c")
        self.assertEqual(dkim._body(b"a  b \r\n\r\n\r\n", "relaxed"), b"a b\r\n")
        self.assertEqual(dkim._body(b"", "simple"), b"\r\n")


    def test_what_the_signer_signs_verifies_and_a_changed_copy_does_not(self):
        work = tempfile.mkdtemp()
        subprocess.run(["openssl", "genrsa", "-out", work + "/key", "2048"], check=True, capture_output=True)
        public = subprocess.run(["openssl", "rsa", "-in", work + "/key", "-pubout", "-outform", "DER"], check=True, capture_output=True).stdout
        asked, real = [], dkim.lookup
        def lookup(name, kind, resolver, timeout=5):
            asked.append((name, kind))
            return 0, ["v=DKIM1; k=rsa; p=" + base64.b64encode(public).decode()]
        dkim.lookup = lookup
        try:
            message = b"From: <a@peer.test>\r\nTo: <b@example.test>\r\nSubject: s\r\nMessage-ID: <s@peer.test>\r\n\r\nbody  text \r\n\r\n"
            signed = dkim.sign(message, "peer.test", "peer-test-2026", work + "/key")
            self.assertTrue(signed.endswith(message) and signed.startswith(b"DKIM-Signature: "))
            self.assertEqual(dkim.verify(signed, "192.0.2.53")["result"], "pass")
            self.assertEqual(asked, [("peer-test-2026._domainkey.peer.test", "TXT")])
            self.assertEqual(dkim.verify(signed.replace(b"body", b"other"), "192.0.2.53")["result"], "fail")
            self.assertEqual(dkim.verify(signed.replace(b"<a@peer.test>", b"<c@peer.test>"), "192.0.2.53")["result"], "fail")
        finally:
            dkim.lookup = real


# The revision the harness runs: the expected tree of the renderer's two-organization fixture.
RENDERED = HERE.parent / "engine/render-fixtures/two-organizations/expected"


class Revision(unittest.TestCase):
    def plan(self, change=None, plant=None):
        work = tempfile.mkdtemp()
        shutil.copytree(RENDERED, work + "/revision")
        if plant:
            pathlib.Path(work, "revision", plant[0]).write_text(plant[1])
        if change:
            path, old, new = change
            target = pathlib.Path(work, "revision", path)
            self.assertIn(old, target.read_text())
            target.write_text(target.read_text().replace(old, new))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            tool.plan(work + "/revision")
        return dict(line.split("=", 1) for line in out.getvalue().splitlines())

    def test_the_fixture(self):
        self.assertEqual(self.plan(), {
            "PLAN_HOSTNAME": "mail.example.test", "PLAN_DOMAINS": "example.test,second.test", "PLAN_SMTP_PORT": "2525",
            "PLAN_SUBMISSION_PORT": "2587", "PLAN_IMAPS_PORT": "10993", "PLAN_RESOLVER": "192.0.2.53",
            "PLAN_MESSAGE_BYTES": "26214400", "PLAN_DKIM": "example.test:example-test-2026"})

    def test_refusals(self):
        # A key is read from the workload's own operator secret and from nowhere else, least of all the revision.
        for change in (("postfix/main.cf", "/secrets/tls/key.pem", "/revision/secrets/tls/key.pem"),
                       ("postfix/main.cf", "/secrets/tls/key.pem", "/secrets/dkim/key.pem"),
                       ("postfix/main.cf", "/secrets/tls/key.pem", "/var/spool/postfix/key.pem"),
                       ("dovecot/dovecot.conf", "ssl_server_key_file = /secrets/tls/key.pem", "ssl_server_key_file = /revision/current/dovecot/key.pem"),
                       ("dovecot/dovecot.conf", "ssl_server_cert_file = /secrets/tls/cert.pem", "ssl_server_cert_file = /secrets/cert.pem"),
                       ("rspamd/rspamd.conf", "/secrets/dkim/", "/revision/current/rspamd/"),
                       ("rspamd/rspamd.conf", "/secrets/dkim/", "/secrets/tls/"),
                       ("postfix/virtual_domains", "second.test hosted", "peer.test hosted"),
                       ("postfix/virtual_domains", "second.test hosted", "second.example hosted"),
                       ("postfix/main.cf", "myhostname = mail.example.test", "myhostname = mail.second.example"),
                       ("postfix/master.cf", "2525 inet", "25 inet"),
                       ("dovecot/dovecot.conf", "port = 10993", "port = 993")):
            with self.assertRaises(SystemExit, msg=change) as refused, contextlib.redirect_stderr(io.StringIO()):
                self.plan(change)
            self.assertTrue(str(refused.exception).startswith("FAIL "), change)

    def test_a_revision_that_holds_a_key_is_refused(self):
        for plant in (("rspamd/example-test-2026.key", "-----BEGIN PRIVATE KEY-----\nsynthetic marker, not a key\n"),
                      ("postfix/cert.pem", "synthetic marker, not a certificate\n"),
                      ("dovecot/note", "-----BEGIN CERTIFICATE-----\n")):
            with self.assertRaises(SystemExit, msg=plant) as refused, contextlib.redirect_stderr(io.StringIO()):
                self.plan(plant=plant)
            self.assertIn("holds key material", str(refused.exception), plant)

    def test_a_secret_in_a_log_is_found_and_not_repeated(self):
        import base64
        work = pathlib.Path(tempfile.mkdtemp())
        (work / "logs").mkdir(); (work / "secrets").mkdir()
        (work / "accounts.txt").write_text("# a comment\nolivia@example.test synthetic-credential-olivia org-first\n")
        body = [base64.b64encode(bytes([n]) * 48).decode() for n in range(3)]
        (work / "secrets/key.pem").write_text("-----BEGIN PRIVATE KEY-----\n" + "\n".join(body) + "\n-----END PRIVATE KEY-----\n")
        def search(line):
            (work / "logs/store.log").write_text(line + "\n")
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as said:
                tool.leaks(work / "logs", work / "accounts.txt", work / "secrets")
            return said.getvalue()
        good = "imap-login: Login: user=<olivia@example.test>, method=PLAIN, a synthetic body, synthetic-e8-whole"
        search(good)
        signed_in = base64.b64encode(b"\0olivia@example.test\0synthetic-credential-olivia").decode()
        for number, planted in enumerate(("pass=synthetic-credential-olivia", "AUTH PLAIN " + signed_in, "x" + base64.b64encode(b"ab synthetic-credential-noah").decode(), "x" + base64.b64encode(b"a synthetic-credential-noah").decode(),
                                          "secret synthetic-e8-whole-credential", "synthetic-wrong-guess", "{ARGON2ID}$argon2id$v=19$m=65536", "-----BEGIN PRIVATE KEY-----", body[1], None, "nobody named")):
            with self.assertRaises(SystemExit, msg=planted) as refused:
                search("" if planted is None else planted if planted == "nobody named" else good + " " + planted)
            self.assertIn("places in the logs", str(refused.exception), number)
            self.assertNotIn("olivia", str(refused.exception))

    def test_the_verdict_of_the_filter_is_read_from_its_log(self):
        line = ("2026-12-25 12:00:00 #1(normal) <abc123>; task; rspamd_task_write_log: id: <smoke-x@peer.test>, qid: <Q1>, ip: 192.0.2.25, "
                "from: <a@forged.test>, (default: F (add header): [11.00/6.00] [DMARC_POLICY_REJECT(8.00){forged.test;reject;},R_SPF_FAIL(3.00){-all;},R_DKIM_NA(0.00){}]), len: 1\n")
        def verdict(text, *arguments):
            out, real = io.StringIO(), sys.stdin
            sys.stdin = io.StringIO(text)
            try:
                with contextlib.redirect_stdout(out):
                    tool.verdict(*arguments)
            finally:
                sys.stdin = real
            return out.getvalue()
        self.assertEqual(verdict(line, "smoke-x", "R_SPF_FAIL", "DMARC_POLICY_REJECT"),
                         "VERDICT smoke-x: add header, score 11.00 of 6.00, DMARC_POLICY_REJECT=8 R_DKIM_NA=0 R_SPF_FAIL=3\n")
        for text, arguments in ((line, ("smoke-x", "R_DKIM_ALLOW")), (line, ("smoke-y",)), (line + line, ("smoke-x",)), ("", ("smoke-x",))):
            with self.assertRaises(SystemExit, msg=arguments) as refused, contextlib.redirect_stderr(io.StringIO()):
                verdict(text, *arguments)
            self.assertTrue(str(refused.exception).startswith("FAIL "), arguments)

    def links(self, change=None, profile=None):
        work = tempfile.mkdtemp()
        shutil.copytree(RENDERED, work + "/revision")
        root = HERE.parents[1]
        if profile:
            root = pathlib.Path(work, "root")
            (root / "deploy/engine-a").mkdir(parents=True)
            found = json.loads((HERE.parents[1] / "deploy/engine-a/hardening.json").read_text())
            profile(found["network"]["links"])
            (root / "deploy/engine-a/hardening.json").write_text(json.dumps(found))
        if change:
            path, old, new = change
            target = pathlib.Path(work, "revision", path)
            self.assertIn(old, target.read_text())
            target.write_text(target.read_text().replace(old, new))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            tool.links(str(root), work + "/revision")
        return out.getvalue()

    def test_the_fixture_connects_by_the_names_and_ports_of_the_profiles_links(self):
        self.assertIn("dovecot:2424, dovecot:12345, rspamd:11332", self.links())

    def test_a_revision_that_connects_elsewhere_than_the_profiles_links_is_refused(self):
        for change in (("postfix/main.cf", "inet:rspamd:11332", "inet:mail-engine-a-rspamd:11332"),   # another name than the definitions carry
                       ("postfix/main.cf", "lmtp:inet:dovecot:2424", "lmtp:inet:dovecot:24"),        # another port
                       ("postfix/main.cf", "smtpd_sasl_path = inet:dovecot:12345", "smtpd_sasl_path = inet:peer.test:12345"),
                       ("postfix/master.cf", "smtpd_sasl_auth_enable", "smtpd_sasl_path=inet:elsewhere.test:9 -o smtpd_sasl_auth_enable"),
                       ("dovecot/dovecot.conf", "protocols =", "# inet:rspamd:11332\nprotocols =")):
            with self.assertRaises(SystemExit, msg=change) as refused:
                self.links(change)
            self.assertTrue(str(refused.exception).startswith("FAIL "), change)
        # And a profile with a link the revision does not use, or one that starts elsewhere than at the transport.
        for profile in (lambda found: found.append({"from": "postfix", "to": "rspamd", "port": 11334, "what": "x"}),
                        lambda found: found.append({"from": "dovecot", "to": "rspamd", "port": 11332, "what": "x"}),
                        lambda found: found.pop()):
            with self.assertRaises(SystemExit) as refused:
                self.links(profile=profile)
            self.assertTrue(str(refused.exception).startswith("FAIL "))


FIXTURE = HERE.parent / "engine/render-fixtures/two-organizations/expected"


class Revise(unittest.TestCase):
    def test_the_hash_of_the_fixture_is_the_one_the_renderer_recorded(self):
        self.assertEqual(revise.whole(revise.read(FIXTURE)), (FIXTURE / "revision.sha256").read_text().strip())

    def test_each_change_makes_another_revision_and_only_the_parts_it_names(self):
        work = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, work)
        base = revise.read(FIXTURE)
        with contextlib.redirect_stdout(io.StringIO()):
            revise.make(FIXTURE, work + "/other", "comment")
            revise.make(FIXTURE, work + "/refused", "refused")
        other, refused = revise.read(work + "/other"), revise.read(work + "/refused")
        self.assertEqual([p for p in revise.PROGRAMS if revise.digest(other[p]) != revise.digest(base[p])], list(revise.PROGRAMS))
        self.assertEqual([p for p in revise.PROGRAMS if revise.digest(refused[p]) != revise.digest(base[p])], ["dovecot"])
        self.assertIn(b"auth_allow_cleartext = perhaps\n", dict(refused["dovecot"])["dovecot.conf"])
        self.assertEqual(pathlib.Path(work, "other/revision.sha256").read_text().strip(), revise.whole(other))
        self.assertEqual(len({revise.whole(base), revise.whole(other), revise.whole(refused)}), 3)
        with self.assertRaises(SystemExit):
            revise.make(work + "/refused", work + "/twice", "refused")   # the line is no longer there


class Agents:
    """What revise.py is answered, without a network: the answers of src/engine/a/agent/main.rs to a report, a stage,
    a discard, a switch and a renewal, as far as revise.py reads them. No timing: a lease is there or it is not."""

    def __init__(self, parts, name):
        self.state = {program: {"protocol": 5, "program": program, "fence": 0, "running": True, "leased": True, "intact": True, "reads": 1, "lapses": 0, "staged": [],
                                "current": {"revision": 0, "hash": name, "part": revise.digest(parts[program])}} for program in revise.PROGRAMS}
        for state in self.state.values():
            state["loaded"] = dict(state["current"])
        self.silent, self.refuses, self.asked = set(), {}, []

    def stop(self, program):
        self.state[program].update(running=False, leased=False, loaded=None)

    def ask(self, program, request):
        self.asked.append((program, request["verb"]))
        if program in self.silent:
            return None
        state, refused = self.state[program], None
        named = {key: request.get(key) for key in ("revision", "hash")}
        held = [found for found in state["staged"] if {key: found[key] for key in named} == named]
        if request["verb"] == "stage":
            part = revise.digest((file["path"], base64.b64decode(file["content"])) for file in request["files"])
            if part != request["part"]:
                refused = "hash-mismatch"
            elif program in self.refuses:
                refused = self.refuses[program]
            elif not held and {key: state["current"][key] for key in named} != named:
                state["staged"].append(dict(named, part=part))
        elif request["verb"] == "discard":
            if not held:
                refused = "not-staged"
            else:
                state["staged"].remove(held[0])
        elif request["verb"] == "switch":
            if not held:
                refused = "not-staged"
            else:
                state["staged"].remove(held[0])
                state["staged"].append(state["current"])
                state.update(current=held[0], loaded=dict(held[0]), running=True, leased=True)
        elif request["verb"] == "renew":
            if {key: state["current"][key] for key in named} != named:
                refused = "not-in-force"
            else:
                state.update(loaded=dict(state["current"]), running=True, leased=True)
        return json.loads(json.dumps({"refused": refused, "state": state}))


class ReviseLink(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.work)
        with contextlib.redirect_stdout(io.StringIO()):
            revise.make(FIXTURE, self.work + "/other", "comment")
            revise.make(FIXTURE, self.work + "/refused", "refused")
        self.agents = Agents(revise.read(FIXTURE), revise.whole(revise.read(FIXTURE)))
        init, ask, within = revise.Link.__init__, revise.Link.ask, revise.RUNS_WITHIN
        self.addCleanup(lambda: (setattr(revise.Link, "__init__", init), setattr(revise.Link, "ask", ask), setattr(revise, "RUNS_WITHIN", within)))
        revise.RUNS_WITHIN = 0   # the stand-in has no clock: what it reports is judged at once
        revise.Link.__init__ = lambda link, keys, hosts: setattr(link, "hosts", [(host, host) for host in hosts])
        revise.Link.ask = lambda link, program, request: self.agents.ask(program, request)

    def run_it(self, *arguments):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            try:
                revise.main(["revise.py", "/keys"] + [str(argument) for argument in arguments])
            except SystemExit as refused:
                return out.getvalue() + str(refused)
        return out.getvalue()

    def test_a_revision_is_staged_switched_and_held(self):
        other = self.work + "/other"
        self.assertNotIn("FAIL", self.run_it("holds", 0, FIXTURE, "running", *revise.PROGRAMS))
        self.assertIn("FAIL", self.run_it("holds", 2, other, "any", *revise.PROGRAMS))
        self.assertNotIn("FAIL", self.run_it("stage", 2, other, *revise.PROGRAMS))
        self.assertNotIn("FAIL", self.run_it("holds", 0, FIXTURE, "running", *revise.PROGRAMS))   # staging puts nothing in force
        # The store's agent is stopped where it stands: the other two switch, it gives no answer and is asked last.
        self.agents.silent.add("dovecot")
        self.assertNotIn("FAIL", self.run_it("switch", 2, other, "--unanswered", "dovecot", *revise.PROGRAMS))
        self.assertEqual(self.agents.asked[-1], ("dovecot", "switch"))
        self.assertIn("FAIL", self.run_it("switch", 2, other, "--unanswered", "postfix", "postfix", "rspamd"))   # it answers
        self.agents.silent.clear()
        self.agents.stop("dovecot")
        self.assertNotIn("FAIL", self.run_it("holds", 0, FIXTURE, "idle", "dovecot"))
        self.assertIn("FAIL", self.run_it("holds", 0, FIXTURE, "running", "dovecot"))
        self.assertIn("FAIL", self.run_it("holds", 0, FIXTURE, "idle", "postfix"))
        self.assertNotIn("FAIL", self.run_it("holds", 2, other, "any", "postfix", "rspamd"))
        # Mail renews the one revision it puts in force: refused where the one before is in force, and nothing runs there.
        self.agents.stop("postfix")
        self.assertNotIn("FAIL", self.run_it("renew", 2, other, "--refused", "dovecot=not-in-force", *revise.PROGRAMS))
        self.assertTrue(self.agents.state["postfix"]["running"] and not self.agents.state["dovecot"]["running"])
        self.assertIn("FAIL", self.run_it("renew", 2, other, "--refused", "rspamd=not-in-force", *revise.PROGRAMS))
        # Pushed again: staged where it is not, switched where another is in force, renewed where it is.
        self.agents.asked.clear()
        self.assertNotIn("FAIL", self.run_it("stage", 2, other, *revise.PROGRAMS))
        self.assertNotIn("FAIL", self.run_it("switch", 2, other, *revise.PROGRAMS))
        self.assertEqual([asked for asked in self.agents.asked if asked[1] in ("switch", "renew")], [("postfix", "renew"), ("dovecot", "switch"), ("rspamd", "renew")])
        self.assertNotIn("FAIL", self.run_it("holds", 2, other, "running", *revise.PROGRAMS))

    def test_a_refused_revision_must_leave_every_report_as_it_was(self):
        refused = self.work + "/refused"
        self.agents.refuses["dovecot"] = "check-refused"
        before = json.dumps(self.agents.state, sort_keys=True)
        out = self.run_it("stage", 1, refused, "--refused", "dovecot=check-refused", *revise.PROGRAMS)
        self.assertNotIn("FAIL", out)
        self.assertEqual(out.count(": not-staged"), 3)
        self.assertEqual(json.dumps(self.agents.state, sort_keys=True), before)
        # Refused for another reason, by another program, or not at all: each is a failure.
        self.assertIn("FAIL", self.run_it("stage", 1, refused, "--refused", "dovecot=unsafe", *revise.PROGRAMS))
        self.assertIn("FAIL", self.run_it("stage", 1, refused, "--refused", "postfix=check-refused", *revise.PROGRAMS))
        self.agents.refuses.clear()
        self.assertIn("FAIL", self.run_it("stage", 1, refused, "--refused", "dovecot=check-refused", *revise.PROGRAMS))
        # And a stage that is to be taken fails when an agent refuses it.
        self.agents.refuses["rspamd"] = "check-refused"
        self.assertIn("rspamd did not stage revision 3: check-refused", self.run_it("stage", 3, self.work + "/other", *revise.PROGRAMS))


class PodProfile(unittest.TestCase):
    """tool.py profile-k3s against the pods the generated chart describes, as an API server gives them back."""
    STATUS = {"postfix": "Uid:\t0\t0\t0\t0\nCapEff:\t00000000000000cb\nCapBnd:\t00000000000000cb\nNoNewPrivs:\t1\nSeccomp:\t2\n",
              "dovecot": "Uid:\t1000\t1000\t1000\t1000\nCapEff:\t0000000000000000\nCapBnd:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\n",
              "rspamd": "Uid:\t11333\t11333\t11333\t11333\nCapEff:\t0000000000000000\nCapBnd:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\n"}
    PROCESSES = {"postfix": "0 fp-mail-engine-\n0 fp-mail-engine-\n0 postfix-script\n0 master\n995 qmgr\n995 pickup\n",
                 "dovecot": "1000 fp-mail-engine-\n1000 dovecot\n1000 anvil\n", "rspamd": "11333 fp-mail-engine-\n11333 rspamd\n"}

    def read(self, change=None, profile=None):
        work = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, work)
        root = pathlib.Path(work, "root")
        (root / "deploy/engine-a").mkdir(parents=True)
        recorded = json.loads((HERE.parents[1] / "deploy/engine-a/hardening.json").read_text())
        references = {name: "registry.test/%s@sha256:%s" % (name, "0" * 64) for name in list(tool.PROGRAMS) + [definitions.AGENT]}
        pods, files = [], {}
        for document in definitions.manifests(recorded, references):
            if document["kind"] != "StatefulSet":
                continue
            program = document["spec"]["template"]["spec"]["containers"][0]["name"]
            pod = json.loads(json.dumps({"metadata": {"name": document["metadata"]["name"] + "-0"}, "spec": document["spec"]["template"]["spec"]}))
            # As the API gives quantities back.
            limits = pod["spec"]["containers"][0]["resources"]["limits"]
            limits.update(cpu={"1000m": "1"}.get(limits["cpu"], limits["cpu"]), memory={"1024Mi": "1Gi"}.get(limits["memory"], limits["memory"]))
            pods.append(pod)
            lines = ["1 0 0:1 / / ro,relatime - overlay overlay rw"]
            for mount in pod["spec"]["containers"][0]["volumeMounts"]:
                lines.append("2 1 0:2 / %s %s,relatime - tmpfs tmpfs rw" % (mount["mountPath"], "ro" if mount["readOnly"] else "rw"))
            files[program] = {"status": self.STATUS[program], "processes": self.PROCESSES[program], "mountinfo": "\n".join(lines) + "\n"}
        if profile:
            profile(recorded["workloads"])
        (root / "deploy/engine-a/hardening.json").write_text(json.dumps(recorded))
        if change:
            change({pod["spec"]["containers"][0]["name"]: pod for pod in pods}, files)
        for program, kinds in files.items():
            for kind, content in kinds.items():
                pathlib.Path(work, "%s.%s" % (program, kind)).write_text(content)
        stdin = sys.stdin
        sys.stdin = io.StringIO(json.dumps({"items": pods}))
        try:
            with contextlib.redirect_stdout(io.StringIO()) as out:
                try:
                    tool.profile_k3s(str(root), work)
                except SystemExit as refused:
                    return out.getvalue() + str(refused)
        finally:
            sys.stdin = stdin
        return out.getvalue()

    def test_the_pods_of_the_generated_chart_are_the_profile(self):
        out = self.read()
        self.assertNotIn("ERROR", out)
        self.assertIn("PASS the three pods are under the recorded hardening profile", out)
        self.assertIn("MEASURED postfix on K3s: user 0:0, volume group 995, process users [0, 995], root processes fp-mail-engine-,master,postfix-script, read-only root True, "
                      "capabilities in force CHOWN,DAC_OVERRIDE,FOWNER,SETGID,SETUID", out)
        self.assertIn("exceptions postfix-capabilities, postfix-root-parent", out)
        self.assertIn("MEASURED dovecot on K3s: user 1000:1000, volume group 1000, process users [1000], root processes none, read-only root True, capabilities in force none", out)

    def test_a_pod_that_is_looser_than_the_profile_is_refused(self):
        def container(pods, program):
            return pods[program]["spec"]["containers"][0]
        for name, change in {
            "capabilities_added": lambda pods, files: container(pods, "dovecot")["securityContext"]["capabilities"].update(add=["SYS_CHROOT"]),
            "capabilities_dropped": lambda pods, files: container(pods, "rspamd")["securityContext"]["capabilities"].update(drop=[]),
            "read_only_root": lambda pods, files: container(pods, "postfix")["securityContext"].update(readOnlyRootFilesystem=False),
            "privileged": lambda pods, files: container(pods, "postfix")["securityContext"].update(privileged=True),
            "privilege_escalation": lambda pods, files: container(pods, "rspamd")["securityContext"].update(allowPrivilegeEscalation=True),
            "container_settings": lambda pods, files: container(pods, "dovecot")["securityContext"].update(runAsUser=0),
            "user": lambda pods, files: pods["dovecot"]["spec"]["securityContext"].update(runAsUser=0),
            "run_as_non_root": lambda pods, files: pods["rspamd"]["spec"]["securityContext"].update(runAsNonRoot=False),
            "seccomp_profile": lambda pods, files: pods["rspamd"]["spec"]["securityContext"].update(seccompProfile={"type": "Unconfined"}),
            "host_namespaces": lambda pods, files: pods["postfix"]["spec"].update(hostNetwork=True),
            "service_account_token": lambda pods, files: pods["postfix"]["spec"].update(automountServiceAccountToken=True),
            "memory_mib": lambda pods, files: container(pods, "postfix")["resources"]["limits"].update(memory="2Gi"),
            "mounts": lambda pods, files: (pods["dovecot"]["spec"]["volumes"].append({"name": "host", "hostPath": {"path": "/"}}),
                                           container(pods, "dovecot")["volumeMounts"].append({"name": "host", "mountPath": "/host"})),
            "root_writable": lambda pods, files: files["rspamd"].update(mountinfo=files["rspamd"]["mountinfo"].replace("/ / ro,", "/ / rw,")),
            "mounted_writable": lambda pods, files: files["dovecot"].update(mountinfo=files["dovecot"]["mountinfo"].replace("/secrets/tls ro,", "/secrets/tls rw,")),
            "effective_capabilities": lambda pods, files: files["dovecot"].update(status=self.STATUS["dovecot"].replace("CapEff:\t0000000000000000", "CapEff:\t0000000000040000")),
            "no_new_privileges": lambda pods, files: files["postfix"].update(status=self.STATUS["postfix"].replace("NoNewPrivs:\t1", "NoNewPrivs:\t0")),
            "seccomp_filter": lambda pods, files: files["postfix"].update(status=self.STATUS["postfix"].replace("Seccomp:\t2", "Seccomp:\t0")),
            "process_users": lambda pods, files: files["rspamd"].update(processes=self.PROCESSES["rspamd"] + "0 sh\n"),
            "root_processes": lambda pods, files: files["postfix"].update(processes=self.PROCESSES["postfix"] + "0 sh\n"),
        }.items():
            out = self.read(change)
            self.assertIn("FAIL ", out, name)
            self.assertRegex(out, r"ERROR \w+: the pod has %s " % name, name)
        self.assertIn("not exactly one for each program", self.read(lambda pods, files: pods["rspamd"]["metadata"].update(name="another")))
        self.assertIn("does not hold exactly one container", self.read(lambda pods, files: pods["rspamd"]["spec"]["containers"].append({"name": "beside"})))

    def test_a_departure_is_an_exception_the_profile_lists_or_a_failure(self):
        # A profile that lists a third exception, or drops one of the two, is not the one this leg knows.
        out = self.read(profile=lambda workloads: workloads["dovecot"]["exceptions"].append({"id": "dovecot-chroot", "what": "x", "why": "x"}))
        self.assertIn("not the two of Postfix and no others", out)
        out = self.read(profile=lambda workloads: workloads["postfix"]["exceptions"].pop())
        self.assertIn("not the two of Postfix and no others", out)
        # A pod of the store that runs as root departs where the profile lists nothing.
        out = self.read(lambda pods, files: files["dovecot"].update(status=self.STATUS["dovecot"].replace("Uid:\t1000\t1000", "Uid:\t0\t0")))
        self.assertIn("dovecot: the pod departs from the platform profile by ['postfix-root-parent'], the profile lists []", out)


class Isolation(unittest.TestCase):
    def test_only_the_names_of_test_network_and_pod_addresses_are_counted_apart(self):
        for name in ("25.2.0.192.in-addr.arpa", "5.0.42.10.in-addr.arpa", "17.3.42.10.in-addr.arpa"):
            self.assertTrue(tool.REVERSE.match(name), name)
        for name in ("dovecot", "rspamd", "1.0.0.10.in-addr.arpa", "1.1.168.192.in-addr.arpa", "25.2.0.192.in-addr.arpa.example.test",
                     "x.25.2.0.192.in-addr.arpa", "example.test", "leak-probe.invalid", "7.100.51.198.in-addr.arpa"):
            self.assertFalse(tool.REVERSE.match(name), name)
        # A second installation counts its own network's names apart and no others.
        self.assertTrue(tool.REVERSE_SECOND.match("7.100.51.198.in-addr.arpa"))
        for name in ("25.2.0.192.in-addr.arpa", "5.0.42.10.in-addr.arpa", "7.100.51.198.in-addr.arpa.example.test", "x.7.100.51.198.in-addr.arpa"):
            self.assertFalse(tool.REVERSE_SECOND.match(name), name)


class Reach(unittest.TestCase):
    """The reachability test of E-20 (reach.py) fails when a port is published, and only then. The probe is shown on
    the loopback interface; what both vantage points would find is given to the judgement as they write it."""
    RUN, HOST, NODE = "192.0.2.7", "203.0.113.9", "192.0.2.60"   # documentation addresses

    def judged(self, mode, outside=(), host=(), baseline=None, bound=()):
        work = pathlib.Path(tempfile.mkdtemp())
        names = {self.RUN: "run-postfix-1"} if mode == "compose" else {self.NODE: "the K3s node"}
        (work / "plan.json").write_text(json.dumps({"mode": mode, "names": names, "own": ["127.0.0.1", self.HOST], "bound": list(bound), "mail": [25, 2525]}))
        for name, found in (("outside", outside), ("host", host)):
            (work / (name + ".json")).write_text(json.dumps({"control": True, "asked": 4, "open": [list(f) for f in found], "addresses": ["127.0.0.1"]}))
        if baseline is not None: (work / "baseline.json").write_text(json.dumps({"ports": baseline, "open": []}))
        try:
            with contextlib.redirect_stdout(io.StringIO()) as out:
                reach.judge(mode, str(work))
            return out.getvalue()
        finally:
            shutil.rmtree(work)

    def refused(self, *arguments, **more):
        with self.assertRaises(SystemExit) as failed:
            self.judged(*arguments, **more)
        self.assertEqual(failed.exception.code, 1)

    def test_the_probe_tells_an_open_port_from_a_closed_one(self):
        import socket
        listener = socket.create_server(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        def greet():
            taken = listener.accept()[0]
            taken.sendall(b"220 synthetic\r\n")
            taken.close()
        threading.Thread(target=greet, daemon=True).start()
        self.assertEqual(reach.connects(("127.0.0.1", port)), ["127.0.0.1", port, "220 synthetic"])
        listener.close()
        self.assertIsNone(reach.connects(("127.0.0.1", port)))
        self.assertIn("127.0.0.1", reach.addresses())

    def test_nothing_reachable_passes_and_says_what_the_host_reaches_on_the_bridge(self):
        said = self.judged("compose", host=[(self.RUN, 2525, "220 mail.example.test ESMTP")], baseline=[])
        self.assertIn("PASS reachability on Compose", said)
        self.assertIn("MEASURED, NOT REFUSED: from the host's own network namespace 1 listeners", said)

    def test_a_published_port_fails_from_either_vantage_point(self):
        self.refused("compose", host=[("127.0.0.1", 2525, "220 x")], baseline=[])
        self.refused("compose", host=[(self.HOST, 25, "")], baseline=[])
        self.refused("compose", outside=[(self.HOST, 2525, "220 x")], baseline=[])
        self.refused("compose", host=[(self.HOST, 2525, "")])   # without a baseline nothing is excused
        self.refused("compose", bound=[2526], baseline=[])      # a publication Docker did not carry out is one all the same

    def test_a_container_of_the_run_that_answers_outside_its_network_fails(self):
        self.refused("compose", outside=[(self.RUN, 2525, "220 x")], baseline=[])

    def test_a_port_that_answered_before_the_run_is_said_not_to_be_shown(self):
        said = self.judged("compose", host=[(self.HOST, 25, "220 another program")], baseline=[25])
        self.assertIn("NOT SHOWN for the ports 25", said)
        self.refused("compose", host=[(self.HOST, 25, ""), (self.HOST, 2525, "")], baseline=[25])

    def test_the_node_may_answer_the_host_on_its_api_port_only(self):
        said = self.judged("k3s", host=[(self.NODE, reach.API, "")], baseline=[])
        self.assertIn("control: the host does reach the node", said)
        self.assertIn("the host does not reach the node at all", self.judged("k3s", baseline=[]))
        self.refused("k3s", host=[(self.NODE, 2525, "220 x")], baseline=[])
        self.refused("k3s", host=[(self.NODE, 30025, "220 x")], baseline=[])
        self.refused("k3s", outside=[(self.NODE, reach.API, "")], baseline=[])
        self.refused("k3s", host=[(self.HOST, 2525, "")], baseline=[])

    def test_the_plan_asks_every_address_of_the_run_and_of_the_host(self):
        work = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, work)
        (work / "addresses.json").write_text(json.dumps({"addresses": ["127.0.0.1", self.HOST]}))
        (work / "inspect.json").write_text(json.dumps([{"Name": "/run-postfix-1", "Config": {"ExposedPorts": {"8025/tcp": {}}},
            "HostConfig": {"PortBindings": {"2525/tcp": [{"HostIp": "", "HostPort": "8125"}]}},
            "NetworkSettings": {"Ports": {"2525/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8125"}]}, "Networks": {"run_engine": {"IPAddress": self.RUN}}}}]))
        reach.plan("compose", str(work), ["192.0.2.40", "2525", "2587", "", "10993"])
        outside = {tuple(t) for t in json.loads((work / "ask-outside.json").read_text())["targets"]}
        host = {tuple(t) for t in json.loads((work / "ask-host.json").read_text())["targets"]}
        self.assertEqual(outside, host)
        for wanted in ((self.RUN, 2525), (self.RUN, 8025), (self.RUN, 2610), ("192.0.2.40", 25), (self.HOST, 8125), ("127.0.0.1", 8125), (self.HOST, 993)):
            self.assertIn(wanted, outside)
        self.assertEqual(json.loads((work / "plan.json").read_text())["bound"], [8125])
        reach.plan("k3s", str(work), [self.NODE, "2525", "30993"])
        host = {tuple(t) for t in json.loads((work / "ask-host.json").read_text())["targets"]}
        for wanted in ((self.NODE, 2525), (self.NODE, 30000), (self.NODE, 32767), (self.NODE, 30993), (self.NODE, reach.API), (self.HOST, 30993)):
            self.assertIn(wanted, host)
        self.assertNotIn((self.NODE, 30000), {tuple(t) for t in json.loads((work / "ask-outside.json").read_text())["targets"]})

    def test_a_definition_that_publishes_or_leaves_the_internal_network_is_refused(self):
        shipped = HERE.parent.parent / "deploy" / "engine-a" / "compose.yaml"
        with contextlib.redirect_stdout(io.StringIO()) as out:
            reach.static([str(shipped)])
        self.assertIn("none of its 4 services has a published port", out.getvalue())
        found = reach.definition(shipped)
        for change in (lambda d: d["services"]["postfix"].update(ports=["25:2525"]),
                       lambda d: d["services"]["dovecot"].update(network_mode="host"),
                       lambda d: d["services"]["rspamd"].pop("networks"),
                       lambda d: d["networks"]["engine"].update(internal=False),
                       lambda d: d["networks"].update(open={})):
            changed = json.loads(json.dumps(found))
            change(changed)
            with tempfile.NamedTemporaryFile("w", suffix=".json") as f:
                f.write("# a comment line, as the generated file has them\n" + json.dumps(changed)); f.flush()
                with self.assertRaises(SystemExit), contextlib.redirect_stdout(io.StringIO()):
                    reach.static([f.name])

    def test_only_no_route_or_no_answer_shows_that_nothing_leaves(self):
        with socket.create_server(("127.0.0.1", 0)) as listener:
            port = listener.getsockname()[1]
            self.assertEqual(reach.leaves("127.0.0.1", port), "reached")
        self.assertTrue(reach.leaves("127.0.0.1", port).startswith("inconclusive: ConnectionRefusedError"))
        self.assertEqual(reach.leaves("198.51.100.7", 25), "ENETUNREACH")   # these tests run in a container without a network


class Probes(unittest.TestCase):
    """The probes of the Helm leg (probes.sh): only what the pod itself reports shows that a port is closed. A kubectl exec
    that fails or is cut off shows nothing, and fails the leg (reviews of pull requests 45 and 56)."""
    def ends(self, docker, probe):
        script = """set -euo pipefail
. "$1/probes.sh"
node=node namespace=engine tests=tests attempt=1
sleep() { :; }
fail() { echo "FAIL $*"; exit 7; }
docker() { %s; }
export -f docker
timeout() { shift; "$@"; }
%s
echo passed""" % (docker, probe)
        done = subprocess.run(["bash", "-c", script, "bash", str(HERE)], capture_output=True, text=True, timeout=60)
        return done.returncode, done.stdout.strip()

    def test_a_closed_port_is_what_the_pod_reports(self):
        store = "within dovecot 192.0.2.7 2424"
        for probe, shut, opened in (("within postfix 192.0.2.7 25", "echo PROBE SHUT refused", "echo PROBE OPEN"), ("beside client 192.0.2.7 25", "echo PROBE SHUT", "echo PROBE OPEN"),
                                    ("looks_up postfix mx.peer.test", "echo PROBE SHUT", "echo PROBE OPEN"),
                                    ("looks_up dovecot mx.peer.test", "printf '1:error:2:BIO routines:BIO_lookup_ex:system lib:a.c:772:Temporary failure in name resolution\\r\\nconnect:errno=11\\r\\nPROBE ENDED\\r\\n'",
                                     "printf 'connect:errno=111\\r\\nPROBE ENDED\\r\\n'"),
                                    (store, "printf 'connect:errno=111\\r\\nPROBE ENDED\\r\\n'", "printf 'CONNECTED(00000003)\\r\\nPROBE WAITED\\r\\nPROBE ENDED\\r\\n'"),
                                    (store, "printf 'PROBE WAITED\\r\\nPROBE ENDED\\r\\n'", "echo 'CONNECTED(00000003)'")):
            with self.subTest(probe=probe, shut=shut):
                self.assertEqual(self.ends(shut, "closed_to 'it was reached' " + probe), (0, "passed"))
                self.assertEqual(self.ends(opened, "closed_to 'it was reached' " + probe), (7, "FAIL it was reached"))
                self.assertEqual(self.ends(opened, "open_to 'it was not reached' " + probe), (0, "passed"))
                self.assertEqual(self.ends(shut, "open_to 'it was not reached' " + probe), (7, "FAIL it was not reached"))

    def test_the_probe_itself_is_right_every_time(self):
        # The bash probe, run here as in a pod: a port that is open is never said to be shut, however fast it answers.
        script = '. "$1/probes.sh"; for _ in $(seq 400); do bash -c "$by_bash" probe 127.0.0.1 "$2"; done | sort | uniq -c'
        def said(port):
            return subprocess.run(["bash", "-c", script, "bash", str(HERE), str(port)], capture_output=True, text=True, timeout=300).stdout.split(maxsplit=1)
        with socket.create_server(("127.0.0.1", 0), backlog=1024) as listener:
            port = listener.getsockname()[1]
            def serve():
                while True:
                    try: listener.accept()[0].close()
                    except OSError: return
            threading.Thread(target=serve, daemon=True).start()
            self.assertEqual(said(port), ["400", "PROBE OPEN\n"])
            listener.shutdown(socket.SHUT_RDWR)
        self.assertEqual(said(port), ["400", "PROBE SHUT refused\n"])

    def test_a_probe_that_did_not_run_in_the_pod_shows_nothing(self):
        for docker in ("echo 'error: unable to upgrade connection' >&2; return 1", "return 124", "return 0", "echo 'command terminated with exit code 137'; return 137",
                       "echo 'PROBE FAILED OSError(24)'", "echo 'PROBE ENDED'", "echo 'connect:errno=111'", "echo 'sh: 1: openssl: not found'; echo 'PROBE ENDED'"):
            for probe in ("within postfix 192.0.2.7 25", "within dovecot 192.0.2.7 2424", "beside client 192.0.2.7 25", "looks_up rspamd mx.peer.test", "looks_up dovecot mx.peer.test"):
                with self.subTest(docker=docker, probe=probe):
                    code, said = self.ends(docker, "closed_to 'it was reached' " + probe)
                    self.assertEqual((code, said), (7, "FAIL not shown, the probe gave no answer from inside the pod: it was reached"))


class Provider(unittest.TestCase):
    """Engine A as the provider of the service suite (provider.py): a switch that did not reach every program."""
    def engine(self, refuses):
        engine = provider.Engine.__new__(provider.Engine)
        asked = []
        def ask(program, request):
            asked.append((program, request["verb"], request["revision"]))
            if (program, request["verb"]) == refuses.get("at"): return refuses["answer"]
            if refuses.get("raises") == (program, request["verb"]): raise ConnectionError("the agent went away")
            return {"refused": None, "state": {"current": {"hash": request["hash"]}}}
        engine.revise = types.SimpleNamespace(read=lambda directory: {program: [("file", b"")] for program in provider.PROGRAMS}, whole=lambda parts: "whole", digest=lambda part: "part",
                                              said=lambda answer: "done" if answer and not answer["refused"] else "refused")
        engine.link, engine.work, engine.number, engine.lock, engine.secrets, engine.torn = types.SimpleNamespace(ask=ask), pathlib.Path("/tmp"), 0, threading.Lock(), {}, None
        engine.settings = {"organizations": [{"domains": [{"domain": "example.test"}], "mailboxes": []}]}
        return engine, asked

    def asks(self, engine, method, path, body=None):
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), provider.interface(engine))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=10)
            connection.request(method, path, json.dumps(body) if body else None)
            answer = connection.getresponse()
            return answer.status, json.loads(answer.read())
        finally:
            server.shutdown()
            server.server_close()

    def test_a_switch_that_did_not_reach_every_program_ends_the_run(self):
        grace = {"email": "grace@example.test", "login": "grace@example.test", "password": "synthetic"}
        second = provider.PROGRAMS[1]
        with mock.patch.object(provider, "render"), mock.patch.object(provider, "credential", return_value="hash"), contextlib.redirect_stdout(io.StringIO()):
            for refuses in ({"at": (second, "switch"), "answer": {"refused": "failed", "state": {"current": None}}}, {"at": (second, "switch"), "answer": None},
                            {"at": (second, "switch"), "answer": {"refused": None, "state": {"current": {"hash": "another"}}}}, {"raises": (second, "switch")}):
                with self.subTest(refuses=refuses):
                    engine, asked = self.engine(refuses)
                    self.assertEqual(self.asks(engine, "POST", "/api/user", grace)[0], 503)
                    self.assertEqual([a for a in asked if a[1] == "switch"], [(provider.PROGRAMS[0], "switch", 1), (second, "switch", 1)])
                    refuses.clear()   # the program would answer again, but nobody knows what the first one runs meanwhile
                    before = list(asked)
                    for request in (("GET", "/api/user"), ("POST", "/api/user", grace), ("DELETE", "/api/user/grace@example.test")):
                        status, said = self.asks(engine, *request)
                        self.assertEqual(status, 503, request)
                        self.assertIn("do not run one revision", said["message"])
                    self.assertEqual(asked, before)
            # A revision that was not staged everywhere was switched nowhere: the settings of before are in force.
            refuses = {"at": (second, "stage"), "answer": {"refused": "failed", "state": {"current": None}}}
            engine, asked = self.engine(refuses)
            self.assertEqual(self.asks(engine, "POST", "/api/user", grace)[0], 503)
            self.assertEqual(self.asks(engine, "GET", "/api/user"), (200, []))
            refuses.clear()
            self.assertEqual(self.asks(engine, "POST", "/api/user", grace)[0], 200)
            self.assertEqual(self.asks(engine, "GET", "/api/user"), (200, [{"email": "grace@example.test", "login": "grace@example.test"}]))


class SecondCopy(unittest.TestCase):
    """Lines as the pinned programs wrote them on 2026-12-29 (445b084), with a time in front as docker logs gives it."""
    CASE = "assertion failed: blocked senders, personal, the rollout stopped by cutting off the transport: 1 messages are in the inbox and in Junk, filed under both values of the setting"
    CUTS = "filter 30.0 30.2\ntransport 67.45 67.7\n"
    SAVED = "Dec 29 14:39:07 lmtp(olivia@e8-partial.test)<2045><xE4>: Info: sieve: msgid=<one@live.test>: "
    STORE = [(40, "fp-mail-engine-agent: revision 16 5c03 is in force"), (67.4, SAVED + "stored mail into mailbox 'INBOX'"),
             (68.1, "fp-mail-engine-agent: revision 17 5c04 is in force; dovecot reads the files that changed at each use"),
             (138.2, SAVED + "fileinto action: stored mail into mailbox 'Junk'")]
    TRANSPORT = [(67.3, "Dec 29 14:39:07 mail postfix/cleanup[3419]: A79BB322196D: message-id=<one@live.test>"),
                 (67.3, "Dec 29 14:39:07 mail postfix/qmgr[3402]: A79BB322196D: from=<probe-personal-2@peer.test>, size=594, nrcpt=1 (queue active)"),
                 (70.2, "fp-mail-engine-agent: the lease is over: postfix was stopped"), (137.0, "fp-mail-engine-agent: started postfix"),
                 (138.3, "Dec 29 14:40:18 mail postfix/lmtp[3792]: A79BB322196D: to=<a@mailbox.invalid>, relay=dovecot[192.0.2.5]:2424, dsn=2.0.0, status=sent (250 2.0.0 Saved)"),
                 (138.3, "Dec 29 14:40:18 mail postfix/qmgr[3785]: A79BB322196D: removed")]

    def said(self, store=STORE, transport=TRANSPORT, cuts=CUTS, case=CASE, since=50.0):
        def log(entries):
            return "\n".join(f"1970-01-01T00:{int(at) // 60:02}:{at % 60:012.9f}Z {line}" for at, line in sorted(entries, key=lambda entry: entry[0]))
        known, said = importlib.import_module("second-copy").explain(log(store), log(transport), cuts, case, since)
        return known, "\n".join(said)

    def test_the_known_cause_is_named_with_the_time_of_the_cut(self):
        known, said = self.said()
        self.assertTrue(known, said)
        self.assertIn("00:01:07.400 in INBOX under revision 16, 00:02:18.200 in Junk under revision 17; cuts of the transport: 00:01:07.450 to 00:01:07.700", said)
        self.assertIn("the transport was stopped at the end of its lease: 00:01:10.200; the store was stopped at the end of its lease: not noted", said)

    def test_any_other_pattern_is_a_new_finding(self):
        def result(status):
            return self.TRANSPORT + [(67.45, f"Dec 29 14:39:07 mail postfix/lmtp[3432]: A79BB322196D: to=<a@mailbox.invalid>, dsn=2.0.0, status={status}")]
        for name, changed in {
            "answered": {"transport": result("sent (250 2.0.0 Saved)")},
            "deferred": {"transport": result("deferred (lost connection)")},
            "no result of the second save": {"transport": [entry for entry in self.TRANSPORT if "lmtp[" not in entry[1] and "removed" not in entry[1]]},
            "before the case began": {"since": 100.0},
            "not started again": {"transport": [entry for entry in self.TRANSPORT if "started" not in entry[1]]},
            "no cut recorded": {"cuts": ""},
            "another part was cut": {"cuts": "filter 67.45 67.7\n"},
            "saved long before the cut": {"cuts": "transport 69.0 69.2\n"},
            "saved after the cut": {"cuts": "transport 66.0 66.2\n"},
            "one revision": {"store": [entry for entry in self.STORE if "revision 17" not in entry[1]]},
            "no revision known": {"store": [entry for entry in self.STORE if "in force" not in entry[1]]},
            "Junk first": {"store": [(at, line.replace("INBOX", "x").replace("Junk", "INBOX").replace("'x'", "'Junk'")) for at, line in self.STORE]},
            "a third save": {"store": self.STORE + [(139.0, self.SAVED + "fileinto action: stored mail into mailbox 'Junk'")]},
            "handed over twice": {"transport": self.TRANSPORT + [(67.35, self.TRANSPORT[0][1].replace("A79BB322196D", "B79BB322196D"))]},
            "not in the transport's log": {"transport": []},
            "more were counted": {"case": self.CASE.replace("1 messages", "2 messages")},
            "another failure": {"case": "the change is made: left: Pending right: Active"},
            "nothing in the logs": {"store": [], "transport": []},
        }.items():
            with self.subTest(name):
                known, said = self.said(**changed)
                self.assertFalse(known, said)


if __name__ == "__main__":
    unittest.main(verbosity=0)
