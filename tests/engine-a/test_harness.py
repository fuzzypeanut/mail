"""Self-tests of the Engine A harness's own parts, without a network: the test resolver, the DKIM verifier and the
reading of a revision directory. Each has a case that must fail. Run by tests/engine-a.sh in the pinned Python image.
usage: python -I -B test_harness.py
"""
import contextlib, io, json, os, pathlib, shutil, sys, tempfile, threading, time, unittest
HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import dkim, dns, tool

ZONE = {"zones": ["example.test", "peer.test"], "records": {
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


class Revision(unittest.TestCase):
    def plan(self, change=None):
        work = tempfile.mkdtemp()
        shutil.copytree(HERE / "fixture/revision", work + "/revision")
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
            "PLAN_DKIM": "example.test:example-test-2026"})

    def test_refusals(self):
        for change in (("postfix/main.cf", "/revision/secrets/tls/key.pem", "/secrets/tls/key.pem"),
                       ("rspamd/rspamd.conf", "/revision/secrets/dkim/", "/secrets/dkim/"),
                       ("postfix/virtual_domains", "second.test hosted", "second.example hosted"),
                       ("postfix/main.cf", "myhostname = mail.example.test", "myhostname = mail.example.org"),
                       ("postfix/master.cf", "2525 inet", "25 inet"),
                       ("dovecot/dovecot.conf", "port = 10993", "port = 993")):
            with self.assertRaises(SystemExit, msg=change) as refused, contextlib.redirect_stderr(io.StringIO()):
                self.plan(change)
            self.assertTrue(str(refused.exception).startswith("FAIL "), change)

    def test_the_fixture_is_synthetic(self):
        for path in sorted((HERE / "fixture").rglob("*")):
            if path.is_file():
                text = path.read_text()
                self.assertNotIn("PRIVATE KEY", text, path)
                for address in __import__("re").findall(r"[\w.+-]+@([\w.-]+)", text):
                    self.assertTrue(address.endswith(".test"), "%s names %s" % (path, address))


if __name__ == "__main__":
    unittest.main(verbosity=0)
