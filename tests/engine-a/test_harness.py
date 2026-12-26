"""Self-tests of the Engine A harness's own parts, without a network: the test resolver, the DKIM verifier and the
signer the peer uses, the reading of a revision directory and of the filter's log, and the reachability test's probe
and judgement (E-20: a published port fails it). Each has a case that must fail. Run by tests/engine-a.sh in the pinned Python image.
usage: python -I -B test_harness.py
"""
import base64, contextlib, io, json, os, pathlib, shutil, subprocess, sys, tempfile, threading, time, unittest
HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import dkim, dns, reach, tool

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
                       ("postfix/main.cf", "myhostname = mail.example.test", "myhostname = mail.example.org"),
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


class Isolation(unittest.TestCase):
    def test_only_the_names_of_test_network_and_pod_addresses_are_counted_apart(self):
        for name in ("25.2.0.192.in-addr.arpa", "5.0.42.10.in-addr.arpa", "17.3.42.10.in-addr.arpa"):
            self.assertTrue(tool.REVERSE.match(name), name)
        for name in ("dovecot", "rspamd", "1.0.0.10.in-addr.arpa", "1.1.168.192.in-addr.arpa", "25.2.0.192.in-addr.arpa.example.test",
                     "x.25.2.0.192.in-addr.arpa", "example.test", "leak-probe.invalid", "7.100.51.198.in-addr.arpa"):
            self.assertFalse(tool.REVERSE.match(name), name)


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


if __name__ == "__main__":
    unittest.main(verbosity=0)
