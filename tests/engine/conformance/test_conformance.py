"""The self-test of the conformance harness (E-24): two targets made here on the loopback interface, one of them
deliberately different. The harness must see each difference, take one that is approved with a decision, and refuse
an approval that cites none, that describes something else, or whose difference is not there."""
import contextlib, importlib.util, io, json, pathlib, socketserver, tempfile, threading, unittest

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("conformance", HERE / "conformance.py")
conformance = importlib.util.module_from_spec(spec)
spec.loader.exec_module(conformance)
PRD = HERE.parents[2] / "prds/Todo/0093-mail-hosting-engines.md"
PRD = PRD if PRD.exists() else HERE.parents[2] / "prds/Done/0093-mail-hosting-engines.md"
TRANSCRIPTS = {"version": 1, "transcripts": [
    {"id": "hello", "what": "x", "listener": "receive", "steps": [{"expect": "220"}, {"send": "EHLO a.test", "expect": "250", "keep": "announced"}, {"send": "QUIT", "expect": "221"}]},
    {"id": "unknown", "what": "x", "listener": "receive", "steps": [{"expect": "220"}, {"send": "MAIL FROM:<a@peer.test>", "expect": "250"}, {"send": "RCPT TO:<nobody@{domain}>", "expect": "550"}, {"send": "QUIT", "expect": "221"}]}]}


def target(answers):
    """A server that answers each verb as told; None: it closes the connection."""
    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            self.wfile.write(b"220 ready\r\n")
            for line in self.rfile:
                answer = answers.get(line.split()[0].decode(), b"502 no")
                if answer is None:
                    return
                self.wfile.write(answer + b"\r\n")
    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


FIRST = {"EHLO": b"250-a\r\n250-SIZE 5\r\n250 STARTTLS", "MAIL": b"250 ok", "RCPT": b"550 5.1.1 no such mailbox", "QUIT": b"221 bye"}


class Conformance(unittest.TestCase):
    def judged(self, second, differences=(), first=FIRST, transcripts=TRANSCRIPTS):
        with tempfile.TemporaryDirectory() as work:
            work = pathlib.Path(work)
            (work / "transcripts.json").write_text(json.dumps(transcripts))
            (work / "differences.json").write_text(json.dumps(list(differences)))
            (work / "accounts.txt").write_text("# x\nolivia@example.test synthetic-secret org\n")
            said = io.StringIO()
            with contextlib.redirect_stdout(said):
                for name, answers in (("first", first), ("second", second)):
                    server = target(answers)
                    self.addCleanup(server.server_close)
                    self.addCleanup(server.shutdown)
                    (work / (name + ".env")).write_text("TARGET_SMTP_HOST=127.0.0.1\nTARGET_SMTP_PORT=%d\n" % server.server_address[1])
                    conformance.run(work / "transcripts.json", work / (name + ".env"), work / "accounts.txt", name, work / (name + ".json"))
                try:
                    conformance.judge(work / "transcripts.json", work / "differences.json", PRD, work / "first.json", work / "second.json")
                    code = 0
                except SystemExit as ended:
                    code = ended.code
            return code, said.getvalue()

    def approval(self, **change):
        return dict({"target": "second", "transcript": "unknown", "step": 3, "observed": {"status": "551"}, "decision": 3, "why": "synthetic"}, **change)

    def test_the_same_answers_pass_whatever_their_words_and_order(self):
        code, said = self.judged(dict(FIRST, EHLO=b"250-b\r\n250-STARTTLS\r\n250 SIZE 5", QUIT=b"221 other words"))
        self.assertEqual(code, 0, said)
        self.assertIn("PASS hello\nPASS unknown\nSUMMARY second against first: 2 passed, 0 approved differences, 0 failed", said)

    def test_a_deliberately_different_target_fails_the_transcript_it_differs_in_and_no_other(self):
        for second, wanted in ((dict(FIRST, RCPT=b"551 no"), "FAIL unknown: step 3: first gave {'status': '550'}, second gave {'status': '551'}"),
                               (dict(FIRST, RCPT=None), "second gave {'status': 'closed'}"),
                               (dict(FIRST, EHLO=b"250-a\r\n250 SIZE 5"), "FAIL hello: step 2")):
            code, said = self.judged(second)
            self.assertEqual(code, 1, said)
            self.assertIn(wanted, said)
            self.assertIn("1 passed, 0 approved differences, 1 failed", said)

    def test_an_approved_difference_is_reported_with_its_decision_and_only_as_it_was_approved(self):
        different = dict(FIRST, RCPT=b"551 no")
        code, said = self.judged(different, [self.approval()])
        self.assertEqual(code, 0, said)
        self.assertIn("APPROVED DIFFERENCE unknown: step 3: decision 3 (synthetic)", said)
        self.assertIn("1 passed, 1 approved differences, 0 failed", said)
        for entry in (self.approval(observed={"status": "552"}), self.approval(step=2), self.approval(target="third")):
            code, said = self.judged(different, [entry])
            self.assertEqual(code, 1, said)
            self.assertIn("FAIL unknown", said)
        code, said = self.judged(FIRST, [self.approval()])
        self.assertEqual(code, 1, said)
        self.assertIn("ERROR the approved difference in unknown, step 3, is not there", said)
        for entry in (self.approval(decision=99), self.approval(decision=None), self.approval(why="")):
            self.assertIn("FAIL", str(self.judged(different, [entry])[0]))

    def test_what_the_first_target_does_not_do_blocks_both(self):
        both = dict(FIRST, RCPT=b"250 taken")
        code, said = self.judged(both, first=both)
        self.assertEqual(code, 1, said)
        self.assertIn("FAIL unknown: step 3: first, whose behaviour is the expected one, gave {'status': '250'} and not 550", said)

    def test_a_transcript_without_an_expectation_is_refused_and_the_shipped_ones_are_whole(self):
        broken = {"version": 1, "transcripts": [dict(TRANSCRIPTS["transcripts"][0], steps=[{"send": "NOOP"}])]}
        with self.assertRaises(SystemExit):
            self.judged(FIRST, transcripts=broken)
        self.assertGreaterEqual(len(conformance.load(HERE / "transcripts.json")), 5)
        self.assertEqual(json.loads((HERE / "differences.json").read_text()), [])
        self.assertEqual(conformance.decisions(PRD), set(range(1, 19)))


if __name__ == "__main__":
    unittest.main()
