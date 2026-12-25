"""Negative and positive cases for conformance.py and for the reference transcripts of normalize.py, with synthetic
data. Run: python -I tools/parity/test_conformance.py."""
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import check  # noqa: E402
import conformance  # noqa: E402
import normalize  # noqa: E402
from test_check import fixture  # noqa: E402

PROFILE = {"id": "smtp-ingress", "protocol": "smtp", "product": "postfix", "kind": "ehlo-keyword",
           "capability": "MAIL-0075-03"}
MAY, NEVER, MECHANISMS = {"PIPELINING", "STARTTLS", "AUTH"}, {"ETRN": "D-5"}, {"CRAM-MD5": "D-6"}


def transcript(advertised, mechanisms=()):
    return {"advertised": list(advertised), "mechanisms": list(mechanisms)}


class TranscriptTest(unittest.TestCase):
    def errors(self, advertised, mechanisms=()):
        return conformance.check_transcript("native", transcript(advertised, mechanisms), PROFILE, MAY, NEVER, MECHANISMS)

    def test_a_listener_within_its_profile_passes(self):
        self.assertEqual(self.errors(["PIPELINING", "STARTTLS"]), [])
        self.assertEqual(self.errors(["AUTH", "PIPELINING"], ["PLAIN", "SCRAM-SHA-256"]), [])

    def test_an_excluded_capability_fails(self):
        self.assertEqual(self.errors(["PIPELINING", "ETRN"]),
                         ["native: advertises ETRN, which profile smtp-ingress never advertises (D-5)"])

    def test_an_unassigned_capability_fails(self):
        self.assertEqual(self.errors(["PIPELINING", "X-EXPERIMENT"]),
                         ["native: advertises X-EXPERIMENT, which is not in profile smtp-ingress (unassigned capability)"])
        self.assertEqual(len(self.errors(["pipelining"])), 1)

    def test_an_excluded_mechanism_fails_in_any_case(self):
        for mechanism in ("CRAM-MD5", "cram-md5"):
            self.assertEqual(self.errors(["AUTH"], ["PLAIN", mechanism]),
                             [f"native: offers sign-in mechanism {mechanism}, which is never offered (D-6)"])

    def test_something_that_is_not_a_transcript_fails(self):
        for broken in ({}, {"advertised": []}, {"advertised": "PIPELINING"}, {"advertised": ["PIPELINING", ""]},
                       {"advertised": ["PIPELINING"], "mechanisms": "PLAIN"}, {"advertised": [7]}):
            with self.subTest(broken=broken):
                errors = conformance.check_transcript("native", broken, PROFILE, MAY, NEVER, MECHANISMS)
                self.assertEqual(len(errors), 1)
                self.assertIn("not a transcript", errors[0])

    def test_an_organization_can_only_narrow_the_profile(self):
        self.assertEqual(conformance.select(PROFILE, MAY, ["PIPELINING"]), [])
        self.assertEqual(conformance.select(PROFILE, MAY, []), [])
        self.assertEqual(conformance.select(PROFILE, MAY, ["PIPELINING", "ETRN"]),
                         ["selection for profile smtp-ingress: ETRN is outside the profile and cannot be selected"])
        self.assertEqual(len(conformance.select(PROFILE, MAY, ["X-EXPERIMENT"])), 1)
        self.assertIn("not a list", conformance.select(PROFILE, MAY, "PIPELINING")[0])


class ProfilesTest(unittest.TestCase):
    def assertError(self, data, fragment):
        errors = check.check(data)[0]
        self.assertTrue(any(fragment in e for e in errors), f"no error containing {fragment!r} in {errors}")

    def test_profile_sets_come_from_the_assignments(self):
        data = fixture()
        built = check.analyse(data)["assignments"]
        may, never, errors = conformance.profile_sets(data["profiles"]["profiles"][0], built)
        self.assertEqual((may, never, errors), ({"PIPELINING"}, {"ETRN": "D-1"}, []))

    def test_reference_difference_is_counted_not_failed(self):
        errors, report, _, _ = check.check(fixture())
        self.assertEqual(errors, [])
        self.assertEqual(report["wire identifiers a native listener may advertise"], 1)
        self.assertEqual(report["wire identifiers a native listener never advertises"], 1)
        self.assertEqual(report["reference transcript phases"], 1)

    def test_profile_and_transcript_errors(self):
        def first(d):
            return d["transcripts"]["transcripts"][0]
        cases = [
            (lambda d: first(d)["advertised"].append("NOT-IN-INVENTORY"), "advertises 'NOT-IN-INVENTORY', which the inventory lacks"),
            (lambda d: first(d)["mechanisms"].append("LOGIN"), "offers mechanism 'LOGIN', which the inventory lacks"),
            (lambda d: first(d).pop("tls"), "malformed transcript"),
            (lambda d: first(d).update(authenticated="no"), "malformed transcript"),
            (lambda d: first(d).update(kind="imap-capability", product="dovecot"), "no profile covers dovecot imap-capability"),
            (lambda d: d["transcripts"].update(transcripts=[]), "reference transcripts: none for profile smtp-ingress"),
            (lambda d: d["profiles"].update(profiles=[]), "no profile covers postfix ehlo-keyword"),
            (lambda d: d["profiles"]["profiles"][0].update(kind="parameter"), "unknown or already used reference kind"),
            (lambda d: d["profiles"]["profiles"].append(dict(d["profiles"]["profiles"][0])), "unknown or already used"),
            (lambda d: d["profiles"]["profiles"][0].update(capability="MAIL-0001-01"), "names unknown capability MAIL-0001-01"),
            (lambda d: d["profiles"]["profiles"][0].pop("protocol"), "malformed profile"),
            (lambda d: d["profiles"]["sasl_never"][0].update(disposition="D-9"), "malformed never-offered mechanism"),
            (lambda d: d["profiles"]["sasl_never"].append({"mechanism": "NTLM"}), "malformed never-offered mechanism"),
        ]
        for mutate, fragment in cases:
            with self.subTest(fragment=fragment):
                data = fixture()
                mutate(data)
                self.assertError(data, fragment)

    def test_import_only_has_no_meaning_on_the_wire(self):
        data = fixture()
        data["rules"]["rules"][1].update(compat="import-only", disposition="D-1")
        self.assertError(data, "PIPELINING is import-only, which has no meaning on the wire")


class ReferenceTranscripts(unittest.TestCase):
    files = {
        "postfix/ehlo.txt": "250-mail.example.test\n250-PIPELINING\n250 ETRN\n",
        "postfix/ehlo-tls.txt": "posttls-finger: < 220 mail.example.test ESMTP\nposttls-finger: > EHLO client\n"
                                "posttls-finger: < 250-mail.example.test\nposttls-finger: < 250-STARTTLS\n"
                                "posttls-finger: < 250 AUTH PLAIN\nposttls-finger: > STARTTLS\n"
                                "posttls-finger: < 220 2.0.0 go\nposttls-finger: > EHLO client\n"
                                "posttls-finger: < 250-mail.example.test\nposttls-finger: < 250 AUTH PLAIN LOGIN\n",
        "dovecot/live-imap-clear.txt": "* OK [CAPABILITY IMAP4rev1 STARTTLS AUTH=PLAIN] ready.\r\n"
                                       "* CAPABILITY IMAP4rev1 STARTTLS AUTH=PLAIN\r\na OK done\r\n",
        "dovecot/live-imap-tls.txt": "* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\na OK done\r\n* CAPABILITY IMAP4rev1 IDLE\r\n"
                                     "b OK Logged in\r\n* CAPABILITY IMAP4rev1 IDLE MOVE\r\nc OK done\r\n",
        "dovecot/live-pop3-clear.txt": "+OK ready.\r\n+OK\r\nCAPA\r\nTOP\r\nSTLS\r\nSASL PLAIN\r\n.\r\n+OK bye\r\n",
        "dovecot/live-pop3-tls.txt": "+OK\r\nCAPA\r\nTOP\r\nSASL PLAIN\r\n.\r\n+OK\r\n+OK Logged in.\r\n+OK\r\nCAPA\r\nTOP\r\n.\r\n",
        "dovecot/live-submission-clear.txt": "220 ready\r\n250-mail.example.test\r\n250-STARTTLS\r\n250 SIZE\r\n221 Bye\r\n",
        "dovecot/live-submission-tls.txt": "250-mail.example.test\r\n250-AUTH PLAIN\r\n250 SIZE\r\n221 Bye\r\n",
        "dovecot/live-lmtp-tls.txt": "220 ready\r\n250-mail.example.test\r\n250 PIPELINING\r\n221 Bye\r\n",
        "dovecot/live-managesieve-clear.txt": '"IMPLEMENTATION" "Example"\r\n"SASL" "PLAIN"\r\n"STARTTLS"\r\nOK "ready."\r\n',
        "dovecot/live-managesieve-tls.txt": '"IMPLEMENTATION" "Example"\r\n"SASL" "PLAIN"\r\nOK "TLS negotiation successful."\r\n',
    }

    def run_with(self, **changes):
        with tempfile.TemporaryDirectory() as folder:
            raw = pathlib.Path(folder)
            for name, content in {**self.files, **{k.replace("__", "/"): v for k, v in changes.items()}}.items():
                (raw / name).parent.mkdir(exist_ok=True)
                (raw / name).write_text(content, newline="")
            return normalize.transcripts(raw)

    def test_phases_hold_identifiers_only(self):
        found = {t["id"]: t for t in self.run_with()}
        self.assertEqual(len(found), 14)
        self.assertEqual(found["postfix-smtp-default-clear"]["advertised"], ["ETRN", "PIPELINING"])
        self.assertEqual(found["postfix-smtp-tls-enabled-clear"]["advertised"], ["AUTH", "STARTTLS"])
        self.assertEqual(found["postfix-smtp-tls-enabled-tls"]["mechanisms"], ["LOGIN", "PLAIN"])
        self.assertEqual(found["dovecot-imap-clear"]["advertised"], ["AUTH=PLAIN", "IMAP4rev1", "STARTTLS"])
        self.assertEqual(found["dovecot-imap-tls"]["advertised"], ["AUTH=PLAIN", "IMAP4rev1"])
        self.assertEqual(found["dovecot-imap-authenticated"]["advertised"], ["IDLE", "IMAP4rev1", "MOVE"])
        self.assertEqual(found["dovecot-imap-authenticated"]["mechanisms"], [])
        self.assertEqual(found["dovecot-pop3-clear"]["advertised"], ["SASL", "STLS", "TOP"])
        self.assertEqual(found["dovecot-pop3-tls"]["mechanisms"], ["PLAIN"])
        self.assertEqual(found["dovecot-pop3-authenticated"]["advertised"], ["TOP"])
        self.assertEqual(found["dovecot-submission-tls"]["advertised"], ["AUTH", "SIZE"])
        self.assertEqual(found["dovecot-lmtp-tls"]["advertised"], ["PIPELINING"])
        self.assertEqual(found["dovecot-managesieve-clear"]["advertised"], ["IMPLEMENTATION", "SASL", "STARTTLS"])
        self.assertEqual(found["dovecot-managesieve-tls"]["mechanisms"], ["PLAIN"])
        for entry in found.values():
            self.assertEqual(set(entry), conformance.TRANSCRIPT_KEYS)
            self.assertNotIn("example", " ".join(entry["advertised"]).lower())

    def test_a_missing_phase_stops_the_run(self):
        cases = {
            "postfix__ehlo.txt": "250-mail.example.test\n250-PIPELINING\n",
            "postfix__ehlo-tls.txt": "posttls-finger: < 250-mail.example.test\nposttls-finger: < 250 STARTTLS\n",
            "dovecot__live-imap-tls.txt": "* CAPABILITY IMAP4rev1\r\na OK done\r\n",
            "dovecot__live-imap-clear.txt": "",
            "dovecot__live-pop3-tls.txt": "+OK\r\nCAPA\r\nTOP\r\n.\r\n",
            "dovecot__live-submission-tls.txt": "250-mail.example.test\r\n250-AUTH PLAIN\r\n",
            "dovecot__live-lmtp-tls.txt": "",
            "dovecot__live-managesieve-tls.txt": '"IMPLEMENTATION" "Example"\r\n',
            "dovecot__live-managesieve-clear.txt": "",
        }
        for name, content in cases.items():
            with self.subTest(name=name), self.assertRaises(SystemExit):
                self.run_with(**{name: content})


if __name__ == "__main__":
    unittest.main()
