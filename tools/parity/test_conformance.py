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
SETS = {"may": {"PIPELINING", "STARTTLS", "AUTH"}, "never": {"ETRN": "D-5"},
        "mech_may": {"PLAIN", "OAUTHBEARER"}, "mech_never": {"CRAM-MD5": "D-6"}}
IMAP = {"id": "imap", "protocol": "imap", "product": "dovecot", "kind": "imap-capability", "capability": "MAIL-0080-01"}
IMAP_SETS = {"may": {"IMAP4rev1", "IDLE", "STARTTLS", "AUTH=PLAIN", "AUTH=OAUTHBEARER"}, "never": {"AUTH=CRAM-MD5": "D-6"},
             "mech_may": {"PLAIN", "OAUTHBEARER"}, "mech_never": {"CRAM-MD5": "D-6"}}
LMTP = {"id": "lmtp", "protocol": "lmtp", "product": "dovecot", "kind": "lmtp-lhlo-keyword", "capability": "MAIL-0079-04"}


def transcript(advertised, mechanisms=(), profile="smtp-ingress", tls=False, authenticated=False):
    return {"profile": profile, "tls": tls, "authenticated": authenticated, "advertised": list(advertised),
            "mechanisms": list(mechanisms)}


class TranscriptTest(unittest.TestCase):
    def errors(self, advertised, mechanisms=(), **fields):
        return conformance.check_transcript("native", transcript(advertised, mechanisms, **fields), PROFILE, SETS)

    def imap(self, advertised, mechanisms=(), **fields):
        return conformance.check_transcript("native", transcript(advertised, mechanisms, profile="imap", **fields),
                                            IMAP, IMAP_SETS)

    def test_a_listener_within_its_profile_passes(self):
        self.assertEqual(self.errors(["PIPELINING", "STARTTLS"]), [])
        self.assertEqual(self.errors(["AUTH", "PIPELINING"], ["PLAIN", "OAUTHBEARER"], tls=True), [])
        self.assertEqual(self.imap(["IMAP4rev1", "AUTH=PLAIN", "AUTH=OAUTHBEARER"], ["OAUTHBEARER", "PLAIN"]), [])
        self.assertEqual(self.imap(["IMAP4rev1", "IDLE"], tls=True, authenticated=True), [])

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

    def test_a_mechanism_that_no_assignment_allows_fails(self):
        for mechanism in ("UNREGISTERED-MECHANISM", "SCRAM-SHA-256", "plain", "X"):
            with self.subTest(mechanism=mechanism):
                self.assertEqual(self.errors(["AUTH"], ["PLAIN", mechanism]),
                                 [f"native: offers sign-in mechanism {mechanism}, which no assignment allows "
                                  "(unassigned mechanism)"])
        errors = self.imap(["IMAP4rev1", "AUTH=UNREGISTERED-MECHANISM"], ["UNREGISTERED-MECHANISM"])
        self.assertEqual(len(errors), 2)
        self.assertIn("AUTH=UNREGISTERED-MECHANISM, which is not in profile imap (unassigned capability)", errors[0])
        self.assertIn("which no assignment allows", errors[1])
        errors = self.imap(["IMAP4rev1", "AUTH=CRAM-MD5"], ["CRAM-MD5"])
        self.assertIn("advertises AUTH=CRAM-MD5, which profile imap never advertises (D-6)", errors[0])

    def test_a_missing_or_unknown_field_fails(self):
        whole = transcript(["PIPELINING"])
        for field in sorted(conformance.NATIVE_KEYS):
            with self.subTest(missing=field):
                cut = {k: v for k, v in whole.items() if k != field}
                errors = conformance.check_transcript("native", cut, PROFILE, SETS)
                self.assertEqual(len(errors), 1)
                self.assertIn(f"not a native transcript", errors[0])
                self.assertIn(f"missing: {field}", errors[0])
        errors = conformance.check_transcript("native", {**whole, "note": "x"}, PROFILE, SETS)
        self.assertEqual(len(errors), 1)
        self.assertIn("unknown: note", errors[0])

    def test_fields_that_disagree_fail(self):
        cases = [
            (self.errors(["PIPELINING"], profile="imap"), "says it is for profile 'imap', but is checked against profile smtp-ingress"),
            (self.errors(["PIPELINING"], ["PLAIN"]), "lists sign-in mechanisms without advertising AUTH"),
            (self.errors(["PIPELINING", "AUTH"]), "advertises AUTH but lists no sign-in mechanism"),
            (self.errors(["PIPELINING", "STARTTLS"], tls=True), "advertises STARTTLS inside TLS"),
            (self.errors(["PIPELINING", "PIPELINING"]), "advertises PIPELINING more than once"),
            (self.errors(["AUTH"], ["PLAIN", "PLAIN"]), "offers sign-in mechanism PLAIN more than once"),
            (self.imap(["IMAP4rev1"], ["PLAIN"]), "advertises AUTH= for [] but lists the mechanisms [PLAIN]"),
            (self.imap(["IMAP4rev1", "AUTH=PLAIN"]), "advertises AUTH= for [PLAIN] but lists the mechanisms []"),
            (self.imap(["IMAP4rev1", "AUTH=PLAIN"], ["OAUTHBEARER"]), "advertises AUTH= for [PLAIN] but lists the mechanisms [OAUTHBEARER]"),
            (self.imap(["IMAP4rev1", "STARTTLS"], tls=True), "advertises STARTTLS inside TLS"),
            (conformance.check_transcript("native", transcript(["PIPELINING"], ["PLAIN"], profile="lmtp"), LMTP,
                                          {**SETS, "may": {"PIPELINING"}}), "profile lmtp has no sign-in"),
        ]
        for errors, fragment in cases:
            with self.subTest(fragment=fragment):
                self.assertEqual(len(errors), 1, errors)
                self.assertIn(fragment, errors[0])

    def test_something_that_is_not_a_transcript_fails(self):
        good = transcript(["PIPELINING"])
        for broken in ({}, [], "PIPELINING", None, {**good, "advertised": []}, {**good, "advertised": "PIPELINING"},
                       {**good, "advertised": ["PIPELINING", ""]}, {**good, "mechanisms": "PLAIN"},
                       {**good, "mechanisms": None}, {**good, "advertised": [7]}, {**good, "tls": "no"},
                       {**good, "authenticated": 0}, {**good, "tls": None}):
            with self.subTest(broken=broken):
                errors = conformance.check_transcript("native", broken, PROFILE, SETS)
                self.assertEqual(len(errors), 1)
                self.assertIn("not a", errors[0])

    def test_an_organization_can_only_narrow_the_profile(self):
        MAY = SETS["may"]
        self.assertEqual(conformance.select(PROFILE, MAY, ["PIPELINING"]), [])
        self.assertEqual(conformance.select(PROFILE, MAY, []), [])
        self.assertEqual(conformance.select(PROFILE, MAY, ["PIPELINING", "ETRN"]),
                         ["selection for profile smtp-ingress: ETRN is outside the profile and cannot be selected"])
        self.assertEqual(len(conformance.select(PROFILE, MAY, ["X-EXPERIMENT"])), 1)
        self.assertIn("not a list", conformance.select(PROFILE, MAY, "PIPELINING")[0])


class MechanismSetsTest(unittest.TestCase):
    @staticmethod
    def entry(ident, compat, disposition=None, kind="sasl-mechanism"):
        return {"kind": kind, "id": ident, "compat": compat, **({"disposition": disposition} if disposition else {})}

    def test_mechanisms_come_from_the_assignments_of_every_product(self):
        assignments = {"postfix": [self.entry("PLAIN", "exact-interoperability"), self.entry("ETRN", "excluded", "D-5", "ehlo-keyword")],
                       "dovecot": [self.entry("PLAIN", "exact-interoperability"), self.entry("OAUTHBEARER", "native-equivalent"),
                                   self.entry("CRAM-MD5", "excluded", "D-6")]}
        may, never, errors = conformance.mechanism_sets(assignments, {"sasl_never": [{"mechanism": "NTLM", "disposition": "D-6"}]})
        self.assertEqual((may, never, errors), ({"PLAIN", "OAUTHBEARER"}, {"CRAM-MD5": "D-6", "NTLM": "D-6"}, []))

    def test_contradictions_fail_and_never_wins(self):
        assignments = {"postfix": [self.entry("LOGIN", "exact-interoperability"), self.entry("PLAIN", "exact-interoperability"),
                                   self.entry("X", "import-only", "D-1")],
                       "dovecot": [self.entry("LOGIN", "excluded", "D-6")]}
        may, never, errors = conformance.mechanism_sets(assignments, {"sasl_never": [{"mechanism": "PLAIN", "disposition": "D-6"}]})
        self.assertEqual(may, set())
        self.assertEqual(never, {"LOGIN": "D-6", "PLAIN": "D-6"})
        self.assertEqual(len(errors), 3, errors)
        for fragment in ("X (postfix) is import-only", "LOGIN is offered under one reference product and never under another",
                         "sasl_never lists PLAIN, which the assignments allow"):
            self.assertTrue(any(fragment in e for e in errors), fragment)

    def test_imap_auth_capabilities_follow_the_mechanisms(self):
        assignments = {"dovecot": [self.entry("IMAP4rev1", "exact-interoperability", kind="imap-capability"),
                                   self.entry("AUTH=PLAIN", "exact-interoperability", kind="imap-capability"),
                                   self.entry("PLAIN", "exact-interoperability"), self.entry("OAUTHBEARER", "exact-interoperability"),
                                   self.entry("CRAM-MD5", "excluded", "D-6")]}
        sets, errors = conformance.wire_sets(IMAP, assignments, {})
        self.assertEqual(errors, [])
        self.assertEqual(sets["may"], {"IMAP4rev1", "AUTH=PLAIN", "AUTH=OAUTHBEARER"})
        self.assertEqual(sets["never"], {"AUTH=CRAM-MD5": "D-6"})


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
            (lambda d: first(d)["mechanisms"].append("LOGIN"), "offers sign-in mechanism LOGIN, which no assignment allows"),
            (lambda d: first(d)["mechanisms"].append("PLAIN"), "lists sign-in mechanisms without advertising AUTH"),
            (lambda d: first(d)["advertised"].append("PIPELINING"), "advertises PIPELINING more than once"),
            (lambda d: d["profiles"]["sasl_never"].append({"mechanism": "PLAIN", "disposition": "D-1"}), "sasl_never lists PLAIN, which the assignments allow"),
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
