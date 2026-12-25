"""Negative and positive cases for assign.py with synthetic data. Run: python -I tools/parity/test_assign.py."""
import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import assign  # noqa: E402


def rule(product, kind, match, capability, compat="native-equivalent", disposition=None):
    made = {"product": product, "kind": kind, "match": match, "capability": capability, "compat": compat}
    if disposition:
        made["disposition"] = disposition
    return made


def inventory(**products):
    return {product: {"items": [{"kind": kind, "id": ident, "source": "s"} for kind, ident in items]}
            for product, items in products.items()}


class AssignTest(unittest.TestCase):
    def test_first_matching_rule_decides_and_the_match_is_full(self):
        inv = inventory(postfix=[("parameter", "smtpd_tls_cert_file"), ("parameter", "smtpd_banner"),
                                 ("parameter", "not_smtpd_banner"), ("command", "sendmail")])
        rules = [rule("postfix", "parameter", "smtpd_tls_.*", "MAIL-0074-09"),
                 rule("postfix", "parameter", "smtpd_.*", "MAIL-0075-01"),
                 rule("postfix", "parameter", "not_.*", "MAIL-0090-05"),
                 rule("postfix", "command|manual-page", "sendmail", "MAIL-0077-13", "exact-interoperability")]
        built, errors = assign.build(inv, rules, {})
        self.assertEqual(errors, [])
        self.assertEqual([(e["id"], e["capability"], e["compat"], e["basis"]) for e in built["postfix"]], [
            ("smtpd_tls_cert_file", "MAIL-0074-09", "native-equivalent", "rule"),
            ("smtpd_banner", "MAIL-0075-01", "native-equivalent", "rule"),
            ("not_smtpd_banner", "MAIL-0090-05", "native-equivalent", "rule"),
            ("sendmail", "MAIL-0077-13", "exact-interoperability", "rule")])

    def test_the_crosswalk_decides_the_capability_and_the_rule_the_class(self):
        inv = inventory(postfix=[("daemon-program", "qmqpd")])
        rules = [rule("postfix", "daemon-program", "qmqpd", "MAIL-0090-05", "excluded", "D-5")]
        built, errors = assign.build(inv, rules, {"postfix:daemon-program:qmqpd": "MAIL-0078-04"})
        self.assertEqual(errors, [])
        self.assertEqual(built["postfix"], [{"kind": "daemon-program", "id": "qmqpd", "capability": "MAIL-0078-04",
                                             "compat": "excluded", "disposition": "D-5", "basis": "crosswalk"}])

    def test_module_capability(self):
        inv = inventory(rspamd=[("module", "dkim"), ("option", "dkim.sign_headers"), ("option", "dkim"),
                                ("option", "unknown.key")])
        rules = [rule("rspamd", "module", "dkim", "MAIL-0086-02"), rule("rspamd", "option", ".*", "@module")]
        built, errors = assign.build(inv, rules, {})
        self.assertEqual([(e["id"], e["capability"], e["basis"]) for e in built["rspamd"]],
                         [("dkim", "MAIL-0086-02", "rule"), ("dkim.sign_headers", "MAIL-0086-02", "module"),
                          ("dkim", "MAIL-0086-02", "module")])
        self.assertEqual(len(errors), 1)
        self.assertIn("unassigned identifier rspamd:option:unknown.key: its first segment names no module", errors[0])

    def test_identifier_without_a_rule_is_an_error(self):
        inv = inventory(postfix=[("parameter", "brand_new")], dovecot=[("setting", "smtpd_banner")])
        built, errors = assign.build(inv, [rule("postfix", "parameter", "smtpd_.*", "MAIL-0075-01")], {})
        self.assertEqual(built, {"postfix": [], "dovecot": []})
        self.assertEqual(sorted(errors), [
            "assignment rule for postfix parameter 'smtpd_.*' matches nothing; remove it",
            "unassigned identifier dovecot:setting:smtpd_banner: no assignment rule matches it",
            "unassigned identifier postfix:parameter:brand_new: no assignment rule matches it"])

    def test_malformed_rules(self):
        inv = inventory(postfix=[("parameter", "a")])
        good = rule("postfix", "parameter", "a", "MAIL-0075-01")
        cases = [
            ({**good, "compat": "waived"}, "unknown compatibility class 'waived'"),
            ({**good, "compat": "excluded"}, "excluded needs a disposition"),
            ({**good, "compat": "replaced"}, "replaced needs a disposition"),
            ({**good, "compat": "import-only"}, "import-only needs a disposition"),
            ({**good, "disposition": "D-1"}, "native-equivalent must not name a disposition"),
            ({**good, "match": "("}, "bad pattern '('"),
            ({**good, "note": "x"}, "malformed"),
            ({k: v for k, v in good.items() if k != "capability"}, "malformed"),
            ({**good, "match": ""}, "malformed"),
            ("smtpd_.*", "malformed"),
        ]
        for bad, fragment in cases:
            with self.subTest(fragment=fragment):
                _, errors = assign.build(inv, [bad], {})
                self.assertTrue(any(fragment in e for e in errors), errors)
                self.assertTrue(any("unassigned identifier postfix:parameter:a" in e for e in errors), errors)

    def test_render_is_stable_json(self):
        inv = inventory(postfix=[("parameter", "a"), ("parameter", "b")])
        built, _ = assign.build(inv, [rule("postfix", "parameter", ".*", "MAIL-0075-01")], {})
        rendered = assign.render("postfix", built["postfix"])
        self.assertEqual(json.loads(rendered)["assignments"], built["postfix"])
        self.assertEqual(rendered, assign.render("postfix", json.loads(rendered)["assignments"]))
        self.assertTrue(rendered.endswith("}\n"))


if __name__ == "__main__":
    unittest.main()
