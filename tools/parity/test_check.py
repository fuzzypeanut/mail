"""Negative and positive cases for check.py with synthetic data. Run: python -I -m unittest (from tools/parity) or
python -I tools/parity/test_check.py."""
import copy
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import check  # noqa: E402
import normalize  # noqa: E402


def markdown(catalog):
    rows = ["| Catalog | Identifier | Capability | PRD | Status |", "| --- | --- | --- | --- | --- |"]
    for entry in catalog:
        caps = "; ".join(m["capability"] for m in entry["mappings"])
        prds = "; ".join(f"[{m['prd']} Example](Todo/{m['prd']}.md)" for m in entry["mappings"])
        rows.append(f"| {entry['family']} | {entry['identifier']} | {caps} | {prds} | Proposed / unverified |")
    return "\n".join(rows) + "\n"


def fixture():
    catalog = [
        {"family": "Postfix / manpages", "identifier": "postmap",
         "mappings": [{"capability": "MAIL-0078-12", "prd": "0078", "status": "proposed-unverified"}]},
        {"family": "Dovecot / plugins", "identifier": "imap-acl",
         "mappings": [{"capability": "MAIL-0082-01", "prd": "0082", "status": "proposed-unverified"}]},
        {"family": "Rspamd / modules", "identifier": "dkim",
         "mappings": [{"capability": "MAIL-0086-01", "prd": "0086", "status": "proposed-unverified"},
                      {"capability": "MAIL-0082-01", "prd": "0082", "status": "proposed-unverified"}]},
        {"family": "Rspamd / protocols", "identifier": "Example-Protocol",
         "mappings": [{"capability": "MAIL-0086-01", "prd": "0086", "status": "proposed-unverified"}]},
    ]
    rows = [{"id": cid, "catalog_mapping_status": status} for cid, status in
            (("MAIL-0078-12", "named-initial"), ("MAIL-0082-01", "named-initial"),
             ("MAIL-0086-01", "named-initial"), ("MAIL-0090-01", "pending-classification"))]
    data = {
        "matrix": {
            "baseline": {"postfix": "1.0.0", "dovecot_ce": "2.0.0", "rspamd": "3.0.0"},
            "groups": [{"rows": rows}],
            "catalog": catalog,
            "catalog_summary": {"unique_identifiers": 4, "mapping_edges": 5, "capabilities_with_named_mapping": 3,
                                "capabilities_pending_classification": 1,
                                "pending_classification_ids": ["MAIL-0090-01"]},
            "dispositions": {"register": [{"id": "D-1", "capabilities": ["MAIL-0086-01"]}]},
        },
        "catalog_md": markdown(catalog),
        "baseline": {"references": {"postfix": {"version": "1.0.0"}, "dovecot": {"version": "2.0.0"},
                                    "rspamd": {"version": "3.0.0"}},
                     "open_owner_questions": [{"id": "OQ-1", "capabilities": ["MAIL-0090-01"]}]},
        "pending": {"pending": [{"family": "Rspamd / protocols", "identifier": "Example-Protocol"}]},
        "inventory": {
            "postfix": {"schema": 1, "product": "postfix", "reference": {"version": "1.0.0"}, "sources": {"s": "x"},
                        "items": [{"kind": "manual-page", "id": "postmap.1", "source": "s"},
                                  {"kind": "parameter", "id": "example_parameter", "source": "s"}]},
            "dovecot": {"schema": 1, "product": "dovecot", "reference": {"version": "2.0.0"}, "sources": {"s": "x"},
                        "items": [{"kind": "plugin", "id": "imap_acl", "source": "s"}]},
            "rspamd": {"schema": 1, "product": "rspamd", "reference": {"version": "3.0.0"}, "sources": {"s": "x"},
                       "items": [{"kind": "module", "id": "dkim", "source": "s", "state": "enabled"},
                                 {"kind": "option", "id": "dkim.example", "source": "s", "type": "string"}]},
        },
        "links": None,
    }
    data["links"] = check.check(data)[3]
    return data


def errors_of(data):
    return check.check(data)[0]


class CheckTest(unittest.TestCase):
    def assertError(self, data, fragment):
        errors = errors_of(data)
        self.assertTrue(any(fragment in e for e in errors), f"no error containing {fragment!r} in {errors}")

    def test_valid_fixture_passes_and_reports(self):
        data = fixture()
        errors, report, gate, _ = check.check(data)
        self.assertEqual(errors, [])
        self.assertEqual(report["crosswalk keys linked exactly to the inventory"], 3)
        self.assertEqual(gate["crosswalk keys pending a source (no exact inventory match)"], 1)
        self.assertEqual(gate["inventory identifiers with no capability (postfix)"], 1)
        self.assertEqual(gate["inventory identifiers with no capability (rspamd)"], 1)
        self.assertEqual(gate["capabilities pending classification"], 1)
        self.assertEqual(gate["capabilities without evidence targets"], 4)
        self.assertEqual(gate["unresolved owner questions"], 1)

    def test_exact_rules(self):
        index = {("postfix", "manual-page"): ["postmap.1"], ("dovecot", "plugin"): ["imap_acl"]}
        self.assertEqual(check.resolve("Postfix / manpages", "postmap", index), ["postfix:manual-page:postmap.1"])
        self.assertEqual(check.resolve("Postfix / manpages", "postmap.1", index), ["postfix:manual-page:postmap.1"])
        self.assertEqual(check.resolve("Postfix / manpages", "Postmap", index), [])
        self.assertEqual(check.resolve("Dovecot / plugins", "imap-acl", index), ["dovecot:plugin:imap_acl"])
        self.assertEqual(check.resolve("Postfix / extensions", "postmap", index), [])

    def test_formats_link_only_to_probed_storage_drivers(self):
        index = {("dovecot", "mail-storage-driver"): ["maildir", "mbox"], ("dovecot", "default-block"): ["sdbox"],
                 ("dovecot", "setting"): ["mdbox_rotate_size"], ("postfix", "mail-storage-driver"): ["imapc"]}
        self.assertEqual(check.resolve("Dovecot / formats", "mbox", index), ["dovecot:mail-storage-driver:mbox"])
        self.assertEqual(check.resolve("Dovecot / formats", "Maildir", index), [])
        self.assertEqual(check.resolve("Dovecot / formats", "sdbox", index), [])
        self.assertEqual(check.resolve("Dovecot / formats", "mdbox", index), [])
        self.assertEqual(check.resolve("Dovecot / formats", "imapc", index), [])

    def test_unknown_identifier_fails(self):
        data = fixture()
        data["pending"]["pending"] = []
        self.assertError(data, "unknown identifier Rspamd / protocols Example-Protocol")

    def test_new_unknown_identifier_fails(self):
        data = fixture()
        data["matrix"]["catalog"].append({"family": "Postfix / manpages", "identifier": "not-a-postfix-page",
                                          "mappings": [{"capability": "MAIL-0090-01", "prd": "0090",
                                                        "status": "proposed-unverified"}]})
        self.assertError(data, "unknown identifier Postfix / manpages not-a-postfix-page")

    def test_stale_pending_entry_fails(self):
        data = fixture()
        data["pending"]["pending"].append({"family": "Postfix / manpages", "identifier": "postmap"})
        self.assertError(data, "now resolves to the inventory")

    def test_duplicate_key_fails(self):
        data = fixture()
        data["matrix"]["catalog"].append(copy.deepcopy(data["matrix"]["catalog"][0]))
        self.assertError(data, "duplicate identifier key Postfix / manpages postmap")

    def test_duplicate_edge_fails(self):
        data = fixture()
        entry = data["matrix"]["catalog"][0]
        entry["mappings"].append(copy.deepcopy(entry["mappings"][0]))
        self.assertError(data, "duplicate mapping edge Postfix / manpages postmap -> MAIL-0078-12")

    def test_duplicate_inventory_identifier_fails(self):
        data = fixture()
        items = data["inventory"]["postfix"]["items"]
        items.append(dict(items[0]))
        self.assertError(data, "duplicate identifier manual-page:postmap.1")

    def test_malformed_entries_fail(self):
        cases = [
            (lambda d: d["matrix"]["catalog"][0].pop("mappings"), "malformed entry"),
            (lambda d: d["matrix"]["catalog"][0].update(family="Exim / manpages"), "unknown catalog family"),
            (lambda d: d["matrix"]["catalog"][0].update(identifier=" postmap"), "malformed identifier"),
            (lambda d: d["matrix"]["catalog"][0].update(mappings=[]), "has no mappings"),
            (lambda d: d["matrix"]["catalog"][0]["mappings"][0].update(prd="0077"), "with PRD"),
            (lambda d: d["matrix"]["catalog"][0]["mappings"][0].update(capability="MAIL-0078-99"), "unknown capability"),
            (lambda d: d["matrix"]["catalog"][0]["mappings"][0].update(status="done"), "mapping status"),
            (lambda d: d["inventory"]["postfix"]["items"].append({"kind": "x", "id": "", "source": "s"}), "malformed item"),
            (lambda d: d["inventory"]["postfix"]["items"].append({"kind": "x", "id": "y", "source": "s", "text": "prose"}),
             "malformed item"),
            *((lambda d, field=field, value=value: d["inventory"]["postfix"]["items"].append(
                {"kind": "x", "id": "y", "source": d["inventory"]["postfix"]["items"][0]["source"], field: value}),
               "malformed item")
              for field, value in (("type", {}), ("type", ""), ("state", 7), ("state", " enabled"),
                                   ("section", "not-a-list"), ("section", []), ("section", [""]),
                                   ("section", ["A", "A"]), ("section", [3]))),
            (lambda d: d["inventory"]["postfix"].update(sources={"s": ""}), "malformed sources"),
            (lambda d: d["inventory"]["postfix"].update(sources=["s"]), "malformed sources"),
            (lambda d: d["inventory"]["postfix"]["items"].append({"kind": "x", "id": "y", "source": "nope"}),
             "undeclared source"),
            (lambda d: d["inventory"]["rspamd"]["reference"].update(version="9.9.9"), "is not the baseline"),
            (lambda d: d["matrix"]["baseline"].update(postfix="0.1"), "matrix baseline postfix"),
        ]
        for mutate, fragment in cases:
            with self.subTest(fragment=fragment):
                data = fixture()
                mutate(data)
                self.assertError(data, fragment)

    def test_markdown_must_match_data(self):
        data = fixture()
        data["catalog_md"] = data["catalog_md"].replace("| dkim |", "| dkim_signing |")
        self.assertError(data, "catalog markdown")

    def test_summary_and_row_status_must_match(self):
        data = fixture()
        data["matrix"]["catalog_summary"]["mapping_edges"] = 6
        self.assertError(data, "catalog_summary.mapping_edges")
        data = fixture()
        data["matrix"]["groups"][0]["rows"][3]["catalog_mapping_status"] = "named-initial"
        self.assertError(data, "MAIL-0090-01 is named-initial")

    def test_stale_links_fail(self):
        data = fixture()
        data["links"] = data["links"].replace("postmap.1", "postmap.8")
        self.assertError(data, "crosswalk-links.json is out of date")


class LiveReplies(unittest.TestCase):
    clear = "220 mail.example.test ready\r\n250-mail.example.test\r\n250-STARTTLS\r\n250 PIPELINING\r\n221 Bye\r\n"
    tls = "250-mail.example.test\r\n250-AUTH PLAIN\r\n250 PIPELINING\r\n221 Bye\r\n"

    def test_union_of_complete_replies(self):
        found = normalize.live_keywords({"clear": self.clear, "tls": self.tls}, "fixture")
        self.assertEqual(found, [("STARTTLS", []), ("PIPELINING", []), ("AUTH", ["PLAIN"]), ("PIPELINING", [])])

    def test_missing_or_cut_transcript_fails(self):
        for name, broken in (("empty", ""), ("cut", "250-mail.example.test\r\n250-AUTH PLAIN\r\n"),
                             ("refused", "220 mail.example.test ready\r\n")):
            with self.assertRaises(SystemExit, msg=name) as caught:
                normalize.live_keywords({"clear": self.clear, "tls": broken}, "fixture")
            self.assertIn("no complete reply in tls", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
