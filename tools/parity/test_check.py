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


ROWS = (("MAIL-0078-12", "named-initial"), ("MAIL-0082-01", "named-initial"), ("MAIL-0086-01", "named-initial"),
        ("MAIL-0090-01", "pending-classification"))


def evidence(cap, state="planned", tests=None):
    prd = cap[5:9]
    return {"prd": f"prds/Todo/{prd}-example.md", "stage": prd, "settings": {"rule": "resource", "levels": ["server"]},
            "tests": tests or [f"tests/parity/{cap}"], "state": state}


def fixture():
    """A small, complete and valid data set: every gate count is zero."""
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
    rows = [{"id": cid, "prd": cid[5:9], "rule": "resource", "server": "a control", "org": "-", "personal": "-",
             "catalog_mapping_status": status} for cid, status in ROWS]
    rows[2]["dispositions"] = ["D-1"]
    rows[3]["dispositions"] = ["P-1"]
    data = {
        "matrix": {
            "baseline": {"postfix": "1.0.0", "dovecot_ce": "2.0.0", "rspamd": "3.0.0"},
            "groups": [{"rows": rows}],
            "catalog": catalog,
            "catalog_summary": {"unique_identifiers": 4, "mapping_edges": 5, "capabilities_with_named_mapping": 3,
                                "capabilities_pending_classification": 1,
                                "pending_classification_ids": ["MAIL-0090-01"]},
            "dispositions": {"items": [{"id": "D-1", "capabilities": ["MAIL-0086-01"]}]},
            "execution_stages": [{"id": cid[5:9], "prd": cid[5:9]} for cid, _ in ROWS],
        },
        "catalog_md": markdown(catalog),
        "baseline": {"references": {"postfix": {"version": "1.0.0"}, "dovecot": {"version": "2.0.0"},
                                    "rspamd": {"version": "3.0.0"}},
                     "open_owner_questions": [],
                     "provisional_owner_answers": [
                         {"id": "P-1", "question": "OQ-1", "topic": "Example", "outcome": "Excluded",
                          "status": "provisional", "date": "2026-12-25", "capabilities": ["MAIL-0090-01"],
                          "answer": "Not offered.", "evidence": "It is refused."}]},
        "pending": {"pending": []},
        "resolutions": {"resolutions": [{"family": "Rspamd / protocols", "identifier": "Example-Protocol",
                                         "resolution": "owner-disposition", "disposition": "D-1",
                                         "reason": "Excluded; nothing exists to link."}]},
        "inventory": {
            "postfix": {"schema": 1, "product": "postfix", "reference": {"version": "1.0.0"}, "sources": {"s": "x"},
                        "items": [{"kind": "ehlo-keyword", "id": "ETRN", "source": "s"},
                                  {"kind": "ehlo-keyword", "id": "PIPELINING", "source": "s"},
                                  {"kind": "manual-page", "id": "postmap.1", "source": "s"},
                                  {"kind": "parameter", "id": "example_parameter", "source": "s"},
                                  {"kind": "sasl-mechanism", "id": "PLAIN", "source": "s"}]},
            "dovecot": {"schema": 1, "product": "dovecot", "reference": {"version": "2.0.0"}, "sources": {"s": "x"},
                        "items": [{"kind": "plugin", "id": "imap_acl", "source": "s"}]},
            "rspamd": {"schema": 1, "product": "rspamd", "reference": {"version": "3.0.0"}, "sources": {"s": "x"},
                       "items": [{"kind": "module", "id": "dkim", "source": "s", "state": "enabled"},
                                 {"kind": "option", "id": "dkim.example", "source": "s", "type": "string"}]},
        },
        "rules": {"rules": [
            {"product": "postfix", "kind": "ehlo-keyword", "match": "ETRN", "capability": "MAIL-0078-12",
             "compat": "excluded", "disposition": "D-1"},
            {"product": "postfix", "kind": "ehlo-keyword|sasl-mechanism", "match": ".*", "capability": "MAIL-0078-12",
             "compat": "exact-interoperability"},
            {"product": "postfix", "kind": "manual-page", "match": r"postmap\.1", "capability": "MAIL-0090-01",
             "compat": "replaced", "disposition": "D-1"},
            {"product": "postfix", "kind": "parameter", "match": "example_.*", "capability": "MAIL-0078-12",
             "compat": "native-equivalent"},
            {"product": "dovecot", "kind": "plugin", "match": "imap_acl", "capability": "MAIL-0082-01",
             "compat": "native-equivalent"},
            {"product": "rspamd", "kind": "module", "match": "dkim", "capability": "MAIL-0086-01",
             "compat": "native-equivalent"},
            {"product": "rspamd", "kind": "option", "match": ".*", "capability": "@module", "compat": "native-equivalent"},
        ]},
        "assignments": {"postfix": None, "dovecot": None, "rspamd": None},
        "capabilities": {"capabilities": [
            {"id": "MAIL-0078-12", "classification": "upstream-backed",
             "evidence": evidence("MAIL-0078-12", "verified", ["tests/parity.sh"])},
            {"id": "MAIL-0082-01", "classification": "composite", "rationale": "An FP rule on top of the plug-in.",
             "evidence": evidence("MAIL-0082-01")},
            {"id": "MAIL-0086-01", "classification": "upstream-backed", "evidence": evidence("MAIL-0086-01")},
            {"id": "MAIL-0090-01", "classification": "fp-specific", "rationale": "An FP console.",
             "evidence": evidence("MAIL-0090-01")},
        ]},
        "prd_text": {f"prds/Todo/{cid[5:9]}-example.md": f"| {cid} | Example |" for cid, _ in ROWS},
        "existing_paths": ["tests/parity.sh"],
        "profiles": {"sasl_never": [{"mechanism": "CRAM-MD5", "disposition": "D-1"}],
                     "profiles": [{"id": "smtp-ingress", "protocol": "smtp", "product": "postfix", "kind": "ehlo-keyword",
                                   "capability": "MAIL-0078-12"}]},
        "transcripts": {"transcripts": [
            {"id": "postfix-smtp-clear", "product": "postfix", "protocol": "smtp", "kind": "ehlo-keyword", "tls": False,
             "authenticated": False, "advertised": ["ETRN", "PIPELINING"], "mechanisms": ["PLAIN"]}]},
        "links": None,
    }
    result = check.analyse(data)
    data["links"] = result["rendered"]
    data["assignments"] = {product: {"assignments": copy.deepcopy(entries)}
                           for product, entries in result["assignments"].items()}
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
        self.assertEqual(report["crosswalk keys resolved by review (owner-disposition)"], 1)
        self.assertEqual(report["assigned identifiers (excluded)"], 1)
        self.assertEqual(report["assigned identifiers (replaced)"], 1)
        self.assertEqual(report["assigned identifiers required of the native implementation (exact or equivalent)"], 6)
        self.assertEqual(report["capabilities classified fp-specific"], 1)
        self.assertEqual(report["capabilities with verified evidence"], 1)
        self.assertEqual(report["capabilities with planned evidence targets (not yet verified)"], 3)
        self.assertEqual(report["owner answers provisional (owner-disposition-pending)"], 1)
        self.assertEqual(report["reference capabilities the native profiles never advertise (with a disposition)"], 1)
        self.assertEqual(set(gate.values()), {0}, gate)

    def assertGate(self, data, name, count):
        errors, _, gate, _ = check.check(data)
        self.assertEqual(errors, [])
        self.assertEqual({k: v for k, v in gate.items() if v}, {name: count})

    def test_gate_counts_what_is_missing(self):
        data = fixture()
        data["pending"]["pending"] = [{"family": "Rspamd / protocols", "identifier": "Example-Protocol"}]
        data["resolutions"]["resolutions"] = []
        self.assertGate(data, "crosswalk keys pending a source (no exact inventory match)", 1)
        data = fixture()
        data["assignments"]["rspamd"] = None
        self.assertGate(data, "inventory identifiers with no capability (rspamd)", 2)
        data = fixture()
        del data["assignments"]["postfix"]["assignments"][3]
        self.assertGate(data, "inventory identifiers with no capability (postfix)", 1)
        data = fixture()
        del data["capabilities"]["capabilities"][1]["classification"]
        self.assertGate(data, "capabilities pending classification", 1)
        data = fixture()
        del data["capabilities"]["capabilities"][1]["evidence"]
        self.assertGate(data, "capabilities without evidence targets", 1)
        data = fixture()
        data["baseline"]["open_owner_questions"] = [{"id": "OQ-9", "topic": "Example", "capabilities": []}]
        self.assertGate(data, "unresolved owner questions", 1)

    def test_resolutions(self):
        entry = {"family": "Rspamd / protocols", "identifier": "Example-Protocol", "reason": "Reviewed."}
        cases = [
            ({**entry, "resolution": "alias", "inventory": ["rspamd:module:dkim"]}, None),
            ({**entry, "resolution": "historical"}, None),
            ({**entry, "resolution": "not-in-baseline"}, None),
            ({**entry, "resolution": "alias", "inventory": ["rspamd:module:nope"]}, "not a rspamd inventory identifier"),
            ({**entry, "resolution": "alias", "inventory": ["postfix:manual-page:postmap.1"]},
             "not a rspamd inventory identifier"),
            ({**entry, "resolution": "alias", "inventory": []}, "malformed inventory list"),
            ({**entry, "resolution": "alias"}, "malformed or duplicate entry"),
            ({**entry, "resolution": "owner-disposition", "disposition": "D-9"}, "unknown disposition 'D-9'"),
            ({**entry, "resolution": "waived"}, "malformed or duplicate entry"),
            ({**entry, "resolution": "historical", "reason": ""}, "malformed or duplicate entry"),
            ({**entry, "identifier": "Other", "resolution": "historical"}, "Other is not in the crosswalk"),
            ({"family": "Postfix / manpages", "identifier": "postmap", "resolution": "historical", "reason": "x"},
             "postmap now resolves to the inventory"),
        ]
        for resolution, fragment in cases:
            with self.subTest(resolution=resolution):
                data = fixture()
                data["resolutions"]["resolutions"] = [resolution]
                if fragment is None:
                    self.assertEqual(errors_of(data), [])
                else:
                    self.assertError(data, fragment)
        data = fixture()
        data["pending"]["pending"] = [{"family": "Rspamd / protocols", "identifier": "Example-Protocol"}]
        self.assertError(data, "is also resolved")

    def test_alias_gives_the_crosswalk_capability(self):
        data = fixture()
        data["resolutions"]["resolutions"] = [{"family": "Rspamd / protocols", "identifier": "Example-Protocol",
                                               "resolution": "alias", "inventory": ["rspamd:option:dkim.example"],
                                               "reason": "The option that enables it."}]
        result = check.analyse(data)
        self.assertEqual(result["crosswalk"]["rspamd:option:dkim.example"], "MAIL-0086-01")
        self.assertEqual(result["crosswalk"]["postfix:manual-page:postmap.1"], "MAIL-0078-12")
        self.assertError(data, "assignment of rspamd:option:dkim.example differs from the rules")

    def test_unassigned_identifier_fails(self):
        data = fixture()
        data["inventory"]["postfix"]["items"].append({"kind": "parameter", "id": "new_upstream_parameter", "source": "s"})
        self.assertError(data, "unassigned identifier postfix:parameter:new_upstream_parameter: no assignment rule matches it")
        data = fixture()
        data["inventory"]["rspamd"]["items"].append({"kind": "option", "id": "newmodule.option", "source": "s"})
        self.assertError(data, "unassigned identifier rspamd:option:newmodule.option")

    def test_new_identifier_that_a_rule_matches_is_not_assigned_until_frozen(self):
        data = fixture()
        data["inventory"]["postfix"]["items"].append({"kind": "parameter", "id": "example_new", "source": "s"})
        self.assertGate(data, "inventory identifiers with no capability (postfix)", 1)

    def test_frozen_assignments_must_equal_the_rules(self):
        cases = [
            (lambda d: d["assignments"]["postfix"]["assignments"][3].update(capability="MAIL-0090-01"),
             "assignment of postfix:parameter:example_parameter differs from the rules"),
            (lambda d: d["assignments"]["postfix"]["assignments"][3].update(compat="excluded"),
             "assignment of postfix:parameter:example_parameter differs from the rules"),
            (lambda d: d["assignments"]["postfix"]["assignments"].append(
                {"kind": "parameter", "id": "removed_upstream", "capability": "MAIL-0078-12",
                 "compat": "native-equivalent", "basis": "rule"}), "removed_upstream is not assigned by the rules"),
            (lambda d: d["assignments"]["postfix"]["assignments"].append(d["assignments"]["postfix"]["assignments"][0]),
             "malformed or duplicate entry"),
            (lambda d: d["assignments"]["postfix"]["assignments"].reverse(), "is not in inventory order"),
            (lambda d: d["assignments"].update(postfix=["x"]), "parity/assignments/postfix.json is malformed"),
            (lambda d: d["rules"]["rules"][3].update(capability="MAIL-0078-99"), "names unknown capability MAIL-0078-99"),
            (lambda d: d["rules"]["rules"][0].update(disposition="D-7"), "names unknown disposition D-7"),
            (lambda d: d["rules"]["rules"].append(
                {"product": "postfix", "kind": "parameter", "match": "never_.*", "capability": "MAIL-0078-12",
                 "compat": "native-equivalent"}), "matches nothing; remove it"),
        ]
        for mutate, fragment in cases:
            with self.subTest(fragment=fragment):
                data = fixture()
                mutate(data)
                self.assertError(data, fragment)

    def test_dispositions_and_rows_must_agree(self):
        cases = [
            (lambda d: d["matrix"]["groups"][0]["rows"][2].pop("dispositions"), "MAIL-0086-01 does not carry disposition D-1"),
            (lambda d: d["matrix"]["groups"][0]["rows"][3].pop("dispositions"), "MAIL-0090-01 does not carry disposition P-1"),
            (lambda d: d["matrix"]["groups"][0]["rows"][0].update(dispositions=["D-1"]),
             "MAIL-0078-12 carries disposition D-1, which does not name it"),
            (lambda d: d["matrix"]["groups"][0]["rows"][0].update(dispositions=["D-5"]), "carries unknown disposition D-5"),
            (lambda d: d["matrix"]["dispositions"]["items"][0].update(capabilities=["MAIL-0001-01"]),
             "disposition D-1 names unknown capability"),
            (lambda d: d["matrix"]["dispositions"]["items"].append({"id": "D-1", "capabilities": []}),
             "disposition register: malformed or duplicate"),
            (lambda d: d["baseline"]["provisional_owner_answers"][0].update(status="confirmed"),
             "a confirmed decision belongs in the owner decision register"),
            (lambda d: d["baseline"]["provisional_owner_answers"][0].pop("evidence"), "provisional owner answer: malformed"),
            (lambda d: d["baseline"]["provisional_owner_answers"][0].update(answer=""), "provisional owner answer: malformed"),
            (lambda d: d["baseline"]["provisional_owner_answers"][0].update(id="D-2"), "provisional owner answer: malformed"),
            (lambda d: d["baseline"].update(open_owner_questions=[{"id": "OQ-1", "topic": "Example", "capabilities": []}]),
             "OQ-1 is listed as open and as answered"),
            (lambda d: d["baseline"].update(open_owner_questions=[{"id": "OQ-2", "capabilities": ["MAIL-0001-01"]}]),
             "open owner question OQ-2 names unknown capability"),
        ]
        for mutate, fragment in cases:
            with self.subTest(fragment=fragment):
                data = fixture()
                mutate(data)
                self.assertError(data, fragment)

    def test_classification_and_evidence(self):
        def cap(d, index):
            return d["capabilities"]["capabilities"][index]
        cases = [
            (lambda d: cap(d, 3).pop("rationale"), "MAIL-0090-01 is fp-specific without a rationale"),
            (lambda d: cap(d, 3).update(classification="upstream-backed"), "MAIL-0090-01 is upstream-backed but no inventory"),
            (lambda d: cap(d, 0).update(classification="fp-specific", rationale="x"), "MAIL-0078-12 is fp-specific but inventory"),
            (lambda d: cap(d, 3).update(classification="composite"), "composite with no upstream link of its own"),
            (lambda d: cap(d, 3).update(classification="composite", related=["MAIL-0090-01"]), "no valid related capability"),
            (lambda d: cap(d, 3).update(classification="composite", related=["MAIL-0001-01"]), "no valid related capability"),
            (lambda d: cap(d, 3).update(related=["MAIL-0078-12"]), "lists related capabilities but is not composite"),
            (lambda d: cap(d, 0).update(classification="waived"), "has classification 'waived'"),
            (lambda d: cap(d, 0).update(note="x"), "has unknown field 'note'"),
            (lambda d: d["capabilities"]["capabilities"].append({"id": "MAIL-0001-01"}), "is not a capability of the matrix"),
            (lambda d: d["capabilities"]["capabilities"].append(cap(d, 0)), "malformed or duplicate entry"),
            (lambda d: cap(d, 0)["evidence"].pop("stage"), "evidence of MAIL-0078-12 is malformed"),
            (lambda d: cap(d, 0)["evidence"].update(prd="prds/Todo/0082-example.md"), "missing or not the owning PRD"),
            (lambda d: cap(d, 0)["evidence"].update(prd="prds/Todo/0078-other.md"), "missing or not the owning PRD"),
            (lambda d: d["prd_text"].update({"prds/Todo/0078-example.md": "no identifiers"}), "does not mention MAIL-0078-12"),
            (lambda d: cap(d, 0)["evidence"].update(stage="0082"), "not an execution stage of PRD 0078"),
            (lambda d: cap(d, 0)["evidence"]["settings"].update(rule="merge"), "the matrix row gives"),
            (lambda d: cap(d, 0)["evidence"]["settings"].update(levels=["server", "org"]), "the matrix row gives"),
            (lambda d: cap(d, 0)["evidence"].update(tests=[]), "has no test target"),
            (lambda d: cap(d, 0)["evidence"].update(tests=["a", "a"]), "has no test target"),
            (lambda d: cap(d, 0)["evidence"].update(state="done"), "has state 'done'"),
            (lambda d: cap(d, 1)["evidence"].update(state="verified"),
             "is verified but its test 'tests/parity/MAIL-0082-01' does not exist"),
        ]
        for mutate, fragment in cases:
            with self.subTest(fragment=fragment):
                data = fixture()
                mutate(data)
                self.assertError(data, fragment)
        data = fixture()
        cap(data, 3).update(classification="composite", related=["MAIL-0078-12"])
        self.assertEqual(errors_of(data), [])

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
        data["resolutions"]["resolutions"] = []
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
        items.append(dict(items[2]))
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
