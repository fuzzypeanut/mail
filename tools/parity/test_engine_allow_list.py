"""Negative and positive cases for engine_allow_list.py. The negative cases change a copy of the committed list or use
synthetic data. Run: python -I tools/parity/test_engine_allow_list.py."""
import contextlib
import copy
import io
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import engine_allow_list as allow_list  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[2]


def synthetic():
    legend = {use: "x" for use in allow_list.USES}
    return {
        "allow": {"schema": 1, "prd": "0093", "requirement": "E-4", "engine": "A", "slice": "first", "statement": "x",
                  "use": legend, "check": "x", "identifiers": [
                      {"product": "dovecot", "kind": "setting", "id": "example_setting", "use": "set", "basis": ["a"]},
                      {"product": "postfix", "kind": "parameter", "id": "example_parameter", "use": "set", "basis": ["a"]},
                      {"product": "rspamd", "kind": "module", "id": "example", "use": "configure-module", "basis": ["a"]}]},
        "inventory": {
            "postfix": {"items": [{"kind": "parameter", "id": "example_parameter", "source": "s"},
                                  {"kind": "restriction-name", "id": "example_setting", "source": "s"}]},
            "dovecot": {"items": [{"kind": "setting", "id": "example_setting", "source": "s"}]},
            "rspamd": {"items": [{"kind": "module", "id": "example", "source": "s"},
                                 {"kind": "option", "id": "example.path", "source": "s"}]},
        },
    }


class AllowList(unittest.TestCase):
    def errors(self, data):
        return allow_list.check(data)[0]

    def assert_error(self, data, fragment):
        errors = self.errors(data)
        self.assertTrue(any(fragment in e for e in errors), f"expected an error containing {fragment!r}, got {errors}")

    def test_committed_list_is_in_the_committed_inventory(self):
        errors, counts = allow_list.check(allow_list.load(ROOT))
        self.assertEqual(errors, [])
        self.assertTrue(all(counts[product] > 0 for product in allow_list.PRODUCTS))

    def test_unknown_identifier_in_the_committed_list_fails(self):
        data = allow_list.load(ROOT)
        data["allow"]["identifiers"].append({"product": "rspamd", "kind": "option", "id": "zz_inventory_no_such_option",
                                             "use": "set", "basis": ["deliberately unknown"]})
        errors = self.errors(data)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("allow-list identifier rspamd:option:zz_inventory_no_such_option is not in parity/inventory", errors[0])

    def test_identifier_removed_from_the_inventory_fails(self):
        data = allow_list.load(ROOT)
        items = data["inventory"]["postfix"]["items"]
        data["inventory"]["postfix"]["items"] = [i for i in items if (i["kind"], i["id"]) != ("parameter", "mynetworks")]
        self.assert_error(data, "allow-list identifier postfix:parameter:mynetworks is not in parity/inventory")

    def test_synthetic_list_passes(self):
        self.assertEqual(self.errors(synthetic()), [])

    def test_same_id_of_another_kind_does_not_count(self):
        data = synthetic()
        data["allow"]["identifiers"][1] = {"product": "postfix", "kind": "parameter", "id": "example_setting",
                                           "use": "set", "basis": ["a"]}
        self.assert_error(data, "postfix:parameter:example_setting is not in parity/inventory")

    def test_same_id_of_another_product_does_not_count(self):
        data = synthetic()
        data["allow"]["identifiers"][2] = {"product": "rspamd", "kind": "setting", "id": "example_setting",
                                           "use": "set", "basis": ["a"]}
        self.assert_error(data, "rspamd:setting:example_setting is not in parity/inventory")

    def test_duplicate_entry_fails(self):
        data = synthetic()
        data["allow"]["identifiers"].insert(1, copy.deepcopy(data["allow"]["identifiers"][0]))
        self.assert_error(data, "duplicate identifier dovecot:setting:example_setting")

    def test_malformed_entries_fail(self):
        for change in ({"product": "exim"}, {"use": "anything"}, {"id": " padded"}, {"basis": []}, {"extra": 1},
                       {"basis": ["b", "a"]}):
            data = synthetic()
            data["allow"]["identifiers"][0].update(change)
            self.assert_error(data, "malformed entry")

    def test_use_must_fit_the_kind(self):
        data = synthetic()
        data["allow"]["identifiers"][2]["use"] = "set"
        self.assert_error(data, "does not fit its kind")

    def test_unsorted_list_fails(self):
        data = synthetic()
        data["allow"]["identifiers"].reverse()
        self.assert_error(data, "not sorted")

    def test_wrong_schema_or_scope_fails(self):
        data = synthetic()
        data["allow"]["schema"] = 2
        self.assert_error(data, "wrong schema")
        data = synthetic()
        data["allow"]["slice"] = "second"
        self.assert_error(data, "not the PRD 0093 E-4 list")
        data = synthetic()
        data["allow"]["identifiers"] = []
        self.assert_error(data, "no identifiers")

    def test_rendered_output_half_is_not_written(self):
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            self.assertEqual(allow_list.main(["engine_allow_list.py", str(ROOT), "--rendered", "x"]), 2)
        self.assertIn("order step 8", printed.getvalue())
        with self.assertRaises(NotImplementedError):
            allow_list.rendered_outside_allow_list({}, [])


if __name__ == "__main__":
    unittest.main()
