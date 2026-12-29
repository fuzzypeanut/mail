"""Negative and positive cases for engine_allow_list.py. The negative cases change a copy of the committed list or use
synthetic data. Run: python -I tools/parity/test_engine_allow_list.py."""
import contextlib
import copy
import io
import json
import pathlib
import shutil
import sys
import tempfile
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
        data["allow"]["identifiers"].sort(key=lambda e: (e["product"], e["kind"], e["id"]))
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

    def test_rendered_argument_needs_a_directory(self):
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            self.assertEqual(allow_list.main(["engine_allow_list.py", str(ROOT), "--rendered"]), 2)
        self.assertIn("--rendered needs the directory", printed.getvalue())


FIXTURES = ROOT / "tests/engine/render-fixtures"


class Rendered(unittest.TestCase):
    """PRD 0093 E-4, second half. Each negative case changes one thing in a copy of a committed expected tree."""

    @classmethod
    def setUpClass(cls):
        cls.data = allow_list.load(ROOT)

    def errors(self, tree):
        return allow_list.rendered_outside_allow_list(self.data, tree)[0]

    def changed(self, path, change, fixture="two-organizations"):
        """The errors of the fixture with one file changed: change is text to append, or a function of the text."""
        with tempfile.TemporaryDirectory() as work:
            tree = pathlib.Path(work) / "revision"
            shutil.copytree(FIXTURES / fixture / "expected", tree)
            target = tree / path
            before = target.read_text() if target.exists() else ""
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(before + change if isinstance(change, str) else change(before))
            return self.errors(tree)

    def assert_refused(self, path, change, fragment, fixture="two-organizations"):
        errors = self.changed(path, change, fixture)
        self.assertTrue(any(fragment in e for e in errors), f"{path}: expected an error containing {fragment!r}, got {errors}")

    def test_committed_fixtures_set_only_what_is_listed(self):
        names = sorted(p.name for p in FIXTURES.iterdir() if (p / "settings.json").is_file())   # the match table of blocked senders is no revision
        self.assertEqual(names, ["address-reused", "empty", "hosted-name", "moving", "postmaster-mailbox", "states", "two-organizations"])
        for name in names:
            errors, counts = allow_list.rendered_outside_allow_list(self.data, FIXTURES / name / "expected")
            self.assertEqual(errors, [], name)
            self.assertTrue(all(counts[product] > 0 for product in allow_list.PRODUCTS), name)

    def test_an_unchanged_copy_passes(self):
        self.assertEqual(self.changed("postfix/main.cf", ""), [])

    def test_the_scripts_of_the_match_table_pass(self):
        """Every form of script the renderer writes for a blocked sender (piece 8c-29): one that is refused would keep
        the whole server's revision from being staged as soon as one member blocks such a sender."""
        scripts = sorted((FIXTURES / "blocked-matching" / "rendered" / "scripts").glob("*.sieve"))
        self.assertTrue(any(" :localpart " in script.read_text(encoding="utf-8") for script in scripts))
        for script in scripts:
            text = script.read_text(encoding="utf-8")
            self.assertEqual(self.changed("dovecot/sieve/mailbox/olivia@example.test.sieve", lambda _: text), [], script.name)

    def test_main_reports_a_rendered_identifier_outside_the_list(self):
        with tempfile.TemporaryDirectory() as work:
            tree = pathlib.Path(work) / "revision"
            shutil.copytree(FIXTURES / "two-organizations" / "expected", tree)
            with contextlib.redirect_stdout(io.StringIO()) as printed:
                self.assertEqual(allow_list.main(["engine_allow_list.py", str(ROOT), "--rendered", str(tree)]), 0)
            self.assertIn("PASS 1 rendered revisions set and name only identifiers on the allow-list", printed.getvalue())
            with (tree / "postfix/main.cf").open("a") as main:
                main.write("relayhost = peer.test\n")
            with contextlib.redirect_stdout(io.StringIO()) as printed:
                self.assertEqual(allow_list.main(["engine_allow_list.py", str(ROOT), "--rendered", str(tree)]), 1)
            self.assertIn("postfix:parameter:relayhost, which is not on the allow-list", printed.getvalue())

    def test_an_identifier_taken_off_the_list_fails(self):
        data = copy.deepcopy(self.data)
        data["allow"]["identifiers"] = [e for e in data["allow"]["identifiers"] if e["id"] != "milter_default_action"]
        errors = allow_list.rendered_outside_allow_list(data, FIXTURES / "two-organizations" / "expected")[0]
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("postfix:parameter:milter_default_action, which is not on the allow-list", errors[0])

    def test_postfix(self):
        outside = "which is not on the allow-list"
        self.assert_refused("postfix/main.cf", "relayhost = peer.test\n", "postfix:parameter:relayhost, " + outside)
        self.assert_refused("postfix/main.cf", "zz_no_such_parameter = yes\n", "postfix:parameter:zz_no_such_parameter, which is not in parity/inventory")
        self.assert_refused("postfix/main.cf", "content_filter = scan:[127.0.0.1]:10025\n", "postfix:parameter:content_filter, " + outside)
        self.assert_refused("postfix/main.cf", lambda t: t.replace("smtpd_relay_restrictions = ", "smtpd_relay_restrictions = permit_mynetworks, "),
                            "postfix:restriction-name:permit_mynetworks, " + outside)
        self.assert_refused("postfix/main.cf", lambda t: t.replace("texthash:$config_directory/virtual_mailboxes", "hash:$config_directory/virtual_mailboxes"),
                            "postfix:lookup-table-type:hash, " + outside)
        self.assert_refused("postfix/main.cf", lambda t: t.replace("texthash:$config_directory/virtual_mailboxes", "texthash:/etc/postfix/virtual"),
                            "names a table the reader does not know")
        self.assert_refused("postfix/main.cf", lambda t: t.replace("myhostname = mail.example.test", "myhostname = $mydomain"), "uses the variable $mydomain")
        self.assert_refused("postfix/main.cf", lambda t: t.replace("myhostname = mail.example.test", "myhostname = mail.example.test\n  extra"), "is not one parameter and its value")
        self.assert_refused("postfix/main.cf", "# mydestination = example.test\n", "is not one parameter and its value")
        self.assert_refused("postfix/main.cf", lambda t: t.replace("smtpd_milters = inet:rspamd:11332", "smtpd_milters = inet:rspamd:25"), "is not a host and a port above 1023")
        self.assert_refused("postfix/main.cf", lambda t: t.replace("milter_content_timeout = 15s", "milter_content_timeout = 300s"), "milter_content_timeout is not a time of 1 to 30 seconds")
        self.assert_refused("postfix/main.cf", lambda t: t.replace("milter_command_timeout = 10s", "milter_command_timeout = 1h"), "milter_command_timeout is not a time of 1 to 30 seconds")
        self.assert_refused("postfix/master.cf", "25 inet n - n - - smtpd\n", "is not a port above 1023")
        self.assert_refused("postfix/master.cf", "smtp inet n - n - - smtpd\n", "is not a port above 1023")
        self.assert_refused("postfix/master.cf", "0.0.0.0:2526 inet n - n - - smtpd\n", "is not a port above 1023")
        self.assert_refused("postfix/master.cf", "pickup unix n - n 60 1 pickup\n", "postfix:master-service:pickup/unix, " + outside)
        self.assert_refused("postfix/master.cf", "filter unix - n n - 10 pipe\n", "postfix:daemon-program:pipe, " + outside)
        self.assert_refused("postfix/master.cf", lambda t: t.replace("cleanup unix n - n", "cleanup unix n - y"), "runs in a chroot")
        self.assert_refused("postfix/master.cf", lambda t: t.replace("  -o { smtpd_sasl_auth_enable = yes }", "  -o { smtpd_tls_wrappermode = yes }"),
                            "postfix:parameter:smtpd_tls_wrappermode, " + outside)
        self.assert_refused("postfix/master.cf", lambda t: t.replace("  -o { smtpd_sasl_auth_enable = yes }", "  -o smtpd_sasl_auth_enable=yes"), "is not a service of eight fields")
        self.assert_refused("postfix/transport", "example.test smtp:peer.test\n", "is a file no parameter names as a table")
        self.assert_refused("postfix/held_recipients", "liam@example.test REJECT\n", "is not a key and a value of this table")
        # Mail for the server itself has two ends, both fixed texts: refused, or (its postmaster) discarded. No line
        # gives a way out, and none names what Mail hosts (PRD 0093 E-18, piece 8c-12).
        refused, discarded = "error:5.1.1 this server has no local mailboxes", "discard:mail for the postmaster of this server has no mailbox yet and is discarded"
        own = "is not a line of the table of the server's own names"
        self.assert_refused("postfix/own_addresses", "outside.test smtp:peer.test\n", own)
        self.assert_refused("postfix/own_addresses", f"outside.test {discarded}\n", own)
        self.assert_refused("postfix/own_addresses", f"olivia@example.test {discarded}\n", own)
        self.assert_refused("postfix/own_addresses", f"postmaster@mail.example.test {refused}\n", own)
        self.assert_refused("postfix/own_addresses", f"example.test {refused}\n", "names example.test, which is hosted")
        self.assert_refused("postfix/own_addresses", f"postmaster@example.test {discarded}\n", "names postmaster@example.test, which is hosted")
        nobody = "does not refuse and discard exactly the one postmaster that is no mailbox"
        self.assert_refused("postfix/own_addresses", f"discarded@mailbox.invalid {discarded}\n", nobody)
        self.assert_refused("postfix/virtual_aliases", "postmaster@example.test discarded@mailbox.invalid\n", nobody)
        self.assert_refused("postfix/virtual_aliases", "olivia@example.test discarded@mailbox.invalid\n", "is not a key and a value of this table")
        self.assert_refused("postfix/own_addresses", f"x@mailbox.invalid {discarded}\n", own)
        self.assert_refused("postfix/main.cf", lambda t: t.replace(f"local_transport = {refused}", "local_transport = smtp:peer.test"), "local_transport is not the refusal the template writes")
        self.assert_refused("postfix/main.cf", lambda t: t.replace(f"local_transport = {refused}", f"local_transport = {discarded}"), "local_transport is not the refusal the template writes")
        exempt = "smtpd_client_event_limit_exceptions = 192.0.2.40"
        for other in ("192.0.2.0/24", "192.0.2.40, 192.0.2.25", "$mynetworks", "peer.test", "[192.0.2.40]", "0.0.0.0/0"):
            self.assert_refused("postfix/main.cf", lambda t, other=other: t.replace(exempt, f"smtpd_client_event_limit_exceptions = {other}"), "smtpd_client_event_limit_exceptions is not empty or one address")
        self.assert_refused("postfix/master.cf", lambda t: t.replace("discard unix - - n - - discard\n", ""), "delivers through the service discard, which master.cf does not have")
        self.assert_refused("postfix/master.cf", lambda t: t.replace("error unix - - n - - error\n", ""), "has no service error, which local_transport refuses through")
        self.assert_refused("postfix/virtual_mailboxes", "olivia@example.test hosted extra\n", "is not a key and a value of this table")
        # A message is bound to the mailbox it was taken for (PRD 0093, piece 8c-21). An address is renamed to the
        # internal address of one mailbox and to nothing else; only that form is delivered; the form is closed to
        # everyone outside, first of all rules, on both listeners.
        line, mailbox = "is not a key and a value of this table", "0a000000-0000-4000-8000-000000000001@mailbox.invalid"
        closed = "check_sender_access texthash:$config_directory/closed_addresses, check_recipient_access texthash:$config_directory/closed_addresses, "
        self.assert_refused("postfix/virtual_aliases", "postmaster@example.test collector@peer.test\n", line)
        self.assert_refused("postfix/virtual_aliases", "postmaster@example.test noah@second.test\n", line)
        self.assert_refused("postfix/virtual_aliases", f"postmaster@example.test {mailbox}\n", line)
        self.assert_refused("postfix/virtual_aliases", f"@example.test {mailbox}\n", line)
        self.assert_refused("postfix/virtual_aliases", "someone@peer.test 0c000000-0000-4000-8000-000000000001@mailbox.invalid\n", line)
        self.assert_refused("postfix/virtual_aliases", "postmaster@example.test 0c000000-0000-4000-8000-000000000001@mailbox.invalid\n",
                            "does not deliver exactly the mailboxes that its addresses are renamed to")
        self.assert_refused("postfix/virtual_mailboxes", "olivia@example.test hosted\n", line)
        self.assert_refused("postfix/virtual_mailboxes", "0c000000-0000-4000-8000-000000000001@mailbox.invalid hosted\n",
                            "does not deliver exactly the mailboxes that its addresses are renamed to")
        self.assert_refused("postfix/virtual_domains", "mailbox.invalid hosted\n", line)
        self.assert_refused("postfix/sender_logins", f"{mailbox} olivia@example.test\n", line)
        self.assert_refused("postfix/held_recipients", "mailbox.invalid 450 4.2.1 Mail for this domain is deferred\n", line)
        self.assert_refused("postfix/main.cf", lambda t: t.replace("virtual_mailbox_domains = mailbox.invalid", "virtual_mailbox_domains = texthash:$config_directory/virtual_domains"),
                            "virtual_mailbox_domains is not the internal domain the template writes")
        self.assert_refused("postfix/main.cf", lambda t: t.replace("virtual_alias_domains = sender.mailbox.invalid, texthash:$config_directory/virtual_domains\n", ""), "does not set virtual_alias_domains")
        # A sender is the mailbox under another name than the one it is delivered under (piece 8c-31): the table the program
        # asks for recipients and headers too never holds a recipient, and a header that names either form is refused.
        sender, senders = mailbox.replace("@", "@sender."), "does not write each mailbox's identifier as the address that is renamed to it"
        self.assert_refused("postfix/main.cf", lambda t: t.replace("sender.mailbox.invalid, texthash:", "texthash:"), "virtual_alias_domains does not begin with the domain of the senders")
        self.assert_refused("postfix/internal_senders", f"{mailbox} olivia@example.test\n", line)
        self.assert_refused("postfix/internal_senders", lambda t: t.replace(sender, mailbox), senders)
        self.assert_refused("postfix/sender_identities", lambda t: t.replace(sender, mailbox), "does not hold each sender as the mailbox that its address is renamed to")
        self.assert_refused("postfix/sender_identities", lambda t: t.replace(sender, sender.replace("0a", "0b", 1)), "does not hold each sender as the mailbox that its address is renamed to")
        self.assert_refused("postfix/virtual_aliases", lambda t: t.replace(f"{sender} {mailbox}\n", ""), "does not return a message to the mailbox that sent it")
        self.assert_refused("postfix/header_checks", lambda t: t.split("\n")[0] + "\n", "is not the header table the template writes")
        self.assert_refused("postfix/main.cf", lambda t: t.replace("lmtp_generic_maps = texthash:$config_directory/internal_senders", "lmtp_generic_maps = texthash:$config_directory/virtual_aliases"), "reads the table virtual_aliases as two kinds of table")
        for path in ("postfix/main.cf", "postfix/master.cf"):
            self.assert_refused(path, lambda t: t.replace("smtpd_recipient_restrictions = " + closed, "smtpd_recipient_restrictions = "), "does not begin by refusing the internal form of an address")
        self.assert_refused("postfix/master.cf", lambda t: t.replace("smtpd_recipient_restrictions = " + closed, "smtpd_recipient_restrictions = permit_sasl_authenticated, " + closed),
                            "does not begin by refusing the internal form of an address")
        self.assert_refused("postfix/closed_addresses", lambda t: "", "is not the table that closes the internal form of an address")
        self.assert_refused("postfix/closed_addresses", lambda t: t.replace("550 5.1.1 No such address", "450 4.2.1 Try again"), "is not the table that closes the internal form of an address")
        self.assert_refused("postfix/closed_addresses", "example.test 550 5.1.1 No such address\n", "is not the table that closes the internal form of an address")
        self.assert_refused("postfix/master.cf", lambda t: t.replace("  -o { smtpd_sasl_auth_enable = yes }", "  -o { smtpd_sasl_auth_enable = yes }\n  -o { virtual_alias_maps = texthash:$config_directory/sender_logins }"),
                            "virtual_alias_maps is set for one service")
        # The store knows each mailbox by the same internal address, with its own directory, and runs a delivery under the address.
        users, own = "dovecot/users", "does not name every mailbox once by its address and once by its internal address, with one directory"
        shaped = "is not an address, a user, a group and a directory below the mail volume"
        self.assert_refused(users, lambda t: t.replace(f"{mailbox}::1000:1000::/srv/vmail/org-first/0a000000-0000-4000-8000-000000000001::", f"{mailbox}::1000:1000::/srv/vmail/org-second/0b000000-0000-4000-8000-000000000001::"), shaped)
        self.assert_refused(users, lambda t: t.replace("000000000001::userdb_user=olivia@example.test", "000000000001::userdb_user=noah@second.test"), own)
        self.assert_refused(users, lambda t: t.replace("0a000000-0000-4000-8000-000000000001::userdb_user=olivia@example.test", "0a000000-0000-4000-8000-000000000001"), shaped)
        self.assert_refused(users, lambda t: t.replace(f"{mailbox}::1000:1000::/srv/vmail/org-first/0a000000-0000-4000-8000-000000000001::userdb_user=olivia@example.test\n", ""), own)
        self.assert_refused("dovecot/passwd", lambda t: t.replace("olivia@example.test:", f"{mailbox}:"), "is not an address and one salted hash")
        for other in ("final", "original"):
            self.assert_refused("dovecot/dovecot.conf", lambda t: t.replace("lmtp_hdr_delivery_address = none", "lmtp_hdr_delivery_address = " + other), "writes a delivery address into the message")
        self.assert_refused("dovecot/dovecot.conf", lambda t: t.replace("lmtp_hdr_delivery_address = none\n", ""), "does not keep the delivery address out of a stored message")
        # The header table is one fixed pattern: nothing else is taken out of a message, and nothing is put into one.
        self.assert_refused("postfix/header_checks", "/^Subject:/ IGNORE\n", "is not the header table the template writes")
        self.assert_refused("postfix/header_checks", lambda t: t.replace("IGNORE", "PREPEND X-Spam: Yes"), "is not the header table the template writes")
        self.assert_refused("postfix/header_checks", lambda t: "", "is not the header table the template writes")
        self.assert_refused("postfix/main.cf", lambda t: t.replace("regexp:$config_directory/header_checks", "pcre:$config_directory/header_checks"),
                            "postfix:lookup-table-type:pcre, " + outside)
        self.assert_refused("postfix/main.cf", lambda t: t.replace("nested_header_checks =\n", "nested_header_checks = regexp:$config_directory/header_checks\n"), "nested_header_checks is not empty")
        self.assert_refused("postfix/main.cf", "body_checks = regexp:$config_directory/return_checks\n", "set for other mail than the transport's own notices")
        self.assert_refused("postfix/return_checks", lambda t: "", "is not the table that takes the identifiers out")
        self.assert_refused("postfix/store_replies", lambda t: t.replace("mailbox$", "$"), "is not the table that takes the identifiers out")
        for name in ("bounce", "defer", "trace"):
            self.assert_refused("postfix/master.cf", lambda t, name=name: t.replace(f"{name} unix - - n - 0 bounce\n  -o {{ internal_mail_filter_classes = bounce }}\n", f"{name} unix - - n - 0 bounce\n"),
                                f"own notices at the service {name}")
        self.assert_refused("postfix/master.cf", lambda t: t.replace("  -o { non_smtpd_milters = }\n", ""), "own notices at the service returns")
        # The last of two lines would win in the program, so one identifier is never set twice.
        self.assert_refused("postfix/main.cf", "smtpd_tls_auth_only = no\n", "sets smtpd_tls_auth_only a second time")
        self.assert_refused("postfix/master.cf", "smtp unix - - n - - smtp\n", "service smtp is there a second time")
        self.assert_refused("postfix/master.cf", lambda t: t.replace("  -o { smtpd_tls_security_level = encrypt }", "  -o { smtpd_tls_security_level = encrypt }\n  -o { smtpd_tls_security_level = may }"),
                            "sets smtpd_tls_security_level a second time for one service")

    def test_dovecot(self):
        outside = "which is not on the allow-list"
        conf = "dovecot/dovecot.conf"
        self.assert_refused(conf, "auth_debug_passwords = yes\n", "dovecot:setting:auth_debug_passwords, " + outside)
        self.assert_refused(conf, "zz_no_such_setting = yes\n", "dovecot:setting:zz_no_such_setting, which is not in parity/inventory")
        self.assert_refused(conf, "!include /etc/dovecot/local.conf\n", "is not a setting, a section or its end")
        self.assert_refused(conf, lambda t: t.replace("auth_mechanisms = plain", "auth_mechanisms = plain login"), "dovecot:sasl-mechanism:LOGIN, " + outside)
        self.assert_refused(conf, lambda t: t.replace("protocols = imap lmtp", "protocols = imap lmtp submission"), "dovecot:program:submission, " + outside)
        self.assert_refused(conf, lambda t: t.replace("sieve_plugins =", "sieve_plugins = sieve_extprograms"), "dovecot:plugin:sieve_extprograms, " + outside)
        self.assert_refused(conf, lambda t: t.replace("sieve_extensions = fileinto", "sieve_extensions = editheader fileinto"), "dovecot:sieve-extension:editheader, " + outside)
        self.assert_refused(conf, lambda t: t.replace("    port = 0", "    port = 143"), "a listener on port 143")
        self.assert_refused(conf, lambda t: t.replace("driver = passwd-file\n  passwd_file_path = /revision/current/dovecot/passwd", "driver = static\n  passwd_file_path = /revision/current/dovecot/passwd"),
                            "dovecot:passdb-driver:static, which is not in parity/inventory")
        self.assert_refused(conf, lambda t: t.replace("/revision/current/dovecot/users", "/srv/vmail/users"), "is outside the revision")
        self.assert_refused(conf, "service doveadm {\n  inet_listener http {\n    port = 8080\n  }\n}\n", "dovecot:program:doveadm, " + outside)
        self.assert_refused(conf, lambda t: t.replace("hostname = mail.example.test", "hostname = %{env:HOSTNAME}"), "uses the variable %{env:HOSTNAME}")
        self.assert_refused(conf, "namespace inbox {\n", "ends inside a section")
        self.assert_refused(conf, "auth_allow_cleartext = yes\n", "sets auth_allow_cleartext a second time in one section")
        self.assert_refused(conf, "service auth {\n  inet_listener sign-in {\n    port = 12346\n  }\n}\n", "section service auth is there a second time")
        script = "dovecot/sieve/mailbox/olivia@example.test.sieve"
        self.assert_refused(script, 'redirect "someone@elsewhere.test";\n', "'redirect', which no generated script uses")
        self.assert_refused(script, 'require ["vnd.dovecot.execute"];\n', "dovecot:sieve-extension:vnd.dovecot.execute, which is not in parity/inventory")
        self.assert_refused(script, 'require ["editheader"];\n', "dovecot:sieve-extension:editheader, " + outside)
        self.assert_refused(script, lambda t: t.replace('require ["fileinto", "mailbox", "imap4flags"];', 'require ["fileinto", "imap4flags"];'),
                            "uses ':create' without requiring mailbox")
        self.assert_refused(script, "# a comment\n", "holds text that is no part of a generated script")
        self.assert_refused(script, 'if header :is "X-Spam" "a\nb" { stop; }\n', "holds text that is no part of a generated script")
        self.assert_refused("dovecot/sieve/global/extra.txt", "x\n", "is a file no setting names")
        self.assert_refused("dovecot/sieve/extra.sieve", "stop;\n", "is a file no setting names")
        self.assert_refused("dovecot/sieve/domain/Not_A_Domain.sieve", "stop;\n", "is a script of no domain")
        # No script includes another: the pinned Pigeonhole faults on the saved binary of one that does.
        self.assert_refused(script, 'include :global "server";\n', "'include', which no generated script uses")
        self.assert_refused(script, 'require ["include"];\n', "dovecot:sieve-extension:include, " + outside)
        self.assert_refused(conf, lambda t: t.replace("/sieve/mailbox/%{user}.sieve", "/sieve/mailbox/%{user | lower}.sieve"), "is outside the revision")
        self.assert_refused("dovecot/sieve/mailbox/not-an-address.sieve", "stop;\n", "is a script of no mailbox")
        self.assert_refused("dovecot/passwd", "liam@example.test:{PLAIN}synthetic\n", "is not an address and one salted hash")
        self.assert_refused("dovecot/passwd", "liam@example.test:{SHA512-CRYPT}$6$c3ludGhldGlj$c3ludGhldGlj\n", "dovecot:password-scheme:SHA512-CRYPT, " + outside)
        self.assert_refused("dovecot/users", "root::0:0::/root\n", "is not an address, a user, a group and a directory below the mail volume")
        self.assert_refused("dovecot/users", "liam@example.test::1000:1000::/srv/vmail/../etc\n", "is not an address, a user, a group and a directory below the mail volume")

    def test_rspamd(self):
        outside = "which is not on the allow-list"
        conf = "rspamd/rspamd.conf"
        self.assert_refused(conf, 'worker "controller" {\n  bind_socket = "*:11334";\n}\n', "rspamd:worker-type:controller, " + outside)
        self.assert_refused(conf, 'rbl {\n  enabled = true;\n}\n', "configures the module rbl, which the allow-list says is off")
        self.assert_refused(conf, 'history_redis {\n  nrows = 200;\n}\n', "configures the module history_redis, which the allow-list says is off")
        self.assert_refused(conf, 'multimap {\n  blocked {\n    type = "from";\n  }\n}\n', "rspamd:module-option:multimap.blocked.type, which is not in parity/inventory")
        self.assert_refused(conf, 'greylist {\n  expire = 86400;\n}\n', "rspamd:module:greylist, " + outside)
        self.assert_refused(conf, lambda t: t.replace('filters = "dkim,regexp";', 'filters = "dkim,regexp,fuzzy_check";'), "turns on the module fuzzy_check, which the allow-list says is off")
        self.assert_refused(conf, lambda t: t.replace('filters = "dkim,regexp";', 'filters = "dkim,regexp,chartable";'), "rspamd:module:chartable, " + outside)
        self.assert_refused(conf, lambda t: t.replace("  add_header = 6;", "  add_header = 6;\n  reject = 15;"), "rspamd:packaged-config-key:actions.reject, " + outside)
        self.assert_refused(conf, lambda t: t.replace('bind_socket = "*:11332";', 'bind_socket = "*:25";'), "a listener that is not on a port above 1023")
        self.assert_refused(conf, lambda t: t.replace('bind_socket = "127.0.0.1:11333";', 'bind_socket = "192.0.2.1:11333";'), "a listener that is not on a port above 1023")
        self.assert_refused(conf, '.include "/etc/rspamd/local.d/options.inc"\n', "is not a setting, a section or its end")
        self.assert_refused(conf, lambda t: t.replace('path = "$PLUGINSDIR";', 'path = "$CONFDIR/plugins.d";'), "uses the variable $CONFDIR/plugins.d")
        self.assert_refused(conf, lambda t: t.replace("  sign_local = false;", "  sign_local = false;\n  use_redis = true;"), "rspamd:module-option:dkim_signing.use_redis, " + outside)
        self.assert_refused(conf, lambda t: t.replace('      selector = "example-test-2026";', '      selector = "example-test-2026";\n      zz_unknown = true;'),
                            "rspamd:module-option:dkim_signing.zz_unknown, which is not in parity/inventory")
        self.assert_refused(conf, lambda t: t.replace("options {", "options {\n  history_rows = 200;"), "rspamd:option:options.history_rows, " + outside)
        self.assert_refused("rspamd/local.d/options.inc", "x = 1;\n", "holds more than its one file")
        self.assert_refused(conf, lambda t: t.replace("  milter = true;", "  milter = true;\n  milter = false;"), "sets milter a second time in one section")
        self.assert_refused(conf, "actions {\n  add_header = 1;\n}\n", "a section that is there a second time")
        # The program's bundled rule files are not loaded, and the module that would run them is not turned on.
        self.assert_refused(conf, 'lua = "$RULESDIR/rspamd.lua";\n', "uses the variable $RULESDIR/rspamd.lua")
        self.assert_refused(conf, 'lua = "/usr/share/rspamd/rules/rspamd.lua";\n', "rspamd:option:lua, " + outside)
        # The module that runs content rules is on for the test pattern's rule alone, which is taken word for word.
        rule = "\n".join(allow_list.engine_rendered.TEST_RULE) + "\n"
        self.assertIn(rule, (FIXTURES / "two-organizations/expected" / conf).read_text())
        together, other = "the module regexp and the test pattern's rule are there only together", "rspamd:module-option:regexp."
        self.assert_refused(conf, lambda t: t.replace(rule, ""), together)
        self.assert_refused(conf, lambda t: t.replace('filters = "dkim,regexp";', 'filters = "dkim";'), together)
        self.assert_refused(conf, rule, "rspamd/rspamd.conf")
        for old, new in (("XJS", "[XYZ]JS"), ("{mime}", "{header}"), ("score = 10;", "score = 0;"), ("FP_TEST_PATTERN", "FP_OTHER"),
                         ("  }\n}\n", '  }\n  "FP_OTHER" {\n    re = "/a/{mime}";\n    score = 1;\n  }\n}\n')):
            changed = rule.replace(old, new)
            self.assertNotEqual(changed, rule)
            self.assert_refused(conf, lambda t, changed=changed: t.replace(rule, changed), together)
        self.assert_refused(conf, 'regexp {\n  max_size = 1;\n}\n', other + "max_size, " + outside)
        # The rules on the From field: one for each mailbox, all of them, word for word.
        text = (FIXTURES / "two-organizations/expected" / conf).read_text()
        section = text[text.index("settings {\n"):]
        section = section[:section.index("\n}\n") + 3]
        first = section[len("settings {\n"):section.index("\n  }\n") + 5]
        lacking = "does not hold the rule on the From field for exactly the mailboxes the transport knows"
        self.assert_refused(conf, lambda t: t.replace(section, ""), lacking)
        self.assert_refused(conf, lambda t: t.replace(first, ""), lacking)
        for old, new in (("emma", "emm"), ("reject = 0;", "reject = 9;"), ("/is", "/s"), ("(?!", "(?="), ("    apply {", "    priority = 1;\n    apply {"), ("fp-from-", "fp-")):
            changed = first.replace(old, new)
            self.assertNotEqual(changed, first)
            self.assert_refused(conf, lambda t, changed=changed: t.replace(first, changed), lacking)
        self.assert_refused(conf, section, "rspamd/rspamd.conf")
        for value in ("all", "reject"):
            self.assert_refused(conf, lambda t, value=value: t.replace('gtube_patterns = "disable";', f'gtube_patterns = "{value}";'), "gtube_patterns is not what the template writes")
        # The score table: one weight for a listed symbol, in the group the pinned program keeps it in, and nothing else.
        weight = '    "R_SPF_FAIL" {\n      weight = 3;\n    }\n'
        self.assertIn(weight, (FIXTURES / "two-organizations/expected" / conf).read_text())
        symbol = lambda name, inside="weight = 1;": lambda t: t.replace(weight, weight + '    "%s" {\n      %s\n    }\n' % (name, inside))
        self.assert_refused(conf, symbol("MISSING_FROM"), "rspamd:packaged-config-key:group.policies.symbols.MISSING_FROM.weight, which is not in parity/inventory")
        self.assert_refused(conf, symbol("ARC_REJECT"), "rspamd:symbol:ARC_REJECT, " + outside)
        self.assert_refused(conf, symbol("ZZ_NO_SUCH_SYMBOL"), "rspamd:symbol:ZZ_NO_SUCH_SYMBOL, which is not in parity/inventory")
        self.assert_refused(conf, symbol("R_SPF_FAIL"), "a section that is there a second time")
        self.assert_refused(conf, symbol("ARC_NA", 'description = "x";'), "a group that holds something else than the weight of a symbol")
        self.assert_refused(conf, symbol("ARC_NA", "weight = 100;"), "a group that holds something else than the weight of a symbol")
        self.assert_refused(conf, lambda t: t.replace("  symbols {\n", "  max_score = 1;\n  symbols {\n"), "a group that holds something else than the weight of a symbol")
        self.assert_refused(conf, 'group "headers" {\n  symbols {\n    "MISSING_FROM" {\n      weight = 2;\n    }\n  }\n}\n', "rspamd:symbol-group:headers, " + outside)
        self.assert_refused(conf, 'group "spf" {\n  symbols {\n    "R_SPF_FAIL" {\n      weight = 9;\n    }\n  }\n}\n', "rspamd:packaged-config-key:group.spf.symbols.R_SPF_FAIL.weight, which is not in parity/inventory")
        self.assert_refused(conf, lambda t: t.replace("spf {\n  enabled = true;", "spf {\n  enabled = true;\n  whitelist = \"x\";"), "rspamd:module-option:spf.whitelist, " + outside)
        self.assert_refused(conf, lambda t: t.replace("  reporting {\n    enabled = false;", "  reporting {\n    enabled = false;\n    smtp = \"peer.test\";"), "rspamd:module-option:dmarc.reporting.smtp, " + outside)
        self.assert_refused(conf, "arc {\n  enabled = true;\n}\n", "rspamd:module:arc, " + outside)
        # A key is read from the operator secret the definitions mount, never from the revision or anywhere else.
        self.assert_refused(conf, lambda t: t.replace('path = "/secrets/dkim/example-test-2026.key";', 'path = "/revision/current/rspamd/example-test-2026.key";'), "is not the operator secret the definitions mount")
        self.assert_refused(conf, lambda t: t.replace('path = "/secrets/dkim/example-test-2026.key";', 'path = "/secrets/tls/key.pem";'), "is not the operator secret the definitions mount")
        self.assert_refused(conf, lambda t: t.replace('selector = "example-test-2026";', 'selector = "/secrets/dkim/x.key";'), "names a key or a path beside the revision")

    def test_keys_and_the_loader(self):
        outside = "which is not on the allow-list"
        secret = "is not the operator secret the definitions mount"
        self.assert_refused("postfix/main.cf", lambda t: t.replace("/secrets/tls/key.pem, /secrets/tls/cert.pem", "/revision/secrets/tls/key.pem, /revision/secrets/tls/cert.pem"), secret)
        self.assert_refused("postfix/main.cf", lambda t: t.replace("/secrets/tls/key.pem, /secrets/tls/cert.pem", "/revision/current/postfix/key.pem"), secret)
        self.assert_refused("postfix/main.cf", lambda t: t.replace("myhostname = mail.example.test", "myhostname = mail.example.test\nsmtpd_tls_key_file = /secrets/tls/key.pem"),
                            "postfix:parameter:smtpd_tls_key_file, " + outside)
        self.assert_refused("postfix/main.cf", lambda t: t.replace("maillog_file = /dev/stdout", "maillog_file = /revision/secrets/log"), "names a key or a path beside the revision")
        conf = "dovecot/dovecot.conf"
        self.assert_refused(conf, lambda t: t.replace("ssl_server_key_file = /secrets/tls/key.pem", "ssl_server_key_file = /revision/secrets/tls/key.pem"), secret)
        self.assert_refused(conf, lambda t: t.replace("ssl_server_cert_file = /secrets/tls/cert.pem", "ssl_server_cert_file = /srv/vmail/cert.pem"), secret)
        self.assert_refused(conf, lambda t: t.replace("log_path = /dev/stderr", "log_path = /secrets/tls/key.pem"), "names a key or a path beside the revision")
        # Nothing a revision says starts a program other than the service's own, through the image's loader.
        loaded = "  executable = /lib64/ld-linux-x86-64.so.2 /dovecot/libexec/dovecot/lmtp"
        self.assertIn(loaded, (FIXTURES / "two-organizations/expected" / conf).read_text())
        started = "which is not the image's loader and that service's own program"
        for other in ("/bin/sh", "/lib64/ld-linux-x86-64.so.2 /bin/sh", "/lib64/ld-linux-x86-64.so.2 /dovecot/libexec/dovecot/imap-login",
                      "/dovecot/libexec/dovecot/lmtp -x", "/lib64/ld-linux-x86-64.so.2 /dovecot/libexec/dovecot/lmtp /tmp/x", "lmtp"):
            self.assert_refused(conf, lambda t: t.replace(loaded, "  executable = " + other), started)
        self.assert_refused(conf, "service script {\n  executable = /lib64/ld-linux-x86-64.so.2 /dovecot/libexec/dovecot/script\n}\n", "dovecot:program:script, " + outside)
        data = copy.deepcopy(self.data)
        data["allow"]["identifiers"] = [e for e in data["allow"]["identifiers"] if e["id"] != "service_executable"]
        errors = allow_list.rendered_outside_allow_list(data, FIXTURES / "two-organizations" / "expected")[0]
        self.assertTrue(errors and all("dovecot:setting:service_executable, " + outside in e for e in errors), errors)

    def test_the_cases_shared_with_mails_own_check_are_refused(self):
        """tests/engine/allow-list-cases.json: Mail's own check (src/engine/a/allowed.rs, a unit test of the crate) is held
        to the same cases, so the two readers agree on the fixture trees and on every planted violation."""
        shared = json.loads((ROOT / "tests/engine/allow-list-cases.json").read_text())
        self.assertGreaterEqual(len(shared["cases"]), 60)
        self.assertLessEqual({"unlisted identifier", "low port", "include", "chroot", "key from the revision"}, {case["kind"] for case in shared["cases"]})
        for case in shared["cases"]:
            fixture = case.get("fixture", shared["fixture"])
            target = FIXTURES / fixture / "expected" / case["path"]
            before = target.read_text() if target.exists() else ""
            if "find" in case:
                self.assertEqual(before.count(case["find"]), 1, case["what"])
                change = lambda text, case=case: text.replace(case["find"], case["replace"])
            else:
                change = case["append"]
            self.assertNotEqual(self.changed(case["path"], change, fixture), [], case["what"])

    def test_a_tree_that_is_not_a_revision_fails(self):
        self.assert_refused("extra/file", "x\n", "is not a revision of the three programs")
        with tempfile.TemporaryDirectory() as work:
            self.assertTrue(any("is not a revision" in e for e in self.errors(work)))


if __name__ == "__main__":
    unittest.main()
