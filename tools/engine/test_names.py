"""Self-tests of names.py (PRD 0093, E-27). Standard library only."""
import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import names


class Names(unittest.TestCase):
    def test_a_name_outside_test_is_found_wherever_it_stands(self):
        # Put together here, so that this file names none.
        for name in ("mail" + ".example" + ".com", "qualification." + "example" + ".org", "beta.example" + ".de", "a.b.example" + ".cloud"):
            for text in ("x = \"%s\"", "olivia@%s", "<olivia@%s>", "host: %s", "https://%s/path", "%s.", "smtp:[%s]:25", "MX 10 %s"):
                with self.subTest(name=name, text=text): self.assertIn((1, name), names.found(text % name))

    def test_an_address_under_no_known_top_level_domain_is_found_too(self):
        self.assertEqual(names.found("a\nolivia@mail.internal-name"), [(2, "mail.internal-name")])
        self.assertEqual(names.found("0a@other.mailbox.invalid"), [(1, "other.mailbox.invalid")])

    def test_what_is_reserved_or_no_domain_passes(self):
        for text in ("olivia@example.test", "mail.example.test", "0a@mailbox.invalid", "0a@sender.mailbox.invalid", "main.cf", "render.rs", "kubernetes.io/metadata.name", "docker.io/library/registry", "192.0.2.25"):
            with self.subTest(text=text): self.assertEqual(names.found(text), [])

    def test_an_allowed_form_is_allowed_only_as_that_form(self):
        project = "fuzzypeanut" + ".org"
        self.assertEqual(names.found(project + "/test-only: peer"), [])
        for text in ("mail.%s" % project, "olivia@%s" % project, project, project + "/other"):
            with self.subTest(text=text): self.assertTrue(names.found(text))


if __name__ == "__main__": unittest.main()
