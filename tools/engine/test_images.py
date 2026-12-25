"""Negative and positive cases for images.py (PRD 0093 E-3, E-34 and the image part of E-26). The negative cases change
a copy of the committed lock, baseline or licence inventory, or use synthetic definitions. Nothing is pulled or started.
Run: python -I -B tools/engine/test_images.py."""
import copy
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import images  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[2]
OTHER = "sha256:" + "a" * 64
BUILT = "sha256:" + "b" * 64


def data():
    return copy.deepcopy(DATA)


DATA = images.load(ROOT)


def record(loaded=None, **changes):
    loaded = loaded or DATA
    entry = {"repository": "mail-engine-a-registry:5000/postfix", "digest": BUILT,
             "inputs_sha256": loaded["lock"]["images"]["postfix"]["build"]["inputs_sha256"]}
    entry.update(changes)
    return {"schema": 1, "prd": "0093", "requirement": "E-34", "statement": "synthetic", "lock_sha256": loaded["lock_sha256"],
            "platform": "linux/amd64", "images": {"postfix": entry}}


def found(references):
    return [("service " + program, reference) for program, reference in references.items()]


class Lock(unittest.TestCase):
    def assert_error(self, errors, fragment):
        self.assertTrue(any(fragment in e for e in errors), "expected an error containing %r, got %r" % (fragment, errors))

    def test_committed_lock_agrees_with_the_baseline_and_the_licence_inventory(self):
        self.assertEqual(images.verify(DATA), [])
        self.assertEqual(images.test_built(DATA["lock"]), ["postfix"])

    def test_version_that_differs_from_the_baseline_fails(self):
        for program, field in (("postfix", "version"), ("dovecot", "version"), ("dovecot", "pigeonhole_version"), ("rspamd", "version")):
            changed = data()
            changed["lock"]["images"][program][field] = "9.9.9"
            self.assert_error(images.verify(changed), "%s: the lock says %s 9.9.9, the baseline pins" % (program, field))

    def test_new_baseline_pin_without_a_new_lock_fails(self):
        changed = data()
        changed["baseline"]["references"]["rspamd"]["image"] = "rspamd/rspamd:4.3.5@" + OTHER
        changed["baseline"]["references"]["rspamd"]["version"] = "4.3.5"
        errors = images.verify(changed)
        self.assert_error(errors, "rspamd: the lock says version 4.3.4, the baseline pins 4.3.5")
        self.assert_error(errors, "rspamd: the lock says the baseline digest is")
        self.assert_error(errors, "rspamd: the licence inventory is of")

    def test_digest_or_repository_that_differs_from_the_baseline_fails(self):
        changed = data()
        changed["lock"]["images"]["dovecot"]["baseline_index"] = OTHER
        self.assert_error(images.verify(changed), "dovecot: the lock says the baseline digest is")
        changed = data()
        changed["lock"]["images"]["dovecot"]["repository"] = "registry.example.test/dovecot/dovecot"
        self.assert_error(images.verify(changed), "dovecot: the lock repository is")
        changed = data()
        changed["lock"]["images"]["dovecot"]["repository"] = "dovecot/dovecot"
        self.assert_error(images.verify(changed), "is not a repository with its registry spelled out")

    def test_tag_or_unknown_key_in_the_lock_fails(self):
        changed = data()
        changed["lock"]["images"]["rspamd"]["tag"] = "4.3.4"
        self.assert_error(images.verify(changed), "rspamd: a published entry holds exactly")
        changed = data()
        changed["lock"]["images"]["rspamd"]["manifests"]["linux/amd64"] = "4.3.4"
        self.assert_error(images.verify(changed), "rspamd: manifests must hold one sha256 digest")
        changed = data()
        changed["lock"]["override"] = {}
        self.assert_error(images.verify(changed), "wrong schema or top-level keys")
        changed = data()
        changed["lock"]["images"]["exim"] = changed["lock"]["images"]["rspamd"]
        self.assert_error(images.verify(changed), "the images must be exactly")

    def test_another_processor_type_fails(self):
        changed = data()
        changed["lock"]["platforms"].append("linux/arm64")
        self.assert_error(images.verify(changed), "the platforms must be exactly [linux/amd64]")
        changed = data()
        changed["lock"]["images"]["rspamd"]["manifests"]["linux/arm64"] = OTHER
        self.assert_error(images.verify(changed), "rspamd: manifests must hold one sha256 digest for exactly linux/amd64")

    def test_postfix_built_from_another_base_or_changed_packages_fails(self):
        changed = data()
        changed["lock"]["images"]["postfix"]["build"]["base_image"] = "debian@" + OTHER
        errors = images.verify(changed)
        self.assert_error(errors, "postfix: the lock says base_image")
        self.assert_error(errors, "postfix: inputs_sha256 is not the hash")
        changed = data()
        changed["inputs"]["oracle_build"] = changed["inputs"]["oracle_build"].replace(b"FROM debian@sha256:5", b"FROM debian@sha256:6")
        errors = images.verify(changed)
        self.assert_error(errors, "postfix: the lock says build_file_sha256")
        self.assert_error(errors, "postfix: the build file does not start from exactly the base image")
        changed = data()
        changed["inputs"]["package_hashes"] = changed["inputs"]["package_hashes"].replace(b"8", b"9", 1)
        errors = images.verify(changed)
        self.assert_error(errors, "postfix: the lock says package_hashes_sha256")
        self.assert_error(errors, "postfix: the licence inventory was taken with package_hashes_sha256")

    def test_licence_inventory_of_another_image_fails(self):
        changed = data()
        changed["licences"]["dovecot"]["source"]["image"] = "dovecot/dovecot:2.4.5@" + OTHER
        self.assert_error(images.verify(changed), "dovecot: the licence inventory is of")
        changed = data()
        changed["licences"]["postfix"]["version"] = "3.11.7"
        self.assert_error(images.verify(changed), "postfix: the licence inventory is of version 3.11.7")

    def test_postfix_is_not_published_before_the_licence_review_passes(self):
        changed = data()
        build = changed["lock"]["images"]["postfix"]["build"]
        changed["lock"]["images"]["postfix"] = {"state": "published", "version": "3.11.8", "repository": "registry.example.test/mail/postfix",
                                                "baseline_index": None, "manifests": {"linux/amd64": BUILT}, "build": build}
        self.assert_error(images.verify(changed), "only after the licence review passes (owner decision 2)")
        changed["lock"]["licence_review"] = {"record": "prds/0093-engine-a-licence-review.md", "approved": True, "approval": "synthetic"}
        self.assert_error(images.verify(changed), "says the licence review is approved, but")
        changed["review"] = "Status: approved (synthetic)."
        self.assertEqual(images.verify(changed), [])
        self.assertEqual(images.release_gate(changed), ([], []))

    def test_upstream_image_cannot_be_test_built(self):
        changed = data()
        changed["lock"]["images"]["dovecot"] = {"state": "test-built", "version": "2.4.5", "pigeonhole_version": "2.4.5"}
        self.assert_error(images.verify(changed), "dovecot: the baseline pins a published image")


class Admission(unittest.TestCase):
    def assert_refused(self, references, fragment, rec=None, loaded=None):
        errors = images.admit(loaded or DATA, found(references), rec)
        self.assertTrue(any(fragment in e for e in errors), "expected an error containing %r, got %r" % (fragment, errors))

    def good(self):
        return images.references(DATA["lock"], record())

    def test_references_of_the_lock_and_the_image_record_are_admitted(self):
        self.assertEqual(images.admit(DATA, found(self.good()), record()), [])
        self.assertEqual(self.good()["postfix"], "mail-engine-a-registry:5000/postfix@" + BUILT)
        self.assertEqual(self.good()["dovecot"], "docker.io/dovecot/dovecot@" + DATA["lock"]["images"]["dovecot"]["manifests"]["linux/amd64"])

    def test_tag_instead_of_a_digest_is_refused(self):
        for reference in ("docker.io/dovecot/dovecot:2.4.5", "docker.io/dovecot/dovecot:latest", "docker.io/dovecot/dovecot", "dovecot"):
            self.assert_refused(dict(self.good(), dovecot=reference), "is referenced by tag or without a digest", record())

    def test_tag_beside_the_right_digest_is_refused(self):
        name, digest = self.good()["dovecot"].split("@")
        self.assert_refused(dict(self.good(), dovecot="%s:2.4.5@%s" % (name, digest)), "carries a tag", record())

    def test_digest_that_is_not_in_the_lock_is_refused(self):
        self.assert_refused(dict(self.good(), rspamd="docker.io/rspamd/rspamd@" + OTHER), "the digest of docker.io/rspamd/rspamd@", record())
        # The digest the baseline pins is the index of every processor type. Only the amd64 manifest is deployed.
        index = DATA["lock"]["images"]["rspamd"]["baseline_index"]
        self.assert_refused(dict(self.good(), rspamd="docker.io/rspamd/rspamd@" + index), "is not the one in the lock", record())

    def test_another_repository_is_refused(self):
        digest = self.good()["rspamd"].split("@")[1]
        for repository in ("registry.example.test/rspamd/rspamd", "rspamd/rspamd", "docker.io/rspamd/rspamd-mirror"):
            self.assert_refused(dict(self.good(), rspamd="%s@%s" % (repository, digest)), "the repository of", record())

    def test_missing_reference_is_refused(self):
        self.assert_refused(dict(self.good(), rspamd=None), "no image reference", record())
        self.assert_refused(dict(self.good(), rspamd=""), "no image reference", record())

    def test_workload_left_out_or_deployed_twice_is_refused(self):
        references = self.good()
        del references["rspamd"]
        self.assert_refused(references, "deploys rspamd 0 times", record())
        twice = found(self.good()) + [("service extra", self.good()["dovecot"])]
        self.assertIn("the definition deploys dovecot 2 times, not once", images.admit(DATA, twice, record()))

    def test_test_built_entry_without_an_image_record_is_refused(self):
        errors = images.admit(DATA, found(images.references(DATA["lock"])))
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("postfix is test-built and this deployment has no image record", errors[0])
        self.assertTrue(images.references(DATA["lock"])["postfix"].startswith("mail-engine-a.invalid/"))

    def test_image_record_of_another_lock_or_other_build_inputs_is_refused(self):
        self.assert_refused(self.good(), "was made with another lock", dict(record(), lock_sha256="0" * 64))
        self.assert_refused(self.good(), "was built from other inputs", record(inputs_sha256="0" * 64))
        # The lock moved to another base image after the image was built and recorded.
        changed = data()
        build = changed["lock"]["images"]["postfix"]["build"]
        build["inputs_sha256"] = images.build_inputs("debian@" + OTHER, build["build_file_sha256"], build["package_hashes_sha256"])
        self.assertTrue(any("was built from other inputs" in e for e in images.record_errors(changed, record())))

    def test_image_record_outside_the_test_network_or_without_a_digest_is_refused(self):
        for repository in ("docker.io/fuzzypeanut/postfix", "ghcr.io/fuzzypeanut/postfix", "registry.example.test:5000/postfix", "postfix"):
            self.assert_refused(self.good(), "is not in a registry inside the test network", record(repository=repository))
        for digest in ("latest", images.NO_DIGEST, "sha256:abc"):
            self.assert_refused(self.good(), "is not a sha256 digest", record(digest=digest))
        self.assertEqual(images.record_errors(DATA, record(repository="127.0.0.1:5000/postfix")), [])

    def test_image_record_must_hold_exactly_the_test_built_entries(self):
        extra = record()
        extra["images"]["dovecot"] = extra["images"]["postfix"]
        self.assert_refused(self.good(), "must hold exactly the test-built entries", extra)
        self.assert_refused(self.good(), "must hold exactly the test-built entries", dict(record(), images={}))
        self.assert_refused(self.good(), "wrong schema or top-level keys", dict(record(), override=True))

    def test_nothing_is_admitted_against_a_lock_that_fails(self):
        changed = data()
        changed["lock"]["images"]["dovecot"]["version"] = "9.9.9"
        self.assert_refused(self.good(), "the lock itself fails", record(), changed)


class Parsing(unittest.TestCase):
    def test_references_are_split(self):
        self.assertEqual(images.split_reference("host:5000/a/b:1.0@sha256:x"), ("host:5000/a/b", "1.0", "sha256:x"))
        self.assertEqual(images.split_reference("host:5000/a/b"), ("host:5000/a/b", None, None))
        self.assertEqual(images.split_reference("b:1.0"), ("b", "1.0", None))
        self.assertEqual(images.qualified("dovecot/dovecot"), "docker.io/dovecot/dovecot")
        self.assertEqual(images.qualified("debian"), "docker.io/library/debian")
        self.assertEqual(images.qualified("registry.example.test/a/b"), "registry.example.test/a/b")

    def test_definition_that_is_not_plain_json_is_refused(self):
        with self.assertRaisesRegex(ValueError, "not plain JSON"):
            images.documents("services:\n  postfix:\n    image: x\n", "synthetic")
        with self.assertRaisesRegex(ValueError, "given twice"):
            images.documents('{"services": {"a": {"image": "x", "image": "y"}}}', "synthetic")
        with self.assertRaisesRegex(ValueError, "no JSON documents"):
            images.documents("# only a comment\n---\n", "synthetic")
        self.assertEqual(images.documents('# c\n{"a": 1}\n---\n# Source: x\n{"b": 2}\n', "synthetic"), [{"a": 1}, {"b": 2}])

    def test_every_image_in_the_manifests_is_found(self):
        docs = [{"kind": "StatefulSet", "metadata": {"name": "a"}, "spec": {"template": {"spec": {
            "initContainers": [{"name": "i", "image": "one"}], "containers": [{"name": "c", "image": "two"}, {"name": "d"}],
            "ephemeralContainers": [{"name": "e", "image": "three"}]}}}},
            {"kind": "Custom", "metadata": {"name": "b"}, "spec": {"deep": [{"image": "four"}]}}]
        self.assertEqual(sorted(str(r) for _, r in images.manifest_images(docs)), ["None", "four", "one", "three", "two"])
        with self.assertRaisesRegex(ValueError, "no image reference"):
            images.manifest_images([{"kind": "Service", "metadata": {"name": "a"}}])

    def test_compose_service_that_is_built_or_has_no_image_is_not_admitted(self):
        with self.assertRaisesRegex(ValueError, "built on the spot"):
            images.compose_images({"services": {"postfix": {"build": ".", "image": "x"}}})
        self.assertEqual(images.compose_images({"services": {"postfix": {}}}), [("Compose service postfix", None)])
        with self.assertRaisesRegex(ValueError, "no services"):
            images.compose_images({"services": {}})

    def test_chart_with_another_file_or_template_action_is_refused(self):
        chart = ROOT / "deploy/engine-a/chart"
        self.assertEqual(len(images.manifest_images(images.chart_documents(chart))), 3)
        with tempfile.TemporaryDirectory() as work:
            def copy_chart(name):
                target = pathlib.Path(work, name)
                for path in chart.rglob("*"):
                    if path.is_file():
                        (target / path.relative_to(chart)).parent.mkdir(parents=True, exist_ok=True)
                        (target / path.relative_to(chart)).write_text(path.read_text())
                return target
            extra = copy_chart("extra")
            (extra / "templates/more.yaml").write_text('{"kind": "Pod"}\n')
            with self.assertRaisesRegex(ValueError, "not exactly"):
                images.chart_documents(extra)
            action = copy_chart("action")
            template = action / images.CHART_TEMPLATE
            template.write_text(template.read_text().replace('"image": "docker.io/dovecot/dovecot@', '"image": "{{ .Values.image }}@', 1))
            with self.assertRaisesRegex(ValueError, "without template actions"):
                images.chart_documents(action)
            ungated = copy_chart("ungated")
            template = ungated / images.CHART_TEMPLATE
            template.write_text(template.read_text().replace(images.GATE, "{{- if true }}"))
            with self.assertRaisesRegex(ValueError, "not one gated block"):
                images.chart_documents(ungated)

    def test_processor_type_manifest_is_read_from_a_registry_answer(self):
        answer = {"manifests": [{"digest": OTHER, "platform": {"os": "linux", "architecture": "arm64"}},
                                {"digest": BUILT, "platform": {"os": "linux", "architecture": "amd64"}},
                                {"digest": OTHER, "platform": {"os": "unknown", "architecture": "unknown"}}]}
        self.assertEqual(images.manifest_digest(answer), BUILT)
        self.assertIsNone(images.manifest_digest({"manifests": answer["manifests"][:1]}))
        self.assertIsNone(images.manifest_digest({}))


class ReleaseGate(unittest.TestCase):
    def test_gate_is_closed_while_postfix_is_test_built_and_the_review_is_not_approved(self):
        reasons, named = images.release_gate(DATA)
        self.assertEqual(len(reasons), 2, reasons)
        self.assertIn("postfix is test-built", reasons[0])
        self.assertIn("the licence review is not recorded as approved", reasons[1])
        self.assertEqual(named, [])

    def test_approval_in_the_lock_alone_does_not_open_the_gate(self):
        changed = data()
        changed["lock"]["licence_review"].update(approved=True, approval="synthetic")
        self.assertFalse(images.review_approved(changed))
        self.assertTrue(images.release_gate(changed)[0])

    def test_release_file_that_names_an_engine_image_fails_while_the_gate_is_closed(self):
        for content in ("image: docker.io/dovecot/dovecot@sha256:x", "docker pull rspamd/rspamd:4.3.4", "cp -r deploy/engine-a out/",
                        DATA["lock"]["images"]["dovecot"]["manifests"]["linux/amd64"], "see parity/engine-images.json"):
            named = images.release_gate(DATA, [("release.sh", content)])[1]
            self.assertTrue(named and "release.sh names" in named[0], (content, named))
        self.assertEqual(images.release_gate(DATA, [("README.md", "Mail connects to Postfix, Dovecot and Rspamd servers elsewhere.")])[1], [])


if __name__ == "__main__":
    unittest.main()
