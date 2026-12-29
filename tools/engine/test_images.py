"""Negative and positive cases for images.py (PRD 0093 E-3, E-34 and the image part of E-26). The negative cases change
a copy of the committed lock, baseline or licence inventory, or use synthetic definitions. Nothing is pulled or started.
Run: python -I -B tools/engine/test_images.py."""
import copy
import hashlib
import json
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


AGENT_BUILT = "sha256:" + "c" * 64


def record(loaded=None, agent=None, **changes):
    """A synthetic image record of both test-built entries. changes are for the Postfix entry, agent for the agent's."""
    loaded = loaded or DATA
    entry = {"repository": "mail-engine-a-registry:5000/postfix", "digest": BUILT,
             "inputs_sha256": loaded["lock"]["images"]["postfix"]["build"]["inputs_sha256"]}
    entry.update(changes)
    other = {"repository": "mail-engine-a-registry:5000/agent", "digest": AGENT_BUILT,
             "inputs_sha256": loaded["lock"]["images"]["agent"]["build"]["inputs_sha256"]}
    other.update(agent or {})
    return {"schema": 1, "prd": "0093", "requirement": "E-34", "statement": "synthetic", "lock_sha256": loaded["lock_sha256"],
            "platform": "linux/amd64", "images": {"postfix": entry, "agent": other}}


def found(references):
    """The places of a Compose definition: a service for each program, and the service agent, the install step."""
    return [("service " + name, reference, "agent" if name == "agent" else "program") for name, reference in references.items()]


class Lock(unittest.TestCase):
    def assert_error(self, errors, fragment):
        self.assertTrue(any(fragment in e for e in errors), "expected an error containing %r, got %r" % (fragment, errors))

    def test_committed_lock_agrees_with_the_baseline_and_the_licence_inventory(self):
        self.assertEqual(images.verify(DATA), [])
        self.assertEqual(images.test_built(DATA["lock"]), ["postfix", "agent"])
        self.assertEqual(images.PROGRAMS, ("postfix", "dovecot", "rspamd"))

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
        # Even then the gate stays closed: the agent is test-built, and this check knows no published agent.
        reasons, named = images.release_gate(changed)
        self.assertEqual((len(reasons), named), (1, []), reasons)
        self.assertIn("agent is test-built", reasons[0])

    def test_upstream_image_cannot_be_test_built(self):
        changed = data()
        changed["lock"]["images"]["dovecot"] = {"state": "test-built", "version": "2.4.5", "pigeonhole_version": "2.4.5"}
        self.assert_error(images.verify(changed), "dovecot: the baseline pins a published image")


class Agent(unittest.TestCase):
    """The fourth image of the lock: first-party, test-built, tied to its build file, stage and source files."""
    def assert_error(self, errors, fragment):
        self.assertTrue(any(fragment in e for e in errors), "expected an error containing %r, got %r" % (fragment, errors))

    def changed(self, change):
        loaded = data()
        change(loaded["lock"]["images"]["agent"], loaded)
        return images.verify(loaded)

    def test_committed_entry_names_the_stage_and_the_sources_and_their_hashes(self):
        entry = DATA["lock"]["images"]["agent"]
        self.assertEqual((entry["state"], entry["first_party"]), ("test-built", True))
        self.assertEqual((entry["build"]["build_file"], entry["build"]["target"]), ("Dockerfile", "engine-a-agent"))
        self.assertEqual(list(entry["build"]["sources"]), ["Cargo.toml", "Cargo.lock", "Dockerfile", "src/bin/fp-mail-engine-agent.rs", "src/engine/a/agent/main.rs", "src/engine/a/agent/copy.rs", "src/engine/a/agent/queue.rs", "src/engine/a/wire.rs"])
        self.assertEqual(entry["build"]["sources"], images.agent_sources(DATA))
        self.assertEqual(entry["build"]["inputs_sha256"], images.agent_inputs(entry["build"]["sources"]))
        self.assertNotIn("digest", entry)
        self.assertNotIn("repository", entry)

    def test_changed_source_file_without_a_new_lock_fails(self):
        for path in images.AGENT_SOURCES:
            def edited(entry, loaded):
                loaded["agent_sources"][path] += b"\n// changed\n"
            self.assert_error(self.changed(edited), "agent: the lock says %s has sha256" % path)

            def missing(entry, loaded):
                loaded["agent_sources"][path] = None
            self.assert_error(self.changed(missing), "agent: the source file %s is missing" % path)

    def test_recorded_hash_that_is_not_the_hash_of_the_inputs_fails(self):
        self.assert_error(self.changed(lambda entry, loaded: entry["build"].update(inputs_sha256="0" * 64)), "agent: inputs_sha256 is not the hash")
        self.assert_error(self.changed(lambda entry, loaded: entry["build"]["sources"].update({"Cargo.lock": "0" * 64})), "agent: the lock says Cargo.lock has sha256")
        # A source hash changed together with the file: the hash over all of them no longer fits.
        def both(entry, loaded):
            loaded["agent_sources"]["src/engine/a/wire.rs"] += b"\n"
            entry["build"]["sources"]["src/engine/a/wire.rs"] = images.sha256(loaded["agent_sources"]["src/engine/a/wire.rs"])
        self.assert_error(self.changed(both), "agent: inputs_sha256 is not the hash")

    def test_another_source_list_stage_or_build_file_fails(self):
        self.assert_error(self.changed(lambda entry, loaded: entry["build"]["sources"].pop("Cargo.lock")), "agent: sources must be exactly")
        self.assert_error(self.changed(lambda entry, loaded: entry["build"]["sources"].update({"src/main.rs": "0" * 64})), "agent: sources must be exactly")
        self.assert_error(self.changed(lambda entry, loaded: entry["build"].update(sources=list(images.AGENT_SOURCES))), "agent: sources must be exactly")
        self.assert_error(self.changed(lambda entry, loaded: entry["build"].update(target="runtime")), "agent: the image is built by the stage engine-a-agent of Dockerfile")
        self.assert_error(self.changed(lambda entry, loaded: entry["build"].update(build_file="Web.Dockerfile")), "agent: the image is built by the stage engine-a-agent of Dockerfile")
        self.assert_error(self.changed(lambda entry, loaded: entry["build"].update(base_image="debian")), "agent: build holds exactly")
        self.assert_error(self.changed(lambda entry, loaded: entry["build"].pop("inputs_sha256")), "agent: build holds exactly")

    def test_stage_that_is_not_the_empty_image_or_is_declared_twice_fails(self):
        def stage(replacement):
            def change(entry, loaded):
                content = loaded["agent_sources"]["Dockerfile"]
                self.assertEqual(content.count(images.AGENT_STAGE.encode()), 1)
                loaded["agent_sources"]["Dockerfile"] = content.replace(images.AGENT_STAGE.encode(), replacement)
                entry["build"]["sources"]["Dockerfile"] = images.sha256(loaded["agent_sources"]["Dockerfile"])
                entry["build"]["inputs_sha256"] = images.agent_inputs(entry["build"]["sources"])
            return self.changed(change)
        message = "agent: Dockerfile must hold the stage engine-a-agent exactly once"
        self.assert_error(stage(b"FROM debian AS engine-a-agent"), message)
        self.assert_error(stage(b"FROM build AS engine-a-agent"), message)
        self.assert_error(stage(b"FROM scratch AS agent"), message)
        self.assert_error(stage(b"FROM scratch AS engine-a-agent\nFROM scratch as engine-a-agent"), message)
        self.assertEqual(stage(b"FROM scratch AS engine-a-agent"), [])

    def test_agent_that_is_published_tagged_or_not_first_party_fails(self):
        def published(entry, loaded):
            entry.clear()
            entry.update(state="published", first_party=True, repository="registry.example.test/mail/agent", manifests={"linux/amd64": BUILT})
        self.assert_error(self.changed(published), "agent: the entry holds exactly")
        self.assert_error(self.changed(lambda entry, loaded: entry.update(state="published")), "agent: the state must be test-built")
        self.assert_error(self.changed(lambda entry, loaded: entry.update(first_party=False)), "agent: first_party must be true")
        self.assert_error(self.changed(lambda entry, loaded: entry.update(digest=BUILT)), "agent: the entry holds exactly")
        self.assert_error(self.changed(lambda entry, loaded: entry.update(tag="latest")), "agent: the entry holds exactly")
        self.assert_error(self.changed(lambda entry, loaded: loaded["lock"]["images"].pop("agent")), "the images must be exactly postfix, dovecot, rspamd, agent")

    def test_agent_inputs_prints_and_rewrites_the_recorded_hashes(self):
        import contextlib, io
        def run(root, *arguments):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = images.main(["images.py", "agent-inputs", str(root)] + list(arguments))
            return code, out.getvalue()
        code, out = run(ROOT)
        self.assertEqual(code, 0, out)
        self.assertIn("INPUTS " + DATA["lock"]["images"]["agent"]["build"]["inputs_sha256"], out)
        with tempfile.TemporaryDirectory() as work:
            for path in [images.LOCK, images.BASELINE, "prds/0093-engine-a-licence-review.md", "tools/parity/postfix.Dockerfile",
                         "tools/parity/postfix-debs.sha256"] + list(images.AGENT_SOURCES) + ["parity/engine-licences/%s.json" % p for p in images.PROGRAMS]:
                target = pathlib.Path(work, path)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes((ROOT / path).read_bytes())
            self.assertEqual(images.verify(images.load(work)), [])
            with pathlib.Path(work, "src/engine/a/agent/main.rs").open("a") as source:
                source.write("// changed\n")
            self.assertTrue(any("src/engine/a/agent/main.rs has sha256" in e for e in images.verify(images.load(work))))
            code, out = run(work)
            self.assertEqual(code, 1, out)
            self.assertIn("records other hashes", out)
            self.assertEqual(pathlib.Path(work, images.LOCK).read_bytes(), (ROOT / images.LOCK).read_bytes())
            code, out = run(work, "--write")
            self.assertEqual(code, 0, out)
            changed = images.load(work)
            self.assertEqual(images.verify(changed), [])
            self.assertNotEqual(changed["lock_sha256"], DATA["lock_sha256"])
            # Only the two hashes moved, and a record made with the lock as it was no longer belongs to it.
            before, after = (ROOT / images.LOCK).read_text().splitlines(), pathlib.Path(work, images.LOCK).read_text().splitlines()
            self.assertEqual(len(before), len(after))
            self.assertEqual(len([1 for a, b in zip(before, after) if a != b]), 2)
            self.assertTrue(any("was made with another lock" in e for e in images.record_errors(changed, record())))
            self.assertEqual(run(work)[0], 0)
            pathlib.Path(work, "src/engine/a/wire.rs").unlink()
            code, out = run(work, "--write")
            self.assertEqual(code, 1, out)
            self.assertIn("are missing", out)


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
        self.assertEqual(self.good()["agent"], "mail-engine-a-registry:5000/agent@" + AGENT_BUILT)
        self.assertEqual(sorted(self.good()), ["agent", "dovecot", "postfix", "rspamd"])

    def chart(self, references=None):
        """The places of a chart: for each pod its container, and its init container, the install step."""
        references = references or self.good()
        return [(p, references[p], "program") for p in images.PROGRAMS] + [(p + " initContainers", references["agent"], "agent") for p in images.PROGRAMS]

    def test_agent_image_is_admitted_only_as_the_install_step(self):
        good = self.good()
        self.assertEqual(images.admit(DATA, self.chart(), record(), 3), [])
        # The agent image in the place of a program, on Compose and as a pod's main container.
        for program in images.PROGRAMS:
            self.assert_refused(dict(good, **{program: good["agent"]}), "service %s: the agent image is not a program image" % program, record())
            places = [(w, good["agent"] if w == program else r, role) for w, r, role in self.chart()]
            errors = images.admit(DATA, places, record(), 3)
            self.assertTrue(any("%s: the agent image is not a program image" % program in e for e in errors), errors)
        # A fifth place, a second container of a pod or a deep image key, holds the agent image.
        errors = images.admit(DATA, found(good) + [("service extra", good["agent"], "program")], record())
        self.assertTrue(any("service extra: the agent image is not a program image" in e for e in errors), errors)

    def test_program_image_is_refused_as_the_agent_image(self):
        good = self.good()
        for program in images.PROGRAMS:
            self.assert_refused(dict(good, agent=good[program]), "is the image of %s, not the agent image" % program, record())
            places = self.chart()[:3] + [("postfix initContainers", good[program], "agent")] + self.chart()[4:]
            errors = images.admit(DATA, places, record(), 3)
            self.assertTrue(any("is the image of %s, not the agent image" % program in e for e in errors), errors)

    def test_agent_image_by_tag_another_digest_or_another_repository_is_refused(self):
        good = self.good()
        name, digest = good["agent"].split("@")
        self.assert_refused(dict(good, agent=name + ":latest"), "service agent: mail-engine-a-registry:5000/agent:latest is referenced by tag or without a digest", record())
        self.assert_refused(dict(good, agent=name), "is referenced by tag or without a digest", record())
        self.assert_refused(dict(good, agent="%s:1@%s" % (name, digest)), "carries a tag", record())
        self.assert_refused(dict(good, agent=name + "@" + OTHER), "the digest of mail-engine-a-registry:5000/agent@", record())
        self.assert_refused(dict(good, agent="mail-engine-a-registry:5000/other@" + digest), "the repository of", record())
        self.assert_refused(dict(good, agent="registry.example.test/mail/agent@" + digest), "the repository of", record())
        self.assert_refused(dict(good, agent=None), "service agent: no image reference", record())
        self.assert_refused(dict(good, agent=images.references(DATA["lock"])["agent"]), "the repository of", record())

    def test_install_step_left_out_or_given_too_often_is_refused(self):
        good = self.good()
        without = dict(good)
        del without["agent"]
        self.assert_refused(without, "holds the agent's install step with the agent image 0 times, not 1", record())
        twice = found(good) + [("service agent-2", good["agent"], "agent")]
        self.assertIn("the definition holds the agent's install step with the agent image 2 times, not 1", images.admit(DATA, twice, record()))
        # In the chart every pod has the step: one for three pods is refused, and so are four.
        self.assertIn("the definition holds the agent's install step with the agent image 2 times, not 3", images.admit(DATA, self.chart()[:5], record(), 3))
        self.assertIn("the definition holds the agent's install step with the agent image 3 times, not 1", images.admit(DATA, self.chart(), record()))
        self.assertIn("the definition holds the agent's install step with the agent image 1 times, not 3", images.admit(DATA, found(good), record(), 3))

    def test_places_of_the_agent_are_read_from_the_definitions(self):
        document = {"services": {"postfix": {"image": "p"}, "agent": {"image": "a"}, "agents": {"image": "b"}}}
        self.assertEqual(images.compose_images(document), [("Compose service agent", "a", "agent"), ("Compose service agents", "b", "program"),
                                                           ("Compose service postfix", "p", "program")])
        docs = [{"kind": "StatefulSet", "metadata": {"name": "s"}, "spec": {"template": {"spec": {
            "initContainers": [{"name": "agent", "image": "a", "env": [{"image": "deep"}]}], "containers": [{"name": "c", "image": "p"}],
            "ephemeralContainers": [{"name": "e", "image": "x"}]}}}}]
        self.assertEqual(sorted((r, role) for _, r, role in images.manifest_images(docs)), [("a", "agent"), ("deep", "program"), ("p", "program"), ("x", "program")])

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
        twice = found(self.good()) + [("service extra", self.good()["dovecot"], "program")]
        self.assertIn("the definition deploys dovecot 2 times, not once", images.admit(DATA, twice, record()))

    def test_test_built_entry_without_an_image_record_is_refused(self):
        errors = images.admit(DATA, found(images.references(DATA["lock"])))
        self.assertEqual(len(errors), 2, errors)
        self.assertIn("postfix is test-built and this deployment has no image record", errors[0])
        self.assertIn("agent is test-built and this deployment has no image record", errors[1])
        self.assertTrue(images.references(DATA["lock"])["agent"].startswith("mail-engine-a.invalid/"))
        self.assertTrue(images.references(DATA["lock"])["postfix"].startswith("mail-engine-a.invalid/"))

    def test_image_record_of_another_lock_or_other_build_inputs_is_refused(self):
        self.assert_refused(self.good(), "was made with another lock", dict(record(), lock_sha256="0" * 64))
        self.assert_refused(self.good(), "was built from other inputs", record(inputs_sha256="0" * 64))
        # The lock moved to another base image after the image was built and recorded.
        changed = data()
        build = changed["lock"]["images"]["postfix"]["build"]
        build["inputs_sha256"] = images.build_inputs("debian@" + OTHER, build["build_file_sha256"], build["package_hashes_sha256"])
        self.assertTrue(any("was built from other inputs" in e for e in images.record_errors(changed, record())))
        # The agent: built from other source files than the lock pins, or the sources moved after it was recorded.
        self.assert_refused(self.good(), "agent: the image was built from other inputs", record(agent={"inputs_sha256": "0" * 64}))
        changed = data()
        changed["agent_sources"]["src/engine/a/agent/main.rs"] += b"// changed\n"
        sources = changed["lock"]["images"]["agent"]["build"]["sources"]
        sources["src/engine/a/agent/main.rs"] = images.sha256(changed["agent_sources"]["src/engine/a/agent/main.rs"])
        changed["lock"]["images"]["agent"]["build"]["inputs_sha256"] = images.agent_inputs(sources)
        self.assertEqual(images.verify(changed), [])
        self.assertTrue(any("agent: the image was built from other inputs" in e for e in images.record_errors(changed, record())))

    def test_image_record_outside_the_test_network_or_without_a_digest_is_refused(self):
        for repository in ("docker.io/fuzzypeanut/postfix", "ghcr.io/fuzzypeanut/postfix", "registry.example.test:5000/postfix", "postfix"):
            self.assert_refused(self.good(), "is not in a registry inside the test network", record(repository=repository))
        for digest in ("latest", images.NO_DIGEST, "sha256:abc"):
            self.assert_refused(self.good(), "is not a sha256 digest", record(digest=digest))
        self.assertEqual(images.record_errors(DATA, record(repository="127.0.0.1:5000/postfix")), [])
        for repository in ("docker.io/fuzzypeanut/mail-engine-agent", "ghcr.io/fuzzypeanut/agent", "agent"):
            self.assert_refused(self.good(), "agent: the record repository", record(agent={"repository": repository}))
        self.assert_refused(self.good(), "agent: the record digest", record(agent={"digest": "latest"}))
        # One image recorded for both entries: the agent image is not a program image.
        same = record(agent={"repository": "mail-engine-a-registry:5000/postfix", "digest": BUILT})
        self.assert_refused(self.good(), "gives the same image for two entries", same)

    def test_image_record_must_hold_exactly_the_test_built_entries(self):
        extra = record()
        extra["images"]["dovecot"] = extra["images"]["postfix"]
        self.assert_refused(self.good(), "must hold exactly the test-built entries", extra)
        self.assert_refused(self.good(), "must hold exactly the test-built entries", dict(record(), images={}))
        for name in ("postfix", "agent"):
            one = record()
            del one["images"][name]
            self.assert_refused(self.good(), "must hold exactly the test-built entries of the lock: postfix, agent", one)

    def test_record_command_takes_one_reference_for_each_test_built_entry(self):
        import contextlib, io
        def run(*arguments):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = images.main(["images.py", "record", str(ROOT)] + list(arguments))
            return code, out.getvalue(), err.getvalue()
        postfix, agent = "postfix=mail-engine-a-registry:5000/postfix@" + BUILT, "agent=mail-engine-a-registry:5000/agent@" + AGENT_BUILT
        code, out, _ = run(postfix, agent)
        self.assertEqual(code, 0)
        self.assertEqual(images.parse_json(out)["images"], record()["images"])
        self.assertEqual(images.record_errors(DATA, images.parse_json(out)), [])
        self.assertEqual(images.parse_json(run(agent, postfix)[1]), images.parse_json(out))
        for arguments, fragment in (((postfix,), "exactly the test-built entries"), ((agent,), "exactly the test-built entries"),
                                    ((postfix, agent, "dovecot=mail-engine-a-registry:5000/dovecot@" + BUILT), "exactly the test-built entries"),
                                    ((postfix, postfix), "the name is given twice"),
                                    (("mail-engine-a-registry:5000/postfix", BUILT), "is not NAME=REPOSITORY@DIGEST"),
                                    ((postfix, "agent=mail-engine-a-registry:5000/agent:latest"), "agent: the record digest"),
                                    ((postfix, "agent=docker.io/fuzzypeanut/agent@" + AGENT_BUILT), "is not in a registry inside the test network"),
                                    ((postfix, "agent=" + postfix.split("=")[1]), "gives the same image for two entries")):
            code, out, err = run(*arguments)
            self.assertEqual((code, out), (1, ""), arguments)
            self.assertIn(fragment, err)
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
        self.assertEqual(sorted(str(r) for _, r, _ in images.manifest_images(docs)), ["None", "four", "one", "three", "two"])
        with self.assertRaisesRegex(ValueError, "no image reference"):
            images.manifest_images([{"kind": "Service", "metadata": {"name": "a"}}])

    def test_compose_service_that_is_built_or_has_no_image_is_not_admitted(self):
        with self.assertRaisesRegex(ValueError, "built on the spot"):
            images.compose_images({"services": {"postfix": {"build": ".", "image": "x"}}})
        self.assertEqual(images.compose_images({"services": {"postfix": {}}}), [("Compose service postfix", None, "program")])
        with self.assertRaisesRegex(ValueError, "no services"):
            images.compose_images({"services": {}})

    def test_chart_with_another_file_or_template_action_is_refused(self):
        chart = ROOT / "deploy/engine-a/chart"
        self.assertEqual(len(images.manifest_images(images.chart_documents(chart))), 6)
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
        self.assertEqual(len(reasons), 3, reasons)
        self.assertIn("postfix is test-built", reasons[0])
        self.assertIn("agent is test-built", reasons[1])
        self.assertIn("the licence review is not recorded as approved", reasons[2])
        self.assertEqual(named, [])

    def test_build_file_may_declare_the_agent_stage_and_no_release_file_may_build_it(self):
        dockerfile = (ROOT / "Dockerfile").read_text()
        self.assertEqual(images.release_gate(DATA, [("Dockerfile", dockerfile)])[1], [])
        for name, content in (("tools/release.sh", "docker build --target engine-a-agent -t agent ."),
                              (".github/workflows/release.yml", "with:\n  target: engine-a-agent\n  push: true"),
                              ("Web.Dockerfile", "COPY --from=engine-a-agent /fp-mail-engine-agent /x"),
                              ("package.py", 'STAGES = ["runtime", "engine-a-agent"]'), ("README.md", "see parity/engine-images.json")):
            named = images.release_gate(DATA, [(name, content)])[1]
            self.assertTrue(named and name + " names" in named[0], (name, named))
        # In the build file itself: another stage that takes from the agent's, the agent as the stage a release builds,
        # or the agent's binary in that stage.
        named = images.release_gate(DATA, [("Dockerfile", dockerfile + "COPY --from=engine-a-agent /fp-mail-engine-agent /usr/local/bin/\n")])[1]
        self.assertTrue(any("names the stage engine-a-agent outside its one declaration" in n for n in named), named)
        self.assertTrue(any("the stage a release builds is, or holds, the agent" in n for n in named), named)
        named = images.release_gate(DATA, [("Dockerfile", dockerfile + "COPY --from=build /fp-mail-engine-agent /usr/local/bin/\n")])[1]
        self.assertTrue(any("the stage a release builds is, or holds, the agent" in n for n in named), named)
        stages = dockerfile.rstrip("\n").split("\nFROM ")
        at = next(i for i, stage in enumerate(stages) if stage.startswith("scratch AS engine-a-agent\n"))
        moved = "\nFROM ".join(stages[:at] + stages[at + 1:] + [stages[at]]) + "\n"
        self.assertTrue(moved.rstrip().endswith('ENTRYPOINT ["/fp-mail-engine-agent"]') or "engine-a-agent" in moved.split("\nFROM ")[-1], moved[-300:])
        named = images.release_gate(DATA, [("Dockerfile", moved)])[1]
        self.assertTrue(any("the stage a release builds is, or holds, the agent" in n for n in named), named)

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
        # The bare repository, which a deployment tool reads as the newest image, and a mirror of it.
        short = DATA["lock"]["images"]["rspamd"]["repository"].split("/", 1)[1]
        for content in ("docker pull " + short, "image: registry.example.test/%s\n" % short, "FROM %s AS filter" % short):
            named = images.release_gate(DATA, [("README.md", content)])[1]
            self.assertEqual(len(named), 1, (content, named))
        self.assertEqual(images.release_gate(DATA, [("README.md", "Sources: https://github.com/%s/releases and /etc/%s.conf" % (short, short))])[1], [])

    APPROVAL = "Approved by the owner on a synthetic date (synthetic approval, used by this test only)"

    def reviewed(self, lock_says, record):
        changed = data()
        if lock_says:
            changed["lock"]["licence_review"].update(approved=True, approval=self.APPROVAL)
        changed["review"] = record
        return changed

    def test_licence_review_counts_as_approved_only_with_the_lock_and_the_record_together(self):
        """E-26. The committed files are not approved. No file alone, and no record that is empty, replaced or still
        says that nothing is approved, opens the licence part of the gate: only the approval in the lock, found in
        the same words in the record. The approval here is synthetic and in memory; none is written anywhere."""
        named = [("README.md", "image: " + images.references(DATA["lock"])["dovecot"])]
        licence = "the licence review is not recorded as approved (E-26)"
        self.assertIn(images.NOT_APPROVED, DATA["review"])
        self.assertEqual((DATA["lock"]["licence_review"]["approved"], DATA["lock"]["licence_review"]["approval"]), (False, None))
        record = DATA["review"].replace(images.NOT_APPROVED, "The owner's approval follows") + "\n" + self.APPROVAL + "\n"
        closed = {"the committed files": self.reviewed(False, DATA["review"]),
                  "the lock alone": self.reviewed(True, DATA["review"]),
                  "the record alone": self.reviewed(False, record),
                  "the lock, and a record that is empty": self.reviewed(True, ""),
                  "the lock, and a record without the approval it cites": self.reviewed(True, DATA["review"].replace(images.NOT_APPROVED, "The owner's approval follows")),
                  "the lock, and a record with the approval that still says nothing is approved": self.reviewed(True, DATA["review"] + "\n" + self.APPROVAL + "\n"),
                  "the lock citing another approval than the record holds": self.reviewed(True, record.replace("synthetic date", "another date"))}
        for name, changed in closed.items():
            self.assertFalse(images.review_approved(changed), name)
            reasons, refused = images.release_gate(changed, named)
            self.assertTrue(any(licence in reason or "the lock itself fails" in reason for reason in reasons), (name, reasons))
            self.assertTrue(refused, name)
        # A lock that says approved against a record that does not agree is itself an error, so nothing is admitted.
        for name in list(closed)[3:]:
            self.assertTrue(any("says the licence review is approved, but" in e for e in images.verify(closed[name])), name)
        another = self.reviewed(True, record)
        another["lock"]["licence_review"]["record"] = "prds/another-record.md"
        self.assertFalse(images.review_approved(another))
        self.assertTrue(any("licence_review must hold the record" in e for e in images.verify(another)))
        # The lock and the record together: the licence reason is gone, and only then.
        both = self.reviewed(True, record)
        self.assertEqual(images.verify(both), [])
        self.assertTrue(images.review_approved(both))
        reasons, refused = images.release_gate(both, named)
        self.assertFalse(any(licence in reason for reason in reasons), reasons)
        # The release that names an engine image is still refused, for E-34: two entries are test-built.
        self.assertEqual([reason.split(":")[0] for reason in reasons], ["postfix is test-built", "agent is test-built"])
        self.assertTrue(refused)

    def test_gate_reads_the_release_files_and_every_file_of_a_release_artifact(self):
        read, missing = images.artifacts(ROOT)
        self.assertEqual(([name for name, _ in read], missing), (list(images.RELEASE_FILES), []))
        self.assertEqual(images.release_gate(DATA, read)[1], [])
        # Every document at the top of the repository is read, apart from the record of what was verified and the
        # instructions for contributors' tools.
        documents = sorted(p.name for p in ROOT.glob("*.md") if p.name not in ("VERIFICATION.md", "AGENTS.md", "CLAUDE.md"))
        self.assertEqual([name for name in documents if name not in images.RELEASE_FILES], [])
        with tempfile.TemporaryDirectory() as work:
            package = pathlib.Path(work, "package")
            (package / "inner").mkdir(parents=True)
            (package / "manifest.json").write_text('{"services": [{"id": "api", "port": 8080}]}')
            (package / "inner" / "main.js").write_bytes(b"\xff\xfe\x00 not text")
            read, missing = images.artifacts(ROOT, [str(package), str(pathlib.Path(work, "absent.json"))])
            self.assertEqual([name for name, _ in read][len(images.RELEASE_FILES):], [str(package / "inner" / "main.js"), str(package / "manifest.json")])
            self.assertEqual(missing, ["%s is not there to be read" % pathlib.Path(work, "absent.json")])
            self.assertEqual(self.gate(str(package)), 3)
            self.assertEqual(self.gate(str(package), str(pathlib.Path(work, "absent.json"))), 1)
            # An artifact that names an engine image, in a file that is not text too.
            reference = images.references(DATA["lock"])["rspamd"].encode()
            (package / "inner" / "main.js").write_bytes(b"\xff\xfe\x00" + reference + b"\x00")
            self.assertEqual(self.gate(str(package)), 1)
            (package / "inner" / "main.js").write_bytes(b"\xff\xfe\x00 not text")
            (package / "manifest.json").write_text('{"services": [{"id": "transport", "image": "%s"}]}' % DATA["baseline"]["references"]["dovecot"]["image"])
            self.assertEqual(self.gate(str(package)), 1)
        self.assertEqual(self.gate(), 3)

    def test_event_in_a_build_record_is_not_read_and_the_rest_of_the_record_is(self):
        rspamd = images.references(DATA["lock"])["rspamd"]
        named = {"commits": [{"message": "Merge the engine: %s and deploy/engine-a, see %s" % (rspamd, images.LOCK)}]}

        def statement(event=None, kind="https://slsa.dev/provenance/v1", internal=None, **definition):
            parameters = dict({"github_event_name": "push"}, **(internal or {}))
            if event is not None:
                parameters["github_event_payload"] = event
            return {"_type": "https://in-toto.io/Statement/v1", "predicateType": kind, "subject": [], "predicate": {
                "buildDefinition": dict({"externalParameters": {}, "resolvedDependencies": [], "internalParameters": parameters}, **definition),
                "runDetails": {}}}

        def gate(document):
            content = document if isinstance(document, bytes) else json.dumps(document).encode()
            with tempfile.TemporaryDirectory() as work:
                blobs = pathlib.Path(work, "blobs", "sha256")
                blobs.mkdir(parents=True)
                pathlib.Path(work, "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}')
                (blobs / hashlib.sha256(content).hexdigest()).write_bytes(content)
                return self.gate(work)
        # What the run was started by: the messages of the pushed commits, the text of a pull request.
        self.assertEqual(gate(statement()), 3)
        self.assertEqual(gate(statement(named)), 3)
        self.assertEqual(gate(statement({"pull_request": {"body": rspamd}})), 3)
        # What the image was built from and with, beside such an event.
        self.assertEqual(gate(statement(named, resolvedDependencies=[{"uri": "pkg:docker/" + rspamd}])), 1)
        self.assertEqual(gate(statement(named, externalParameters={"request": {"args": {"build-arg:FILTER": rspamd}}})), 1)
        self.assertEqual(gate(statement(named, internal={"buildConfig": {"source": "FROM " + rspamd}})), 1)
        self.assertEqual(gate(statement(named, internal={"github_ref_name": rspamd})), 1)
        # The same member anywhere else, in another kind of document, or in a record that gives a key twice.
        self.assertEqual(gate(statement(externalParameters={"github_event_payload": named})), 1)
        self.assertEqual(gate(statement(named, kind="https://spdx.dev/Document")), 1)
        self.assertEqual(gate({"config": {"Labels": {"github_event_payload": rspamd}}}), 1)
        twice = json.dumps(statement(named)).replace('"runDetails": {}', '"runDetails": {}, "runDetails": {}').encode()
        self.assertEqual(gate(twice), 1)

    def gate(self, *paths):
        import contextlib, io
        with contextlib.redirect_stdout(io.StringIO()):
            return images.main(["images.py", "release-gate", str(ROOT)] + list(paths))

    def test_engine_document_says_it_is_no_installation_instruction_while_the_gate_is_closed(self):
        self.assertEqual(images.engine_document_errors(ROOT), [])
        with tempfile.TemporaryDirectory() as work:
            self.assertTrue(images.engine_document_errors(work))
            target = pathlib.Path(work, images.ENGINE_DOCUMENT)
            target.parent.mkdir(parents=True)
            target.write_text((ROOT / images.ENGINE_DOCUMENT).read_text().replace(images.NOT_AN_INSTRUCTION, "Install Engine A as follows."))
            self.assertTrue(images.engine_document_errors(work))


class Sources(unittest.TestCase):
    """E-34: the lock is the only source of engine image references. The references below are put together from the
    lock, so that this file names none of its own."""
    def setUp(self):
        self.dovecot = DATA["lock"]["images"]["dovecot"]
        self.repository = self.dovecot["repository"]
        self.deployed = images.references(DATA["lock"])["dovecot"]
        self.pinned = DATA["baseline"]["references"]["dovecot"]["image"]

    def errors(self, files):
        with tempfile.TemporaryDirectory() as work:
            for name, content in files.items():
                target = pathlib.Path(work, name)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content)
            errors, counted = images.source_errors(work, DATA)
        return [e for e in errors if "no longer holds" not in e], counted

    def test_committed_tree_names_engine_images_only_as_the_lock_gives_them(self):
        errors, counted = images.source_errors(ROOT, DATA)
        self.assertEqual(errors, [])
        self.assertGreater(counted, 20)
        import contextlib, io
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(images.main(["images.py", "sources", str(ROOT)]), 0)

    def test_references_the_lock_gives_pass_and_what_is_no_reference_is_not_counted(self):
        base = DATA["lock"]["images"]["postfix"]["build"]["base_image"]
        errors, counted = self.errors({"tests/a.sh": "image=%s\nother=%s\nFROM %s\n" % (self.deployed, self.pinned, base),
                                       "deploy/more/compose.yaml": '{"image": "%s"}' % self.deployed,
                                       "docs/notes.md": "See https://hub.docker.com/r/%s and /etc/%s.conf, digest %s alone."
                                                        % (self.repository.split("/", 1)[1], self.repository.split("/", 1)[1], self.dovecot["baseline_index"])})
        self.assertEqual((errors, counted), ([], 4))

    def test_reference_the_lock_does_not_give_is_refused_wherever_it_stands(self):
        short = self.repository.split("/", 1)[1]
        other = "sha256:" + "a" * 64
        cases = {"a tag": self.repository + ":latest", "no digest": self.repository, "the short name": short + ":2.4.5",
                 "another digest": "%s@%s" % (self.repository, other), "a tag beside the digest": self.deployed.replace("@", ":2.4.5@"),
                 "the digest of the index under the deployed name": "%s@%s" % (self.repository, self.dovecot["baseline_index"]),
                 "a mirror": "registry.example.test/%s@%s" % (short, self.dovecot["manifests"]["linux/amd64"]),
                 "a registry with a port": "localhost:5000/%s:2.4.5" % short,
                 "the lock's digest under another name": "registry.example.test/mail/store@" + self.dovecot["manifests"]["linux/amd64"],
                 "another base image digest": DATA["lock"]["images"]["postfix"]["build"]["base_image"].replace("debian@", "ubuntu@")}
        for name, reference in cases.items():
            for path in ("deploy/extra/compose.yaml", "tests/extra.sh", "docs/install.md", "README.md", "tools/extra.py", ".github/workflows/extra.yml"):
                errors, counted = self.errors({path: 'run --rm "%s" true\n' % reference})
                self.assertEqual((len(errors), counted), (1, 1), (name, path, errors))
                self.assertIn("%s:1 names %s" % (path, reference), errors[0])

    def test_definition_may_not_hold_the_tagged_reference_of_the_baseline(self):
        errors, _ = self.errors({"deploy/extra/compose.yaml": '{"image": "%s"}' % self.pinned})
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("is not a reference %s deploys an image by" % images.LOCK, errors[0])
        self.assertEqual(self.errors({"tests/extra.sh": "image=%s\n" % self.pinned})[0], [])

    def test_listed_refusal_case_counts_only_in_its_own_file_and_may_not_go_stale(self):
        listed = sorted(images.OTHER_REFERENCES["tests/engine.sh"][1])
        errors, _ = self.errors({"tests/engine.sh": "\n".join(listed) + "\n"})
        self.assertEqual(errors, [])
        errors, _ = self.errors({"tests/another.sh": listed[0] + "\n"})
        self.assertEqual(len(errors), 1, errors)
        with tempfile.TemporaryDirectory() as work:
            stale = images.source_errors(work, DATA)[0]
        self.assertEqual(len(stale), sum(len(entry[1]) for entry in images.OTHER_REFERENCES.values()))
        self.assertTrue(all("no longer holds" in e and images.LISTED in e for e in stale), stale)
        # Build output at the top of the repository is not source, and only there.
        self.assertEqual(self.errors({"target/debug/notes": self.repository + ":latest"}), ([], 0))
        self.assertEqual(len(self.errors({"deploy/target/compose.yaml": self.repository + ":latest"})[0]), 1)


if __name__ == "__main__":
    unittest.main()
