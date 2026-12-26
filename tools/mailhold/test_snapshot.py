"""Self-tests of tools/mailhold/snapshot.py (PRD 0094 H-2). Run by bash tests/mailhold.sh in the pinned Python container.

  python -I -B tools/mailhold/test_snapshot.py
"""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import snapshot  # noqa: E402

SOURCE = {"Cargo.toml": b"[package]\nname = \"synthetic\"\n", "Cargo.lock": b"# lock\n", ".dockerignore": b"target\n",
          "Dockerfile": b"FROM scratch\n", "docker-compose.yml": b"services: {}\n", "src/main.rs": b"fn main() {}\n",
          "src/dns.rs": b"// dns\n", "src/dnsraw.rs": b"// raw\n", "src/ui/mod.rs": b"// window\n"}
MET = {"date": "2026-01-01", "evidence": "synthetic"}
PERSON, AGENT = "Olivia Example <olivia@example.test>", "Claude <noreply@anthropic.com>"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Repository:
    """A synthetic repository: the record, the PRD that names its digest, and optionally an import."""
    def __init__(self, directory: str):
        self.root = Path(directory)
        files = {path: sha(data) for path, data in SOURCE.items()}
        self.record = {"digest": snapshot.digest(files), "agents": ["noreply@anthropic.com", "Claude"], "files": files,
                       "import": {"removed": {"src/ui/": "the window"}, "changed": {"Cargo.toml": "pins", "Cargo.lock": "follows"}, "added": {},
                                  "ownerSignOff": MET, "licenceGrant": MET, "platformGate": MET}}
        self.put(snapshot.PRD, f"digest {self.record['digest']}\n".encode())
        self.save()

    def put(self, path: str, data: bytes):
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)

    def save(self):
        self.put(snapshot.RECORD, json.dumps(self.record).encode())

    def imported(self, **changes):
        tree = {path: data for path, data in SOURCE.items() if not path.startswith("src/ui/")}
        tree["Cargo.toml"] = b"[package]\nname = \"synthetic\"\nlicense = \"Apache-2.0\"\n"
        tree.update(changes)
        for path, data in tree.items():
            if data is not None:
                self.put(f"{snapshot.QUARANTINE}/{path}", data)

    def errors(self, commits=(f"1111111111111111\t{PERSON}\t{PERSON}",)):
        return snapshot.check(self.root, None if commits is None else list(commits))


class Checks(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.repository = Repository(self.directory.name)

    def refused(self, needle: str, **arguments):
        errors = self.repository.errors(**arguments)
        self.assertTrue(any(needle in error for error in errors), errors)

    def test_the_digest_is_the_audits_listing_in_the_audits_order(self):
        # sort(1) in en_US.UTF-8 puts Dockerfile before .dockerignore and dnsraw before dns; byte order does not.
        paths = sorted(SOURCE, key=snapshot.order)
        self.assertLess(paths.index("docker-compose.yml"), paths.index("Dockerfile"))
        self.assertLess(paths.index("Dockerfile"), paths.index(".dockerignore"))
        self.assertLess(paths.index("src/dnsraw.rs"), paths.index("src/dns.rs"))
        lines = "".join(f"{sha(SOURCE[path])}  ./{path}\n" for path in paths)
        self.assertEqual(snapshot.digest({path: sha(data) for path, data in SOURCE.items()}), sha(lines.encode()))

    def test_without_an_import_a_consistent_record_passes_whatever_the_gates(self):
        self.assertEqual(self.repository.errors(commits=None), [])
        for gate in snapshot.GATES:
            self.repository.record["import"][gate] = None
        self.repository.save()
        self.assertEqual(self.repository.errors(commits=None), [])

    def test_a_record_that_does_not_fit_itself_or_the_prd_is_refused(self):
        self.repository.record["files"]["src/main.rs"] = sha(b"other")
        self.repository.save()
        self.refused("digest is not the digest of its files", commits=None)
        self.repository.record["digest"] = snapshot.digest(self.repository.record["files"])
        self.repository.save()
        self.refused("does not name the record's digest", commits=None)
        for broken, needle in (({"files": {}}, "no list of files"), ({"files": {"../x": sha(b"")}}, "outside the snapshot"),
                               ({"files": {"shots/a.png": sha(b"")}}, "outside the snapshot")):
            self.assertTrue(any(needle in error for error in snapshot.record_errors(dict(self.repository.record, **broken), "")))
        for key, value, needle in (("removed", {"src/none/": "x"}, "names a path the snapshot does not hold"), ("changed", {"Cargo.toml": ""}, "not a map"),
                                   ("ownerSignOff", {"date": "2026-01-01"}, "neither null nor a date"), ("licenceGrant", True, "neither null nor a date")):
            record = json.loads(json.dumps(self.repository.record))
            record["import"][key] = value
            self.assertTrue(any(needle in error for error in snapshot.record_errors(record, record["digest"])), (key, value))

    def test_an_import_of_the_audited_files_with_the_listed_differences_passes(self):
        self.repository.imported()
        self.assertEqual(self.repository.errors(), [])

    def test_an_import_before_a_gate_is_met_is_refused(self):
        self.repository.imported()
        for gate in snapshot.GATES:
            record = json.loads(json.dumps(self.repository.record))
            self.repository.record["import"][gate] = None
            self.repository.save()
            self.refused(f"import gate not recorded as met: {gate}")
            self.repository.record = record
            self.repository.save()

    def test_an_import_that_differs_from_the_audited_snapshot_is_refused(self):
        for change, needle in (({"src/main.rs": b"fn main() { loop {} }\n"}, "src/main.rs is not the audited file"),
                               ({"src/extra.rs": b"// new\n"}, "src/extra.rs is not in the audited snapshot"),
                               ({"src/ui/mod.rs": b"// window\n"}, "src/ui/mod.rs is listed as removed and is there"),
                               ({"src/dns.rs": None}, "src/dns.rs of the audited snapshot is missing")):
            with tempfile.TemporaryDirectory() as directory:
                self.repository = Repository(directory)
                self.repository.imported(**change)
                self.refused(needle)

    def test_an_import_needs_a_persons_sign_off_on_every_commit(self):
        self.repository.imported()
        self.refused("were not given", commits=None)
        self.refused("it is not committed", commits=[])
        self.refused("without a person's sign-off", commits=[f"2222222222222222\t{PERSON}\t"])
        self.refused("without a person's sign-off", commits=[f"2222222222222222\t{PERSON}\t{AGENT}"])
        self.refused("was made by an agent", commits=[f"2222222222222222\t{AGENT}\t{PERSON}"])
        self.refused("without a person's sign-off", commits=[f"1111111111111111\t{PERSON}\t{PERSON}", f"3333333333333333\t{PERSON}"])
        self.assertEqual(self.repository.errors(commits=[f"1111111111111111\t{PERSON}\t{AGENT}\t{PERSON}"]), [])

    def test_code_outside_the_quarantine_and_references_from_outside_are_refused(self):
        self.repository.put("engine-b/src/lib.rs", b"// promoted\n")
        self.refused("code enters only through the quarantine")
        for path, text in (("Dockerfile", b"COPY engine-b/ engine-b/\n"), ("Cargo.toml", b"[workspace]\nmembers = [\"engine-b\"]\n"),
                           (".github/workflows/release.yml", b"run: tar c engine-b/quarantine\n"), ("deploy/compose.yaml", b"build: 'engine-b'\n")):
            with tempfile.TemporaryDirectory() as directory:
                self.repository = Repository(directory)
                self.repository.put(path, text)
                self.refused(f"{path} refers to engine-b/", commits=None)
        # Documents may name it, and so may this check.
        self.repository = Repository(self.directory.name + "/documents")
        self.repository.put("prds/plan.md", b"The directory engine-b/ holds the import.\n")
        self.repository.put("tests/mailhold.sh", b"git log -- engine-b/quarantine\n")
        self.assertEqual(self.repository.errors(commits=None), [])


if __name__ == "__main__":
    unittest.main()
