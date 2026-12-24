"""Self-tests for release.py's architecture scope (fuzzypeanut/fuzzypeanut#246).

  python -I -B tools/test_release.py        (bash tests/release.sh runs it in the pinned Python container)

The default must keep demanding both architectures. The explicit AMD64 scope must demand exactly AMD64, refuse a
missing or an extra platform, and be refused for anything but a pre-1.0 development version. Everything here is
synthetic: the OCI archives are small tar files of made-up blobs, and nothing is signed or pushed.
"""
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

TOOL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "release.py")
INDEX = "application/vnd.oci.image.index.v1+json"
MANIFEST = "application/vnd.oci.image.manifest.v1+json"
NOTICES = "application/vnd.fuzzypeanut.notices.v1+tar"
TRIVY = "application/vnd.fuzzypeanut.trivy.v1+json"
DEV = "0.3.0-dev.7"
DRY_RUN = "1.0.0-dryrun.7"
BOTH = ("amd64", "arm64")


def archive(path, arch):
    """A single-platform archive shaped like `release.sh image` output: one image and its attestation manifest."""
    blobs = {}

    def put(content, media_type, **extra):
        name = hashlib.sha256(content).hexdigest()
        blobs[name] = content
        return {"mediaType": media_type, "digest": "sha256:" + name, "size": len(content), **extra}

    def manifest(layers, **extra):
        config = put(f"config {arch}".encode(), "application/vnd.oci.image.config.v1+json")
        return put(json.dumps({"schemaVersion": 2, "mediaType": MANIFEST, "config": config, "layers": layers}).encode(),
                   MANIFEST, **extra)
    image = manifest([put(f"layer {arch}".encode(), "application/vnd.oci.image.layer.v1.tar+gzip")],
                     platform={"os": "linux", "architecture": arch})
    statements = [put(f"{kind} {arch}".encode(), "application/vnd.in-toto+json",
                      annotations={"in-toto.io/predicate-type": kind})
                  for kind in ("https://spdx.dev/Document", "https://slsa.dev/provenance/v1")]
    attestation = manifest(statements, platform={"os": "unknown", "architecture": "unknown"},
                           annotations={"vnd.docker.reference.type": "attestation-manifest",
                                        "vnd.docker.reference.digest": image["digest"]})
    wrapped = put(json.dumps({"schemaVersion": 2, "mediaType": INDEX, "manifests": [image, attestation]}).encode(), INDEX)
    with tarfile.open(path, "w") as tar:
        def add(name, content):
            info = tarfile.TarInfo(name)
            info.size = len(content)
            tar.addfile(info, io.BytesIO(content))
        add("index.json", json.dumps({"schemaVersion": 2, "manifests": [wrapped]}).encode())
        for name, content in blobs.items():
            add("blobs/sha256/" + name, content)
    return str(path)


def release(*args):
    result = subprocess.run([sys.executable, "-I", "-B", TOOL, *map(str, args)], capture_output=True, text=True)
    return result.returncode, result.stdout, result.stderr


class Scope(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.work = Path(directory.name)
        self.amd64, self.arm64 = (archive(self.work / f"{arch}.oci.tar", arch) for arch in BOTH)
        self.layouts = 0

    def merge(self, *archives, scope=None, tag=DEV, rehearsal=False):
        self.layouts += 1
        layout = self.work / f"layout{self.layouts}"
        code, out, error = release(*(["--architectures", scope] if scope is not None else []),
                                   *(["--rehearsal"] if rehearsal else []), "merge", *archives, layout, tag)
        if code:
            self.assertFalse((layout / "index.json").exists(), "a refused merge must not leave an index")
        return code, error, layout

    def platforms(self, layout):
        top, = json.loads((layout / "index.json").read_text())["manifests"]
        index = json.loads((layout / "blobs/sha256" / top["digest"].removeprefix("sha256:")).read_bytes())
        return sorted(child["platform"]["architecture"] for child in index["manifests"]
                      if child["platform"]["os"] == "linux")

    def refused(self, outcome, message):
        self.assertNotEqual(outcome[0], 0)
        self.assertIn(message, outcome[1] if len(outcome) == 3 and isinstance(outcome[2], Path) else outcome[2])

    def discovered(self, *architectures):
        path = self.work / "referrers.json"
        path.write_text(json.dumps({"referrers": [
            {"artifactType": kind, "annotations": {"org.fuzzypeanut.platform": "linux/" + arch}}
            for kind in (NOTICES, TRIVY) for arch in architectures]}))
        return path

    def site(self, layout, version=DEV):
        """A source tree holding the offline copy of layout, as release.sh source and mirror leave it."""
        self.layouts += 1
        site = self.work / f"site{self.layouts}"
        (site / "blobs/sha256").mkdir(parents=True)
        for path in (layout / "blobs/sha256").iterdir():
            (site / "blobs/sha256" / path.name).write_bytes(path.read_bytes())
        top, = json.loads((layout / "index.json").read_text())["manifests"]
        index = json.loads((layout / "blobs/sha256" / top["digest"].removeprefix("sha256:")).read_bytes())
        listed = {child["platform"]["architecture"]: child["digest"] for child in index["manifests"]
                  if child["platform"]["os"] == "linux"}
        (site / "index.json").write_text(json.dumps({"plugins": [{"id": "org.example.synthetic", "versions": [{
            "version": version, "images": [{"service": "synthetic", "repository": "registry.example/synthetic",
                                            "index": {"digest": top["digest"], "size": top["size"]},
                                            "platforms": listed}]}]}]}))
        return site

    def test_default_demands_both_architectures(self):
        for scope in (None, "amd64,arm64"):
            with self.subTest(scope=scope):
                code, error, layout = self.merge(self.amd64, self.arm64, scope=scope, tag="1.0.0")
                self.assertEqual(code, 0, error)
                self.assertEqual(self.platforms(layout), ["amd64", "arm64"])
                self.refused(self.merge(self.amd64, scope=scope), "exactly one archive for each of amd64, arm64")
                self.refused(self.merge(self.arm64, scope=scope), "exactly one archive for each of amd64, arm64")
                self.refused(self.merge(self.amd64, self.amd64, scope=scope), "arm64: expected exactly one linux/arm64")
        self.assertEqual(release("referrers", self.discovered(*BOTH))[0], 0)
        self.refused(release("referrers", self.discovered("amd64")), "expected referrers")
        code, out, _ = release("referrers", "--missing", self.discovered("amd64"))
        self.assertEqual((code, out.split()), (0, [NOTICES, "arm64", TRIVY, "arm64"]))

    def test_default_refuses_an_offline_copy_without_arm64(self):
        _, _, both = self.merge(self.amd64, self.arm64)
        _, _, single = self.merge(self.amd64, scope="amd64")
        code, out, error = release("mirrored", "--site", self.site(both), "--layout", both)
        self.assertEqual(code, 0, error)
        self.assertIn("linux/amd64, linux/arm64", out)
        self.refused(release("mirrored", "--site", self.site(single), "--layout", single),
                     "expected exactly the platforms linux/amd64, linux/arm64, found linux/amd64")

    def test_scope_demands_exactly_amd64(self):
        code, error, layout = self.merge(self.amd64, scope="amd64")
        self.assertEqual(code, 0, error)
        self.assertEqual(self.platforms(layout), ["amd64"])
        self.refused(self.merge(self.amd64, self.arm64, scope="amd64"), "exactly one archive for each of amd64, got 2")
        self.refused(self.merge(self.arm64, scope="amd64"), "amd64: expected exactly one linux/amd64")
        self.assertEqual(release("--architectures", "amd64", "referrers", self.discovered("amd64"))[0], 0)
        self.refused(release("--architectures", "amd64", "referrers", self.discovered(*BOTH)), "expected referrers")
        self.refused(release("--architectures", "amd64", "referrers", self.discovered()), "expected referrers")
        self.refused(release("--architectures", "amd64", "referrers", self.discovered("arm64")), "expected referrers")
        code, out, _ = release("--architectures", "amd64", "referrers", "--missing", self.discovered())
        self.assertEqual((code, out.split()), (0, [NOTICES, "amd64", TRIVY, "amd64"]))

    def test_scope_checks_the_offline_copy(self):
        _, _, both = self.merge(self.amd64, self.arm64)
        _, _, single = self.merge(self.amd64, scope="amd64")
        site = self.site(single)
        code, out, error = release("--architectures", "amd64", "mirrored", "--site", site, "--layout", single)
        self.assertEqual(code, 0, error)
        self.assertIn("linux/amd64:", out)
        self.refused(release("--architectures", "amd64", "mirrored", "--site", self.site(both), "--layout", both),
                     "expected exactly the platforms linux/amd64, found linux/amd64, linux/arm64")
        self.refused(release("--architectures", "amd64", "mirrored", "--site", self.site(single, "1.0.0"),
                             "--layout", single), "not a pre-1.0 development release")
        layer = hashlib.sha256(b"layer amd64").hexdigest()
        (site / "blobs/sha256" / layer).write_bytes(b"another layer")
        self.refused(release("--architectures", "amd64", "mirrored", "--site", site, "--layout", single),
                     "does not match its digest")
        (site / "blobs/sha256" / layer).unlink()
        self.refused(release("--architectures", "amd64", "mirrored", "--site", site, "--layout", single),
                     "is missing from the source tree")
        listed = json.loads(site.joinpath("index.json").read_text())
        listed["plugins"][0]["versions"][0]["images"][0]["platforms"]["arm64"] = "sha256:" + "0" * 64
        site.joinpath("index.json").write_text(json.dumps(listed))
        (site / "blobs/sha256" / layer).write_bytes(b"layer amd64")
        self.refused(release("--architectures", "amd64", "mirrored", "--site", site, "--layout", single),
                     "name different platforms")

    def test_invalid_scope_fails(self):
        for value in ("", "arm64", "arm64,amd64", "amd64,arm64,riscv64", "amd64,amd64", "AMD64", "amd64 arm64", "all"):
            with self.subTest(value=value):
                self.refused(self.merge(self.amd64, self.arm64, scope=value), "must be amd64 or amd64,arm64")
                self.refused(self.merge(self.amd64, scope=value), "must be amd64 or amd64,arm64")
                self.refused(release("--architectures", value, "referrers", self.discovered(*BOTH)),
                             "must be amd64 or amd64,arm64")

    def test_scope_is_refused_for_a_version_that_is_not_pre_1_0_development(self):
        for version in ("1.0.0", "0.3.0", "1.0.0-rc.1", "1.0.0-dev.1", "1.0.1-dev.1", "1.0.1-dryrun.1", "2.0.0-dev.1",
                        "0.3.0-beta.1", "0.3.0-dev", "0.3.0-dev.1.extra", "v0.3.0-dev.1", "1.0.0-dryrun.7+build",
                        DRY_RUN):
            with self.subTest(version=version):
                self.refused(self.merge(self.amd64, scope="amd64", tag=version), "not a pre-1.0 development release")
                # The same version is a valid release of both architectures.
                self.assertEqual(self.merge(self.amd64, self.arm64, tag=version)[0], 0)
        for version in ("0.3.0-dev.2", "0.0.1-dev.0", DEV):
            with self.subTest(version=version):
                self.assertEqual(self.merge(self.amd64, scope="amd64", tag=version)[0], 0)

    def test_the_dry_run_version_needs_the_rehearsal(self):
        """1.0.0-dryrun.N passes the reduced scope only with --rehearsal, which only release.sh dry-run passes."""
        self.refused(self.merge(self.amd64, scope="amd64", tag=DRY_RUN), "not a pre-1.0 development release")
        code, error, layout = self.merge(self.amd64, scope="amd64", tag=DRY_RUN, rehearsal=True)
        self.assertEqual(code, 0, error)
        self.assertEqual(self.platforms(layout), ["amd64"])
        site = self.site(layout, DRY_RUN)
        self.refused(release("--architectures", "amd64", "mirrored", "--site", site, "--layout", layout),
                     "not a pre-1.0 development release")
        self.assertEqual(release("--architectures", "amd64", "--rehearsal", "mirrored", "--site", site,
                                 "--layout", layout)[0], 0)
        # A rehearsal is no way around the rule for a real version, and it still needs exactly AMD64.
        for version in (DEV, "1.0.0", "1.0.1-dryrun.1", "0.3.0-dryrun.1"):
            with self.subTest(version=version):
                self.refused(self.merge(self.amd64, scope="amd64", tag=version, rehearsal=True),
                             "not a pre-1.0 development release")
        self.refused(self.merge(self.amd64, self.arm64, scope="amd64", tag=DRY_RUN, rehearsal=True),
                     "exactly one archive for each of amd64, got 2")
        with self.assertRaises(SystemExit):
            self.release_module().scope("amd64", DRY_RUN)
        self.assertEqual(self.release_module().scope("amd64", DRY_RUN, True), ("amd64",))

    @staticmethod
    def release_module():
        sys.path.insert(0, os.path.dirname(TOOL))
        import release  # noqa: E402
        return release


class SourceIndex(unittest.TestCase):
    """release.py source lists exactly the required platforms of the staged index (linux_platforms)."""
    def setUp(self):
        sys.path.insert(0, os.path.dirname(TOOL))
        import release  # noqa: E402
        self.release = release
        self.children = [{"platform": {"os": "linux", "architecture": arch}, "digest": "sha256:" + str(n) * 64}
                         for n, arch in enumerate(BOTH)]
        self.children.append({"platform": {"os": "unknown", "architecture": "unknown"}, "digest": "sha256:" + "9" * 64})

    def test_platforms(self):
        listed = self.release.linux_platforms
        self.assertEqual(sorted(listed(self.children, self.release.scope("amd64,arm64", "1.0.0"), "index")), list(BOTH))
        self.assertEqual(list(listed(self.children[:1], self.release.scope("amd64", DEV), "index")), ["amd64"])
        for children, scope in ((self.children[:1], "amd64,arm64"), (self.children[1:], "amd64,arm64"),
                                (self.children, "amd64"), (self.children[1:], "amd64"), ([], "amd64")):
            with self.subTest(scope=scope), self.assertRaises(SystemExit) as refused:
                listed(children, self.release.scope(scope), "index")
            self.assertIn("expected exactly the platforms", str(refused.exception))
        with self.assertRaises(SystemExit):
            self.release.scope("amd64", "1.0.0")
        with self.assertRaises(SystemExit):
            self.release.scope("arm64")


if __name__ == "__main__":
    unittest.main()
