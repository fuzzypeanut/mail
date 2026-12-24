"""Self-tests for engine_licences.py: the inventory must fail when the image is not the one the baseline pins.

  python -I -B tools/parity/test_engine_licences.py

Everything here is synthetic. The image is a small tar archive built in memory.
"""
import io
import os
import sys
import tarfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import engine_licences  # noqa: E402

BASE = "debian@sha256:" + "1" * 64
SNAPSHOT = "http://snapshot.debian.org/archive/debian/20260101T000000Z/"
PINS = {"postfix": "9.9.9-2", "postfix-pcre": "9.9.9-2"}
BUILD_FILE = (
    "FROM %s\nCOPY postfix-debs.sha256 /tmp/postfix-debs.sha256\n"
    "RUN echo 'deb %s sid main' >/etc/apt/sources.list \\\n"
    " && pkgs='postfix=9.9.9-2 postfix-pcre=9.9.9-2' \\\n"
    " && sha256sum --strict -c /tmp/postfix-debs.sha256\n" % (BASE, SNAPSHOT)).encode()
PACKAGE_HASHES = "".join("%s  %s\n" % ("a" * 64, name) for name in (
    "postfix_9.9.9-2_amd64.deb", "postfix-pcre_9.9.9-2_amd64.deb", "libexample1_1%3a2.0-1_amd64.deb",
    "example-common_1.0_all.deb")).encode()
INSTALLED = {"postfix": ("9.9.9-2", "amd64"), "postfix-pcre": ("9.9.9-2", "amd64"),
             "libexample1": ("1:2.0-1", "amd64"), "example-common": ("1.0", "all")}
DIGEST = "sha256:" + "2" * 64


def baseline():
    return {
        "platform": "linux/amd64",
        "references": {
            "postfix": {"version": "9.9.9", "base_image": BASE, "apt_snapshot": SNAPSHOT, "packages": dict(PINS),
                        "package_hashes": "tools/parity/postfix-debs.sha256", "oracle_build": "tools/parity/postfix.Dockerfile"},
            "dovecot": {"version": "8.8.8", "pigeonhole_version": "8.8.8", "image": "example/dovecot:8.8.8@" + DIGEST},
            "rspamd": {"version": "7.7.7", "image": "example/rspamd:7.7.7@" + DIGEST},
        },
    }


def inputs():
    return {"build_file": BUILD_FILE, "package_hashes": PACKAGE_HASHES}


def meta(name="postfix"):
    if name == "postfix":
        return {"platform": "linux/amd64", "labels": None, "repo_digests": [], "reference": "sha256:" + "3" * 64}
    reference = baseline()["references"][name]["image"]
    return {"platform": "linux/amd64", "labels": {}, "reference": reference,
            "repo_digests": [reference.split(":")[0] + "@" + DIGEST]}


def image(installed):
    """An exported file system holding a dpkg database with these packages."""
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w") as archive:
        made = set()

        def add(path, text):
            parts = path.split("/")
            for depth in range(1, len(parts)):
                parent = "/".join(parts[:depth])
                if parent not in made:
                    made.add(parent)
                    directory = tarfile.TarInfo(parent)
                    directory.type = tarfile.DIRTYPE
                    archive.addfile(directory)
            data = text.encode()
            member = tarfile.TarInfo(path)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
        add("etc/os-release", 'ID=debian\nPRETTY_NAME="Synthetic"\n')
        add("var/lib/dpkg/status", "\n".join(
            "Package: %s\nStatus: install ok installed\nArchitecture: %s\nVersion: %s\n" % (name, arch, version)
            for name, (version, arch) in sorted(installed.items())))
        for name, (version, arch) in installed.items():
            add("var/lib/dpkg/info/%s.list" % name, "/usr/share/doc/%s/copyright\n" % name)
            add("usr/share/doc/%s/copyright" % name,
                "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n\nFiles: *\nLicense: Expat\n")
    stream.seek(0)
    return stream


class PinTests(unittest.TestCase):
    def failures(self, name="postfix", base=None, about=None, given=None, installed=None, found=None):
        return engine_licences.pin_failures(name, base or baseline(), about or meta(name), given or inputs(),
                                            INSTALLED if installed is None else installed, found or {})

    def test_the_pinned_image_passes(self):
        self.assertEqual(self.failures(), [])
        result = engine_licences.inventory("postfix", meta(), baseline(), inputs(), image(INSTALLED))
        self.assertEqual(result["counts"]["packages"], 4)
        self.assertEqual(result["source"]["pinned_packages"], PINS)

    def test_a_baseline_pin_that_differs_from_the_installed_version_fails(self):
        changed = baseline()
        changed["references"]["postfix"]["packages"]["postfix"] = "9.9.9-999"
        with self.assertRaises(SystemExit) as raised:
            engine_licences.inventory("postfix", meta(), changed, inputs(), image(INSTALLED))
        self.assertIn("the baseline pins postfix=9.9.9-999, but the image has 9.9.9-2", str(raised.exception))

    def test_an_installed_version_that_differs_from_the_pin_fails(self):
        drifted = dict(INSTALLED, postfix=("9.9.9-3", "amd64"))
        with self.assertRaises(SystemExit) as raised:
            engine_licences.inventory("postfix", meta(), baseline(), inputs(), image(drifted))
        self.assertIn("the baseline pins postfix=9.9.9-2, but the image has 9.9.9-3", str(raised.exception))

    def test_a_pinned_package_that_is_absent_fails(self):
        without = {name: value for name, value in INSTALLED.items() if name != "postfix-pcre"}
        self.assertTrue(any("postfix-pcre=9.9.9-2 is not installed" in item for item in self.failures(installed=without)))

    def test_a_dependency_that_differs_from_the_hash_file_fails(self):
        drifted = dict(INSTALLED, libexample1=("1:2.0-2", "amd64"))
        self.assertTrue(any("the package hash file pins libexample1=1:2.0-1" in item for item in self.failures(installed=drifted)))

    def test_another_platform_fails(self):
        self.assertTrue(any("platform" in item for item in self.failures(about=dict(meta(), platform="linux/arm64"))))
        foreign = dict(INSTALLED, libexample1=("1:2.0-1", "arm64"))
        self.assertTrue(any("built for arm64" in item for item in self.failures(installed=foreign)))

    def test_each_claimed_build_input_is_checked(self):
        for field, value in (("base_image", "debian@sha256:" + "4" * 64), ("apt_snapshot", SNAPSHOT.replace("2026", "2027")),
                             ("version", "9.9.8")):
            changed = baseline()
            changed["references"]["postfix"][field] = value
            self.assertTrue(self.failures(base=changed), field)
        unchecked = dict(inputs(), build_file=BUILD_FILE.replace(b"sha256sum --strict -c", b"true"))
        self.assertTrue(any("does not check the package hash file" in item for item in self.failures(given=unchecked)))

    def test_an_upstream_image_with_another_digest_or_version_fails(self):
        installed = {"rspamd": ("7.7.7", "amd64")}
        self.assertEqual(self.failures("rspamd", installed=installed), [])
        other = dict(meta("rspamd"), repo_digests=["example/rspamd@sha256:" + "5" * 64])
        self.assertTrue(any("pinned digest" in item for item in self.failures("rspamd", about=other, installed=installed)))
        self.assertTrue(any("Rspamd 7.7.7" in item for item in self.failures("rspamd", installed={"rspamd": ("7.7.8", "amd64")})))
        self.assertEqual(self.failures("dovecot", installed={}, found={"dovecot": "8.8.8", "pigeonhole": "8.8.8"}), [])
        self.assertTrue(any("pigeonhole 8.8.8" in item for item in
                            self.failures("dovecot", installed={}, found={"dovecot": "8.8.8", "pigeonhole": "8.8.7"})))


if __name__ == "__main__":
    unittest.main()
