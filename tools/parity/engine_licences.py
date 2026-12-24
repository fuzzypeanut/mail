"""Licence inventory of one pinned Engine A image (PRD 0093, "Licence review is a gate").

  engine_licences.py inventory NAME META.json ROOT            reads the exported image file system on stdin, prints JSON;
                                                              ROOT holds parity/baseline.json and the Postfix build inputs
  engine_licences.py summary DIR                              reads DIR/{postfix,dovecot,rspamd}.json, prints Markdown

The inventory fails when the image is not the one parity/baseline.json pins: a pinned package that is absent or has
another version, another platform, another digest, or a build input that differs from what the result claims.

The image is never started: its file system arrives as a tar stream and nothing in it is executed. Only names, versions,
licence identifiers, fixed markers and SHA-256 hashes are recorded. No licence text, rule or prose is copied. The output
has no timestamps and no host paths, and every list is sorted. The classes are a mechanical reading of declared names
against the platform dependency licensing policy. They record evidence. They approve nothing.
"""
import hashlib
import json
import posixpath
import re
import sys
import tarfile
import tempfile

IMAGES = ("postfix", "dovecot", "rspamd")
# What counts as the main program in each image. "packages": dpkg packages whose files are the program. "trees": paths
# that hold the program whether or not a package owns them.
PROGRAMS = {
    "postfix": {"packages": re.compile(r"^postfix(-.*)?$"), "trees": ("etc/postfix/",)},
    "dovecot": {"packages": None, "trees": ("dovecot/", "etc/dovecot/")},
    "rspamd": {"packages": re.compile(r"^rspamd(-.*)?$"), "trees": ("etc/rspamd/", "var/lib/rspamd/")},
}
CATEGORIES = {
    "postfix": [
        (r"^usr/share/doc/", "documentation"), (r"^usr/share/man/", "manual"), (r"^usr/share/postfix/", "packaged-data"),
        (r"^etc/postfix/", "configuration"), (r"^etc/", "system-integration"), (r"^usr/(lib|sbin|bin)/", "program"),
    ],
    "dovecot": [
        (r"^dovecot/share/dovecot/stopwords/", "stopword-data"), (r"^dovecot/share/man/", "manual"),
        (r"^dovecot/share/aclocal/", "build-macro"), (r"^dovecot/include/", "header"),
        (r"^dovecot/(bin|sbin|libexec|lib)/", "program"), (r"^etc/dovecot/", "configuration"),
    ],
    "rspamd": [
        (r"^usr/share/rspamd/rules/", "rule"), (r"^usr/share/rspamd/plugins/", "plugin"),
        (r"^usr/share/rspamd/lualib/", "lua-library"), (r"^usr/share/rspamd/config/maps\.d/", "map"),
        (r"^usr/share/rspamd/config/", "configuration"), (r"^usr/share/rspamd/languages/", "language-data"),
        (r"^usr/share/rspamd/effective_tld_names\.dat$", "public-suffix-data"),
        (r"^usr/share/rspamd/www/js/lib/", "web-library"), (r"^usr/share/rspamd/www/", "web-interface"),
        (r"^usr/share/doc/", "documentation"), (r"^usr/share/man/", "manual"), (r"^etc/rspamd/", "configuration"),
        (r"^var/lib/rspamd/", "state-data"), (r"^etc/", "system-integration"), (r"^usr/(lib|bin|sbin)/", "program"),
    ],
}
# Rspamd categories that are rules or data rather than program code. Always counted, also when empty.
DATA_CATEGORIES = ("rule", "map", "language-data", "public-suffix-data", "state-data", "stopword-data")
LICENCE_NAME = re.compile(r"^(copying|licen[cs]e|notice|copyright|authors|patents?)([._-].*)?$", re.I)
# Fixed markers looked for in text, after white space is collapsed. The marker name is recorded, never the text.
MARKERS = [
    ("AGPL", r"GNU Affero General Public License"),
    ("Apache-2.0", r"Apache License,? Version 2\.0|Apache-2\.0"),
    ("BSD-named", r"\bBSD[- ][Ll]icen[cs]e|\bBSD-[1234]-[Cc]lause"),
    ("BSD-terms", r"Redistribution and use in source and binary forms"),
    ("CC-BY", r"\bCC[ -]BY[ -]\d\.\d|Creative Commons Attribution \d"),
    ("CC-BY-SA", r"\bCC[ -]BY[ -]SA|Creative Commons Attribution[- ]Share ?Alike"),
    ("CC0", r"\bCC0\b|Creative Commons Zero"),
    ("EPL-2.0", r"Eclipse Public License (- )?(version |v ?)2\.0"),
    ("GPL", r"GNU General Public License|\bGPL(v|-| version )?[123]"),
    ("IPL-1.0", r"IBM Public License (- )?(version |v ?)1\.0"),
    ("ISC", r"\bISC [Ll]icen[cs]e|Permission to use, copy, modify, and(/or)? distribute this software"),
    ("LGPL", r"GNU (Lesser|Library) General Public License|\bLGPL"),
    ("MIT", r"\bMIT [Ll]icen[cs]e|under (the )?MIT\b|Permission is hereby granted, free of charge"),
    ("MPL", r"Mozilla Public License|\bMPL-?[12]"),
    ("public-domain", r"[Pp]ublic [Dd]omain"),
    ("refers-to-COPYING-file", r"see (the )?(top-level|included) COPYING"),
    ("refers-to-LICENSE-file", r"[Ss]ee (the )?(file )?LICEN[CS]E\b"),
]
MARKERS = [(name, re.compile(pattern)) for name, pattern in MARKERS]
SPDX = re.compile(r"SPDX-License-Identifier:\s*([A-Za-z0-9.+() -]{1,80}?)\s*(?:\*/|-->|$)", re.M)
COPYRIGHT_NOTICE = re.compile(r"\bCopyright\b|\bCOPYRIGHT\b|\([cC]\) ?\d{4}|\xa9")
SCAN_LIMIT = 8 * 1024 * 1024

# Policy classes, from docs/licenses/README.md of the platform ("Dependency licensing policy"), by declared name only.
# Rule 1 names: MIT, Apache-2.0, BSD-2/3-Clause, ISC, Zlib, 0BSD, Unicode, CC0, BSL-1.0 and OFL-1.1. "Expat" is Debian's
# name for the MIT terms. "Comparable licenses" are not guessed here: any other name is "not-listed". Rule 2 names
# MPL-2.0 and EPL-2.0 "and similar file-level or library-level licenses"; the LGPL is kept as its own class because the
# policy files one LGPL dependency under its strong-copyleft heading. Rule 3 names GPL, AGPL, SSPL, BUSL, RSAL and
# Commons Clause.
CLASSES = [
    ("listed-permissive", r"^(mit|expat|apache-2(\.0)?|bsd-[23]-clause|isc|zlib|0bsd|unicode(-.*)?|cc0(-1(\.0)?)?|bsl-1(\.0)?|ofl-1\.1)$"),
    ("weak-copyleft", r"^(mpl|epl)(-|$)"),
    ("lgpl", r"^lgpl"),
    ("strong-copyleft", r"^(gpl|agpl|sspl|busl|rsal)|commons[- ]clause"),
]
CLASSES = [(name, re.compile(pattern)) for name, pattern in CLASSES]
MARKER_CLASS = {
    "AGPL": "strong-copyleft", "GPL": "strong-copyleft", "LGPL": "lgpl", "MPL": "weak-copyleft", "EPL-2.0": "weak-copyleft",
    "Apache-2.0": "listed-permissive", "MIT": "listed-permissive", "ISC": "listed-permissive", "CC0": "listed-permissive",
}
REVIEW_CLASSES = ("strong-copyleft", "lgpl", "weak-copyleft", "not-listed", "no-identifier", "no-copyright-file")
ALL_CLASSES = ("listed-permissive", "weak-copyleft", "lgpl", "strong-copyleft", "not-listed", "no-identifier", "no-copyright-file")
TICK = chr(96)


def code(value):
    return TICK + str(value) + TICK


def classify(identifier):
    """The policy classes of one declared licence expression, such as "GPL-2+ or Artistic"."""
    found = set()
    for part in re.split(r"\s+and/or\s+|\s+(?:or|and)\s+|\s*[,|]\s*", identifier, flags=re.I):
        token = re.sub(r"\s+with\s+.*$", "", part.strip(" ()"), flags=re.I).strip().lower()
        if not token:
            continue
        token = re.sub(r"(\+|-only|-or-later)$", "", token)
        for name, pattern in CLASSES:
            if pattern.search(token):
                found.add(name)
                break
        else:
            found.add("not-listed")
    return found


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def text_of(data):
    if len(data) > SCAN_LIMIT or b"\0" in data[:8192]:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def markers_of(text):
    # Drop comment leaders at line starts, so a statement wrapped over several comment lines still matches.
    flat = re.sub(r"(?m)^[ \t]*(//+|#+|\*+|--+|;+|dnl\b)[ \t]?", "", text)
    flat = re.sub(r"\s+", " ", flat)
    found = {name for name, pattern in MARKERS if pattern.search(flat)}
    found.update("SPDX:" + " ".join(match.split()) for match in SPDX.findall(text))
    return sorted(found)


class Image:
    """Random access to an exported image file system."""

    def __init__(self, stream):
        self.spool = tempfile.TemporaryFile()
        while True:
            block = stream.read(1 << 20)
            if not block:
                break
            self.spool.write(block)
        self.spool.seek(0)
        self.archive = tarfile.open(fileobj=self.spool, mode="r:")
        self.members = {}
        for member in self.archive:
            name = posixpath.normpath(member.name).lstrip("/")
            self.members[name] = member
        if not self.members:
            raise SystemExit("FAIL the exported image is empty")

    def close(self):
        self.archive.close()
        self.spool.close()

    def resolve(self, path, depth=0):
        """Follow symbolic and hard links, in any path component, to a regular file. None when there is none."""
        if depth > 20:
            return None
        parts = path.strip("/").split("/")
        for index in range(1, len(parts) + 1):
            prefix = "/".join(parts[:index])
            member = self.members.get(prefix)
            if member is None:
                return None
            if member.issym():
                target = member.linkname
                base = target.lstrip("/") if target.startswith("/") else posixpath.join(posixpath.dirname(prefix), target)
                rest = "/".join(parts[index:])
                return self.resolve(posixpath.normpath(posixpath.join(base, rest)), depth + 1)
            if member.islnk() and index == len(parts):
                return self.resolve(posixpath.normpath(member.linkname).lstrip("/"), depth + 1)
        return path if member.isfile() else None

    def read(self, path):
        real = self.resolve(path)
        if real is None:
            return None
        with self.archive.extractfile(self.members[real]) as handle:
            return handle.read()

    def files(self):
        return sorted(name for name, member in self.members.items() if not member.isdir())


def paragraphs(text):
    """RFC 822 style paragraphs as lists of [field, value]."""
    result, fields = [], []
    for line in text.split("\n"):
        if not line.strip():
            if fields:
                result.append(fields)
                fields = []
        elif line[0] in " \t":
            if fields:
                fields[-1][1] += "\n" + line.strip()
        elif ":" in line:
            field, value = line.split(":", 1)
            fields.append([field.strip(), value.strip()])
    if fields:
        result.append(fields)
    return result


def copyright_record(image, package):
    path = "usr/share/doc/%s/copyright" % package
    data = image.read(path)
    if data is None:
        return None
    text = text_of(data) or ""
    first = next((line for line in text.split("\n") if line.strip()), "")
    record = {"path": image.resolve(path), "sha256": sha256(data)}
    common = sorted(set(re.findall(r"/usr/share/common-licenses/([A-Za-z0-9.+_-]*[A-Za-z0-9+])", text)))
    if re.match(r"^Format(-Specification)?:", first):
        record["format"] = "machine-readable"
        declared, stanzas = set(), set()
        for fields in paragraphs(text):
            entry = dict((field.lower(), value) for field, value in fields)
            if "license" in entry:
                name = " ".join(entry["license"].split("\n")[0].split())
                if name:
                    declared.add(name)
                    if "files" in entry:
                        stanzas.add((" ".join(entry["files"].split()), name))
        record["licences"] = sorted(declared)
        record["stanzas"] = [{"files": files, "licence": name} for files, name in sorted(stanzas)]
    else:
        record["format"] = "free-form"
        record["markers"] = markers_of(text)
    record["common_licence_files"] = common
    return record


def package_classes(record):
    if record is None:
        return ["no-copyright-file"]
    found = set()
    if record["format"] == "machine-readable":
        for name in record["licences"]:
            found |= classify(name)
    else:
        for marker in record["markers"]:
            if marker.startswith("SPDX:"):
                found |= classify(marker[5:])
            elif not marker.startswith("refers-to-"):
                found.add(MARKER_CLASS.get(marker, "not-listed"))
        for name in record["common_licence_files"]:
            found |= classify(name)
    return sorted(found) or ["no-identifier"]


def category(name, path):
    for pattern, label in CATEGORIES[name]:
        if re.search(pattern, path):
            return label
    return "other"


DEB_ARCHITECTURE = {"linux/amd64": "amd64", "linux/arm64": "arm64"}


def upstream_version(version):
    """A Debian version without its epoch and revision: "1:2.4.5-3+b1" gives "2.4.5"."""
    version = version.split(":", 1)[-1]
    return version.rsplit("-", 1)[0] if "-" in version else version


def pin_failures(name, baseline, meta, inputs, installed, found):
    """Every way the inspected image differs from what parity/baseline.json pins and from what the result claims.

    installed: {package: (version, architecture)} from the image's dpkg database. found: versions read from files in
    the image. inputs: for Postfix, the bytes of the build file and of the package hash file. An empty list means the
    image is the pinned one as far as its contents can show.
    """
    reference, failures = baseline["references"][name], []
    architecture = DEB_ARCHITECTURE.get(baseline["platform"])
    if architecture is None:
        failures.append("the baseline platform %s is not known to this script" % baseline["platform"])
    if meta.get("platform") != baseline["platform"]:
        failures.append("the image platform is %s, the baseline pins %s" % (meta.get("platform"), baseline["platform"]))
    for package, (version, built_for) in sorted(installed.items()):
        if built_for not in (architecture, "all"):
            failures.append("package %s is built for %s, not for %s" % (package, built_for, architecture))

    def pinned(package, version, what):
        if package not in installed:
            failures.append("%s %s=%s is not installed in the image" % (what, package, version))
        elif installed[package][0] != version:
            failures.append("%s %s=%s, but the image has %s" % (what, package, version, installed[package][0]))

    if name == "postfix":
        for package, version in sorted(reference["packages"].items()):
            pinned(package, version, "the baseline pins")
        if "postfix" in installed and upstream_version(installed["postfix"][0]) != reference["version"]:
            failures.append("the baseline says Postfix %s, the image has %s" % (reference["version"], installed["postfix"][0]))
        build_file = inputs["build_file"].decode("utf-8")
        base = re.findall(r"(?m)^FROM\s+(\S+)", build_file)
        if base != [reference["base_image"]]:
            failures.append("the build file starts from %s, the baseline pins %s" % (base, reference["base_image"]))
        snapshots = re.findall(r"https?://snapshot\.debian\.org/\S+", build_file)
        if snapshots != [reference["apt_snapshot"]]:
            failures.append("the build file uses the snapshot %s, the baseline pins %s" % (snapshots, reference["apt_snapshot"]))
        requested = re.search(r"pkgs='([^']*)'", build_file)
        requested = dict(item.split("=", 1) for item in requested.group(1).split()) if requested else {}
        if requested != reference["packages"]:
            failures.append("the build file installs %s, the baseline pins %s" % (sorted(requested.items()), sorted(reference["packages"].items())))
        if "postfix-debs.sha256" not in build_file or "sha256sum --strict -c" not in build_file:
            failures.append("the build file does not check the package hash file")
        for line in inputs["package_hashes"].decode("utf-8").split("\n"):
            if not line.strip():
                continue
            match = re.match(r"^[0-9a-f]{64}  ([^_ ]+)_([^_ ]+)_([^_ ]+)\.deb$", line)
            if not match:
                failures.append("the package hash file has a line that is not a package: %r" % line)
                continue
            package, version, built_for = match.group(1), match.group(2).replace("%3a", ":"), match.group(3)
            pinned(package, version, "the package hash file pins")
            if package in installed and installed[package][1] != built_for:
                failures.append("the package hash file pins %s for %s, the image has it for %s" % (package, built_for, installed[package][1]))
    else:
        repository, digest = reference["image"].split("@", 1)
        repository = repository.rsplit(":", 1)[0]
        if meta.get("reference") != reference["image"]:
            failures.append("the image asked for is %s, the baseline pins %s" % (meta.get("reference"), reference["image"]))
        if repository + "@" + digest not in (meta.get("repo_digests") or []):
            failures.append("the local image does not carry the pinned digest %s@%s" % (repository, digest))
        if name == "dovecot":
            for key, field in (("dovecot", "version"), ("pigeonhole", "pigeonhole_version")):
                if found.get(key) != reference[field]:
                    failures.append("the baseline says %s %s, the image says %s" % (key, reference[field], found.get(key)))
        else:
            if "rspamd" not in installed:
                failures.append("the rspamd package is not installed in the image")
            elif upstream_version(installed["rspamd"][0]) != reference["version"]:
                failures.append("the baseline says Rspamd %s, the image has %s" % (reference["version"], installed["rspamd"][0]))
    return failures


def read_image(name, meta, baseline, inputs, image):
    reference = baseline["references"][name]
    if name == "postfix":
        source = {
            "kind": "built from pinned inputs; no registry digest exists",
            "base_image": reference["base_image"], "apt_snapshot": reference["apt_snapshot"],
            "build_file": reference["oracle_build"], "build_file_sha256": sha256(inputs["build_file"]),
            "package_hashes": reference["package_hashes"], "package_hashes_sha256": sha256(inputs["package_hashes"]),
            "pinned_packages": dict(sorted(reference["packages"].items())),
        }
    else:
        source = {"kind": "upstream image pulled by digest", "image": reference["image"]}
    labels = meta.get("labels") or {}
    source["labels"] = {key: labels[key] for key in sorted(labels) if key.startswith("org.opencontainers.image.")
                        and key.rsplit(".", 1)[1] in ("licenses", "source", "title", "version", "revision", "vendor")}

    release = {}
    for line in (text_of(image.read("etc/os-release") or b"") or "").split("\n"):
        if "=" in line:
            key, value = line.split("=", 1)
            release[key] = value.strip('"')
    databases = [path for path in ("var/lib/dpkg/status", "lib/apk/db/installed", "usr/lib/apk/db/installed",
                                   "var/lib/rpm/rpmdb.sqlite", "var/lib/rpm/Packages", "usr/lib/sysimage/rpm/rpmdb.sqlite")
                 if image.resolve(path)]
    if databases != ["var/lib/dpkg/status"] or any(n.startswith("var/lib/dpkg/status.d/") for n in image.members):
        raise SystemExit("FAIL %s: expected exactly one dpkg database, found %s. Extend this script first." % (name, databases))

    owner = {}
    packages, removed = [], []
    program = PROGRAMS[name]
    for fields in paragraphs(image.read("var/lib/dpkg/status").decode("utf-8")):
        entry = dict(fields)
        if entry.get("Status") == "deinstall ok config-files":
            removed.append(entry["Package"])  # removed by the image build; only its configuration files remain
            continue
        if entry.get("Status") != "install ok installed":
            raise SystemExit("FAIL %s: package %s is in state %r" % (name, entry.get("Package"), entry.get("Status")))
        package, architecture = entry["Package"], entry["Architecture"]
        listing = image.read("var/lib/dpkg/info/%s:%s.list" % (package, architecture))
        if listing is None:
            listing = image.read("var/lib/dpkg/info/%s.list" % package)
        if listing is None:
            raise SystemExit("FAIL %s: no file list for package %s" % (name, package))
        for path in listing.decode("utf-8").split("\n"):
            path = path.strip().lstrip("/")
            member = image.members.get(path)
            if path and member is not None and not member.isdir():
                owner.setdefault(path, package)
        record = copyright_record(image, package)
        packages.append({
            "name": package, "version": entry["Version"], "architecture": architecture,
            "source": entry.get("Source", package),
            "main_program": bool(program["packages"] and program["packages"].match(package)),
            "copyright": record, "policy_classes": package_classes(record),
        })
    packages.sort(key=lambda item: (item["name"], item["architecture"]))
    found = {}
    for key, path, pattern in (("dovecot", "dovecot/include/dovecot/config.h", r'#define DOVECOT_VERSION "([^"]+)"'),
                               ("pigeonhole", "dovecot/include/dovecot/sieve/pigeonhole-config.h", r'#define PIGEONHOLE_VERSION "([^"]+)"')):
        match = re.search(pattern, text_of(image.read(path) or b"") or "")
        if match:
            found[key] = match.group(1)
    failures = pin_failures(name, baseline, meta, inputs, {item["name"]: (item["version"], item["architecture"]) for item in packages}, found)
    if failures:
        raise SystemExit("FAIL %s: the image is not the one pinned in parity/baseline.json:\n  " % name + "\n  ".join(failures))

    def in_program(path):
        package = owner.get(path)
        return path.startswith(program["trees"]) or bool(package and program["packages"] and program["packages"].match(package))

    program_files, licence_files, other_named = [], [], []
    for path in image.files():
        member = image.members[path]
        named = bool(LICENCE_NAME.match(posixpath.basename(path))) and not path.startswith("usr/share/common-licenses/")
        mine = in_program(path)
        if not (mine or named):
            continue
        entry = {"path": path, "package": owner.get(path)}
        if member.issym():
            entry["link"] = member.linkname
        elif member.isfile() or member.islnk():
            data = image.read(path)
            if data is None:
                raise SystemExit("FAIL %s: cannot read %s" % (name, path))
            text = text_of(data)
            entry.update({"sha256": sha256(data), "bytes": len(data), "text": text is not None})
            entry["markers"] = markers_of(text) if text is not None else []
            entry["copyright_notice"] = bool(text is not None and COPYRIGHT_NOTICE.search(text))
        else:
            entry["special"] = True
        if mine:
            entry["category"] = category(name, path)
            if name == "dovecot":
                entry["component"] = "pigeonhole" if re.search(r"sieve|pigeonhole", path, re.I) else "dovecot"
            program_files.append(entry)
            if named:
                licence_files.append(path)
        elif named:
            other_named.append(entry)

    def with_format(kind):
        return sum(1 for item in packages if item["copyright"] and item["copyright"]["format"] == kind)

    counts = {"packages": len(packages), "program_files": len(program_files),
              "program_licence_files": len(licence_files), "packages_by_policy_class": {}, "program_files_by_category": {},
              "packages_with_machine_readable_copyright": with_format("machine-readable"),
              "packages_with_free_form_copyright": with_format("free-form"),
              "packages_without_copyright_file": sum(1 for item in packages if not item["copyright"]),
              "packages_with_only_listed_permissive_names": sum(1 for item in packages if item["policy_classes"] == ["listed-permissive"])}
    for item in packages:
        for label in item["policy_classes"]:
            counts["packages_by_policy_class"][label] = counts["packages_by_policy_class"].get(label, 0) + 1
    for label in sorted({label for _, label in CATEGORIES[name]} | {"other"}):
        files = [e for e in program_files if e["category"] == label]
        if not files and label not in DATA_CATEGORIES:
            continue
        regular = [e for e in files if "sha256" in e]
        counts["program_files_by_category"][label] = {
            "files": len(files), "text": sum(1 for e in regular if e["text"]),
            "text_with_a_licence_marker": sum(1 for e in regular if e["text"] and e["markers"]),
            "text_without_a_licence_marker": sum(1 for e in regular if e["text"] and not e["markers"]),
        }
    return {
        "schema": 1,
        "statement": "Evidence for the PRD 0093 licence review. Declared names, fixed markers and hashes only. "
                     "This file approves nothing.",
        "program": name, "version": reference["version"], "platform": baseline["platform"], "source": source,
        "operating_system": {key.lower(): release[key] for key in ("ID", "VERSION_ID", "VERSION_CODENAME", "PRETTY_NAME") if key in release},
        "package_database": "dpkg (var/lib/dpkg/status)",
        "counts": counts,
        "common_licence_files": [{"path": path, "sha256": sha256(image.read(path))} for path in image.files()
                                 if path.startswith("usr/share/common-licenses/") and image.members[path].isfile()],
        "packages": packages,
        "removed_packages_with_configuration_left": sorted(removed),
        "program_licence_files": sorted(licence_files),
        "program_files": program_files,
        "licence_named_files_elsewhere": other_named,
    }


def inventory(name, meta, baseline, inputs, stream):
    image = Image(stream)
    try:
        return read_image(name, meta, baseline, inputs, image)
    finally:
        image.close()


def cell(value):
    return str(value).replace("|", "\\|").replace("\n", " ")


def summary(directory):
    out = ["# Engine A licence inventory: summary", "",
           "Generated by " + code("bash tools/engine-licences.sh") + " from the three JSON files beside it. Do not edit. "
           "It lists declared names and counts. It approves nothing. The review is in "
           "[prds/0093-engine-a-licence-review.md](../../prds/0093-engine-a-licence-review.md).", "",
           "Policy classes are a mechanical reading of the declared licence names against the platform "
           "[dependency licensing policy](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/docs/licenses/README.md#dependency-licensing-policy): "
           + code("listed-permissive") + " is a name in rule 1, " + code("weak-copyleft") + " is MPL or EPL (rule 2), "
           + code("lgpl") + " is any LGPL, " + code("strong-copyleft") + " is a name in rule 3, and " + code("not-listed")
           + " is every other name. A package with several names has several classes. A name with an exception, such as "
           "a GPL with a linking exception, is classed by its base name. For a free-form copyright file the names are the "
           "fixed markers found in it and the common licence files it points to. A marker shows that a licence is named "
           "in the file. It does not show that the licence applies to the package.", ""]
    data = {}
    for name in IMAGES:
        with open("%s/%s.json" % (directory, name), encoding="utf-8") as handle:
            data[name] = json.load(handle)
    out += ["## Counts", "", "| Image | Packages | Machine-readable copyright | Free-form copyright | No copyright file | "
            + " | ".join(ALL_CLASSES) + " | Only listed-permissive | Program files | Program licence files |",
            "| --- | ---: | ---: | ---: | ---: | " + " | ".join("---:" for _ in ALL_CLASSES) + " | ---: | ---: | ---: |"]
    for name in IMAGES:
        counts = data[name]["counts"]
        out.append("| %s | %d | %d | %d | %d | %s | %d | %d | %d |" % (
            name, counts["packages"], counts["packages_with_machine_readable_copyright"],
            counts["packages_with_free_form_copyright"], counts["packages_without_copyright_file"],
            " | ".join(str(counts["packages_by_policy_class"].get(label, 0)) for label in ALL_CLASSES),
            counts["packages_with_only_listed_permissive_names"], counts["program_files"], counts["program_licence_files"]))
    out.append("")
    for name in IMAGES:
        item = data[name]
        source = item["source"]
        out += ["## " + name, ""]
        out.append("Source: " + (code(source["image"]) if "image" in source else
                                 "built from " + code(source["build_file"]) + " on " + code(source["base_image"])) + ".")
        label = source["labels"].get("org.opencontainers.image.licenses")
        out.append("Image licence label: " + (code(label) if label else "none") + ".")
        out += ["", "### Main program licence files", ""]
        named = [e for e in item["program_files"] if e["path"] in item["program_licence_files"]]
        if named:
            out += ["| Path | SHA-256 | Markers |", "| --- | --- | --- |"]
            out += ["| %s | %s | %s |" % (code(e["path"]), code(e["sha256"]) if "sha256" in e else "link to " + code(e["link"]),
                                        cell(", ".join(e.get("markers", [])) or "none")) for e in named]
        else:
            out.append("None found in the image.")
        out += ["", "### Program files by category", "",
                "| Category | Files | Text files | With a licence marker | Without a licence marker |", "| --- | ---: | ---: | ---: | ---: |"]
        for label, row in sorted(item["counts"]["program_files_by_category"].items()):
            out.append("| %s | %d | %d | %d | %d |" % (label, row["files"], row["text"], row["text_with_a_licence_marker"], row["text_without_a_licence_marker"]))
        tally = {}
        for e in item["program_files"]:
            for marker in e.get("markers", []):
                tally[(e["category"], marker)] = tally.get((e["category"], marker), 0) + 1
        out += ["", "### Licence markers found in program files", ""]
        if tally:
            out += ["| Category | Marker | Files |", "| --- | --- | ---: |"]
            out += ["| %s | %s | %d |" % (label, cell(marker), number) for (label, marker), number in sorted(tally.items())]
        else:
            out.append("None.")
        if name == "rspamd":
            out += ["", "### Rules, plugins, libraries, maps and data with no licence marker in the file", "",
                    "| Category | Path | Copyright notice in the file |", "| --- | --- | --- |"]
            for e in item["program_files"]:
                if e["category"] in ("rule", "map", "language-data", "public-suffix-data", "web-library", "plugin", "lua-library") \
                        and e.get("text") and not e["markers"]:
                    out.append("| %s | %s | %s |" % (e["category"], code(e["path"]), "yes" if e["copyright_notice"] else "no"))
        if name == "dovecot":
            out += ["", "### Data files, and files that name a licence, in the Dovecot tree", "",
                    "| Category | Component | Path | Markers |", "| --- | --- | --- | --- |"]
            for e in item["program_files"]:
                if e["category"] in ("stopword-data", "build-macro") or set(e.get("markers", [])) - {"refers-to-COPYING-file"}:
                    out.append("| %s | %s | %s | %s |" % (e["category"], e["component"], code(e["path"]), cell(", ".join(e.get("markers", [])) or "none")))
        for package in item["packages"]:
            if not (package["main_program"] and package["copyright"] and package["copyright"].get("stanzas")):
                continue
            out += ["", "### Declared licences inside the " + code(package["name"]) + " package", "",
                    "From " + code(package["copyright"]["path"]) + " (SHA-256 " + code(package["copyright"]["sha256"]) + ").", "",
                    "| Files | Declared licence | Policy class |", "| --- | --- | --- |"]
            out += ["| %s | %s | %s |" % (code(cell(s["files"])), cell(s["licence"]), ", ".join(sorted(classify(s["licence"]))))
                    for s in package["copyright"]["stanzas"]]
        out += ["", "### Packages with a class the policy restricts or does not list", "",
                "| Package | Version | Policy classes | Declared names | Copyright file SHA-256 (first 16) |", "| --- | --- | --- | --- | --- |"]
        for package in item["packages"]:
            if not set(package["policy_classes"]) & set(REVIEW_CLASSES):
                continue
            record = package["copyright"]
            if record is None:
                names, digest = "none", "none"
            else:
                names = record.get("licences") or (record.get("markers", []) + ["file:" + n for n in record["common_licence_files"]])
                names, digest = "; ".join(names) or "none", code(record["sha256"][:16])
            out.append("| %s | %s | %s | %s | %s |" % (cell(package["name"]), cell(package["version"]),
                                                    ", ".join(package["policy_classes"]), cell(names), digest))
        out.append("")
    return "\n".join(out).rstrip("\n") + "\n"


def main():
    if len(sys.argv) == 5 and sys.argv[1] == "inventory" and sys.argv[2] in IMAGES:
        name, root = sys.argv[2], sys.argv[4]
        with open(sys.argv[3], encoding="utf-8") as handle:
            meta = json.load(handle)
        with open(root + "/parity/baseline.json", encoding="utf-8") as handle:
            baseline = json.load(handle)
        inputs = {}
        if name == "postfix":
            for key, field in (("build_file", "oracle_build"), ("package_hashes", "package_hashes")):
                with open(root + "/" + baseline["references"][name][field], "rb") as handle:
                    inputs[key] = handle.read()
        json.dump(inventory(name, meta, baseline, inputs, sys.stdin.buffer), sys.stdout, indent=1, sort_keys=True, ensure_ascii=True)
        sys.stdout.write("\n")
    elif len(sys.argv) == 3 and sys.argv[1] == "summary":
        sys.stdout.write(summary(sys.argv[2]))
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main()
