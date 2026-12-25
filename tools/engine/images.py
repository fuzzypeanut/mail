"""PRD 0093 E-3 and E-34, and the image part of E-26: the Engine A image lock and its admission check.

parity/engine-images.json is the only source of Engine A image references. This tool

  verify        compares the lock with parity/baseline.json, with the Postfix build inputs and with the licence
                inventory in parity/engine-licences. Any difference fails.
  admit         reads the image references of a definition that is about to be deployed (a Compose file, the output of
                "docker compose config --format json", a chart directory or the output of "helm template") and fails
                unless each one is exactly a reference the lock gives: repository and digest, never a tag. An entry
                the lock marks test-built has no digest. It is admitted only with the image record of the run that
                built it, and the record must name the lock and the build inputs it was built from.
  record        prints the image record of a run for the test-built entries: the repository inside the test network
                and the digest the run built and pushed there, tied to this lock and its build inputs.
  registry      compares the processor-type manifest in a registry's answer for the baseline digest with the lock.
  release-gate  fails while any entry is test-built or the licence review is not approved, and fails when a file that
                goes into a release names an engine image while the gate is closed.

Nothing here pulls, builds, pushes or starts anything. Standard library only.

Usage: python -I -B images.py verify ROOT
       python -I -B images.py admit ROOT [--image-record FILE] (--compose-file FILE | --compose-json FILE |
                                                                 --chart DIR | --manifests FILE)
       python -I -B images.py record ROOT REPOSITORY DIGEST
       python -I -B images.py registry ROOT PROGRAM < answer of "docker manifest inspect"
       python -I -B images.py release-gate ROOT [FILE ...]
FILE may be - for standard input.
"""
import hashlib
import json
import pathlib
import re
import sys

LOCK = "parity/engine-images.json"
BASELINE = "parity/baseline.json"
PROGRAMS = ("postfix", "dovecot", "rspamd")
PLATFORM = "linux/amd64"
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
NAME = r"[a-z0-9]+(?:[._-][a-z0-9]+)*"
REPOSITORY = re.compile(r"(?P<host>%s(?::[0-9]+)?)(?:/%s)+\Z" % (NAME, NAME))
NO_DIGEST = "sha256:" + "0" * 64
# What a definition generated without an image record holds for a test-built entry. The .invalid top-level domain
# is reserved and never resolves, so the reference cannot be pulled. Admission refuses it.
UNRESOLVED = "mail-engine-a.invalid/test-built/{program}@" + NO_DIGEST
LOCK_KEYS = {"schema", "prd", "requirement", "engine", "statement", "platforms", "licence_review", "images"}
REVIEW_KEYS = {"record", "approved", "approval"}
PUBLISHED_KEYS = {"state", "version", "repository", "baseline_index", "manifests"}
BUILD_KEYS = {"base_image", "apt_snapshot", "build_file", "build_file_sha256", "package_hashes",
              "package_hashes_sha256", "inputs_sha256"}
RECORD_KEYS = {"schema", "prd", "requirement", "statement", "lock_sha256", "platform", "images"}
RECORD_IMAGE_KEYS = {"repository", "digest", "inputs_sha256"}
NOT_APPROVED = "Nothing here is approved"
GATE = "{{- if eq .Values.engine \"a\" }}"
GATE_END = "{{- end }}"
CHART_TEMPLATE = "templates/engine-a.yaml"
# The only other template actions a chart may hold: a whole JSON string that reads one address the operator gives,
# as the cluster address of a Service, the address of a host alias, or a list item (the resolver). definitions.py
# checks where each stands. None can reach an image: an image reference is compared with the lock as a whole.
VALUE = re.compile(r' *("(clusterIP|ip)": )?"\{\{ \.Values\.(addresses\.[a-z]+|resolver) \}\}",?')


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def text(value):
    return isinstance(value, str) and bool(value) and value == value.strip()


def no_duplicates(pairs):
    """A key given twice is refused: a YAML reader and a JSON reader need not keep the same one."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("the key %r is given twice" % key)
        result[key] = value
    return result


def parse_json(data):
    return json.loads(data, object_pairs_hook=no_duplicates)


def load(root):
    root = pathlib.Path(root)
    baseline = parse_json((root / BASELINE).read_text())
    lock_bytes = (root / LOCK).read_bytes()
    postfix = baseline["references"]["postfix"]
    return {
        "lock": parse_json(lock_bytes.decode()),
        "lock_sha256": sha256(lock_bytes),
        "baseline": baseline,
        "inputs": {key: (root / postfix[key]).read_bytes() for key in ("oracle_build", "package_hashes")},
        "licences": {p: parse_json((root / "parity/engine-licences" / (p + ".json")).read_text()) for p in PROGRAMS},
        "review": (root / "prds/0093-engine-a-licence-review.md").read_text(),
    }


def split_reference(reference):
    """Repository, tag and digest of an image reference. A part that is absent is None."""
    name, _, digest = reference.partition("@")
    last = name.rsplit("/", 1)[-1]
    tag = None
    if ":" in last:
        tag = last.split(":", 1)[1]
        name = name[:len(name) - len(tag) - 1]
    return name, tag, (digest or None)


def qualified(repository):
    """The repository with its registry spelled out, as the lock holds it. A short name means Docker Hub."""
    first = repository.split("/", 1)[0]
    if "/" not in repository:
        return "docker.io/library/" + repository
    if "." in first or ":" in first or first == "localhost":
        return repository
    return "docker.io/" + repository


def build_inputs(base_image, build_file_sha256, package_hashes_sha256):
    """One hash over the three inputs that decide what a test-built image holds."""
    return sha256(json.dumps({"base_image": base_image, "build_file_sha256": build_file_sha256,
                              "package_hashes_sha256": package_hashes_sha256}, sort_keys=True).encode())


def review_approved(data):
    """The licence gate is open only when the lock says so, names the approval, and the review record no longer
    says that nothing is approved."""
    review = data["lock"].get("licence_review")
    return (isinstance(review, dict) and review.get("approved") is True and text(review.get("approval"))
            and NOT_APPROVED not in data["review"])


def verify(data):
    """Every way the lock differs from the baseline, the build inputs and the licence inventory."""
    lock, baseline, errors = data["lock"], data["baseline"], []
    if not isinstance(lock, dict) or set(lock) != LOCK_KEYS or lock.get("schema") != 1:
        return ["%s: wrong schema or top-level keys" % LOCK]
    if (lock["prd"], lock["requirement"], lock["engine"]) != ("0093", "E-34", "A") or not text(lock["statement"]):
        errors.append("%s: not the PRD 0093 E-34 lock of Engine A" % LOCK)
    if lock["platforms"] != [PLATFORM] or baseline.get("platform") != PLATFORM:
        errors.append("%s: the platforms must be exactly [%s], the platform of the baseline (owner decision 14)" % (LOCK, PLATFORM))
    review = lock["licence_review"]
    if (not isinstance(review, dict) or set(review) != REVIEW_KEYS or not text(review["record"])
            or not isinstance(review["approved"], bool) or not (review["approval"] is None or text(review["approval"]))
            or review["approved"] != (review["approval"] is not None)):
        errors.append("%s: licence_review must hold the record, approved (true or false) and the approval it cites, "
                      "which is null while approved is false" % LOCK)
    elif review["approved"] and NOT_APPROVED in data["review"]:
        errors.append("%s says the licence review is approved, but %s says: %s" % (LOCK, review["record"], NOT_APPROVED))
    images = lock["images"]
    if not isinstance(images, dict) or set(images) != set(PROGRAMS):
        return errors + ["%s: the images must be exactly %s" % (LOCK, ", ".join(PROGRAMS))]
    for program in PROGRAMS:
        entry, pinned, licence = images[program], baseline["references"][program], data["licences"][program]

        def error(message):
            errors.append("%s: %s" % (program, message))
        if not isinstance(entry, dict) or entry.get("state") not in ("published", "test-built"):
            error("the state must be published or test-built")
            continue
        published = entry["state"] == "published"
        keys = set(PUBLISHED_KEYS) if published else {"state", "version"}
        if program == "postfix":
            keys.add("build")
        if program == "dovecot":
            keys.add("pigeonhole_version")
        if set(entry) != keys:
            error("a %s entry holds exactly %s" % (entry["state"], ", ".join(sorted(keys))))
            continue
        for field in ("version", "pigeonhole_version"):
            if field in keys and entry[field] != pinned.get(field):
                error("the lock says %s %s, the baseline pins %s" % (field, entry[field], pinned.get(field)))
        if licence.get("version") != pinned.get("version"):
            error("the licence inventory is of version %s, the baseline pins %s" % (licence.get("version"), pinned.get("version")))
        if licence.get("platform") != PLATFORM:
            error("the licence inventory is of %s, not %s" % (licence.get("platform"), PLATFORM))
        source = licence.get("source", {})
        if published:
            repository, manifests = entry["repository"], entry["manifests"]
            match = REPOSITORY.match(repository) if isinstance(repository, str) else None
            if not match or "." not in match.group("host"):
                error("the repository %r is not a repository with its registry spelled out" % (repository,))
            if (not isinstance(manifests, dict) or set(manifests) != {PLATFORM}
                    or not all(isinstance(d, str) and DIGEST.match(d) and d != NO_DIGEST for d in manifests.values())):
                error("manifests must hold one sha256 digest for exactly %s" % PLATFORM)
            if "image" in pinned:
                name, tag, digest = split_reference(pinned["image"])
                if qualified(name) != repository:
                    error("the lock repository is %s, the baseline pins %s" % (repository, qualified(name)))
                if tag != pinned["version"]:
                    error("the baseline image tag %s is not the baseline version %s" % (tag, pinned["version"]))
                if entry["baseline_index"] != digest:
                    error("the lock says the baseline digest is %s, the baseline pins %s" % (entry["baseline_index"], digest))
                if source.get("image") != pinned["image"]:
                    error("the licence inventory is of %s, the baseline pins %s" % (source.get("image"), pinned["image"]))
            else:
                # Postfix has no upstream image. Owner decision 2: its digest is fixed in the lock only after the
                # licence review passes.
                if entry["baseline_index"] is not None:
                    error("the baseline pins no image, so baseline_index must be null")
                if not review_approved(data):
                    error("a FuzzyPeanut-built image is published, and its digest fixed in the lock, only after the "
                          "licence review passes (owner decision 2)")
        elif "image" in pinned:
            error("the baseline pins a published image, so the entry cannot be test-built")
        if program == "postfix":
            build = entry["build"]
            if not isinstance(build, dict) or set(build) != BUILD_KEYS:
                error("build holds exactly %s" % ", ".join(sorted(BUILD_KEYS)))
                continue
            actual = {"build_file_sha256": sha256(data["inputs"]["oracle_build"]),
                      "package_hashes_sha256": sha256(data["inputs"]["package_hashes"])}
            for field, pin in (("base_image", "base_image"), ("apt_snapshot", "apt_snapshot"),
                               ("build_file", "oracle_build"), ("package_hashes", "package_hashes")):
                if build[field] != pinned[pin]:
                    error("the lock says %s %s, the baseline pins %s" % (field, build[field], pinned[pin]))
            for field in sorted(actual):
                if build[field] != actual[field]:
                    error("the lock says %s %s, the file has %s" % (field, build[field], actual[field]))
                if source.get(field) != actual[field]:
                    error("the licence inventory was taken with %s %s, the file has %s" % (field, source.get(field), actual[field]))
            if source.get("base_image") != pinned["base_image"]:
                error("the licence inventory is of an image built on %s, the baseline pins %s" % (source.get("base_image"), pinned["base_image"]))
            first = [line.split() for line in data["inputs"]["oracle_build"].decode().splitlines() if line.startswith("FROM")]
            if first != [["FROM", pinned["base_image"]]]:
                error("the build file does not start from exactly the base image the baseline pins")
            if build["inputs_sha256"] != build_inputs(build["base_image"], build["build_file_sha256"], build["package_hashes_sha256"]):
                error("inputs_sha256 is not the hash of the base image, the build file and the package hash file")
    return errors


def test_built(lock):
    return [p for p in PROGRAMS if lock["images"][p]["state"] == "test-built"]


def record_errors(data, record):
    """Every way an image record does not belong to this lock."""
    lock = data["lock"]
    if not isinstance(record, dict) or set(record) != RECORD_KEYS or record.get("schema") != 1:
        return ["the image record has a wrong schema or top-level keys"]
    errors = []
    if (record["prd"], record["requirement"]) != ("0093", "E-34") or record["platform"] != PLATFORM:
        errors.append("the image record is not a PRD 0093 E-34 record for %s" % PLATFORM)
    if record["lock_sha256"] != data["lock_sha256"]:
        errors.append("the image record was made with another lock (%s), this lock is %s" % (record["lock_sha256"], data["lock_sha256"]))
    images = record["images"]
    if not isinstance(images, dict) or sorted(images) != sorted(test_built(lock)):
        return errors + ["the image record must hold exactly the test-built entries of the lock: %s" % (", ".join(test_built(lock)) or "none")]
    for program, image in sorted(images.items()):
        if not isinstance(image, dict) or set(image) != RECORD_IMAGE_KEYS:
            errors.append("%s: a record entry holds exactly %s" % (program, ", ".join(sorted(RECORD_IMAGE_KEYS))))
            continue
        match = REPOSITORY.match(image["repository"]) if isinstance(image["repository"], str) else None
        host = match.group("host").split(":")[0] if match else ""
        # A registry inside the test network: a host name of one label, or the loopback address. A name with a dot
        # could be a public registry, and nothing is published before the licence review passes.
        if not match or ("." in host and host != "127.0.0.1"):
            errors.append("%s: the record repository %r is not in a registry inside the test network (a one-label "
                          "host name or 127.0.0.1)" % (program, image["repository"]))
        if not (isinstance(image["digest"], str) and DIGEST.match(image["digest"])) or image["digest"] == NO_DIGEST:
            errors.append("%s: the record digest %r is not a sha256 digest" % (program, image["digest"]))
        if image["inputs_sha256"] != lock["images"][program]["build"]["inputs_sha256"]:
            errors.append("%s: the image was built from other inputs (%s) than the lock pins (%s): another base image, "
                          "build file or package hash file" % (program, image["inputs_sha256"], lock["images"][program]["build"]["inputs_sha256"]))
    return errors


def references(lock, record=None):
    """The one reference each program is deployed by. A test-built entry without a record gets the placeholder."""
    result = {}
    for program in PROGRAMS:
        entry = lock["images"][program]
        if entry["state"] == "published":
            result[program] = "%s@%s" % (entry["repository"], entry["manifests"][PLATFORM])
        elif record is not None:
            result[program] = "%s@%s" % (record["images"][program]["repository"], record["images"][program]["digest"])
        else:
            result[program] = UNRESOLVED.format(program=program)
    return result


def admit(data, found, record=None):
    """Errors for the image references found in a definition. found is a list of (where, reference)."""
    errors = verify(data)
    if errors:
        return ["the lock itself fails: " + e for e in errors]
    if record is not None:
        errors = record_errors(data, record)
        if errors:
            return errors
    lock = data["lock"]
    expected = references(lock, record)
    programs = {reference: program for program, reference in expected.items()}
    repositories = {split_reference(reference)[0] for reference in expected.values()}
    seen = {program: 0 for program in PROGRAMS}
    for where, reference in found:
        if not isinstance(reference, str) or not reference:
            errors.append("%s: no image reference" % where)
            continue
        name, tag, digest = split_reference(reference)
        if digest is None:
            errors.append("%s: %s is referenced by tag or without a digest" % (where, reference))
        elif tag is not None:
            errors.append("%s: %s carries a tag; an engine image is named by repository and digest only" % (where, reference))
        elif reference in programs:
            program = programs[reference]
            seen[program] += 1
            if lock["images"][program]["state"] == "test-built" and record is None:
                errors.append("%s: %s is test-built and this deployment has no image record: the definition holds "
                              "the placeholder, which cannot be deployed" % (where, program))
        elif name in repositories:
            errors.append("%s: the digest of %s is not the one in the lock" % (where, reference))
        else:
            errors.append("%s: the repository of %s is not in the lock" % (where, reference))
    for program in PROGRAMS:
        if seen[program] != 1 and not errors:
            errors.append("the definition deploys %s %d times, not once" % (program, seen[program]))
    return errors


def documents(data, what):
    """The JSON documents of a definition. The definitions are generated as JSON, which is also YAML: documents are
    separated by lines of ---, and a line that starts with # is a comment. Anything that is not JSON is refused,
    because this tool could not say what a YAML reader would make of it."""
    result, lines = [], []
    for line in data.splitlines() + ["---"]:
        if line.strip() == "---":
            body = "\n".join(lines).strip()
            lines = []
            if body:
                try:
                    result.append(parse_json(body))
                except ValueError as failure:
                    raise ValueError("%s: a document is not plain JSON without repeated keys (%s)" % (what, failure))
        elif not line.startswith("#"):
            lines.append(line)
    if not result or not all(isinstance(d, dict) for d in result):
        raise ValueError("%s: no JSON documents" % what)
    return result


def chart_documents(directory):
    """The documents of the chart's one template, between its two gate lines. Another file or another template
    action is refused: the chart has no value that reaches an image."""
    directory = pathlib.Path(directory)
    files = sorted(str(p.relative_to(directory)) for p in directory.rglob("*") if p.is_file())
    expected = ["Chart.yaml", CHART_TEMPLATE, "values.schema.json", "values.yaml"]
    if files != expected:
        raise ValueError("the chart holds %s, not exactly %s" % (files, expected))
    lines = (directory / CHART_TEMPLATE).read_text().splitlines()
    body = [line for line in lines if not line.startswith("#")]
    if len(body) < 3 or body[0] != GATE or body[-1] != GATE_END or any("{{" in line and not VALUE.fullmatch(line) for line in body[1:-1]):
        raise ValueError("the chart template is not one gated block of documents without template actions, apart from "
                         "the addresses the operator gives (a workload's cluster address, the resolver)")
    return documents("\n".join(body[1:-1]), "the chart template")


def compose_images(document):
    services = document.get("services")
    if not isinstance(services, dict) or not services:
        raise ValueError("the Compose definition has no services")
    found = []
    for name, service in sorted(services.items()):
        if not isinstance(service, dict) or "build" in service:
            raise ValueError("the Compose service %s is not an image reference: it is malformed or built on the spot" % name)
        found.append(("Compose service %s" % name, service.get("image")))
    return found


def manifest_images(docs):
    """Every value of a key named image, wherever it is, and every container that has none."""
    found = []

    def walk(value, where):
        if isinstance(value, dict):
            for key, inner in sorted(value.items()):
                if key == "image":
                    found.append((where, inner))
                elif key in ("containers", "initContainers", "ephemeralContainers") and isinstance(inner, list):
                    for container in inner:
                        if not isinstance(container, dict) or "image" not in container:
                            found.append((where + " " + key, None))
                        walk(container, where + " " + key)
                else:
                    walk(inner, where)
        elif isinstance(value, list):
            for inner in value:
                walk(inner, where)
    for doc in docs:
        walk(doc, "%s %s" % (doc.get("kind"), (doc.get("metadata") or {}).get("name")))
    if not found:
        raise ValueError("the manifests hold no image reference")
    return found


def read(path):
    return sys.stdin.read() if path == "-" else pathlib.Path(path).read_text()


def found_images(form, path):
    if form == "--compose-file":
        return compose_images(documents(read(path), "the Compose file")[0])
    if form == "--compose-json":
        return compose_images(parse_json(read(path)))
    if form == "--chart":
        return manifest_images(chart_documents(path))
    if form == "--manifests":
        return manifest_images(documents(read(path), "the rendered manifests"))
    raise ValueError("unknown form %s" % form)


def manifest_digest(answer, platform=PLATFORM):
    """The digest of the processor-type manifest in a registry's image index."""
    wanted = dict(zip(("os", "architecture"), platform.split("/")))
    digests = [m.get("digest") for m in answer.get("manifests", [])
               if {k: (m.get("platform") or {}).get(k) for k in wanted} == wanted]
    return digests[0] if len(digests) == 1 else None


def release_gate(data, artifacts=()):
    """Reasons a release may not carry Engine A, and the engine images that release files name meanwhile.
    artifacts is a list of (name, text)."""
    lock, reasons = data["lock"], ["the lock itself fails: " + e for e in verify(data)]
    if not reasons:
        for program in test_built(lock):
            reasons.append("%s is test-built: a release may be approved only if every entry is published (E-34)" % program)
        if not review_approved(data):
            reasons.append("the licence review is not recorded as approved (E-26): %s" % lock["licence_review"]["record"])
    named = []
    if reasons:
        needles = {"deploy/engine-a", LOCK}
        for program in PROGRAMS:
            entry = lock["images"][program] if isinstance(lock.get("images"), dict) else {}
            needles.update(v for v in (entry.get("repository"), entry.get("baseline_index")) if isinstance(v, str))
            needles.update(v for v in (entry.get("manifests") or {}).values() if isinstance(v, str))
            image = data["baseline"]["references"][program].get("image")
            if image:
                needles.add(split_reference(image)[0] + ":")
                needles.add(split_reference(image)[0] + "@")
        for name, content in artifacts:
            for needle in sorted(needles):
                if needle in content:
                    named.append("%s names %s while the gate is closed" % (name, needle))
    return reasons, named


def main(argv):
    if len(argv) < 3 or argv[1] not in ("verify", "admit", "record", "registry", "release-gate"):
        print("Usage:" + __doc__.split("Usage:")[1].rstrip())
        return 2
    command, root, rest = argv[1], argv[2], argv[3:]
    data = load(root)
    if command == "verify" and not rest:
        errors = verify(data)
        for error in errors:
            print("ERROR " + error)
        if errors:
            print("FAIL %d differences between %s, %s, the build inputs and parity/engine-licences" % (len(errors), LOCK, BASELINE))
            return 1
        for program, reference in references(data["lock"]).items():
            entry = data["lock"]["images"][program]
            print("LOCK %s %s %s %s" % (program, entry["state"], entry["version"], reference))
            if entry.get("baseline_index"):
                print("INDEX %s %s@%s" % (program, entry["repository"], entry["baseline_index"]))
        print("PASS %s agrees with %s, the Postfix build inputs and the licence inventory (PRD 0093 E-34)" % (LOCK, BASELINE))
        return 0
    if command == "admit":
        record = None
        if rest[:1] == ["--image-record"] and len(rest) >= 2:
            record, rest = parse_json(read(rest[1])), rest[2:]
        if len(rest) != 2:
            return main(argv[:1])
        try:
            errors = admit(data, found_images(rest[0], rest[1]), record)
        except ValueError as failure:
            errors = [str(failure)]
        for error in errors:
            print("ERROR " + error)
        if errors:
            print("FAIL the deployment is refused before any workload starts: %d image references are not what %s gives (PRD 0093 E-3)" % (len(errors), LOCK))
            return 1
        print("PASS every image reference is a repository and digest of %s (PRD 0093 E-3)" % LOCK)
        return 0
    if command == "record" and len(rest) == 2:
        errors = verify(data)
        programs = test_built(data["lock"]) if not errors else []
        if len(programs) != 1:
            errors.append("a record is written for exactly one test-built entry, the lock has %d" % len(programs))
        else:
            record = {"schema": 1, "prd": "0093", "requirement": "E-34",
                      "statement": "The image a test run built from the pinned inputs and pushed to a registry inside its test "
                                   "network. Evidence of that run only. It publishes and approves nothing.",
                      "lock_sha256": data["lock_sha256"], "platform": PLATFORM,
                      "images": {programs[0]: {"repository": rest[0], "digest": rest[1],
                                               "inputs_sha256": data["lock"]["images"][programs[0]]["build"]["inputs_sha256"]}}}
            errors = record_errors(data, record)
        for error in errors:
            sys.stderr.write("ERROR %s\n" % error)
        if errors:
            sys.stderr.write("FAIL no image record is written\n")
            return 1
        print(json.dumps(record, indent=1))
        return 0
    if command == "registry" and len(rest) == 1 and rest[0] in PROGRAMS:
        entry = data["lock"]["images"][rest[0]]
        digest = manifest_digest(parse_json(sys.stdin.read()))
        if entry["state"] != "published" or digest != entry["manifests"][PLATFORM]:
            print("FAIL %s: the registry gives %s for %s under the baseline digest, the lock says %s"
                  % (rest[0], digest, PLATFORM, (entry.get("manifests") or {}).get(PLATFORM)))
            return 1
        print("PASS %s: the %s manifest under the baseline digest is the one in the lock" % (rest[0], PLATFORM))
        return 0
    if command == "release-gate":
        reasons, named = release_gate(data, [(path, pathlib.Path(root, path).read_text()) for path in rest])
        for reason in reasons:
            print("CLOSED " + reason)
        for name in named:
            print("ERROR " + name)
        if named:
            print("FAIL %d engine image references in release files while the gate is closed (PRD 0093 E-26)" % len(named))
            return 1
        if reasons:
            print("GATE closed: no release may carry Engine A (PRD 0093 E-26, E-34). %d release files name no engine image." % len(rest))
            return 3
        print("GATE open: every entry is published and the licence review is approved")
        return 0
    return main(argv[:1])


if __name__ == "__main__":
    sys.exit(main(sys.argv))
