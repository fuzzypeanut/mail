"""PRD 0093 E-3 and E-34, and the image part of E-26: the Engine A image lock and its admission check.

parity/engine-images.json is the only source of Engine A image references. This tool

  verify        compares the lock with parity/baseline.json, with the Postfix build inputs and with the licence
                inventory in parity/engine-licences. Any difference fails.
  admit         reads the image references of a definition that is about to be deployed (a Compose file, the output of
                "docker compose config --format json", a chart directory or the output of "helm template") and fails
                unless each one is exactly a reference the lock gives: repository and digest, never a tag. An entry
                the lock marks test-built has no digest. It is admitted only with the image record of the run that
                built it, and the record must name the lock and the build inputs it was built from.
  record        prints the image record of a run for the test-built entries: for each, the repository inside the test
                network and the digest the run built and pushed there, tied to this lock and its build inputs.
  agent-inputs  prints the hashes of the agent's build inputs as the files are now, and fails when the lock records
                others. With --write it records them in the lock instead.
  registry      compares the processor-type manifest in a registry's answer for the baseline digest with the lock.
  release-gate  reports the gate closed while any entry is test-built or the licence review is not recorded and
                approved, and fails when a file that goes into a release, an installation document or a release
                artifact names an engine image while the gate is closed. The files of RELEASE_FILES are always read;
                every PATH given besides is a file or a directory of release artifacts. Exit 0: open. Exit 3: closed,
                and nothing names an engine image. Exit 1: closed, and something does.
  sources       fails when any file of the repository but the lock names an image of an engine program otherwise than
                by a reference the lock gives, apart from the closed list of refusal cases below (E-34).

Besides the three programs the lock holds one more image, agent: FuzzyPeanut's own small program that is installed
beside each program (PRD 0093, order step 8, 8c). It is not a workload. It is admitted only as the install step of a
definition (the Compose service agent, the init container of a pod), and a program image is refused there.

Nothing here pulls, builds, pushes or starts anything. Standard library only.

Usage: python -I -B images.py verify ROOT
       python -I -B images.py admit ROOT [--image-record FILE] (--compose-file FILE | --compose-json FILE |
                                                                 --chart DIR | --manifests FILE)
       python -I -B images.py record ROOT NAME=REPOSITORY@DIGEST ...   (one for each test-built entry: postfix, agent)
       python -I -B images.py agent-inputs ROOT [--write]
       python -I -B images.py registry ROOT PROGRAM < answer of "docker manifest inspect"
       python -I -B images.py release-gate ROOT [PATH ...]
       python -I -B images.py sources ROOT
FILE may be - for standard input.
"""
import hashlib
import io, lzma, tarfile, zlib, json
import json
import pathlib
import re
import sys

LOCK = "parity/engine-images.json"
BASELINE = "parity/baseline.json"
REVIEW = "prds/0093-engine-a-licence-review.md"
PROGRAMS = ("postfix", "dovecot", "rspamd")
# The fourth image of the lock. Not a workload: FuzzyPeanut's own agent, one static binary built from this repository
# by one stage of one build file, from exactly these sources. Another source, stage or build file needs a change here.
AGENT = "agent"
IMAGES = PROGRAMS + (AGENT,)
AGENT_BUILD_FILE = "Dockerfile"
AGENT_TARGET = "engine-a-agent"
AGENT_STAGE = "FROM scratch AS " + AGENT_TARGET
AGENT_BINARY = "fp-mail-engine-agent"
AGENT_SOURCES = ("Cargo.toml", "Cargo.lock", "Dockerfile", "src/bin/fp-mail-engine-agent.rs", "src/engine/a/agent/main.rs", "src/engine/a/agent/copy.rs", "src/engine/a/agent/queue.rs", "src/engine/a/wire.rs")
AGENT_KEYS = {"state", "first_party", "build"}
AGENT_BUILD_KEYS = {"build_file", "target", "sources", "inputs_sha256"}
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
# E-26: what goes into a release or tells an operator how to install, in this repository. release-gate always reads
# these; the release itself adds what it produced (tools/release.sh). A file that is missing fails the gate.
RELEASE_FILES = ("README.md", "CONTRIBUTING.md", "SECURITY.md", "LICENSE", "NOTICE", "THIRD_PARTY_LICENSES.md", "compat/README.md",
                 "package.py", "Dockerfile", "Web.Dockerfile", "tools/release.sh", "tools/release.py", ".github/workflows/release.yml",
                 "mail.openapi.json", "mail-scheduling.openapi.json", "mail-submission.openapi.json", "fp.mail.receiver-1.0.0.openapi.json",
                 "contact-suggestions.openapi.json", "files-resources.openapi.json", "office-resources.openapi.json")
# The one document that names the engine images besides the generated definitions. While the gate is closed it must
# say this, in these words, so that it cannot be read as an installation instruction.
ENGINE_DOCUMENT = "deploy/engine-a/README.md"
NOT_AN_INSTRUCTION = "This directory is not an installation instruction and is part of no release."
# E-34, the lock as the only source: directories at the top of the repository that hold build output and no source.
NOT_SOURCE = (".git", "target", "node_modules", "dist")
REFERENCE_TEXT = re.compile(r"[A-Za-z0-9._/:@-]+")
# The closed list of places that name an image of an engine program otherwise than the lock does, each on purpose:
# the references that the checks must refuse, in the tests that show the refusal, and one image that is no engine.
# Anything else is an error, and so is an entry here that its file no longer holds. A reference that ends in @ or :
# is completed by the test with a digest or a tag made there. The list is a file of its own, which is not searched.
LISTED = "tools/engine/refusal-cases.json"
OTHER_REFERENCES = {path: (entry["reason"], set(entry["references"]))
                    for path, entry in json.loads(pathlib.Path(__file__).with_name("refusal-cases.json").read_text()).items()}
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
        "agent_sources": {path: (root / path).read_bytes() if (root / path).is_file() else None for path in AGENT_SOURCES},
        "licences": {p: parse_json((root / "parity/engine-licences" / (p + ".json")).read_text()) for p in PROGRAMS},
        "review": (root / REVIEW).read_text(),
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


def agent_sources(data):
    """The SHA-256 of each source file of the agent as it is now. None for a file that is missing."""
    return {path: (sha256(content) if content is not None else None) for path, content in data["agent_sources"].items()}


def agent_inputs(sources):
    """One hash over what decides what the agent image holds: the build file, its stage and the source hashes."""
    return sha256(json.dumps({"build_file": AGENT_BUILD_FILE, "target": AGENT_TARGET, "sources": sources}, sort_keys=True).encode())


def agent_errors(data):
    """Every way the agent entry differs from the closed shape above and from the files."""
    entry = data["lock"]["images"][AGENT]
    if not isinstance(entry, dict) or set(entry) != AGENT_KEYS:
        return ["agent: the entry holds exactly %s" % ", ".join(sorted(AGENT_KEYS))]
    errors = []
    if entry["state"] != "test-built":
        errors.append("agent: the state must be test-built: this check knows no published agent image, and none is "
                      "published while the gate is closed")
    if entry["first_party"] is not True:
        errors.append("agent: first_party must be true: the agent is this repository's own program")
    build = entry["build"]
    if not isinstance(build, dict) or set(build) != AGENT_BUILD_KEYS:
        return errors + ["agent: build holds exactly %s" % ", ".join(sorted(AGENT_BUILD_KEYS))]
    if build["build_file"] != AGENT_BUILD_FILE or build["target"] != AGENT_TARGET:
        errors.append("agent: the image is built by the stage %s of %s and by nothing else" % (AGENT_TARGET, AGENT_BUILD_FILE))
    sources, actual = build["sources"], agent_sources(data)
    if not isinstance(sources, dict) or list(sources) != list(AGENT_SOURCES):
        return errors + ["agent: sources must be exactly %s, in this order" % ", ".join(AGENT_SOURCES)]
    for path in AGENT_SOURCES:
        if actual[path] is None:
            errors.append("agent: the source file %s is missing" % path)
        elif sources[path] != actual[path]:
            errors.append("agent: the lock says %s has sha256 %s, the file has %s (images.py agent-inputs ROOT --write "
                          "records the files as they are)" % (path, sources[path], actual[path]))
    if build["inputs_sha256"] != agent_inputs(sources):
        errors.append("agent: inputs_sha256 is not the hash of the build file, its stage and the source hashes")
    stages = [line.strip() for line in (data["agent_sources"][AGENT_BUILD_FILE] or b"").decode().splitlines()
              if re.match(r"FROM\s", line) and re.search(r"\sAS\s+%s\s*\Z" % re.escape(AGENT_TARGET), line, re.I)]
    if stages != [AGENT_STAGE]:
        errors.append("agent: %s must hold the stage %s exactly once, as \"%s\": the image is the agent's binary and "
                      "nothing else" % (AGENT_BUILD_FILE, AGENT_TARGET, AGENT_STAGE))
    return errors


def review_approved(data):
    """The licence gate is open only when the lock says so and cites the approval, and the review record holds that
    approval in the same words and no longer says that nothing is approved. Neither file alone opens it: not the
    lock without the record, not a record that is empty, replaced or still says that nothing is approved."""
    review = data["lock"].get("licence_review")
    return (isinstance(review, dict) and review.get("record") == REVIEW and review.get("approved") is True
            and text(review.get("approval")) and review["approval"] in data["review"] and NOT_APPROVED not in data["review"])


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
    if (not isinstance(review, dict) or set(review) != REVIEW_KEYS or review["record"] != REVIEW
            or not isinstance(review["approved"], bool) or not (review["approval"] is None or text(review["approval"]))
            or review["approved"] != (review["approval"] is not None)):
        errors.append("%s: licence_review must hold the record (%s), approved (true or false) and the approval it cites, "
                      "which is null while approved is false" % (LOCK, REVIEW))
    elif review["approved"] and NOT_APPROVED in data["review"]:
        errors.append("%s says the licence review is approved, but %s says: %s" % (LOCK, review["record"], NOT_APPROVED))
    elif review["approved"] and review["approval"] not in data["review"]:
        errors.append("%s says the licence review is approved, but %s does not hold the approval it cites" % (LOCK, review["record"]))
    images = lock["images"]
    if not isinstance(images, dict) or set(images) != set(IMAGES):
        return errors + ["%s: the images must be exactly %s" % (LOCK, ", ".join(IMAGES))]
    errors += agent_errors(data)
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
    return [p for p in IMAGES if lock["images"][p]["state"] == "test-built"]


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
                          "build file, package hash file or source file" % (program, image["inputs_sha256"], lock["images"][program]["build"]["inputs_sha256"]))
    recorded = [(image.get("repository"), image.get("digest")) for image in images.values() if isinstance(image, dict)]
    if not errors and len(set(recorded)) != len(recorded):
        errors.append("the image record gives the same image for two entries: the agent image is not a program image")
    return errors


def references(lock, record=None):
    """The one reference each program, and the agent, is deployed by. A test-built entry without a record gets the
    placeholder."""
    result = {}
    for program in IMAGES:
        entry = lock["images"][program]
        if entry["state"] == "published":
            result[program] = "%s@%s" % (entry["repository"], entry["manifests"][PLATFORM])
        elif record is not None:
            result[program] = "%s@%s" % (record["images"][program]["repository"], record["images"][program]["digest"])
        else:
            result[program] = UNRESOLVED.format(program=program)
    return result


def admit(data, found, record=None, agents=1):
    """Errors for the image references found in a definition. found is a list of (where, reference, role): the role
    is agent for the install step (the Compose service agent, an init container) and program for every other place.
    agents is how often the definition must hold the install step: once on Compose, once for each pod in the chart."""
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
    seen = {program: 0 for program in IMAGES}
    for where, reference, role in found:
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
            if program == AGENT and role != AGENT:
                errors.append("%s: the agent image is not a program image: it is admitted only as the install step (the "
                              "Compose service %s, the init container of a pod)" % (where, AGENT))
                continue
            if program != AGENT and role == AGENT:
                errors.append("%s: %s is the image of %s, not the agent image: the install step runs only the agent "
                              "image of the lock" % (where, reference, program))
                continue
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
    if seen[AGENT] != agents and not errors:
        errors.append("the definition holds the agent's install step with the agent image %d times, not %d" % (seen[AGENT], agents))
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
        found.append(("Compose service %s" % name, service.get("image"), AGENT if name == AGENT else "program"))
    return found


def manifest_images(docs):
    """Every value of a key named image, wherever it is, and every container that has none. The image of an init
    container has the role of the agent's install step; every other place is a program's."""
    found = []

    def walk(value, where, role="program"):
        if isinstance(value, dict):
            for key, inner in sorted(value.items()):
                if key == "image":
                    found.append((where, inner, role))
                elif key in ("containers", "initContainers", "ephemeralContainers") and isinstance(inner, list):
                    for container in inner:
                        if not isinstance(container, dict) or "image" not in container:
                            found.append((where + " " + key, None, "program"))
                        walk(container, where + " " + key, AGENT if key == "initContainers" else "program")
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
            # Any reference to an image of an engine program, whatever its form: the bare repository, a mirror, a tag.
            for reference in sorted({reference for _, reference, _, _ in source_references(data, content)}):
                if not any(needle in reference for needle in needles):
                    named.append("%s names %s while the gate is closed" % (name, reference))
            # The agent image is built by one stage of the repository's own build file, which is a release file. That
            # file may declare the stage and nothing more: no other stage may take from it, it may not be the last
            # stage (the one a build without a target makes), and the last stage may not hold the agent's binary. Any
            # other release file that names the stage would build or push it.
            lines = content.splitlines()
            if name == AGENT_BUILD_FILE:
                last = max([i for i, line in enumerate(lines) if re.match(r"FROM\s", line)], default=0)
                if any(AGENT_TARGET in line for line in lines if line.strip() != AGENT_STAGE):
                    named.append("%s names the stage %s outside its one declaration while the gate is closed" % (name, AGENT_TARGET))
                if lines and (lines[last].strip() == AGENT_STAGE or any(AGENT_BINARY in line for line in lines[last:])):
                    named.append("%s: the stage a release builds is, or holds, the agent (%s) while the gate is closed" % (name, AGENT_BINARY))
            elif AGENT_TARGET in content:
                named.append("%s names %s while the gate is closed" % (name, AGENT_TARGET))
    return reasons, named


def unpacked(name, data):
    """The files of an archive (tar, also compressed with gzip, bzip2 or xz), as (name, text), and one entry with the
    names of everything in it. None: the bytes are no such archive, or it could not be read to its end."""
    found, names = [], []
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as archive:
            for member in archive:
                names.append(member.name + (" -> " + member.linkname if member.linkname else ""))
                if member.isfile():
                    found.append(("%s:%s" % (name, member.name), archive.extractfile(member).read().decode("utf-8", "replace")))
    except (tarfile.TarError, EOFError, OSError, ValueError, zlib.error, lzma.LZMAError):
        return None
    return found + [(name + ": the names in it", "\n".join(names))]


def without_event(content):
    """A build record (SLSA provenance) without the event that started the build. On GitHub, buildx copies the whole event
    into the record: the messages of the pushed commits, or the text of the pull request. That describes the run, not
    the image, and may name anything. Only this one member is taken out. The rest of the record is still read: the
    build steps, their arguments and the images it was built from. The build file in the record is base64, so its text is
    not seen there; the check of the repository's Dockerfile and the build steps cover it. Any other document, one with another form and one
    that gives a key twice are returned as they are."""
    try:
        document = parse_json(content)
        if document["_type"] != "https://in-toto.io/Statement/v1" or document["predicateType"] != "https://slsa.dev/provenance/v1":
            return content
        del document["predicate"]["buildDefinition"]["internalParameters"]["github_event_payload"]
    except (ValueError, KeyError, TypeError, IndexError, RecursionError):
        return content
    return json.dumps(document, ensure_ascii=False, indent=1)


def layout_contents(name, layout):
    """What an OCI image layout holds, as (name, text), and what of it could not be read. Every blob is read: one that
    is an archive by the files in it (the layers, whatever their compression among gzip, bzip2, xz and none), any
    other as it is (the index, the manifests, the configurations, the attestations), but for the event in a build
    record (without_event). A blob that does not have the digest it is named
    by, and a layer that a manifest names and that is not there or could not be unpacked (zstd, for one, which this
    cannot read), is reported as not read: the gate then fails, it does not pass what it could not see. Not read: an
    archive or a compressed file inside a layer."""
    found, missing, layers, opened = [], [], set(), set()
    blobs = sorted(p for p in (layout / "blobs").rglob("*") if p.is_file()) if (layout / "blobs").is_dir() else []
    for extra in ("index.json", "oci-layout"):
        if (layout / extra).is_file():
            found.append(("%s/%s" % (name, extra), (layout / extra).read_bytes().decode("utf-8", "replace")))
    if not blobs:
        missing.append("%s holds no blob to be read" % name)
    for blob in blobs:
        label, data = "%s@%s" % (name, blob.name[:12]), blob.read_bytes()
        if blob.parent.name not in ("sha256", "sha512") or hashlib.new(blob.parent.name, data).hexdigest() != blob.name:
            missing.append("%s does not have the digest it is named by" % label)
            continue
        inside = unpacked(label, data)
        if inside is not None:
            opened.add("%s:%s" % (blob.parent.name, blob.name))
            found.extend(inside)
            continue
        text = data.decode("utf-8", "replace")
        found.append((label, without_event(text)))
        try:
            document = json.loads(text)
        except ValueError:
            continue
        if isinstance(document, dict) and isinstance(document.get("layers"), list):
            # The layers of an image are archives. What an attestation manifest calls a layer is a document (an SBOM,
            # a provenance statement), which was read as it is; anything else whose type is not known to be a
            # document must be an archive that was unpacked.
            layers.update(layer.get("digest") for layer in document["layers"] if isinstance(layer, dict)
                          and not str(layer.get("mediaType", "")).endswith(("json", "in-toto")))
    for layer in sorted(str(layer) for layer in layers - opened):
        missing.append("%s: the layer %s is not there or could not be unpacked, so what it holds was not read" % (name, layer))
    return found, missing


def artifacts(root, paths=()):
    """What release-gate reads, as (name, text): the files of RELEASE_FILES under root, then every path given, a
    directory with every file below it. A file is read as bytes, so that a file that is not text is searched too;
    a file that is an archive is read by the files in it, and a directory that is an OCI image layout by what the
    image holds, its layers unpacked (layout_contents).
    The second value is what could not be read: a release file that is missing fails the gate."""
    found, missing = [], []

    def add(name, path):
        if path.is_dir() and (path / "oci-layout").is_file():
            # An image, as the release assembles it before it is copied anywhere: read by what it holds, not as files.
            inside, unread = layout_contents(name.rstrip("/"), path)
            found.extend(inside)
            missing.extend(unread)
        elif path.is_dir():
            for inner in sorted(p for p in path.rglob("*") if p.is_file()):
                add("%s/%s" % (name.rstrip("/"), inner.relative_to(path)), inner)
        elif path.is_file():
            data = path.read_bytes()
            inside = unpacked(name, data)
            found.extend(inside if inside is not None else [(name, data.decode("utf-8", "replace"))])
        else:
            missing.append("%s is not there to be read" % name)
    for name in RELEASE_FILES:
        add(name, pathlib.Path(root, name))
    for name in paths:
        add(name, pathlib.Path(root, name))
    return found, missing


def engine_document_errors(root):
    """While the gate is closed the one document that names the engine images says that it is no installation
    instruction and part of no release."""
    path = pathlib.Path(root, ENGINE_DOCUMENT)
    if not path.is_file() or NOT_AN_INSTRUCTION not in path.read_text():
        return ["%s does not say \"%s\" while the gate is closed" % (ENGINE_DOCUMENT, NOT_AN_INSTRUCTION)]
    return []


def lock_references(data):
    """What a file other than the lock may name an image of an engine program by: the reference it is deployed by,
    the reference the baseline pins for the same entry (verify holds the two together), and the Postfix base image.
    The second value is the repositories, without the registry, and the third the digests, by which a reference to
    one of these images is recognised. The fourth is the references a deployment definition may hold."""
    lock, allowed, names, digests, deployed = data["lock"], set(), set(), set(), set()
    for program in PROGRAMS:
        entry = lock["images"][program]
        if entry["state"] == "published":
            deployed.add("%s@%s" % (entry["repository"], entry["manifests"][PLATFORM]))
            names.add(entry["repository"].split("/", 1)[1])
            digests.update([entry["manifests"][PLATFORM], entry["baseline_index"]])
        image = data["baseline"]["references"][program].get("image")
        if image:
            allowed.add(image)
            names.add(qualified(split_reference(image)[0]).split("/", 1)[1])
            digests.add(split_reference(image)[2])
        if "build" in entry:
            allowed.add(entry["build"]["base_image"])
            digests.add(split_reference(entry["build"]["base_image"])[2])
    return allowed | deployed, names, {d for d in digests if d}, deployed


def source_references(data, content):
    """The image references of engine programs in a text, each as (line, text, whether the lock gives it, whether
    it is one a deployment definition may hold). A piece
    of text is one when its repository is, or ends in, a repository of the lock, or when it holds a digest of the
    lock beside anything else. An address with a scheme is a link, not an image; a digest alone names no image."""
    allowed, names, digests, deployed = lock_references(data)
    found = []
    if not any(name in content for name in names) and not any(d.split(":")[1] in content for d in digests):
        return found
    for number, line in enumerate(content.splitlines(), 1):
        for match in REFERENCE_TEXT.finditer(line):
            reference = match.group().rstrip(".,;")
            if "://" in reference or re.fullmatch(r"(sha256:)?[0-9a-f]{64}", reference):
                continue
            repository = split_reference(reference)[0]
            if (any(repository == name or repository.endswith("/" + name) for name in names)
                    or any(d.split(":")[1] in reference for d in digests)):
                found.append((number, reference, reference in allowed, reference in deployed))
    return found


def source_errors(root, data):
    """E-34: every place outside the lock that names an image of an engine program, and the errors among them."""
    root, errors, counted, used = pathlib.Path(root), [], 0, {path: set() for path in OTHER_REFERENCES}

    def files(directory):
        for path in sorted(directory.iterdir()):
            if path.is_symlink() or (directory == root and path.name in NOT_SOURCE):
                continue
            if path.is_dir():
                yield from files(path)
            elif path.is_file():
                yield path
    for path in files(root):
        name = str(path.relative_to(root))
        if name in (LOCK, LISTED):
            continue
        for number, reference, given, deployed in source_references(data, path.read_bytes().decode("utf-8", "replace")):
            counted += 1
            if name.startswith("deploy/") and not deployed:
                # A definition holds only the reference an image is deployed by, never the tagged one of the baseline.
                errors.append("%s:%d names %s, which is not a reference %s deploys an image by" % (name, number, reference, LOCK))
                continue
            if given:
                continue
            if reference in OTHER_REFERENCES.get(name, ("", ()))[1]:
                used[name].add(reference)
            else:
                errors.append("%s:%d names %s, which is not a reference %s gives" % (name, number, reference, LOCK))
    for name, (_, listed) in sorted(OTHER_REFERENCES.items()):
        for reference in sorted(listed - used[name]):
            errors.append("%s no longer holds %s: take it off %s" % (name, reference, LISTED))
    return errors, counted


def main(argv):
    if len(argv) < 3 or argv[1] not in ("verify", "admit", "record", "agent-inputs", "registry", "release-gate", "sources"):
        print("Usage:" + __doc__.split("Usage:")[1].rstrip())
        return 2
    command, root, rest = argv[1], argv[2], argv[3:]
    data = load(root)
    if command == "agent-inputs" and rest in ([], ["--write"]):
        lock, sources = data["lock"], agent_sources(data)
        build = ((lock.get("images") or {}).get(AGENT) or {}).get("build") if isinstance(lock, dict) else None
        missing = [path for path in AGENT_SOURCES if sources[path] is None]
        if missing or not isinstance(build, dict):
            print("FAIL %s" % ("the source files %s are missing" % ", ".join(missing) if missing else "%s has no agent entry with a build" % LOCK))
            return 1
        inputs = agent_inputs(sources)
        for path in AGENT_SOURCES:
            print("SOURCE %s %s" % (path, sources[path]))
        print("INPUTS %s" % inputs)
        if (build.get("sources"), build.get("inputs_sha256")) == (sources, inputs):
            print("PASS %s records these hashes" % LOCK)
            return 0
        if not rest:
            print("FAIL %s records other hashes (inputs_sha256 %s); agent-inputs ROOT --write records these" % (LOCK, build.get("inputs_sha256")))
            return 1
        path = pathlib.Path(root, LOCK)
        if json.dumps(lock, indent=1) + "\n" != path.read_text():
            print("FAIL %s is not written as json.dumps(indent=1) writes it, so it is not rewritten" % LOCK)
            return 1
        build["sources"], build["inputs_sha256"] = sources, inputs
        path.write_text(json.dumps(lock, indent=1) + "\n")
        print("WROTE %s: an image record made with the lock as it was no longer belongs to it" % LOCK)
        return 0
    if command == "verify" and not rest:
        errors = verify(data)
        for error in errors:
            print("ERROR " + error)
        if errors:
            print("FAIL %d differences between %s, %s, the build inputs and parity/engine-licences" % (len(errors), LOCK, BASELINE))
            return 1
        for program, reference in references(data["lock"]).items():
            entry = data["lock"]["images"][program]
            print("LOCK %s %s %s %s" % (program, entry["state"], entry.get("version", "first-party"), reference))
            if entry.get("baseline_index"):
                print("INDEX %s %s@%s" % (program, entry["repository"], entry["baseline_index"]))
        print("PASS %s agrees with %s, the Postfix build inputs, the agent's source files and the licence inventory (PRD 0093 E-34)" % (LOCK, BASELINE))
        return 0
    if command == "admit":
        record = None
        if rest[:1] == ["--image-record"] and len(rest) >= 2:
            record, rest = parse_json(read(rest[1])), rest[2:]
        if len(rest) != 2:
            return main(argv[:1])
        try:
            errors = admit(data, found_images(rest[0], rest[1]), record, 1 if rest[0].startswith("--compose") else len(PROGRAMS))
        except ValueError as failure:
            errors = [str(failure)]
        for error in errors:
            print("ERROR " + error)
        if errors:
            print("FAIL the deployment is refused before any workload starts: %d image references are not what %s gives (PRD 0093 E-3)" % (len(errors), LOCK))
            return 1
        print("PASS every image reference is a repository and digest of %s (PRD 0093 E-3)" % LOCK)
        return 0
    if command == "record" and rest:
        errors = verify(data)
        given, record = {}, None
        for argument in rest:
            name, _, reference = argument.partition("=")
            repository, _, digest = reference.partition("@")
            if name in given or not reference:
                errors.append("%r is not NAME=REPOSITORY@DIGEST, or the name is given twice" % argument)
            given[name] = (repository, digest)
        if not errors and sorted(given) != sorted(test_built(data["lock"])):
            errors.append("a record is written for exactly the test-built entries of the lock, each as NAME=REPOSITORY@DIGEST: %s"
                          % ", ".join(test_built(data["lock"])))
        if not errors:
            record = {"schema": 1, "prd": "0093", "requirement": "E-34",
                      "statement": "The images a test run built from the pinned inputs and pushed to a registry inside its test "
                                   "network. Evidence of that run only. It publishes and approves nothing.",
                      "lock_sha256": data["lock_sha256"], "platform": PLATFORM,
                      "images": {name: {"repository": given[name][0], "digest": given[name][1],
                                        "inputs_sha256": data["lock"]["images"][name]["build"]["inputs_sha256"]}
                                 for name in test_built(data["lock"])}}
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
    if command == "sources" and not rest:
        errors = ["the lock itself fails: " + e for e in verify(data)]
        counted = 0
        if not errors:
            errors, counted = source_errors(root, data)
        for error in errors:
            print("ERROR " + error)
        if errors:
            print("FAIL %d image references of engine programs outside %s that it does not give (PRD 0093 E-34)" % (len(errors), LOCK))
            return 1
        for name, (reason, listed) in sorted(OTHER_REFERENCES.items()):
            print("LISTED %s: %d, %s" % (name, len(listed), reason))
        print("PASS %s is the only source of engine image references: the %d places outside it that name an image of an "
              "engine program hold a reference it gives, or one of the listed refusal cases (PRD 0093 E-34)" % (LOCK, counted))
        return 0
    if command == "release-gate":
        files, missing = artifacts(root, rest)
        reasons, named = release_gate(data, files)
        if reasons:
            named = missing + engine_document_errors(root) + named
        for reason in reasons:
            print("CLOSED " + reason)
        for name in named:
            print("ERROR " + name)
        if named:
            print("FAIL %d engine image references in release files, installation documents or release artifacts while "
                  "the gate is closed (PRD 0093 E-26)" % len(named))
            return 1
        if reasons:
            print("GATE closed: no release may carry Engine A (PRD 0093 E-26, E-34). %d release files, documents and "
                  "artifacts name no engine image." % len(files))
            return 3
        print("GATE open: every entry is published and the licence review is approved")
        return 0
    return main(argv[:1])


if __name__ == "__main__":
    sys.exit(main(sys.argv))
