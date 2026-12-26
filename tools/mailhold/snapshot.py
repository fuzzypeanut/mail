"""PRD 0094 H-2: the audited Mailhold snapshot, and the checks that an import of it must pass.

Nothing of Mailhold is in this repository. parity/mailhold-snapshot.json records the SHA-256 of each file of the
snapshot that was audited on 2026-12-25, so that an import can be compared with it file by file. This program:

  snapshot.py manifest DIRECTORY     print the path and SHA-256 of every file of a Mailhold tree, and their digest
  snapshot.py compare DIRECTORY      compare a Mailhold tree outside this repository with the record
  snapshot.py check REPOSITORY [--commits FILE]
        the record is consistent and is the one PRD 0094 names; and, once engine-b/quarantine/ exists, it holds the
        audited files and nothing else apart from the differences the record lists, the import gates of PRD 0094
        ("Before any source import") are recorded as met, every commit that touches it carries the sign-off of a
        person, and nothing outside engine-b/ refers to it.

It reads files and writes nothing. It approves nothing: a recorded gate is a statement that a reviewer checks.
"""
import hashlib
import json
from pathlib import Path
import sys

RECORD = "parity/mailhold-snapshot.json"
PRD = "prds/Todo/0094-mail-engine-b-from-mailhold.md"
QUARANTINE = "engine-b/quarantine"
# Not part of the audited snapshot: screenshots, build output and the data of trial runs.
OUTSIDE = ("shots", "target", "testrun")
GATES = ("ownerSignOff", "licenceGrant", "platformGate")
# Files outside engine-b/ that may name it: this check, its tests and its record. Documents (*.md) may always.
MAY_NAME = {"tools/mailhold/snapshot.py", "tools/mailhold/test_snapshot.py", "tests/mailhold.sh", RECORD}
SKIPPED = {".git", "target", "node_modules"}


def files_of(root: Path) -> dict[str, str]:
    found = {}
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root).as_posix()
        if path.is_symlink():
            raise SystemExit(f"FAIL {relative} is a symbolic link; a snapshot holds regular files only")
        if path.is_file() and relative.split("/")[0] not in OUTSIDE:
            found[relative] = hashlib.sha256(path.read_bytes()).hexdigest()
    return found


def order(path: str):
    """The order in which the audit listed the files: that of sort(1) in the en_US.UTF-8 locale, which compares the
    letters and digits first, without their case, and everything else only between names that are otherwise equal.
    For the names of the snapshot that is this key; the record's digest shows that it is."""
    return ("".join(c for c in path.lower() if c.isalnum()), path)


def digest(files: dict[str, str]) -> str:
    """The SHA-256 of the lines "<hash>  ./<path>", as sha256sum prints them, in the audit's order of the paths."""
    lines = "".join(f"{files[path]}  ./{path}\n" for path in sorted(files, key=order))
    return hashlib.sha256(lines.encode()).hexdigest()


def under(path: str, prefixes) -> bool:
    return any(path == prefix or (prefix.endswith("/") and path.startswith(prefix)) for prefix in prefixes)


def record_errors(record: dict, prd: str) -> list[str]:
    errors = []
    files = record.get("files")
    if not isinstance(files, dict) or not files or not all(
            isinstance(path, str) and isinstance(value, str) and len(value) == 64 and set(value) <= set("0123456789abcdef")
            for path, value in files.items()):
        return ["the record has no list of files with a SHA-256 each"]
    if any(path.startswith(("/", "./")) or ".." in path.split("/") or path.split("/")[0] in OUTSIDE for path in files):
        errors.append("the record names a path outside the snapshot")
    if digest(files) != record.get("digest"):
        errors.append(f"the record's digest is not the digest of its files ({digest(files)})")
    if not isinstance(record.get("digest"), str) or record["digest"] not in prd:
        errors.append(f"{PRD} does not name the record's digest")
    imported = record.get("import")
    if not isinstance(imported, dict) or set(imported) != {"removed", "changed", "added", *GATES}:
        return errors + [f"the record's import section needs exactly: removed, changed, added, {', '.join(GATES)}"]
    for key in ("removed", "changed", "added"):
        entries = imported[key]
        if not isinstance(entries, dict) or not all(isinstance(path, str) and isinstance(why, str) and why.strip() for path, why in entries.items()):
            errors.append(f"import.{key} is not a map from a path to its reason")
        elif key != "added" and not all(any(under(path, [entry]) for path in files) for entry in entries):
            errors.append(f"import.{key} names a path the snapshot does not hold")
    for gate in GATES:
        value = imported[gate]
        if value is not None and not (isinstance(value, dict) and set(value) == {"date", "evidence"}
                                      and all(isinstance(value[key], str) and value[key].strip() for key in value)):
            errors.append(f"import.{gate} is neither null nor a date with its evidence")
    return errors


def quarantine_errors(record: dict, tree: dict[str, str]) -> list[str]:
    """What an imported tree may differ in: the paths the record lists, each with its reason. Nothing else."""
    files, imported = record["files"], record["import"]
    errors = [f"import gate not recorded as met: {gate} (PRD 0094, 'Before any source import')" for gate in GATES if imported[gate] is None]
    for path, expected in sorted(files.items()):
        if under(path, imported["removed"]):
            if path in tree:
                errors.append(f"{path} is listed as removed and is there")
        elif path not in tree:
            errors.append(f"{path} of the audited snapshot is missing")
        elif tree[path] != expected and not under(path, imported["changed"]):
            errors.append(f"{path} is not the audited file")
    for path in sorted(set(tree) - set(files)):
        if not under(path, imported["added"]):
            errors.append(f"{path} is not in the audited snapshot")
    return errors


def commit_errors(lines: list[str], agents: list[str]) -> list[str]:
    """Each line: commit, author, and the Signed-off-by values, separated by tabs. An agent's sign-off does not count."""
    errors = []
    agent = lambda who: any(marker.lower() in who.lower() for marker in agents)
    for line in lines:
        if not line.strip():
            continue
        fields = line.rstrip("\n").split("\t")
        commit, author, signers = fields[0], fields[1] if len(fields) > 1 else "", [s for s in fields[2:] if s.strip()]
        if agent(author):
            errors.append(f"commit {commit[:12]} touches {QUARANTINE} and was made by an agent ({author})")
        if not any(not agent(signer) for signer in signers):
            errors.append(f"commit {commit[:12]} touches {QUARANTINE} without a person's sign-off")
    return errors


def reference_errors(root: Path) -> list[str]:
    errors = []
    stack = [root]
    while stack:
        for path in sorted(stack.pop().iterdir()):
            relative = path.relative_to(root).as_posix()
            if path.is_symlink() or path.name in SKIPPED or relative == "engine-b":
                continue
            if path.is_dir():
                stack.append(path)
            elif path.suffix != ".md" and relative not in MAY_NAME:
                try:
                    text = path.read_bytes()
                except OSError:
                    continue
                if b"engine-b/" in text or b"engine-b\"" in text or b"engine-b'" in text:
                    errors.append(f"{relative} refers to engine-b/, which nothing outside it may build, pack or release")
    return errors


def check(root: Path, commits: list[str] | None) -> list[str]:
    try:
        record = json.loads((root / RECORD).read_text())
        prd = (root / PRD).read_text()
    except (OSError, ValueError) as error:
        return [f"the record or the PRD can not be read: {error}"]
    errors = record_errors(record, prd)
    if errors:
        return errors
    agents = record.get("agents")
    if not isinstance(agents, list) or not agents or not all(isinstance(agent, str) and agent.strip() for agent in agents):
        return ["the record does not say which identities are agents"]
    quarantine = root / QUARANTINE
    if (root / "engine-b").exists():
        if not quarantine.is_dir():
            errors.append(f"engine-b/ exists without {QUARANTINE}/: code enters only through the quarantine (H-9)")
        else:
            errors += quarantine_errors(record, files_of(quarantine))
            if commits is None:
                errors.append(f"{QUARANTINE} exists and the commits that touch it were not given (--commits)")
            else:
                errors += commit_errors(commits, agents)
                if not any(line.strip() for line in commits):
                    errors.append(f"{QUARANTINE} exists and no commit touches it: it is not committed")
    return errors + reference_errors(root)


def main(arguments: list[str]) -> int:
    if len(arguments) == 2 and arguments[0] == "manifest":
        files = files_of(Path(arguments[1]))
        print(json.dumps({"digest": digest(files), "files": files}, indent=1))
        return 0
    if len(arguments) == 3 and arguments[0] == "compare":
        record = json.loads((Path(arguments[1]) / RECORD).read_text())
        files = files_of(Path(arguments[2]))
        different = sorted(path for path in set(files) | set(record["files"]) if files.get(path) != record["files"].get(path))
        for path in different:
            print(f"FAIL {path} differs from the audited snapshot")
        if not different:
            print(f"PASS the tree is the audited snapshot: {len(files)} files, digest {digest(files)}")
        return 1 if different else 0
    if len(arguments) in (2, 4) and arguments[0] == "check" and (len(arguments) == 2 or arguments[2] == "--commits"):
        root = Path(arguments[1])
        commits = Path(arguments[3]).read_text().splitlines() if len(arguments) == 4 else None
        errors = check(root, commits)
        for error in errors:
            print(f"FAIL {error}")
        if errors:
            return 1
        record = json.loads((root / RECORD).read_text())
        state = "imported and equal to the record" if (root / QUARANTINE).is_dir() else "not imported"
        open_gates = [gate for gate in GATES if record["import"][gate] is None]
        print(f"PASS the Mailhold snapshot record is consistent ({len(record['files'])} files, digest {record['digest']}); the source is {state};"
              f" nothing outside engine-b/ refers to it; import gates not recorded as met: {', '.join(open_gates) or 'none'}")
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
