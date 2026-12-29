"""PRD 0093, E-27: the engine's tests, fixtures, examples and deployment files name mail domains under the reserved
.test top-level domain only, so a real domain, and the delegated domain of a qualification deployment, is in none.

  python -I names.py check ROOT    fails with file, line and name for each name that is neither under .test nor listed

What is read: every file of the directories in WHERE and the engine's test runners. What counts as a name:
  - the part after the "@" of an address, when it has a dot: it is under .test (or is the file of such an address's
    script), or is one of the renderer's two internal domains, or one of the few odd names of the match table (ODD);
  - any dotted name whose last label is a top-level domain: every two-letter word but the file endings in ENDINGS, and
    the longer ones in LONGER.
A name that is no mail domain (an image registry, a Kubernetes label) is in ALLOWED with the form it may have there. An
entry that nothing uses any more fails too. Limits, stated: a name put together at run time, a name with a last label
that is in neither list, and one written like a file (its last label in ENDINGS) are not found. Standard library only."""
import os, re, sys

WHERE = ["tests/engine", "tests/engine-a", "src/engine", "src/hosting", "deploy/engine-a", "tests/engine.sh", "tests/engine-a.sh", "tests/engine-none.sh",
         "tests/engine-render.sh", "tests/transcripts.sh", "tests/hosting-dovecot.sh"]
# Two-letter words that end a file's name or a member's name in these directories, not a domain.
ENDINGS = {"rs", "sh", "py", "md", "cf", "db", "id", "is", "as", "in", "to", "no", "at", "do", "so", "tx", "my", "me", "it", "ca"}
LONGER = {"com", "org", "net", "edu", "gov", "info", "biz", "dev", "app", "cloud", "online", "site", "xyz", "tech", "shop", "page"}
INTERNAL = {"mailbox.invalid", "sender.mailbox.invalid"}
# Names the match table of blocked senders needs because they are not under .test: beside a blocked spammer.test, a
# longer name and a cut-off one, and forms no registry gives out (such as a label that ends in a hyphen). Lower case;
# in addresses only.
ODD = {"spammer.test.example", "spammer.tes", "news.b", "xn--a.b", "xn--a.notb", "spammer.test-", "notspammer.test-", "spammer.test.-"}
# (what may stand there, as a pattern of the whole name with what follows it; why)
ALLOWED = [
    (r"(CR)?LF\.(CR|LF)\b", "bytes of a line ending around the dot that ends a message"),
    (r"docker\.io/", "an image registry"),
    (r"ghcr\.io/", "an image registry, in a reference the checks refuse"),
    (r"([a-z-]+\.)*k8s\.io(/|\b)", "a Kubernetes API group or label"),
    (r"([a-z-]+\.)*kubernetes\.io/", "a Kubernetes label"),
    (r"json-schema\.org/", "the schema dialect of the chart's values"),
    (r"fuzzypeanut\.org/(test-only|engine-a-configuration)\b", "the project's own Kubernetes label and annotation"),
]
ADDRESS = re.compile(r"(?<![A-Za-z0-9._+-])[A-Za-z0-9._+-]+@((?:[A-Za-z0-9-]+\.)+[A-Za-z0-9-]+)")
NAME = re.compile(r"(?<![A-Za-z0-9_.@-])(?<!(?<!/)/)(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+([A-Za-z]{2,})(?![A-Za-z0-9_(-]|\.[A-Za-z0-9])")


def found(text, used=None):
    """The (line number, name) of each name in a text that is not allowed."""
    wrong = []
    for number, line in enumerate(text.split("\n"), 1):
        for match in ADDRESS.finditer(line):
            name = match[1].lower()
            if not name.endswith((".test", ".test.sieve")) and name not in INTERNAL and name not in ODD: wrong.append((number, match[1]))
        for match in NAME.finditer(line):
            last = match[1].lower()
            if last in LONGER or (len(last) == 2 and last not in ENDINGS):
                rule = next((index for index, (pattern, _) in enumerate(ALLOWED) if re.compile(pattern).match(line, match.start())), None)
                if rule is None: wrong.append((number, match[0]))
                elif used is not None: used.add(rule)
    return wrong


def files(root):
    for where in WHERE:
        path = os.path.join(root, where)
        if os.path.isfile(path): yield where
        elif os.path.isdir(path):
            for directory, below, names in os.walk(path):
                below[:] = sorted(name for name in below if name != "__pycache__")
                for name in sorted(names): yield os.path.relpath(os.path.join(directory, name), root)
        else: sys.exit("FAIL %s is not there: the list in tools/engine/names.py is out of date" % where)


def check(root):
    errors, used, count = [], set(), 0
    for path in files(root):
        with open(os.path.join(root, path), encoding="utf-8") as file: text = file.read()
        count += 1
        errors += ["%s:%d names %s" % (path, number, name) for number, name in found(text, used)]
    errors += ["the allowed form %s is used nowhere" % ALLOWED[index][0] for index in range(len(ALLOWED)) if index not in used]
    return errors, count


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] != "check": sys.exit(__doc__)
    errors, count = check(sys.argv[2])
    for error in errors: print("ERROR " + error, file=sys.stderr)
    if errors: sys.exit("FAIL %d names outside the reserved .test domain" % len(errors))
    print("PASS %d files of the engine's tests, fixtures and deployment name no domain outside .test but %d listed forms that are no mail domain (E-27)" % (count, len(ALLOWED)))
