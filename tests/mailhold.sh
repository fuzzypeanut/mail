#!/usr/bin/env bash
# PRD 0094 H-2: the record of the audited Mailhold snapshot, and the checks an import of it must pass. No Mailhold
# source is in this repository; until the owner's sign-off and licence grant are recorded (PRD 0094, "Before any
# source import"), a directory engine-b/ fails this check, and so does a commit anywhere in the history that held one.
# The history is read in full whether or not the directory exists now, so a shallow clone fails. Runs in the pinned
# Python container; the host needs Docker, bash, git and tar.
#   bash tests/mailhold.sh
set -euo pipefail
cd "$(dirname "$0")/.."
python=python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
run() { docker run --rm --network none -v "$PWD:/mail:ro" -v "$work:/work:ro" "$python" python -I -B "$@"; }

# inspect REPOSITORY NAME: into $work/NAME, every commit of the history of HEAD that touches engine-b/ (with its author
# and its sign-offs), and engine-b/ with the record as each of those commits had them. --full-history keeps a side
# branch whose import was removed again before it was merged. The files are written from the commit's tree itself
# (not by git archive, which an export-ignore attribute in the tree could empty).
inspect() {
  local repository=$1 out=$work/$2 commit rest
  if [ "$(git -C "$repository" rev-parse --is-shallow-repository)" != false ]; then
    echo "FAIL the history is shallow: the commits that touch engine-b/ can not all be listed" >&2
    return 1
  fi
  mkdir -p "$out/history"
  git -C "$repository" log --full-history --format='%H%x09%an <%ae>%x09%(trailers:key=Signed-off-by,valueonly,separator=%x09)' HEAD -- engine-b >"$out/commits"
  while IFS=$'\t' read -r commit rest; do
    mkdir -p "$out/history/$commit"
    [ -n "$(git -C "$repository" ls-tree "$commit" -- engine-b)" ] || continue
    GIT_INDEX_FILE="$out/index" git -C "$repository" read-tree "$commit"
    GIT_INDEX_FILE="$out/index" git -C "$repository" ls-files -z -- engine-b |
      GIT_INDEX_FILE="$out/index" git -C "$repository" checkout-index -z --stdin --prefix="$out/history/$commit/"
    git -C "$repository" show "$commit:parity/mailhold-snapshot.json" >"$out/history/$commit/record.json" 2>/dev/null ||
      rm -f "$out/history/$commit/record.json"
  done <"$out/commits"
  rm -f "$out/index"
}

run /mail/tools/mailhold/test_snapshot.py
echo "PASS snapshot checker self-tests: a changed, added or missing file, an unmet gate, an agent's sign-off, a tree beside the quarantine, an import removed before the head and a reference from outside are refused"
run /mail/tools/test_licenses.py
echo "PASS licence expression self-tests: brackets are honoured, and an expression that can not be read is not acceptable"

# The same path as this repository takes below, on synthetic repositories made here: git, inspect and the checker
# together. Every file in them is written by this script; none is Mailhold's.
person=(-c user.name='Synthetic Person' -c user.email=person@example.test -c commit.gpgsign=false -c core.hooksPath=/dev/null)
agent=(-c user.name=Claude -c user.email=noreply@anthropic.com -c commit.gpgsign=false -c core.hooksPath=/dev/null)
mkdir -p "$work/source/src"
printf '[package]\nname = "synthetic"\n' >"$work/source/Cargo.toml"
printf 'fn main() {}\n' >"$work/source/src/main.rs"
printf '// synthetic\n' >"$work/source/src/lib.rs"
run /mail/tools/mailhold/snapshot.py manifest /work/source >"$work/manifest"
digest=$(sed -n 's/^ "digest": "\([0-9a-f]\{64\}\)",$/\1/p' "$work/manifest")
[ -n "$digest" ] || { echo "FAIL the synthetic manifest has no digest" >&2; exit 1; }
# record REPOSITORY OWNER-SIGN-OFF: the synthetic record, with the given value of the first gate.
record() {
  local met='{"date": "2026-01-01", "evidence": "synthetic"}'
  mkdir -p "$1/parity"
  { sed '$d' "$work/manifest"
    printf ' ,"agents": ["noreply@anthropic.com", "Claude"],\n "import": {"removed": {}, "changed": {}, "added": {}, "ownerSignOff": %s, "licenceGrant": %s, "platformGate": %s}\n}\n' "$2" "$met" "$met"
  } >"$1/parity/mailhold-snapshot.json"
}
# repository NAME: a repository with the record, all gates met, and the PRD that names its digest. Nothing imported.
repository() {
  git init -q "$work/$1"
  mkdir -p "$work/$1/prds/Todo"
  printf 'digest %s\n' "$digest" >"$work/$1/prds/Todo/0094-mail-engine-b-from-mailhold.md"
  record "$work/$1" '{"date": "2026-01-01", "evidence": "synthetic"}'
  git -C "$work/$1" add -A
  git -C "$work/$1" "${person[@]}" commit -q -s -m "The record"
}
# import NAME: the synthetic source enters the quarantine of the working tree.
import() { mkdir -p "$work/$1/engine-b" && cp -r "$work/source" "$work/$1/engine-b/quarantine"; }
# judged NAME STATUS TEXT: inspect and check the synthetic repository; the exit status and a line of the output.
judged() {
  local status=0 output
  output=$({ inspect "$work/$1" "$1.inspected" && run /mail/tools/mailhold/snapshot.py check "/work/$1" --commits "/work/$1.inspected/commits" --history "/work/$1.inspected/history"; } 2>&1) || status=$?
  if [ "$status" != "$2" ] || ! grep -qF -- "$3" <<<"$output"; then
    echo "FAIL synthetic repository '$1': expected exit $2 and '$3', got exit $status:" >&2
    echo "$output" >&2
    exit 1
  fi
}

repository permitted
judged permitted 0 "the source is not imported; history: 0 commits touch"
import permitted
git -C "$work/permitted" add -A
git -C "$work/permitted" "${person[@]}" commit -q -s -m "Import"
judged permitted 0 "the source is imported and equal to the record; history: 1 commits touch"
echo "PASS a permitted import passes: a synthetic quarantine equal to its record, gates recorded as met, committed and signed off by a person, in full history"

git clone -q --depth 1 "file://$work/permitted" "$work/shallow"
judged shallow 1 "FAIL the history is shallow"

git clone -q "$work/permitted" "$work/sibling"
mkdir -p "$work/sibling/engine-b/src"
printf '// beside the quarantine\n' >"$work/sibling/engine-b/src/lib.rs"
git -C "$work/sibling" add -A
git -C "$work/sibling" "${person[@]}" commit -q -s -m "A tree beside the quarantine"
judged sibling 1 "FAIL engine-b/src is outside engine-b/quarantine/"

repository agent
import agent
git -C "$work/agent" add -A
git -C "$work/agent" "${agent[@]}" commit -q -s -m "Import by an agent"
git -C "$work/agent" rm -q -r engine-b
git -C "$work/agent" "${person[@]}" commit -q -s -m "Remove it"
[ ! -e "$work/agent/engine-b" ]
judged agent 1 "touches engine-b/ and was made by an agent"

repository ungated
import ungated
record "$work/ungated" null
git -C "$work/ungated" add -A
git -C "$work/ungated" "${person[@]}" commit -q -s -m "Import before the owner's sign-off"
git -C "$work/ungated" rm -q -r engine-b
record "$work/ungated" '{"date": "2026-01-01", "evidence": "synthetic"}'
git -C "$work/ungated" add -A
git -C "$work/ungated" "${person[@]}" commit -q -s -m "Remove it"
judged ungated 1 ": import gate not recorded as met: ownerSignOff"

# The import and its removal on a side branch: the merge leaves the first parent's tree, and the branch is still read.
repository merged
git -C "$work/merged" checkout -q -b side
import merged
printf '// not the audited file\n' >"$work/merged/engine-b/quarantine/src/lib.rs"
git -C "$work/merged" add -A
git -C "$work/merged" "${person[@]}" commit -q -s -m "Import of other files"
git -C "$work/merged" rm -q -r engine-b
git -C "$work/merged" "${person[@]}" commit -q -s -m "Remove it"
git -C "$work/merged" checkout -q -
git -C "$work/merged" "${person[@]}" commit -q -s --allow-empty -m "Meanwhile"
git -C "$work/merged" "${person[@]}" merge -q --no-ff --no-edit side
[ ! -e "$work/merged/engine-b" ]
judged merged 1 ": src/lib.rs is not the audited file"
echo "PASS refused on synthetic repositories: a shallow history, a tree beside a valid quarantine, and an import removed before the head (by an agent; before a gate; of other files, on a merged side branch)"

inspect . repository
run /mail/tools/mailhold/snapshot.py check /mail --commits /work/repository/commits --history /work/repository/history
