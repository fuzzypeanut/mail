#!/usr/bin/env bash
# tools/dco.sh against a throwaway repository: a merged range of signed commits passes, an unsigned commit in it fails,
# and a base or head that does not exist fails.
set -euo pipefail
dco=$(cd "$(dirname "$0")/.." && pwd)/tools/dco.sh
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
cd "$work"; git init -q -b main .
export GIT_AUTHOR_NAME=Tester GIT_AUTHOR_EMAIL=tester@example.test GIT_COMMITTER_NAME=Tester GIT_COMMITTER_EMAIL=tester@example.test
commit() { echo "$1" >"$1"; git add "$1"; git commit -q "${@:2}" -m "$1"; }
commit base -s; base=$(git rev-parse HEAD)
git switch -q -c one; commit one -s
git switch -q main; git switch -q -c two; commit two -s
git switch -q main; git merge -q --no-ff --no-edit one; git merge -q --no-ff --no-edit two
signed=$(git rev-parse HEAD)
fail() { echo "FAIL $1"; exit 1; }
bash "$dco" "$base" "$signed" >/dev/null || fail "two merged pull requests with signed commits"
echo "PASS two merged pull requests with signed commits"
commit unsigned; unsigned=$(git rev-parse HEAD)
! bash "$dco" "$base" "$unsigned" >/dev/null 2>&1 || fail "an unsigned commit after them"
echo "PASS an unsigned commit after them fails"
! bash "$dco" 0123456789abcdef0123456789abcdef01234567 "$signed" >/dev/null 2>&1 || fail "a missing base"
! bash "$dco" "$base" 0123456789abcdef0123456789abcdef01234567 >/dev/null 2>&1 || fail "a missing head"
echo "PASS a missing base or head fails"
