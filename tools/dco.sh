#!/usr/bin/env bash
# Developer Certificate of Origin: every non-merge commit in BASE..HEAD carries a Signed-off-by trailer that matches its
# author. Fails when either end is not a commit, so a missing range never passes. Usage: tools/dco.sh BASE HEAD
set -euo pipefail
[[ $# == 2 ]] || { echo "Usage: tools/dco.sh BASE HEAD" >&2; exit 2; }
for end in "$1" "$2"; do
    git cat-file -e "$end^{commit}" 2>/dev/null || { echo "::error::$end is not a commit in this checkout."; exit 1; }
done
commits=$(git rev-list --no-merges "$1..$2")
missing=0
for commit in $commits; do
    expected="Signed-off-by: $(git log -1 --format='%an <%ae>' "$commit")"
    if ! git log -1 --format='%(trailers:key=Signed-off-by)' "$commit" | grep -qxF "$expected"; then
        echo "::error::Commit $commit lacks '$expected'. Amend with: git commit --amend -s (or git rebase --signoff)."
        missing=1
    fi
done
echo "Checked $(printf '%s' "$commits" | grep -c . || true) commits."
exit "$missing"
