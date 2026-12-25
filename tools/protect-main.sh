#!/usr/bin/env bash
# Protect main: pull requests only, the required checks below, enforced for administrators, no force
# pushes or deletion. Needs admin rights on the repository and the gh CLI. Not applied before the official
# beta (owner decision, 2026-12-17).
# Usage: bash tools/protect-main.sh [OWNER/REPOSITORY]   (default fuzzypeanut/mail)
# The check names are this repository's job names; keep them in step when you rename or add jobs.
# The ubuntu-24.04-arm checks are left out while ARM64 builds are paused until stable 1.0
# (https://github.com/fuzzypeanut/fuzzypeanut/issues/246): those jobs do not run, so requiring them would block every
# merge. Add "build (ubuntu-24.04-arm)" and the three "(pinned, ubuntu-24.04-arm)" suites back when the pause ends.
set -euo pipefail
repository=${1:-fuzzypeanut/mail}
gh api -X PUT "repos/$repository/branches/main/protection" --input - <<'JSON'
{
  "required_status_checks": {
    "strict": true,
    "contexts": ["build (ubuntu-24.04)", "licenses", "sign-off", "public-history",
                 "service (pinned, ubuntu-24.04)", "browser (pinned, ubuntu-24.04)",
                 "performance (pinned, ubuntu-24.04)"]
  },
  "enforce_admins": true,
  "required_pull_request_reviews": {"required_approving_review_count": 0},
  "restrictions": null,
  "allow_force_pushes": false,
  "allow_deletions": false
}
JSON
echo "Protected main on $repository."
