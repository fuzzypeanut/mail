---
name: release
description: Cut a signed Mail release by tagging a version, including first-time key and Pages setup, version rules, release notes and post-release checks. Use when the user asks to release, publish, tag or ship a version.
---

# Release

Nothing is published before the official beta (PRD 0052 D-3): no tags, keys, secrets, GHCR packages or Pages until
the owner says so. Until then only the dry run runs, on every pull request and on `main`.

Releases are built and signed by `.github/workflows/release.yml` on GitHub-hosted runners, never on a laptop.
Every step is in `tools/release.sh`; the manifest comes from `package.py`, the packager the platform's installer
also runs. Pull requests run the same steps as a dry run and replace the platform's own Mail with the result on the
pinned platform. Pushing a tag publishes the image to GHCR, the source tree to GitHub Pages and a public GitHub
release, so confirm with the user before pushing the tag.

## First time only

1. Two Ed25519 keys, both git-ignored; never commit either. In the pinned Python container:
   `docker run --rm --network none --user "$(id -u):$(id -g)" -v "$PWD:/w" -w /w python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 openssl genpkey -algorithm ED25519 -out publisher.key`
   (signs packages), and the same for `index.key` (signs the source index). Release key custody follows
   PRD 0040 D-A; the default key ID is `org.fuzzypeanut.release-1` (variable `FP_PUBLISHER_KEY_ID` overrides it).
2. Store them as the repository secrets `FP_PUBLISHER_KEY` and `FP_INDEX_KEY`
   (`gh secret set FP_PUBLISHER_KEY < publisher.key`), then move the private keys to offline storage the user
   controls. Never paste them into chat, issues or logs.
3. Repository settings: Pages deploys from GitHub Actions (or set the variable `FP_SOURCE_URL` to another HTTPS
   address that will serve the workflow's Pages artifact).

## Each release

1. Choose the version (SemVer 2.0.0). It must be higher than every Mail version installations may run, including
   the platform's own builds (`release` map in the platform's `tools/installer/suite.sh`, `1.0.0-dev.9` at the
   current pin), or they will not be offered the upgrade. A version can never be reused; the release refuses it.
2. Check `upgrade.from` and `migration.targetRevision` in `package.py` cover the versions users may have installed
   and the newest migration.
3. No hosting engine is released (PRD 0093 E-26 and E-34): `bash tools/release.sh engine-gate` must not fail. While
   the engine image lock holds a test-built entry or the Engine A licence review is not recorded and approved by the
   owner, no release file, installation document or release output may name an image of a hosting engine; the
   workflow checks it again before it reads a key and on what it stages. Never write the approval yourself.
4. Make sure `main` is green, including the Release workflow's `install` jobs, then tag the exact commit:
   `git tag -s vX.Y.Z -m "vX.Y.Z" && git push origin vX.Y.Z` (after the user confirms).
5. Watch the Release workflow (`gh run watch`). It publishes the image with its referrers, signs the package and
   the source (earlier versions stay listed), deploys Pages and creates the GitHub release with the operator
   values (`operator.json`) in its notes.
6. First release only: make the GHCR package public (GitHub → Packages → the image → settings) and set the
   repository variable `FP_RELEASE_ENABLED` to `true`, so the weekly run re-signs the index before it expires.
7. Edit the release notes: new permissions (operators must re-approve), migrations, upgrade strategy, known issues.

## If the release workflow fails

Fix the cause on `main`, then release a new version. Do not move or reuse a tag that has published artifacts.
Delete a tag only if nothing was published from it.

## Trivy exceptions

`tools/trivy-exceptions.txt` holds only owner-approved findings that have no fix, each with an `exp:` date; the
release refuses an entry without one or past it. Ask the owner before adding any entry.
