#!/usr/bin/env bash
# Licence inventory of the three pinned Engine A images (PRD 0093, "Licence review is a gate"): the Dovecot and Rspamd
# images by the digests in parity/baseline.json, and the Postfix oracle image built from tools/parity/postfix.Dockerfile.
# No image is started. Each one is created without a network, its file system is exported, and a pinned Python container
# with --network none reads that stream: every installed package with its version and declared licence names, the main
# program's licence files, and for Rspamd the bundled rules, Lua libraries, maps and data. Only the image pulls and the
# Postfix build (a fixed Debian snapshot with hash-checked packages) use the network. Nothing is pushed. The Postfix build gets a local tag of
# this run's own, removed on exit, so a build in another worktree cannot move or remove the image while it is read. The
# result records evidence. It approves nothing.
#
#   bash tools/engine-licences.sh           regenerate parity/engine-licences/
#   bash tools/engine-licences.sh --check   regenerate into a temporary directory and fail if the committed files differ
set -euo pipefail
cd "$(dirname "$0")/.."
python=python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
dovecot=dovecot/dovecot:2.4.5@sha256:9d18926dae1304cc7daff288c62bb85dbb438375bfa52ee025c47d6eed1863bd
rspamd=rspamd/rspamd:4.3.4@sha256:c153d32e63c872db3541c666edc5768b95c3b9a0585264126fd45e9bf8915cf8
platform=linux/amd64
mode=${1:-write}
case $mode in write | --check) ;; *) echo "usage: $0 [--check]" >&2; exit 2 ;; esac

work=$(mktemp -d)
container=
# A tag that only this run uses. An image is kept while it has a tag, so the shared oracle tag would not do: a build
# elsewhere that moves it could remove the image between this build and the export.
postfix="fp-engine-licences-postfix:$(basename "$work" | tr 'A-Z.' 'a-z-')"
cleanup() {
  # -v also removes the anonymous volumes that the Dovecot and Rspamd images declare.
  [ -n "$container" ] && docker rm -fv "$container" >/dev/null 2>&1 || true
  docker image rm --no-prune "$postfix" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
# $work stays private to this account (mktemp makes it 0700). The reader runs as this account, so nothing is opened to
# other users. Only $work/meta is mounted into it, read-only, never $work itself. Its output comes back on stdout.
mkdir "$work/meta" "$work/out"
private() {
  [ "$(stat -c %a "$work")" = 700 ] || { echo "FAIL the workspace $work is not private to this account" >&2; exit 1; }
}
private

# The build prints the ID of the image it made. Everything below uses that ID, so what is read is what was built.
postfix_image=$(docker build -q --platform "$platform" -t "$postfix" -f tools/parity/postfix.Dockerfile tools/parity)
case $postfix_image in sha256:[0-9a-f]*) ;; *) echo "FAIL the Postfix build did not report an image ID" >&2; exit 1 ;; esac
inspect() { # name image
  # What Docker says about the image: its labels, platform and registry digests. The reader compares them, the
  # installed packages and the build inputs with parity/baseline.json and fails on any difference.
  docker inspect -f '{"labels": {{json .Config.Labels}}, "platform": "{{.Os}}/{{.Architecture}}", "repo_digests": {{json .RepoDigests}}, "reference": "'"$2"'"}' \
    "$2" >"$work/meta/$1.json"
  # The image is created, never started, and would have no network if it were.
  container=$(docker create --platform "$platform" --network none "$2")
  docker export "$container" | docker run -i --rm --network none --user "$(id -u):$(id -g)" \
    -v "$PWD/tools/parity:/mail/tools/parity:ro" -v "$PWD/parity/baseline.json:/mail/parity/baseline.json:ro" \
    -v "$work/meta:/meta:ro" "$python" python -I -B /mail/tools/parity/engine_licences.py inventory "$1" "/meta/$1.json" /mail \
    >"$work/out/$1.json"
  docker rm -v "$container" >/dev/null; container=
}
docker pull -q --platform "$platform" "$dovecot" >/dev/null
docker pull -q --platform "$platform" "$rspamd" >/dev/null
inspect postfix "$postfix_image"
inspect dovecot "$dovecot"
inspect rspamd "$rspamd"
private
docker run --rm --network none --user "$(id -u):$(id -g)" -v "$PWD/tools/parity/engine_licences.py:/engine_licences.py:ro" \
  -v "$work/out:/out:ro" "$python" python -I -B /engine_licences.py summary /out >"$work/summary.generated.md"
mv "$work/summary.generated.md" "$work/out/summary.generated.md"

if [ "$mode" = --check ]; then
  if ! diff -ru parity/engine-licences "$work/out"; then
    echo "FAIL parity/engine-licences differs from the regenerated inventory. Run bash tools/engine-licences.sh and commit the result." >&2
    exit 1
  fi
  echo "PASS parity/engine-licences equals the licence inventory regenerated from the pinned Engine A images"
else
  mkdir -p parity/engine-licences
  cp "$work"/out/*.json "$work/out/summary.generated.md" parity/engine-licences/
  echo "Wrote parity/engine-licences/{postfix,dovecot,rspamd}.json and summary.generated.md"
fi
