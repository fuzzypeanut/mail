#!/usr/bin/env bash
# Rebuild the PRD 0072 source inventory (parity/inventory/*.json) and the reference protocol transcripts
# (parity/transcripts/reference.json) by runtime introspection of the pinned reference
# programs in parity/baseline.json. The reference programs run as disposable oracles with --network none; only the image
# pulls, the Postfix oracle build (a fixed Debian snapshot with hash-checked packages) and the pinned public-metadata
# download use the network. Listeners are probed on loopback inside the oracle's own container, with a test certificate
# and a random password generated at run time and discarded. Nothing here is part of a Mail image.
#
#   bash tools/parity-inventory.sh           regenerate parity/inventory/*.json and parity/transcripts/reference.json
#   bash tools/parity-inventory.sh --check   regenerate into a temporary directory and fail if the committed files differ
set -euo pipefail
cd "$(dirname "$0")/.."
python=python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
dovecot=dovecot/dovecot:2.4.5@sha256:9d18926dae1304cc7daff288c62bb85dbb438375bfa52ee025c47d6eed1863bd
rspamd=rspamd/rspamd:4.3.4@sha256:c153d32e63c872db3541c666edc5768b95c3b9a0585264126fd45e9bf8915cf8
postfix=fp-parity-postfix:3.11.8-2
platform=linux/amd64
mode=${1:-write}
case $mode in write | --check) ;; *) echo "usage: $0 [--check]" >&2; exit 2 ;; esac

work=$(mktemp -d)
container=
server=
cleanup() {
  # -v also removes the anonymous volume that the Dovecot image declares.
  [ -n "$container" ] && docker rm -fv "$container" >/dev/null 2>&1 || true
  [ -n "$server" ] && docker rm -fv "$server" >/dev/null 2>&1 || true
  # The oracles write as their own users; remove their files from inside a container.
  docker run --rm --network none -v "$work:/work" "$python" sh -c 'rm -rf /work/* /work/.[!.]*' >/dev/null 2>&1 || true
  rmdir "$work" 2>/dev/null || true
}
trap cleanup EXIT
# $work stays private to this account (mktemp makes it 0700): it holds a live auth socket and the TLS fixture, and
# --network none does not cover a bind-mounted socket. The oracles write as their own users, so only the directories
# mounted into them are opened up; nobody else on the host can reach those through the private parent.
mkdir -p "$work/raw/postfix" "$work/raw/dovecot" "$work/raw/rspamd" "$work/raw/public" "$work/out" "$work/transcripts" "$work/shared"
chmod a+rwx "$work/raw/postfix" "$work/raw/dovecot" "$work/raw/rspamd" "$work/shared"
private() {
  [ "$(stat -c %a "$work")" = 700 ] || { echo "FAIL the oracle workspace $work is not private to this account" >&2; exit 1; }
}
private

docker build -q --platform "$platform" -t "$postfix" -f tools/parity/postfix.Dockerfile tools/parity >/dev/null
# The image's file list, and the candidate words for the sign-in mechanism probe below, from the exported file system.
container=$(docker create --platform "$platform" "$dovecot")
docker export "$container" | docker run -i --rm --network none --user "$(id -u):$(id -g)" \
  -v "$PWD/tools/parity/dovecot_image.py:/dovecot_image.py:ro" -v "$work/raw/dovecot:/out" "$python" \
  python -I -B /dovecot_image.py /out
docker rm -v "$container" >/dev/null; container=
docker run --rm --platform "$platform" --network none --entrypoint /bin/sh \
  -v "$PWD/tools/parity/introspect-dovecot.sh:/introspect.sh:ro" -v "$work/raw/dovecot:/out" "$dovecot" /introspect.sh static
# A Dovecot instance with TLS and sign-in enabled in a throwaway configuration. It generates a test certificate and key
# in $work/shared, which is removed on exit, and offers its auth socket there to the Postfix oracle. Neither container
# has a network; they share only that directory.
server=$(docker run -d --platform "$platform" --network none --entrypoint /bin/sh \
  -v "$PWD/tools/parity/introspect-dovecot.sh:/introspect.sh:ro" -v "$work/raw/dovecot:/out" -v "$work/shared:/shared" \
  "$dovecot" /introspect.sh serve)
ready=
for _ in $(seq 150); do
  if [ -S "$work/shared/auth" ] && docker exec "$server" nc -z 127.0.0.1 31143 2>/dev/null; then ready=1; break; fi
  [ "$(docker inspect -f '{{.State.Running}}' "$server" 2>/dev/null)" = true ] || break
  sleep 0.2
done
if [ -z "$ready" ]; then docker logs "$server" >&2 || true; echo "FAIL the Dovecot oracle did not start" >&2; exit 1; fi
docker exec "$server" /bin/sh /introspect.sh probe
docker run --rm --platform "$platform" --network none -v "$PWD/tools/parity/introspect-postfix.sh:/introspect.sh:ro" \
  -v "$work/raw/postfix:/out" -v "$work/shared:/shared:ro" "$postfix" bash /introspect.sh
docker rm -fv "$server" >/dev/null; server=
private
# PRD 0093 E-4: which candidate words the auth service takes as a sign-in mechanism. One throwaway instance for each.
docker run --rm --platform "$platform" --network none --entrypoint /bin/sh \
  -v "$PWD/tools/parity/introspect-dovecot.sh:/introspect.sh:ro" -v "$work/raw/dovecot:/out" "$dovecot" /introspect.sh mechanisms
docker run --rm --platform "$platform" --network none --entrypoint /bin/sh \
  -v "$PWD/tools/parity/introspect-rspamd.sh:/introspect.sh:ro" -v "$work/raw/rspamd:/out" "$rspamd" /introspect.sh
docker run --rm --network bridge --user "$(id -u):$(id -g)" -v "$PWD:/mail:ro" -v "$work/raw/public:/out" "$python" \
  python -I -B /mail/tools/parity/fetch_metadata.py /mail/parity/baseline.json /out
docker run --rm --network none --user "$(id -u):$(id -g)" -v "$PWD:/mail:ro" -v "$work:/work" "$python" \
  python -I -B /mail/tools/parity/normalize.py /mail/parity/baseline.json /work/raw /work/out /work/transcripts

if [ "$mode" = --check ]; then
  if ! diff -ru parity/inventory "$work/out"; then
    echo "FAIL parity/inventory differs from the regenerated inventory. Run bash tools/parity-inventory.sh and commit the result." >&2
    exit 1
  fi
  if ! diff -ru parity/transcripts "$work/transcripts"; then
    echo "FAIL parity/transcripts differs from the regenerated reference transcripts. Run bash tools/parity-inventory.sh and commit the result." >&2
    exit 1
  fi
  echo "PASS parity/inventory and parity/transcripts equal what the pinned reference oracles give"
else
  cp "$work"/out/*.json parity/inventory/
  mkdir -p parity/transcripts
  cp "$work/transcripts/reference.json" parity/transcripts/
  echo "Wrote parity/inventory/{postfix,dovecot,rspamd}.json and parity/transcripts/reference.json"
fi
