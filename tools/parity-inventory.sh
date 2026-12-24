#!/usr/bin/env bash
# Rebuild the PRD 0072 source inventory (parity/inventory/*.json) by runtime introspection of the pinned reference
# programs in parity/baseline.json. The reference programs run as disposable oracles with --network none; only the image
# pulls, the Postfix oracle build (a fixed Debian snapshot with hash-checked packages) and the pinned public-metadata
# download use the network. Nothing here is part of a Mail image.
#
#   bash tools/parity-inventory.sh           regenerate parity/inventory/*.json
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
cleanup() {
  [ -n "$container" ] && docker rm -f "$container" >/dev/null 2>&1 || true
  # The oracles write as their own users; remove their files from inside a container.
  docker run --rm --network none -v "$work:/work" "$python" sh -c 'rm -rf /work/* /work/.[!.]*' >/dev/null 2>&1 || true
  rmdir "$work" 2>/dev/null || true
}
trap cleanup EXIT
mkdir -p "$work/raw/postfix" "$work/raw/dovecot" "$work/raw/rspamd" "$work/raw/public" "$work/out"
chmod -R a+rwX "$work"

docker build -q --platform "$platform" -t "$postfix" -f tools/parity/postfix.Dockerfile tools/parity >/dev/null
docker run --rm --platform "$platform" --network none -v "$PWD/tools/parity/introspect-postfix.sh:/introspect.sh:ro" \
  -v "$work/raw/postfix:/out" "$postfix" bash /introspect.sh
docker run --rm --platform "$platform" --network none --entrypoint /bin/sh \
  -v "$PWD/tools/parity/introspect-dovecot.sh:/introspect.sh:ro" -v "$work/raw/dovecot:/out" "$dovecot" /introspect.sh
container=$(docker create --platform "$platform" "$dovecot")
docker export "$container" | docker run -i --rm --network none "$python" python -I -c '
import sys, tarfile
with tarfile.open(fileobj=sys.stdin.buffer, mode="r|") as archive:
    for member in archive:
        if member.isfile(): print(member.name)' >"$work/raw/dovecot/files.txt"
docker rm "$container" >/dev/null; container=
docker run --rm --platform "$platform" --network none --entrypoint /bin/sh \
  -v "$PWD/tools/parity/introspect-rspamd.sh:/introspect.sh:ro" -v "$work/raw/rspamd:/out" "$rspamd" /introspect.sh
docker run --rm --network bridge --user "$(id -u):$(id -g)" -v "$PWD:/mail:ro" -v "$work/raw/public:/out" "$python" \
  python -I -B /mail/tools/parity/fetch_metadata.py /mail/parity/baseline.json /out
docker run --rm --network none --user "$(id -u):$(id -g)" -v "$PWD:/mail:ro" -v "$work:/work" "$python" \
  python -I -B /mail/tools/parity/normalize.py /mail/parity/baseline.json /work/raw /work/out

if [ "$mode" = --check ]; then
  if ! diff -ru parity/inventory "$work/out"; then
    echo "FAIL parity/inventory differs from the regenerated inventory. Run bash tools/parity-inventory.sh and commit the result." >&2
    exit 1
  fi
  echo "PASS parity/inventory equals the inventory regenerated from the pinned reference oracles"
else
  cp "$work"/out/*.json parity/inventory/
  echo "Wrote parity/inventory/{postfix,dovecot,rspamd}.json"
fi
