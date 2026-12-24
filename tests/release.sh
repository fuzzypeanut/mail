#!/usr/bin/env bash
# The architecture scope of a release (https://github.com/fuzzypeanut/fuzzypeanut/issues/246): tools/release.sh and
# tools/release.py demand both architectures unless FP_RELEASE_ARCHITECTURES=amd64 narrows a pre-1.0 development
# release to exactly AMD64. Synthetic inputs only: placeholder files, no key, no image, no registry. The host needs
# Docker (the pinned Python container) and bash.
set -euo pipefail
cd "$(dirname "$0")/.."
python=python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
docker run --rm --network none -v "$PWD:/mail:ro" "$python" python -I -B /mail/tools/test_release.py
echo 'PASS release.py: default both architectures, exact AMD64 scope, invalid scope, non-development version'

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
# Placeholders: stage refuses each case below before it reads a key or an archive.
mkdir "$work/keys" "$work/amd64" "$work/both"
echo 'placeholder, not a key' | tee "$work/keys/publisher.key" >"$work/keys/index.key"
for file in oci.tar notices.tar vulnerabilities.json; do
    echo synthetic | tee "$work/amd64/amd64.$file" "$work/both/amd64.$file" >"$work/both/arm64.$file"
done
export FP_RELEASE_KEYS=$work/keys
n=0
# refused MESSAGE [NAME=VALUE...] -- ARGUMENTS: release.sh must fail with MESSAGE and write no release.
refused() {
    local message=$1 status=0 settings=()
    shift
    while [[ "$1" != -- ]]; do settings+=("$1"); shift; done
    shift
    n=$((n + 1))
    env "${settings[@]}" bash tools/release.sh "$@" "$work/out$n" >"$work/log" 2>&1 || status=$?
    [[ $status != 0 ]] && grep -qF -- "$message" "$work/log" && [[ ! -e "$work/out$n/site" && ! -e "$work/out$n/layout" ]] ||
        { cat "$work/log"; echo "FAIL expected a refusal with '$message': ${settings[*]} release.sh $*"; exit 1; }
}
unset FP_RELEASE_ARCHITECTURES
refused 'Missing arm64.oci.tar' -- stage "$work/amd64" 1.0.0 1
refused 'Missing arm64.oci.tar' -- stage "$work/amd64" 1.0.0-dryrun.1 1
refused 'Missing arm64.oci.tar' FP_RELEASE_ARCHITECTURES=amd64,arm64 -- stage "$work/amd64" 1.0.0-dryrun.1 1
echo 'PASS by default a release without the ARM64 outputs is refused'
for value in '' arm64 arm64,amd64 amd64,arm64,riscv64 'amd64 arm64' AMD64 all; do
    refused 'FP_RELEASE_ARCHITECTURES must be amd64 or amd64,arm64' "FP_RELEASE_ARCHITECTURES=$value" -- stage "$work/both" 1.0.0-dryrun.1 1
    refused 'FP_RELEASE_ARCHITECTURES must be amd64 or amd64,arm64' "FP_RELEASE_ARCHITECTURES=$value" -- image amd64
done
echo 'PASS any other FP_RELEASE_ARCHITECTURES value is refused'
refused 'arm64.notices.tar in' FP_RELEASE_ARCHITECTURES=amd64 -- stage "$work/both" 1.0.0-dryrun.1 1
refused 'Missing amd64.oci.tar' FP_RELEASE_ARCHITECTURES=amd64 -- stage "$work/keys" 1.0.0-dryrun.1 1
echo 'PASS the AMD64 scope refuses an extra ARM64 output and a missing AMD64 output'
for version in 1.0.0 0.3.0 1.0.0-rc.1 1.0.0-dev.1 1.0.1-dryrun.1 2.0.0-dev.1; do
    refused "Version $version is not a pre-1.0 development release" FP_RELEASE_ARCHITECTURES=amd64 -- stage "$work/amd64" "$version" 1
done
echo 'PASS the AMD64 scope is refused for a version that is not a pre-1.0 development release'
