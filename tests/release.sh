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
refused 'Missing arm64.oci.tar' -- stage "$work/amd64" 0.3.0-dev.1 1
refused 'Missing arm64.oci.tar' FP_RELEASE_ARCHITECTURES=amd64,arm64 -- stage "$work/amd64" 0.3.0-dev.1 1
echo 'PASS by default a release without the ARM64 outputs is refused'
for value in '' arm64 arm64,amd64 amd64,arm64,riscv64 'amd64 arm64' AMD64 all; do
    refused 'FP_RELEASE_ARCHITECTURES must be amd64 or amd64,arm64' "FP_RELEASE_ARCHITECTURES=$value" -- stage "$work/both" 0.3.0-dev.1 1
    refused 'FP_RELEASE_ARCHITECTURES must be amd64 or amd64,arm64' "FP_RELEASE_ARCHITECTURES=$value" -- image amd64
done
echo 'PASS any other FP_RELEASE_ARCHITECTURES value is refused'
refused 'arm64.notices.tar in' FP_RELEASE_ARCHITECTURES=amd64 -- stage "$work/both" 0.3.0-dev.1 1
refused 'Missing amd64.oci.tar' FP_RELEASE_ARCHITECTURES=amd64 -- stage "$work/keys" 0.3.0-dev.1 1
echo 'PASS the AMD64 scope refuses an extra ARM64 output and a missing AMD64 output'
for version in 1.0.0 0.3.0 1.0.0-rc.1 1.0.0-dev.1 2.0.0-dev.1; do
    refused "Version $version is not a pre-1.0 development release" FP_RELEASE_ARCHITECTURES=amd64 -- stage "$work/amd64" "$version" 1
done
echo 'PASS the AMD64 scope is refused for a version that is not a pre-1.0 development release'

# The real release (a v* tag) against the rehearsal. `publishable` is the publish job's first step, before any key or
# registry credential exists, and stage repeats the check before it looks for a key: FP_RELEASE_KEYS names nothing here.
export FP_RELEASE_KEYS=$work/no-keys
rehearsal='is a rehearsal version'
# tag STATUS EXPECTED [NAME=VALUE...] -- TAG: publishable must end with STATUS and print EXPECTED.
tag() {
    local wanted=$1 expected=$2 status=0 settings=()
    shift 2
    while [[ "$1" != -- ]]; do settings+=("$1"); shift; done
    env "${settings[@]}" bash tools/release.sh publishable "$2" >"$work/log" 2>&1 || status=$?
    { [[ $wanted == 0 ]] && [[ $status == 0 && "$(cat "$work/log")" == "$expected" ]]; } ||
        { [[ $wanted != 0 ]] && [[ $status != 0 ]] && grep -qF -- "$expected" "$work/log"; } ||
        { cat "$work/log"; echo "FAIL publishable $2 (${settings[*]}): expected status $wanted and '$expected'"; exit 1; }
}
loopback=(FP_RELEASE_REHEARSAL=1 FP_PLAIN_HTTP=1 FP_PUSH_REPOSITORY=localhost:1/fuzzypeanut/mail)
tag 1 "$rehearsal" FP_RELEASE_ARCHITECTURES=amd64 -- v1.0.0-dryrun.7
tag 1 "$rehearsal" -- v1.0.0-dryrun.7
tag 1 "$rehearsal" FP_RELEASE_ARCHITECTURES=amd64 -- v0.3.0-dryrun.7
tag 1 'a rehearsal publishes nothing' FP_RELEASE_ARCHITECTURES=amd64 "${loopback[@]}" -- v1.0.0-dryrun.7
tag 1 'a rehearsal publishes nothing' FP_RELEASE_ARCHITECTURES=amd64 FP_RELEASE_REHEARSAL=1 -- v0.3.0-dev.7
tag 1 'not a pre-1.0 development release' FP_RELEASE_ARCHITECTURES=amd64 -- v1.0.0
tag 1 'Usage: release.sh publishable TAG' FP_RELEASE_ARCHITECTURES=amd64 -- 0.3.0-dev.7
tag 0 0.3.0-dev.7 FP_RELEASE_ARCHITECTURES=amd64 -- v0.3.0-dev.7
tag 0 1.0.0 -- v1.0.0
echo 'PASS the tag v1.0.0-dryrun.7 is not publishable; v0.3.0-dev.7 is, with the AMD64 scope'
refused "$rehearsal" FP_RELEASE_ARCHITECTURES=amd64 -- stage "$work/amd64" 1.0.0-dryrun.7 1
refused "$rehearsal" -- stage "$work/both" 1.0.0-dryrun.7 1
refused "$rehearsal" FP_RELEASE_ARCHITECTURES=amd64 -- stage "$work/amd64" 1.0.1-dryrun.1 1
# The mark alone is not a rehearsal: the push target must be the loopback plain-HTTP registry.
refused "$rehearsal" FP_RELEASE_ARCHITECTURES=amd64 FP_RELEASE_REHEARSAL=1 -- stage "$work/amd64" 1.0.0-dryrun.7 1
refused "$rehearsal" FP_RELEASE_ARCHITECTURES=amd64 FP_RELEASE_REHEARSAL=1 FP_PLAIN_HTTP=1 \
    FP_PUSH_REPOSITORY=registry.example:5000/fuzzypeanut/mail -- stage "$work/amd64" 1.0.0-dryrun.7 1
refused "$rehearsal" FP_RELEASE_ARCHITECTURES=amd64 FP_RELEASE_REHEARSAL=1 \
    FP_PUSH_REPOSITORY=localhost:1/fuzzypeanut/mail -- stage "$work/amd64" 1.0.0-dryrun.7 1
echo 'PASS stage refuses a rehearsal version outside the loopback dry run, before it looks for a key'
# Allowed versions pass the guard and stop at the next step, the key lookup.
refused 'FP_RELEASE_KEYS has no publisher.key' FP_RELEASE_ARCHITECTURES=amd64 -- stage "$work/amd64" 0.3.0-dev.7 1
refused 'FP_RELEASE_KEYS has no publisher.key' FP_RELEASE_ARCHITECTURES=amd64 "${loopback[@]}" -- stage "$work/amd64" 1.0.0-dryrun.7 1
refused 'not a pre-1.0 development release' FP_RELEASE_ARCHITECTURES=amd64 "${loopback[@]}" -- stage "$work/amd64" 0.3.0-dev.7 1
echo 'PASS stage accepts 0.3.0-dev.7 for a release and 1.0.0-dryrun.7 only in the loopback rehearsal'
