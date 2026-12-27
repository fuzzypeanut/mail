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

# The hosting engine gate (PRD 0093 E-26, E-34). The engine image lock holds test-built entries and the licence review
# is not approved, so the gate is closed: a release goes on only while no release file, installation document or
# release output names an image of a hosting engine. publishable and stage ask before a key is read.
bash tools/release.sh engine-gate >"$work/log" 2>&1 || { cat "$work/log"; echo 'FAIL the engine gate refuses the repository as it is'; exit 1; }
grep -q '^==> GATE closed: no release may carry Engine A' "$work/log" || { cat "$work/log"; echo 'FAIL the engine gate is not closed'; exit 1; }
mkdir -p "$work/output/package"
echo '{"services": [{"id": "api", "port": 8080}]}' >"$work/output/package/manifest.json"
bash tools/release.sh engine-gate "$work/output" >"$work/log" 2>&1 || { cat "$work/log"; echo 'FAIL the engine gate refuses release output that names no engine image'; exit 1; }
# gate_refused MESSAGE COMMAND...: the command must fail on the gate and say MESSAGE.
gate_refused() {
    local message=$1 status=0
    shift
    "$@" >"$work/log" 2>&1 || status=$?
    [[ $status != 0 ]] && grep -qF -- "$message" "$work/log" && grep -qF 'while the engine gate is closed (PRD 0093 E-26, E-34)' "$work/log" ||
        { cat "$work/log"; echo "FAIL expected the engine gate to refuse with '$message': $*"; exit 1; }
}
engine_image=$(sed -n 's/.*"image": "\(rspamd[^"]*\)".*/\1/p' parity/baseline.json)
[[ -n "$engine_image" ]] || { echo 'FAIL no engine image in parity/baseline.json to test with'; exit 1; }
# The content of the image (review of pull request 66): a reference inside a layer. The gate reads an OCI image
# layout by what the image holds, every layer unpacked, and stage asks after the image is assembled and before it is
# copied anywhere. Synthetic images: one file in one layer, an attestation manifest as BuildKit writes it.
image() { # image DIRECTORY TEXT [COMPRESSION]: an archive amd64.oci.tar there, whose one layer holds TEXT in one file
    mkdir -p "$1"
    docker run --rm --network none --user "$(id -u):$(id -g)" -v "$1:/out" "$python" python -I -c '
import gzip, hashlib, io, json, sys, tarfile
text, how = sys.argv[1].encode(), sys.argv[2]
blobs = {}
def blob(data):
    digest = hashlib.sha256(data).hexdigest()
    blobs[digest] = data
    return {"digest": "sha256:" + digest, "size": len(data)}
def document(value, kind):
    return dict(blob(json.dumps(value).encode()), mediaType=kind)
plain = io.BytesIO()
with tarfile.open(fileobj=plain, mode="w") as layer:
    member = tarfile.TarInfo("usr/share/mail/notes.txt"); member.size = len(text)
    layer.addfile(member, io.BytesIO(text))
data, kind = {"gzip": (gzip.compress(plain.getvalue()), "application/vnd.oci.image.layer.v1.tar+gzip"),
              "none": (plain.getvalue(), "application/vnd.oci.image.layer.v1.tar"),
              "unreadable": (b"\x28\xb5\x2f\xfd" + gzip.compress(plain.getvalue()), "application/vnd.oci.image.layer.v1.tar+zstd")}[how]
config = document({"architecture": "amd64", "os": "linux", "rootfs": {"type": "layers", "diff_ids": []}}, "application/vnd.oci.image.config.v1+json")
image = document({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json", "config": config,
                  "layers": [dict(blob(data), mediaType=kind)]}, "application/vnd.oci.image.manifest.v1+json")
statements = [dict(document({"predicateType": kind}, "application/vnd.in-toto+json"), annotations={"in-toto.io/predicate-type": kind})
              for kind in ("https://spdx.dev/Document", "https://slsa.dev/provenance/v1")]
attestation = document({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json", "config": config, "layers": statements},
                       "application/vnd.oci.image.manifest.v1+json")
index = document({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": [
    dict(image, platform={"os": "linux", "architecture": "amd64"}),
    dict(attestation, platform={"os": "unknown", "architecture": "unknown"},
         annotations={"vnd.docker.reference.type": "attestation-manifest", "vnd.docker.reference.digest": image["digest"]})]},
    "application/vnd.oci.image.index.v1+json")
with tarfile.open("/out/amd64.oci.tar", "w") as archive:
    def add(name, content):
        member = tarfile.TarInfo(name); member.size = len(content)
        archive.addfile(member, io.BytesIO(content))
    add("oci-layout", b"{\"imageLayoutVersion\":\"1.0.0\"}")
    add("index.json", json.dumps({"schemaVersion": 2, "manifests": [index]}).encode())
    for digest, content in blobs.items(): add("blobs/sha256/" + digest, content)' "$2" "${3:-gzip}"
    echo '{}' >"$1/amd64.vulnerabilities.json"
    tar -cf "$1/amd64.notices.tar" -C "$1" amd64.vulnerabilities.json
}
# staged DIRECTORY: release.sh stage on that image, for a registry that does not exist. Nothing may be asked of it.
staged() {
    rm -rf "$work/staged"; status=0
    mkdir -p "$work/gate-keys"; echo 'placeholder, not a key' | tee "$work/gate-keys/publisher.key" >"$work/gate-keys/index.key"
    FP_RELEASE_KEYS=$work/gate-keys FP_RELEASE_ARCHITECTURES=amd64 FP_PUSH_REPOSITORY=registry.invalid/mail \
        bash tools/release.sh stage "$1" 0.0.1-dev.1 1 "$work/staged" >"$work/log" 2>&1 || status=$?
}
not_copied() {
    [[ $status != 0 ]] && grep -qF -- "$1" "$work/log" && grep -qF 'while the engine gate is closed (PRD 0093 E-26, E-34)' "$work/log" \
        && [[ -d "$work/staged/layout" && ! -e "$work/staged/image.txt" && ! -e "$work/staged/guard.err" && ! -e "$work/staged/referrers.json" && ! -e "$work/staged/site" ]] \
        && ! grep -q 'Pushing' "$work/log" ||
        { cat "$work/log"; ls "$work/staged" 2>/dev/null; echo "FAIL expected stage to refuse the assembled image with '$1' before it asked anything of a registry"; exit 1; }
}
image "$work/planted" "pull $engine_image"
staged "$work/planted"
not_copied 'usr/share/mail/notes.txt names'
image "$work/planted-plain" "see ${engine_image%%:*} for the filter" none
staged "$work/planted-plain"
not_copied 'usr/share/mail/notes.txt names'
image "$work/unreadable" 'nothing of an engine' unreadable
staged "$work/unreadable"
not_copied 'could not be unpacked, so what it holds was not read'
# The same image without the reference passes the gate (asked of the gate alone: stage would go on to a registry).
image "$work/clean" 'nothing of an engine'
mkdir "$work/layout" && tar -xf "$work/clean/amd64.oci.tar" -C "$work/layout"
bash tools/release.sh engine-gate "$work/layout" "$work/clean/amd64.notices.tar" "$work/clean/amd64.vulnerabilities.json" >"$work/log" 2>&1 ||
    { cat "$work/log"; echo 'FAIL an image that names no engine image did not pass the gate on its content'; exit 1; }
printf '{"services": [{"id": "filter", "image": "%s"}]}\n' "$engine_image" >"$work/output/package/manifest.json"
gate_refused 'package/manifest.json names' bash tools/release.sh engine-gate "$work/output"
echo 'see parity/engine-images.json' >"$work/output/package/manifest.json"
gate_refused 'package/manifest.json names' bash tools/release.sh engine-gate "$work/output"
echo 'PASS the engine gate is closed; release output that names an engine image or the engine image lock is refused'
# And through the gate alone, on that layout: a reference in what is attached to the image, and a blob changed after
# it was named.
echo "trivy scanned $engine_image" >"$work/report.json"
gate_refused 'report.json names' bash tools/release.sh engine-gate "$work/layout" "$work/report.json"
tar -cf "$work/notices.tar" -C "$work" report.json
gate_refused 'notices.tar:report.json names' bash tools/release.sh engine-gate "$work/layout" "$work/notices.tar"
blob=$(ls "$work/layout/blobs/sha256" | head -1); echo changed >>"$work/layout/blobs/sha256/$blob"
gate_refused 'does not have the digest it is named by' bash tools/release.sh engine-gate "$work/layout"
echo 'PASS stage reads the assembled image by its content before anything is copied: an engine image named in a file of a gzip or plain layer, and a layer that cannot be unpacked, stop it with nothing asked of a registry; an image that names none passes the gate; a reference in an attached report or notice archive and a blob that is not what its name says are refused'
# A copy of what the gate reads, in which an installation document, the workflow or the packager names an engine image
# or builds the agent's stage: the first step of a real release and stage both stop there. No key exists here.
copy() {
    rm -rf "$work/tree" && mkdir -p "$work/tree/prds" "$work/tree/src/bin" "$work/tree/src/engine/a/agent"
    cp -r tools parity deploy compat .github .claude "$work/tree/"
    cp README.md CONTRIBUTING.md SECURITY.md LICENSE NOTICE THIRD_PARTY_LICENSES.md package.py Dockerfile Web.Dockerfile Cargo.toml Cargo.lock ./*.openapi.json "$work/tree/"
    cp prds/0093-engine-a-licence-review.md "$work/tree/prds/"
    cp src/bin/fp-mail-engine-agent.rs "$work/tree/src/bin/"; cp src/engine/a/wire.rs "$work/tree/src/engine/a/"; cp src/engine/a/agent/main.rs "$work/tree/src/engine/a/agent/"
    rm -rf "$work/tree/tools/engine/__pycache__"
}
copy
FP_RELEASE_ARCHITECTURES=amd64 bash "$work/tree/tools/release.sh" publishable v0.3.0-dev.7 >"$work/log" 2>&1 && [[ "$(cat "$work/log")" == 0.3.0-dev.7 ]] ||
    { cat "$work/log"; echo 'FAIL the unchanged copy is not publishable'; exit 1; }
while IFS='|' read -r file text message; do
    copy
    printf '%s\n' "$text" >>"$work/tree/$file"
    gate_refused "$message" env FP_RELEASE_ARCHITECTURES=amd64 bash "$work/tree/tools/release.sh" publishable v0.3.0-dev.7
    gate_refused "$message" env FP_RELEASE_ARCHITECTURES=amd64 FP_RELEASE_KEYS="$work/no-keys" bash "$work/tree/tools/release.sh" stage "$work/amd64" 0.3.0-dev.7 1 "$work/gated"
    [[ ! -e "$work/gated" ]] || { echo 'FAIL a release refused by the engine gate wrote output'; exit 1; }
done <<CASES
README.md|Run the filter with: docker run $engine_image|README.md names
SECURITY.md|The filter image is ${engine_image%%:*}, the newest.|SECURITY.md names
README.md|Install Engine A from deploy/engine-a/compose.yaml.|README.md names
package.py|ENGINE = "${engine_image%%@*}"|package.py names
.github/workflows/release.yml|#   target: engine-a-agent|.github/workflows/release.yml names
tools/release.sh|# docker pull registry.example.test/${engine_image%%:*}|tools/release.sh names
CASES
copy
rm "$work/tree/SECURITY.md"
gate_refused 'SECURITY.md is not there to be read' env FP_RELEASE_ARCHITECTURES=amd64 bash "$work/tree/tools/release.sh" publishable v0.3.0-dev.7
copy
sed -i 's/This directory is not an installation instruction and is part of no release\./Install Engine A as follows./' "$work/tree/deploy/engine-a/README.md"
gate_refused 'does not say' env FP_RELEASE_ARCHITECTURES=amd64 bash "$work/tree/tools/release.sh" publishable v0.3.0-dev.7
echo 'PASS while the engine gate is closed a release is refused at its first step, before any key, when an installation document, the packager, the workflow or the release script names an engine image, the engine definitions or the agent stage, when a release file is missing, and when the engine document no longer says that it is no installation instruction (PRD 0093 E-26, E-34)'
