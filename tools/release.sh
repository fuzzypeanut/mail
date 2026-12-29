#!/usr/bin/env bash
# Mail's release rehearsal (adapted from the plugin template), which CI runs with test-only keys. This repository
# publishes nothing: the platform publishes Mail (platform PRD 0095, R-1). Formats and trust follow the platform: PRD 0040 (a
# two-platform OCI index by digest with SBOM and provenance attestations, notice and Trivy referrers) and PRD 0031 (a
# signed source index that operators add as a source). Everything runs in pinned containers; the host needs Docker
# with buildx, bash and git.
#
#   image ARCH OUT
#       Build the workload image (Dockerfile) for linux/ARCH as an OCI archive with BuildKit SBOM and provenance, its
#       license notice bundle and a Trivy report (fails on HIGH or CRITICAL, except tools/trivy-exceptions.txt):
#       OUT/ARCH.oci.tar, .notices.tar, .vulnerabilities.json. Run once per architecture, natively.
#   stage ARTIFACTS VERSION SERIAL OUT
#       From the outputs of every required architecture in ARTIFACTS (both, unless FP_RELEASE_ARCHITECTURES below
#       narrows it): merge one image index tagged VERSION, push it by digest with
#       its referrers, build the frontend module (Web.Dockerfile), sign the package (package.py through
#       tools/release.py package), verify it, and write the signed source tree OUT/site (tools/release.py source) and
#       the package files OUT/package.
#   resign PREVIOUS SERIAL OUT
#       Re-sign the source tree in PREVIOUS with a new serial and expiry; OUT/site is the new tree.
#   mirror OUT
#       Copy the pushed image (every required architecture) from the registry into OUT/site, making it a complete
#       offline copy that a local directory source serves without registry access, and check that copy
#       (tools/release.py mirrored): exactly the required platforms, every blob matching its digest.
#   dry-run ARTIFACTS N OUT
#       CI only: stage releases 1.0.0-dryrun.N and 1.0.0-dryrun.N+1 with test-only keys made here and a throwaway
#       local registry, check the published-version and re-signing rules, mirror the result and write
#       OUT/install.json, the values an operator confirms, for tests/install.sh. No key leaves this command.
#       The "dryrun" label keeps these versions apart from every real Mail version: stage accepts such a version
#       only inside this rehearsal, pushing to its loopback registry.
#   engine-gate [PATH...]
#       The hosting engine gate (PRD 0093 E-26, E-34), which stage runs itself: fail if a file
#       that goes into a release, an installation document, or a file under a PATH (release output) names an image
#       of a hosting engine while the engine image lock holds a test-built entry or the licence review is not
#       recorded and approved. tools/engine/images.py release-gate holds the list of files and the rules.
#
# stage reads FP_RELEASE_KEYS, a private directory holding publisher.key and index.key (Ed25519, PKCS#8 PEM), which
# the caller creates and removes; resign needs only index.key. stage also needs FP_PUSH_REPOSITORY, a registry on localhost,
# which dry-run starts. Optional: FP_PLAIN_HTTP=1 for a plain-HTTP registry, FP_PREVIOUS_SOURCE (the published tree,
# tools/release.py fetch), FP_PUBLISHER_KEY_ID (default org.fuzzypeanut.release-1, the platform's official release
# key ID), FP_SOURCE_DAYS (index validity, default 30) and FP_SOURCE_HOSTS (extra HTTPS hosts for registry
# redirects, space-separated).
#
# FP_RELEASE_ARCHITECTURES: the architectures a release must hold, exactly. Unset, it is amd64,arm64 and a missing
# ARM64 output fails. The Release workflow sets it to amd64 while ARM64 builds are paused until stable 1.0
# (https://github.com/fuzzypeanut/fuzzypeanut/issues/246): then stage, the referrers, the source index and the
# mirror each require exactly the AMD64 set and refuse an ARM64 output, and only a pre-1.0 development version
# (0.Y.Z-dev.N; inside the dry run, its 1.0.0-dryrun.N) is accepted. Any other value fails.
set -euo pipefail
umask 022
cd "$(dirname "${BASH_SOURCE[0]}")/.."
repo=$PWD
repository=ghcr.io/fuzzypeanut/mail
python=python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
# ORAS 1.4.0, Distribution registry 3 and Trivy, the digests the platform's release workflow uses.
oras_image=ghcr.io/oras-project/oras@sha256:5fabb4e523de1781443c227fca62782a51aeacd044413c07f54dc64935d7f013
registry_image=registry@sha256:478f5cb50b0be69cec368703677c25cfc92f69b47dc35ad0d79f797f461f00d2
trivy_image=${FP_TRIVY_IMAGE:-aquasec/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36}
notices_type=application/vnd.fuzzypeanut.notices.v1+tar
trivy_type=application/vnd.fuzzypeanut.trivy.v1+json
mounts=(-v "$repo:$repo:ro")
# Adds PATH (at the same path, MODE ro or read-write) to the containers' mounts once; Docker refuses a repeated one.
volume() {
    local existing
    for existing in "${mounts[@]}"; do [[ "$existing" != "$1:$1"* ]] || return 0; done
    mounts+=(-v "$1:$1${2:+:$2}")
}

say() { printf '==> %s\n' "$*"; }
fail() { printf 'Error: %s\n' "$*" >&2; exit 1; }
# fuzzypeanut/fuzzypeanut#246. Only this explicit setting narrows a release; a partial build never does.
release_arches=${FP_RELEASE_ARCHITECTURES-amd64,arm64}
case "$release_arches" in
    amd64,arm64) architectures=(amd64 arm64) ;;
    amd64) architectures=(amd64) ;;
    *) fail 'FP_RELEASE_ARCHITECTURES must be amd64 or amd64,arm64.' ;;
esac
# A rehearsal is the dry run only: dry_run marks it, and it counts only while the push target is a loopback
# plain-HTTP registry, so the mark alone can never carry a rehearsal version to a real registry.
rehearsal=()
rehearsing() {
    [[ "${FP_RELEASE_REHEARSAL:-}" == 1 && "${FP_PLAIN_HTTP:-0}" == 1 &&
        "${FP_PUSH_REPOSITORY:-}" =~ ^localhost:[0-9]+/ ]]
}
# Checked by stage before it reads a key. A "dryrun" version exists only in a rehearsal,
# whatever the scope. The reduced scope is for a pre-1.0 development version only: 0.Y.Z-dev.N, or the rehearsal's
# 1.0.0-dryrun.N (tools/release.py scope checks it again).
scoped_version() {
    local development='^0\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-dev\.(0|[1-9][0-9]*)$'
    if rehearsing; then
        rehearsal=(--rehearsal)
        development='^1\.0\.0-dryrun\.(0|[1-9][0-9]*)$'
    elif [[ "$1" == *dryrun* ]]; then
        fail "Version $1 is a rehearsal version: only release.sh dry-run stages it, to its loopback registry, and it is never published"
    fi
    [[ "$release_arches" == amd64,arm64 || "$1" =~ $development ]] ||
        fail "Version $1 is not a pre-1.0 development release, so it needs both architectures; unset FP_RELEASE_ARCHITECTURES (fuzzypeanut/fuzzypeanut#246)"
}
py() { docker run --rm --network none --user "$(id -u):$(id -g)" "${mounts[@]}" -w "$PWD" "$python" python -B "$@"; }
# PRD 0093 E-26 and E-34: no release carries, bundles or names an image of a hosting engine while the engine image
# lock holds a test-built entry or the licence review is not recorded and approved. The check reads the files that go
# into a release and the installation documents (its own list) and every PATH given, which is what a release
# produced: a file as it is, an archive by the files in it, an OCI image layout by what the image holds with its layers
# unpacked. stage asks three times: before a key is read, after the image is assembled and before it is copied
# anywhere, and at the end with the package, the module, the index and the operator's values. It ends with 3 while the gate is closed and nothing names such an image: Mail is then released without
# an engine, as every release so far. Anything else but 0 stops the release. Prints nothing unless it fails; gate
# holds its last line.
gate=
engine_gate() {
    local status=0 report
    report=$(py -I tools/engine/images.py release-gate "$repo" "$@" 2>&1) || status=$?
    case $status in
        0 | 3) gate=$(tail -n 1 <<<"$report") ;;
        *) printf '%s\n' "$report" >&2
           fail 'A release file, an installation document or a release artifact names an image of a hosting engine, or could not be read, while the engine gate is closed (PRD 0093 E-26, E-34)' ;;
    esac
}
field() { py -c 'import json, sys; value = json.load(open(sys.argv[1]))
for key in sys.argv[2:]: value = value[int(key)] if isinstance(value, list) else value[key]
print(value)' "$@"; }
# ORAS reads registry credentials from the Docker client configuration (docker login), read-only.
oras() {
    local config=${DOCKER_CONFIG:-$HOME/.docker}
    mkdir -p "$config"
    docker run --rm --network host --user "$(id -u):$(id -g)" -e HOME=/oras -v "$config:/oras/.docker:ro" \
        "${mounts[@]}" -w "$PWD" "$oras_image" "$@"
}
plain() { [[ "${FP_PLAIN_HTTP:-0}" != 1 ]] || printf '%s\n' "$1"; }

# Every Trivy exception needs an exp: date that has not passed (Trivy stops ignoring it on that date).
exceptions() {
    local line expiry
    while read -r line; do
        [[ -n "$line" && "$line" != \#* ]] || continue
        expiry=$(grep -oE 'exp:[0-9]{4}-[0-9]{2}-[0-9]{2}' <<<"$line") ||
            fail "tools/trivy-exceptions.txt: no exp: date in '$line'"
        [[ "${expiry#exp:}" > "$(date -u +%F)" ]] || fail "tools/trivy-exceptions.txt: '$line' has expired"
    done <tools/trivy-exceptions.txt
}

image() {
    [[ $# == 2 && ( "$1" == amd64 || "$1" == arm64 ) ]] || fail 'Usage: release.sh image amd64|arm64 OUT'
    exceptions
    local arch=$1 out revision layout platform source license_tools
    mkdir -p "$2"
    out=$(realpath "$2")
    revision=$(git rev-parse HEAD)
    export SOURCE_DATE_EPOCH
    SOURCE_DATE_EPOCH=$(git log -1 --format=%ct HEAD)
    say "Building linux/$arch from $revision"
    # The license texts of every crate in the binary, from the pinned platform's generator (platform PRD 0061, N-1 to
    # N-5), which refuses a crate without one. The image carries them and the same bundle is attached as a referrer.
    # The frontend module carries its own (web/notices.mjs).
    work=$(mktemp -d)
    builder=fp-release-$$
    trap 'docker buildx rm "$builder" >/dev/null 2>&1 || true; rm -rf -- "$work"' EXIT
    source=$work/source/components/mail
    mkdir -p "$source"
    git archive "$revision" | tar -xf - -C "$source"
    platform=$(field compat/suite.json platform commit)
    [[ "$platform" =~ ^[0-9a-f]{40}$ ]] || fail 'Invalid platform commit'
    git init -q "$work/platform"
    git -C "$work/platform" fetch -q --depth 1 https://github.com/fuzzypeanut/fuzzypeanut "$platform"
    license_tools=$work/platform-tools
    mkdir "$license_tools"
    git -C "$work/platform" archive FETCH_HEAD tools/distribution/notices.sh tools/distribution/notices | tar -xf - -C "$license_tools"
    cp "$source/LICENSE" "$source/NOTICE" "$work/source/"
    bash "$license_tools/tools/distribution/notices.sh" "$work/source" mail "$arch" "$work/notices"
    cp "$source/THIRD_PARTY_LICENSES.md" "$work/notices/"
    tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$SOURCE_DATE_EPOCH" -cf "$out/$arch.notices.tar" \
        -C "$work/notices" .
    printf '\nCOPY --from=fp-notices / /usr/share/licenses/fuzzypeanut/mail/\n' >>"$source/Dockerfile"
    docker buildx create --name "$builder" --driver docker-container >/dev/null
    docker buildx build --builder "$builder" --platform "linux/$arch" --provenance=mode=max --sbom=true \
        --label "org.opencontainers.image.revision=$revision" \
        --label org.opencontainers.image.licenses=Apache-2.0 \
        ${GITHUB_REPOSITORY:+--label "org.opencontainers.image.source=${GITHUB_SERVER_URL:-https://github.com}/$GITHUB_REPOSITORY"} \
        --build-context "fp-notices=$work/notices" \
        --output "type=oci,dest=$out/$arch.oci.tar,rewrite-timestamp=true" --target runtime -f "$source/Dockerfile" "$source"
    say "Scanning linux/$arch (HIGH and CRITICAL fail the release, except tools/trivy-exceptions.txt)"
    layout=$(mktemp -d)
    tar -xf "$out/$arch.oci.tar" -C "$layout"
    chmod -R a+rX "$layout"
    local status=0
    docker run --rm --cap-drop ALL --security-opt no-new-privileges -v "$layout:/image:ro" \
        -v "$repo/tools/trivy-exceptions.txt:/trivy-exceptions.txt:ro" "$trivy_image" \
        image --no-progress --input /image --scanners vuln --severity HIGH,CRITICAL --exit-code 1 --format json --list-all-pkgs \
        --ignorefile /trivy-exceptions.txt --show-suppressed >"$out/$arch.vulnerabilities.json" || status=$?
    rm -rf "$layout"
    # The findings, suppressed ones included, readable in the log.
    docker run --rm --cap-drop ALL --security-opt no-new-privileges --network none -v "$out:/out:ro" "$trivy_image" \
        convert --scanners vuln --format table --show-suppressed "/out/$arch.vulnerabilities.json" || ((status))
    ((status == 0)) || fail "Trivy found HIGH or CRITICAL vulnerabilities in linux/$arch"
    # The binary embeds its dependency list (cargo auditable, Dockerfile); a scan that saw no Rust crates proves nothing.
    volume "$out" ro
    local crates
    crates=$(py -c 'import json, sys
print(sum(len(r.get("Packages") or []) for r in json.load(open(sys.argv[1])).get("Results") or [] if r.get("Type") == "rustbinary"))' \
        "$out/$arch.vulnerabilities.json")
    ((crates > 0)) || fail "Trivy saw no Rust crates in linux/$arch; was the binary built with cargo auditable?"
    say "Trivy scanned $crates Rust crates in linux/$arch"
    say "Built $out/$arch.oci.tar"
}

# Every tag is checked before it is pushed: absent, or already this release's digest (a rerun pushes nothing).
absent() {
    local descriptor error
    # shellcheck disable=SC2046
    if descriptor=$(oras manifest fetch $(plain --plain-http) --descriptor "$1" 2>"$out/guard.err"); then
        [[ "$(grep -oE 'sha256:[0-9a-f]{64}' <<<"$descriptor" | head -1)" == "$2" ]] || fail "$1 already exists with another digest"
        return 1
    fi
    error=$(cat "$out/guard.err")
    [[ "$error" =~ (not\ found|NOT_FOUND|NAME_UNKNOWN|MANIFEST_UNKNOWN|DENIED|denied) ]] || fail "$1: $error"
}

# The private key directory, which must hold each named key.
keys() {
    keys=$(realpath "${FP_RELEASE_KEYS:?Set FP_RELEASE_KEYS to the private key directory}")
    local name
    for name in "$@"; do [[ -f "$keys/$name" ]] || fail "FP_RELEASE_KEYS has no $name"; done
    volume "$keys" ro
}

# Searches the outputs for the private keys themselves.
no_key_material() {
    ! grep -rlF -f <(cat "$keys"/*.key | grep -hE '^[A-Za-z0-9+/=]{16,}$') "$@" ||
        fail 'Key material found in the release output'
}

# The values an operator confirms when adding the source and trusting the publisher (README, "Installing").
operator_values() {
    py -c 'import hashlib, json, subprocess, sys
from base64 import urlsafe_b64encode
def raw(key): return subprocess.run(["openssl", "pkey", "-in", key, "-pubout", "-outform", "DER"], check=True, capture_output=True).stdout[-32:]
manifest = json.load(open(sys.argv[1] + "/manifest.json"))
publisher, index = raw(sys.argv[2]), raw(sys.argv[3])
print(json.dumps({"pluginId": manifest["id"], "name": manifest["name"], "version": manifest["version"],
    "frontend": "frontend" in manifest, "publisher": manifest["publisher"], "namespace": manifest["publisher"],
    "keyId": manifest["integrity"]["keyId"], "publisherKey": urlsafe_b64encode(publisher).decode().rstrip("="),
    "publisherFingerprint": hashlib.sha256(publisher).hexdigest(), "indexFingerprint": hashlib.sha256(index).hexdigest()}, indent=2))' \
        "$out/package" "$keys/publisher.key" "$keys/index.key"
}

stage() {
    [[ $# == 4 && "$3" =~ ^[1-9][0-9]*$ ]] || fail 'Usage: release.sh stage ARTIFACTS VERSION SERIAL OUT'
    local artifacts version=$2 serial=$3 push digest arch previous=() hosts=() host archives=() extra
    scoped_version "$version"
    engine_gate
    artifacts=$(realpath "$1")
    mkdir -p "$4"
    out=$(realpath "$4")
    [[ ! -e "$out/site" ]] || fail "$out already holds a release"
    volume "$artifacts" ro; volume "$out"
    keys publisher.key index.key
    for arch in "${architectures[@]}"; do
        for file in oci.tar notices.tar vulnerabilities.json; do
            [[ -s "$artifacts/$arch.$file" ]] || fail "Missing $arch.$file in $artifacts"
        done
        archives+=("$artifacts/$arch.oci.tar")
    done
    # Exactly the required set: an output of an architecture outside the scope is refused, not dropped.
    for arch in amd64 arm64; do
        [[ " ${architectures[*]} " == *" $arch "* ]] && continue
        for extra in "$artifacts/$arch".*; do
            [[ ! -e "$extra" ]] || fail "$(basename "$extra") in $artifacts is outside FP_RELEASE_ARCHITECTURES=$release_arches"
        done
    done
    push=${FP_PUSH_REPOSITORY:-}
    [[ "$push" =~ ^localhost:[0-9]+/ ]] ||
        fail 'This repository publishes nothing: FP_PUSH_REPOSITORY must name a registry on localhost (platform PRD 0095, R-1)'

    say "Merging $release_arches into one image index ($version)"
    digest=$(py tools/release.py --architectures "$release_arches" "${rehearsal[@]}" merge "${archives[@]}" "$out/layout" "$version")
    # Before anything is copied anywhere: what this release would publish, read by its content. The assembled image
    # with every layer unpacked, its manifests, configurations and attestations, and the notices and the reports
    # that are attached to it. A layer that cannot be unpacked stops the release as a reference would.
    local published=("$out/layout")
    for arch in "${architectures[@]}"; do published+=("$artifacts/$arch.notices.tar" "$artifacts/$arch.vulnerabilities.json"); done
    engine_gate "${published[@]}"
    say "Hosting engine gate, with the assembled image's content and what is attached to it: $gate"
    printf '%s %s\n' "$push" "$digest" >"$out/image.txt"
    say "Pushing $push:$version ($digest) with its notice and Trivy referrers"
    if absent "$push:$version" "$digest"; then
        # shellcheck disable=SC2046
        oras cp --from-oci-layout "$out/layout:$version" $(plain --to-plain-http) "$push:$version" >/dev/null
    fi
    # Only the referrers the image does not have yet, so a rerun or a second tag of the same image adds none.
    local type file
    # shellcheck disable=SC2046
    oras discover $(plain --plain-http) --format json "$push@$digest" >"$out/referrers.json"
    while read -r type arch; do
        case $type in
            "$notices_type") file=$arch.notices.tar:application/x-tar ;;
            "$trivy_type") file=$arch.vulnerabilities.json:application/json ;;
            *) fail "Unknown referrer type $type" ;;
        esac
        # shellcheck disable=SC2046
        (cd "$artifacts" && oras attach $(plain --plain-http) --artifact-type "$type" \
            --annotation "org.fuzzypeanut.platform=linux/$arch" "$push@$digest" "$file" >/dev/null)
    done < <(py tools/release.py --architectures "$release_arches" referrers --missing "$out/referrers.json")
    # shellcheck disable=SC2046
    oras discover $(plain --plain-http) --format json "$push@$digest" >"$out/referrers.json"
    py tools/release.py --architectures "$release_arches" referrers "$out/referrers.json"

    say 'Building the frontend module'
    docker build -q -t "fp-release-web:$$" -f Web.Dockerfile . >/dev/null
    local container
    container=$(docker create "fp-release-web:$$" /none)
    docker cp "$container:/dist/main.js" "$out/main.js" >/dev/null
    docker rm "$container" >/dev/null
    docker image rm "fp-release-web:$$" >/dev/null

    say "Signing and verifying the package"
    py tools/release.py package --image "$repository@$digest" --frontend "$out/main.js" --version "$version" \
        --key "$keys/publisher.key" --key-id "${FP_PUBLISHER_KEY_ID:-org.fuzzypeanut.release-1}" --layout "$out/layout" \
        --out "$out/package"
    docker run --rm --network none --user "$(id -u):$(id -g)" -v "$keys:$keys:ro" -v "$out:$out" "$python" \
        openssl pkey -in "$keys/publisher.key" -pubout -out "$out/publisher.pem"
    py tools/release.py verify --package "$out/package" --public-key "$out/publisher.pem"

    say "Writing the signed source tree (serial $serial)"
    if [[ -n "${FP_PREVIOUS_SOURCE:-}" ]]; then
        local before
        before=$(realpath "$FP_PREVIOUS_SOURCE")
        volume "$before" ro
        previous=(--previous "$before")
    fi
    for host in ${FP_SOURCE_HOSTS:-}; do hosts+=(--host "$host"); done
    py tools/release.py --architectures "$release_arches" "${rehearsal[@]}" source --site "$out/site" --package "$out/package" --layout "$out/layout" --serial "$serial" \
        --index-key "$keys/index.key" --days "${FP_SOURCE_DAYS:-30}" --name "$(basename "$repository")" \
        "${previous[@]}" "${hosts[@]}"
    operator_values >"$out/operator.json"
    cp LICENSE NOTICE THIRD_PARTY_LICENSES.md "$out/package/"
    # What this release produced: the package files, the module, the source index and the operator's values.
    engine_gate "$out/package" "$out/main.js" "$out/site/index.json" "$out/operator.json"
    say "Hosting engine gate, with the release output: $gate"
    no_key_material "$out" "$artifacts"
    say "Staged $(field "$out/operator.json" pluginId) $version: $push@$digest"
}

resign() {
    [[ $# == 3 && "$2" =~ ^[1-9][0-9]*$ ]] || fail 'Usage: release.sh resign PREVIOUS SERIAL OUT'
    local previous
    previous=$(realpath "$1")
    mkdir -p "$3"
    out=$(realpath "$3")
    volume "$previous" ro; volume "$out"
    keys index.key
    py tools/release.py resign --site "$out/site" --previous "$previous" --serial "$2" --index-key "$keys/index.key" \
        --days "${FP_SOURCE_DAYS:-30}"
    no_key_material "$out"
}

mirror() {
    [[ $# == 1 ]] || fail 'Usage: release.sh mirror OUT'
    local push digest
    out=$(realpath "$1")
    volume "$out"
    read -r push digest <"$out/image.txt"
    rm -rf "$out/mirror"
    # shellcheck disable=SC2046
    oras cp $(plain --from-plain-http) "$push@$digest" --to-oci-layout "$out/mirror" >/dev/null
    cp -n "$out"/mirror/blobs/sha256/* "$out/site/blobs/sha256/"
    rm -rf "$out/mirror"
    ! rehearsing || rehearsal=(--rehearsal)
    py tools/release.py --architectures "$release_arches" "${rehearsal[@]}" mirrored --site "$out/site" --layout "$out/layout"
    say "Mirrored $push@$digest into $out/site"
}

dry_run() {
    [[ $# == 3 && "$2" =~ ^[1-9][0-9]*$ ]] || fail 'Usage: release.sh dry-run ARTIFACTS N OUT'
    local artifacts=$1 n=$2 work registry port base=1.0.0-dryrun status
    mkdir -p "$3"
    out=$(realpath "$3")
    work=$(mktemp -d)
    registry=fp-release-registry-$$
    # shellcheck disable=SC2064
    trap "docker rm -f '$registry' >/dev/null 2>&1 || true; rm -rf '$work'" EXIT
    say 'TEST ONLY: test keys made for this run and a throwaway local registry; nothing leaves this host'
    docker run -d --name "$registry" -p 127.0.0.1::5000 "$registry_image" >/dev/null
    port=$(docker port "$registry" 5000/tcp | head -1 | sed 's/.*://')
    install -d -m 700 "$work/keys"
    docker run --rm --network none --user "$(id -u):$(id -g)" -v "$work/keys:/keys" "$python" sh -ec '
        umask 077
        openssl genpkey -algorithm ED25519 -out /keys/publisher.key
        openssl genpkey -algorithm ED25519 -out /keys/index.key'
    export FP_RELEASE_KEYS=$work/keys FP_PLAIN_HTTP=1 FP_PUSH_REPOSITORY=localhost:$port/${repository#*/}
    export FP_RELEASE_REHEARSAL=1
    (stage "$artifacts" "$base.$n" "$n" "$work/first")
    FP_PREVIOUS_SOURCE=$work/first/site stage "$artifacts" "$base.$((n + 1))" "$((n + 1))" "$out"
    [[ "$(py -c 'import json, sys; print(" ".join(v["version"] for p in json.load(open(sys.argv[1]))["plugins"] for v in p["versions"]))' \
        "$out/site/index.json")" == "$base.$n $base.$((n + 1))" ]] || fail 'The second release did not carry the first forward'
    say 'PASS the second release lists both versions under a higher serial'
    status=0
    # A separate process, because errexit does not apply inside a subshell whose status is tested.
    (FP_PREVIOUS_SOURCE=$out/site bash tools/release.sh stage "$artifacts" "$base.$((n + 1))" "$((n + 2))" "$work/again") \
        >"$work/again.log" 2>&1 || status=$?
    [[ $status != 0 ]] && grep -q 'is already published' "$work/again.log" || { cat "$work/again.log"; fail 'A published version was reused'; }
    say 'PASS a published version cannot be released again'
    status=0
    (bash tools/release.sh resign "$out/site" "$((n + 1))" "$work/stale") >"$work/stale.log" 2>&1 || status=$?
    [[ $status != 0 ]] && grep -q 'does not exceed' "$work/stale.log" || { cat "$work/stale.log"; fail 'A serial went back'; }
    (resign "$out/site" "$((n + 2))" "$work/resigned")
    volume "$work" ro
    py -c 'import json, sys
before, after = (json.load(open(path)) for path in sys.argv[1:])
assert after["plugins"] == before["plugins"] and after["source"]["serial"] == before["source"]["serial"] + 1' \
        "$out/site/index.json" "$work/resigned/site/index.json" || fail 'Re-signing changed the listed versions'
    say 'PASS re-signing needs a higher serial and keeps every version'
    mirror "$out"
    keys publisher.key index.key
    operator_values >"$out/install.json"
    no_key_material "$out"
    rm -rf "$work"
    say "Dry run complete: $out/site is a signed source with the image mirrored; $out/install.json holds the test-only public values"
}

case "${1:-}" in
    image | stage | resign | mirror) command=$1; shift; "$command" "$@" ;;
    dry-run) shift; dry_run "$@" ;;
    engine-gate)
        shift
        paths=()
        for path in "$@"; do
            [[ -e "$path" ]] || fail "engine-gate: $path does not exist"
            paths+=("$(realpath "$path")")
            volume "${paths[-1]}" ro
        done
        engine_gate "${paths[@]}"
        say "$gate" ;;
    *) sed -n '2,/^set -euo pipefail$/p' "$0" | sed '$d' >&2; exit 2 ;;
esac
