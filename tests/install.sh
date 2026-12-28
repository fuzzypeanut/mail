#!/usr/bin/env bash
# Installs this repository's dry-run Mail release on a FuzzyPeanut platform the way an operator does (PRD 0031): the
# platform's own Compose installer at the commit pinned in compat/suite.json, which installs its own build of Mail
# with the other default applications, then, in the Administrative Shell only, this release's signed source added by
# its index key fingerprint, its publisher key trusted for the org.fuzzypeanut namespace, the platform's Mail
# disabled and uninstalled with its data retained (a stateful application cannot change release in place), and Mail
# installed from this release with one confirmation (fetch, verification, admission, provisioning, enrollment and
# activation by the platform). It then checks that Mail serves through the Gateway: its API answers and reaches the
# retained data written before, and its signed module mounts in the workspace. Chromium drives the Shells.
#
#   bash tests/install.sh SOURCE
#
# SOURCE is the output of `tools/release.sh dry-run`: site/ (a signed source tree with the image mirrored) and
# install.json (the test-only values an operator confirms). CI ONLY: it installs a complete platform on this host
# (Compose project "fuzzypeanut", ports 8443 and 8444) and needs a disposable machine. It refuses to run unless
# CI=true. Optional: FP_BUILD_CACHE (BuildKit cache for the platform images, such as type=gha), FP_EVIDENCE.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
[[ "${CI:-}" == true ]] || { echo 'tests/install.sh installs a whole platform; it runs only in CI (CI=true).' >&2; exit 2; }
[[ $# == 1 && -s "$1/install.json" && -s "$1/site/index.json" ]] || { echo 'Usage: bash tests/install.sh SOURCE' >&2; exit 2; }
release=$(realpath "$1")
python=python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
suite() { sed -n "s/.*\"$1\": \"\([^\"]*\)\".*/\1/p" compat/suite.json | head -1; }
work=$(mktemp -d)
chmod 0755 "$work"
platform=$work/platform state=$work/state
export FP_HOME=$work/fuzzypeanut FP_CARGO_JOBS=4
evidence=${FP_EVIDENCE:-$work/evidence}
mkdir -p "$evidence" "$state"
step() { printf '\n== %s\n' "$*"; }

diagnostics() {
    [[ $? == 0 ]] && return
    bash "$platform/tools/installer/suite.sh" status || true
    for container in $(docker ps -aq --filter label=com.docker.compose.project=fuzzypeanut) \
                     $(docker ps -aq --filter label=fuzzypeanut.io/execution); do
        echo "== $(docker inspect --format '{{.Name}} {{.State.Status}}' "$container")"
        docker logs --tail 40 "$container" 2>&1 || true
    done
}
trap diagnostics EXIT

step "Platform $(suite commit)"
git init -q "$platform"
git -C "$platform" fetch -q --depth 1 "$(suite repository)" "$(suite commit)"
git -C "$platform" -c advice.detachedHead=false checkout -q FETCH_HEAD
# The installer signs locally built images by digest, which needs the containerd image store.
if ! docker info --format '{{json .DriverStatus}}' | grep -q io.containerd.snapshotter.v1; then
    if sudo test -f /etc/docker/daemon.json; then sudo cat /etc/docker/daemon.json; else echo '{}'; fi |
        docker run --rm -i --network none "$python" python -c 'import json, sys
config = json.load(sys.stdin); config.setdefault("features", {})["containerd-snapshotter"] = True; print(json.dumps(config))' \
        >"$work/daemon.json"
    sudo install -m 0644 "$work/daemon.json" /etc/docker/daemon.json
    sudo systemctl restart docker
fi
docker build -q -t fp-ci-browser:local -f "$platform/components/shell/tests/Dockerfile" "$platform/components/shell" >/dev/null

step 'Installing the platform with its own installer (Compose)'
started=$(date +%s)
# CI logs are public, and the installer ends with the first administrator's one-time enrollment invitation. The log gets
# the output without any line that is only such a 43-character token; the check fails if the invitation shows anyway.
bash "$platform/tools/installer/suite.sh" install 2>&1 | tee "$work/install.out" |
    sed -u -E '/^[[:space:]]*[A-Za-z0-9_-]{43}[[:space:]]*$/d' | tee "$work/install.log"
shown=0
grep -qF -f "$FP_HOME/runtime/credentials/enrollment-invitation" "$work/install.log" || shown=$?
[[ -s "$FP_HOME/runtime/credentials/enrollment-invitation" && $shown == 1 ]] ||
    { echo 'FAIL the log shows the enrollment invitation, or that could not be checked' >&2; exit 1; }
echo "PASS the platform installed in $(( $(date +%s) - started )) s"

step 'Publishing the Mail release source as a local directory source'
# What an operator does with a downloaded or mirrored source tree: copy it under the installation's sources
# directory, readable by the fetcher (group 999). Everything else happens in the Shells.
name=$(docker run --rm --network none -v "$release/install.json:/install.json:ro" "$python" \
    python -c 'import json; print(json.load(open("/install.json"))["pluginId"].rsplit(".", 1)[1])')
docker run --rm --network none -v "$release/site:/site:ro" -v "$FP_HOME/runtime/sources:/sources" "$python" sh -ec '
    target=/sources/$1
    rm -rf "$target"
    install -d -o "$2" -g 999 -m 0750 "$target" "$target/blobs" "$target/blobs/sha256"
    for blob in /site/blobs/sha256/*; do install -o "$2" -g 999 -m 0440 "$blob" "$target/blobs/sha256/"; done
    install -o "$2" -g 999 -m 0640 /site/index.json "$target/index.json"' sh "$name" "$(id -u)"
docker run --rm --network none -v "$release/install.json:/install.json:ro" "$python" python -c 'import json, sys
values = json.load(open("/install.json")); values["source"] = sys.argv[1]; values["architecture"] = sys.argv[2]
print(json.dumps(values))' "$name" "$(docker version --format '{{.Server.Arch}}')" >"$state/install.json"
install -m 0600 "$FP_HOME/runtime/credentials/enrollment-invitation" "$state/enrollment-invitation"

# Containers that start after a command returns attach network interfaces, and the host-network browser aborts a load
# with ERR_NETWORK_CHANGED when that happens mid-navigation: wait until Docker has reported no network event for 10 s.
settle() {
    local deadline=$((SECONDS + 120))
    while (( SECONDS < deadline )); do
        [[ -z $(docker events --since 10s --until "$(date +%s)" --filter type=network --format '{{.Action}}') ]] && return
        sleep 2
    done
}
browser() {
    settle
    docker run --rm --network host --shm-size 512m --user "$(id -u):$(id -g)" -e HOME=/tmp \
        --add-host fp-app.localhost:127.0.0.1 --add-host fp-admin.localhost:127.0.0.1 \
        -e FP_APP_ORIGIN=https://fp-app.localhost:8443 -e FP_ADMIN_ORIGIN=https://fp-admin.localhost:8444 \
        -e FP_ORGANIZATION=household -v "$state:/state" -v "$evidence:/evidence" \
        -v "$1:/fixture-test/test.mjs:ro" --entrypoint node fp-ci-browser:local /fixture-test/test.mjs "${@:2}"
}

step 'Enrolling the first administrator (the platform'"'"'s own browser test)'
browser "$platform/tools/installer/tests/suite-browser.mjs" enroll
step 'Adding the source, trusting the publisher and upgrading Mail in the Administrative Shell'
browser "$PWD/tests/install-browser.mjs"
printf '\nMail installed from its signed source over its retained data and serves through the Gateway.\n'
