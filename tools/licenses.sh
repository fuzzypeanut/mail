#!/usr/bin/env bash
# Regenerate THIRD_PARTY_LICENSES.md and enforce the license policy. Runs Cargo and Python in pinned containers.
# Downloads crate metadata from crates.io and the pinned platform SDK from GitHub; sends nothing else.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
rust=rust@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578
python=python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/cargo-home"
# Cargo waits without end when a fetch from GitHub stalls. Normally this takes seconds. The limit runs in the container,
# so that nothing is left running after it.
metadata() {
    docker run --rm --user "$(id -u):$(id -g)" -e CARGO_HOME=/cargo -v "$work/cargo-home:/cargo" -v "$PWD:/src:ro" \
        -w /src "$rust" timeout --kill-after=10 180 \
        cargo metadata --locked --format-version 1 --filter-platform x86_64-unknown-linux-musl >"$work/cargo.json"
}
metadata || {
    status=$?
    # 124 and 137: the time limit. Any other failure would only repeat itself.
    [[ $status == 124 || $status == 137 ]] || exit "$status"
    echo 'Fetching crate metadata stalled for 3 minutes. Trying once more.' >&2
    metadata
}
docker run --rm --network none --user "$(id -u):$(id -g)" -v "$PWD:/src" -v "$work:/work:ro" "$python" \
    python -B /src/tools/licenses.py /work/cargo.json
