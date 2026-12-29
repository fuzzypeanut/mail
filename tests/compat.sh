#!/usr/bin/env bash
# Platform compatibility (pinned suite manifest plus a scheduled run against the latest platform).
#   bash tests/compat.sh [pinned|latest] [all|service|browser|performance|hosted]
#     pinned   against the platform commit pinned in compat/suite.json (default)
#     latest   against the newest platform: its latest v* release tag, else main
#     service  Rust unit tests, the signed manifest against the platform schema, and the service suite with
#              the scoped group-membership phases
#     browser  the Mail module in Chromium under the Shell CSP against the real service
#     hosted   the service suite once more, with hosted mailboxes on Engine A (PRD 0093 E-11: the pinned Postfix, Dovecot
#              and Rspamd of tests/engine-a/harness.sh) in place of the GreenMail test server. Not part of all. It uses
#              the harness's network, so it does not run beside tests/engine-a.sh, and needs Docker's containerd image store
#     performance  the Dovecot workload (10,200 messages, 20 accounts) with Chromium frame timing
# Everything runs in pinned containers; the host needs only Docker (with Compose), bash, git and tar.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
mode=${1:-pinned}
suites=${2:-all}
rust=rust@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578
suite() { sed -n "s/.*\"$1\": \"\([^\"]*\)\".*/\1/p" compat/suite.json | head -1; }
repository=$(suite repository)
pinned=$(suite commit)
sdk_pin=$(sed -n 's/^fuzzypeanut-sdk = .*rev = "\([0-9a-f]*\)".*/\1/p' Cargo.toml)
design_pin=$(sed -n 's/^ARG FP_PLATFORM_COMMIT=\([0-9a-f]*\)$/\1/p' Web.Dockerfile)
work=$(mktemp -d "${TMPDIR:-/tmp}/fp-mail-compat.XXXXXXXX")
tag="fp-mail-compat-$(basename "$work" | cut -d . -f 2 | tr '[:upper:]' '[:lower:]')"
built=()
cleanup() {
    if ((${#built[@]})); then docker image rm --no-prune "${built[@]}" >/dev/null 2>&1 || true; fi
    rm -rf -- "$work" 2>/dev/null || docker run --rm --network none -v "$work:/work" --entrypoint sh "$rust" -c 'rm -rf /work/* /work/.[!.]*' || true
    rm -rf -- "$work" 2>/dev/null || true
}
trap cleanup EXIT
step() { printf '\n== %s\n' "$*"; }
# build ARGUMENTS: docker build, silent unless it fails. Docker without BuildKit keeps each step as an untagged image, the
# empty one for FROM scratch included, and shares them between builds. "docker image rm TAG" also deletes the untagged
# parents of that image, which another build on the machine may be using: so the test scripts remove with --no-prune. A
# build that loses such an image all the same is named, not retried.
build() {
    local output status=0
    output=$(docker build -q "$@" 2>&1) || status=$?
    if ((status)); then
        printf '%s\n' "$output" >&2
        if [[ "$output" == *'unable to find image'* ]]; then
            echo 'An untagged image that this build had made or taken from the cache was deleted meanwhile, by a docker image rm without --no-prune or an image prune on this machine: repeat the run.' >&2
        fi
    fi
    return "$status"
}
case "$suites" in all|service|browser|performance|hosted) ;; *) echo "usage: bash tests/compat.sh [pinned|latest] [all|service|browser|performance|hosted]" >&2; exit 2 ;; esac

case "$mode" in
    pinned)
        commit=$pinned
        [[ "$sdk_pin" == "$pinned" && "$design_pin" == "$pinned" ]] || {
            echo "FAIL Cargo.toml pins the SDK at $sdk_pin and Web.Dockerfile the design system at $design_pin,"
            echo "     but compat/suite.json pins the platform at $pinned"; exit 1; }
        echo "PASS the SDK and design-system pins match the suite manifest ($pinned)" ;;
    latest)
        latest=$(git ls-remote --tags --refs "$repository" 'v*' | sed 's|.*refs/tags/||' | sort -V | tail -1)
        if [[ -n "$latest" ]]; then
            # An annotated tag's peeled entry (^{}) names its commit; a lightweight tag names it directly.
            commit=$(git ls-remote "$repository" "refs/tags/$latest" "refs/tags/$latest^{}" | sort -k2 | tail -1 | cut -f1)
        else
            latest=main
            commit=$(git ls-remote "$repository" refs/heads/main | cut -f1)
        fi
        echo "Latest platform: $latest at $commit (pinned: $pinned)" ;;
    *) echo "usage: bash tests/compat.sh [pinned|latest] [all|service|browser|performance|hosted]" >&2; exit 2 ;;
esac
[[ "$commit" =~ ^[0-9a-f]{40}$ ]] || { echo "FAIL could not resolve the platform commit"; exit 1; }

step "Dependency boundary"
# PRD 0052 acceptance 3: no path, submodule or relative-copy dependency on the platform repository.
if grep -nE '(^|[{ ,])path *=' Cargo.toml || grep -nE '"(file|link):' package.json || [[ -e .gitmodules ]] \
    || [[ -e components ]] || [[ -e design-system ]]; then
    echo "FAIL Mail must not depend on platform source by path, copy or submodule"; exit 1
fi
echo "PASS no path, file or submodule dependencies and no copied platform source"

step "Platform $commit"
git init -q "$work/platform"
git -C "$work/platform" fetch -q --depth 1 "$repository" "$commit"
git -C "$work/platform" -c advice.detachedHead=false checkout -q FETCH_HEAD
echo "PASS fetched the platform at $commit"

step "Build Mail against the platform's SDK and design system at $commit"
mkdir "$work/src" "$work/cargo-home" "$work/dist"
tar --exclude=./.git --exclude=./target --exclude=./node_modules --exclude=./dist -cf - . | tar -x -C "$work/src"
if [[ "$commit" != "$sdk_pin" ]]; then
    sed -i "s|^\(fuzzypeanut-sdk = .*rev = \"\)[0-9a-f]*\"|\1$commit\"|" "$work/src/Cargo.toml"
    docker run --rm --user "$(id -u):$(id -g)" -e CARGO_HOME=/cargo -v "$work/cargo-home:/cargo" -v "$work/src:/src" -w /src \
        "$rust" cargo update -q -p fuzzypeanut-sdk
fi
build -t "$tag-mail" "$work/src"
built+=("$tag-mail")
build --build-arg "FP_PLATFORM_COMMIT=$commit" -f "$work/src/Web.Dockerfile" -t "$tag-web" "$work/src"
built+=("$tag-web")
cid=$(docker create "$tag-web" none)
docker cp "$cid:/dist/." "$work/dist/"
docker rm "$cid" >/dev/null
# A disposable Dockerfile copy bounds the platform build's parallelism without changing its release build.
awk '{print} /^FROM .* AS .*$/ {print "ENV CARGO_BUILD_JOBS=4"}' "$work/platform/components/authorization/Dockerfile" >"$work/authorization.Dockerfile"
build -f "$work/authorization.Dockerfile" -t "$tag-authorization" "$work/platform/components/authorization"
built+=("$tag-authorization")
echo "PASS built the Mail service and module and the platform's Authorization at $commit"
export FP_PLATFORM_DIR="$work/platform" FP_TEST_MAIL_IMAGE="$tag-mail" FP_TEST_AUTHORIZATION_IMAGE="$tag-authorization" \
    FP_TEST_DIST="$work/dist"

if [[ "$suites" == all || "$suites" == service ]]; then
    step "Rust unit tests"
    build --target test -t "$tag-test" "$work/src"
    built+=("$tag-test")
    # The same image runs the tests that need PostgreSQL inside the service suite (tests/run.sh).
    export FP_TEST_MAIL_UNIT_IMAGE="$tag-test"
    echo "PASS Mail unit tests with the SDK at $commit"

    step "Signed manifest against the platform's schema"
    bash tests/manifest.sh

    step "No engine selected: the check itself (PRD 0093 E-1)"
    bash tests/engine-none.sh self-test

    step "Service suite against Authorization and the PostgreSQL deployment at $commit (with group phases)"
    FP_TEST_GROUPS=1 bash tests/run.sh
fi

if [[ "$suites" == hosted ]]; then
    step "Service suite against hosted mailboxes on Engine A (with group phases)"
    build --target test -t "$tag-test" "$work/src"
    built+=("$tag-test")
    build --target engine-a-live -t "$tag-live" "$work/src"
    built+=("$tag-live")
    cid=$(docker create "$tag-live" none)
    docker cp -q "$cid:/fp-mail-tests" "$work/fp-mail-tests"
    docker rm "$cid" >/dev/null
    FP_TEST_MAIL_UNIT_IMAGE="$tag-test" FP_TEST_PROVIDER=engine-a FP_TEST_RENDERER="$work/fp-mail-tests" FP_TEST_GROUPS=1 bash tests/run.sh
fi

if [[ "$suites" == all || "$suites" == browser || "$suites" == performance ]]; then
    build -t "$tag-browser" -f "$work/platform/components/shell/tests/Dockerfile" "$work/platform/components/shell"
    built+=("$tag-browser")
fi
if [[ "$suites" == all || "$suites" == browser ]]; then
    step "Browser suite with the Shell's browser fixture at $commit"
    FP_TEST_SUITE=ui FP_TEST_BROWSER_IMAGE="$tag-browser" bash tests/run.sh
fi
if [[ "$suites" == all || "$suites" == performance ]]; then
    step "Performance suite (Dovecot) with the Shell's browser fixture at $commit"
    FP_TEST_SUITE=performance FP_TEST_BROWSER_IMAGE="$tag-browser" bash tests/run.sh
    step "Received messages that the database, the cleaner or the memory has no room for"
    FP_TEST_SUITE=received bash tests/run.sh
fi

step "Regression tests (tests/compat)"
count=0
for test in tests/compat/*.sh; do
    [[ -e "$test" ]] || continue
    FP_PLATFORM_COMMIT="$commit" FP_COMPAT_MODE="$mode" bash "$test"
    echo "PASS $test"
    count=$((count + 1))
done
echo "PASS $count compatibility regression tests"

echo
echo "NOT RUN installation of a released Mail by a released platform (Registry admission, controller reconcile):"
echo "        neither has published a release yet (PRD 0040, PRD 0052 R-5 and R-6)."
printf '\nCompatibility checks (%s) passed against platform %s (%s).\n' "$suites" "$commit" "$mode"
