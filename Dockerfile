# Mail backend workload image: a static musl binary in an empty (scratch) image.
# Builds natively for the runner's architecture; CI builds linux/amd64, and linux/arm64 again after stable 1.0
# (fuzzypeanut/fuzzypeanut#246).
# Rust 1.100.1 (trixie): mail-parser 1.0 requires rustc 1.98 or later.
FROM rust@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578 AS build
RUN apt-get update && apt-get install -y --no-install-recommends musl-tools=1.2.5-3.1~deb13u1 && rm -rf /var/lib/apt/lists/*
ENV CARGO_BUILD_JOBS=4
# cargo-auditable (MIT OR Apache-2.0) embeds the dependency list in the binary so Trivy scans the Rust crates.
RUN cargo install --locked cargo-auditable@0.7.8
WORKDIR /src
# Build dependencies first (including the SDK at its pinned platform commit) so source edits reuse the layer.
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src/bin && printf "fn main() {}\n" >src/main.rs && cp src/main.rs src/bin/fp-mail-engine-agent.rs
RUN target="$(uname -m)-unknown-linux-musl" && rustup target add "$target" && \
    CC=musl-gcc cargo auditable build --target "$target" --locked --release
COPY src src
COPY migrations migrations
# The Engine A rendering allow-list is read into Mail when it is built: Mail checks a revision against it before staging (PRD 0093 E-4).
COPY parity/engine-a-allow-list.json parity/engine-a-allow-list.json
RUN target="$(uname -m)-unknown-linux-musl" && touch src/main.rs src/bin/fp-mail-engine-agent.rs && \
    CC=musl-gcc cargo auditable build --target "$target" --locked --release && \
    install -m 0555 "target/$target/release/fp-mail" /fp-mail && \
    install -m 0555 "target/$target/release/fp-mail-engine-agent" /fp-mail-engine-agent && install -d -m 0755 -o 65532 -g 65532 /agent

# Test only while the licence gate of PRD 0093 is closed: the image of the Engine A agent, one static binary and the
# empty directory its install step fills. The engine image lock names its build inputs; no release builds this stage.
# It stands before the test stages so that a builder that builds every earlier stage does not run them for it.
FROM scratch AS engine-a-agent
COPY --from=build /fp-mail-engine-agent /fp-mail-engine-agent
COPY --from=build --chown=65532:65532 /agent /agent
USER 65532:65532
ENTRYPOINT ["/fp-mail-engine-agent"]

# Unit tests: `docker build --target test .` reuses the cached dependency layers above. The Engine A renderer is
# compared with its settings fixtures and their expected trees (PRD 0093); they are in this stage only.
FROM build AS test
COPY tests/engine/render-fixtures tests/engine/render-fixtures
COPY tests/engine/allow-list-cases.json tests/engine/allow-list-cases.json
RUN target="$(uname -m)-unknown-linux-musl" && CC=musl-gcc cargo test --target "$target" --locked --release

# Test only, for tests/engine-a.sh: the revision the renderer writes for one settings fixture, as the directory
# /rendered of this stage (docker build --target engine-a-rendered --build-arg FIXTURE=two-organizations .).
# The renderer writes no file; a test entry point writes what it returns. Nothing of this is in the runtime image.
FROM test AS engine-a-rendered
ARG FIXTURE=two-organizations
RUN target="$(uname -m)-unknown-linux-musl" && MAIL_RENDER_OUT=/rendered MAIL_RENDER_FIXTURE="$FIXTURE" CC=musl-gcc \
    cargo test --target "$target" --locked --release -- --ignored --exact engine::a::render::tests::write_a_fixture_revision

# Test only, for tests/engine-a.sh: the unit-test binary of Mail by itself, to run the live cases of the Engine A
# adapter (src/engine/a/live.rs, ignored everywhere else) in a container on the harness's test network.
FROM test AS engine-a-live-build
RUN target="$(uname -m)-unknown-linux-musl" && CC=musl-gcc cargo test --target "$target" --locked --release --bin fp-mail --no-run && \
    install -m 0555 "$(find "target/$target/release" -type f -executable -name 'fp_mail-*' | head -n 1)" /fp-mail-tests
FROM scratch AS engine-a-live
COPY --from=engine-a-live-build /fp-mail-tests /fp-mail-tests

FROM scratch AS runtime
COPY --from=build /fp-mail /usr/local/bin/fp-mail
COPY LICENSE NOTICE THIRD_PARTY_LICENSES.md /usr/share/licenses/fp-mail/
USER 999:999
ENTRYPOINT ["/usr/local/bin/fp-mail"]
