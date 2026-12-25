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
RUN mkdir src && printf "fn main() {}\n" >src/main.rs
RUN target="$(uname -m)-unknown-linux-musl" && rustup target add "$target" && \
    CC=musl-gcc cargo auditable build --target "$target" --locked --release
COPY src src
COPY migrations migrations
RUN target="$(uname -m)-unknown-linux-musl" && touch src/main.rs && \
    CC=musl-gcc cargo auditable build --target "$target" --locked --release && \
    install -m 0555 "target/$target/release/fp-mail" /fp-mail

# Unit tests: `docker build --target test .` reuses the cached dependency layers above. The Engine A renderer is
# compared with its settings fixtures and their expected trees, and with the mounts of the hardening profile
# (PRD 0093); they are in this stage only.
FROM build AS test
COPY tests/engine/render-fixtures tests/engine/render-fixtures
COPY deploy/engine-a/hardening.json deploy/engine-a/hardening.json
RUN target="$(uname -m)-unknown-linux-musl" && CC=musl-gcc cargo test --target "$target" --locked --release

# Test only, for tests/engine-a.sh: the revision the renderer writes for one settings fixture, as the directory
# /rendered of this stage (docker build --target engine-a-rendered --build-arg FIXTURE=two-organizations .).
# The renderer writes no file; a test entry point writes what it returns. Nothing of this is in the runtime image.
FROM test AS engine-a-rendered
ARG FIXTURE=two-organizations
RUN target="$(uname -m)-unknown-linux-musl" && MAIL_RENDER_OUT=/rendered MAIL_RENDER_FIXTURE="$FIXTURE" CC=musl-gcc \
    cargo test --target "$target" --locked --release -- --ignored --exact engine::a::render::tests::write_a_fixture_revision

FROM scratch AS runtime
COPY --from=build /fp-mail /usr/local/bin/fp-mail
COPY LICENSE NOTICE THIRD_PARTY_LICENSES.md /usr/share/licenses/fp-mail/
USER 999:999
ENTRYPOINT ["/usr/local/bin/fp-mail"]
