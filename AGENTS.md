# Mail: agent and contributor instructions

Mail is a FuzzyPeanut native application: a Rust service and workers that own their PostgreSQL schema and
connect members to their existing IMAP and SMTP providers, and a Svelte 5 module mounted by the Shell. It does
not currently run a mail server. PRD 0058 defines a separately gated, owner-directed optional mail-hosting
capability here, with two engines behind one interface (PRD 0093): Engine A runs pinned Postfix, Dovecot
CE/Pigeonhole and Rspamd containers that only Mail configures, and Engine B is the native Rust implementation
with functional parity (roadmap 0072–0092). The existing external provider client remains independent and is the
default. Neither engine may bypass the platform transition, owner compatibility decisions, licence review,
security qualification or production exposure gates. The core platform (Identity, Authorization, Registry, Gateway, Shell, the SDKs and the
design system) lives in the [platform repository](https://github.com/fuzzypeanut/fuzzypeanut). Read the
platform's AGENTS.md, SPECIFICATION.md and docs/security.md before changing behavior. They bind this repository too.

- Never weaken a security property to make a test pass: Authorization checks on every request, sealed
  account credentials, operator-approved mail destinations only, sanitized HTML in an isolated root, remote
  content fetched only by the service within its limits, content-free append-only audit, the Shell CSP.
- Public contracts and data ownership do not change in this repository without the matching platform
  change. No platform source is copied in: the SDK and design system are pinned to the platform commit in
  `compat/suite.json`, and `tests/compat.sh` fetches that platform for the tests.
- This repository is the sole authoritative implementation under PRD 0052. All application changes and application-specific tests land here only; the former internal platform copy is frozen pending removal (R-7). Platform integration consumes signed standalone artifacts through the plugin ecosystem. Do not mirror changes into the platform.
- PRDs for Mail are in `prds/` ([index](prds/README.md)). PRDs for the platform or several applications, the shared numbering
  and the execution order are in the platform repository.
- Migrations are forward-only and run with the migration role; the runtime role cannot change the schema.
- Everything runs in pinned containers: `docker build .`, `docker build -f Web.Dockerfile .`,
  `bash tests/compat.sh`, `bash tools/licenses.sh`. Never claim a check passed that you did not run.
- `parity/engine-images.json` records the hashes of `Cargo.toml`, `Cargo.lock`, `Dockerfile` and the hosting engine's agent. After a
  change of any of them, a dependency or Mail's version included, run `bash tools/engine-agent-inputs.sh` and commit it.
- Releases: every step is in `tools/release.sh` (README, "Releasing"). This
  repository publishes nothing; the platform does (platform PRD 0095, R-1). The Release
  workflow's dry run, with test-only keys, and its `install` jobs must stay green. A Trivy exception needs the
  owner's approval and an `exp:` date. The binary is built with `cargo auditable`, which embeds its dependency list so
  Trivy scans the Rust crates; the image step fails if Trivy sees none.
- Every compatibility bug becomes a regression test under `tests/compat/`, and its counterpart in each
  other repository involved (`compat/README.md`).
- Sign off every commit (`git commit -s`). Apache-2.0; keep `THIRD_PARTY_LICENSES.md` current. Never commit
  secrets, keys, real deployment state or private addresses.
