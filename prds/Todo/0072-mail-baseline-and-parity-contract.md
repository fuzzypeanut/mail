# PRD 0072 — Native Mail: Baseline and parity contract

Status: **Not started; proposed 2026-12-22.** Part of the [native feature parity matrix](../mail-native-parity-matrix.md), the [catalog crosswalk](../mail-native-parity-catalog.md) and [platform 0058](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0058-integrated-mail-hosting.md) companion amendment.

## Goal

Deliver independently implemented, native Rust baseline and parity contract capabilities to FP Mail as part of the approved full Postfix, Dovecot CE and Rspamd parity target. Preserve the existing native Mail client and its external-provider workflow.

## Entry dependencies

None; owner review of companion platform 0058 amendment.. The approved 0058 amendment, parity baseline and applicable 0066/0067 settings contract/permissions are prerequisites for hosting implementation. Follow 0052 transition and 0062–0065 requirements; do not develop this against the soon-to-be removed duplicate Mail tree without coordinated transition.

## Design and boundaries

Freeze the exact target versions/build flags and produce a machine-readable source inventory of all Postfix configuration parameters, commands, daemon interfaces, map and transport types; Dovecot CE settings, capabilities/RFCs, plugins, auth schemes, formats, Sieve extensions and doveadm commands; Rspamd modules, rules/symbols, workers, options, commands, protocols, extension APIs and data formats. Use public docs/release metadata and runtime introspection in isolated test containers, not source translation. Record source locator and precise behavioral acceptance for every item; generate a bidirectional crosswalk with no orphan. Dynamic rule feeds freeze a versioned ruleset and version comparisons. Start with the supplied crosswalk, expand automatically, and reject unknown identifiers in CI. Owner confirms exact-vs-equivalent compatibility, optional historical modes, third-party extension boundaries, supported OS/container profiles and reference release patch floors. Record choices rather than shrink the denominator. Propose scoped target profiles for capacity, error budgets and fidelity before implementation. Do not block unrelated client features while the parity roadmap runs.

All work is proposed and unimplemented. Reuse existing qualified Rust libraries for cryptography, protocol and parser primitives when licensing permits; do not translate upstream program source, copy rules/data without license review or launch the three reference programs in production. They are allowed as pinned, disposable test oracles. The native Mail client remains usable against external providers; hosted mode is separately enabled. Every operation reauthorizes with the platform, preserves org boundaries, validates revisions, fail-closes on missing required checks, emits content-free append-only audit and respects operator-owned secrets/egress. All setting declarations use 0066 settings v1; enforce effective values in background work and wire/API paths as well as UI. Higher levels must not be weakened by lower ones. Personal/private values and credentials must not be exposed by diagnostic responses. Use independent first-party service/workload boundaries as earned by tests; PostgreSQL relational ownership, approved event/cache/storage capabilities, signed packages, Compose and Helm are mandatory. Existing client contracts, tests and 0062–0067 obligations remain in force. Do not expose mail listeners publicly before production qualification.

## Requirements and verification

Each ID is required and maps back to the matrix. No claim of current support. Split grouped features and settings into independently testable upstream identifiers/manifest declarations as required by 0072. Where a row lists several controls, define each rule and value type independently; do not conflate resource grants with inherited preferences.

| ID | Required outcome | Server scope | Org scope | Personal scope | Rule | Verification |
| --- | --- | --- | --- | --- | --- | --- |
| MAIL-0072-01 | Baseline versions and feature universe | frozen reference versions, supported builds, license inventory | - | - | single | Pin releases, hashes, upstream manifests; enumerate each option, module, command and capability and reject unassigned identifiers. |
| MAIL-0072-02 | Protocol and extension conformance | capability declarations, enabled protocol profiles | approved profile selection | - | limit | Run transcripts against reference versions and standards; do not advertise unsupported capabilities. |
| MAIL-0072-03 | Legacy compatibility boundary | compatibility profile and approved migration formats | migration choice | own import choice | override | Classify each CLI, config, API, plugin and storage format as native equivalent or exact interoperability; owner signs off on differences. |
| MAIL-0072-04 | Feature and policy traceability | declaration, revision, evidence | inspect applicable declarations | inspect own declarations | single | CI fails for missing matrix ID, owner, PRD, settings declaration, test, or explicit unresolved decision. |


## Contracts and test evidence

- Own data and migrations; declare public endpoints/events and settings manifest only where relevant, with versioned validation/permissions and compatibility fixtures. Document durable state and idempotency before implementation.
- For every ID above, commit referenced test fixtures with positive and negative cases, realistic interface/protocol transcripts, explicit unsupported-feature/refusal cases and failure recovery. For settings, test every applicable level alone/together, merge/override/limit conflict and upper lock, direct API/worker enforcement, revision replay, removal/restoration and two-org isolation. Use synthetic test messages only.
- Run existing pinned Mail service/browser/performance compatibility suites as applicable, new focused containerized conformance/fuzz tests, and signed Compose/K3s tests when relevant. Record exact commands, images, outputs, skipped/unavailable cases and reference versions. No production or public network test before qualification. License review/dependency scans remain gates.
- Add a per-identifier evidence pointer and measured result. Keep this PRD in Todo until implementation and CI evidence pass; explicit owner approval is needed for a changed parity target/difference, not an agent waiver.

## Not in this increment

Other capabilities in the matrix remain mandatory in their owning PRDs. No wrapping reference daemons, hosted proprietary service requirement, legacy insecure behavior by default, UI cloning or removal of existing client functionality.
