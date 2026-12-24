# PRD 0078 — Native Mail: MTA transports and extension interfaces

Status: **Not started; proposed 2026-12-22.** Part of the [native feature parity matrix](../mail-native-parity-matrix.md), the [catalog crosswalk](../mail-native-parity-catalog.md) and [platform 0058](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0058-integrated-mail-hosting.md) companion amendment.

## Goal

Deliver independently implemented, native Rust mta transports and extension interfaces capabilities to FP Mail as part of the owner-directed full Postfix, Dovecot CE and Rspamd parity target (this implementation PRD is proposed). Preserve the existing native Mail client and its external-provider workflow.

## Entry dependencies

[0077](./0077-mail-durable-outbound-delivery-and-queue-engine.md). The owner-directed 0058 architecture, completed 0072 baseline (including recorded owner compatibility dispositions), and applicable 0066/0067 settings contract/permissions are prerequisites for hosting implementation. Follow Mail's 0052 R-7 cleanup and 0062–0065 requirements before hosting implementation. This repository is the only implementation source; do not modify or synchronize the former internal Mail tree. Inventory and planning remain independent of cleanup.

## Design and boundaries

Prefer native typed extension contracts over arbitrary host programs. Legacy UUCP/QMQP, local delivery modes, external Milter and maps remain on the ledger; if exact interface compatibility differs, document the equivalent and request owner disposition before claiming parity. Optional external services are never required for core hosting. No arbitrary command invocation from SMTP, plugins, tenants or personal settings.

All work is proposed and unimplemented. Reuse existing qualified Rust libraries for cryptography, protocol and parser primitives when licensing permits; do not translate upstream program source or copy rules/data without license review. In this native implementation (Engine B) the three reference programs are pinned test oracles, never a dependency of a native part. They run in production only as Engine A, under PRD 0093. The native Mail client remains usable against external providers; hosted mode is separately enabled. Every operation reauthorizes with the platform, preserves org boundaries, validates revisions, fail-closes on missing required checks, emits content-free append-only audit and respects operator-owned secrets/egress. All setting declarations use 0066 settings v1; enforce effective values in background work and wire/API paths as well as UI. Higher levels must not be weakened by lower ones. Personal/private values and credentials must not be exposed by diagnostic responses. Use independent first-party service/workload boundaries as earned by tests; PostgreSQL relational ownership, approved event/cache/storage capabilities, signed packages, Compose and Helm are mandatory. Existing client contracts, tests and 0062–0067 obligations remain in force. Do not expose mail listeners publicly before production qualification.

## Requirements and verification

Each ID is required and maps back to the matrix. No claim of current support. Split grouped features and settings into independently testable upstream identifiers/manifest declarations as required by 0072. Where a row lists several controls, define each rule and value type independently; do not conflate resource grants with inherited preferences.

| ID | Required outcome | Server scope | Org scope | Personal scope | Rule | Verification |
| --- | --- | --- | --- | --- | --- | --- |
| MAIL-0078-01 | Local delivery agent equivalence | native delivery strategy, mailbox-file compatibility profile | domain delivery choice | - | resource | Mailbox delivery/local alias semantics without requiring root or OS account access. |
| MAIL-0078-02 | SMTP/LMTP/virtual/error/discard transports | approved transport types | allowed routing choices | - | resource | Route each transport, intentional drop only explicit admin policy and audit; error status fixture. |
| MAIL-0078-03 | Pipe and external delivery | approved isolated workload/executable reference, no shell interpolation | authorized integration selection | - | resource | Equivalent safe extension contract; argv injection and privilege boundary tests. Exact arbitrary command support decision. Disposition: D-7. |
| MAIL-0078-04 | QMQP and ETRN legacy channels | disabled-by-default listeners and allowlists | scoped permitted use | - | limit | Protocol interoperability in isolated fixtures, no untrusted relay, bounded payloads. Disposition: D-5. |
| MAIL-0078-05 | UUCP and Maildrop-equivalent transport | opt-in legacy adapters or approved extension | authorized route use | - | resource | Representative legacy route delivery outcome and error propagation; explicit owner compatibility decision. Disposition: D-5. |
| MAIL-0078-06 | Before and after queue filters | approved filter pipeline, failure policy | additional tenant filters | own permitted mail rules after acceptance | merge | Filter exactly once at chosen stage; timeouts defer when mandatory; no queue reinjection loops. |
| MAIL-0078-07 | Milter client and external policy delegation | approved sockets/services, capability restrictions | approved policy/profile | - | resource | Milter negotiation, header/body edits, reject/tempfail/accept; SMTP policy request decisions validated with context and bounded duration. |
| MAIL-0078-08 | Header/body inspection | mandatory rules and action precedence | additional policy rules | own selective rules | merge | Decode-safe bounded matching; no upper-level deny bypass; exact test actions. |
| MAIL-0078-09 | Maps and delegated policy API | managed revision and authorized external table lookup | scoped maps | - | resource | Socketmap/TCP/API semantics with authenticated transport, atomic map updates; no arbitrary network access. Disposition: D-4. |
| MAIL-0078-10 | Multi-instance management | isolated namespaces, listener/queue/resource profiles | assigned domain/instance only | - | resource | Independent instances do not share spool or defaults accidentally; lifecycle and failure containment. |
| MAIL-0078-11 | Service lifecycle and spawn equivalence | declarative service definitions, per-worker limits and logs | assigned instance only | - | resource | master/spawn and postlogd behavior mapped to supervised workers; no arbitrary host process spawning. Disposition: D-7. |
| MAIL-0078-12 | Lookup database indexing and locking | approved database files/import, consistency, lock strategy | approved own maps | - | resource | postmap/postalias/postlock equivalent safe update/query/lock semantics and read-only imported legacy database formats; atomic publication. Disposition: D-4. |


## Contracts and test evidence

- Own data and migrations; declare public endpoints/events and settings manifest only where relevant, with versioned validation/permissions and compatibility fixtures. Document durable state and idempotency before implementation.
- For every ID above, commit referenced test fixtures with positive and negative cases, realistic interface/protocol transcripts, explicit unsupported-feature/refusal cases and failure recovery. For settings, test every applicable level alone/together, merge/override/limit conflict and upper lock, direct API/worker enforcement, revision replay, removal/restoration and two-org isolation. Use synthetic test messages only.
- Run existing pinned Mail service/browser/performance compatibility suites as applicable, new focused containerized conformance/fuzz tests, and signed Compose/K3s tests when relevant. Record exact commands, images, outputs, skipped/unavailable cases and reference versions. No production or public network test before qualification. License review/dependency scans remain gates.
- Add a per-identifier evidence pointer and measured result. Keep this PRD in Todo until implementation and CI evidence pass; explicit owner approval is needed for a changed parity target/difference, not an agent waiver.

## Not in this increment

Other capabilities in the matrix remain mandatory in their owning PRDs. No wrapping of reference daemons inside the native implementation (Engine A, PRD 0093, is separate), hosted proprietary service requirement, legacy insecure behavior by default, UI cloning or removal of existing client functionality.
