# PRD 0079 — Native Mail: Native mailbox storage and delivery

Status: **Not started; proposed 2026-12-22.** Part of the [native feature parity matrix](../mail-native-parity-matrix.md), the [catalog crosswalk](../mail-native-parity-catalog.md) and [platform 0058](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0058-integrated-mail-hosting.md) companion amendment.

## Goal

Deliver independently implemented, native Rust native mailbox storage and delivery capabilities to FP Mail as part of the owner-directed full Postfix, Dovecot CE and Rspamd parity target (this implementation PRD is proposed). Preserve the existing native Mail client and its external-provider workflow.

## Entry dependencies

[0074](./0074-mail-authentication-and-channel-security.md), [0077](./0077-mail-durable-outbound-delivery-and-queue-engine.md). The owner-directed 0058 architecture, completed 0072 baseline (including recorded owner compatibility dispositions), and applicable 0066/0067 settings contract/permissions are prerequisites for hosting implementation. Follow Mail's 0052 R-7 cleanup and 0062–0065 requirements before hosting implementation. This repository is the only implementation source; do not modify or synchronize the former internal Mail tree. Inventory and planning remain independent of cleanup.

## Design and boundaries

Native store is Mail-owned with PostgreSQL metadata and approved durable blob backing if justified. Preserve byte identity, stable UIDs and atomic commit semantics. Upstream storage formats must have explicit operational/portable-interface disposition; legacy on-disk binary compatibility is not assumed. Any format conversion is verified by byte/hash, flags, dates and stable mapping, with clear failure. No shared-volume replication without consistency proof.

All work is proposed and unimplemented. Reuse existing qualified Rust libraries for cryptography, protocol and parser primitives when licensing permits; do not translate upstream program source or copy rules/data without license review. In this native implementation (Engine B) the three reference programs are pinned test oracles, never a dependency of a native part. They run in production only as Engine A, under PRD 0093. The native Mail client remains usable against external providers; hosted mode is separately enabled. Every operation reauthorizes with the platform, preserves org boundaries, validates revisions, fail-closes on missing required checks, emits content-free append-only audit and respects operator-owned secrets/egress. All setting declarations use 0066 settings v1; enforce effective values in background work and wire/API paths as well as UI. Higher levels must not be weakened by lower ones. Personal/private values and credentials must not be exposed by diagnostic responses. Use independent first-party service/workload boundaries as earned by tests; PostgreSQL relational ownership, approved event/cache/storage capabilities, signed packages, Compose and Helm are mandatory. Existing client contracts, tests and 0062–0067 obligations remain in force. Do not expose mail listeners publicly before production qualification.

## Requirements and verification

Each ID is required and maps back to the matrix. No claim of current support. Split grouped features and settings into independently testable upstream identifiers/manifest declarations as required by 0072. Where a row lists several controls, define each rule and value type independently; do not conflate resource grants with inherited preferences.

| ID | Required outcome | Server scope | Org scope | Personal scope | Rule | Verification |
| --- | --- | --- | --- | --- | --- | --- |
| MAIL-0079-01 | RFC message bytes and MIME metadata | original bytes, parser budgets, content address policy | allowed storage profiles | own message access | resource | Preserve exact raw message and normalized search metadata; bounded malformed MIME and charset parsing. |
| MAIL-0079-02 | Mailbox data model and transactions | storage/metadata durability policy | tenant storage assignment | own folders/mailbox state | resource | Atomic append/copy/move/expunge with committed blobs, UIDVALIDITY, UIDNEXT and modseq monotonic. |
| MAIL-0079-03 | IMAP namespaces and folder hierarchy | reserved names and delimiter defaults | approved shared and public namespaces | private hierarchy and subscriptions | resource | Unicode folders, rename/delete, reserved folders, duplicate collisions, cross-tenant negative tests. |
| MAIL-0079-04 | LMTP server and LDA | approved delivery endpoints and authority | accepted recipient domain policy | - | resource | LMTP per-recipient response, duplicate retry reconciliation and Sieve hook; local API equivalent. |
| MAIL-0079-05 | Message flags and keywords | supported flags and keyword limits | policy restrictions | own flags, read, starred, labels | resource | Concurrent stores, flags unchanged on rollback, keyword semantics across clients. |
| MAIL-0079-06 | Storage compression | approved fs/mail compression algorithms and budgets | storage policy selection | - | override | Round-trip compressed original bytes, bomb limits and migration across versions. |
| MAIL-0079-07 | Encryption at rest and mailbox keys | key custody, rotation, backup procedures | approved isolated key profiles | no key material shown; own recovery where supported | resource | Encrypt message/blob, rotate keys and restore; unauthorized tenant and corrupt ciphertext failures. |
| MAIL-0079-08 | Alternate storage tier and purge | hot/cold pool, migration/purge constraints | retention/tier policy | - | limit | Atomic altmove and purge; interruption recovery, no referenced blob loss. |
| MAIL-0079-09 | Dedupe and attachment single instance | tenant-scoped dedup and refcount policy | storage optimization policy | - | resource | Identical messages across tenant remain logically isolated; delete references safely. |
| MAIL-0079-10 | Maildir and mailbox format support | approved Maildir, mbox, sdbox/mdbox and import/export profile | migration selection | own portable import/export | resource | Read/write or lossless migration equivalence per owner decision, preserve bytes/date/UID mappings; no foreign DB coupling. Disposition: D-2. |
| MAIL-0079-11 | imapc and pop3c storage proxy behaviors | approved remote provider/format adapters | permitted backend selection | own externally hosted account | resource | Remote folder or POP mailbox proxy, cache coherence, disconnect and credentials isolation. |
| MAIL-0079-12 | Filesystem compatibility and NFS | storage provider, lock/fs consistency and recovery contract | approved storage pool | - | single | Validate atomic metadata/blob operations under supported provider; NFS compatibility decision, no unqualified shared-volume HA. Provisional answer: P-1 (NFS is not supported). |
| MAIL-0079-13 | Mailbox file security and AppArmor equivalence | sandbox, seccomp/AppArmor restrictions and approved storage pools | - | - | single | Rootless workload, confinement tests against unrelated paths and resources; documented backend-specific capabilities. |


## Contracts and test evidence

- Own data and migrations; declare public endpoints/events and settings manifest only where relevant, with versioned validation/permissions and compatibility fixtures. Document durable state and idempotency before implementation.
- For every ID above, commit referenced test fixtures with positive and negative cases, realistic interface/protocol transcripts, explicit unsupported-feature/refusal cases and failure recovery. For settings, test every applicable level alone/together, merge/override/limit conflict and upper lock, direct API/worker enforcement, revision replay, removal/restoration and two-org isolation. Use synthetic test messages only.
- Run existing pinned Mail service/browser/performance compatibility suites as applicable, new focused containerized conformance/fuzz tests, and signed Compose/K3s tests when relevant. Record exact commands, images, outputs, skipped/unavailable cases and reference versions. No production or public network test before qualification. License review/dependency scans remain gates.
- Add a per-identifier evidence pointer and measured result. Keep this PRD in Todo until implementation and CI evidence pass; explicit owner approval is needed for a changed parity target/difference, not an agent waiver.

## Not in this increment

Other capabilities in the matrix remain mandatory in their owning PRDs. No wrapping of reference daemons inside the native implementation (Engine A, PRD 0093, is separate), hosted proprietary service requirement, legacy insecure behavior by default, UI cloning or removal of existing client functionality.
