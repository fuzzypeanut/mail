# PRD 0091 — Native Mail: Migration, recovery and format compatibility

Status: **Not started; proposed 2026-12-22.** Part of the [native feature parity matrix](../mail-native-parity-matrix.md), the [catalog crosswalk](../mail-native-parity-catalog.md) and [platform 0058](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0058-integrated-mail-hosting.md) companion amendment.

## Goal

Deliver independently implemented, native Rust migration, recovery and format compatibility capabilities to FP Mail as part of the owner-directed full Postfix, Dovecot CE and Rspamd parity target (this implementation PRD is proposed). Preserve the existing native Mail client and its external-provider workflow.

## Entry dependencies

[0079](./0079-mail-native-mailbox-storage-and-delivery.md), [0083](./0083-mail-search-indexing-and-repair.md), [0085](./0085-mail-sieve-and-native-mail-automation.md), [0088](./0088-mail-statistical-learning-and-fuzzy-scanning.md), [0090](./0090-mail-administrative-tooling-and-diagnosis.md). The owner-directed 0058 architecture, completed 0072 baseline (including recorded owner compatibility dispositions), and applicable 0066/0067 settings contract/permissions are prerequisites for hosting implementation. Follow Mail's 0052 R-7 cleanup and 0062–0065 requirements before hosting implementation. This repository is the only implementation source; do not modify or synchronize the former internal Mail tree. Inventory and planning remain independent of cleanup.

## Design and boundaries

Migration can import from the three reference services but never requires them in steady state. Reversible staged import, explicit freeze/cutover, source retention, checksum and count reconciliation; if a format is unsupported or lossy, stop/report and record disposition. Data recovery verifies original mail, identity, memberships, ACLs, stable mapping, policy, queue outcomes and keys. Never run imported scripts/config or expose plaintext secrets.

All work is proposed and unimplemented. Reuse existing qualified Rust libraries for cryptography, protocol and parser primitives when licensing permits; do not translate upstream program source or copy rules/data without license review. In this native implementation (Engine B) the three reference programs are pinned test oracles, never a dependency of a native part. They run in production only as Engine A, under PRD 0093. The native Mail client remains usable against external providers; hosted mode is separately enabled. Every operation reauthorizes with the platform, preserves org boundaries, validates revisions, fail-closes on missing required checks, emits content-free append-only audit and respects operator-owned secrets/egress. All setting declarations use 0066 settings v1; enforce effective values in background work and wire/API paths as well as UI. Higher levels must not be weakened by lower ones. Personal/private values and credentials must not be exposed by diagnostic responses. Use independent first-party service/workload boundaries as earned by tests; PostgreSQL relational ownership, approved event/cache/storage capabilities, signed packages, Compose and Helm are mandatory. Existing client contracts, tests and 0062–0067 obligations remain in force. Do not expose mail listeners publicly before production qualification.

## Requirements and verification

Each ID is required and maps back to the matrix. No claim of current support. Split grouped features and settings into independently testable upstream identifiers/manifest declarations as required by 0072. Where a row lists several controls, define each rule and value type independently; do not conflate resource grants with inherited preferences.

| ID | Required outcome | Server scope | Org scope | Personal scope | Rule | Verification |
| --- | --- | --- | --- | --- | --- | --- |
| MAIL-0091-01 | Mail import/export | supported migration profiles, capacity and retention guardrails | approved domain migration | own authorized import/export | resource | Maildir/mbox/dbox/IMAP/POP migration, original bytes and flags/dates/UIDL preservation or explicit mapping; divergence report. Disposition: D-2. |
| MAIL-0091-02 | Configuration and rule migration | Postfix main/master/maps, Dovecot config, Rspamd UCL and rules import profiles | own domain mapping review | own Sieve/preferences import | resource | Dry-run parses approved formats, marks every unsupported knob, secrets refs only, human review; no implicit config execution. |
| MAIL-0091-03 | Dsync and replication-equivalent tools | snapshot/sync protocol choices, staging, rollback bounds | approved tenant migration | - | resource | One/two-way synchronization, incremental change tracking, split-brain prevention and integrity check; exact dsync wire compatibility decision. Disposition: D-3. |
| MAIL-0091-04 | Sieve and spam model migration | allowed portable formats and safe training policy | own rule/model export/import | own rules and approved learn state | resource | Parse/import Sieve and model datasets; incompatible learned formats retrain with disclosed loss, no unsupported silent success. |
| MAIL-0091-05 | Backup and restore | encrypted backup, key custody and RPO/RTO policies | own retention/export and approved restore | own mailbox recover where allowed | resource | Restore queue, canonical metadata, blobs, policy revisions, keys refs/models; missed/duplicate messages and tenant access checked. |
| MAIL-0091-06 | Migration cutover and rollback | explicit freeze/dual-write boundaries, public DNS cutover and rollback approval | own impacted tenant acceptance | see status and preserve account settings | resource | Two-way external provider interoperability, integrity check, no destructive cleanup without separate consent. |
| MAIL-0091-07 | Legacy CLI/API compatibility | approved exact interfaces and disposition catalog | scoped tools | own operations only | resource | If required, test legacy clients/command transcripts; every difference owner-approved; not a fake 100% binary compatibility claim. Disposition: D-9. |


## Contracts and test evidence

- Own data and migrations; declare public endpoints/events and settings manifest only where relevant, with versioned validation/permissions and compatibility fixtures. Document durable state and idempotency before implementation.
- For every ID above, commit referenced test fixtures with positive and negative cases, realistic interface/protocol transcripts, explicit unsupported-feature/refusal cases and failure recovery. For settings, test every applicable level alone/together, merge/override/limit conflict and upper lock, direct API/worker enforcement, revision replay, removal/restoration and two-org isolation. Use synthetic test messages only.
- Run existing pinned Mail service/browser/performance compatibility suites as applicable, new focused containerized conformance/fuzz tests, and signed Compose/K3s tests when relevant. Record exact commands, images, outputs, skipped/unavailable cases and reference versions. No production or public network test before qualification. License review/dependency scans remain gates.
- Add a per-identifier evidence pointer and measured result. Keep this PRD in Todo until implementation and CI evidence pass; explicit owner approval is needed for a changed parity target/difference, not an agent waiver.

## Not in this increment

Other capabilities in the matrix remain mandatory in their owning PRDs. No wrapping of reference daemons inside the native implementation (Engine A, PRD 0093, is separate), hosted proprietary service requirement, legacy insecure behavior by default, UI cloning or removal of existing client functionality.
