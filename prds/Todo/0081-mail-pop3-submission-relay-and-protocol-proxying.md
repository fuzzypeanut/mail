# PRD 0081 — Native Mail: POP3, submission relay and protocol proxying

Status: **Not started; proposed 2026-12-22.** Part of the [native feature parity matrix](../mail-native-parity-matrix.md), the [catalog crosswalk](../mail-native-parity-catalog.md) and [platform 0058](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0058-integrated-mail-hosting.md) companion amendment.

## Goal

Deliver independently implemented, native Rust pop3, submission relay and protocol proxying capabilities to FP Mail as part of the owner-directed full Postfix, Dovecot CE and Rspamd parity target (this implementation PRD is proposed). Preserve the existing native Mail client and its external-provider workflow.

## Entry dependencies

[0079](./0079-mail-native-mailbox-storage-and-delivery.md), [0080](./0080-mail-imap-server-and-extensions.md). The owner-directed 0058 architecture, completed 0072 baseline (including recorded owner compatibility dispositions), and applicable 0066/0067 settings contract/permissions are prerequisites for hosting implementation. Follow Mail's 0052 R-7 cleanup and 0062–0065 requirements before hosting implementation. This repository is the only implementation source; do not modify or synchronize the former internal Mail tree. Inventory and planning remain independent of cleanup.

## Design and boundaries

POP compatibility is explicit opt-in and never weakens TLS/auth floors. Handle POP delete commit and stable UIDL, proxy and referral trust. Dovecot-specific binary protocol compatibility is a target disposition in 0072; use native typed private service APIs by default. BURL references only authorized IMAP URLs.

All work is proposed and unimplemented. Reuse existing qualified Rust libraries for cryptography, protocol and parser primitives when licensing permits; do not translate upstream program source or copy rules/data without license review. In this native implementation (Engine B) the three reference programs are pinned test oracles, never a dependency of a native part. They run in production only as Engine A, under PRD 0093. The native Mail client remains usable against external providers; hosted mode is separately enabled. Every operation reauthorizes with the platform, preserves org boundaries, validates revisions, fail-closes on missing required checks, emits content-free append-only audit and respects operator-owned secrets/egress. All setting declarations use 0066 settings v1; enforce effective values in background work and wire/API paths as well as UI. Higher levels must not be weakened by lower ones. Personal/private values and credentials must not be exposed by diagnostic responses. Use independent first-party service/workload boundaries as earned by tests; PostgreSQL relational ownership, approved event/cache/storage capabilities, signed packages, Compose and Helm are mandatory. Existing client contracts, tests and 0062–0067 obligations remain in force. Do not expose mail listeners publicly before production qualification.

## Requirements and verification

Each ID is required and maps back to the matrix. No claim of current support. Split grouped features and settings into independently testable upstream identifiers/manifest declarations as required by 0072. Where a row lists several controls, define each rule and value type independently; do not conflate resource grants with inherited preferences.

| ID | Required outcome | Server scope | Org scope | Personal scope | Rule | Verification |
| --- | --- | --- | --- | --- | --- | --- |
| MAIL-0081-01 | POP3 base transactions | POP listener enable policy and session bounds | allow/restrict POP access | own authorized sessions | limit | USER/PASS, STAT, LIST, RETR, DELE, NOOP, RSET, QUIT; deletion only committed during transition. |
| MAIL-0081-02 | POP3 extensions and migration | CAPA, UIDL identity format, TOP, STLS, PIPELINING and enhanced codes | stricter permitted POP settings | own mailbox preferences | override | Stable UIDLs across migration, POP3 SASL and old client fixtures; concurrent session rules. Disposition: D-6. |
| MAIL-0081-03 | POP3 maildrop presentation | default folder, dotstuff and CRLF semantics | retention constraints | own eligible leave-on-server client behavior | resource | Correct octet counts, dot-stuff, failed RETR and no accidental delete. |
| MAIL-0081-04 | Submission server extension BURL | SMTP submission, URLAUTH bounds, BURL | authorized identity and limits | use own eligible tokens | limit | BURL with IMAP URL fetch scoped and atomic; authorization denial no partial send. |
| MAIL-0081-05 | Protocol login proxy | approved IMAP/POP3/submission/LMTP/ManageSieve endpoints, loop caps | assign approved backend | - | resource | Forwarding params, backpressure and TLS, login referral, no tenant crossing. |
| MAIL-0081-06 | Proxy failover and referrals | routing profiles, health/connection limits | approved region/instance | - | resource | Login referral only approved endpoint; HAProxy/director-equivalent session affinity, no stale auth. |
| MAIL-0081-07 | Dovecot admin/auth/dict protocol interop | private compatibility endpoints, scoped service credentials | permitted scoped service use | - | resource | Wire-level compatibility chosen in 0072; no raw privileged socket accessible from browsers. Disposition: D-3. |


## Contracts and test evidence

- Own data and migrations; declare public endpoints/events and settings manifest only where relevant, with versioned validation/permissions and compatibility fixtures. Document durable state and idempotency before implementation.
- For every ID above, commit referenced test fixtures with positive and negative cases, realistic interface/protocol transcripts, explicit unsupported-feature/refusal cases and failure recovery. For settings, test every applicable level alone/together, merge/override/limit conflict and upper lock, direct API/worker enforcement, revision replay, removal/restoration and two-org isolation. Use synthetic test messages only.
- Run existing pinned Mail service/browser/performance compatibility suites as applicable, new focused containerized conformance/fuzz tests, and signed Compose/K3s tests when relevant. Record exact commands, images, outputs, skipped/unavailable cases and reference versions. No production or public network test before qualification. License review/dependency scans remain gates.
- Add a per-identifier evidence pointer and measured result. Keep this PRD in Todo until implementation and CI evidence pass; explicit owner approval is needed for a changed parity target/difference, not an agent waiver.

## Not in this increment

Other capabilities in the matrix remain mandatory in their owning PRDs. No wrapping of reference daemons inside the native implementation (Engine A, PRD 0093, is separate), hosted proprietary service requirement, legacy insecure behavior by default, UI cloning or removal of existing client functionality.
