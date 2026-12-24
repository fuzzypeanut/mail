# PRD 0087 — Native Mail: Reputation, greylisting and abuse controls

Status: **Not started; proposed 2026-12-22.** Part of the [native feature parity matrix](../mail-native-parity-matrix.md), the [catalog crosswalk](../mail-native-parity-catalog.md) and [platform 0058](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0058-integrated-mail-hosting.md) companion amendment.

## Goal

Deliver independently implemented, native Rust reputation, greylisting and abuse controls capabilities to FP Mail as part of the owner-directed full Postfix, Dovecot CE and Rspamd parity target (this implementation PRD is proposed). Preserve the existing native Mail client and its external-provider workflow.

## Entry dependencies

[0084](./0084-mail-spam-analysis-core-and-policy.md). The owner-directed 0058 architecture, completed 0072 baseline (including recorded owner compatibility dispositions), and applicable 0066/0067 settings contract/permissions are prerequisites for hosting implementation. Follow Mail's 0052 R-7 cleanup and 0062–0065 requirements before hosting implementation. This repository is the only implementation source; do not modify or synchronize the former internal Mail tree. Inventory and planning remain independent of cleanup.

## Design and boundaries

Use native shared counters and bounded DNS checks through approved egress paths; partition by tenant unless explicitly approved public/global signals. No external reputation service is mandatory to run. Personal soft-score exceptions cannot permit relay or override mandatory deny/malware policies. At SMTP DATA, do not reject all recipients due to one recipient's personal threshold. Test retry windows deterministically with a test clock.

All work is proposed and unimplemented. Reuse existing qualified Rust libraries for cryptography, protocol and parser primitives when licensing permits; do not translate upstream program source or copy rules/data without license review. In this native implementation (Engine B) the three reference programs are pinned test oracles, never a dependency of a native part. They run in production only as Engine A, under PRD 0093. The native Mail client remains usable against external providers; hosted mode is separately enabled. Every operation reauthorizes with the platform, preserves org boundaries, validates revisions, fail-closes on missing required checks, emits content-free append-only audit and respects operator-owned secrets/egress. All setting declarations use 0066 settings v1; enforce effective values in background work and wire/API paths as well as UI. Higher levels must not be weakened by lower ones. Personal/private values and credentials must not be exposed by diagnostic responses. Use independent first-party service/workload boundaries as earned by tests; PostgreSQL relational ownership, approved event/cache/storage capabilities, signed packages, Compose and Helm are mandatory. Existing client contracts, tests and 0062–0067 obligations remain in force. Do not expose mail listeners publicly before production qualification.

## Requirements and verification

Each ID is required and maps back to the matrix. No claim of current support. Split grouped features and settings into independently testable upstream identifiers/manifest declarations as required by 0072. Where a row lists several controls, define each rule and value type independently; do not conflate resource grants with inherited preferences.

| ID | Required outcome | Server scope | Org scope | Personal scope | Rule | Verification |
| --- | --- | --- | --- | --- | --- | --- |
| MAIL-0087-01 | DNS reputation lists | approved DNSBL/DNSWL/RBL, URIBL/SURBL providers, budgets and weights | additional approved lists and stricter thresholds | - | merge | Parallel lookups for peer/sender/domain/URL/email; synthetic DNS codes, NXDOMAIN, timeout and rate limits. |
| MAIL-0087-02 | ASN and geography | approved ASN/country data sources and scoring | own domain score policy | - | override | Deterministic lookups and cache, no location-based identity assertion; provider opt-in. |
| MAIL-0087-03 | Reputation module | keys, decay, scope, model budget | separate tenant reputation and allowed shared signals | optional own signal preferences | resource | IP/domain/URL/SPF/DKIM/custom keys, bounded update and poison/cross-tenant tests. |
| MAIL-0087-04 | Greylisting | enabled policy, triplet storage, retry window and exception bounds | stricter compatible policy | no prequeue veto | limit | 4xx then accepted after valid retry, expiry, IPv6 normalized, mixed recipients and HA counters. |
| MAIL-0087-05 | Rate limiting | global/leaky-bucket limits and hard tier | narrower per-domain/account/IP limits | lower self quota if allowed | limit | Concurrent counters atomic, selector buckets, burst, retry response and no cross-org quota interference. |
| MAIL-0087-06 | Known senders and replies | evidence/TTL policy and prevent toxic allow override | own verified sender/reply data | own prior correspondent signal | resource | Reply tracking and first-time sender markers; opaque correlation, no forged From trust, expiration. |
| MAIL-0087-07 | MX check | DNS/connectivity budgets and approved egress | stricter sender-domain policy | - | limit | Synthetic valid/invalid/unavailable MX probes; no scanning private ranges or unbounded probing. |
| MAIL-0087-08 | Spam traps | designated trap policy, no accidental normal mailbox | approved tenant trap addresses | - | resource | Trap messages train only approved scope; designated action and non-trap mail unaffected. |
| MAIL-0087-09 | p0f and network fingerprinting | operator approved passive signal adapter and privacy policy | optional narrower usage | - | resource | Mock trusted signal, not forged SMTP input; disabled by default and no raw packet capture in app. |
| MAIL-0087-10 | Personal sender block and multi-level rules | server block list on hosted domains | additional own-domain block list | own mailboxes block list | merge | 0067 full cases, IDNA and multiple From, separate envelope/header match semantics; per-recipient reject/defer vs Junk; mixed-recipient safety. |
| MAIL-0087-11 | DNS list provider modules and credentials | operator-approved zone feeds and secret refs | use approved tenant-scoped feeds | - | resource | Per-list return codes, retry, data minimization, DNS limits; no credentials exposed in diagnostics. |


## Contracts and test evidence

- Own data and migrations; declare public endpoints/events and settings manifest only where relevant, with versioned validation/permissions and compatibility fixtures. Document durable state and idempotency before implementation.
- For every ID above, commit referenced test fixtures with positive and negative cases, realistic interface/protocol transcripts, explicit unsupported-feature/refusal cases and failure recovery. For settings, test every applicable level alone/together, merge/override/limit conflict and upper lock, direct API/worker enforcement, revision replay, removal/restoration and two-org isolation. Use synthetic test messages only.
- Run existing pinned Mail service/browser/performance compatibility suites as applicable, new focused containerized conformance/fuzz tests, and signed Compose/K3s tests when relevant. Record exact commands, images, outputs, skipped/unavailable cases and reference versions. No production or public network test before qualification. License review/dependency scans remain gates.
- Add a per-identifier evidence pointer and measured result. Keep this PRD in Todo until implementation and CI evidence pass; explicit owner approval is needed for a changed parity target/difference, not an agent waiver.

## Not in this increment

Other capabilities in the matrix remain mandatory in their owning PRDs. No wrapping of reference daemons inside the native implementation (Engine A, PRD 0093, is separate), hosted proprietary service requirement, legacy insecure behavior by default, UI cloning or removal of existing client functionality.
