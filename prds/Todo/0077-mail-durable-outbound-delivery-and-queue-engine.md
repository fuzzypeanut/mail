# PRD 0077 — Native Mail: Durable outbound delivery and queue engine

Status: **Not started; proposed 2026-12-22.** Part of the [native feature parity matrix](../mail-native-parity-matrix.md), the [catalog crosswalk](../mail-native-parity-catalog.md) and [platform 0058](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0058-integrated-mail-hosting.md) companion amendment.

## Goal

Deliver independently implemented, native Rust durable outbound delivery and queue engine capabilities to FP Mail as part of the approved full Postfix, Dovecot CE and Rspamd parity target. Preserve the existing native Mail client and its external-provider workflow.

## Entry dependencies

[0076](./0076-mail-address-rewriting-maps-and-routing.md). The approved 0058 amendment, parity baseline and applicable 0066/0067 settings contract/permissions are prerequisites for hosting implementation. Follow 0052 transition and 0062–0065 requirements; do not develop this against the soon-to-be removed duplicate Mail tree without coordinated transition.

## Design and boundaries

The queue is durable and recipient-specific. Worker leasing, replay guards, explicit ambiguity and retry policies are required. Do not claim exactly-once remote SMTP delivery, because a downstream acceptance response may be lost. Preserve existing 0062–0065 client semantics. Use approved event/broker/storage capabilities where necessary, without requiring third-party mail agents.

All work is proposed and unimplemented. Reuse existing qualified Rust libraries for cryptography, protocol and parser primitives when licensing permits; do not translate upstream program source, copy rules/data without license review or launch the three reference programs in production. They are allowed as pinned, disposable test oracles. The native Mail client remains usable against external providers; hosted mode is separately enabled. Every operation reauthorizes with the platform, preserves org boundaries, validates revisions, fail-closes on missing required checks, emits content-free append-only audit and respects operator-owned secrets/egress. All setting declarations use 0066 settings v1; enforce effective values in background work and wire/API paths as well as UI. Higher levels must not be weakened by lower ones. Personal/private values and credentials must not be exposed by diagnostic responses. Use independent first-party service/workload boundaries as earned by tests; PostgreSQL relational ownership, approved event/cache/storage capabilities, signed packages, Compose and Helm are mandatory. Existing client contracts, tests and 0062–0067 obligations remain in force. Do not expose mail listeners publicly before production qualification.

## Requirements and verification

Each ID is required and maps back to the matrix. No claim of current support. Split grouped features and settings into independently testable upstream identifiers/manifest declarations as required by 0072. Where a row lists several controls, define each rule and value type independently; do not conflate resource grants with inherited preferences.

| ID | Required outcome | Server scope | Org scope | Personal scope | Rule | Verification |
| --- | --- | --- | --- | --- | --- | --- |
| MAIL-0077-01 | Durable acceptance and spool | durable volume policy, capacity and overflow response | quota limits | own outbox state | limit | Acknowledge 250 only after committed message and recipients; kill worker before/after commit; no acknowledged loss. |
| MAIL-0077-02 | Queue lifecycle | incoming/active/deferred/hold/bounce queues, scheduler tuning | view own queue status and bounded actions | view own sent status | resource | Crash recovery, transitions and per-recipient persistence; no silent deletes. |
| MAIL-0077-03 | Retry scheduling | min/max backoff, lifetime, retry jitter | stricter lifetime/approved profile | retry own eligible send | limit | Temporary error retries, permanent error terminal, retry after lost acknowledgement is reported ambiguous and handled explicitly. |
| MAIL-0077-04 | Fair delivery and concurrency | per-destination concurrency, dispatch, load shedding | quota/fairness weights | own sending cap | limit | No noisy-neighbor starvation, destination suspension and retry; load test with slow peer. |
| MAIL-0077-05 | SMTP and LMTP client | transport capabilities, timeout, source identity, pooled connection | permitted relay selection | - | override | SMTP/LMTP transcript including per-recipient outcomes, PIPELINING, SMTPUTF8, DSN, 8BITMIME, SIZE and BDAT where advertised. |
| MAIL-0077-06 | SMTP connection reuse | idle TTL, socket limits, cache allocation | capped concurrency | - | limit | Safe reuse across messages; no authenticated identity or tenant leakage. |
| MAIL-0077-07 | SMTP outbound authentication | approved relay credentials and SASL mechanisms | choose authorized secret reference | use own external provider account credentials only | resource | Auth success, bad credentials, tenant isolation, no plaintext fallback. |
| MAIL-0077-08 | Outbound TLS policy | TLS modes, min versions, DANE/DNSSEC, REQUIRETLS, trust, MTA-STS and exceptions | stricter domain/route policy | request require TLS when allowed | limit | Certificate/DANE failures defer, strict policy never silently downgrades, opportunistic Internet transport disclosed. |
| MAIL-0077-09 | TLS reporting | TLS-RPT scheduling, redact/report policy | own domain reports and approved destinations | - | resource | TLS failures counted accurately, report safe delivery and retention; synthetic peer. |
| MAIL-0077-10 | Delivery statuses and DSNs | bounce/defer/trace templates, status rewrite rules | approved language and branding | own delivery notifications | override | RFC DSN per recipient, null sender, no backscatter, template variables and enhanced codes. |
| MAIL-0077-11 | Delay warnings and double bounce | thresholds and postmaster routing | own administrative contact | own notification preference | override | Single notification per window; undeliverable DSN does not loop. |
| MAIL-0077-12 | Queue controls | list, inspect metadata, hold/release/retry/requeue/delete/flush | own org queue only if authorized | own cancel before handoff/retry per policy | resource | Stale queue token rejection, audit, destructive confirmation; no message exposure through default diagnostics. |
| MAIL-0077-13 | Local submission and queue injection | authenticated CLI/API and trusted internal submit endpoints | scoped application integration approval | native compose and submit | resource | Native and external submission share durable pipeline, idempotency and send authority; no setuid helper needed. |


## Contracts and test evidence

- Own data and migrations; declare public endpoints/events and settings manifest only where relevant, with versioned validation/permissions and compatibility fixtures. Document durable state and idempotency before implementation.
- For every ID above, commit referenced test fixtures with positive and negative cases, realistic interface/protocol transcripts, explicit unsupported-feature/refusal cases and failure recovery. For settings, test every applicable level alone/together, merge/override/limit conflict and upper lock, direct API/worker enforcement, revision replay, removal/restoration and two-org isolation. Use synthetic test messages only.
- Run existing pinned Mail service/browser/performance compatibility suites as applicable, new focused containerized conformance/fuzz tests, and signed Compose/K3s tests when relevant. Record exact commands, images, outputs, skipped/unavailable cases and reference versions. No production or public network test before qualification. License review/dependency scans remain gates.
- Add a per-identifier evidence pointer and measured result. Keep this PRD in Todo until implementation and CI evidence pass; explicit owner approval is needed for a changed parity target/difference, not an agent waiver.

## Not in this increment

Other capabilities in the matrix remain mandatory in their owning PRDs. No wrapping reference daemons, hosted proprietary service requirement, legacy insecure behavior by default, UI cloning or removal of existing client functionality.
