# PRD 0077 — Native Mail: Durable outbound delivery and queue engine

Status: **Not started; proposed 2026-12-22.** Part of the [native feature parity matrix](../mail-native-parity-matrix.md), the [catalog crosswalk](../mail-native-parity-catalog.md) and [platform 0058](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0058-integrated-mail-hosting.md) companion amendment.

## Goal

Deliver independently implemented, native Rust durable outbound delivery and queue engine capabilities to FP Mail as part of the owner-directed full Postfix, Dovecot CE and Rspamd parity target (this implementation PRD is proposed). Preserve the existing native Mail client and its external-provider workflow.

## Entry dependencies

Stage A depends on [0074](./0074-mail-authentication-and-channel-security.md) (including 0073 provisioning); stage B and full 0077 closure depend on stage A, [0075-I ingress gate](./0075-mail-smtp-ingress-and-anti-relay-safeguards.md#stage-i--ingress-acceptance-boundary-0075-i) and [0076](./0076-mail-address-rewriting-maps-and-routing.md). Stage A is intentionally executed before 0075-I; full 0077 closure follows 0075-I and 0076 but does not depend on full 0075 closure. The owner-directed 0058 architecture, completed 0072 baseline (including recorded owner compatibility dispositions), and applicable 0066/0067 settings contract/permissions are prerequisites for hosting implementation. Follow Mail's 0052 R-7 cleanup and 0062–0065 requirements before hosting implementation. This repository is the only implementation source; do not modify or synchronize the former internal Mail tree. Inventory and planning remain independent of cleanup.

## Design and boundaries

The queue is durable and recipient-specific. Worker leasing, replay guards, explicit ambiguity and retry policies are required. Do not claim exactly-once remote SMTP delivery, because a downstream acceptance response may be lost. Preserve existing 0062–0065 client semantics. Use approved event/broker/storage capabilities where necessary, without requiring third-party mail agents.

All work is proposed and unimplemented. Reuse existing qualified Rust libraries for cryptography, protocol and parser primitives when licensing permits; do not translate upstream program source or copy rules/data without license review. In this native implementation (Engine B) the three reference programs are pinned test oracles, never a dependency of a native part. They run in production only as Engine A, under PRD 0093. The native Mail client remains usable against external providers; hosted mode is separately enabled. Every operation reauthorizes with the platform, preserves org boundaries, validates revisions, fail-closes on missing required checks, emits content-free append-only audit and respects operator-owned secrets/egress. All setting declarations use 0066 settings v1; enforce effective values in background work and wire/API paths as well as UI. Higher levels must not be weakened by lower ones. Personal/private values and credentials must not be exposed by diagnostic responses. Use independent first-party service/workload boundaries as earned by tests; PostgreSQL relational ownership, approved event/cache/storage capabilities, signed packages, Compose and Helm are mandatory. Existing client contracts, tests and 0062–0067 obligations remain in force. Do not expose mail listeners publicly before production qualification.

## Stage A — durable acceptance prerequisite before 0075

Implement MAIL-0077-01 and the persistence/restart-recovery subset of MAIL-0077-02 in a dedicated increment/branch of this PRD immediately after 0074 and before 0075. Use the Mail-owned durable store and real containerized dependencies. Define a bounded acceptance operation with authenticated source, stable envelope/recipient identifiers, tenant authorization and immutable raw message/policy revision. Atomically commit the message reference/bytes and complete accepted recipient set, including durable incoming queue state. Where blobs are separate, prove committed records never reference missing bytes and recover unreferenced partial uploads; quota reservations and failed acceptance cannot leak or acknowledge lost data. Do not acknowledge prior to a durable commit; failures return bounded temporary/permanent outcomes. Implement restart recovery of the incoming spool, retention and tenant-isolated inspection sufficient for verification. Dispatch is disabled.

Stage A evidence: assert all-or-nothing recipient acceptance, duplicate/ambiguous retry representation without promising exactly-once SMTP, committed bytes and recipient records after process/container kill and restart before/after the commit boundary, capacity failure without success, recovery of partial writes and two-org negative access. Test the real durable acceptance API directly before 0075; 0075 then drives that same API with SMTP transcripts and 250/4xx/5xx response checks. Record stage-A evidence as an explicit CI gate; stage A alone does not close MAIL-0077-01's SMTP transcript or all of MAIL-0077-02.

## Stage B — delivery and complete queue lifecycle after 0076

Implement the remaining MAIL-0077-02 scheduler/active/deferred/hold/bounce transitions plus MAIL-0077-03 through MAIL-0077-13. Integrate routing, dispatch, retry, outbound transport, DSNs, queue admin and acceptance transcripts. Stage B may test local delivery against an explicit isolated LMTP fixture until the actual mailbox delivery implementation in 0079; do not mark actual native mailbox delivery as verified before 0079 or enable a production delivery path. Carry downstream prerequisites into the final qualification gate, not as false passes. Full 0077 closure needs complete queue capability evidence, including the SMTP acceptance transcripts from 0075. Both stages retain the same capability IDs, ownership, settings mappings, and 0077 PRD number.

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

Other capabilities in the matrix remain mandatory in their owning PRDs. No wrapping of reference daemons inside the native implementation (Engine A, PRD 0093, is separate), hosted proprietary service requirement, legacy insecure behavior by default, UI cloning or removal of existing client functionality.
