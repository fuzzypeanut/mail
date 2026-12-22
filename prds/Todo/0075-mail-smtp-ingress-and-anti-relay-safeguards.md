# PRD 0075 — Native Mail: SMTP ingress and anti-relay safeguards

Status: **Not started; proposed 2026-12-22.** Part of the [native feature parity matrix](../mail-native-parity-matrix.md), the [catalog crosswalk](../mail-native-parity-catalog.md) and [platform 0058](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0058-integrated-mail-hosting.md) companion amendment.

## Goal

Deliver independently implemented, native Rust smtp ingress and anti-relay safeguards capabilities to FP Mail as part of the approved full Postfix, Dovecot CE and Rspamd parity target. Preserve the existing native Mail client and its external-provider workflow.

## Entry dependencies

[0074](./0074-mail-authentication-and-channel-security.md). The approved 0058 amendment, parity baseline and applicable 0066/0067 settings contract/permissions are prerequisites for hosting implementation. Follow 0052 transition and 0062–0065 requirements; do not develop this against the soon-to-be removed duplicate Mail tree without coordinated transition.

## Design and boundaries

Implement a bounded protocol parser and per-connection/transaction state with an atomic handoff to the durable delivery queue. Do not advertise extensions until supported end to end. Separate authenticated submission from inbound federation and resolve valid recipients before acknowledging. Temporary dependencies return a 4xx, not fake successful delivery. Public-facing listeners stay disabled until 0092.

All work is proposed and unimplemented. Reuse existing qualified Rust libraries for cryptography, protocol and parser primitives when licensing permits; do not translate upstream program source, copy rules/data without license review or launch the three reference programs in production. They are allowed as pinned, disposable test oracles. The native Mail client remains usable against external providers; hosted mode is separately enabled. Every operation reauthorizes with the platform, preserves org boundaries, validates revisions, fail-closes on missing required checks, emits content-free append-only audit and respects operator-owned secrets/egress. All setting declarations use 0066 settings v1; enforce effective values in background work and wire/API paths as well as UI. Higher levels must not be weakened by lower ones. Personal/private values and credentials must not be exposed by diagnostic responses. Use independent first-party service/workload boundaries as earned by tests; PostgreSQL relational ownership, approved event/cache/storage capabilities, signed packages, Compose and Helm are mandatory. Existing client contracts, tests and 0062–0067 obligations remain in force. Do not expose mail listeners publicly before production qualification.

## Requirements and verification

Each ID is required and maps back to the matrix. No claim of current support. Split grouped features and settings into independently testable upstream identifiers/manifest declarations as required by 0072. Where a row lists several controls, define each rule and value type independently; do not conflate resource grants with inherited preferences.

| ID | Required outcome | Server scope | Org scope | Personal scope | Rule | Verification |
| --- | --- | --- | --- | --- | --- | --- |
| MAIL-0075-01 | SMTP protocol state machine | listener profiles and bounded limits | - | - | single | RFC 5321 SMTP conversations, malformed commands, sequencing, multiline replies, RSET/NOOP/QUIT and partial reads. |
| MAIL-0075-02 | Submission and relay separation | port 25 vs 465/587 and authentication baseline | restrict submission/relay use | authorized sending identities | limit | Unauthenticated external relay denied; hosted inbound accepted; authenticated submission identity bound. |
| MAIL-0075-03 | EHLO extensions and negotiation | supported extensions, per-listener options | restrict optional capabilities | - | limit | SIZE, PIPELINING, 8BITMIME, SMTPUTF8, CHUNKING/BDAT, DSN, STARTTLS, AUTH, enhanced status codes, REQUIRETLS. |
| MAIL-0075-04 | ESMTP internationalized addresses | SMTPUTF8 capability policy | domain address policy | valid international address usage | resource | Unicode headers and local-parts, IDNA and non-UTF8 peer fallback with safe diagnostics. |
| MAIL-0075-05 | DATA and BDAT framing | message/line size, request deadlines, throughput floors | smaller limits | - | limit | Fuzz framing, bare CR/LF, dot-stuffing, pipelining, smuggling and partial DATA; reject safely without truncating. |
| MAIL-0075-06 | SMTP client verification and postscreen | connection reputation, pregreeting, protocol checks | stricter compatible recipient policy | - | limit | Simulated improper clients, DNS list failures, greet/pipeline tests with bounded memory. |
| MAIL-0075-07 | Trusted proxy context | approved HAProxy v1/v2, XCLIENT, XFORWARD peers | - | - | single | Spoofed source headers rejected; configured upstream context accepted only on trusted private connections. |
| MAIL-0075-08 | Access restrictions | IP/CIDR/host/HELO/envelope/recipient rules | additional rules scoped to own hosted domains | own sender lists after acceptance | merge | Ordered decision tests including upper-level hard denies and mixed recipient organizations. |
| MAIL-0075-09 | Recipient validation and verify | privacy and bounded verification policy | accepted addresses/catch-all and restrictions | - | resource | Unknown recipient 5xx, temporary lookup 4xx; no directory enumeration or unsolicited verification backscatter. |
| MAIL-0075-10 | SMTP session anti-abuse | connect, error, recipient, request rate/max budgets | stricter account/domain limits | - | limit | Throttles preserve legitimate retry; stress, slowloris, invalid command and connection storm checks. |
| MAIL-0075-11 | Address command privacy | VRFY/EXPN/ETRN enable and access controls | restrict per own domains | - | limit | VRFY/EXPN cannot enumerate directory by default; ETRN only authorized; tests for permitted and refused use. |
| MAIL-0075-12 | Null reverse path and bounces | DSN acceptance and loop prevention | own domain policy | - | override | Accept valid null reverse path to valid recipient; no loops or misrouting across tenants. |


## Contracts and test evidence

- Own data and migrations; declare public endpoints/events and settings manifest only where relevant, with versioned validation/permissions and compatibility fixtures. Document durable state and idempotency before implementation.
- For every ID above, commit referenced test fixtures with positive and negative cases, realistic interface/protocol transcripts, explicit unsupported-feature/refusal cases and failure recovery. For settings, test every applicable level alone/together, merge/override/limit conflict and upper lock, direct API/worker enforcement, revision replay, removal/restoration and two-org isolation. Use synthetic test messages only.
- Run existing pinned Mail service/browser/performance compatibility suites as applicable, new focused containerized conformance/fuzz tests, and signed Compose/K3s tests when relevant. Record exact commands, images, outputs, skipped/unavailable cases and reference versions. No production or public network test before qualification. License review/dependency scans remain gates.
- Add a per-identifier evidence pointer and measured result. Keep this PRD in Todo until implementation and CI evidence pass; explicit owner approval is needed for a changed parity target/difference, not an agent waiver.

## Not in this increment

Other capabilities in the matrix remain mandatory in their owning PRDs. No wrapping reference daemons, hosted proprietary service requirement, legacy insecure behavior by default, UI cloning or removal of existing client functionality.
