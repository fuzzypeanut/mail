# PRD 0075 — Native Mail: SMTP ingress and anti-relay safeguards

Status: **Not started; proposed 2026-12-22.** Part of the [native feature parity matrix](../mail-native-parity-matrix.md), the [catalog crosswalk](../mail-native-parity-catalog.md) and [platform 0058](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0058-integrated-mail-hosting.md) companion amendment.

## Goal

Deliver independently implemented, native Rust smtp ingress and anti-relay safeguards capabilities to FP Mail as part of the owner-directed full Postfix, Dovecot CE and Rspamd parity target (this implementation PRD is proposed). Preserve the existing native Mail client and its external-provider workflow.

## Entry dependencies

[0074](./0074-mail-authentication-and-channel-security.md) and [0077 stage A](./0077-mail-durable-outbound-delivery-and-queue-engine.md#stage-a--durable-acceptance-prerequisite-before-0075) (durable acceptance gate passed). The owner-directed 0058 architecture, completed 0072 baseline (including recorded owner compatibility dispositions), and applicable 0066/0067 settings contract/permissions are prerequisites for hosting implementation. Follow Mail's 0052 R-7 cleanup and 0062–0065 requirements before hosting implementation. This repository is the only implementation source; do not modify or synchronize the former internal Mail tree. Inventory and planning remain independent of cleanup.

## Design and boundaries

Implement a bounded protocol parser and per-connection/transaction state with an atomic handoff to the durable delivery queue. Do not advertise extensions until supported end to end. Separate authenticated submission from inbound federation and resolve valid recipients before acknowledging. Temporary dependencies return a 4xx, not fake successful delivery. Public-facing listeners stay disabled until 0092.

All work is proposed and unimplemented. Reuse existing qualified Rust libraries for cryptography, protocol and parser primitives when licensing permits; do not translate upstream program source or copy rules/data without license review. In this native implementation (Engine B) the three reference programs are pinned test oracles, never a dependency of a native part. They run in production only as Engine A, under PRD 0093. The native Mail client remains usable against external providers; hosted mode is separately enabled. Every operation reauthorizes with the platform, preserves org boundaries, validates revisions, fail-closes on missing required checks, emits content-free append-only audit and respects operator-owned secrets/egress. All setting declarations use 0066 settings v1; enforce effective values in background work and wire/API paths as well as UI. Higher levels must not be weakened by lower ones. Personal/private values and credentials must not be exposed by diagnostic responses. Use independent first-party service/workload boundaries as earned by tests; PostgreSQL relational ownership, approved event/cache/storage capabilities, signed packages, Compose and Helm are mandatory. Existing client contracts, tests and 0062–0067 obligations remain in force. Do not expose mail listeners publicly before production qualification.

## Stage I — ingress acceptance boundary (0075-I)

Use the real stage-A committed spool and recipient records, not a mock or future delivery worker, for the SMTP DATA/BDAT final response. Verify provisioned recipients using 0073's domain/address lifecycle and 0074 authority; 0076 completes advanced address rewriting/maps and routing. A 250 is forbidden until the accepted envelope, raw message and the complete accepted recipient set (including authorization/tenant and durable policy context) are durably committed. Return an appropriate 4xx/5xx on failure; never acknowledge a partial accepted-recipient commit. Kill the process before commit, after commit before reply and after reply; restart and prove durable recovery, no acknowledged loss, no cross-tenant access, and explicit ambiguous retry semantics.

Stage I is a separately recorded CI gate after 0077-A, not full 0075 completion. At this stage the accepted records remain in the private spool with dispatch disabled. Test only the ingress and acceptance contract in isolated containers; do not claim downstream delivery or advertise extensions/services needing later routing, retry, security, filtering or mailbox work. For such sub-identifiers record the owning dependency and pending integrated transcript; they remain required and must be verified by 0092. ETRN dispatch and other downstream effects are verified after 0077/0078; actual local delivery is verified after 0079. No public listeners until 0092.

## Completion — integrated ingress evidence

0076, 0077-B and 0084 may start after the 0075-I gate, not after full 0075 closure. Complete 0075 only after 0076, 0077, 0078, 0079, 0084, 0086 and 0087 provide the downstream routing, queue, transport, mailbox delivery and mail security dependencies. Re-run the complete required ingress capability transcripts (including extension advertisement, ETRN, policy and downstream error propagation); dependent evidence stays pending until that integration exists. If the frozen 0072 inventory identifies further dependencies, amend the stage DAG before implementation; keep 0092 as the complete integrated qualification gate. This stage split is not a waiver of any ingress ID.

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
| MAIL-0075-11 | Address command privacy | VRFY/EXPN/ETRN enable and access controls | restrict per own domains | - | limit | VRFY/EXPN cannot enumerate directory by default; ETRN only authorized; tests for permitted and refused use. Disposition: D-5. |
| MAIL-0075-12 | Null reverse path and bounces | DSN acceptance and loop prevention | own domain policy | - | override | Accept valid null reverse path to valid recipient; no loops or misrouting across tenants. |


## Contracts and test evidence

- Own data and migrations; declare public endpoints/events and settings manifest only where relevant, with versioned validation/permissions and compatibility fixtures. Document durable state and idempotency before implementation.
- For every ID above, commit referenced test fixtures with positive and negative cases, realistic interface/protocol transcripts, explicit unsupported-feature/refusal cases and failure recovery. For settings, test every applicable level alone/together, merge/override/limit conflict and upper lock, direct API/worker enforcement, revision replay, removal/restoration and two-org isolation. Use synthetic test messages only.
- Run existing pinned Mail service/browser/performance compatibility suites as applicable, new focused containerized conformance/fuzz tests, and signed Compose/K3s tests when relevant. Record exact commands, images, outputs, skipped/unavailable cases and reference versions. No production or public network test before qualification. License review/dependency scans remain gates.
- Add a per-identifier evidence pointer and measured result. Keep this PRD in Todo until implementation and CI evidence pass; explicit owner approval is needed for a changed parity target/difference, not an agent waiver.

## Not in this increment

Other capabilities in the matrix remain mandatory in their owning PRDs. No wrapping of reference daemons inside the native implementation (Engine A, PRD 0093, is separate), hosted proprietary service requirement, legacy insecure behavior by default, UI cloning or removal of existing client functionality.
