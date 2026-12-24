# PRD 0080 — Native Mail: IMAP server and extensions

Status: **Not started; proposed 2026-12-22.** Part of the [native feature parity matrix](../mail-native-parity-matrix.md), the [catalog crosswalk](../mail-native-parity-catalog.md) and [platform 0058](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0058-integrated-mail-hosting.md) companion amendment.

## Goal

Deliver independently implemented, native Rust imap server and extensions capabilities to FP Mail as part of the owner-directed full Postfix, Dovecot CE and Rspamd parity target (this implementation PRD is proposed). Preserve the existing native Mail client and its external-provider workflow.

## Entry dependencies

[0079](./0079-mail-native-mailbox-storage-and-delivery.md). The owner-directed 0058 architecture, completed 0072 baseline (including recorded owner compatibility dispositions), and applicable 0066/0067 settings contract/permissions are prerequisites for hosting implementation. Follow Mail's 0052 R-7 cleanup and 0062–0065 requirements before hosting implementation. This repository is the only implementation source; do not modify or synchronize the former internal Mail tree. Inventory and planning remain independent of cleanup.

## Design and boundaries

Capability advertisement is generated from verified server feature profile. Every RFC in the Dovecot CE summary (and extra tagged capabilities inventoried in 0072) needs positive, negative and concurrent transcripts. Imap metadata operations share the same authoritative native store with FP Mail. Test multiple independent clients and protocol fuzzer, plus stale/unauthorized live sessions.

All work is proposed and unimplemented. Reuse existing qualified Rust libraries for cryptography, protocol and parser primitives when licensing permits; do not translate upstream program source or copy rules/data without license review. In this native implementation (Engine B) the three reference programs are pinned test oracles, never a dependency of a native part. They run in production only as Engine A, under PRD 0093. The native Mail client remains usable against external providers; hosted mode is separately enabled. Every operation reauthorizes with the platform, preserves org boundaries, validates revisions, fail-closes on missing required checks, emits content-free append-only audit and respects operator-owned secrets/egress. All setting declarations use 0066 settings v1; enforce effective values in background work and wire/API paths as well as UI. Higher levels must not be weakened by lower ones. Personal/private values and credentials must not be exposed by diagnostic responses. Use independent first-party service/workload boundaries as earned by tests; PostgreSQL relational ownership, approved event/cache/storage capabilities, signed packages, Compose and Helm are mandatory. Existing client contracts, tests and 0062–0067 obligations remain in force. Do not expose mail listeners publicly before production qualification.

## Requirements and verification

Each ID is required and maps back to the matrix. No claim of current support. Split grouped features and settings into independently testable upstream identifiers/manifest declarations as required by 0072. Where a row lists several controls, define each rule and value type independently; do not conflate resource grants with inherited preferences.

| ID | Required outcome | Server scope | Org scope | Personal scope | Rule | Verification |
| --- | --- | --- | --- | --- | --- | --- |
| MAIL-0080-01 | IMAP state machine and base commands | enabled IMAP profile, timeouts and limits | restrict protocol use | clients authenticate to own mailboxes | limit | CAPABILITY, LOGIN/AUTH, SELECT/EXAMINE, FETCH, STORE, SEARCH, APPEND, COPY, EXPUNGE, LIST, STATUS, CLOSE and logout transcripts. |
| MAIL-0080-02 | Literals and IMAP framing | max literal/command and streaming budget | lower limits | - | limit | LITERAL+/LITERAL-, synchronizing literals, continuation, literal failure and parser fuzz. |
| MAIL-0080-03 | IMAP TLS and SASL-IR | secure IMAP listener and auth profile | stricter policy | own permitted client credentials | limit | STARTTLS, IMAPS, SASL initial response, auth state resets. |
| MAIL-0080-04 | UIDPLUS and stable IDs | supported protocol capability | - | - | single | APPENDUID, COPYUID, UID EXPUNGE and persistent UID semantics after crash. |
| MAIL-0080-05 | CONDSTORE and QRESYNC | modseq/history retention bounds | stricter history limits | sync own client | limit | Conditional STORE conflict; VANISHED and reconnect delta across workers. |
| MAIL-0080-06 | IDLE and NOTIFY | session and event limits | narrower quotas | own subscriptions and notify preference | limit | Reliable event delivery to clients across concurrent sessions, revoked access stops events. |
| MAIL-0080-07 | LIST extensions | supported LIST flags | - | subscriptions/special-use folder choices | resource | NAMESPACE, CHILDREN, LIST-EXTENDED, LIST-STATUS, SPECIAL-USE, MYRIGHTS, STATUS=SIZE and Important keyword/attribute. |
| MAIL-0080-08 | MULTIAPPEND, CATENATE, APPENDLIMIT and REPLACE | count and bytes limits | lower append limits | own append operations | limit | Atomic MULTIAPPEND; CATENATE authorized URLs; APPENDLIMIT responses and REPLACE consistency. |
| MAIL-0080-09 | BINARY, URLAUTH, URLFETCH | enabled URL auth scope, expiry and limits | narrower scope | authorize own permitted content | limit | BINARY decoding, extended URLFETCH/PARTIAL, scoped tokens and revocation. |
| MAIL-0080-10 | MOVE and UNSELECT | supported capabilities | - | own folder actions | resource | Atomic MOVE incl UID mapping and EXPUNGE behavior, UNSELECT without implicit expunge. |
| MAIL-0080-11 | ESEARCH and SAVE results | search limits and supported extensions | stricter query limits | own searches | limit | ESEARCH, SEARCHRES, WITHIN, CONTEXT=SEARCH/ESORT, partial results and SEARCH=MIMEPART documented subset. |
| MAIL-0080-12 | SORT, THREAD and fuzzy | sort/thread algorithms, FTS policy | query constraints | sort/thread own mail | resource | SORT, DISPLAY, THREAD, I18NLEVEL=1, FUZZY, international collation and bounded search. |
| MAIL-0080-13 | METADATA and ID | allowed shared metadata, size and identity disclosure | namespace metadata | private metadata | resource | METADATA scoped reads/writes and ID without leaking platform secrets. |
| MAIL-0080-14 | ENABLE, COMPRESS and response codes | supported extensions and compression budget | narrower profile | request supported options | limit | ENABLE, COMPRESS=DEFLATE, standardized response codes; decompression limits. |
| MAIL-0080-15 | SAVEDATE, PREVIEW and progress | preview caps and progress policy | privacy policy | own preview content | resource | SAVEDATE, PREVIEW, command progress notifications; no preview for inaccessible data. |
| MAIL-0080-16 | ACL, QUOTA and IMAPSIEVE interop | protocol exposure policy | delegated administration | own eligible mailbox ACL/quota/rules | resource | Wire extensions agree with 0082/0085; no advertised unsupported features. |
| MAIL-0080-17 | IMAP authenticated login referrals | approved referral routes and profile | approved org route | - | resource | RFC 2221 referrals and denied untrusted targets; may share proxy implementation with 0081. |


## Contracts and test evidence

- Own data and migrations; declare public endpoints/events and settings manifest only where relevant, with versioned validation/permissions and compatibility fixtures. Document durable state and idempotency before implementation.
- For every ID above, commit referenced test fixtures with positive and negative cases, realistic interface/protocol transcripts, explicit unsupported-feature/refusal cases and failure recovery. For settings, test every applicable level alone/together, merge/override/limit conflict and upper lock, direct API/worker enforcement, revision replay, removal/restoration and two-org isolation. Use synthetic test messages only.
- Run existing pinned Mail service/browser/performance compatibility suites as applicable, new focused containerized conformance/fuzz tests, and signed Compose/K3s tests when relevant. Record exact commands, images, outputs, skipped/unavailable cases and reference versions. No production or public network test before qualification. License review/dependency scans remain gates.
- Add a per-identifier evidence pointer and measured result. Keep this PRD in Todo until implementation and CI evidence pass; explicit owner approval is needed for a changed parity target/difference, not an agent waiver.

## Not in this increment

Other capabilities in the matrix remain mandatory in their owning PRDs. No wrapping of reference daemons inside the native implementation (Engine A, PRD 0093, is separate), hosted proprietary service requirement, legacy insecure behavior by default, UI cloning or removal of existing client functionality.
