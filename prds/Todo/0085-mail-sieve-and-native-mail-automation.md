# PRD 0085 — Native Mail: Sieve and native mail automation

Status: **Not started; proposed 2026-12-22.** Part of the [native feature parity matrix](../mail-native-parity-matrix.md), the [catalog crosswalk](../mail-native-parity-catalog.md) and [platform 0058](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0058-integrated-mail-hosting.md) companion amendment.

## Goal

Deliver independently implemented, native Rust sieve and native mail automation capabilities to FP Mail as part of the owner-directed full Postfix, Dovecot CE and Rspamd parity target (this implementation PRD is proposed). Preserve the existing native Mail client and its external-provider workflow.

## Entry dependencies

[0082](./0082-mail-sharing-quotas-retention-and-policy.md), [0084](./0084-mail-spam-analysis-core-and-policy.md). The owner-directed 0058 architecture, completed 0072 baseline (including recorded owner compatibility dispositions), and applicable 0066/0067 settings contract/permissions are prerequisites for hosting implementation. Follow Mail's 0052 R-7 cleanup and 0062–0065 requirements before hosting implementation. This repository is the only implementation source; do not modify or synchronize the former internal Mail tree. Inventory and planning remain independent of cleanup.

## Design and boundaries

The interpreter and delivery automation are native Rust with bounded parsing, evaluation steps, recursion, output and event loops. Admin scripts cannot access other tenants' mailbox context. Personal scripts may not bypass earlier blocks, quarantine, hard authentication/relay policy or execute arbitrary host commands. Use 0084 for spamtest/virustest; interoperate via ManageSieve. Current native Mail rules remain supported.

All work is proposed and unimplemented. Reuse existing qualified Rust libraries for cryptography, protocol and parser primitives when licensing permits; do not translate upstream program source or copy rules/data without license review. In this native implementation (Engine B) the three reference programs are pinned test oracles, never a dependency of a native part. They run in production only as Engine A, under PRD 0093. The native Mail client remains usable against external providers; hosted mode is separately enabled. Every operation reauthorizes with the platform, preserves org boundaries, validates revisions, fail-closes on missing required checks, emits content-free append-only audit and respects operator-owned secrets/egress. All setting declarations use 0066 settings v1; enforce effective values in background work and wire/API paths as well as UI. Higher levels must not be weakened by lower ones. Personal/private values and credentials must not be exposed by diagnostic responses. Use independent first-party service/workload boundaries as earned by tests; PostgreSQL relational ownership, approved event/cache/storage capabilities, signed packages, Compose and Helm are mandatory. Existing client contracts, tests and 0062–0067 obligations remain in force. Do not expose mail listeners publicly before production qualification.

## Requirements and verification

Each ID is required and maps back to the matrix. No claim of current support. Split grouped features and settings into independently testable upstream identifiers/manifest declarations as required by 0072. Where a row lists several controls, define each rule and value type independently; do not conflate resource grants with inherited preferences.

| ID | Required outcome | Server scope | Org scope | Personal scope | Rule | Verification |
| --- | --- | --- | --- | --- | --- | --- |
| MAIL-0085-01 | Sieve language and execution | enabled extensions, sandbox budget and mandatory rules | tenant scripts in approved sandbox | own delivery scripts | resource | RFC 5228 syntax, compile/execute, keep/fileinto/redirect/discard/reject/stop and deterministic branching. |
| MAIL-0085-02 | Sieve tests and match types | supported tests, comparators and size bounds | additional rules | own tests on sender/recipient/header/body/address/envelope/date/size | resource | RFC vectors incl contains/is/matches, regex, relational, MIME and Unicode; no uncontrolled eval. |
| MAIL-0085-03 | ManageSieve | listener, auth, max scripts and sizes | restrict access | upload/list/get/check/activate/delete own scripts | limit | Protocol interoperability and atomic activation/version conflict handling. |
| MAIL-0085-04 | Variables and includes | global read-only approved modules, recursion/size caps | tenant include libraries | private variables/includes | resource | Variables/include/global and nested extensions; no tenant-cross include or infinite recursion. |
| MAIL-0085-05 | Duplicate and vacation | retention window, rate/loop protections | vacation templates/policy constraints | opt own vacation/reply interval | limit | Duplicate extension, vacation/vacation-seconds, loop and auto-submit protection, exact once response per eligible period. |
| MAIL-0085-06 | Editheader and conversions | protected routing/auth headers, extension capabilities | allowed transformations | eligible scripts modify non-protected headers | resource | Reject attempts to forge auth or signed envelope information; bounded transformations. |
| MAIL-0085-07 | Notifications and external lists | approved notification channels and list providers | approved tenant targets | opt in and define own permitted notifications | resource | enotify, extlists, spamtest/virustest integrate scan verdict; no secret/network escape. |
| MAIL-0085-08 | IMAPSIEVE and filter-sieve | allowed IMAP events, script runtime and budget | event-driven policy | own allowed scripts/training | resource | Flags/moves trigger scoped rules/training; no recursion, duplicate event replay or cross-tenant side effects. |
| MAIL-0085-09 | Sieve external program equivalent | approved isolated extension handlers only | pick authorized capability | no arbitrary shell execution | resource | Pipe/filter/execute equivalent approved adapter; no script host filesystem or shell. Owner review exact legacy semantics. Disposition: D-7. |
| MAIL-0085-10 | Native rules parity and action order | mandatory delivery/security rule stages | tenant rules with precedence | existing ordered rules and no duplicate evaluation | merge | Shared evaluator, 0067 blocks before personal rules; unknown diagnostic input returns unknown, no subject exposure. |
| MAIL-0085-11 | Script tooling | validation, safe test/dump/filter commands | test own tenant rules | simulate own script with supplied synthetic mail | resource | sievec/sieve-test/sieve-dump/sieve-filter equivalents; dry-run no side effects; no unauthorized message lookup. |


## Contracts and test evidence

- Own data and migrations; declare public endpoints/events and settings manifest only where relevant, with versioned validation/permissions and compatibility fixtures. Document durable state and idempotency before implementation.
- For every ID above, commit referenced test fixtures with positive and negative cases, realistic interface/protocol transcripts, explicit unsupported-feature/refusal cases and failure recovery. For settings, test every applicable level alone/together, merge/override/limit conflict and upper lock, direct API/worker enforcement, revision replay, removal/restoration and two-org isolation. Use synthetic test messages only.
- Run existing pinned Mail service/browser/performance compatibility suites as applicable, new focused containerized conformance/fuzz tests, and signed Compose/K3s tests when relevant. Record exact commands, images, outputs, skipped/unavailable cases and reference versions. No production or public network test before qualification. License review/dependency scans remain gates.
- Add a per-identifier evidence pointer and measured result. Keep this PRD in Todo until implementation and CI evidence pass; explicit owner approval is needed for a changed parity target/difference, not an agent waiver.

## Not in this increment

Other capabilities in the matrix remain mandatory in their owning PRDs. No wrapping of reference daemons inside the native implementation (Engine A, PRD 0093, is separate), hosted proprietary service requirement, legacy insecure behavior by default, UI cloning or removal of existing client functionality.
