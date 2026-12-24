# PRD 0082 — Native Mail: Sharing, quotas, retention and policy

Status: **Not started; proposed 2026-12-22.** Part of the [native feature parity matrix](../mail-native-parity-matrix.md), the [catalog crosswalk](../mail-native-parity-catalog.md) and [platform 0058](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0058-integrated-mail-hosting.md) companion amendment.

## Goal

Deliver independently implemented, native Rust sharing, quotas, retention and policy capabilities to FP Mail as part of the owner-directed full Postfix, Dovecot CE and Rspamd parity target (this implementation PRD is proposed). Preserve the existing native Mail client and its external-provider workflow.

## Entry dependencies

[0080](./0080-mail-imap-server-and-extensions.md). The owner-directed 0058 architecture, completed 0072 baseline (including recorded owner compatibility dispositions), and applicable 0066/0067 settings contract/permissions are prerequisites for hosting implementation. Follow Mail's 0052 R-7 cleanup and 0062–0065 requirements before hosting implementation. This repository is the only implementation source; do not modify or synchronize the former internal Mail tree. Inventory and planning remain independent of cleanup.

## Design and boundaries

Do not treat ACLs or individual quotas as inherited settings indiscriminately. Permissions apply to named resources and canonical identities; ceilings and defaults use settings v1. Destructive retention changes require explicit affected impact, confirmation, warning/grace, and restore testing consistent with Files policy; actual delay proposed for owner review (7 days). Shared mailbox personal behavior follows ownership and organization policy.

All work is proposed and unimplemented. Reuse existing qualified Rust libraries for cryptography, protocol and parser primitives when licensing permits; do not translate upstream program source or copy rules/data without license review. In this native implementation (Engine B) the three reference programs are pinned test oracles, never a dependency of a native part. They run in production only as Engine A, under PRD 0093. The native Mail client remains usable against external providers; hosted mode is separately enabled. Every operation reauthorizes with the platform, preserves org boundaries, validates revisions, fail-closes on missing required checks, emits content-free append-only audit and respects operator-owned secrets/egress. All setting declarations use 0066 settings v1; enforce effective values in background work and wire/API paths as well as UI. Higher levels must not be weakened by lower ones. Personal/private values and credentials must not be exposed by diagnostic responses. Use independent first-party service/workload boundaries as earned by tests; PostgreSQL relational ownership, approved event/cache/storage capabilities, signed packages, Compose and Helm are mandatory. Existing client contracts, tests and 0062–0067 obligations remain in force. Do not expose mail listeners publicly before production qualification.

## Requirements and verification

Each ID is required and maps back to the matrix. No claim of current support. Split grouped features and settings into independently testable upstream identifiers/manifest declarations as required by 0072. Where a row lists several controls, define each rule and value type independently; do not conflate resource grants with inherited preferences.

| ID | Required outcome | Server scope | Org scope | Personal scope | Rule | Verification |
| --- | --- | --- | --- | --- | --- | --- |
| MAIL-0082-01 | ACL and sharing | allowed ACL model and organization sharing caps | shared/public mailboxes and delegated rights | grant permitted rights on own mailbox | resource | RFC 4314 rights, inheritance, owner/group/global semantics, every operation reauthorized; no delegate send-as escalation. |
| MAIL-0082-02 | Mailbox quotas | maximum bytes, messages, folders and reserved overhead | per-member quota ceiling/allocations | view own usage and lower self limit if permitted | limit | IMAP QUOTA, LMTP over-quota, quota clone/usage export, concurrent appends, quota recalc and no partial message. |
| MAIL-0082-03 | Trash and lazy expunge | mandatory min/max retention, deletion safeguards | retention limits and trash policy | own eligible deletion and retention choice | limit | Trash and lazy-expunge behavior, auto expunge with confirmation/delay for tightened destructive policy, restore before purge. |
| MAIL-0082-04 | Virtual mailbox and views | query budgets and view capability | shared virtual definitions where permitted | own saved query/virtual folder | resource | Unread/smart folders reflect source without new copies; revoked rights remove results. |
| MAIL-0082-05 | Mailbox notifications | event and delivery bounds | approved notifications and suppressions | opt in/out and channel preferences | override | Notify, notify-status, push-notification and webhook equivalence; no content via unexpected channels. |
| MAIL-0082-06 | Mailbox welcome and last-login | default provisioning event and privacy limits | own welcome policy and administrative status | own session status | resource | Welcome action only once, last-login visible as permitted; no access to unrelated sessions. |
| MAIL-0082-07 | Shared mailbox actor rules | owner policy isolation and permission floor | shared mailbox management | personal block/rules for owned mailbox, not delegate | resource | Owner policies apply; delegates' personal filters never affect shared mailbox; same FP Mail semantics. |
| MAIL-0082-08 | Hosted vs cached data retention | separate retention declarations for hosted storage and external cache | retention caps/lower bounds | own supported preferences | limit | Existing 0067 cache cleanup never deletes on remote provider; hosted deletion distinct confirmation, grace period, audit. |


## Contracts and test evidence

- Own data and migrations; declare public endpoints/events and settings manifest only where relevant, with versioned validation/permissions and compatibility fixtures. Document durable state and idempotency before implementation.
- For every ID above, commit referenced test fixtures with positive and negative cases, realistic interface/protocol transcripts, explicit unsupported-feature/refusal cases and failure recovery. For settings, test every applicable level alone/together, merge/override/limit conflict and upper lock, direct API/worker enforcement, revision replay, removal/restoration and two-org isolation. Use synthetic test messages only.
- Run existing pinned Mail service/browser/performance compatibility suites as applicable, new focused containerized conformance/fuzz tests, and signed Compose/K3s tests when relevant. Record exact commands, images, outputs, skipped/unavailable cases and reference versions. No production or public network test before qualification. License review/dependency scans remain gates.
- Add a per-identifier evidence pointer and measured result. Keep this PRD in Todo until implementation and CI evidence pass; explicit owner approval is needed for a changed parity target/difference, not an agent waiver.

## Not in this increment

Other capabilities in the matrix remain mandatory in their owning PRDs. No wrapping of reference daemons inside the native implementation (Engine A, PRD 0093, is separate), hosted proprietary service requirement, legacy insecure behavior by default, UI cloning or removal of existing client functionality.
