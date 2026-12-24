# PRD 0090 — Native Mail: Administrative tooling and diagnosis

Status: **Not started; proposed 2026-12-22.** Part of the [native feature parity matrix](../mail-native-parity-matrix.md), the [catalog crosswalk](../mail-native-parity-catalog.md) and [platform 0058](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0058-integrated-mail-hosting.md) companion amendment.

## Goal

Deliver independently implemented, native Rust administrative tooling and diagnosis capabilities to FP Mail as part of the owner-directed full Postfix, Dovecot CE and Rspamd parity target (this implementation PRD is proposed). Preserve the existing native Mail client and its external-provider workflow.

## Entry dependencies

[0077](./0077-mail-durable-outbound-delivery-and-queue-engine.md), [0082](./0082-mail-sharing-quotas-retention-and-policy.md), [0084](./0084-mail-spam-analysis-core-and-policy.md), [0086](./0086-mail-mail-authentication-signing-and-reports.md). The owner-directed 0058 architecture, completed 0072 baseline (including recorded owner compatibility dispositions), and applicable 0066/0067 settings contract/permissions are prerequisites for hosting implementation. Follow Mail's 0052 R-7 cleanup and 0062–0065 requirements before hosting implementation. This repository is the only implementation source; do not modify or synchronize the former internal Mail tree. Inventory and planning remain independent of cleanup.

## Design and boundaries

Provide accessible native admin and personal interfaces and typed authorized API/CLI equivalents. Separate diagnose from modifying settings, queue release/delete, training, raw message inspection, key custody and service lifecycle. Audit operations and denials; general troubleshooting must expose reason/source but not message bodies/subjects/recipients or credential values. Explicit scoped content inspection is distinct from diagnosis. Preserve private setting behavior and single-org projection in 0066. CLI command equivalents are not unrestricted root access.

All work is proposed and unimplemented. Reuse existing qualified Rust libraries for cryptography, protocol and parser primitives when licensing permits; do not translate upstream program source or copy rules/data without license review. In this native implementation (Engine B) the three reference programs are pinned test oracles, never a dependency of a native part. They run in production only as Engine A, under PRD 0093. The native Mail client remains usable against external providers; hosted mode is separately enabled. Every operation reauthorizes with the platform, preserves org boundaries, validates revisions, fail-closes on missing required checks, emits content-free append-only audit and respects operator-owned secrets/egress. All setting declarations use 0066 settings v1; enforce effective values in background work and wire/API paths as well as UI. Higher levels must not be weakened by lower ones. Personal/private values and credentials must not be exposed by diagnostic responses. Use independent first-party service/workload boundaries as earned by tests; PostgreSQL relational ownership, approved event/cache/storage capabilities, signed packages, Compose and Helm are mandatory. Existing client contracts, tests and 0062–0067 obligations remain in force. Do not expose mail listeners publicly before production qualification.

## Requirements and verification

Each ID is required and maps back to the matrix. No claim of current support. Split grouped features and settings into independently testable upstream identifiers/manifest declarations as required by 0072. Where a row lists several controls, define each rule and value type independently; do not conflate resource grants with inherited preferences.

| ID | Required outcome | Server scope | Org scope | Personal scope | Rule | Verification |
| --- | --- | --- | --- | --- | --- | --- |
| MAIL-0090-01 | Unified administrative console | install-wide settings, health, instance lifecycle | own domain/member policies and health | personal settings and own status | resource | Central shell pages and app pages agree; 0066 single-org view, permission-specific raw responses. |
| MAIL-0090-02 | Delivery tracking and diagnosis | scoped trace permissions and minimal event retention | diagnose approved own org mail flow | own delivery trail and block reasons | resource | Correlate identifiers/SMTP status/queue events, no default body/subject exposure; exact outcomes not inferred. |
| MAIL-0090-03 | Effective settings diagnosis | audit and diagnosis permissions | member-effective policy view scoped to own org | see who queried and when | resource | 0066/0067 yes/no/can't tell, raw private fields absent; sensitive value hidden and every lookup audited. |
| MAIL-0090-04 | Queue command equivalents | mailq/postqueue/postsuper/postcat/postkick controls | authorized subset by tenant | own send status | resource | List/query/flush/hold/release/requeue/delete/metadata; stale ID and destructive confirmation, private content separately permissioned. |
| MAIL-0090-05 | Configuration command equivalents | postconf/postmap/postalias/postmulti/postfix-tls/postfix lifecycle and sendmail/newaliases/postdrop equivalents | scoped config/map lifecycle | authorized native send only | resource | Typed API/CLI validates, dry-runs, audits updates and formats output; exact legacy syntax gated by 0072. Disposition: D-9. |
| MAIL-0090-06 | Mailbox administration commands | doveadm equivalents for auth/user/who/kick/proxy/instance/service-status/stop | scoped account/session control | own sessions/device revoke | resource | No raw host command privilege; compare admin outcomes; stale sessions invalidated. |
| MAIL-0090-07 | Mailbox maintenance commands | ACL/altmove/backup/copy/dedupe/dict/dump/expunge/fetch/flags/resync/fs/fts/import/index/indexer/cryptokey/mailbox/move/purge/quota/rebuild/save/search/sync operation catalog | authorized tenant maintenance | own permitted actions | resource | Each documented operation tracked individually, safe bulk actions and no message content to general diagnosis. |
| MAIL-0090-08 | Rspamd controller and CLI equivalents | stat/graph/history/errors, configtest/configdump, control, rules/maps/actions, scan/train/fuzzy operations | own tenant history and rule management | own classification and train actions | resource | Native UI/CLI/API commands with equivalent capability, no raw Lua/host execution; permission-specific negative tests. |
| MAIL-0090-09 | Statistics and observability | OTel/Prometheus, error and resource budgets, logs | aggregated tenant metrics | own status | resource | Per-action/symbol, per-domain queue, protocol errors, cache/index, model stats; log redaction and bounded cardinality. |
| MAIL-0090-10 | Operational debug | bounded opt-in rawlog, debug, sysreport and event export permissions | approved own tenant metadata tracing | view own audit records | resource | Default content-free audit; payload trace separate incident access with consent/approval, expiry, encryption and audit. |
| MAIL-0090-11 | Settings changes and notifications | validate/revision/rollback and locked values | scoped edits and conflicts/confirmation | own settings edits and change notices | override | 5s new operation adoption, deterministic conflict vectors, user disclosure and revision concurrency. |
| MAIL-0090-12 | CLI log and system management | read-only log/system report and authorized lifecycle triggers | own bounded observability and lifecycle when delegated | - | resource | postlog, postkick, doveconf and sysreport equivalent diagnostics and lifecycle; no credential dump or host command. |
| MAIL-0090-13 | Controller access levels | separate view, edit, train, release, delete and security permissions | own tenant delegated roles | own explicit actions only | resource | Direct requests with each permission alone; no escalation through controller, API, CLI or browser. |
| MAIL-0090-14 | Event and notification integrations | approved event exporters/notification hooks | tenant-approved subscriptions and hooks | eligible own notifications | resource | Typed events, store/replay, expiry and bounded retry; counterpart to Dovecot events, mail-log, mail-lua, push-notification-lua. Disposition: D-1. |


## Contracts and test evidence

- Own data and migrations; declare public endpoints/events and settings manifest only where relevant, with versioned validation/permissions and compatibility fixtures. Document durable state and idempotency before implementation.
- For every ID above, commit referenced test fixtures with positive and negative cases, realistic interface/protocol transcripts, explicit unsupported-feature/refusal cases and failure recovery. For settings, test every applicable level alone/together, merge/override/limit conflict and upper lock, direct API/worker enforcement, revision replay, removal/restoration and two-org isolation. Use synthetic test messages only.
- Run existing pinned Mail service/browser/performance compatibility suites as applicable, new focused containerized conformance/fuzz tests, and signed Compose/K3s tests when relevant. Record exact commands, images, outputs, skipped/unavailable cases and reference versions. No production or public network test before qualification. License review/dependency scans remain gates.
- Add a per-identifier evidence pointer and measured result. Keep this PRD in Todo until implementation and CI evidence pass; explicit owner approval is needed for a changed parity target/difference, not an agent waiver.

## Not in this increment

Other capabilities in the matrix remain mandatory in their owning PRDs. No wrapping of reference daemons inside the native implementation (Engine A, PRD 0093, is separate), hosted proprietary service requirement, legacy insecure behavior by default, UI cloning or removal of existing client functionality.
