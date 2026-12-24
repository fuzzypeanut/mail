# PRD 0089 — Native Mail: External integrations and extensibility

Status: **Not started; proposed 2026-12-22.** Part of the [native feature parity matrix](../mail-native-parity-matrix.md), the [catalog crosswalk](../mail-native-parity-catalog.md) and [platform 0058](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0058-integrated-mail-hosting.md) companion amendment.

## Goal

Deliver independently implemented, native Rust external integrations and extensibility capabilities to FP Mail as part of the owner-directed full Postfix, Dovecot CE and Rspamd parity target (this implementation PRD is proposed). Preserve the existing native Mail client and its external-provider workflow.

## Entry dependencies

[0084](./0084-mail-spam-analysis-core-and-policy.md), [0086](./0086-mail-mail-authentication-signing-and-reports.md), [0088](./0088-mail-statistical-learning-and-fuzzy-scanning.md), [0078](./0078-mail-mta-transports-and-extension-interfaces.md). The owner-directed 0058 architecture, completed 0072 baseline (including recorded owner compatibility dispositions), and applicable 0066/0067 settings contract/permissions are prerequisites for hosting implementation. Follow Mail's 0052 R-7 cleanup and 0062–0065 requirements before hosting implementation. This repository is the only implementation source; do not modify or synchronize the former internal Mail tree. Inventory and planning remain independent of cleanup.

## Design and boundaries

Native modules first; external integrations are optional equivalents, operator-approved, tenant-authorized and bounded, not mandatory Rspamd/Dovecot processes. Document exact interface vs behavioral equivalent for Milter, legacy scanner protocols, HTTPCrypt and Lua plugin API. Native extension SDK is signed and sandboxed. Current Mail prohibition on sending message content to AI is binding until separately approved amendment; local/opt-in AI is a parity item, not permission to send content externally. External AV/other engines are optional provider interfaces; 100% Rspamd integration functionality does not imply reimplementing every external vendor engine.

All work is proposed and unimplemented. Reuse existing qualified Rust libraries for cryptography, protocol and parser primitives when licensing permits; do not translate upstream program source or copy rules/data without license review. In this native implementation (Engine B) the three reference programs are pinned test oracles, never a dependency of a native part. They run in production only as Engine A, under PRD 0093. The native Mail client remains usable against external providers; hosted mode is separately enabled. Every operation reauthorizes with the platform, preserves org boundaries, validates revisions, fail-closes on missing required checks, emits content-free append-only audit and respects operator-owned secrets/egress. All setting declarations use 0066 settings v1; enforce effective values in background work and wire/API paths as well as UI. Higher levels must not be weakened by lower ones. Personal/private values and credentials must not be exposed by diagnostic responses. Use independent first-party service/workload boundaries as earned by tests; PostgreSQL relational ownership, approved event/cache/storage capabilities, signed packages, Compose and Helm are mandatory. Existing client contracts, tests and 0062–0067 obligations remain in force. Do not expose mail listeners publicly before production qualification.

## Requirements and verification

Each ID is required and maps back to the matrix. No claim of current support. Split grouped features and settings into independently testable upstream identifiers/manifest declarations as required by 0072. Where a row lists several controls, define each rule and value type independently; do not conflate resource grants with inherited preferences.

| ID | Required outcome | Server scope | Org scope | Personal scope | Rule | Verification |
| --- | --- | --- | --- | --- | --- | --- |
| MAIL-0089-01 | Scanning protocol endpoints | private HTTP/JSON, Milter, legacy RSPAMC/spamc and HTTPCrypt profiles | approved integration credential scope | - | resource | Interoperable scan/action/symbol reply and batch pipeline; no file-path or shared-memory input over untrusted transport. Disposition: D-8. |
| MAIL-0089-02 | Scan proxy and workers | normal/controller/proxy/fuzzy duties, balancing, health, socket caps | fairness limits | - | limit | Multiple scan workers and backend failover; trusted context survives, no unsupported action downgrade. |
| MAIL-0089-03 | Antivirus module equivalent | approved external scanners and mandatory failure mode | approved tenant scanner policy | see own quarantine verdict | resource | Supported scanner adapters pinned, EICAR synthetic fixture, timeout and unavailable required scanner fail closed. |
| MAIL-0089-04 | External services module | approved DCC/Pyzor/Razor/ICAP, oletools and equivalent scanner service references | opt in to approved connectors | - | resource | Mock requests, bounded payloads, minimal content disclosure, rejection when disabled; no mandatory SaaS. |
| MAIL-0089-05 | GPT/AI module equivalent | default off, owner-approved AI capability and egress, explicit privacy exception if content leaves | approved opt-in policy | opt-in when approved | resource | Local-only or explicitly approved scoped AI evaluation via platform contract; mandatory non-AI fallback; no default message content disclosure. |
| MAIL-0089-06 | Custom rule/plugin runtime | signed native extension API, sandbox, allowed resources | authorize approved tenant extension | own declarative rules only | resource | Rspamd Lua callback/task/symbol capability equivalence via bounded native ABI; Dovecot mail-lua/post-login and notification scripts addressed; exact Lua compatibility owner decision. Disposition: D-1. |
| MAIL-0089-07 | Rule updates and subscriptions | signed rule feeds, staged validation, rollback | approved tenant feeds | - | resource | Rspamd update module equivalent, reject invalid signatures and malformed rules, atomic refresh. |
| MAIL-0089-08 | Metadata and metric exporters | approved destinations, field allowlist, budgets | own org opt-in and scoped routes | - | resource | Metadata exporter, metric exporter, ClickHouse, Elasticsearch and Prometheus-compatible exports; no subject/body by default. |
| MAIL-0089-09 | Redis history and stores | approved Valkey or storage capability, retention and replication | scoped history retention | see own decision history | limit | History/stats/model store and safe replay; no generic cross-service Redis access or mandatory Redis. |
| MAIL-0089-10 | Optional/experimental module inventory | default disabled, approve documented module scope and compatible settings | narrower enabled subset | - | limit | BIMI, aws_s3, contextal, http_headers and maps_stats plus any tagged release-only modules individually cataloged and assigned; no blanket implementation claim. |
| MAIL-0089-11 | Other extensions/compatibility bridges | approved dictionary, S3/filesystem, event hooks, auth proxy extensions | scoped approved integration grants | - | resource | Dovecot dict providers incl Cassandra, MySQL, PostgreSQL, SQLite; equivalent extension capabilities and test fixtures. Disposition: D-3. |
| MAIL-0089-12 | External storage and context HTTP modules | approved aws_s3, contextal, http_headers, map statistics profiles; default off | allowed opt-in scoped to approved destination | - | resource | Individually inventory release behavior and acceptance tests in 0072; verify authenticated, bounded scoped external calls and no private data leakage. |


## Contracts and test evidence

- Own data and migrations; declare public endpoints/events and settings manifest only where relevant, with versioned validation/permissions and compatibility fixtures. Document durable state and idempotency before implementation.
- For every ID above, commit referenced test fixtures with positive and negative cases, realistic interface/protocol transcripts, explicit unsupported-feature/refusal cases and failure recovery. For settings, test every applicable level alone/together, merge/override/limit conflict and upper lock, direct API/worker enforcement, revision replay, removal/restoration and two-org isolation. Use synthetic test messages only.
- Run existing pinned Mail service/browser/performance compatibility suites as applicable, new focused containerized conformance/fuzz tests, and signed Compose/K3s tests when relevant. Record exact commands, images, outputs, skipped/unavailable cases and reference versions. No production or public network test before qualification. License review/dependency scans remain gates.
- Add a per-identifier evidence pointer and measured result. Keep this PRD in Todo until implementation and CI evidence pass; explicit owner approval is needed for a changed parity target/difference, not an agent waiver.

## Not in this increment

Other capabilities in the matrix remain mandatory in their owning PRDs. No wrapping of reference daemons inside the native implementation (Engine A, PRD 0093, is separate), hosted proprietary service requirement, legacy insecure behavior by default, UI cloning or removal of existing client functionality.
