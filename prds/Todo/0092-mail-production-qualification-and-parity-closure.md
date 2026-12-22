# PRD 0092 — Native Mail: Production qualification and parity closure

Status: **Not started; proposed 2026-12-22.** Part of the [native feature parity matrix](../mail-native-parity-matrix.md), the [catalog crosswalk](../mail-native-parity-catalog.md) and [platform 0058](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0058-integrated-mail-hosting.md) companion amendment.

## Goal

Deliver independently implemented, native Rust production qualification and parity closure capabilities to FP Mail as part of the owner-directed full Postfix, Dovecot CE and Rspamd parity target (this implementation PRD is proposed). Preserve the existing native Mail client and its external-provider workflow.

## Entry dependencies

[0072](./0072-mail-baseline-and-parity-contract.md), [0073](./0073-mail-hosting-lifecycle-and-domain-provisioning.md), [0074](./0074-mail-authentication-and-channel-security.md), [0075](./0075-mail-smtp-ingress-and-anti-relay-safeguards.md), [0076](./0076-mail-address-rewriting-maps-and-routing.md), [0077](./0077-mail-durable-outbound-delivery-and-queue-engine.md), [0078](./0078-mail-mta-transports-and-extension-interfaces.md), [0079](./0079-mail-native-mailbox-storage-and-delivery.md), [0080](./0080-mail-imap-server-and-extensions.md), [0081](./0081-mail-pop3-submission-relay-and-protocol-proxying.md), [0082](./0082-mail-sharing-quotas-retention-and-policy.md), [0083](./0083-mail-search-indexing-and-repair.md), [0085](./0085-mail-sieve-and-native-mail-automation.md), [0084](./0084-mail-spam-analysis-core-and-policy.md), [0086](./0086-mail-mail-authentication-signing-and-reports.md), [0087](./0087-mail-reputation-greylisting-and-abuse-controls.md), [0088](./0088-mail-statistical-learning-and-fuzzy-scanning.md), [0089](./0089-mail-external-integrations-and-extensibility.md), [0090](./0090-mail-administrative-tooling-and-diagnosis.md), [0091](./0091-mail-migration-recovery-and-format-compatibility.md). The owner-directed 0058 architecture, completed 0072 baseline (including recorded owner compatibility dispositions), and applicable 0066/0067 settings contract/permissions are prerequisites for hosting implementation. Follow 0052 transition and 0062–0065 requirements; do not develop this against the soon-to-be removed duplicate Mail tree without coordinated transition.

## Design and boundaries

Run exact pinned reference compatibility suites and all existing Mail suites in containers. Public test domain only after 0061 security/production exposure gates; existing 0058 dogfood requirements remain. Household profile on modest hardware and enterprise profile with isolated multi-org scale; capacity targets are approved in 0072, not invented pass results. Demonstrate backup/restore, abrupt shutdown, concurrent cluster failover, upgrades, signed distribution, license inventory, and vulnerability scanning. Close only with complete feature-index coverage plus verified evidence and owner-approved explicit compatibility dispositions. An unresolved or omitted baseline feature blocks the 100% claim.

All work is proposed and unimplemented. Reuse existing qualified Rust libraries for cryptography, protocol and parser primitives when licensing permits; do not translate upstream program source, copy rules/data without license review or launch the three reference programs in production. They are allowed as pinned, disposable test oracles. The native Mail client remains usable against external providers; hosted mode is separately enabled. Every operation reauthorizes with the platform, preserves org boundaries, validates revisions, fail-closes on missing required checks, emits content-free append-only audit and respects operator-owned secrets/egress. All setting declarations use 0066 settings v1; enforce effective values in background work and wire/API paths as well as UI. Higher levels must not be weakened by lower ones. Personal/private values and credentials must not be exposed by diagnostic responses. Use independent first-party service/workload boundaries as earned by tests; PostgreSQL relational ownership, approved event/cache/storage capabilities, signed packages, Compose and Helm are mandatory. Existing client contracts, tests and 0062–0067 obligations remain in force. Do not expose mail listeners publicly before production qualification.

## Requirements and verification

Each ID is required and maps back to the matrix. No claim of current support. Split grouped features and settings into independently testable upstream identifiers/manifest declarations as required by 0072. Where a row lists several controls, define each rule and value type independently; do not conflate resource grants with inherited preferences.

| ID | Required outcome | Server scope | Org scope | Personal scope | Rule | Verification |
| --- | --- | --- | --- | --- | --- | --- |
| MAIL-0092-01 | Deployment and release | optional signed AMD64/ARM64 packages and Compose/Helm profiles | hosting enable if approved | - | resource | Restricted K3s and Compose, no unnecessary public listeners, signed artifacts, SBOM, Trivy, rollback/upgrade qualification. |
| MAIL-0092-02 | Independent scaling | approved workload/resources and HA topology | isolation/quotas/fairness | - | limit | Ingress, delivery, mailbox and scanning workloads scale on measured load; no requirement for upstream daemons. |
| MAIL-0092-03 | Durability and failure recovery | failover contract and RPO/RTO | own impact status and limits | own delivery status | resource | Kill after commit, queue retry after ambiguity, DB/cache/broker/DNS/storage outage, partition and restart; prove no acknowledged loss or tenant escape. |
| MAIL-0092-04 | Security review and fuzzing | mandatory security gates and dependency policy | - | - | single | Fuzz SMTP/IMAP/POP/MIME/Sieve/regex/map/client protocols; injection, SMTP smuggling, SSRF, open relay, auth cross-tenant, replay and denial-of-service regressions. |
| MAIL-0092-05 | Capacity benchmark | target profiles, resource budgets and retention production gates | configured quota/fairness | - | limit | Reproduce workload with synthetic 10,200-mail/20-account existing suite plus explicit larger household/enterprise profiles, compare reference services under same hardware and disclose measured p95/p99. |
| MAIL-0092-06 | Public test-domain dogfood | delegated test domain, production gate and approved external endpoints | test org domains | synthetic test account | resource | Only after public-exposure gate; bidirectional with two independent providers, SPF/DKIM/DMARC checks, standard clients and external account coexistence. |
| MAIL-0092-07 | Final parity closure | reference inventory, release evidence and explicit owner dispositions | inspect own supported feature profile | inspect own features/limits | single | Zero unassigned active feature identifiers and zero required untested or unresolved items before claiming full parity; no skipped or waived tests represented as verification. |


## Contracts and test evidence

- Own data and migrations; declare public endpoints/events and settings manifest only where relevant, with versioned validation/permissions and compatibility fixtures. Document durable state and idempotency before implementation.
- For every ID above, commit referenced test fixtures with positive and negative cases, realistic interface/protocol transcripts, explicit unsupported-feature/refusal cases and failure recovery. For settings, test every applicable level alone/together, merge/override/limit conflict and upper lock, direct API/worker enforcement, revision replay, removal/restoration and two-org isolation. Use synthetic test messages only.
- Run existing pinned Mail service/browser/performance compatibility suites as applicable, new focused containerized conformance/fuzz tests, and signed Compose/K3s tests when relevant. Record exact commands, images, outputs, skipped/unavailable cases and reference versions. No production or public network test before qualification. License review/dependency scans remain gates.
- Add a per-identifier evidence pointer and measured result. Keep this PRD in Todo until implementation and CI evidence pass; explicit owner approval is needed for a changed parity target/difference, not an agent waiver.

## Not in this increment

Other capabilities in the matrix remain mandatory in their owning PRDs. No wrapping reference daemons, hosted proprietary service requirement, legacy insecure behavior by default, UI cloning or removal of existing client functionality.
