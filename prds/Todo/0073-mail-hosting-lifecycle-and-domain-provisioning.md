# PRD 0073 — Native Mail: Hosting lifecycle and domain provisioning

Status: **Not started; proposed 2026-12-22.** Part of the [native feature parity matrix](../mail-native-parity-matrix.md), the [catalog crosswalk](../mail-native-parity-catalog.md) and [platform 0058](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0058-integrated-mail-hosting.md) companion amendment.

## Goal

Deliver independently implemented, native Rust hosting lifecycle and domain provisioning capabilities to FP Mail as part of the owner-directed full Postfix, Dovecot CE and Rspamd parity target (this implementation PRD is proposed). Preserve the existing native Mail client and its external-provider workflow.

## Entry dependencies

[0072](../Done/0072-mail-baseline-and-parity-contract.md), [0066 platform settings](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0066-settings-levels.md), [0067](0067-mail-settings-and-blocked-senders.md). The owner-directed 0058 architecture, completed 0072 baseline (including recorded owner compatibility dispositions), and applicable 0066/0067 settings contract/permissions are prerequisites for hosting implementation. Follow Mail's 0052 R-7 cleanup and 0062–0065 requirements before hosting implementation. This repository is the only implementation source; do not modify or synchronize the former internal Mail tree. Inventory and planning remain independent of cleanup.

## Design and boundaries

Use the optional hosting capability defined by 0058 and existing provider contracts. The mail repository owns all native mail hosting code and data; no new repository and no direct database access to core. Identity resolves canonical account/org/group identifiers. Domain verification must prevent an organization claiming an existing domain or wildcard that belongs to another tenant. Separate an operator-approved DNS/network/secret profile from the administrator's domain policy. Plan existing provider onboarding and hosted account UI without altering existing external account behavior.

All work is proposed and unimplemented. Reuse existing qualified Rust libraries for cryptography, protocol and parser primitives when licensing permits; do not translate upstream program source or copy rules/data without license review. In this native implementation (Engine B) the three reference programs are pinned test oracles, never a dependency of a native part. They run in production only as Engine A, under PRD 0093. The native Mail client remains usable against external providers; hosted mode is separately enabled. Every operation reauthorizes with the platform, preserves org boundaries, validates revisions, fail-closes on missing required checks, emits content-free append-only audit and respects operator-owned secrets/egress. All setting declarations use 0066 settings v1; enforce effective values in background work and wire/API paths as well as UI. Higher levels must not be weakened by lower ones. Personal/private values and credentials must not be exposed by diagnostic responses. Use independent first-party service/workload boundaries as earned by tests; PostgreSQL relational ownership, approved event/cache/storage capabilities, signed packages, Compose and Helm are mandatory. Existing client contracts, tests and 0062–0067 obligations remain in force. Do not expose mail listeners publicly before production qualification.

## Requirements and verification

Each ID is required and maps back to the matrix. No claim of current support. Split grouped features and settings into independently testable upstream identifiers/manifest declarations as required by 0072. Where a row lists several controls, define each rule and value type independently; do not conflate resource grants with inherited preferences.

| ID | Required outcome | Server scope | Org scope | Personal scope | Rule | Verification |
| --- | --- | --- | --- | --- | --- | --- |
| MAIL-0073-01 | Optional hosting capability | enable hosting, instance readiness | opt in for eligible domains | connect hosted or external account | override | Default installation exposes no hosting listeners; disable without losing mail or breaking external accounts. |
| MAIL-0073-02 | Domain ownership and verification | approved domain admission and uniqueness | prove domain control, manage own domains | - | resource | Prevent overlapping claims across two orgs; negative DNS proof fails; domain removal drains safely. |
| MAIL-0073-03 | Virtual mailbox provisioning | capacity and provisioning policy | create/deactivate mailbox tied to canonical identity | own mailbox connection | resource | Create, disable, restore, and reconcile account lifecycle; no identity shadow table as authority. |
| MAIL-0073-04 | Domain/address lifecycle | host identity, address policy | domain aliases and address lifecycle | authorized identity selection | resource | Rename and deprovision with retained data, immutable IDs, quarantine of recycled addresses. |
| MAIL-0073-05 | DNS onboarding | allowed MX and DNS profile | guided MX, A/AAAA, SPF, DKIM, DMARC, MTA-STS, TLS-RPT and reverse DNS checks | view status of own hosted account | resource | Local authoritative DNS fixtures, missing/invalid record diagnostics and verified public test-domain gate. |
| MAIL-0073-06 | Native and external mailbox coexistence | provider capabilities and approved egress | managed domain selection | account selection and connection | resource | Hosted + external mail in existing unified Inbox, no forced hosting or degradation. |
| MAIL-0073-07 | Settings v1 manifest and admin placement | install-wide policy, permissions | tenant policy, delegated privileges | own effective values | single | 0066 shared contract and five-second change limit, locks, provenance, single-org projection, audit. |


## Contracts and test evidence

- Own data and migrations; declare public endpoints/events and settings manifest only where relevant, with versioned validation/permissions and compatibility fixtures. Document durable state and idempotency before implementation.
- For every ID above, commit referenced test fixtures with positive and negative cases, realistic interface/protocol transcripts, explicit unsupported-feature/refusal cases and failure recovery. For settings, test every applicable level alone/together, merge/override/limit conflict and upper lock, direct API/worker enforcement, revision replay, removal/restoration and two-org isolation. Use synthetic test messages only.
- Run existing pinned Mail service/browser/performance compatibility suites as applicable, new focused containerized conformance/fuzz tests, and signed Compose/K3s tests when relevant. Record exact commands, images, outputs, skipped/unavailable cases and reference versions. No production or public network test before qualification. License review/dependency scans remain gates.
- Add a per-identifier evidence pointer and measured result. Keep this PRD in Todo until implementation and CI evidence pass; explicit owner approval is needed for a changed parity target/difference, not an agent waiver.

## Not in this increment

Other capabilities in the matrix remain mandatory in their owning PRDs. No wrapping of reference daemons inside the native implementation (Engine A, PRD 0093, is separate), hosted proprietary service requirement, legacy insecure behavior by default, UI cloning or removal of existing client functionality.
