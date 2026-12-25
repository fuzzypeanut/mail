# PRD 0088 — Native Mail: Statistical learning and fuzzy scanning

Status: **Not started; proposed 2026-12-22.** Part of the [native feature parity matrix](../mail-native-parity-matrix.md), the [catalog crosswalk](../mail-native-parity-catalog.md) and [platform 0058](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0058-integrated-mail-hosting.md) companion amendment.

## Goal

Deliver independently implemented, native Rust statistical learning and fuzzy scanning capabilities to FP Mail as part of the owner-directed full Postfix, Dovecot CE and Rspamd parity target (this implementation PRD is proposed). Preserve the existing native Mail client and its external-provider workflow.

## Entry dependencies

[0084](./0084-mail-spam-analysis-core-and-policy.md), [0087](./0087-mail-reputation-greylisting-and-abuse-controls.md). The owner-directed 0058 architecture, completed 0072 baseline (including recorded owner compatibility dispositions), and applicable 0066/0067 settings contract/permissions are prerequisites for hosting implementation. Follow Mail's 0052 R-7 cleanup and 0062–0065 requirements before hosting implementation. This repository is the only implementation source; do not modify or synchronize the former internal Mail tree. Inventory and planning remain independent of cleanup.

## Design and boundaries

Learning storage, model versions, training provenance and token budgets are scoped by org/member. Avoid unauthorized pooling or disclosure; opt-in for sharing. Quantify classification parity empirically with synthetic/licensed held-out corpora, same evidence and comparable false positives, not exact internal score identity unless compatibility profile requires it. Detect and bound poisoning, replay, and resource exhaustion.

All work is proposed and unimplemented. Reuse existing qualified Rust libraries for cryptography, protocol and parser primitives when licensing permits; do not translate upstream program source or copy rules/data without license review. In this native implementation (Engine B) the three reference programs are pinned test oracles, never a dependency of a native part. They run in production only as Engine A, under PRD 0093. The native Mail client remains usable against external providers; hosted mode is separately enabled. Every operation reauthorizes with the platform, preserves org boundaries, validates revisions, fail-closes on missing required checks, emits content-free append-only audit and respects operator-owned secrets/egress. All setting declarations use 0066 settings v1; enforce effective values in background work and wire/API paths as well as UI. Higher levels must not be weakened by lower ones. Personal/private values and credentials must not be exposed by diagnostic responses. Use independent first-party service/workload boundaries as earned by tests; PostgreSQL relational ownership, approved event/cache/storage capabilities, signed packages, Compose and Helm are mandatory. Existing client contracts, tests and 0062–0067 obligations remain in force. Do not expose mail listeners publicly before production qualification.

## Requirements and verification

Each ID is required and maps back to the matrix. No claim of current support. Split grouped features and settings into independently testable upstream identifiers/manifest declarations as required by 0072. Where a row lists several controls, define each rule and value type independently; do not conflate resource grants with inherited preferences.

| ID | Required outcome | Server scope | Org scope | Personal scope | Rule | Verification |
| --- | --- | --- | --- | --- | --- | --- |
| MAIL-0088-01 | Bayesian classification | token model configuration, training bounds and storage | isolated organization models, optional approved global prior | own model and train spam/ham | resource | Deterministic synthetic corpus, probabilities and model isolation; no content sent to third party. |
| MAIL-0088-02 | Bayes expiration and autolearn | token expiry, balance and autolearn thresholds | stricter training policy | own learning opt-out/preferences | override | Expiry policy, dedupe, class balance and poison protection; background updates audited by IDs. |
| MAIL-0088-03 | Neural classification | approved architecture/model version and compute caps | approved isolated models and thresholds | opt into eligible personal learning | resource | Repeatable training/inference tests, version rollback, accuracy regression against held-out labeled mail. |
| MAIL-0088-04 | Fuzzy hashes and storage | algorithm, similarity thresholds, approved storage peers | tenant-scoped hash policy | own report/train action | resource | Similar campaign messages match across benign variations but different messages don't; partitioned fuzzy stores. |
| MAIL-0088-05 | Fuzzy protocol and replication | authenticated/encrypted peer connections, key refs, replication topology | approved scope share only | - | resource | Interoperate with reference fuzzy worker profile if approved; replay, failover and malicious peer fixtures. Provisional answer: P-2 (no fuzzy exchange with Rspamd servers). |
| MAIL-0088-06 | Manual training and undo | rate/size budgets and allowed reports | tenant abuse-trainer grants | spam/ham report, undo own training | resource | IMAPSIEVE/report events deduped, model changes reversible with provenance; no cross-tenant teacher. |
| MAIL-0088-07 | Model quality and poisoning | holdout metrics, update/rollback gates | own tenant metric thresholds | own false-positive feedback | resource | Compare precision/recall and calibration on controlled corpus; malicious train cannot bypass hard filters. |
| MAIL-0088-08 | Learning statistics and backend portability | store schema, expiry, backup and metric bounds | tenant model and stats | own training counts | resource | Lossless app-owned export/import where supported, regenerate otherwise with explicit loss; no user data outside approved scope. |


## Contracts and test evidence

- Own data and migrations; declare public endpoints/events and settings manifest only where relevant, with versioned validation/permissions and compatibility fixtures. Document durable state and idempotency before implementation.
- For every ID above, commit referenced test fixtures with positive and negative cases, realistic interface/protocol transcripts, explicit unsupported-feature/refusal cases and failure recovery. For settings, test every applicable level alone/together, merge/override/limit conflict and upper lock, direct API/worker enforcement, revision replay, removal/restoration and two-org isolation. Use synthetic test messages only.
- Run existing pinned Mail service/browser/performance compatibility suites as applicable, new focused containerized conformance/fuzz tests, and signed Compose/K3s tests when relevant. Record exact commands, images, outputs, skipped/unavailable cases and reference versions. No production or public network test before qualification. License review/dependency scans remain gates.
- Add a per-identifier evidence pointer and measured result. Keep this PRD in Todo until implementation and CI evidence pass; explicit owner approval is needed for a changed parity target/difference, not an agent waiver.

## Not in this increment

Other capabilities in the matrix remain mandatory in their owning PRDs. No wrapping of reference daemons inside the native implementation (Engine A, PRD 0093, is separate), hosted proprietary service requirement, legacy insecure behavior by default, UI cloning or removal of existing client functionality.
