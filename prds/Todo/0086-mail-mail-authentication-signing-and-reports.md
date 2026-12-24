# PRD 0086 — Native Mail: Mail authentication, signing and reports

Status: **Not started; proposed 2026-12-22.** Part of the [native feature parity matrix](../mail-native-parity-matrix.md), the [catalog crosswalk](../mail-native-parity-catalog.md) and [platform 0058](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0058-integrated-mail-hosting.md) companion amendment.

## Goal

Deliver independently implemented, native Rust mail authentication, signing and reports capabilities to FP Mail as part of the owner-directed full Postfix, Dovecot CE and Rspamd parity target (this implementation PRD is proposed). Preserve the existing native Mail client and its external-provider workflow.

## Entry dependencies

[0084](./0084-mail-spam-analysis-core-and-policy.md), [0077](./0077-mail-durable-outbound-delivery-and-queue-engine.md). The owner-directed 0058 architecture, completed 0072 baseline (including recorded owner compatibility dispositions), and applicable 0066/0067 settings contract/permissions are prerequisites for hosting implementation. Follow Mail's 0052 R-7 cleanup and 0062–0065 requirements before hosting implementation. This repository is the only implementation source; do not modify or synchronize the former internal Mail tree. Inventory and planning remain independent of cleanup.

## Design and boundaries

Use reviewed crypto/DNS libraries, not custom crypto primitives. Keep domain signing key material in approved secret/provider storage; expose only status, selector and public DNS instructions. Auth results separate unverified From, envelope identity and validated domain alignment. Apply SPF/DKIM/DMARC/ARC verification before destructive transforms and sign after outbound transforms. External reporting is opt-in with privacy/egress constraints.

All work is proposed and unimplemented. Reuse existing qualified Rust libraries for cryptography, protocol and parser primitives when licensing permits; do not translate upstream program source or copy rules/data without license review. In this native implementation (Engine B) the three reference programs are pinned test oracles, never a dependency of a native part. They run in production only as Engine A, under PRD 0093. The native Mail client remains usable against external providers; hosted mode is separately enabled. Every operation reauthorizes with the platform, preserves org boundaries, validates revisions, fail-closes on missing required checks, emits content-free append-only audit and respects operator-owned secrets/egress. All setting declarations use 0066 settings v1; enforce effective values in background work and wire/API paths as well as UI. Higher levels must not be weakened by lower ones. Personal/private values and credentials must not be exposed by diagnostic responses. Use independent first-party service/workload boundaries as earned by tests; PostgreSQL relational ownership, approved event/cache/storage capabilities, signed packages, Compose and Helm are mandatory. Existing client contracts, tests and 0062–0067 obligations remain in force. Do not expose mail listeners publicly before production qualification.

## Requirements and verification

Each ID is required and maps back to the matrix. No claim of current support. Split grouped features and settings into independently testable upstream identifiers/manifest declarations as required by 0072. Where a row lists several controls, define each rule and value type independently; do not conflate resource grants with inherited preferences.

| ID | Required outcome | Server scope | Org scope | Personal scope | Rule | Verification |
| --- | --- | --- | --- | --- | --- | --- |
| MAIL-0086-01 | SPF validation | DNS query budget, cache, trusted relay sources | stricter domain action profile | - | limit | RFC 7208 pass/fail/softfail/neutral/none/temp/permerror, include limits and envelope vs header distinction. |
| MAIL-0086-02 | DKIM validation | accepted algorithms/key size, DNS budget, canonicalization | stricter verification policy | - | limit | Multiple signatures, relaxed/simple canon, body/hash/header variants, expiry/revocation and malformed keys. |
| MAIL-0086-03 | DKIM signing and rotation | approved algorithms, key refs and lifecycle | own verified domain selectors/rotation schedule | - | resource | Keys isolated; sign outbound only authorized identity after modifications, DNS verification and rollover continuity. |
| MAIL-0086-04 | DMARC alignment and evaluation | public suffix handling, policy floor and DNS budgets | stricter inbound handling and own domain policy | see own authentication result | limit | Strict/relaxed alignment, sp, pct and reporting authorization; reject/quarantine decisions correct with SPF/DKIM. |
| MAIL-0086-05 | DMARC reporting | report volume, privacy, destinations and retries | own domain aggregate/forensic opt-in if approved | - | resource | Aggregate XML generation/parsing, signed delivery, consent for any sensitive reporting; tenant data separation. |
| MAIL-0086-06 | ARC validation and signing | chain rules, trust decisions and locks | approved list/forwarder identities | - | resource | Chain validation, seals and authentication-results preservation; invalid sequence never trusted. |
| MAIL-0086-07 | Authentication Results | trusted authserv-id and sanitization | verified domain identifier policy | read own message result | resource | Strip/sanitize spoofed headers and emit result at correct stage; diagnostic provenance. |
| MAIL-0086-08 | External relay and forwarding trust | trusted upstream hops, forwarded metadata policy | approved verified relay routes | - | limit | Parse Received only from trusted relay chain; untrusted forged IP cannot inherit allow status. |
| MAIL-0086-09 | BIMI and optional identity indicators | approved validation/display and fetch destinations | own verified domain record policy | view trusted display where enabled | resource | Verify eligible domain policy and bounded fetch; unsupported certificate/provider decisions recorded. |
| MAIL-0086-10 | DKIM sign policy details | canonicalization, algorithm, key use and signature TTL bounds | own selector/domain and eligible sender sign profile | - | limit | Sign after transformations, validate expiration and signed headers; multiple selectors and safe rotation. |


## Contracts and test evidence

- Own data and migrations; declare public endpoints/events and settings manifest only where relevant, with versioned validation/permissions and compatibility fixtures. Document durable state and idempotency before implementation.
- For every ID above, commit referenced test fixtures with positive and negative cases, realistic interface/protocol transcripts, explicit unsupported-feature/refusal cases and failure recovery. For settings, test every applicable level alone/together, merge/override/limit conflict and upper lock, direct API/worker enforcement, revision replay, removal/restoration and two-org isolation. Use synthetic test messages only.
- Run existing pinned Mail service/browser/performance compatibility suites as applicable, new focused containerized conformance/fuzz tests, and signed Compose/K3s tests when relevant. Record exact commands, images, outputs, skipped/unavailable cases and reference versions. No production or public network test before qualification. License review/dependency scans remain gates.
- Add a per-identifier evidence pointer and measured result. Keep this PRD in Todo until implementation and CI evidence pass; explicit owner approval is needed for a changed parity target/difference, not an agent waiver.

## Not in this increment

Other capabilities in the matrix remain mandatory in their owning PRDs. No wrapping of reference daemons inside the native implementation (Engine A, PRD 0093, is separate), hosted proprietary service requirement, legacy insecure behavior by default, UI cloning or removal of existing client functionality.
