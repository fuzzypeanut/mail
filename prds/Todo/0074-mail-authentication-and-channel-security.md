# PRD 0074 — Native Mail: Authentication and channel security

Status: **Not started; proposed 2026-12-22.** Part of the [native feature parity matrix](../mail-native-parity-matrix.md), the [catalog crosswalk](../mail-native-parity-catalog.md) and [platform 0058](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0058-integrated-mail-hosting.md) companion amendment.

## Goal

Deliver independently implemented, native Rust authentication and channel security capabilities to FP Mail as part of the owner-directed full Postfix, Dovecot CE and Rspamd parity target (this implementation PRD is proposed). Preserve the existing native Mail client and its external-provider workflow.

## Entry dependencies

[0073](./0073-mail-hosting-lifecycle-and-domain-provisioning.md). The owner-directed 0058 architecture, completed 0072 baseline (including recorded owner compatibility dispositions), and applicable 0066/0067 settings contract/permissions are prerequisites for hosting implementation. Follow Mail's 0052 R-7 cleanup and 0062–0065 requirements before hosting implementation. This repository is the only implementation source; do not modify or synchronize the former internal Mail tree. Inventory and planning remain independent of cleanup.

## Design and boundaries

Authority rests in platform identity and authorization, not a separate privileged mail password database. Existing and new clients need scoped app credentials and supported SASL. Explicitly document legacy mechanism dispositions (e.g., unauthenticated SASL and obsolete hashes) and enforce minimum secure profiles. Do not roll custom cryptography or relax 0066/identity security requirements to match historical options. Require owner approval for a compatibility mode with security risk.

All work is proposed and unimplemented. Reuse existing qualified Rust libraries for cryptography, protocol and parser primitives when licensing permits; do not translate upstream program source or copy rules/data without license review. In this native implementation (Engine B) the three reference programs are pinned test oracles, never a dependency of a native part. They run in production only as Engine A, under PRD 0093. The native Mail client remains usable against external providers; hosted mode is separately enabled. Every operation reauthorizes with the platform, preserves org boundaries, validates revisions, fail-closes on missing required checks, emits content-free append-only audit and respects operator-owned secrets/egress. All setting declarations use 0066 settings v1; enforce effective values in background work and wire/API paths as well as UI. Higher levels must not be weakened by lower ones. Personal/private values and credentials must not be exposed by diagnostic responses. Use independent first-party service/workload boundaries as earned by tests; PostgreSQL relational ownership, approved event/cache/storage capabilities, signed packages, Compose and Helm are mandatory. Existing client contracts, tests and 0062–0067 obligations remain in force. Do not expose mail listeners publicly before production qualification.

## Requirements and verification

Each ID is required and maps back to the matrix. No claim of current support. Split grouped features and settings into independently testable upstream identifiers/manifest declarations as required by 0072. Where a row lists several controls, define each rule and value type independently; do not conflate resource grants with inherited preferences.

| ID | Required outcome | Server scope | Org scope | Personal scope | Rule | Verification |
| --- | --- | --- | --- | --- | --- | --- |
| MAIL-0074-01 | SASL negotiation | approved mechanisms and security floor | restrict mechanisms | choose supported authentication | limit | Advertise only deployed mechanisms; independent client vectors for PLAIN, LOGIN, EXTERNAL, SCRAM variants, OAuth mechanisms. |
| MAIL-0074-02 | Legacy SASL mechanisms | isolated explicit compatibility, deny by default | narrow permitted compatibility | - | limit | CRAM-MD5, DIGEST-MD5, APOP, NTLM, GSSAPI/SPNEGO and ANONYMOUS baseline identification; safe supported cases only, no anonymous relay. Disposition: D-6. |
| MAIL-0074-03 | Identity delegation and OAuth | approved identity providers and token audience | use approved provider and stricter sign-in | credential grant and revoke | resource | OAuth bearer/XOAUTH2 auth with issuer/audience/expiry/tenant validation; revoked sessions lose access. |
| MAIL-0074-04 | App passwords and mail credentials | issuance, lifespan, hash and scope floor | restrict lifetime/protocols | issue/revoke own scoped app credentials | limit | No primary password disclosure; issue/revoke, rate limits, re-auth for issuance, hashed at rest. |
| MAIL-0074-05 | Authentication databases and chaining | approved passdb/userdb connectors and ordering | approved identity mappings only | - | resource | Cover LDAP/AD, SQL, PAM, UNIX/BSD, passwd-file, static/prefetch, IMAP/OAuth, Lua-compatible adapter semantics; no authority bypass. Disposition: D-1. |
| MAIL-0074-06 | Password scheme migration | approved password verification/migration schemes | approved import policy | reset own credential | resource | Legacy hashes can verify only in controlled migration; modern rehash and no plaintext export. |
| MAIL-0074-07 | Master users and delegation | disable unrestricted master bypass, emergency permissions | explicitly scoped mailbox delegates | choose own permitted sharing | resource | Delegation via Authorization, not impersonation password; denied tenant checks and visible audit. |
| MAIL-0074-08 | Auth cache and policy | expiry, fail-closed policy, penalties | stricter limits | - | limit | Cache invalidation within 5s and no stale session action; simulated provider outage. |
| MAIL-0074-09 | TLS listeners and certificate handling | protocol versions, trust roots, key refs, secure suites | stricter floor and approved certificate refs | no insecure override | limit | STARTTLS/implicit TLS, channel binding, SNI, cert rotation, mutual TLS where approved; downgrade/hostname tests. |
| MAIL-0074-10 | Network access and session limits | allowed listener profiles, max connections and sessions | narrower network/connection limits | own device sessions | limit | Enforce before login and during long-lived sessions, audit revocations. |
| MAIL-0074-11 | Auth proxy and SASL service interface | approved private endpoints, credentials | authorized tenant routing | - | resource | Interoperate with authenticated external SMTP SASL clients and scoped Dovecot auth compatible interface; reject client-asserted identities. Disposition: D-3. |


## Contracts and test evidence

- Own data and migrations; declare public endpoints/events and settings manifest only where relevant, with versioned validation/permissions and compatibility fixtures. Document durable state and idempotency before implementation.
- For every ID above, commit referenced test fixtures with positive and negative cases, realistic interface/protocol transcripts, explicit unsupported-feature/refusal cases and failure recovery. For settings, test every applicable level alone/together, merge/override/limit conflict and upper lock, direct API/worker enforcement, revision replay, removal/restoration and two-org isolation. Use synthetic test messages only.
- Run existing pinned Mail service/browser/performance compatibility suites as applicable, new focused containerized conformance/fuzz tests, and signed Compose/K3s tests when relevant. Record exact commands, images, outputs, skipped/unavailable cases and reference versions. No production or public network test before qualification. License review/dependency scans remain gates.
- Add a per-identifier evidence pointer and measured result. Keep this PRD in Todo until implementation and CI evidence pass; explicit owner approval is needed for a changed parity target/difference, not an agent waiver.

## Not in this increment

Other capabilities in the matrix remain mandatory in their owning PRDs. No wrapping of reference daemons inside the native implementation (Engine A, PRD 0093, is separate), hosted proprietary service requirement, legacy insecure behavior by default, UI cloning or removal of existing client functionality.
