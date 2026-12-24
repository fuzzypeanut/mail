# PRD 0076 — Native Mail: Address rewriting, maps and routing

Status: **Not started; proposed 2026-12-22.** Part of the [native feature parity matrix](../mail-native-parity-matrix.md), the [catalog crosswalk](../mail-native-parity-catalog.md) and [platform 0058](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0058-integrated-mail-hosting.md) companion amendment.

## Goal

Deliver independently implemented, native Rust address rewriting, maps and routing capabilities to FP Mail as part of the owner-directed full Postfix, Dovecot CE and Rspamd parity target (this implementation PRD is proposed). Preserve the existing native Mail client and its external-provider workflow.

## Entry dependencies

[0075-I ingress gate](./0075-mail-smtp-ingress-and-anti-relay-safeguards.md#stage-i--ingress-acceptance-boundary-0075-i). The owner-directed 0058 architecture, completed 0072 baseline (including recorded owner compatibility dispositions), and applicable 0066/0067 settings contract/permissions are prerequisites for hosting implementation. Follow Mail's 0052 R-7 cleanup and 0062–0065 requirements before hosting implementation. This repository is the only implementation source; do not modify or synchronize the former internal Mail tree. Inventory and planning remain independent of cleanup.

## Design and boundaries

Keep resolution outputs typed: original envelope address, rewritten address, canonical account, org, domain, transport and trace ID. Local routing policy cannot allow relay or select unapproved private destinations. Deterministic map precedence and route validation must hold across reloads and workers. External map adapters obey operator egress and approved credentials.

All work is proposed and unimplemented. Reuse existing qualified Rust libraries for cryptography, protocol and parser primitives when licensing permits; do not translate upstream program source or copy rules/data without license review. In this native implementation (Engine B) the three reference programs are pinned test oracles, never a dependency of a native part. They run in production only as Engine A, under PRD 0093. The native Mail client remains usable against external providers; hosted mode is separately enabled. Every operation reauthorizes with the platform, preserves org boundaries, validates revisions, fail-closes on missing required checks, emits content-free append-only audit and respects operator-owned secrets/egress. All setting declarations use 0066 settings v1; enforce effective values in background work and wire/API paths as well as UI. Higher levels must not be weakened by lower ones. Personal/private values and credentials must not be exposed by diagnostic responses. Use independent first-party service/workload boundaries as earned by tests; PostgreSQL relational ownership, approved event/cache/storage capabilities, signed packages, Compose and Helm are mandatory. Existing client contracts, tests and 0062–0067 obligations remain in force. Do not expose mail listeners publicly before production qualification.

## Requirements and verification

Each ID is required and maps back to the matrix. No claim of current support. Split grouped features and settings into independently testable upstream identifiers/manifest declarations as required by 0072. Where a row lists several controls, define each rule and value type independently; do not conflate resource grants with inherited preferences.

| ID | Required outcome | Server scope | Org scope | Personal scope | Rule | Verification |
| --- | --- | --- | --- | --- | --- | --- |
| MAIL-0076-01 | Address classes | own/relay/virtual/local destination classifications | own verified domain class and permitted relay targets | - | resource | Local vs virtual alias vs virtual mailbox vs relay vs remote resolved with non-overlap. |
| MAIL-0076-02 | Canonical and generic rewriting | global canonical/generic/masquerade rules | domain-specific rules | authorized From identity only | merge | Sender/recipient and envelope/header rules applied at correct phase; no unverified send-as. |
| MAIL-0076-03 | Alias expansion | expansion caps and system aliases | aliases, groups, shared addresses, distribution lists | own aliases within permission | resource | Loop detection, nested expansion, max fanout, all recipient tenant checks. |
| MAIL-0076-04 | Subaddressing and plus tags | allowed separator and matching policy | narrower domain policy | use tags on owned address | override | Full address resolution and delivery flags preserve intended recipient. |
| MAIL-0076-05 | Catch-all and relocated addresses | permitted defaults and reject behavior | configure catch-all/relocated response | own forwarding preference when permitted | resource | Unknown-local behavior, valid fallback, no cross-org destination. |
| MAIL-0076-06 | Transport and sender-dependent routes | default route, approved relay hosts/transports | verified route choice by domain/sender | choose available identity only | override | Deterministic route precedence, local/remote split, relay loop and route-unavailable handling. |
| MAIL-0076-07 | Routing DNS | DNS resolver security, MX preferences, A/AAAA, SRV, null MX, DNS reply filters | approved route policy | - | single | Synthetic DNS zone tests for no MX, null MX, multiple priorities, DNSSEC failures, IDNA, temporary lookup. |
| MAIL-0076-08 | Relay recipient maps and local recipients | authoritative lookup sources | maintain accepted recipient set | - | resource | Relay only to explicit domain/recipients, lookup outage doesn't become open relay. |
| MAIL-0076-09 | Lookup table engine | ordered exact, hash, regex, CIDR, PCRE-compatible, socket and external query providers | scoped maps and rule editors | own permitted map entries | merge | Deterministic lookup, escaping, interpolation bounds, ReDoS budgets, atomic refresh and query errors. |
| MAIL-0076-10 | Legacy table backends | approved CDB/BDB/LMDB, SQL, LDAP, NIS+, MongoDB, memcache, socketmap/TCP adapter profiles | approved scoped connector refs | - | resource | Each connector or offline converter achieves lookup equivalent; raw destination and secrets never in personal settings. Disposition: D-4. |
| MAIL-0076-11 | VERP, mailing list and recipient delimiters | envelope rewrite policy and limits | configure own mailing-list identifiers | managed list preferences | resource | Recipient-specific return paths, bounce correlation and privacy-safe list expansion. |
| MAIL-0076-12 | Local forward files and include alias semantics | approve migration formats and destinations | alias/forward definitions for owned domains | own approved forwarding | resource | Equivalent alias include and .forward semantics; expansion is bounded, no uncontrolled file read/program execution. Disposition: D-7. |


## Contracts and test evidence

- Own data and migrations; declare public endpoints/events and settings manifest only where relevant, with versioned validation/permissions and compatibility fixtures. Document durable state and idempotency before implementation.
- For every ID above, commit referenced test fixtures with positive and negative cases, realistic interface/protocol transcripts, explicit unsupported-feature/refusal cases and failure recovery. For settings, test every applicable level alone/together, merge/override/limit conflict and upper lock, direct API/worker enforcement, revision replay, removal/restoration and two-org isolation. Use synthetic test messages only.
- Run existing pinned Mail service/browser/performance compatibility suites as applicable, new focused containerized conformance/fuzz tests, and signed Compose/K3s tests when relevant. Record exact commands, images, outputs, skipped/unavailable cases and reference versions. No production or public network test before qualification. License review/dependency scans remain gates.
- Add a per-identifier evidence pointer and measured result. Keep this PRD in Todo until implementation and CI evidence pass; explicit owner approval is needed for a changed parity target/difference, not an agent waiver.

## Not in this increment

Other capabilities in the matrix remain mandatory in their owning PRDs. No wrapping of reference daemons inside the native implementation (Engine A, PRD 0093, is separate), hosted proprietary service requirement, legacy insecure behavior by default, UI cloning or removal of existing client functionality.
