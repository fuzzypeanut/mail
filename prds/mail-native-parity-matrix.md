# FP Mail native infrastructure — feature-parity matrix

**Status: proposed, 2026-12-22; no implementation or verification claimed.** Owner direction: independently implement the functionality of Postfix, Dovecot Community Edition and Rspamd natively in Rust in this repository; no dependency of the native implementation on their daemons, no cloned third-party UI. Until a native part passes its gates, the same interface is served by Engine A, which runs the pinned programs (PRD 0093). Existing external IMAP/SMTP use remains supported. [Platform PRD 0058](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0058-integrated-mail-hosting.md) records the native architecture direction. Numbers 0072–0092 are allocated in the platform index; the implementation PRDs remain proposed and unverified.

## Target and evidence boundary

Reference baselines for review: Postfix 3.11.8, Dovecot CE 2.4.5 (including Pigeonhole), Rspamd 4.3.4. These are concrete public releases/series from upstream documentation, not a claim that every latest build or patch was inventoried. The pinned inventory baseline (image digests, package versions and hashes, documentation revision) is [parity/baseline.json](../parity/baseline.json); by provisional answer P-4 of 0072 (2026-12-25; the owner may change it) these pins are also the minimum patch releases and the only reference build. Pin release tags, exact source manifests, image digests, documentation revisions, compile-time optional features and security fixes in 0072. The matrix contains **219 independently testable capability groups** and **335 distinct named upstream catalog identifiers (336 mapping edges)** (including removed aliases mapped for migration only) across 21 PRDs. It is the initial full-scope functional baseline, not a verified exhaustive list of every upstream parameter or plugin entrypoint. 0072 must enumerate those mechanically and expand missing rows before anyone claims the 100% target. A feature is never implicitly excluded because it is uncommon or optional.

100% means capability parity against the approved fixed release/build feature universe plus interoperable standards and supported integration interfaces, not a percentage of lines of code. Legacy binary/config/on-disk compatibility, unsafe historical modes, proprietary Dovecot Pro, OS-port support, and third-party plugins each get explicit owner disposition; no silent exception. Removed modules are migration cases, not active required runtime features. Exact behavior of optional or undocumented tagged modules must be researched, not invented. Track non-goals only with owner approval. Use native FP semantics for security and tenancy rather than recreating an unsafe behavior.

95 groups have no named upstream mapping in the initial catalog crosswalk (their rows still say so). 0072 filled that gap on 2026-12-25: every one of the 5,716 inventoried upstream identifiers is assigned to a capability with a compatibility class ([parity/assignments](../parity/assignments)), and every capability is classified upstream-backed, composite or FP-specific with evidence targets ([parity/capabilities.json](../parity/capabilities.json)). The owner confirmed nine dispositions on 2026-12-22; they apply wherever a row below allows more. The seven questions that were still open have provisional answers, P-1 to P-7, which the owner may change. See the [decision register](Todo/0072-mail-baseline-and-parity-contract.md#owner-compatibility-decision-register), the [provisional answers](Todo/0072-mail-baseline-and-parity-contract.md#provisional-answers-to-the-open-owner-questions) and the [catalog crosswalk](mail-native-parity-catalog.md).

## Settings mapping and precedence

- **Server:** installation-wide authority, approved domains, policy floors, resource bounds, infrastructure lifecycle. Operator-only secrets, network egress, ports, and approved provider refs stay outside ordinary settings (0066); a server control may request activation of pre-approved configuration, not grant itself network permission.
- **Organization:** admin controls within one tenant. No other tenant visibility. Single-org shell projects organization controls under Server settings without changing storage or effective values.
- **Personal:** member controls within org and ownership; private content, signatures/scripts, personal credentials or models are private, and resource grants are not preferences. Shared mailbox follows owner or explicit resource policy, never a delegate's personal settings.
- **Rule:** `merge` = applicable lists add, high-level hard denials cannot be excepted; `override` = inherited default, upper lock takes precedence; `limit` = lower cannot weaken upper limits, preserved choices/0066 conflicts and confirmation; `single` = single-owner declaration or fixed protocol behavior, not inherited; `resource` = authorization-scoped operational resource/action, not a setting; its ceiling/defaults are settings wherever stated. A dash means no control. Rows can group several settings and resources: 0072/each owning PRD must split them into stable manifest setting IDs with exact rule, type, private/secret refs and defaults. Non-overridable security floors never use an unlocked default. Read-only diagnostics use distinct permissions.
- **Blocks and multi-recipient delivery:** apply mandatory server/org denies for their hosted domains, with explicit envelope vs From matching; personal block applies to owned mailbox, normally file to Junk. Do not reject a whole multi-recipient SMTP DATA for a personal or tenant-only decision; split eligible recipients or defer/reject at a stage where decision is correct. External provider connections retain 0067 post-delivery semantics. Do not use unauthenticated From as proof of identity.
- **Privacy:** admin diagnostics show effective setting/source and evidence without message content; content access/quarantine payload is a separate, explicitly permissioned, audited workflow. No message content sent to external AI by default (current Mail guarantee remains until explicitly amended); any exception needs owner/privacy/egress approval and platform AI contract.
- **Durability:** a success means durable acceptance for that recipient, not guaranteed external delivery. Ambiguous post-DATA outcomes, retries, status and deduplication remain explicit; no backscatter or silent loss.

## Parity baseline and gates

All work is proposed and unimplemented. Reuse existing qualified Rust libraries for cryptography, protocol and parser primitives when licensing permits; do not translate upstream program source or copy rules/data without license review. In this native implementation (Engine B) the three reference programs are pinned test oracles, never a dependency of a native part. They run in production only as Engine A, under PRD 0093. The native Mail client remains usable against external providers; hosted mode is separately enabled. Every operation reauthorizes with the platform, preserves org boundaries, validates revisions, fail-closes on missing required checks, emits content-free append-only audit and respects operator-owned secrets/egress. All setting declarations use 0066 settings v1; enforce effective values in background work and wire/API paths as well as UI. Higher levels must not be weakened by lower ones. Personal/private values and credentials must not be exposed by diagnostic responses. Use independent first-party service/workload boundaries as earned by tests; PostgreSQL relational ownership, approved event/cache/storage capabilities, signed packages, Compose and Helm are mandatory. Existing client contracts, tests and 0062–0067 obligations remain in force. Do not expose mail listeners publicly before production qualification.

Status values: Proposed / unverified → implemented → conformance verified → released (only with evidence). Each required active capability and sub-identifier needs positive, negative and failure fixtures, per-level API enforcement where applicable, direct protocol transcripts or outcome-equivalence tests, and recorded exact reference/FP builds. No fixture or unsupported control counts as passed. Final denominator is the frozen inventory, not the number of rows in this planning matrix. Report counts of required/verified/missing/owner-disposition-pending and rejected equivalence cases in CI.

## PRD roadmap

Execution order supersedes numeric sorting for the queue split: 0072 → 0073 → 0074 → [0077-A](Todo/0077-mail-durable-outbound-delivery-and-queue-engine.md#stage-a--durable-acceptance-prerequisite-before-0075) → 0075-I → 0076 → 0077-B → later dependency graph. Full 0075 closure follows 0076, 0077, 0078, 0079, 0084, 0086 and 0087; 0076, 0077-B and 0084 require only the verified 0075-I gate, not full 0075 closure. Stage A covers 0077-01 and the persistence/recovery subset of 0077-02; both IDs remain owned by 0077. Stage B closes 0077 after 0076. No downstream stage may interpret A as complete queue or mailbox delivery. JSON `execution_stages` is the authoritative DAG; group-level `deps` are completion-stage prerequisites and may include the named early stage. 0075 must use the actual durable acceptance contract, while unsupported downstream-dependent sub-identifiers stay pending until integrated evidence. No public listener before 0092.

| PRD | Dependencies (0066–67 and 0058 amendment remain global) | Capabilities |
| --- | --- | --- |
| [0072 Baseline and parity contract](Todo/0072-mail-baseline-and-parity-contract.md) | none | 4 |
| [0073 Hosting lifecycle and domain provisioning](Todo/0073-mail-hosting-lifecycle-and-domain-provisioning.md) | 0072, 0066, 0067 | 7 |
| [0074 Authentication and channel security](Todo/0074-mail-authentication-and-channel-security.md) | 0073 | 11 |
| [0075 SMTP ingress and anti-relay safeguards](Todo/0075-mail-smtp-ingress-and-anti-relay-safeguards.md) | 0074, 0077-A (0075-I); 0075-I, 0076, 0077, 0078, 0079, 0084, 0086, 0087 (closure) | 12 |
| [0076 Address rewriting, maps and routing](Todo/0076-mail-address-rewriting-maps-and-routing.md) | 0075-I | 12 |
| [0077 Durable outbound delivery and queue engine](Todo/0077-mail-durable-outbound-delivery-and-queue-engine.md) | 0077-A, 0075-I, 0076 (stage B) | 13 |
| [0078 MTA transports and extension interfaces](Todo/0078-mail-mta-transports-and-extension-interfaces.md) | 0077 | 12 |
| [0079 Native mailbox storage and delivery](Todo/0079-mail-native-mailbox-storage-and-delivery.md) | 0074, 0077 | 13 |
| [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | 0079 | 17 |
| [0081 POP3, submission relay and protocol proxying](Todo/0081-mail-pop3-submission-relay-and-protocol-proxying.md) | 0079, 0080 | 7 |
| [0082 Sharing, quotas, retention and policy](Todo/0082-mail-sharing-quotas-retention-and-policy.md) | 0080 | 8 |
| [0083 Search, indexing and repair](Todo/0083-mail-search-indexing-and-repair.md) | 0079, 0080 | 5 |
| [0084 Spam analysis core and policy](Todo/0084-mail-spam-analysis-core-and-policy.md) | 0075-I, 0079 | 18 |
| [0085 Sieve and native mail automation](Todo/0085-mail-sieve-and-native-mail-automation.md) | 0082, 0084 | 11 |
| [0086 Mail authentication, signing and reports](Todo/0086-mail-mail-authentication-signing-and-reports.md) | 0084, 0077 | 10 |
| [0087 Reputation, greylisting and abuse controls](Todo/0087-mail-reputation-greylisting-and-abuse-controls.md) | 0084 | 11 |
| [0088 Statistical learning and fuzzy scanning](Todo/0088-mail-statistical-learning-and-fuzzy-scanning.md) | 0084, 0087 | 8 |
| [0089 External integrations and extensibility](Todo/0089-mail-external-integrations-and-extensibility.md) | 0084, 0086, 0088, 0078 | 12 |
| [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | 0077, 0082, 0084, 0086 | 14 |
| [0091 Migration, recovery and format compatibility](Todo/0091-mail-migration-recovery-and-format-compatibility.md) | 0079, 0083, 0085, 0088, 0090 | 7 |
| [0092 Production qualification and parity closure](Todo/0092-mail-production-qualification-and-parity-closure.md) | 0072, 0073, 0074, 0075, 0076, 0077, 0078, 0079, 0080, 0081, 0082, 0083, 0085, 0084, 0086, 0087, 0088, 0089, 0090, 0091 | 7 |

## 0072 — Baseline and parity contract

Owner: [0072 Baseline and parity contract](Todo/0072-mail-baseline-and-parity-contract.md). Reference families: P, D, R. All rows verified on 2026-12-25 by `bash tests/parity.sh`, MAIL-0072-02 as a contract (no native listener exists yet); see the PRD's "Requirement state" section. The PRD stays open until the owner confirms the provisional answers P-1 to P-7 and the classification.

| ID | Capability | Server | Organization | Personal | Rule | Acceptance / test evidence |
| --- | --- | --- | --- | --- | --- | --- |
| MAIL-0072-01 | Baseline versions and feature universe | frozen reference versions, supported builds, license inventory | - | - | single | Pin releases, hashes, upstream manifests; enumerate each option, module, command and capability and reject unassigned identifiers. Provisional answer: P-4. |
| MAIL-0072-02 | Protocol and extension conformance | capability declarations, enabled protocol profiles | approved profile selection | - | limit | Run transcripts against reference versions and standards; do not advertise unsupported capabilities. |
| MAIL-0072-03 | Legacy compatibility boundary | compatibility profile and approved migration formats | migration choice | own import choice | override | Classify each CLI, config, API, plugin and storage format as native equivalent or exact interoperability; owner signs off on differences. |
| MAIL-0072-04 | Feature and policy traceability | declaration, revision, evidence | inspect applicable declarations | inspect own declarations | single | CI fails for unassigned active upstream identifiers, unclassified capabilities, duplicate identifier keys or mapping edges, missing PRD/owner/settings/test evidence targets, or unresolved owner dispositions. |

## 0073 — Hosting lifecycle and domain provisioning

Owner: [0073 Hosting lifecycle and domain provisioning](Todo/0073-mail-hosting-lifecycle-and-domain-provisioning.md). Reference families: P, D, R, F. All rows proposed / unverified.

| ID | Capability | Server | Organization | Personal | Rule | Acceptance / test evidence |
| --- | --- | --- | --- | --- | --- | --- |
| MAIL-0073-01 | Optional hosting capability | enable hosting, instance readiness | opt in for eligible domains | connect hosted or external account | override | Default installation exposes no hosting listeners; disable without losing mail or breaking external accounts. |
| MAIL-0073-02 | Domain ownership and verification | approved domain admission and uniqueness | prove domain control, manage own domains | - | resource | Prevent overlapping claims across two orgs; negative DNS proof fails; domain removal drains safely. |
| MAIL-0073-03 | Virtual mailbox provisioning | capacity and provisioning policy | create/deactivate mailbox tied to canonical identity | own mailbox connection | resource | Create, disable, restore, and reconcile account lifecycle; no identity shadow table as authority. |
| MAIL-0073-04 | Domain/address lifecycle | host identity, address policy | domain aliases and address lifecycle | authorized identity selection | resource | Rename and deprovision with retained data, immutable IDs, quarantine of recycled addresses. |
| MAIL-0073-05 | DNS onboarding | allowed MX and DNS profile | guided MX, A/AAAA, SPF, DKIM, DMARC, MTA-STS, TLS-RPT and reverse DNS checks | view status of own hosted account | resource | Local authoritative DNS fixtures, missing/invalid record diagnostics and verified public test-domain gate. |
| MAIL-0073-06 | Native and external mailbox coexistence | provider capabilities and approved egress | managed domain selection | account selection and connection | resource | Hosted + external mail in existing unified Inbox, no forced hosting or degradation. |
| MAIL-0073-07 | Settings v1 manifest and admin placement | install-wide policy, permissions | tenant policy, delegated privileges | own effective values | single | 0066 shared contract and five-second change limit, locks, provenance, single-org projection, audit. |

## 0074 — Authentication and channel security

Owner: [0074 Authentication and channel security](Todo/0074-mail-authentication-and-channel-security.md). Reference families: P, D, R, F. All rows proposed / unverified.

| ID | Capability | Server | Organization | Personal | Rule | Acceptance / test evidence |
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

## 0075 — SMTP ingress and anti-relay safeguards

Owner: [0075 SMTP ingress and anti-relay safeguards](Todo/0075-mail-smtp-ingress-and-anti-relay-safeguards.md). Reference families: P, D. All rows proposed / unverified.

| ID | Capability | Server | Organization | Personal | Rule | Acceptance / test evidence |
| --- | --- | --- | --- | --- | --- | --- |
| MAIL-0075-01 | SMTP protocol state machine | listener profiles and bounded limits | - | - | single | RFC 5321 SMTP conversations, malformed commands, sequencing, multiline replies, RSET/NOOP/QUIT and partial reads. |
| MAIL-0075-02 | Submission and relay separation | port 25 vs 465/587 and authentication baseline | restrict submission/relay use | authorized sending identities | limit | Unauthenticated external relay denied; hosted inbound accepted; authenticated submission identity bound. |
| MAIL-0075-03 | EHLO extensions and negotiation | supported extensions, per-listener options | restrict optional capabilities | - | limit | SIZE, PIPELINING, 8BITMIME, SMTPUTF8, CHUNKING/BDAT, DSN, STARTTLS, AUTH, enhanced status codes, REQUIRETLS. |
| MAIL-0075-04 | ESMTP internationalized addresses | SMTPUTF8 capability policy | domain address policy | valid international address usage | resource | Unicode headers and local-parts, IDNA and non-UTF8 peer fallback with safe diagnostics. |
| MAIL-0075-05 | DATA and BDAT framing | message/line size, request deadlines, throughput floors | smaller limits | - | limit | Fuzz framing, bare CR/LF, dot-stuffing, pipelining, smuggling and partial DATA; reject safely without truncating. |
| MAIL-0075-06 | SMTP client verification and postscreen | connection reputation, pregreeting, protocol checks | stricter compatible recipient policy | - | limit | Simulated improper clients, DNS list failures, greet/pipeline tests with bounded memory. |
| MAIL-0075-07 | Trusted proxy context | approved HAProxy v1/v2, XCLIENT, XFORWARD peers | - | - | single | Spoofed source headers rejected; configured upstream context accepted only on trusted private connections. |
| MAIL-0075-08 | Access restrictions | IP/CIDR/host/HELO/envelope/recipient rules | additional rules scoped to own hosted domains | own sender lists after acceptance | merge | Ordered decision tests including upper-level hard denies and mixed recipient organizations. |
| MAIL-0075-09 | Recipient validation and verify | privacy and bounded verification policy | accepted addresses/catch-all and restrictions | - | resource | Unknown recipient 5xx, temporary lookup 4xx; no directory enumeration or unsolicited verification backscatter. |
| MAIL-0075-10 | SMTP session anti-abuse | connect, error, recipient, request rate/max budgets | stricter account/domain limits | - | limit | Throttles preserve legitimate retry; stress, slowloris, invalid command and connection storm checks. |
| MAIL-0075-11 | Address command privacy | VRFY/EXPN/ETRN enable and access controls | restrict per own domains | - | limit | VRFY/EXPN cannot enumerate directory by default; ETRN only authorized; tests for permitted and refused use. Disposition: D-5. |
| MAIL-0075-12 | Null reverse path and bounces | DSN acceptance and loop prevention | own domain policy | - | override | Accept valid null reverse path to valid recipient; no loops or misrouting across tenants. |

## 0076 — Address rewriting, maps and routing

Owner: [0076 Address rewriting, maps and routing](Todo/0076-mail-address-rewriting-maps-and-routing.md). Reference families: P, D. All rows proposed / unverified.

| ID | Capability | Server | Organization | Personal | Rule | Acceptance / test evidence |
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

## 0077 — Durable outbound delivery and queue engine

Owner: [0077 Durable outbound delivery and queue engine](Todo/0077-mail-durable-outbound-delivery-and-queue-engine.md). Reference families: P, F. All rows proposed / unverified.

| ID | Capability | Server | Organization | Personal | Rule | Acceptance / test evidence |
| --- | --- | --- | --- | --- | --- | --- |
| MAIL-0077-01 | Durable acceptance and spool | durable volume policy, capacity and overflow response | quota limits | own outbox state | limit | Acknowledge 250 only after committed message and recipients; kill worker before/after commit; no acknowledged loss. |
| MAIL-0077-02 | Queue lifecycle | incoming/active/deferred/hold/bounce queues, scheduler tuning | view own queue status and bounded actions | view own sent status | resource | Crash recovery, transitions and per-recipient persistence; no silent deletes. |
| MAIL-0077-03 | Retry scheduling | min/max backoff, lifetime, retry jitter | stricter lifetime/approved profile | retry own eligible send | limit | Temporary error retries, permanent error terminal, retry after lost acknowledgement is reported ambiguous and handled explicitly. |
| MAIL-0077-04 | Fair delivery and concurrency | per-destination concurrency, dispatch, load shedding | quota/fairness weights | own sending cap | limit | No noisy-neighbor starvation, destination suspension and retry; load test with slow peer. |
| MAIL-0077-05 | SMTP and LMTP client | transport capabilities, timeout, source identity, pooled connection | permitted relay selection | - | override | SMTP/LMTP transcript including per-recipient outcomes, PIPELINING, SMTPUTF8, DSN, 8BITMIME, SIZE and BDAT where advertised. |
| MAIL-0077-06 | SMTP connection reuse | idle TTL, socket limits, cache allocation | capped concurrency | - | limit | Safe reuse across messages; no authenticated identity or tenant leakage. |
| MAIL-0077-07 | SMTP outbound authentication | approved relay credentials and SASL mechanisms | choose authorized secret reference | use own external provider account credentials only | resource | Auth success, bad credentials, tenant isolation, no plaintext fallback. |
| MAIL-0077-08 | Outbound TLS policy | TLS modes, min versions, DANE/DNSSEC, REQUIRETLS, trust, MTA-STS and exceptions | stricter domain/route policy | request require TLS when allowed | limit | Certificate/DANE failures defer, strict policy never silently downgrades, opportunistic Internet transport disclosed. |
| MAIL-0077-09 | TLS reporting | TLS-RPT scheduling, redact/report policy | own domain reports and approved destinations | - | resource | TLS failures counted accurately, report safe delivery and retention; synthetic peer. |
| MAIL-0077-10 | Delivery statuses and DSNs | bounce/defer/trace templates, status rewrite rules | approved language and branding | own delivery notifications | override | RFC DSN per recipient, null sender, no backscatter, template variables and enhanced codes. |
| MAIL-0077-11 | Delay warnings and double bounce | thresholds and postmaster routing | own administrative contact | own notification preference | override | Single notification per window; undeliverable DSN does not loop. |
| MAIL-0077-12 | Queue controls | list, inspect metadata, hold/release/retry/requeue/delete/flush | own org queue only if authorized | own cancel before handoff/retry per policy | resource | Stale queue token rejection, audit, destructive confirmation; no message exposure through default diagnostics. |
| MAIL-0077-13 | Local submission and queue injection | authenticated CLI/API and trusted internal submit endpoints | scoped application integration approval | native compose and submit | resource | Native and external submission share durable pipeline, idempotency and send authority; no setuid helper needed. |

## 0078 — MTA transports and extension interfaces

Owner: [0078 MTA transports and extension interfaces](Todo/0078-mail-mta-transports-and-extension-interfaces.md). Reference families: P, D, R. All rows proposed / unverified.

| ID | Capability | Server | Organization | Personal | Rule | Acceptance / test evidence |
| --- | --- | --- | --- | --- | --- | --- |
| MAIL-0078-01 | Local delivery agent equivalence | native delivery strategy, mailbox-file compatibility profile | domain delivery choice | - | resource | Mailbox delivery/local alias semantics without requiring root or OS account access. |
| MAIL-0078-02 | SMTP/LMTP/virtual/error/discard transports | approved transport types | allowed routing choices | - | resource | Route each transport, intentional drop only explicit admin policy and audit; error status fixture. |
| MAIL-0078-03 | Pipe and external delivery | approved isolated workload/executable reference, no shell interpolation | authorized integration selection | - | resource | Equivalent safe extension contract; argv injection and privilege boundary tests. Exact arbitrary command support decision. Disposition: D-7. |
| MAIL-0078-04 | QMQP and ETRN legacy channels | disabled-by-default listeners and allowlists | scoped permitted use | - | limit | Protocol interoperability in isolated fixtures, no untrusted relay, bounded payloads. Disposition: D-5. |
| MAIL-0078-05 | UUCP and Maildrop-equivalent transport | opt-in legacy adapters or approved extension | authorized route use | - | resource | Representative legacy route delivery outcome and error propagation; explicit owner compatibility decision. Disposition: D-5. |
| MAIL-0078-06 | Before and after queue filters | approved filter pipeline, failure policy | additional tenant filters | own permitted mail rules after acceptance | merge | Filter exactly once at chosen stage; timeouts defer when mandatory; no queue reinjection loops. |
| MAIL-0078-07 | Milter client and external policy delegation | approved sockets/services, capability restrictions | approved policy/profile | - | resource | Milter negotiation, header/body edits, reject/tempfail/accept; SMTP policy request decisions validated with context and bounded duration. |
| MAIL-0078-08 | Header/body inspection | mandatory rules and action precedence | additional policy rules | own selective rules | merge | Decode-safe bounded matching; no upper-level deny bypass; exact test actions. |
| MAIL-0078-09 | Maps and delegated policy API | managed revision and authorized external table lookup | scoped maps | - | resource | Socketmap/TCP/API semantics with authenticated transport, atomic map updates; no arbitrary network access. Disposition: D-4. |
| MAIL-0078-10 | Multi-instance management | isolated namespaces, listener/queue/resource profiles | assigned domain/instance only | - | resource | Independent instances do not share spool or defaults accidentally; lifecycle and failure containment. |
| MAIL-0078-11 | Service lifecycle and spawn equivalence | declarative service definitions, per-worker limits and logs | assigned instance only | - | resource | master/spawn and postlogd behavior mapped to supervised workers; no arbitrary host process spawning. Disposition: D-7. |
| MAIL-0078-12 | Lookup database indexing and locking | approved database files/import, consistency, lock strategy | approved own maps | - | resource | postmap/postalias/postlock equivalent safe update/query/lock semantics and read-only imported legacy database formats; atomic publication. Disposition: D-4. |

## 0079 — Native mailbox storage and delivery

Owner: [0079 Native mailbox storage and delivery](Todo/0079-mail-native-mailbox-storage-and-delivery.md). Reference families: D, P, F. All rows proposed / unverified.

| ID | Capability | Server | Organization | Personal | Rule | Acceptance / test evidence |
| --- | --- | --- | --- | --- | --- | --- |
| MAIL-0079-01 | RFC message bytes and MIME metadata | original bytes, parser budgets, content address policy | allowed storage profiles | own message access | resource | Preserve exact raw message and normalized search metadata; bounded malformed MIME and charset parsing. |
| MAIL-0079-02 | Mailbox data model and transactions | storage/metadata durability policy | tenant storage assignment | own folders/mailbox state | resource | Atomic append/copy/move/expunge with committed blobs, UIDVALIDITY, UIDNEXT and modseq monotonic. |
| MAIL-0079-03 | IMAP namespaces and folder hierarchy | reserved names and delimiter defaults | approved shared and public namespaces | private hierarchy and subscriptions | resource | Unicode folders, rename/delete, reserved folders, duplicate collisions, cross-tenant negative tests. |
| MAIL-0079-04 | LMTP server and LDA | approved delivery endpoints and authority | accepted recipient domain policy | - | resource | LMTP per-recipient response, duplicate retry reconciliation and Sieve hook; local API equivalent. |
| MAIL-0079-05 | Message flags and keywords | supported flags and keyword limits | policy restrictions | own flags, read, starred, labels | resource | Concurrent stores, flags unchanged on rollback, keyword semantics across clients. |
| MAIL-0079-06 | Storage compression | approved fs/mail compression algorithms and budgets | storage policy selection | - | override | Round-trip compressed original bytes, bomb limits and migration across versions. |
| MAIL-0079-07 | Encryption at rest and mailbox keys | key custody, rotation, backup procedures | approved isolated key profiles | no key material shown; own recovery where supported | resource | Encrypt message/blob, rotate keys and restore; unauthorized tenant and corrupt ciphertext failures. |
| MAIL-0079-08 | Alternate storage tier and purge | hot/cold pool, migration/purge constraints | retention/tier policy | - | limit | Atomic altmove and purge; interruption recovery, no referenced blob loss. |
| MAIL-0079-09 | Dedupe and attachment single instance | tenant-scoped dedup and refcount policy | storage optimization policy | - | resource | Identical messages across tenant remain logically isolated; delete references safely. |
| MAIL-0079-10 | Maildir and mailbox format support | approved Maildir, mbox, sdbox/mdbox and import/export profile | migration selection | own portable import/export | resource | Read/write or lossless migration equivalence per owner decision, preserve bytes/date/UID mappings; no foreign DB coupling. Disposition: D-2. |
| MAIL-0079-11 | imapc and pop3c storage proxy behaviors | approved remote provider/format adapters | permitted backend selection | own externally hosted account | resource | Remote folder or POP mailbox proxy, cache coherence, disconnect and credentials isolation. |
| MAIL-0079-12 | Filesystem compatibility and NFS | storage provider, lock/fs consistency and recovery contract | approved storage pool | - | single | Validate atomic metadata/blob operations under supported provider; NFS compatibility decision, no unqualified shared-volume HA. Provisional answer: P-1 (NFS is not supported). |
| MAIL-0079-13 | Mailbox file security and AppArmor equivalence | sandbox, seccomp/AppArmor restrictions and approved storage pools | - | - | single | Rootless workload, confinement tests against unrelated paths and resources; documented backend-specific capabilities. |

## 0080 — IMAP server and extensions

Owner: [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md). Reference families: D. All rows proposed / unverified.

| ID | Capability | Server | Organization | Personal | Rule | Acceptance / test evidence |
| --- | --- | --- | --- | --- | --- | --- |
| MAIL-0080-01 | IMAP state machine and base commands | enabled IMAP profile, timeouts and limits | restrict protocol use | clients authenticate to own mailboxes | limit | CAPABILITY, LOGIN/AUTH, SELECT/EXAMINE, FETCH, STORE, SEARCH, APPEND, COPY, EXPUNGE, LIST, STATUS, CLOSE and logout transcripts. |
| MAIL-0080-02 | Literals and IMAP framing | max literal/command and streaming budget | lower limits | - | limit | LITERAL+/LITERAL-, synchronizing literals, continuation, literal failure and parser fuzz. |
| MAIL-0080-03 | IMAP TLS and SASL-IR | secure IMAP listener and auth profile | stricter policy | own permitted client credentials | limit | STARTTLS, IMAPS, SASL initial response, auth state resets. |
| MAIL-0080-04 | UIDPLUS and stable IDs | supported protocol capability | - | - | single | APPENDUID, COPYUID, UID EXPUNGE and persistent UID semantics after crash. |
| MAIL-0080-05 | CONDSTORE and QRESYNC | modseq/history retention bounds | stricter history limits | sync own client | limit | Conditional STORE conflict; VANISHED and reconnect delta across workers. |
| MAIL-0080-06 | IDLE and NOTIFY | session and event limits | narrower quotas | own subscriptions and notify preference | limit | Reliable event delivery to clients across concurrent sessions, revoked access stops events. |
| MAIL-0080-07 | LIST extensions | supported LIST flags | - | subscriptions/special-use folder choices | resource | NAMESPACE, CHILDREN, LIST-EXTENDED, LIST-STATUS, SPECIAL-USE, MYRIGHTS, STATUS=SIZE and Important keyword/attribute. |
| MAIL-0080-08 | MULTIAPPEND, CATENATE, APPENDLIMIT and REPLACE | count and bytes limits | lower append limits | own append operations | limit | Atomic MULTIAPPEND; CATENATE authorized URLs; APPENDLIMIT responses and REPLACE consistency. |
| MAIL-0080-09 | BINARY, URLAUTH, URLFETCH | enabled URL auth scope, expiry and limits | narrower scope | authorize own permitted content | limit | BINARY decoding, extended URLFETCH/PARTIAL, scoped tokens and revocation. |
| MAIL-0080-10 | MOVE and UNSELECT | supported capabilities | - | own folder actions | resource | Atomic MOVE incl UID mapping and EXPUNGE behavior, UNSELECT without implicit expunge. |
| MAIL-0080-11 | ESEARCH and SAVE results | search limits and supported extensions | stricter query limits | own searches | limit | ESEARCH, SEARCHRES, WITHIN, CONTEXT=SEARCH/ESORT, partial results and SEARCH=MIMEPART documented subset. |
| MAIL-0080-12 | SORT, THREAD and fuzzy | sort/thread algorithms, FTS policy | query constraints | sort/thread own mail | resource | SORT, DISPLAY, THREAD, I18NLEVEL=1, FUZZY, international collation and bounded search. |
| MAIL-0080-13 | METADATA and ID | allowed shared metadata, size and identity disclosure | namespace metadata | private metadata | resource | METADATA scoped reads/writes and ID without leaking platform secrets. |
| MAIL-0080-14 | ENABLE, COMPRESS and response codes | supported extensions and compression budget | narrower profile | request supported options | limit | ENABLE, COMPRESS=DEFLATE, standardized response codes; decompression limits. |
| MAIL-0080-15 | SAVEDATE, PREVIEW and progress | preview caps and progress policy | privacy policy | own preview content | resource | SAVEDATE, PREVIEW, command progress notifications; no preview for inaccessible data. |
| MAIL-0080-16 | ACL, QUOTA and IMAPSIEVE interop | protocol exposure policy | delegated administration | own eligible mailbox ACL/quota/rules | resource | Wire extensions agree with 0082/0085; no advertised unsupported features. |
| MAIL-0080-17 | IMAP authenticated login referrals | approved referral routes and profile | approved org route | - | resource | RFC 2221 referrals and denied untrusted targets; may share proxy implementation with 0081. |

## 0081 — POP3, submission relay and protocol proxying

Owner: [0081 POP3, submission relay and protocol proxying](Todo/0081-mail-pop3-submission-relay-and-protocol-proxying.md). Reference families: D, P. All rows proposed / unverified.

| ID | Capability | Server | Organization | Personal | Rule | Acceptance / test evidence |
| --- | --- | --- | --- | --- | --- | --- |
| MAIL-0081-01 | POP3 base transactions | POP listener enable policy and session bounds | allow/restrict POP access | own authorized sessions | limit | USER/PASS, STAT, LIST, RETR, DELE, NOOP, RSET, QUIT; deletion only committed during transition. |
| MAIL-0081-02 | POP3 extensions and migration | CAPA, UIDL identity format, TOP, STLS, PIPELINING and enhanced codes | stricter permitted POP settings | own mailbox preferences | override | Stable UIDLs across migration, POP3 SASL and old client fixtures; concurrent session rules. Disposition: D-6. |
| MAIL-0081-03 | POP3 maildrop presentation | default folder, dotstuff and CRLF semantics | retention constraints | own eligible leave-on-server client behavior | resource | Correct octet counts, dot-stuff, failed RETR and no accidental delete. |
| MAIL-0081-04 | Submission server extension BURL | SMTP submission, URLAUTH bounds, BURL | authorized identity and limits | use own eligible tokens | limit | BURL with IMAP URL fetch scoped and atomic; authorization denial no partial send. |
| MAIL-0081-05 | Protocol login proxy | approved IMAP/POP3/submission/LMTP/ManageSieve endpoints, loop caps | assign approved backend | - | resource | Forwarding params, backpressure and TLS, login referral, no tenant crossing. |
| MAIL-0081-06 | Proxy failover and referrals | routing profiles, health/connection limits | approved region/instance | - | resource | Login referral only approved endpoint; HAProxy/director-equivalent session affinity, no stale auth. |
| MAIL-0081-07 | Dovecot admin/auth/dict protocol interop | private compatibility endpoints, scoped service credentials | permitted scoped service use | - | resource | Wire-level compatibility chosen in 0072; no raw privileged socket accessible from browsers. Disposition: D-3. |

## 0082 — Sharing, quotas, retention and policy

Owner: [0082 Sharing, quotas, retention and policy](Todo/0082-mail-sharing-quotas-retention-and-policy.md). Reference families: D, P, F. All rows proposed / unverified.

| ID | Capability | Server | Organization | Personal | Rule | Acceptance / test evidence |
| --- | --- | --- | --- | --- | --- | --- |
| MAIL-0082-01 | ACL and sharing | allowed ACL model and organization sharing caps | shared/public mailboxes and delegated rights | grant permitted rights on own mailbox | resource | RFC 4314 rights, inheritance, owner/group/global semantics, every operation reauthorized; no delegate send-as escalation. |
| MAIL-0082-02 | Mailbox quotas | maximum bytes, messages, folders and reserved overhead | per-member quota ceiling/allocations | view own usage and lower self limit if permitted | limit | IMAP QUOTA, LMTP over-quota, quota clone/usage export, concurrent appends, quota recalc and no partial message. |
| MAIL-0082-03 | Trash and lazy expunge | mandatory min/max retention, deletion safeguards | retention limits and trash policy | own eligible deletion and retention choice | limit | Trash and lazy-expunge behavior, auto expunge with confirmation/delay for tightened destructive policy, restore before purge. |
| MAIL-0082-04 | Virtual mailbox and views | query budgets and view capability | shared virtual definitions where permitted | own saved query/virtual folder | resource | Unread/smart folders reflect source without new copies; revoked rights remove results. |
| MAIL-0082-05 | Mailbox notifications | event and delivery bounds | approved notifications and suppressions | opt in/out and channel preferences | override | Notify, notify-status, push-notification and webhook equivalence; no content via unexpected channels. |
| MAIL-0082-06 | Mailbox welcome and last-login | default provisioning event and privacy limits | own welcome policy and administrative status | own session status | resource | Welcome action only once, last-login visible as permitted; no access to unrelated sessions. |
| MAIL-0082-07 | Shared mailbox actor rules | owner policy isolation and permission floor | shared mailbox management | personal block/rules for owned mailbox, not delegate | resource | Owner policies apply; delegates' personal filters never affect shared mailbox; same FP Mail semantics. |
| MAIL-0082-08 | Hosted vs cached data retention | separate retention declarations for hosted storage and external cache | retention caps/lower bounds | own supported preferences | limit | Existing 0067 cache cleanup never deletes on remote provider; hosted deletion distinct confirmation, grace period, audit. |

## 0083 — Search, indexing and repair

Owner: [0083 Search, indexing and repair](Todo/0083-mail-search-indexing-and-repair.md). Reference families: D, F. All rows proposed / unverified.

| ID | Capability | Server | Organization | Personal | Rule | Acceptance / test evidence |
| --- | --- | --- | --- | --- | --- | --- |
| MAIL-0083-01 | Full text search | indexing and tokenization budgets | index retention/privacy constraints | own search preferences | limit | FTS, FTS-flatcurve and FTS-solr functional equivalent native index/search; compare representative query corpora. |
| MAIL-0083-02 | Indexing MIME and languages | charset aliases, language/tokenizer and attachment budget | approved attachment search policy | own eligible search | limit | Unicode/CJK, headers/body, attachment index, malformed bytes and parser limits. |
| MAIL-0083-03 | Incremental indexes and cache | index/cache retention, warm-up budget | quota constraints | - | limit | Index transactional change propagation, stale index no false authorization, repair after crash. |
| MAIL-0083-04 | Repair, force-resync and rebuild | authorized maintenance operations | scoped approved repair | request own mailbox reindex | resource | Repair corrupt derived state without changing original message bytes or silently fabricating UIDs. |
| MAIL-0083-05 | Message query and bulk actions | admin bulk operation bounds | permitted tenant bulk maintenance | own query/copy/move/fetch/flag/delete | resource | Paginate large searches, idempotent batch, partial errors explicit, destructive confirmation and authorized results. |

## 0084 — Spam analysis core and policy

Owner: [0084 Spam analysis core and policy](Todo/0084-mail-spam-analysis-core-and-policy.md). Reference families: R, P, D, F. All rows proposed / unverified.

| ID | Capability | Server | Organization | Personal | Rule | Acceptance / test evidence |
| --- | --- | --- | --- | --- | --- | --- |
| MAIL-0084-01 | Asynchronous scan pipeline | pre/filter/composite/post stages, deadlines and budgets | additional approved rules by tenant | personal post-delivery rules | merge | Deterministic score after required checks; mandatory timeout defers or quarantines as configured; no scan bypass. |
| MAIL-0084-02 | Symbol registry and weighted scoring | versioned rule and group weights, locks | override allowed weights | bounded personal sensitivity | override | Multiple check outputs combine predictably, score provenance, group caps, duplicate prevention. |
| MAIL-0084-03 | Composite rules | bounded expressions and dependencies | approved extra compositions | own permitted rules | merge | AND/OR/NOT, precedence, symbol removal/caps and cycle rejection. |
| MAIL-0084-04 | Action thresholds | hard security action floors plus default thresholds | stricter thresholds and allowed actions | select own Junk/mark threshold within bounds | limit | No action, header, rewrite subject, greylist, reject, soft reject, quarantine and discard only where explicit authorized; ordered thresholds. |
| MAIL-0084-05 | Force actions and whitelist | hard denies and approved force-action/exception rules | scoped additional denies/soft-score exceptions | own trusted senders for soft scores only | merge | No whitelist bypasses relay, mandatory malware, sender/domain hard block or tenant access. |
| MAIL-0084-06 | Per-message selectors and settings IDs | typed selector/expression registry, scope rules | select rules by own verified recipient/domain | choose own mailbox filtering profile | override | Recipient, sender, IP, authenticated actor, group and combinations; mixed recipient split decisions safely. |
| MAIL-0084-07 | Regexp content rules | approved regex engines and time budget | tenant rules | own bounded filters | merge | Header/raw/text/body/URL matching, regexp and multi-pattern acceleration equivalent, no ReDoS. |
| MAIL-0084-08 | Multimap and trie | approved map types, subscriptions, suffix/regex budgets | local maps and allowed updates | own eligible sender lists | merge | Exact/hash/CIDR/regex/suffix/selector lookups, atomic map refresh and fallback. |
| MAIL-0084-09 | MIME type and attachment analysis | blocked types, parser and archive budgets | narrower content restrictions | own safe filing rules | merge | MIME mismatches, nested archives, malformed boundaries, filename/extension confusion, charset variants and zero unsafe execution. |
| MAIL-0084-10 | Header and structural heuristics | hfilter, MID, once_received, mail-list and spoof checks | approved score overrides | bounded preference | override | Synthetic fixtures for message ID, HELO, Received, routing and list heuristics; per-symbol explanation. |
| MAIL-0084-11 | Chartable, language and encoding | charset profiles, confusable/tokenizer rules | approved weights | - | override | Unicode and mixed scripts, URL extraction across encodings, international language cases. |
| MAIL-0084-12 | Phishing and URL analysis | lookalike, displayed-link, TLD and URL policy | stricter rules, verified exceptions | own safe allow/deny preference | merge | Confusable sender/link and mismatch tests; no link fetch unless egress approval. |
| MAIL-0084-13 | URL redirector | default off, approved destinations, timeout/hop/bytes and SSRF bounds | approved tenant use | - | limit | Local mock redirects, loop/private-IP/DNS rebinding denied; no credential forwarding. |
| MAIL-0084-14 | Milter headers and message modification | trusted header generation/removal, allowed modifications | approved tagging prefix/header | own display choice | override | Strip forged spam/auth headers; add trusted score; preserve sign order and originals as required. |
| MAIL-0084-15 | SpamAssassin rule import | approved compatible rule catalog, sandboxed parser | scoped rule imports | - | resource | Compare supported rule actions/weights/regex semantics, unsupported rules explicit and tracked. |
| MAIL-0084-16 | Quarantine and manual decisions | minimum retention and restricted release permissions | own org quarantine handling and notice | own eligible review/release/report | resource | Isolate untrusted content; release rechecks policy and access, audit and duplicate prevention. |
| MAIL-0084-17 | Ruleset and selector testing | approved sandbox and deterministic test fixtures | test own rule sets | test own permitted rules | resource | Test selector, regex, map, symbol and composite execution without production mutation; explain rule source and score. |
| MAIL-0084-18 | Content HTML, image and text ratio analysis | safe MIME/HTML parser, image metadata and content budgets | additional approved rules | - | merge | Detect hidden text, ratio, image metadata and URL/text structure without executing HTML or accessing remote media. |

## 0085 — Sieve and native mail automation

Owner: [0085 Sieve and native mail automation](Todo/0085-mail-sieve-and-native-mail-automation.md). Reference families: D, R, F. All rows proposed / unverified.

| ID | Capability | Server | Organization | Personal | Rule | Acceptance / test evidence |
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

## 0086 — Mail authentication, signing and reports

Owner: [0086 Mail authentication, signing and reports](Todo/0086-mail-mail-authentication-signing-and-reports.md). Reference families: R, P. All rows proposed / unverified.

| ID | Capability | Server | Organization | Personal | Rule | Acceptance / test evidence |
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

## 0087 — Reputation, greylisting and abuse controls

Owner: [0087 Reputation, greylisting and abuse controls](Todo/0087-mail-reputation-greylisting-and-abuse-controls.md). Reference families: R, P. All rows proposed / unverified.

| ID | Capability | Server | Organization | Personal | Rule | Acceptance / test evidence |
| --- | --- | --- | --- | --- | --- | --- |
| MAIL-0087-01 | DNS reputation lists | approved DNSBL/DNSWL/RBL, URIBL/SURBL providers, budgets and weights | additional approved lists and stricter thresholds | - | merge | Parallel lookups for peer/sender/domain/URL/email; synthetic DNS codes, NXDOMAIN, timeout and rate limits. |
| MAIL-0087-02 | ASN and geography | approved ASN/country data sources and scoring | own domain score policy | - | override | Deterministic lookups and cache, no location-based identity assertion; provider opt-in. |
| MAIL-0087-03 | Reputation module | keys, decay, scope, model budget | separate tenant reputation and allowed shared signals | optional own signal preferences | resource | IP/domain/URL/SPF/DKIM/custom keys, bounded update and poison/cross-tenant tests. |
| MAIL-0087-04 | Greylisting | enabled policy, triplet storage, retry window and exception bounds | stricter compatible policy | no prequeue veto | limit | 4xx then accepted after valid retry, expiry, IPv6 normalized, mixed recipients and HA counters. |
| MAIL-0087-05 | Rate limiting | global/leaky-bucket limits and hard tier | narrower per-domain/account/IP limits | lower self quota if allowed | limit | Concurrent counters atomic, selector buckets, burst, retry response and no cross-org quota interference. |
| MAIL-0087-06 | Known senders and replies | evidence/TTL policy and prevent toxic allow override | own verified sender/reply data | own prior correspondent signal | resource | Reply tracking and first-time sender markers; opaque correlation, no forged From trust, expiration. |
| MAIL-0087-07 | MX check | DNS/connectivity budgets and approved egress | stricter sender-domain policy | - | limit | Synthetic valid/invalid/unavailable MX probes; no scanning private ranges or unbounded probing. |
| MAIL-0087-08 | Spam traps | designated trap policy, no accidental normal mailbox | approved tenant trap addresses | - | resource | Trap messages train only approved scope; designated action and non-trap mail unaffected. |
| MAIL-0087-09 | p0f and network fingerprinting | operator approved passive signal adapter and privacy policy | optional narrower usage | - | resource | Mock trusted signal, not forged SMTP input; disabled by default and no raw packet capture in app. |
| MAIL-0087-10 | Personal sender block and multi-level rules | server block list on hosted domains | additional own-domain block list | own mailboxes block list | merge | 0067 full cases, IDNA and multiple From, separate envelope/header match semantics; per-recipient reject/defer vs Junk; mixed-recipient safety. |
| MAIL-0087-11 | DNS list provider modules and credentials | operator-approved zone feeds and secret refs | use approved tenant-scoped feeds | - | resource | Per-list return codes, retry, data minimization, DNS limits; no credentials exposed in diagnostics. |

## 0088 — Statistical learning and fuzzy scanning

Owner: [0088 Statistical learning and fuzzy scanning](Todo/0088-mail-statistical-learning-and-fuzzy-scanning.md). Reference families: R, D. All rows proposed / unverified.

| ID | Capability | Server | Organization | Personal | Rule | Acceptance / test evidence |
| --- | --- | --- | --- | --- | --- | --- |
| MAIL-0088-01 | Bayesian classification | token model configuration, training bounds and storage | isolated organization models, optional approved global prior | own model and train spam/ham | resource | Deterministic synthetic corpus, probabilities and model isolation; no content sent to third party. |
| MAIL-0088-02 | Bayes expiration and autolearn | token expiry, balance and autolearn thresholds | stricter training policy | own learning opt-out/preferences | override | Expiry policy, dedupe, class balance and poison protection; background updates audited by IDs. |
| MAIL-0088-03 | Neural classification | approved architecture/model version and compute caps | approved isolated models and thresholds | opt into eligible personal learning | resource | Repeatable training/inference tests, version rollback, accuracy regression against held-out labeled mail. |
| MAIL-0088-04 | Fuzzy hashes and storage | algorithm, similarity thresholds, approved storage peers | tenant-scoped hash policy | own report/train action | resource | Similar campaign messages match across benign variations but different messages don't; partitioned fuzzy stores. |
| MAIL-0088-05 | Fuzzy protocol and replication | authenticated/encrypted peer connections, key refs, replication topology | approved scope share only | - | resource | Interoperate with reference fuzzy worker profile if approved; replay, failover and malicious peer fixtures. Provisional answer: P-2 (no fuzzy exchange with Rspamd servers). |
| MAIL-0088-06 | Manual training and undo | rate/size budgets and allowed reports | tenant abuse-trainer grants | spam/ham report, undo own training | resource | IMAPSIEVE/report events deduped, model changes reversible with provenance; no cross-tenant teacher. |
| MAIL-0088-07 | Model quality and poisoning | holdout metrics, update/rollback gates | own tenant metric thresholds | own false-positive feedback | resource | Compare precision/recall and calibration on controlled corpus; malicious train cannot bypass hard filters. |
| MAIL-0088-08 | Learning statistics and backend portability | store schema, expiry, backup and metric bounds | tenant model and stats | own training counts | resource | Lossless app-owned export/import where supported, regenerate otherwise with explicit loss; no user data outside approved scope. |

## 0089 — External integrations and extensibility

Owner: [0089 External integrations and extensibility](Todo/0089-mail-external-integrations-and-extensibility.md). Reference families: R, D, P, F. All rows proposed / unverified.

| ID | Capability | Server | Organization | Personal | Rule | Acceptance / test evidence |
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

## 0090 — Administrative tooling and diagnosis

Owner: [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md). Reference families: P, D, R, F. All rows proposed / unverified.

| ID | Capability | Server | Organization | Personal | Rule | Acceptance / test evidence |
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

## 0091 — Migration, recovery and format compatibility

Owner: [0091 Migration, recovery and format compatibility](Todo/0091-mail-migration-recovery-and-format-compatibility.md). Reference families: P, D, R, F. All rows proposed / unverified.

| ID | Capability | Server | Organization | Personal | Rule | Acceptance / test evidence |
| --- | --- | --- | --- | --- | --- | --- |
| MAIL-0091-01 | Mail import/export | supported migration profiles, capacity and retention guardrails | approved domain migration | own authorized import/export | resource | Maildir/mbox/dbox/IMAP/POP migration, original bytes and flags/dates/UIDL preservation or explicit mapping; divergence report. Disposition: D-2. |
| MAIL-0091-02 | Configuration and rule migration | Postfix main/master/maps, Dovecot config, Rspamd UCL and rules import profiles | own domain mapping review | own Sieve/preferences import | resource | Dry-run parses approved formats, marks every unsupported knob, secrets refs only, human review; no implicit config execution. |
| MAIL-0091-03 | Dsync and replication-equivalent tools | snapshot/sync protocol choices, staging, rollback bounds | approved tenant migration | - | resource | One/two-way synchronization, incremental change tracking, split-brain prevention and integrity check; exact dsync wire compatibility decision. Disposition: D-3. |
| MAIL-0091-04 | Sieve and spam model migration | allowed portable formats and safe training policy | own rule/model export/import | own rules and approved learn state | resource | Parse/import Sieve and model datasets; incompatible learned formats retrain with disclosed loss, no unsupported silent success. |
| MAIL-0091-05 | Backup and restore | encrypted backup, key custody and RPO/RTO policies | own retention/export and approved restore | own mailbox recover where allowed | resource | Restore queue, canonical metadata, blobs, policy revisions, keys refs/models; missed/duplicate messages and tenant access checked. |
| MAIL-0091-06 | Migration cutover and rollback | explicit freeze/dual-write boundaries, public DNS cutover and rollback approval | own impacted tenant acceptance | see status and preserve account settings | resource | Two-way external provider interoperability, integrity check, no destructive cleanup without separate consent. |
| MAIL-0091-07 | Legacy CLI/API compatibility | approved exact interfaces and disposition catalog | scoped tools | own operations only | resource | If required, test legacy clients/command transcripts; every difference owner-approved; not a fake 100% binary compatibility claim. Disposition: D-9. |

## 0092 — Production qualification and parity closure

Owner: [0092 Production qualification and parity closure](Todo/0092-mail-production-qualification-and-parity-closure.md). Reference families: P, D, R, F. All rows proposed / unverified.

| ID | Capability | Server | Organization | Personal | Rule | Acceptance / test evidence |
| --- | --- | --- | --- | --- | --- | --- |
| MAIL-0092-01 | Deployment and release | optional signed AMD64/ARM64 packages and Compose/Helm profiles | hosting enable if approved | - | resource | Restricted K3s and Compose, no unnecessary public listeners, signed artifacts, SBOM, Trivy, rollback/upgrade qualification. |
| MAIL-0092-02 | Independent scaling | approved workload/resources and HA topology | isolation/quotas/fairness | - | limit | Ingress, delivery, mailbox and scanning workloads scale on measured load; no requirement for upstream daemons. |
| MAIL-0092-03 | Durability and failure recovery | failover contract and RPO/RTO | own impact status and limits | own delivery status | resource | Kill after commit, queue retry after ambiguity, DB/cache/broker/DNS/storage outage, partition and restart; prove no acknowledged loss or tenant escape. |
| MAIL-0092-04 | Security review and fuzzing | mandatory security gates and dependency policy | - | - | single | Fuzz SMTP/IMAP/POP/MIME/Sieve/regex/map/client protocols; injection, SMTP smuggling, SSRF, open relay, auth cross-tenant, replay and denial-of-service regressions. |
| MAIL-0092-05 | Capacity benchmark | target profiles, resource budgets and retention production gates | configured quota/fairness | - | limit | Reproduce workload with synthetic 10,200-mail/20-account existing suite plus explicit larger household/enterprise profiles, compare reference services under same hardware and disclose measured p95/p99. Provisional answer: P-7. |
| MAIL-0092-06 | Public test-domain dogfood | delegated test domain, production gate and approved external endpoints | test org domains | synthetic test account | resource | Only after public-exposure gate; bidirectional with two independent providers, SPF/DKIM/DMARC checks, standard clients and external account coexistence. |
| MAIL-0092-07 | Final parity closure | reference inventory, release evidence and explicit owner dispositions | inspect own supported feature profile | inspect own features/limits | single | Zero unassigned active feature identifiers and zero required untested or unresolved items before claiming full parity; no skipped or waived tests represented as verification. |

## Catalog identifier crosswalk

The [catalog crosswalk](mail-native-parity-catalog.md) expands named upstream commands, RFCs, formats, modules, workers and protocol interfaces into owning capability IDs; each identifier inherits that row's setting scope and evidence rules. The first PRD freezes the machine-discovered inventories and expands this crosswalk, including every documented setting and rule/symbol identifier; unresolved or unassigned items gate parity completion.

## Reference sources

- P1: [Postfix features](https://www.postfix.org/features.html)
- P2: [Postfix guides](https://www.postfix.org/documentation.html)
- P3: [Postfix command/daemon/table catalog](https://www.postfix.org/postfix-manuals.html)
- P4: [Postfix configuration reference](https://www.postfix.org/postconf.5.html)
- P5: [Postfix 3.11.8 release reference](https://www.postfix.org/announcements/postfix-3.11.8.html)
- D1: [Dovecot CE 2.4.5 documentation, including plugins and settings](https://doc.dovecot.org/2.4.5/)
- D2: [Dovecot RFC catalog](https://doc.dovecot.org/2.4.5/core/summaries/rfc.html)
- D3: [Dovecot Sieve guide](https://doc.dovecot.org/latest/core/config/sieve/overview.html)
- R1: [Rspamd feature catalog](https://docs.rspamd.com/about/features/)
- R2: [Rspamd built-in module index](https://docs.rspamd.com/modules/)
- R3: [Rspamd workers](https://docs.rspamd.com/workers/)
- R4: [Rspamd configuration](https://docs.rspamd.com/configuration/)
- R5: [Rspamd releases (4.3.4 reference)](https://github.com/rspamd/rspamd/releases/tag/4.3.4)
- F1: [Platform settings levels](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0066-settings-levels.md)
- F2: [Existing Mail block settings](Todo/0067-mail-settings-and-blocked-senders.md)
- F3: [Mail hosting charter (platform)](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0058-integrated-mail-hosting.md)
- F4: [ADR 009 provider boundary](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/docs/infrastructure-providers.md)
