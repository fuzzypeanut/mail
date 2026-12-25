# PRD 0072 — Native Mail: Baseline and parity contract

Status: **Not started; proposed 2026-12-22.** Part of the [native feature parity matrix](../mail-native-parity-matrix.md), the [catalog crosswalk](../mail-native-parity-catalog.md) and [platform 0058](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0058-integrated-mail-hosting.md) companion amendment.

## Goal

Deliver independently implemented, native Rust baseline and parity contract capabilities to FP Mail as part of the owner-directed full Postfix, Dovecot CE and Rspamd parity target (this implementation PRD is proposed). Preserve the existing native Mail client and its external-provider workflow.

## Entry dependencies

None for inventory and planning. The owner-directed 0058 architecture is recorded in the platform decision log. Completion of this PRD, including recorded owner compatibility dispositions, and applicable 0066/0067 settings contract/permissions are prerequisites for hosting implementation. Follow Mail's 0052 R-7 cleanup and 0062–0065 requirements before hosting implementation. This repository is the only implementation source; do not modify or synchronize the former internal Mail tree. Inventory and planning remain independent of cleanup.

## Design and boundaries

Freeze the exact target versions/build flags and produce a machine-readable source inventory of all Postfix configuration parameters, commands, daemon interfaces, map and transport types; Dovecot CE settings, capabilities/RFCs, plugins, auth schemes, formats, Sieve extensions and doveadm commands; Rspamd modules, rules/symbols, workers, options, commands, protocols, extension APIs and data formats. Use public docs/release metadata and runtime introspection in isolated test containers, not source translation. Record source locator and precise behavioral acceptance for every item; generate a bidirectional crosswalk with no unclassified identifiers or capabilities. Dynamic rule feeds freeze a versioned ruleset and version comparisons. Start with the supplied crosswalk, expand automatically, and reject unknown identifiers in CI. Owner confirms exact-vs-equivalent compatibility, optional historical modes, third-party extension boundaries, supported OS/container profiles and reference release patch floors using the decision register below. Record choices rather than shrink the denominator. Propose scoped target profiles for capacity, error budgets and fidelity before implementation. Do not block unrelated client features while the parity roadmap runs.

All work is proposed and unimplemented. Reuse existing qualified Rust libraries for cryptography, protocol and parser primitives when licensing permits; do not translate upstream program source or copy rules/data without license review. In this native implementation (Engine B) the three reference programs are pinned test oracles, never a dependency of a native part. They run in production only as Engine A, under PRD 0093. The native Mail client remains usable against external providers; hosted mode is separately enabled. Every operation reauthorizes with the platform, preserves org boundaries, validates revisions, fail-closes on missing required checks, emits content-free append-only audit and respects operator-owned secrets/egress. All setting declarations use 0066 settings v1; enforce effective values in background work and wire/API paths as well as UI. Higher levels must not be weakened by lower ones. Personal/private values and credentials must not be exposed by diagnostic responses. Use independent first-party service/workload boundaries as earned by tests; PostgreSQL relational ownership, approved event/cache/storage capabilities, signed packages, Compose and Helm are mandatory. Existing client contracts, tests and 0062–0067 obligations remain in force. Do not expose mail listeners publicly before production qualification.

## Owner compatibility decision register

The product direction is native Rust functional parity. These dispositions define Engine B. Engine A (PRD 0093) exposes none of the excluded or replaced features through Mail, but the pinned programs keep their own internals, such as Rspamd's bundled rules and Dovecot's storage format. The owner confirmed these dispositions on 2026-12-22. They replace the six earlier proposals, C-1 to C-6. The matrix marks each affected capability with its number.

- **Import only:** read during migration, never used for live data.
- **Replaced:** the need is met by a native feature with a different interface.
- **Excluded:** not offered. A test proves that it is refused with a clear error.

| ID | Area | Outcome | Meaning | Capabilities (MAIL-) | Evidence needed |
| --- | --- | --- | --- | --- | --- |
| D-1 | Lua scripts and plugins | **Replaced** | A signed, sandboxed native extension API. No Lua runs. Migration lists every Lua rule and script it finds, so nothing is dropped silently. | 0074-05, 0089-06, 0090-14 | Extensions cover the inventoried module functions within quotas, granted permissions and tenant limits. The migration report lists every Lua script in a sample configuration. |
| D-2 | Maildir, mbox, sdbox and mdbox storage | **Import only** | Mail is stored only in the native store. All four can be imported, and Maildir and mbox can also be exported. | 0079-10, 0091-01 | Import fixtures keep raw bytes, flags, dates, folders, keywords and UIDs where they can be represented. Every field that cannot be is reported. Maildir and mbox exports round-trip. |
| D-3 | Dovecot auth, dict, doveadm and dsync protocols | **Excluded** | Internal services use native APIs. Migration reads the source over IMAP or from its files. | 0074-11, 0081-07, 0089-11, 0091-03 | No such socket or listener exists. Migration from the pinned Dovecot release works over IMAP and from its files, and resumes after an interruption. |
| D-4 | Lookup tables | **Mixed** | BerkeleyDB, CDB, LMDB and hash files are imported once. SQL, LDAP and socketmap stay as approved live lookups. MongoDB and memcache are reached through socketmap. NIS+ is excluded. | 0076-10, 0078-09, 0078-12 | Lookup results match the reference for each supported type. An outage never opens relay. NIS+ is refused with a clear error. |
| D-5 | UUCP, QMQP, ETRN and Maildrop | **Excluded** | No listener or transport. | 0075-11, 0078-04, 0078-05 | No listener or transport exists. ETRN is refused. Migration reports any such route. |
| D-6 | NTLM, DIGEST-MD5, CRAM-MD5, APOP, ANONYMOUS and Kerberos (GSSAPI, SPNEGO) sign-in | **Excluded** | Never advertised or accepted, even as an option. Sign-in goes through the platform identity: OAuth, or app passwords for mail clients. | 0074-02, 0081-02 | None is advertised. Each is refused over SMTP, IMAP and POP3, with and without TLS. |
| D-7 | Running arbitrary commands: pipe and spawn services, commands in alias and .forward files, Sieve external programs | **Replaced** | Extensions approved under D-1. No setting, script or message can start a program. | 0076-12, 0078-03, 0078-11, 0085-09 | Approved handlers cover delivery, filter and Sieve outcomes, including failure and timeout. Aliases, .forward files, scripts and settings that name a program are refused. |
| D-8 | RSPAMC, spamc and HTTPCrypt scan protocols | **Excluded** | Milter and the native HTTP interface cover scanning by other systems. | 0089-01 | The endpoints do not exist. Milter and HTTP transcripts pass. |
| D-9 | Exact Postfix, Dovecot and Rspamd command syntax | **Replaced** | Native commands with their own syntax. One sendmail-compatible command remains for submitting mail, because other software calls it. | 0090-05, 0091-07 | Each inventoried command maps to a native operation or a listed exclusion. The sendmail-compatible command submits through the normal queue and permission checks. |

Rules for every disposition:

- Where a requirement row or design note allows more than its disposition, the disposition applies. For example, 0074-02 now verifies only that each listed sign-in method is refused and never advertised.
- Freeze the feature inventory first. A replaced or excluded item stays in it and is counted separately. Reports say "parity with the listed exclusions", never "100%".
- Migration names every imported, replaced or excluded item it finds in the source configuration, before cutover.
- Changing a disposition needs the owner's approval and a dated entry here.

**Still open for the owner, and required before 0073:** NFS storage (0079-12), fuzzy-hash exchange with Rspamd servers (0088-05), supported platforms and container profiles, optional build flags and minimum patch releases, vendor-only features, rule and data licenses, and capacity targets.

These decisions do not authorize implementation, a dependency or license exception, a public listener or a release.

## Bidirectional inventory and FP-specific capabilities

This planning crosswalk contains 335 distinct `(catalog family, identifier)` keys and 336 distinct mapping edges (REQUIRETLS maps to both ingress and outbound policy). Of the 219 current capability groups, 124 have at least one named upstream mapping and 95 do not yet have a named mapping. The latter are *pending classification*, not assumed FP-only or unsupported. Inventory must classify every capability as upstream-backed (one or more frozen source identifiers) or FP-specific/composite (explicit rationale, underlying source links where applicable, scope and tests); mixed capabilities retain upstream links and FP-specific rationale. Track historical/migration identifiers separately. No orphan means every required upstream identifier has an owner/capability/PRD/test, and every capability has a source link or documented FP-specific rationale plus an owning PRD and tests. Pending classification, unknown identifiers, duplicate keys or duplicate edges, unmapped active identifiers, missing evidence targets and missing owner dispositions fail the 0072 completion gate. FP-only additions do not inflate the upstream parity denominator.

## Requirements and verification

Each ID is required and maps back to the matrix. No claim of current support. Split grouped features and settings into independently testable upstream identifiers/manifest declarations as required by 0072. Where a row lists several controls, define each rule and value type independently; do not conflate resource grants with inherited preferences.

| ID | Required outcome | Server scope | Org scope | Personal scope | Rule | Verification |
| --- | --- | --- | --- | --- | --- | --- |
| MAIL-0072-01 | Baseline versions and feature universe | frozen reference versions, supported builds, license inventory | - | - | single | Pin releases, hashes, upstream manifests; enumerate each option, module, command and capability and reject unassigned identifiers. |
| MAIL-0072-02 | Protocol and extension conformance | capability declarations, enabled protocol profiles | approved profile selection | - | limit | Run transcripts against reference versions and standards; do not advertise unsupported capabilities. |
| MAIL-0072-03 | Legacy compatibility boundary | compatibility profile and approved migration formats | migration choice | own import choice | override | Classify each CLI, config, API, plugin and storage format as native equivalent or exact interoperability; owner signs off on differences. |
| MAIL-0072-04 | Feature and policy traceability | declaration, revision, evidence | inspect applicable declarations | inspect own declarations | single | CI fails for unassigned active upstream identifiers, unclassified capabilities, duplicate identifier keys or mapping edges, missing PRD/owner/settings/test evidence targets, or unresolved owner dispositions. |


## Contracts and test evidence

- Own data and migrations; declare public endpoints/events and settings manifest only where relevant, with versioned validation/permissions and compatibility fixtures. Document durable state and idempotency before implementation.
- For every ID above, commit referenced test fixtures with positive and negative cases, realistic interface/protocol transcripts, explicit unsupported-feature/refusal cases and failure recovery. For settings, test every applicable level alone/together, merge/override/limit conflict and upper lock, direct API/worker enforcement, revision replay, removal/restoration and two-org isolation. Use synthetic test messages only.
- Run existing pinned Mail service/browser/performance compatibility suites as applicable, new focused containerized conformance/fuzz tests, and signed Compose/K3s tests when relevant. Record exact commands, images, outputs, skipped/unavailable cases and reference versions. No production or public network test before qualification. License review/dependency scans remain gates.
- Add a per-identifier evidence pointer and measured result. Keep this PRD in Todo until implementation and CI evidence pass; explicit owner approval is needed for a changed parity target/difference, not an agent waiver.

## Progress

Increment 1 (inventory and structural traceability; no owner decision, nothing classified):

- MAIL-0072-01: [parity/baseline.json](../../parity/baseline.json) pins reference versions for the inventory (Postfix 3.11.8, Dovecot CE 2.4.5 with Pigeonhole 2.4.5, Rspamd 4.3.4) by image digest or package version plus hash. They are the inventory baseline, not the owner's minimum patch releases or optional build flags, which stay open above. `tools/parity-inventory.sh` rebuilds [parity/inventory](../../parity/inventory) by runtime introspection of the pinned oracles with networking disabled, plus one pinned public-metadata file (the Dovecot RFC summary at a fixed documentation commit). Only identifiers, introspected value types and source locators are recorded. [PRD 0093](0093-mail-hosting-engines.md) order step 6 extended the inventory in the same way for the identifiers the Engine A template needs (restriction names, sign-in mechanisms, section names, password schemes and module option paths), and checks its rendering allow-list against it.
- MAIL-0072-04, structural half: `tools/parity/check.py` fails on unknown crosswalk identifiers, duplicate identifier keys or mapping edges, malformed entries and a markdown catalog that differs from the data. It reports the completion-gate items (inventory identifiers with no capability, capabilities pending classification, missing evidence targets, unresolved owner questions and crosswalk keys pending a source) without failing ordinary CI. `bash tests/parity.sh` runs both checks in CI.
- Still open: protocol transcripts (MAIL-0072-02), compatibility classification and sign-off (MAIL-0072-03), the evidence and owner-disposition half of MAIL-0072-04, and every owner question above.

## Not in this increment

Other capabilities in the matrix remain mandatory in their owning PRDs. No wrapping of reference daemons inside the native implementation (Engine A, PRD 0093, is separate), hosted proprietary service requirement, legacy insecure behavior by default, UI cloning or removal of existing client functionality.
