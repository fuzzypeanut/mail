# PRD 0084 — Native Mail: Spam analysis core and policy

Status: **Not started; proposed 2026-12-22.** Part of the [native feature parity matrix](../mail-native-parity-matrix.md), the [catalog crosswalk](../mail-native-parity-catalog.md) and [platform 0058](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0058-integrated-mail-hosting.md) companion amendment.

## Goal

Deliver independently implemented, native Rust spam analysis core and policy capabilities to FP Mail as part of the owner-directed full Postfix, Dovecot CE and Rspamd parity target (this implementation PRD is proposed). Preserve the existing native Mail client and its external-provider workflow.

## Entry dependencies

[0075-I ingress gate](./0075-mail-smtp-ingress-and-anti-relay-safeguards.md#stage-i--ingress-acceptance-boundary-0075-i), [0079](./0079-mail-native-mailbox-storage-and-delivery.md). The owner-directed 0058 architecture, completed 0072 baseline (including recorded owner compatibility dispositions), and applicable 0066/0067 settings contract/permissions are prerequisites for hosting implementation. Follow Mail's 0052 R-7 cleanup and 0062–0065 requirements before hosting implementation. This repository is the only implementation source; do not modify or synchronize the former internal Mail tree. Inventory and planning remain independent of cleanup.

## Design and boundaries

Implement a native bounded scan graph with typed symbols, results, scores, stage order and recipient-scoped policy. Hard denial and mandatory scan failure are outside editable soft score/allow rules. Use one deterministic effective configuration revision per new scan. For mixed recipient organizations, partition decisions; policy applied at prequeue must match recipient-stage semantics. Preserve 0067 post-delivery rules for externally hosted mail.

All work is proposed and unimplemented. Reuse existing qualified Rust libraries for cryptography, protocol and parser primitives when licensing permits; do not translate upstream program source or copy rules/data without license review. In this native implementation (Engine B) the three reference programs are pinned test oracles, never a dependency of a native part. They run in production only as Engine A, under PRD 0093. The native Mail client remains usable against external providers; hosted mode is separately enabled. Every operation reauthorizes with the platform, preserves org boundaries, validates revisions, fail-closes on missing required checks, emits content-free append-only audit and respects operator-owned secrets/egress. All setting declarations use 0066 settings v1; enforce effective values in background work and wire/API paths as well as UI. Higher levels must not be weakened by lower ones. Personal/private values and credentials must not be exposed by diagnostic responses. Use independent first-party service/workload boundaries as earned by tests; PostgreSQL relational ownership, approved event/cache/storage capabilities, signed packages, Compose and Helm are mandatory. Existing client contracts, tests and 0062–0067 obligations remain in force. Do not expose mail listeners publicly before production qualification.

## Requirements and verification

Each ID is required and maps back to the matrix. No claim of current support. Split grouped features and settings into independently testable upstream identifiers/manifest declarations as required by 0072. Where a row lists several controls, define each rule and value type independently; do not conflate resource grants with inherited preferences.

| ID | Required outcome | Server scope | Org scope | Personal scope | Rule | Verification |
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


## Contracts and test evidence

- Own data and migrations; declare public endpoints/events and settings manifest only where relevant, with versioned validation/permissions and compatibility fixtures. Document durable state and idempotency before implementation.
- For every ID above, commit referenced test fixtures with positive and negative cases, realistic interface/protocol transcripts, explicit unsupported-feature/refusal cases and failure recovery. For settings, test every applicable level alone/together, merge/override/limit conflict and upper lock, direct API/worker enforcement, revision replay, removal/restoration and two-org isolation. Use synthetic test messages only.
- Run existing pinned Mail service/browser/performance compatibility suites as applicable, new focused containerized conformance/fuzz tests, and signed Compose/K3s tests when relevant. Record exact commands, images, outputs, skipped/unavailable cases and reference versions. No production or public network test before qualification. License review/dependency scans remain gates.
- Add a per-identifier evidence pointer and measured result. Keep this PRD in Todo until implementation and CI evidence pass; explicit owner approval is needed for a changed parity target/difference, not an agent waiver.

## Not in this increment

Other capabilities in the matrix remain mandatory in their owning PRDs. No wrapping of reference daemons inside the native implementation (Engine A, PRD 0093, is separate), hosted proprietary service requirement, legacy insecure behavior by default, UI cloning or removal of existing client functionality.
