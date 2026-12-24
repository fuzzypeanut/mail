# PRD — Native Mail

Status: **Increment 1 done** (signed qualification on Compose and Restricted K3s, owner-accepted for private controlled development; [verification](../../VERIFICATION.md#increment-1--read-and-send)). The owner approved the PRD on 2026-12-07 with amendments and authorized all four increments. This PRD keeps the shared Mail context. Increments 2 to 4 are done as [PRD 0044](0044-mail-organize-and-find.md), [PRD 0045](0045-mail-daily-productivity.md) and [PRD 0046](0046-mail-automation-and-collaboration.md). Production release remains blocked. The product is a native mail client inside FuzzyPeanut, competitive in everyday use with Gmail, Outlook and Thunderbird. It uses real approved IMAP and SMTP submission services and the existing Shell and shared Svelte design system. [Product specification](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/SPECIFICATION.md#112-mail)

## Governing priority

FuzzyPeanut is easy-to-use, self-hosted groupware in a box capable of handling enterprise workloads. The platform serves the product. Mail must be a genuine professional email application, not a primitive IMAP viewer or CRUD fixture. Every visible control performs its advertised function.

## Scope and entry conditions

The first increment lets someone connect a mailbox, read it, write and send a message, and find that message in Sent. Subsequent increments add multi-account organization, faster triage, daily productivity, automation and collaboration. Each verified increment should be independently deployable as a signed package. Worktree development and disposable verification proceed before Contacts integration. Publication of owner-dev increments uses the approved integration baseline and signed lifecycle.

The Mail component owns its UI, API, database migrations, synchronization and submission workers, transport adapters, and integration tests. Use mature, appropriately licensed IMAP, SMTP, MIME, HTML sanitization and rich-text editing libraries. Do not embed, wrap, iframe or rebrand existing email applications. Mail owns no mail-server or identity infrastructure. Keep the backing mail service authoritative for remotely synchronized messages and folders. Reuse the existing storage and notification contracts when their increment needs them.

Technology: Svelte 5 and TypeScript frontend with the existing shared design system; Rust backend; independent application-owned PostgreSQL database; existing authentication, authorization, audit and signed plugin contracts; Docker-based development and testing.

### Mail hosting and transport boundaries

- Mail is a native client of existing approved IMAP and SMTP services. It does not implement an internet-facing mail server or add mail transport infrastructure.
- Optional self-hosted mail-server functionality is recorded as a separate future capability (not in this PRD).
- JMAP interoperability is tracked separately (not in this PRD).
- Mail operates without Contacts, Calendar, Files or AI. Message content is never automatically disclosed to third-party AI providers.

## Data, transport and access

| Boundary | Implementation requirement |
|---|---|
| Mail accounts | Bind each mailbox to the requesting canonical actor and organization. Support approved settings for IMAP and SMTP destinations, supported TLS modes without downgrade, certificate validation, and scoped credential references. OAuth is optional and uses registered grants where supported. Use the existing secret and egress controls. If a required reference or approval is unavailable, disable the connection and explain the next action. |
| Synchronization | Use mailbox identity, UIDVALIDITY and UID for replay and deduplication. Persist a bounded per-folder cursor. Detect UID validity resets and reconcile safely. Track flags and deletion, use incremental capabilities where available, and make restart and retry safe. Present stale cached mail and connection status during outages. |
| Sending | Persist drafts and a submission operation ID before delivery. Deduplicate API retries, preserve a stable Message-ID, distinguish queued, delivered-to-relay, failed and unknown outcomes, and avoid blind retry after ambiguous SMTP acceptance. Reconcile the Sent copy against server evidence and keep actionable submission errors. |
| Content | Sanitize HTML to an allowed subset, serve a plain-text view, block external tracking loads by default, and isolate rendering from Shell privileges. Reject control characters in headers and reject oversized or malformed MIME. Bound attachment, fetch, search and parsing work. Attach files through the existing storage contract with current authorization when available. |
| Data and authorization | Mail owns its PostgreSQL schema and credentials. Separate runtime and migration rights. Authorize account, folder, message, draft and attachment access per request and on background work. Audit settings changes and submission outcomes without recording secrets or message content. Revoke access promptly and isolate account and organization data throughout search. |
| Application interoperability | Contacts suggestions use the authorized recipient lookup and permit typed addresses when unavailable. Disable Files/Notifications integrations independently when absent. Any Calendar delivery or invitation integration requires an independently reviewed capability contract and verified transport. |

### Implementation decisions (routine, reversible)

- **Libraries.** `async-imap` (IMAP), `lettre` (SMTP connection), `mail-parser` (MIME parsing), `mail-builder` (MIME generation), `ammonia` (HTML sanitization), `tokio-rustls` with `webpki-roots` (TLS), TipTap (rich-text composition). All MIT and/or Apache-2.0.
- **Credentials.** The workload bundle carries an operator-provisioned 256-bit credential key file (existing operator-provisioned secret control). Mailbox passwords are sealed with AES-256-GCM (`ring`) bound to organization, actor and account, are never returned by the API and are only opened in memory for a connection. Removing an account or rotating the key revokes stored credentials.
- **Egress.** The workload bundle carries an operator-approved destination policy (existing egress control, same pattern as the approved OIDC endpoint catalog). It lists approved providers and may permit user-entered public hosts. Every DNS answer is validated: loopback, private, link-local, CGNAT, multicast, reserved and IPv4-mapped equivalents are rejected unless the exact host is approved by the operator. The validated address is pinned for the socket and TLS is verified against the intended hostname. Implicit TLS and STARTTLS are supported; there is no plaintext fallback or downgrade.
- **Rendering.** HTML is sanitized server-side and rendered in an opaque-origin `sandbox` iframe without scripts or same-origin access, under a restrictive CSP. Remote images are removed by default and only loaded after an explicit per-message user action. Inline `cid:` parts are served as bounded data URIs.
- **Drafts.** Drafts are persisted in the Mail database with optimistic revisions and autosave. Server Drafts-folder synchronization is a documented limitation of Increment 1.
- **Large transfers.** The Gateway bounds requests at 4 MiB, so attachments upload and download in bounded chunks through the existing JSON mount request API.

## Product increments and acceptance

The owner amendment of 2026-12-07 defines four increments. The original proposal's increment 3 obligations (drafts, reply, forward, attachments) move into Increment 1; signatures and Contacts suggestions move to Increment 3. All original verification obligations are preserved.

### Increment 1 — Read and send

Increments 2 to 4: [0044](0044-mail-organize-and-find.md), [0045](0045-mail-daily-productivity.md), [0046](0046-mail-automation-and-collaboration.md).

Customer workflow: connect one approved mailbox through a guided setup with connection testing, browse standard folders and a paginated message list, read safe text or sanitized HTML, compose rich text with To/Cc/Bcc and attachments, reply, reply-all and forward, have drafts autosaved, send, and see the delivered message in Sent with clear status.

| ID | Measurable acceptance criterion |
|---|---|
| M1-01 | Three-pane desktop workspace (account/folder navigation, message list, reader) at ≥1024 px; at <760 px a single-pane flow with back navigation; all controls keyboard operable; light and dark themes via design-system tokens. |
| M1-02 | Guided account setup with provider presets from the approved policy and manual host entry; "Test connection" performs real IMAP login and SMTP EHLO/AUTH and reports the failing step (DNS/policy, TCP, TLS, authentication) without saving secrets on failure. |
| M1-03 | Unapproved or private destinations, invalid certificates and STARTTLS absence are rejected before credentials are sent. |
| M1-04 | Credentials are sealed at rest, never returned by any API response, and absent from logs and audit. |
| M1-05 | Standard folders (Inbox, Drafts, Sent, Archive, Junk, Trash) are identified by SPECIAL-USE or name heuristics and shown first; other folders follow. |
| M1-06 | Message list pages are server-side cursor pages of ≤100 rows ordered by date, stable under concurrent insertion, with unread indicators and counts. |
| M1-07 | Synchronization uses UIDVALIDITY+UID; repeated or restarted syncs never duplicate rows; a UIDVALIDITY change discards and rebuilds only that folder's cache. |
| M1-08 | HTML is sanitized (no script, event handlers, forms, external CSS); remote content is blocked by default with zero external fetches until the user allows it for that message; the reader frame has no access to Shell origin. |
| M1-09 | Rich-text compose with To, Cc, Bcc, subject, attachments; drafts autosave within 3 s of edits and survive reload/restart; stale draft revisions are rejected with a recoverable conflict. |
| M1-10 | Reply, reply-all and forward set In-Reply-To/References, quote the original, and forward attachments. |
| M1-11 | Sending uses an idempotent submission with a stable Message-ID; duplicate API retries create one SMTP transaction; outcomes are queued, sending, relayed, failed or unknown; an ambiguous outcome is never retried automatically. |
| M1-12 | Bcc recipients receive the message but do not appear in any delivered copy's headers. |
| M1-13 | A delivered message is observed in the recipient test mailbox over real TLS IMAP, and the Sent copy is reconciled by Message-ID. |
| M1-14 | Attachments upload and download in bounded chunks; downloads are authorized per request; oversized or malformed MIME is rejected with a clear error. |
| M1-15 | Connection, synchronization and delivery status are visible; during an outage cached mail remains readable with a stale indicator. |
| M1-16 | Cross-actor and cross-organization requests for accounts, folders, messages, drafts and attachments return not-found. |
| M1-17 | Audit records account changes and submission outcomes with identifiers only. |

### Security and correctness obligations (all increments)

TLS validation and secure credential handling; approved outbound destinations; SSRF protection; mailbox, account and organization isolation; UIDVALIDITY resets and deduplication; incremental synchronization and reconnect; MIME parsing limits; HTML sanitization and isolation from Shell privileges; external tracking protection; attachment validation and authorized retrieval; header injection prevention; Bcc privacy; SMTP submission ambiguity and duplicate-send prevention; draft recovery and revision conflicts; prompt access and credential revocation; audit without message content or credentials.

### Performance

Design for large mailboxes from the beginning: bounded queries, incremental synchronization, appropriate indexes, server-side pagination and virtualized rendering. Test representative mailboxes containing large message collections, attachments and concurrent users. Measure search latency, synchronization throughput, rendering responsiveness and resource consumption. Do not infer enterprise scalability from technology selection alone.

### Verification

Use real TLS IMAP and SMTP test services in isolated disposable environments. Verify actual delivery between test accounts. Test expired credentials, connection failures, ambiguous submission outcomes, malformed MIME, cross-tenant denial and restart recovery. Use synthetic messages and credentials only; never the owner's real accounts without explicit authorization.

## Qualification and traceability

| Source | Required evidence | Acceptance rows |
|---|---|---|
| Specification §11.2 | Native Mail workflows from reading and delivery through triage, composition, synchronization and notifications. | M1-01–M1-15, M2-01–M2-09, M3-*, M4-01, M4-02, M4-05 |
| Specification §15 B, F and L | Tenant isolation, real mail delivery, authorized Contacts lookup and revocation, secure transport and egress, restricted parsing, credential handling, and audit. | M1-02–M1-04, M1-08, M1-11–M1-14, M1-16, M1-17, M2-10, M3-05, M4-04 |
| Specification §15 C, D and K | Signed independent deployment, lifecycle and recovery, accessible keyboard and responsive UI, and default safe failure. | M1-01, M1-15, M2-08, M2-09 |
| Specification §§12–13 | Compose and Helm using real protocol services, backup and restore of local and retained app-owned state, representative workload and security qualification. | M2-10, M4-06, M4-07 |

Implement the first workflow vertically through persistent data, API, browser, signed packaging and real transport. Keep evidence and acceptance rows with each increment in [components/mail/VERIFICATION.md](../../VERIFICATION.md). Use isolated containers, fabricated mail and disposable identities. Keep permanent owner-dev isolated. Record manual screen-reader verification and production release gates separately. [Worktree boundaries at the time (historical, since retired)](https://github.com/fuzzypeanut/fuzzypeanut/blob/ebde06e/docs/native-application-worktrees.md) · [Foundation release qualification](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0061-foundation-release-qualification.md)

## Owner amendment — configuration delivery, remote images and sharing

The owner approved operator-managed delivery of application secret references and approved egress profiles through the existing deployment controller and manifest contracts, in independently reviewable platform commits, for Compose and Kubernetes. Secrets and destination approvals stay operator-controlled and application-scoped, mount read-only, never appear in manifests, logs or committed files, and fail closed. Applications cannot grant themselves network access; existing fencing and workload identity are unchanged. No new secret service or controller. Remote image fetching was reviewed for SSRF, DNS rebinding, redirects, resource limits and tracking disclosure, keeping explicit consent. Invitation codes remain optional; ordinary individual and group sharing use canonical identities and the scoped Authorization group-membership contract without duplicating it. Signed qualification on isolated Compose and Restricted K3s is required before coordinated integration.

## Capability dependencies

| Dependency | State | Mail behavior until available |
|---|---|---|
| Contacts recipient lookup (`org.example.contacts.lookup` 1.0.0) | On main | Consumed as an optional capability; manual recipient entry always works. |
| Authorization group-membership check | In coordinated integration with Calendar Increment 2 | Group grants are refused with `GROUP_SHARING_UNAVAILABLE`; owner, organization and individual sharing work. |
| Storage/Files capability | Not on main | Attachments come from the local device; Files integration hidden. |
| Notifications capability | Not on main | Browser notifications with explicit user opt-in only. |
| Calendar capability | Not published by Calendar | Invitations answered by iTIP email; no Calendar write. |
