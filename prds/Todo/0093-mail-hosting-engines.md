# PRD 0093 — Mail: two hosting engines behind one interface

Status: **Not started; proposed 2026-12-23 from the owner's direction of the same day.** Nothing here is implemented or verified. Items marked *proposed* need the owner's confirmation. This PRD proposes changes to recorded decisions; they are listed under [Changes this needs elsewhere](#changes-this-needs-elsewhere) and none of them is made by this PRD. [Platform 0058](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0058-integrated-mail-hosting.md) stays the charter for hosted mail. [0072](0072-mail-baseline-and-parity-contract.md) to [0092](0092-mail-production-qualification-and-parity-closure.md) stay the roadmap for the native implementation.

## Decision

The owner's words, 2026-12-23: "so how about a compromise; 2 fp_mail's. 1 is the groupware stuff and using existing postfix, dovecot, rspamd under the hood. Configurable via the ui's. 2 is the rust re-write to be delivered someday?"

The owner then agreed to this shape:

- **One Mail application, not two products.** It has two hosting engines behind one interface.
- **Engine A, soon.** Postfix, Dovecot CE with Pigeonhole, and Rspamd run as pinned, separately deployed containers. Mail generates their configuration from the settings in the interface.
- **Engine B, someday.** The native Rust implementation of PRDs 0072 to 0092. It replaces Engine A piece by piece behind the same interface. Engine A is its test oracle.
- **The external-provider client is unaffected and stays the default.** An installation that hosts no mail runs neither engine.

Everything below this section is *proposed* unless it repeats one of these four points or an earlier recorded decision.

## Current state

- Mail connects members to mailboxes hosted elsewhere, over IMAP and SMTP. It runs no mail server.
- The recorded direction of 2026-12-22 is native Rust hosting with "no runtime dependency on their daemons". The three programs are allowed only as disposable test oracles. This PRD reverses that for Engine A.
- [parity/baseline.json](../../parity/baseline.json) pins the reference versions: Postfix 3.11.8, Dovecot CE 2.4.5 with Pigeonhole 2.4.5, and Rspamd 4.3.4, for `linux/amd64`. The file says these pins are the inventory baseline, not an owner decision.
- [parity/inventory](../../parity/inventory) lists 3,644 identifiers taken from those pinned programs: 1,197 for Postfix, 1,186 for Dovecot and 1,261 for Rspamd. Only names, kinds and value types are recorded.
- [0067](0067-mail-settings-and-blocked-senders.md) defines blocked senders at server, organization and personal level for external mailboxes. It files blocked mail in Junk, because the provider has already accepted it.
- [0066](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0066-settings-levels.md) defines the three settings levels. It keeps secrets, network access and approved providers in the operator's configuration.
- The platform adds no public listener for an ordinary plugin. SMTP and IMAP need explicit authorized configuration ([ADR 015](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/docs/networking-adr.md)). Outbound traffic is denied unless the operator approves the destination ([security baseline](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/docs/security.md)).
- A plugin manifest cannot declare a volume, a published port or an image from an unapproved repository ([manifest contract](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/contracts/plugin-manifest.md)). The three programs therefore cannot be ordinary plugin services today.

## Design

### One interface

The **engine interface** is what the Mail service asks of whichever engine is selected. The interface, the API, the screens and the 0066 settings levels are the same for both engines. A member or administrator cannot tell which engine runs from anything except the status page.

| Operation | What Mail asks | Native owner (Engine B) |
| --- | --- | --- |
| Domains | Add, verify, disable and remove a hosted domain | 0073 |
| Mailboxes | Create, disable, restore and remove a mailbox tied to a platform account | 0073, 0079 |
| Aliases | Map an address to one or more mailboxes | 0076 |
| Credentials | Issue, check and revoke what a client presents to reach a mailbox | 0074 |
| Quotas | Set and read a storage limit and usage | 0082 |
| Receive | Accept mail for a hosted address from another server | 0075 |
| Submit | Accept mail from an authorized sender and deliver it | 0075, 0077, 0081 |
| IMAP access | Serve a mailbox over IMAP | 0080 |
| Spam verdict and Junk filing | Score a message and file spam in Junk | 0084, 0085 |
| Blocked senders | Apply the server, organization and personal lists of 0067 | 0084, 0085 |
| DKIM signing | Sign outgoing mail for a hosted domain | 0086 |
| Status and diagnosis | Report health, the configuration revision in force, queue size and why a message was filed or refused | 0090 |

Rules for the interface:

- It is internal to Mail and versioned. Publishing it as a platform capability under [ADR 009](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/docs/infrastructure-providers.md) is [question 11](#open-questions-for-the-owner).
- Every operation is checked with platform Authorization first, as today. An engine never decides who may do something.
- Mail's PostgreSQL schema is the authority for domains, mailboxes, aliases, quotas and settings. An engine holds mail and working state, never the list of who exists.
- The Mail client reads a hosted mailbox through the same account model it uses for an external provider (0058 M-1). Engine A is, to the client, one more IMAP and SMTP provider that Mail provisions itself.
- The selected engine is operator configuration, like approved providers. It is not one of the three settings levels. The default is no engine.
- An operation an engine cannot do is refused with a clear error. It is never accepted and dropped.

### Engine A

**Programs and images.** Three workloads, each pinned by image digest at the versions in [parity/baseline.json](../../parity/baseline.json): Rspamd 4.3.4 and Dovecot CE 2.4.5 from the digests recorded there, and Postfix 3.11.8. The baseline has no upstream Postfix image. It builds one from pinned Debian packages for the oracle. Who builds and publishes the production Postfix image is [question 2](#open-questions-for-the-owner). The images are used unmodified. No Mail code is added to them.

**Deployment.** The operator deploys the engine from a Compose file and a Helm chart shipped with the Mail release. It is separate from the Mail plugin's own workloads, because the manifest cannot express its volumes and listeners. Mail reaches it over a private network through an operator-approved binding. Installing or upgrading the Mail plugin never starts an engine.

**Configuration is generated only by Mail.**

1. An administrator changes a setting. Mail validates it against the setting's declared type and range.
2. Mail renders a complete configuration for the three programs from its own tables. Rendering is a pure function of validated values and a fixed template. The template may set only the identifiers on an allow-list kept in this repository, and every one must exist in [parity/inventory](../../parity/inventory).
3. Mail checks the result with the programs' own tools (`postconf`, `doveconf`, Rspamd's `configtest`) in a disposable container.
4. A small first-party agent beside each program fetches the revision, puts it in place atomically and reloads the program. The agent holds no upstream code.
5. The status operation reports the revision and its hash. If a step fails, the previous revision stays in force and the failure is shown and audited.

There is no free-form configuration. No screen, API or setting accepts a configuration fragment, a file, a map line, a Sieve script, a Lua snippet or a command. Values are typed: a domain, an address, a number in a range, a choice from a list.

There are no secrets in settings. TLS keys, DKIM private keys and engine credentials are operator secret references or platform-generated secrets. A setting can name which key a domain uses, never hold it.

**First-slice settings and the identifiers they drive.** Every identifier below exists in the inventory. Setting names are *proposed*.

| What the administrator sets | Level and rule | Postfix | Dovecot | Rspamd |
| --- | --- | --- | --- | --- |
| The hosted domain | Server, or organization on a multi-organization installation; resource | `virtual_mailbox_domains`, `myhostname`; `mydestination` and `relay_domains` are rendered empty | `hostname`, `postmaster_address` | `options.local_addrs` |
| Mailboxes | Organization; resource | `virtual_mailbox_maps`, `virtual_transport` (to the `lmtp` delivery program), `smtpd_reject_unlisted_recipient` | `passdb_driver` and `userdb_driver` set to `passwd-file`, `auth_username_format`, `mail_driver`, `mail_path`, `mail_home`, `mail_uid`, `mail_gid`, `mailbox_special_use`, `mailbox_auto`, `namespace_inbox` | none |
| Maximum message size | Server and organization; `limit` | `message_size_limit` | none | `options.max_message` |
| Spam sensitivity (a choice of three) | Server; `single` | `smtpd_milters`, `non_smtpd_milters`, `milter_protocol`, `milter_default_action` | `sieve_script_type`, `sieve_script_path`, with the `fileinto` and `mailbox` extensions | `actions`, `workers.rspamd_proxy.milter`, the `milter_headers` module |
| Blocked senders (the 0067 setting, unchanged) | Server, organization, personal; `merge` | none | generated per-mailbox scripts: `sieve_script_type`, `sieve_script_storage`, `sieve_max_script_size` | the `multimap` module for the server list |
| Sending limits | Server; `limit` | `smtpd_client_connection_rate_limit`, `smtpd_client_message_rate_limit`, `smtpd_client_recipient_rate_limit`, `smtpd_client_auth_rate_limit`, `smtpd_recipient_limit`, `anvil_rate_time_unit` | `mail_max_userip_connections`, `auth_failure_delay` | none in the first slice |
| DKIM signing for the domain (on or off, and which key reference) | Server or organization; resource | none | none | the `dkim_signing` module |

Fixed by the template, with no setting: `smtpd_relay_restrictions`, `smtpd_recipient_restrictions`, `mynetworks`, `smtpd_sender_login_maps`, `smtpd_tls_security_level`, `smtpd_tls_auth_only`, `smtpd_tls_mandatory_protocols`, `smtpd_tls_chain_files`, `smtp_tls_security_level`, `smtpd_sasl_auth_enable`, `smtpd_sasl_type` (the `dovecot` type), `smtpd_sasl_path`, `disable_vrfy_command`, `smtpd_helo_required`, `smtpd_forbid_bare_newline`, `smtpd_forbid_unauth_pipelining` and `compatibility_level` in Postfix; `protocols`, `ssl`, `ssl_min_protocol`, `auth_mechanisms`, `auth_allow_cleartext`, `sieve_extensions` and `sieve_plugins` in Dovecot; `workers.controller.secure_ip`, `workers.controller.password` (a secret reference) and `options.dns.nameserver` in Rspamd.

The first slice needs some identifiers that the inventory does not hold yet: the restriction names used as values of `smtpd_relay_restrictions`, Postfix services other than those in the packaged default file, SASL mechanism names, Dovecot's certificate and key settings, and the option paths of the `dkim_signing`, `multimap` and `milter_headers` modules. The inventory must be extended by introspection, in the way 0072 describes, before the template may use them. This PRD names none of them.

**Mail data and state.**

| What | Where | Owner |
| --- | --- | --- |
| Domains, mailboxes, aliases, quotas, settings, configuration revisions | Mail's PostgreSQL schema | Mail |
| Messages, folders, flags and indexes | A Dovecot mail volume, in one format chosen by the template (`mail_driver`) | The installation; written only by Dovecot |
| The mail queue | A Postfix queue volume | The installation; written only by Postfix |
| Spam-filter state | None in the first slice. Learning comes later. | |
| TLS and DKIM private keys | Operator secrets | The operator |

- Backup covers the Mail database and both volumes as one set. A restore is tested from a fresh installation (0058 M-7).
- After a restore, Mail compares its mailbox list with the store. A mailbox on one side only is reported. Nothing is deleted automatically.
- Changing an image digest is a migration. It needs a backup first, because a program may change its stored format one way.
- [Decision D-2 of 0072](0072-mail-baseline-and-parity-contract.md#owner-compatibility-decision-register) says old storage formats are import-only. That stays true for Engine B. Engine A stores mail in one Dovecot format, which Engine B later imports.

**Authentication against platform Identity.**

- Members sign in to FuzzyPeanut through Identity, as today. Mail checks Authorization on every request.
- In the first slice only the Mail service connects to Engine A. For each mailbox Mail generates a random machine credential, keeps it sealed as it does for external accounts, and renders only its salted hash into the engine's user file. A member never sees or types it.
- Disabling a platform account or removing mailbox access withdraws that mailbox's credential within the platform's 5-second target, and open sessions end.
- Sign-in methods excluded by decision D-6 are never offered: `auth_mechanisms` is fixed by the template.
- Phones and desktop mail programs need per-device credentials checked by Identity (0058 M-4). That is a later slice and [question 5](#open-questions-for-the-owner).

**Several organizations.**

- One engine serves the installation (*proposed*, [question 6](#open-questions-for-the-owner)).
- A domain belongs to exactly one organization. Two organizations cannot claim the same domain or overlapping ones (MAIL-0073-02).
- Each mailbox has its own directory, named by immutable organization and mailbox identifiers, never by address.
- Organization and personal blocked-sender lists are applied per recipient at delivery. A message to recipients in two organizations is never refused or filed for one because of the other's list.
- The spam filter keeps no per-organization learned state in the first slice, so none can leak.
- An organization administrator sees status and diagnosis for that organization's domains only.

**Audit.** Mail writes the platform's append-only audit for every engine operation: who, what kind of change, which domain or mailbox, the configuration revision, and the result. It records no message, subject, body or setting value. The programs' own logs hold envelope addresses. They stay in the operator's log pipeline, are not shown in the interface in the first slice, and are never copied into the audit. Rspamd's history and web interface are not exposed (`history_redis` is off, and the controller is reachable only by the agent).

**What the operator must approve.** Nothing below happens by installing Mail, changing a setting or merging this PRD.

| Item | Rule | First slice |
| --- | --- | --- |
| The three images, by digest | Approved digests only | Yes |
| Volumes and resource limits | Operator-owned, declared | Yes |
| Workload hardening exceptions | The platform requires non-root, a read-only root file system and no capabilities. Each exception a program needs is listed, measured and approved ([question 7](#open-questions-for-the-owner)). | Yes |
| Public listeners: SMTP 25, submission 465 and 587, IMAP 993 | Each is a separate approval (0058 M-5, ADR 015). None exists before qualification. | **No listener** |
| DNS records: MX, SPF, DKIM, DMARC, reverse DNS | Mail shows the records. The domain's owner publishes them. Mail checks them and never edits DNS. | Shown and checked against a test resolver |
| Outbound SMTP | Default deny. An approved relay host first (`relayhost`), direct delivery later ([question 8](#open-questions-for-the-owner)). Never to private address ranges. | A synthetic peer only |
| DNS resolver for SPF, DKIM and DMARC checks | The operator's resolver | A test resolver |
| Third-party lookups by the spam filter (the `rbl` and `fuzzy_check` modules, and any module that calls out, such as `gpt`, `url_redirector` and `external_services`) | Off unless the operator approves each one ([question 12](#open-questions-for-the-owner)). No message content goes to an external AI service. | Off |
| TLS certificates and DKIM keys | Operator secret references | Test keys only |

### The first slice

One domain on an isolated network, with synthetic mail only:

1. An administrator enables hosting for `example.test` and creates mailboxes for existing members.
2. A synthetic peer server sends mail to `olivia@example.test`. It arrives in her Inbox in the Mail interface.
3. She replies. The synthetic peer receives the reply, signed with DKIM.
4. Mail reads and changes her mailbox over IMAP, through the existing client code.
5. A message the filter scores as spam is filed in Junk.
6. A sender on the server, organization or personal blocked list is filed in Junk, and the reader shows which level caught it (0067 B-8).
7. The same steps pass on Compose and on Helm.

No public listener, no real domain, no real mail and no outbound traffic except to the synthetic peer.

### Later slices

Listed briefly. Each gets its own PRD or increment.

- Aliases, group addresses and shared mailboxes.
- Quotas (`quota_storage_size`, the `quota` and `imap_quota` plug-ins).
- Access for phones and desktop mail programs, with per-device credentials from Identity.
- More than one domain, and guided DNS setup with MTA-STS and TLS-RPT (0058 M-3).
- Spam learning from Junk and Not Junk, and greylisting. These need a state store.
- Member rules run on the server (Sieve generated from Mail's rules, never typed by hand).
- Refusing mail at the server for server-level blocks ([question 3](#open-questions-for-the-owner)).
- Queue and delivery diagnosis in the interface.
- **Engine A qualification**: the public listener gate ([question 9](#open-questions-for-the-owner)).
- Migrating external mailboxes into a hosted domain.

### How Engine B replaces Engine A

Engine A is made of three parts joined by standard protocols. Each joint is a place to swap one part.

| Part | Engine A | Engine B roadmap | Joint to its neighbours |
| --- | --- | --- | --- |
| Transport | Postfix | 0074 to 0078 | SMTP from outside; LMTP to the store; milter to the filter |
| Store, IMAP and filing | Dovecot CE with Pigeonhole | 0079 to 0083, 0085 | LMTP from the transport; IMAP to clients |
| Filter and signing | Rspamd | 0084, 0086 to 0088 | Milter from the transport |

- A native part replaces one program at a time. The other two keep running. The selection is per part, in operator configuration.
- A part is replaced only when its conformance transcripts pass, a mixed installation (native part plus the two remaining programs) passes the first-slice tests, and migration for that part passes.
- *Proposed order:* transport first, then filter, then store. Postfix checks submission sign-in through Dovecot's own protocol, which decision D-3 excludes from the native store. Replacing the store while Postfix remains would need that protocol. Replacing transport first avoids it. See [question 13](#open-questions-for-the-owner).
- The decisions D-1 to D-9 of 0072 keep defining what Engine B offers. For Engine A see [question 4](#open-questions-for-the-owner).
- 0072 to 0092 keep their numbers, capability identifiers and gates. Their open owner questions gate Engine B, not the first slice of Engine A ([question 10](#open-questions-for-the-owner)).

**Conformance transcripts.** A transcript is a recorded exchange with expected results: an SMTP session, an IMAP session, a delivery with its filing outcome, a settings change with its effect. MAIL-0072-02 already requires transcripts against the reference versions.

- One suite, two targets. The harness runs each transcript against Engine A and against the native part under test.
- Engine A's result is the expected result, unless the transcript is on the approved difference list.
- The difference list holds only differences that follow from a recorded owner decision (D-1 to D-9 or a later one). Each entry names the decision. Adding an entry needs the owner's approval.
- A transcript that fails on Engine A is a defect in the transcript or the configuration, and blocks both.
- Transcripts use synthetic messages and `example.test` domains only.

### Moving between engines without losing mail

The same steps apply to one part or to all three. Detailed formats belong to [0091](0091-mail-migration-recovery-and-format-compatibility.md).

1. **Report.** Before anything changes, Mail lists what will be imported, replaced or refused (0072's rule for every disposition).
2. **Copy while live.** Mail is copied with folders, flags, dates, keywords and UIDs.
3. **Hold.** New inbound mail is answered with a temporary failure, so the sending server keeps it and retries. The outbound queue is drained or carried over. Nothing is accepted that could be lost.
4. **Final copy and check.** Per mailbox, the message count and a hash of every message match on both sides.
5. **Switch.** The interface points at the new engine. Held mail arrives on retry.
6. **Keep.** The old store stays read-only for a set period (*proposed:* 30 days). Removing it is a separate, confirmed action.
7. **Back out.** Until removal, switching back follows the same steps in the other direction.

An interrupted move resumes. It never restarts from an empty target, and never leaves both engines accepting mail for the same domain.

### Security

- **No public listener before production qualification.** The Compose file and Helm chart publish no mail port by default. Publishing one needs the operator's approval and a passed qualification.
- **TLS.** Submission and IMAP refuse sign-in without TLS (`smtpd_tls_auth_only`, `auth_allow_cleartext`). Protocol versions have a floor (`smtpd_tls_mandatory_protocols`, `ssl_min_protocol`). Links between Mail, the agents and the programs are encrypted or on a private network that only they can reach.
- **Anti-relay.** Mail is accepted from outside only for hosted addresses that exist. Mail is sent only for a signed-in sender, from an address that sender owns (`smtpd_sender_login_maps`). `mynetworks` gives no host a right to relay.
- **A test that proves there is no open relay.** From outside the trusted network, without signing in, a client tries to send to an address outside the hosted domains, in each known form: plain, percent and bang paths, a quoted local part, a null sender, a forged local sender, and after a failed sign-in. Every attempt must be refused and nothing may be queued.
- **Rate limits.** Connections, messages, recipients and sign-in attempts per client are limited, with tested defaults. A lookup or filter outage never opens relay and never accepts mail unfiltered: mail is deferred (`milter_default_action`).
- **Content-free audit**, as above.
- **Synthetic data only** in every test, fixture, transcript and example. No real domain, address, message or key.
- **Nothing a setting says can start a program** (decision D-7). The Sieve extensions that run programs are not loaded (`sieve_plugins`, `sieve_extensions`).

### Licence review is a gate

No engine image is built into a release, published or recommended to operators before the review passes. This PRD asserts no licence. Each one below is **to verify** from the upstream source at the pinned version.

| Program | Verify from | Question for the review |
| --- | --- | --- |
| Postfix 3.11.8 | The licence file in the upstream source release, and the copyright file of the pinned Debian package | Which licence or licences apply, and whether FuzzyPeanut may build and publish an image |
| Dovecot CE 2.4.5 | The licence and copying files in the upstream source release, and the terms of the upstream image | Which licence applies to each part, and whether the pinned image is the Community Edition only |
| Pigeonhole 2.4.5 | The licence file in its own upstream source release | The same |
| Rspamd 4.3.4 | The licence file in the upstream source release, and the terms of the upstream image | The same, and separately the licence of every bundled rule and data file (0072's open question on rule and data licences) |
| Each image's base system and packages | The image's package list | Whether pulling an unmodified upstream image by digest counts as "shipped in first-party artifacts or bundled by default" under the [dependency licensing policy](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/docs/licenses/README.md#dependency-licensing-policy) |

The review also checks the use of the three names in the interface and documentation. Its result is recorded under the platform's licence documents, with any exception approved there.

## Requirements

Every row is *proposed* and unimplemented. "Both engines" means Engine A now and each native part when it exists.

| ID | Measurable acceptance criterion | Verification |
| --- | --- | --- |
| E-1 | With no engine selected, Mail starts no engine workload, opens no mail listener and behaves exactly as before for external accounts. | Existing compatibility suite unchanged; listing of workloads and listeners on Compose and Helm |
| E-2 | The engine interface has one versioned definition covering the twelve operations above. The API responses, screens and settings declarations have the same shape for both engines, apart from the status page's engine name and version. | Contract fixtures run against Engine A and against a test double; later against each native part |
| E-3 | Every engine image is referenced by digest, and the digests match [parity/baseline.json](../../parity/baseline.json). A tag, a missing digest or a mismatch stops deployment. | Compose and Helm tests with a wrong digest and with a tag |
| E-4 | Every identifier in the rendering allow-list exists in [parity/inventory](../../parity/inventory). The rendered configuration sets no identifier outside the allow-list. | CI check of the allow-list against the inventory; rendered output parsed and compared for a set of settings fixtures |
| E-5 | No API, screen or setting accepts configuration text, a file, a script or a command. A value outside its declared type or range is refused before rendering. | Service tests: each settings route with injected newlines, separators, template syntax and oversized values; schema review of every route |
| E-6 | No rendered file, settings response, diagnostic response, log line or audit record contains a private key or a clear-text credential. | Service tests that search every such output for planted synthetic secrets |
| E-7 | A rendered revision is applied only after the programs' own checkers accept it. A rejected or interrupted revision leaves the previous one in force, and the status operation says which revision each program runs. | Service tests: invalid render, agent killed during apply, one program reloaded and two not |
| E-8 | A changed setting is in force in the engine within 5 seconds (0066 S-10), or the status page shows it as pending with the reason. | Service test with timing, on Compose and Helm |
| E-9 | First slice, receive: synthetic mail from a peer to an existing hosted address appears in that member's Inbox. Mail to a non-existent address is refused during the SMTP session and nothing is queued. | Transcript tests in an isolated network |
| E-10 | First slice, send: a member's reply reaches the peer with a DKIM signature that the peer verifies against the test resolver. A member cannot send from an address they do not own. | Transcript tests; negative test per sender-ownership case |
| E-11 | First slice, IMAP: Mail's existing client code lists, reads, flags, moves and deletes messages in a hosted mailbox, and the existing Mail service suite passes against a hosted account. | Existing service suite with Engine A as the provider |
| E-12 | A message at or above the spam threshold is filed in Junk and causes no notification. If the filter is down, mail is deferred, not delivered unfiltered and not lost. | Transcript tests with the filter's standard test pattern; filter stopped during delivery |
| E-13 | Blocked senders at server, organization and personal level file new mail in Junk before rules run, with the matching and merge rules of 0067 B-1 to B-5. The 0067 B-1 match table gives the same answers on a hosted mailbox as on an external one. | The 0067 fixtures run against a hosted mailbox: each level alone, all three, none, two From addresses |
| E-14 | With 10,000 server, 10,000 organization and 1,000 personal entries (0067 B-13), delivery of 500 messages to one mailbox completes within a budget set by measurement in the first increment, and the rendered lists stay within the programs' limits. | Performance suite; the measured budget is recorded before the requirement closes |
| E-15 | Two organizations on one engine: neither can read, list, deliver into, diagnose or learn anything about the other's domains, mailboxes or lists. A message to recipients in both is filed for each by that recipient's lists only. | Service and transcript tests with two organizations, calling the API directly and over IMAP |
| E-16 | Disabling a platform account or removing mailbox access ends engine access to that mailbox within 5 seconds, including open sessions. | Service test with timing and an open IMAP session |
| E-17 | Every engine operation writes one audit record without message content or setting values. The audit never contains an engine log line. | Audit tests with planted synthetic subjects and bodies |
| E-18 | The open-relay test above passes: every attempt is refused and the queue is empty afterwards. | Transcript tests, run in CI on every change to the template |
| E-19 | Sign-in over submission or IMAP without TLS is refused. Each sign-in method excluded by D-6 is absent from the advertised list and refused when tried. | Transcript tests with and without TLS |
| E-20 | The default Compose file and Helm chart publish no mail port. A test fails if any mail port is reachable from outside the private network. | Reachability test from outside the network, on Compose and Helm |
| E-21 | Connection, message, recipient and sign-in limits are enforced at their rendered values. | Transcript tests that exceed each limit by one |
| E-22 | Backup and restore: after restoring the database and both volumes to a fresh installation, every synthetic mailbox has the same messages, flags and folders by count and hash, and Mail reports any mailbox present on one side only. | Restore rehearsal on Compose and Helm |
| E-23 | The same first-slice tests pass on Compose and on Helm, with each workload's hardening profile recorded and every exception listed. | CI on both; recorded profile per workload |
| E-24 | The conformance harness runs one transcript file against two targets and reports, per transcript, pass, fail or approved difference with the decision it cites. | Harness self-test with a deliberately different second target |
| E-25 | Moving a domain between engines: with synthetic mail arriving throughout, every message accepted before, during and after the move is present exactly once in the target, by hash. An interrupted move resumes, and at no time do both engines accept mail for the domain. | Migration test with a steady sender, interrupted at each step. Runs first between two Engine A installations, later between Engine A and each native part. |
| E-26 | No engine image is published, bundled or named in installation documentation before the licence review is recorded and approved. | Release checklist item; CI check that no release artifact references an engine image without the review record |
| E-27 | All tests, fixtures and examples use synthetic data and `example.test` domains. | CI check for other domains in fixtures |

## Order

1. The owner answers the [open questions](#open-questions-for-the-owner) and approves or changes the [wording elsewhere](#changes-this-needs-elsewhere).
2. The platform index reserves 0093, and the approved wording changes land in both repositories.
3. Licence review (E-26). Work on the interface and tests may proceed; no image is published.
4. Settings v1 ([0066](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0066-settings-levels.md)) and [0067](0067-mail-settings-and-blocked-senders.md), which the first slice uses.
5. Inventory extension for the identifiers the template needs (E-4).
6. The engine interface and its contract fixtures (E-1, E-2).
7. Engine A first slice (E-3 to E-23, E-26, E-27).
8. The conformance harness and the migration test between two Engine A installations (E-24, E-25).
9. Later slices, then Engine A qualification. Only then may an operator approve a public listener.
10. Engine B, part by part, on the 0072 to 0092 roadmap.

## Out of scope

- Any change to the external-provider client, its contracts or its default.
- A public listener, a real domain or real mail.
- Free-form configuration, a configuration file editor, or exposing a program's own administration interface.
- Programs other than the three named, and versions other than the pinned ones.
- POP3, ManageSieve, hand-written Sieve, custom Lua, pipes to programs and every item excluded by D-1 to D-9.
- Virus scanning, spam learning, greylisting and third-party block lists in the first slice.
- Running two engines for the same domain at once, except during a move.
- Importing mail from other mail systems (0091).
- Any implementation, dependency exception, release or production approval. This PRD is a proposal.

## Open questions for the owner

Each has a recommended answer. "Yes" to a number accepts the recommendation.

1. **Versions.** Should Engine A use the pinned versions in parity/baseline.json as they are? *Recommended: yes for the first slice. Set a security-update rule (new digest, inventory diff, transcripts re-run) before any public listener.*
2. **Postfix image.** There is no upstream Postfix image in the baseline. Should FuzzyPeanut build and publish one from the pinned packages? *Recommended: build it in tests now, publish only after the licence review passes.*
3. **Blocked senders on hosted mail.** File in Junk at all three levels, as 0067 does, or refuse at the server? *Recommended: Junk at all three in the first slice. Refusal later, as a separate server-level choice.*
4. **Decisions D-1 to D-9 and Engine A.** Rspamd's own bundled rules are written in Lua, and Dovecot stores mail in its own format. Accept that inside Engine A, while exposing none of the excluded features? *Recommended: yes. Nobody can add Lua, programs, old sign-in methods or excluded protocols through Mail.*
5. **Phones and desktop mail programs.** Not in the first slice; later, with per-device credentials checked by Identity? *Recommended: yes. It needs a platform PRD for device credentials.*
6. **Several organizations.** One shared engine per installation, or one per organization? *Recommended: one shared engine, with the two-organization tests of E-15.*
7. **Hardening.** Postfix and Dovecot may need a root parent process or some capabilities. Accept a measured, listed exception that the operator approves? *Recommended: yes, after trying to run them without root first.*
8. **Outbound mail.** Direct to the internet, or through a relay the operator approves? *Recommended: synthetic peer only in the first slice, an approved relay next, direct delivery at qualification.*
9. **Public listener gate.** Which gate lets Engine A face the internet? *Recommended: its own qualification slice, equal to 0058 acceptance items 1 to 5 plus 0061. Not 0092, which closes native parity.*
10. **Order against 0072.** May the Engine A first slice start before 0072's remaining open questions are answered? *Recommended: yes. Those questions gate Engine B only.*
11. **The interface.** Keep it internal to Mail, or publish it as a platform capability? *Recommended: internal until both engines pass it.*
12. **Third-party lookups.** Block lists and shared fuzzy hashes send data about mail to other companies. Off by default, each needing operator approval? *Recommended: yes. SPF, DKIM and DMARC checks stay on, through the operator's resolver.*
13. **Replacement order.** Transport first, then filter, then store? *Recommended: yes, for the reason given under "How Engine B replaces Engine A".*
14. **Processor types.** The baseline pins `linux/amd64` only. Is Engine A amd64-only in the first slice? *Recommended: yes. Add arm64 with its own pins and inventory run before qualification.*

## Changes this needs elsewhere

This PRD edits none of these files. Each entry gives where the recorded statement is, what it says now, and *proposed* replacement wording for the owner to approve. Text not quoted stays as it is.

### Platform repository

**1. PRD 0058, requirement M-2** (`prds/Todo/0058-integrated-mail-hosting.md`). Now: "These applications may serve as isolated pinned reference/test oracles, never as a required runtime."

Proposed M-2:

> **Two hosting engines behind one interface.** Mail hosting has one engine interface and two engines ([Mail PRD 0093](https://github.com/fuzzypeanut/mail/blob/main/prds/Todo/0093-mail-hosting-engines.md)). **Engine A** runs Postfix (transport), Dovecot CE including Pigeonhole (mailbox protocols, storage and filtering) and Rspamd (spam and security processing) as unmodified, separately deployed containers pinned by digest. Mail generates their configuration from validated settings, and nothing else configures them. **Engine B** is the independent native Rust implementation of the same capabilities within `fuzzypeanut/mail` (Mail PRDs 0072 to 0092). It replaces Engine A one part at a time behind the same interface, with Engine A as its reference and test oracle. Neither engine is required: the default suite installs and works with external providers only. Use mature vetted Rust libraries and approved platform capabilities without reinventing cryptography or authentication. Respect the [dependency licensing policy](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/docs/licenses/README.md#dependency-licensing-policy): a licence review of each program, its image and its bundled rules is a gate before any engine image is published or bundled. No copying of third-party code or incompatible assets or rules into first-party artifacts. No third-party webmail or administration interface.

**2. PRD 0058, status line.** Now: "Supersedes the prior deferred mature-third-party-runtime direction". Proposed addition after that sentence:

> Amended 2026-12-23: hosting has two engines behind one interface. Engine A runs the three reference programs; Engine B is the native implementation. See M-2 and the decision log.

**3. PRD 0058, roadmap, third bullet.** Now: "Protocol, storage, scan and background workloads use native implementations and scale independently where qualification justifies them." Proposed:

> Protocol, storage and scan workloads are provided by the selected engine: the pinned reference programs in Engine A, or native implementations in Engine B, part by part. They scale independently where qualification justifies it.

**4. PRD 0058, acceptance item 6.** Proposed addition at its start:

> For Engine B:

and a new item 7:

> For Engine A: items 1 to 5 pass with the pinned programs, the licence review is recorded, and every workload hardening exception is approved by the operator.

**5. Decision log** (`docs/decisions.md`, section "Native mail hosting and functional parity (owner-directed, 2026-12-22)"). Now: "natively in Rust inside `fuzzypeanut/mail`, rather than mandatory complete third-party runtime daemons" and "Reference daemons may be isolated test oracles, not required runtime services". The 2026-12-22 entry stays as history. Proposed new section after it:

> ## Mail hosting engines (owner-directed, 2026-12-23)
>
> - The owner's words: "so how about a compromise; 2 fp_mail's. 1 is the groupware stuff and using existing postfix, dovecot, rspamd under the hood. Configurable via the ui's. 2 is the rust re-write to be delivered someday?" The agreed shape is one Mail application with two hosting engines behind one interface, not two products.
> - **Engine A** runs Postfix, Dovecot CE with Pigeonhole, and Rspamd as pinned, separately deployed containers. Mail generates their configuration from the settings in the interface. **Engine B** is the native Rust implementation of Mail PRDs 0072 to 0092. It replaces Engine A piece by piece behind the same interface, with Engine A as its test oracle. The external-provider client is unaffected and stays the default.
> - This amends the 2026-12-22 entry above in one respect: the three programs may now run in production as Engine A. Everything else in that entry stands, including the nine compatibility dispositions for the native implementation, the 0052 R-7, Mail 0062 to 0065 and 0066/0067 gates, and the rule that no implementation, dependency exception, production listener or release is approved by merging a PRD.
> - [Mail PRD 0093](https://github.com/fuzzypeanut/mail/blob/main/prds/Todo/0093-mail-hosting-engines.md) records the design and its open questions. Licence review of the three programs and their images is a gate.

**6. Platform `AGENTS.md`**, the sentence beginning "PRD 0058 is the owner-directed exception to preferring complete third-party mail server daemons". Proposed:

> PRD 0058 has two mail hosting engines behind one interface: Engine A runs pinned Postfix, Dovecot CE/Pigeonhole and Rspamd containers configured only by Mail, and Engine B is the owner-directed exception to preferring complete third-party mail server daemons, an independent Rust implementation that replaces Engine A part by part.

and, for "The PRD 0058 exception applies to complete reference mail daemons, not appropriate vetted libraries.":

> The PRD 0058 Engine B exception applies to complete reference mail daemons, not appropriate vetted libraries.

**7. `docs/infrastructure-providers.md`, roadmap table, Mail row, default direction.** Proposed:

> Native application over external IMAP/SMTP; optional hosting under PRD 0058 with two engines behind one interface: pinned Postfix, Dovecot CE and Rspamd containers (Engine A), replaced part by part by native Rust hosting with independently verified functional parity (Engine B)

**8. `prds/README.md`.** Add 0093 to the index so the number is reserved. Rename section E from "Native mail hosting (optional)" to "Mail hosting (optional)", and add before its numbered list:

> [0093](https://github.com/fuzzypeanut/mail/blob/main/prds/Todo/0093-mail-hosting-engines.md) Two hosting engines behind one interface comes first: Engine A, on the three pinned programs. The list below is the Engine B roadmap.

### Mail repository

**9. `AGENTS.md`, first paragraph.** Now: "PRD 0058 defines a separately gated, owner-directed optional native Rust mail-hosting capability here (Postfix, Dovecot CE/Pigeonhole and Rspamd functional parity); the existing external provider client remains independent. The proposed Mail roadmap 0072–0092 must not bypass the platform transition, owner compatibility decisions, security qualification or production exposure gates." Proposed:

> PRD 0058 defines a separately gated, owner-directed optional mail-hosting capability here, with two engines behind one interface (PRD 0093): Engine A runs pinned Postfix, Dovecot CE/Pigeonhole and Rspamd containers that only Mail configures, and Engine B is the native Rust implementation with functional parity (roadmap 0072–0092). The existing external provider client remains independent and is the default. Neither engine may bypass the platform transition, owner compatibility decisions, licence review, security qualification or production exposure gates.

**10. The shared paragraph in the parity matrix** (`prds/mail-native-parity-matrix.md`, "Parity baseline and gates") **and in 0072 to 0092** ("Design and boundaries"). Now: "do not translate upstream program source, copy rules/data without license review or launch the three reference programs in production. They are allowed as pinned, disposable test oracles." Proposed:

> do not translate upstream program source or copy rules/data without license review. In this native implementation (Engine B) the three reference programs are pinned test oracles, never a dependency of a native part. They run in production only as Engine A, under PRD 0093.

**11. The parity matrix, status line.** Now: "no runtime dependency on their daemons, no cloned third-party UI, no MVP substitution". Proposed:

> no dependency of the native implementation on their daemons, no cloned third-party UI. Until a native part passes its gates, the same interface is served by Engine A, which runs the pinned programs (PRD 0093).

This removes the words "no MVP substitution", because Engine A is a first delivery on the reference programs. The native parity target is not reduced.

**12. 0072 to 0092, "Not in this increment".** Now: "No wrapping reference daemons". Proposed:

> No wrapping of reference daemons inside the native implementation (Engine A, PRD 0093, is separate)

**13. 0072, decision register.** Proposed sentence after "The product direction is native Rust functional parity.":

> These dispositions define Engine B. Engine A (PRD 0093) exposes none of the excluded or replaced features through Mail, but the pinned programs keep their own internals, such as Rspamd's bundled rules and Dovecot's storage format.

This sentence depends on the answer to question 4.

**14. `parity/baseline.json`, `statement`.** Now: "The reference programs are disposable test oracles, never part of a Mail image or the Mail runtime." Proposed:

> The reference programs are test oracles for the native implementation and are never part of a Mail image. Engine A (PRD 0093) deploys them as separate containers at these versions.

Whether the pins are also the production versions depends on the answer to question 1.

**15. `prds/README.md`, roadmap paragraph.** Now: "These 21 increments implement optional native Rust hosting with Postfix, Dovecot CE and Rspamd functional parity, not third-party runtime daemons." Proposed:

> These 21 increments implement Engine B: optional native Rust hosting with Postfix, Dovecot CE and Rspamd functional parity, which replaces Engine A ([0093](https://github.com/fuzzypeanut/mail/blob/main/prds/Todo/0093-mail-hosting-engines.md)) part by part.

and "Complete 0072, including the compatibility questions still open, before 0073." stays, with the answer to question 10 deciding whether it also gates 0093.

### No change needed

- [ADR 015](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/docs/networking-adr.md) already says SMTP and IMAP need explicit authorized configuration.
- The [security baseline](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/docs/security.md) already requires operator policy, evidence and audit for a workload exception, and default-deny egress.
- [0066](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0066-settings-levels.md) and [0067](0067-mail-settings-and-blocked-senders.md) keep their rules. 0067's sentence that refusing mail needs 0058 stays true.
