# PRD 0093 — Mail: two hosting engines behind one interface

Status: **Direction and the 18 owner decisions approved by the owner on 2026-12-23. No engine exists, and no route, screen, setting or migration for hosting.** Order step 6 is done: the inventory was extended and the rendering allow-list is checked against it in CI (the first half of E-4, see [Order](#order)). Of order step 8, piece 8a exists: the engine image lock, its admission check and the Engine A deployment definitions for Compose and Helm, checked in CI by parsing only (parts of E-3, E-23, E-26 and E-34, see [Order](#order), step 8). Piece 8b exists too: the configuration renderer for the three programs, `src/engine/a/render`, with the second half of E-4 and the rendering parts of E-5 and E-6, checked in CI against fixtures and against the pinned programs' own configuration checkers. Only test code calls the renderer. Piece 8d exists as test code: a harness that starts the three Engine A workloads from those definitions on an isolated test network with a synthetic peer and a test resolver, and smoke cases (smoke-level evidence only for parts of E-3, E-9, E-10, E-12, E-13, E-15, E-18, E-19, E-20, E-23 and E-34). Since 2026-12-25 the two are joined: the harness runs the revision the renderer returns for the two-organization settings fixture, with keys in operator secrets and the filter counting Mail's own provisional scores for SPF, DKIM and DMARC results ([Order](#order), step 8, "Joined"). Also since 2026-12-25 the same revision carries mail on Kubernetes in that harness: the chart gives the store and the filter fixed cluster addresses, the transport finds them by host aliases, the chart opens no name lookup, and the nine smoke cases pass on a disposable K3s node with test-only pods and policies beside the shipped chart ([Order](#order), step 8, "Mail on Kubernetes"). Outside that test harness no engine workload has been deployed or started, and there is no agent, revision switching or Engine A adapter, so none of the first-slice steps passes from the Mail interface. What the rendered configuration does not do yet is listed under [Order](#order), step 8: above all, the filter looks at nothing but SPF, DKIM and DMARC results, so [decision 12](#owner-decision-register-2026-12-23) is only partly met. Order step 7 is built: the engine interface, its contract fixtures against a test double, and the no-engine default (E-1 and the test-double half of E-2; [verification](../../VERIFICATION.md#hosting-engines-the-interface-and-the-no-engine-default-prd-0093-order-step-7), which lists what is provisional). Mail's own hosting state is built too: migration 0016 and `src/hosting/`, which hold domains, mailboxes, credentials as salted hashes, configuration revisions and delivery IDs and ask an engine only through the interface, tested against the test double and PostgreSQL ([verification](../../VERIFICATION.md#hosting-state-mails-tables-and-the-service-layer-prd-0093-part-of-order-step-8), which lists what is provisional). Steps 7 and 8a were built on the owner's instruction to proceed with the Mail PRDs while order step 4 (platform 0052 R-7) is still open; they are in this repository only and change nothing in the platform. Nothing else here is implemented or verified. The decisions are in the [owner decision register](#owner-decision-register-2026-12-23). Items still marked *proposed* are outside the register and still need the owner's confirmation. The owner also approved the wording under [Changes this needs elsewhere](#changes-this-needs-elsewhere) on 2026-12-23: the Mail items 9 to 15 are applied, and the platform items are tracked in [platform issue 184](https://github.com/fuzzypeanut/fuzzypeanut/issues/184). No production listener, release or dependency exception is approved. [Platform 0058](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0058-integrated-mail-hosting.md) stays the charter for hosted mail. [0072](0072-mail-baseline-and-parity-contract.md) to [0092](0092-mail-production-qualification-and-parity-closure.md) stay the roadmap for the native implementation.

## Decision

The owner's words, 2026-12-23: "so how about a compromise; 2 fp_mail's. 1 is the groupware stuff and using existing postfix, dovecot, rspamd under the hood. Configurable via the ui's. 2 is the rust re-write to be delivered someday?"

The owner then agreed to this shape:

- **One Mail application, not two products.** It has two hosting engines behind one interface.
- **Engine A, soon.** Postfix, Dovecot CE with Pigeonhole, and Rspamd run as pinned, separately deployed containers. Mail generates their configuration from the settings in the interface.
- **Engine B, someday.** The native Rust implementation of PRDs 0072 to 0092. It replaces Engine A piece by piece behind the same interface. Engine A is its test oracle.
- **The external-provider client is unaffected and stays the default.** An installation that hosts no mail runs neither engine.

Everything below this section is *proposed* unless it repeats one of these four points, an earlier recorded decision or a decision in the [owner decision register](#owner-decision-register-2026-12-23).

## Current state

- Mail connects members to mailboxes hosted elsewhere, over IMAP and SMTP. It runs no mail server.
- The recorded direction of 2026-12-22 is native Rust hosting with "no runtime dependency on their daemons". The three programs are allowed only as disposable test oracles. This PRD reverses that for Engine A.
- [parity/baseline.json](../../parity/baseline.json) pins the reference versions: Postfix 3.11.8, Dovecot CE 2.4.5 with Pigeonhole 2.4.5, and Rspamd 4.3.4, for `linux/amd64`. Owner decision 1 chose these versions for Engine A's first slice. For Engine B they are the inventory baseline only, until the open PRD 0072 questions are answered.
- [parity/inventory](../../parity/inventory) lists 6,912 identifiers taken from those pinned programs: 1,307 for Postfix, 1,490 for Dovecot and 4,115 for Rspamd. Only names, kinds and value types are recorded. Order step 6 added 594 of them, piece 8b of order step 8 added 44 (the key paths of the worker, actions and modules sections of Rspamd's packaged configuration), and the joining of 8b and 8d added 1,152 (the key paths of its group sections, down to the weight key of each symbol).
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

- It is internal to Mail and versioned. It stays internal until both engines pass it, and is not published as a platform capability under [ADR 009](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/docs/infrastructure-providers.md) before then ([decision 11](#owner-decision-register-2026-12-23)).
- Every operation is checked with platform Authorization first, as today. An engine never decides who may do something.
- Mail's PostgreSQL schema is the authority for domains, mailboxes, aliases, quotas and settings. An engine holds mail and working state, never the list of who exists.
- The Mail client reads a hosted mailbox through the same account model it uses for an external provider (0058 M-1). Engine A is, to the client, one more IMAP and SMTP provider that Mail provisions itself.
- The selected engine is operator configuration, like approved providers. It is not one of the three settings levels. The default is no engine.
- An operation an engine cannot do is refused with a clear error. It is never accepted and dropped.

### Engine A

**Programs and images.** Three workloads, each pinned by image digest at the versions in [parity/baseline.json](../../parity/baseline.json): Rspamd 4.3.4 and Dovecot CE 2.4.5 from the digests recorded there, and Postfix 3.11.8. The baseline has no upstream Postfix image and records no digest of a built one. For Postfix it records only build inputs: the Debian base image digest, the package snapshot, the package hashes and the build file. FuzzyPeanut builds the Postfix image from the pinned packages, and publishes it only after the licence review passes ([decision 2](#owner-decision-register-2026-12-23)). The images are used unmodified. No Mail code is added to them.

**Engine image lock** (*proposed*). One file in this repository, *proposed* `parity/engine-images.json`, is the only source of engine image references. Since order step 8a the file exists, with its check `tools/engine/images.py`. What that covers, and the choices in it that are provisional, are under [Order](#order), step 8.

- For each program it holds the image repository and the digest of the image manifest for each processor type. For an image FuzzyPeanut builds, it also holds a hash of the build inputs: the base image digest, the package hash file and the build file.
- An entry is *published* or *test-built*. A published entry has a fixed digest of an image in a registry. A test-built entry has fixed build inputs and no fixed digest. Postfix is test-built until the licence review passes ([decision 2](#owner-decision-register-2026-12-23)).
- **In tests.** CI builds the test-built image from the pinned inputs. The build fails if the base image digest or any package hash differs from the baseline. CI pushes the image to a registry inside the test network and writes its digest to the run's image record, which is kept with the test evidence. Compose and Helm deploy by that digest. The test reads the digest of every running workload from the runtime and compares it with the lock and the image record.
- **In a release.** A release may be approved only if every entry is published. The lock is part of the signed Mail release. The shipped Compose file and Helm chart are generated from it and name each image as repository and digest, never by tag. The operator approves those digests. A production digest is therefore fixed by the signed release, and cannot move without a new release.
- **Admission.** The Compose file and the chart offer no value that changes an image repository, tag, digest, base image or build. A check shipped with the release compares the files to be deployed with the lock and stops before any workload starts if they differ. Changing a digest needs a new lock, a new release and the migration rule under "Mail data and state".

**Deployment.** The operator deploys the engine from a Compose file and a Helm chart shipped with the Mail release. It is separate from the Mail plugin's own workloads, because the manifest cannot express its volumes and listeners. Mail reaches it over a private network through an operator-approved binding. Installing or upgrading the Mail plugin never starts an engine.

**Configuration is generated only by Mail.**

1. An administrator changes a setting. Mail validates it against the setting's declared type and range.
2. Mail renders a complete configuration for the three programs from its own tables. Rendering is a pure function of validated values and a fixed template. The template may set only the identifiers on an allow-list kept in this repository, [parity/engine-a-allow-list.json](../../parity/engine-a-allow-list.json), and every one must exist in [parity/inventory](../../parity/inventory).
3. Mail checks the result with the programs' own tools (`postconf`, `doveconf`, Rspamd's `configtest`) in a disposable container.
4. A small first-party agent beside each program fetches the revision, checks it and stages it. The agent holds no upstream code.
5. When all three agents have staged the revision, each puts it in place atomically and reloads its program. If any agent has not staged it, no agent switches.
6. The status operation reports, for each program, the revision it runs and its hash, and the one active revision. A failure is shown and audited.

**One active revision.** A saved setting is in force only when the engine enforces it.

- A revision is *active* when all three agents have confirmed that their programs run it, with the same number and hash. Until then it is *pending*. Pending is a display state. It never counts as enforcement.
- **The 5-second rule.** Within 5 seconds of a change, every new request and every new piece of background work either runs under the new value or is deferred ([0066](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0066-settings-levels.md) S-10). After 5 seconds nothing new runs under the old value.
- **A partial rollout.** If the switch has not finished on all three programs within 5 seconds, new work that the change governs is deferred until the programs agree. Inbound SMTP gets a temporary failure, so the sender retries. IMAP and submission sign-in are refused. Mail holds submissions and its own background work. If Mail cannot tell which work a change governs, it defers all new engine work for the affected domains. A server-level change affects every domain.
- **Ending a partial rollout.** Mail keeps trying to finish the new revision on the lagging programs. Deferral ends only when one revision is active on all three. Mail does not return all three to the previous revision automatically. It keeps deferring and alerts the administrator, who may withdraw the change ([decision 15](#owner-decision-register-2026-12-23)). A change that withdraws access or tightens a limit is never undone automatically.
- **A stalled agent.** Each agent holds a lease on the active revision, renewed at least every 2 seconds (*proposed*). A program whose lease has lapsed takes no new work. This must hold when the agent itself is stopped or hung, so the check cannot live only in the agent. *Proposed:* a second small first-party process in each workload closes the program's listeners when the lease lapses. The mechanism is settled in the first increment, and E-29 is its test.
- Deferred work is never dropped. It runs when one revision is active again.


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

The first slice also needs identifiers that this PRD does not name: the restriction names used as values of `smtpd_relay_restrictions`, Postfix services other than those in the packaged default file, SASL mechanism names, Dovecot's certificate and key settings, and the option paths of the `dkim_signing`, `multimap` and `milter_headers` modules. The inventory must hold each one, by introspection in the way 0072 describes, before the template may use it. This PRD still names none of them. Piece 8b of order step 8 wrote the template and added the ones it uses to the allow-list, each with its basis; the list is in [parity/engine-a-allow-list.json](../../parity/engine-a-allow-list.json), where their basis starts with "template (order step 8b)" or names the setting they serve.

What order step 6 found and added, all from the pinned programs themselves and reproduced by `bash tools/parity-inventory.sh --check`:

| Needed | In the inventory now | How |
| --- | --- | --- |
| Restriction names | 74 names (kind `restriction-name`), 70 of them new | `smtpd` is given each candidate word from its own program file as the only restriction of a restriction class. A name it logs as unknown or as removed is left out. |
| Postfix services | Nothing new. The inventory already held the 37 daemon programs, the 4 service types, the 8 `master.cf` fields, the 25 packaged services and the 16 packaged example services (`submission/inet` and `submissions/inet` among them). | A service name is a port or a socket name that the template chooses. The programs report no list of them. |
| SASL mechanism names | 15 names (kind `sasl-mechanism`), 14 of them new | Dovecot's auth service is started with each candidate word from its own program files as the only mechanism. A name it stops on as unknown is left out. The list includes mechanisms that D-6 excludes, because the program has them. |
| Dovecot's certificate and key settings | Already held: `ssl_server_cert_file`, `ssl_server_key_file` and the other `ssl_server_*` settings | `doveconf -a` of a minimal configuration |
| Dovecot section names, such as `mailbox`, `userdb` and `sieve_script` (not listed above, needed to write the settings of the table) | 62 names (kind `config-filter`), 46 of them new | `doveconf` is given one empty section for each setting name and each leading part of one |
| Password scheme names for the user file (not listed above) | 31 names (kind `password-scheme`) | `doveadm pw -l` |
| Option paths of `milter_headers` | 24 paths with their types (kind `module-option`) | `rspamadm confighelp -j` asked for each module by name, which also gives 409 paths of 19 other modules |
| Option paths of `dkim_signing` | Already held: 21 paths (kind `module-option`) | `rspamadm configdump --dynamic` |
| Option paths of `multimap` | **Not held.** The pinned Rspamd registers no help and no defaults for `multimap`. The inventory has only the key paths under the rule names of the packaged configuration, such as `multimap.freemail_from.type`. | A rule of Mail's own would have its own name, so no path of it can be in the inventory under the exact-match rule. This is open: see the questions under [Order](#order), step 6. |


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
  - *Provisional:* the hash is Argon2id, version 19, in the standard PHC form (`$argon2id$v=19$m=65536,t=3,p=1$salt$hash`), which Dovecot's `ARGON2ID` scheme checks as it is: 64 MiB of memory, 3 passes, 1 lane, a 16-byte random salt and a 32-byte hash. These are the costs the pinned Dovecot 2.4.5 itself writes with `doveadm pw -s ARGON2ID`, so Mail asks of Dovecot at sign-in exactly what Dovecot's own default does. Mail's tables keep this string and nothing else of the credential, and Mail's own check of a secret against it compares in constant time. The costs need the owner's confirmation with the measured sign-in load of the first slice.
- Disabling a platform account or removing mailbox access ends access to that mailbox within the platform's 5-second target, for new requests, new background work and open sessions.
  - Mail acts first. It refuses requests for the mailbox, closes its own connections to it and stops its background jobs for it.
  - The engine acts without waiting for a full revision. The agent withdraws the mailbox's credential and ends its open sessions as one direct step.
  - Mail then confirms from the engine that sign-in fails and that no session for the mailbox remains. Only that confirmation counts. A pending revision does not.
  - If the confirmation does not arrive within 5 seconds, the engine takes no new IMAP or submission sign-in and ends open sessions until it does (the lease rule above). Access fails closed.
- Sign-in methods excluded by decision D-6 are never offered: `auth_mechanisms` is fixed by the template.
- Phones and desktop mail programs need per-device credentials checked by Identity (0058 M-4). That is a later slice, and it needs a platform PRD for device credentials ([decision 5](#owner-decision-register-2026-12-23)).

**Several organizations.**

- One shared engine serves the installation ([decision 6](#owner-decision-register-2026-12-23)).
- A domain belongs to exactly one organization. Two organizations cannot claim the same domain or overlapping ones (MAIL-0073-02).
- Each mailbox has its own directory, named by immutable organization and mailbox identifiers, never by address.
- Organization and personal blocked-sender lists are applied per recipient at delivery. A message to recipients in two organizations is never refused or filed for one because of the other's list.
- The spam filter keeps no per-organization learned state in the first slice, so none can leak.
- An organization administrator sees status and diagnosis for that organization's domains only.

**Audit.** Mail writes the platform's append-only audit for every engine operation: who, what kind of change, which domain or mailbox, the configuration revision, and the result. It records no message, subject, body or setting value. The programs' own logs hold envelope addresses. They stay in the operator's log pipeline, are not shown in the interface in the first slice, and are never copied into the audit. Rspamd's history and web interface are not exposed (`history_redis` is off, and the controller is reachable only by the agent).

**What the operator must approve.** Nothing below happens by installing Mail, changing a setting or merging this PRD.

| Item | Rule | First slice |
| --- | --- | --- |
| The three images, by digest | Only the digests in the engine image lock of a signed release | Yes, with a test-built Postfix image |
| Volumes and resource limits | Operator-owned, declared | Yes |
| Workload hardening exceptions | The platform requires non-root, a read-only root file system and no capabilities. Each exception a program needs is listed, measured and approved ([decision 7](#owner-decision-register-2026-12-23)). | Yes |
| Public listeners: SMTP 25, submission 465 and 587, IMAP 993 | Each is a separate approval (0058 M-5, ADR 015). None exists outside the two stages under "Exposure stages". | **No listener** |
| DNS records: MX, SPF, DKIM, DMARC, reverse DNS | Mail shows the records. The domain's owner publishes them. Mail checks them and never edits DNS. | Shown and checked against a test resolver |
| Outbound SMTP | Default deny. An approved relay host first (`relayhost`), direct delivery later ([decision 8](#owner-decision-register-2026-12-23)). Never to private address ranges. | A synthetic peer only |
| DNS resolver for SPF, DKIM and DMARC checks | The operator's resolver | A test resolver |
| Third-party lookups by the spam filter (the `rbl` and `fuzzy_check` modules, and any module that calls out, such as `gpt`, `url_redirector` and `external_services`) | Off unless the operator approves each one ([decision 12](#owner-decision-register-2026-12-23)). No message content goes to an external AI service. | Off |
| TLS certificates and DKIM keys | Operator secret references | Test keys only |

### The first slice

Two organizations with one domain each, on an isolated network, with synthetic mail only. The first organization has `example.test`. The second has `second.test`, and exists so that isolation is tested in this slice (E-15).

1. An administrator enables hosting for `example.test` and creates mailboxes for existing members. The second organization's administrator does the same for `second.test`.
2. A synthetic peer server sends mail to `olivia@example.test`. It arrives in her Inbox in the Mail interface.
3. She replies. The synthetic peer receives the reply, signed with DKIM.
4. Mail reads and changes her mailbox over IMAP, through the existing client code.
5. A message the filter scores as spam is filed in Junk.
6. A sender on the server, organization or personal blocked list is filed in Junk, and the reader shows which level caught it (0067 B-8).
7. The synthetic peer sends one message to a recipient in each organization, in one SMTP session. Each copy is filed by that recipient's lists only. Neither administrator can see the other's domain, mailboxes, lists or diagnosis.
8. The same steps pass on Compose and on Helm.

No public listener, no real domain, no real mail and no outbound traffic except to the synthetic peer. The first slice is never a qualification deployment.

### Later slices

Listed briefly. Each gets its own PRD or increment.

- Aliases, group addresses and shared mailboxes.
- Quotas (`quota_storage_size`, the `quota` and `imap_quota` plug-ins).
- Access for phones and desktop mail programs, with per-device credentials from Identity.
- More than one domain for one organization, and guided DNS setup with MTA-STS and TLS-RPT (0058 M-3).
- Spam learning from Junk and Not Junk, and greylisting. These need a state store.
- Member rules run on the server (Sieve generated from Mail's rules, never typed by hand).
- Refusing mail at the server for server-level blocks ([decision 3](#owner-decision-register-2026-12-23)).
- Queue and delivery diagnosis in the interface.
- **Engine A qualification**: the qualification deployment, then production exposure. See "Exposure stages" and [decision 9](#owner-decision-register-2026-12-23).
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
- The order is transport first, then filter, then store ([decision 13](#owner-decision-register-2026-12-23)). Postfix checks submission sign-in through Dovecot's own protocol, which decision D-3 excludes from the native store. Replacing the store while Postfix remains would need that protocol. Replacing transport first avoids it.
- The decisions D-1 to D-9 of 0072 keep defining what Engine B offers. Engine A exposes none of the excluded features through Mail, and the pinned programs keep their own internals ([decision 4](#owner-decision-register-2026-12-23)).
- 0072 to 0092 keep their numbers, capability identifiers and gates. Their open owner questions gate Engine B, not the first slice of Engine A ([decision 10](#owner-decision-register-2026-12-23)).

**Conformance transcripts.** A transcript is a recorded exchange with expected results: an SMTP session, an IMAP session, a delivery with its filing outcome, a settings change with its effect. MAIL-0072-02 already requires transcripts against the reference versions.

- One suite, two targets. The harness runs each transcript against Engine A and against the native part under test.
- Engine A's result is the expected result, unless the transcript is on the approved difference list.
- The difference list holds only differences that follow from a recorded owner decision (D-1 to D-9 or a later one). Each entry names the decision. Adding an entry needs the owner's approval.
- A transcript that fails on Engine A is a defect in the transcript or the configuration, and blocks both.
- Transcripts use synthetic messages and names under the reserved `.test` top-level domain only.

### Moving between engines without losing mail

The same steps apply to one part or to all three. Detailed formats belong to [0091](0091-mail-migration-recovery-and-format-compatibility.md).

**One writer.** Mail's database records, for each hosted domain, which engine is the writer, the step the move has reached, and a fence number. The number rises at every hold, switch and back-out. Mail and the agents refuse a write that carries an older number.

**A delivery ID** names one accepted delivery of one message to one recipient. Mail issues it, as a random UUID, when the delivery is accepted, and stores it in its own database. It never changes: a retry, a requeue, an import, a restore and a reverse move all keep it. Two deliveries of identical bytes have two delivery IDs.

An engine's own queue identifier is only a way to find the message in that engine. Mail records it beside the delivery ID, together with the engine and the fence number, and never compares deliveries by it. A Postfix queue identifier can repeat within one instance and across instances, so two engines may use the same one for the same recipient.

The delivery ID travels with the message in a header that the engine adds at acceptance. The synthetic peer in the tests counts deliveries by that header, not by any queue identifier. The header is removed on mail leaving the installation. The test peer is inside the installation and still sees it ([decision 18](#owner-decision-register-2026-12-23)).

**The hold covers every writer.** A hold that stops only inbound SMTP is not enough: a member could still add, flag, delete or send after the final copy.

| Writer | During the hold |
| --- | --- |
| Inbound SMTP and delivery into the store | Temporary failure. The sending server keeps the message and retries. |
| IMAP changes: APPEND, flag and keyword changes, expunge, move, copy, and creating, renaming, deleting or subscribing a folder | Refused. Sessions that can write are ended or made read-only. Reading may continue. |
| Submission | Refused before acceptance. Mail keeps the message in its outbox and sends it after the switch. |
| The queue: messages accepted earlier with recipients still outstanding | Delivery attempts stop. Each outstanding recipient is carried to the target with its delivery ID. |
| Filing by the filter and by generated scripts | Stops with delivery. |
| Mail's own background work: synchronizing, sent copies, retention, blocked-sender filing | Stopped for the domain. |
| Changes to the domain's mailboxes, aliases and settings | Refused until the move ends. |

**Steps.**

1. **Report.** Before anything changes, Mail lists what will be imported, replaced or refused (0072's rule for every disposition).
2. **Copy while live.** Mail is copied with folders, flags, dates, keywords and UIDs. Changes made during the copy are picked up in step 4.
3. **Hold.** The fence closes for every writer in the table. Mail confirms from both engines that it is in force before step 4. If any writer cannot be confirmed closed, the move stops and nothing is switched.
4. **Final copy and reconcile.** Both sides must agree, for each mailbox, on all of the following. A difference stops the move.
   - The folder list, with hierarchy, subscription and special-use marks.
   - For each folder: the UID validity value, the next UID and the message count.
   - For each message: its UID, flags, keywords, received date, size and content hash.
   - Messages are matched by folder and UID, never by hash alone. Two identical messages stay two messages.
   - A message expunged on the source is absent on the target. The target holds no message the source lacks.
   - For the queue: every outstanding recipient is listed once, with its delivery ID, on exactly one side. A recipient already delivered is on neither.
5. **Switch.** One database transaction names the target as the writer and raises the fence number. Only then does the target open. The source stays closed. Held mail arrives on retry, Mail sends the held submissions, and the carried queue recipients are delivered.
6. **Keep.** The old store stays read-only for a set period (*proposed:* 30 days). Removing it is a separate, confirmed action.
7. **Back out.** Until removal, switching back is a full move in the other direction: hold, final copy, reconcile, switch. It carries every change made since the switch, including new mail, flag changes, expunges and folder changes. The kept copy is never served as it was, so a message deleted after the switch does not return.

**Interruption.**

- An interrupted move resumes from its recorded step. It never restarts from an empty target.
- Before the switch transaction commits, the source is the writer. After it commits, the target is. There is no third state, and never two writers for one domain.
- A hold that is interrupted stays closed until the move resumes or is cancelled. Cancelling reopens the source only after Mail confirms that the target took no write.
- The length of each hold is measured and reported.

**Outstanding queue recipients.**

- Each recipient outstanding at the hold is delivered exactly once after the switch. The count is taken at the receiving server, by delivery ID.
- SMTP cannot tell a lost reply from a failed delivery. A recipient whose state is unknown after an interruption or a restore is held and reported. It is not retried automatically ([decision 16](#owner-decision-register-2026-12-23)).
- The same rule applies after a restore. A restored queue starts held. Mail lists its outstanding recipients, and the operator releases them. A backup cannot know what was delivered after it was taken, so releasing without a look could send twice.

### Security

- **No public listener outside the two exposure stages below.** The Compose file and Helm chart publish no mail port by default. The first slice has none at all.
- **TLS.** Submission and IMAP refuse sign-in without TLS (`smtpd_tls_auth_only`, `auth_allow_cleartext`). Protocol versions have a floor (`smtpd_tls_mandatory_protocols`, `ssl_min_protocol`). Links between Mail, the agents and the programs are encrypted or on a private network that only they can reach.
- **Anti-relay.** Mail is accepted from outside only for hosted addresses that exist. Mail is sent only for a signed-in sender, from an address that sender owns (`smtpd_sender_login_maps`). `mynetworks` gives no host a right to relay.
- **A test that proves there is no open relay.** From outside the trusted network, without signing in, a client tries to send to an address outside the hosted domains, in each known form: plain, percent and bang paths, a quoted local part, a null sender, a forged local sender, and after a failed sign-in. Every attempt must be refused and nothing may be queued.
- **Rate limits.** Connections, messages, recipients and sign-in attempts per client are limited, with tested defaults. A lookup or filter outage never opens relay and never accepts mail unfiltered: mail is deferred (`milter_default_action`).
- **Content-free audit**, as above.
- **Synthetic data only** in every test, fixture, transcript and example. No real domain, address, message or key.
- **Nothing a setting says can start a program** (decision D-7). The Sieve extensions that run programs are not loaded (`sieve_plugins`, `sieve_extensions`).

### Exposure stages

[0058](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0058-integrated-mail-hosting.md) acceptance item 1 needs a public test host that exchanges mail with outside providers. That host cannot wait for the acceptance it is needed to prove. So there are two stages ([decision 9](#owner-decision-register-2026-12-23)).

| | Qualification deployment | Production exposure |
| --- | --- | --- |
| What it is | One dedicated installation with a delegated test domain, used only to meet 0058 acceptance items 1, 2 and 5 | Any installation that carries members' mail |
| Data | Synthetic accounts and test messages only. No member and no real mailbox. | Real |
| Who authorizes | The owner, in a recorded decision that names the host, the domain, each listener, the outside providers and an end date | The operator, one approval for each listener (0058 M-5, ADR 015) |
| What is public | Only the mail listeners named in the authorization. The Gateway and Shell stay private. Listeners close at the end date. | Each approved listener |
| Outbound | Only to the named providers, or through an approved relay | By operator policy ([decision 8](#owner-decision-register-2026-12-23)) |

Prerequisites of a qualification deployment, all recorded before a listener opens:

1. Every first-slice requirement passes on Compose and Helm (order step 8).
2. The later slices that 0058 acceptance item 2 needs have passed, including access for a standard IMAP program with per-device credentials.
3. The licence review is approved (E-26), and every image is a published digest in the engine image lock (E-34).
4. The open-relay, rate-limit and revocation tests pass on the deployment itself (E-18, E-21, E-16).
5. A security review of each listener to be opened is recorded, and every hardening exception is approved.
6. The security-update rule of [decision 1](#owner-decision-register-2026-12-23) is set.
7. Third-party lookups are off unless each is approved.
8. The owner's authorization is recorded.

Prerequisites of production exposure:

1. Everything above.
2. 0058 acceptance items 1 to 5 have passed on a qualification deployment, with the evidence recorded.
3. The platform's production gates under [0061](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0061-foundation-release-qualification.md) have passed.
4. The operator has approved each listener.

A qualification deployment proves nothing about production on its own, and gives no approval for it. The isolated first slice has no public listener and is never used as one.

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

Evidence so far, with nothing approved: [Engine A licence review](../0093-engine-a-licence-review.md) and the generated inventory in [parity/engine-licences](../../parity/engine-licences/summary.generated.md) (`bash tools/engine-licences.sh --check`). The gate stays closed until the conditions listed there are met and the owner has decided the points it leaves open.

## Requirements

Every row is *proposed* and unimplemented, with these exceptions: E-1 and E-2 as far as the [verification](../../VERIFICATION.md#hosting-engines-the-interface-and-the-no-engine-default-prd-0093-order-step-7) says (E-1 on Compose only, E-2 against the test double only); E-4, checked in CI since order steps 6 and 8b; the rendering parts of E-5 and E-6, since order step 8b, as their rows say; and parts of E-3, E-23, E-26 and E-34, checked in CI since order step 8a, as their rows say. Since piece 8d a test harness runs smoke cases that touch E-3, E-9, E-10, E-12, E-13, E-15, E-18, E-19, E-20, E-23 and E-34, since 2026-12-25 on the rendered revision; the rows say how far, and a smoke case is not the transcript suite a row asks for. For Mail's own tables and service layer, and against the test double only, the [hosting state verification](../../VERIFICATION.md#hosting-state-mails-tables-and-the-service-layer-prd-0093-part-of-order-step-8) covers the parts of E-15 (isolation of what Mail holds), E-16 (a revocation is recorded and confirmed by the engine) and E-17 (one audit record without content) that need no engine. No row is complete. "Both engines" means Engine A now and each native part when it exists.

| ID | Measurable acceptance criterion | Verification |
| --- | --- | --- |
| E-1 | With no engine selected, Mail starts no engine workload, opens no mail listener and behaves exactly as before for external accounts. | Existing compatibility suite unchanged; listing of workloads and listeners on Compose and Helm |
| E-2 | The engine interface has one versioned definition covering the twelve operations above. The API responses, screens and settings declarations have the same shape for both engines, apart from the status page's engine name and version. | Contract fixtures run against Engine A and against a test double; later against each native part |
| E-3 | Every engine image is deployed by digest, and the digest equals the one in the engine image lock (for a test-built image, the one in the run's image record). Deployment stops before any workload starts when a reference is a tag, has no digest, has another digest, comes from another repository, or is a Postfix image built from another base image or with a changed package. Neither the Compose file nor the chart has a value that overrides an image. | Compose and Helm tests, one for each substitution: a tag, a missing digest, another digest of the same version, another repository, a rebuilt image on another base, a rebuilt image with one changed package, and an override value. Each must stop the deployment. The digests of running workloads are read from the runtime and compared. **8a, partly:** `bash tests/engine.sh` refuses a tag, a missing digest, a tag beside the digest, another digest, another repository, another program's image and an override value, on the Compose file and the chart as written and as `docker compose config` and `helm template` read them. A Postfix image built from other inputs is refused by its image record only. Not done: nothing is deployed, so no deployment is stopped, no rebuilt image is inspected and no digest is read from a runtime. **8d, partly:** in `bash tests/engine-a.sh` admission runs before every start of the workloads on Compose; a changed digest, a tag, another repository are refused with no workload or volume created; the Postfix image is built in the run, pushed to a registry inside the test network and recorded; and the digest of each running workload is read from the runtime and compared with the lock and the record, on Compose and for the pods on K3s. Not done: a rebuilt or substituted image under the same reference inside a registry, and any production deployment path. |
| E-4 | Every identifier in the rendering allow-list exists in [parity/inventory](../../parity/inventory). The rendered configuration sets no identifier outside the allow-list. | CI check of the allow-list against the inventory (done in order step 6: `bash tests/parity.sh` runs `tools/parity/engine_allow_list.py`); rendered output parsed and compared for a set of settings fixtures (done in piece 8b: the same tool with `--rendered`, run by `bash tests/parity.sh` and `bash tests/engine-render.sh` on the expected trees of [tests/engine/render-fixtures](../../tests/engine/render-fixtures), which the unit tests hold byte for byte to what the renderer writes). **Checked for the fixtures only**: a configuration rendered from other settings is checked when the agents of 8c run the same reader on what they stage. The harness of 8d runs the two-organization tree only after comparing it byte for byte with the checked one. |
| E-5 | No API, screen or setting accepts configuration text, a file, a script or a command. A value outside its declared type or range is refused before rendering. | Service tests: each settings route with injected newlines, separators, template syntax and oversized values; schema review of every route. **8b, the second sentence only:** the renderer takes typed values and no text, checks each again before it writes, and refuses the whole revision on the first value outside its type or range; unit tests with hostile values. There is no route yet, so the first sentence is untested. |
| E-6 | No rendered file, settings response, diagnostic response, log line or audit record contains a private key or a clear-text credential. | Service tests that search every such output for planted synthetic secrets. **8b, rendered files only:** the renderer is given key names and salted hashes, never a key or a clear-text credential; unit tests search every rendered file of every fixture for the planted synthetic credentials and for key material. Responses, log lines and audit records do not exist yet. **Joined, rendered files only:** keys are operator secrets mounted read-only beside the revision; the renderer, the E-4 reader and the harness each refuse a revision that holds key material or reads a key from anywhere else. |
| E-7 | A rendered revision is applied only after the programs' own checkers accept it and all three agents have staged it. A rejected revision is applied nowhere. An interrupted one ends in one active revision or in deferral (E-28), never in programs serving new work on different revisions. The status operation gives the revision and hash each program runs and the one active revision. Pending is never reported as active. | Service tests: invalid render, agent killed during staging, agent killed during the switch, one program reloaded and two not. Each asserts the status of all three programs. |
| E-8 | Within 5 seconds of a settings change, every new request and every new piece of background work runs under the new value or is deferred (0066 S-10). No new work runs under the old value after 5 seconds. A pending status does not meet this requirement. | Service test with timing on Compose and Helm. For each first-slice setting, a probe that the old value would allow and the new value forbids is sent every 200 ms from the change onward. No probe succeeds after 5 seconds. |
| E-9 | First slice, receive: synthetic mail from a peer to an existing hosted address appears in that member's Inbox. Mail to a non-existent address is refused during the SMTP session and nothing is queued. | Transcript tests in an isolated network **8d, smoke only:** with the rendered two-organization revision, the peer's mail to a mailbox in each of two organizations is read over IMAP with TLS by its recipient only, and an unknown address is refused in the session. Not the transcript suite, and not seen in the Mail interface. |
| E-10 | First slice, send: a member's reply reaches the peer with a DKIM signature that the peer verifies against the test resolver. A member cannot send from an address they do not own. | Transcript tests; negative test per sender-ownership case **8d, smoke only:** with the rendered revision, a signed-in member's reply reaches the peer over TLS with a DKIM signature the peer verifies against the test resolver, a changed copy fails, and sending as another member or another domain is refused. Not the transcript suite; one sender-ownership case of each kind. |
| E-11 | First slice, IMAP: Mail's existing client code lists, reads, flags, moves and deletes messages in a hosted mailbox, and the existing Mail service suite passes against a hosted account. | Existing service suite with Engine A as the provider |
| E-12 | A message at or above the spam threshold is filed in Junk and causes no notification. If the filter is down, mail is deferred, not delivered unfiltered and not lost. | Transcript tests with the filter's standard test pattern; filter stopped during delivery **Joined, smoke only:** with the rendered revision, mail that fails SPF and a DMARC reject policy scores above the threshold and is filed in Junk with Mail's spam keyword; with the filter stopped, the transport answers the peer and a member with a temporary error and nothing is delivered or sent, and mail flows again when the filter is back. Not done: the test pattern (it is refused in the session, 8b provisional 9), "no notification" (there is no Mail behind it), and a filter stopped in the middle of a delivery. |
| E-13 | Blocked senders at server, organization and personal level file new mail in Junk before rules run, with the matching and merge rules of 0067 B-1 to B-5. The 0067 B-1 match table gives the same answers on a hosted mailbox as on an external one. | The 0067 fixtures run against a hosted mailbox: each level alone, all three, none, two From addresses **Joined, smoke only:** with the rendered revision, a sender on the server's, an organization's or a member's list is filed in Junk with the keyword of that level, a subdomain of a blocked domain too, and a sender on no list of the recipient reaches the inbox. Not the 0067 fixtures or its match table. |
| E-14 | With 10,000 server, 10,000 organization and 1,000 personal entries (0067 B-13), delivery of 500 messages to one mailbox completes within a budget set by measurement in the first increment, and the rendered lists stay within the programs' limits. | Performance suite; the measured budget is recorded before the requirement closes |
| E-15 | Two organizations on one engine, each with its own domain (`example.test` and `second.test`): neither can read, list, deliver into, diagnose or learn anything about the other's domains, mailboxes or lists. A message to recipients in both is filed for each by that recipient's lists only. This runs in the first slice. | Service and transcript tests with the two-organization fixture, calling the API directly and over IMAP. One SMTP session with a recipient in each domain. **Joined, smoke only:** in one SMTP session with a recipient in each organization, each copy is filed by that recipient's lists only, and neither member can read the other's mail over IMAP. There is no API to call. |
| E-16 | Disabling a platform account or removing mailbox access ends engine access to that mailbox within 5 seconds: a new sign-in fails, open sessions are ended, and Mail's background work for it stops. Mail confirms this from the engine. If it cannot confirm in 5 seconds, the engine takes no new sign-in at all until it can. A pending revision does not meet this requirement. | Service tests with timing: an open IMAP session that is idle, one that is fetching, and one that is appending during revocation; the same with the Dovecot agent stalled; a sign-in attempt every 200 ms from the revocation onward. |
| E-17 | Every engine operation writes one audit record without message content or setting values. The audit never contains an engine log line. | Audit tests with planted synthetic subjects and bodies |
| E-18 | The open-relay test above passes: every attempt is refused and the queue is empty afterwards. | Transcript tests, run in CI on every change to the template **8d, smoke only:** with the rendered revision, relay attempts without a sign-in are refused on both ports and the queue is empty afterwards. Not the open-relay transcript. |
| E-19 | Sign-in over submission or IMAP without TLS is refused. Each sign-in method excluded by D-6 is absent from the advertised list and refused when tried. | Transcript tests with and without TLS **8d, smoke only:** with the rendered revision, submission offers and takes no sign-in without TLS, and the revision has no IMAP listener without TLS. Excluded sign-in methods are not tried. |
| E-20 | The default Compose file and Helm chart publish no mail port. A test fails if any mail port is reachable from outside the private network. | Reachability test from outside the network, on Compose and Helm **8d, partly:** the harness asserts that no container of a run publishes a port and each is on one internal network only, and on K3s that no Service has a port and the chart's policy refuses a pod outside the engine. Not done: a reachability test from outside the host. **Mail on Kubernetes, 2026-12-25:** the chart's Services now have exactly the three internal ports of the profile's links (2424 and 12345 on the store, 11332 on the filter), on cluster-internal addresses; no mail port (2525, 2587, 10993) is in any Service. The closed check refuses a node port, a load balancer, an external address, another port, an Ingress, a host port and the host network, and `bash tests/engine.sh` shows each through `helm template`. On K3s the harness shows, with only the shipped chart applied, that pods of another namespace reach no port of the engine by pod or by cluster address and that the node publishes nothing. Still not done: a reachability test from outside the host. |
| E-21 | Connection, message, recipient and sign-in limits are enforced at their rendered values. | Transcript tests that exceed each limit by one |
| E-22 | Backup and restore: after restoring the database and both volumes to a fresh installation, every synthetic mailbox agrees with the backup on the items of move step 4: folders, UID validity, next UID, and each message's UID, flags, keywords, date, size and hash. Mail reports any mailbox present on one side only. The restored queue starts held and Mail lists its outstanding recipients. After release, each outstanding recipient receives the message exactly once, and a recipient delivered before the backup receives nothing. | Restore rehearsal on Compose and Helm, with a backup taken while a message to three recipients has one delivered and two outstanding. Deliveries are counted at the synthetic peer by delivery ID. |
| E-23 | The same first-slice tests pass on Compose and on Helm, with each workload's hardening profile recorded and every exception listed. | CI on both; recorded profile per workload. **8a, partly:** the profile is recorded in [deploy/engine-a/hardening.json](../../deploy/engine-a/hardening.json) with two listed Postfix exceptions, and `bash tests/engine.sh` checks both definitions against it by parsing. Provisional and not approved. Not done: the first-slice tests on either. **8d, partly:** on Compose the smoke cases pass and the profile is read back from the runtime and equals the recorded one. On K3s the pods start under the chart's settings with the same users and capabilities, but no mail flows, because the chart allows no name lookup and its Service names are not the ones a revision uses; so "the same tests on Helm" is not met. **Mail on Kubernetes, 2026-12-25: met for the nine smoke cases, at protocol level.** The same rendered revision and the same case code pass on K3s as on Compose, under the same recorded profile; the transcript suites (E-9 to E-22) have run on neither, so the row stays incomplete. The profile now also records the links between the workloads, and the check refuses any other opening (Order, step 8, "Mail on Kubernetes"). Dovecot does not run under the recorded profile as the image ships (three of its programs carry a file capability); the rendered configuration starts them through the loader instead, with no capability, on Compose and on K3s. See Order, step 8, 8d and "Joined". |
| E-24 | The conformance harness runs one transcript file against two targets and reports, per transcript, pass, fail or approved difference with the decision it cites. | Harness self-test with a deliberately different second target |
| E-25 | Moving a domain between engines: with synthetic mail arriving throughout, every message accepted before, during and after the move is present exactly once in the target, matched by folder and UID. At no time do both engines accept a write for the domain. | Migration test with a steady sender, interrupted at each step. Runs first between two Engine A installations, later between Engine A and each native part. |
| E-26 | No engine image is published, bundled or named in installation documentation before the licence review is recorded and approved. | Release checklist item; CI check that no release artifact references an engine image without the review record. **8a, partly:** `bash tests/engine.sh` runs `tools/engine/images.py release-gate`, which reports the gate closed and fails if a release file names an engine image. Not done: the release checklist item, and a check inside the Release workflow. |
| E-27 | All tests, fixtures and examples use synthetic data and names under the reserved `.test` top-level domain. The delegated domain of a qualification deployment appears in no fixture. | CI check for other domains in fixtures |
| E-28 | One consistent active revision. When a rollout reaches only one or two programs, then within 5 seconds either all three run the same revision or the work the change governs is deferred. Deferred work is not lost and runs once one revision is active. No message is accepted, delivered or filed under two different revisions of one setting. | Service tests: a rollout stopped after the first program and after the second, for each first-slice setting. Probes as in E-8. A count of deferred and later completed messages that matches the count sent. |
| E-29 | A program whose agent is stopped or hung takes no new work once its lease lapses, and within 5 seconds of a change it has not applied. The other two programs defer the work that depends on it. | Service tests on Compose and Helm with each agent in turn paused, and with each agent killed, during a settings change and during a revocation |
| E-30 | The hold of a move closes every writer in the hold table before the final copy. An APPEND, a flag change, an expunge, a folder change, a submission and an inbound delivery attempted during the hold are each refused or deferred, and none is lost: each succeeds on the target after the switch. Nothing accepted before the hold is missing afterwards, and nothing deleted before the hold returns. | Migration test with a client issuing each kind of change every 100 ms from before the copy until after the switch. The target is compared with the list of changes the client saw succeed. |
| E-31 | Reconciliation covers state as well as bytes: every item of move step 4 agrees on both sides. Two messages with identical bytes and different delivery IDs are two messages on the target. A deliberate difference in any one item stops the move before the switch. | Migration tests: a fixture with identical messages delivered twice and appended twice; one planted difference for each item (a flag, a keyword, a UID, the UID validity, the next UID, a folder subscription, an expunged message present on the target) |
| E-32 | An interrupted switch leaves exactly one writer, and the move resumes to the same result as an uninterrupted one. A reverse move after changes on the target carries every change back: a message deleted after the switch is absent, and a message that arrived after the switch is present once. | Migration tests: the process killed before, during and after the switch transaction; a reverse move after deliveries, flag changes, expunges and folder changes on the target |
| E-33 | Queue recipients outstanding at the hold are each delivered exactly once after the switch, counted at the receiving server by delivery ID. A recipient whose state is unknown is held and reported, not retried automatically. Two accepted deliveries stay two even when both engines give them the same queue identifier, the same recipient and identical bytes, and a retry of either keeps its own delivery ID. | Migration test with messages to several recipients, some delivered and some deferred at the hold; the peer's reply dropped once to make an unknown state; and a case where the source and the target are made to reuse one queue identifier for the same recipient with identical bytes, each delivery retried once: the peer, reading the delivery ID header, counts exactly two deliveries |
| E-34 | The engine image lock is the only source of image references. A test run records the digest of each image it built and deployed. A release cannot be approved while any entry is test-built, and the shipped Compose file and chart equal what the lock generates. | CI check that the Compose file and chart contain no image reference outside the lock; release check that fails on a test-built entry; comparison of generated and shipped files. **8a, partly:** all three are in `bash tests/engine.sh` (CI job `engine`). Not done: no test run builds and deploys an image yet, so no run records a digest. The record's format and its check exist. **8d, partly:** a test run records the digest of the Postfix image it built and deployed (`images.py record`), and the runner prints the record. |
| E-35 | A public mail listener exists only on an authorized qualification deployment or on an installation that has met the production prerequisites under "Exposure stages". A qualification deployment holds synthetic accounts only and closes its listeners at the recorded end date. | Release checklist items for each prerequisite list; reachability test (E-20) on every other deployment; a check of the qualification deployment's accounts and end date |

## Order

1. The owner answers the questions and approves or changes the [wording elsewhere](#changes-this-needs-elsewhere). Done on 2026-12-23: see the [owner decision register](#owner-decision-register-2026-12-23).
2. The platform index reserves 0093, and the approved wording changes land in both repositories. The Mail items 9 to 15 are applied. The platform items are tracked in [platform issue 184](https://github.com/fuzzypeanut/fuzzypeanut/issues/184).
3. Licence review (E-26). Work on the interface and tests may proceed; no image is published.
4. **Mail's repository transition, [platform 0052](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0052-component-repositories.md) R-7.** The former internal copy of Mail is removed from the platform after R-6 passes. No hosting implementation starts before this: it gates steps 7 to 11 for both engines, as 0058's status line and the decision log already say for native hosting ([decision 17](#owner-decision-register-2026-12-23)). Steps 1 to 3, 5 and 6 are planning, review and inventory, and do not wait for it. The delivery fixes Mail 0062 to 0065, named in the same gate, are done.
5. Settings v1 ([0066](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0066-settings-levels.md)) and [0067](0067-mail-settings-and-blocked-senders.md), which the first slice uses.
6. Inventory extension for the identifiers the template needs (E-4). Done, except for the points below.
   - **Delivered.** The allow-list, [parity/engine-a-allow-list.json](../../parity/engine-a-allow-list.json): the 83 identifiers this PRD names for the first slice (37 Postfix, 30 Dovecot, 16 Rspamd), each with its inventory kind and the row of this PRD it comes from. The inventory extension in the table under "First-slice settings and the identifiers they drive". The check `tools/parity/engine_allow_list.py`, run by `bash tests/parity.sh` in the CI job `parity`: it fails when an allow-list entry is not exactly one inventory identifier of the same product and kind, and its self-tests add a deliberately unknown identifier and expect the failure.
   - **Not delivered, by design.** The second sentence of E-4, that rendered configuration sets nothing outside the allow-list, belongs to step 8. There is no renderer, no template and no engine code. Step 6 added no container definition; the ones that exist now came with step 8a, below. The place for that check is `rendered_outside_allow_list()` and the `--rendered` argument of the same tool, which refuse to run.
   - **Not on the allow-list.** Every identifier this PRD does not name. The inventory now holds candidates for most of them, and the template's choice among them is made, reviewed and added in step 8.
   - **Open for the owner.** Piece 8b answered points 1, 2, 4 and 5 by its design, provisionally; the answers are under step 8. Point 3 is still open.
     1. `multimap` option paths cannot be introspected from the pinned Rspamd. Choose one: record the rule keys of the packaged configuration with the rule name left open (for example `multimap.*.type`), which is a generalization that the exact-match rule of the inventory does not make today; read the names from the module's Lua file in the image, which is upstream source and needs the licence review's view; or apply the server blocked list some other way.
     2. Turning a module off. The pinned Rspamd reports `enabled` as an option path for `rbl` and a few other modules, not for `fuzzy_check`, `gpt`, `url_redirector`, `external_services` or `history_redis`. The allow-list names these six modules as "off", from the rows on third-party lookups and audit. How the template keeps them off, within identifiers the inventory holds, is not settled. `rbl` and `fuzzy_check` are on in the packaged configuration.
     3. Outbound mail to the synthetic peer. Decision 8 puts `relayhost` in the next slice, and this PRD names no identifier for reaching the peer in the first slice. `relayhost` is therefore not on the allow-list.
     4. Values this PRD leaves to the template and does not name: the mail storage format for `mail_driver`, the mechanisms for `auth_mechanisms`, the password scheme of the user file, the lookup table types of the Postfix maps, the `milter_headers` routines and the Postfix services. The inventory holds the kinds `mail-storage-driver`, `sasl-mechanism`, `password-scheme`, `lookup-table-type`, `daemon-program` and `master-service-type`. It holds no routine names of `milter_headers`, which the program does not report.
     5. Whether a value that is itself an upstream identifier (a restriction name, a mechanism, a driver) must be on the allow-list, or only the identifier that is set. The allow-list takes the stricter reading: the value identifiers this PRD names are listed (`lmtp`, `dovecot`, `passwd-file`, `fileinto` and `mailbox`), and step 8 is expected to list every other one it uses.
7. The engine interface and its contract fixtures (E-1, E-2). Built: `src/engine/`, interface version 1.0.0. Open: E-1's listing on Helm, and E-2's run against Engine A, which is part of step 8.
8. Engine A first slice, with two synthetic organizations and no public listener (E-3 to E-23, E-26 to E-29, E-34). Pieces 8a and 8b are done, and piece 8d, the test harness, exists as test code and runs the rendered revision since 2026-12-25 ("Joined", below), all on Linux AMD64 only. Piece 8c (agent and lease) is not started. Mail's own hosting state (`migrations/0016_hosting.sql`, `src/hosting/`) is built against the test double.
   - **Delivered (8a).**
     - The lock, [parity/engine-images.json](../../parity/engine-images.json). Dovecot and Rspamd are *published* entries at the baseline versions. Postfix is *test-built*: build inputs and their hashes, no digest. `tools/engine/images.py verify` fails when the lock differs from [parity/baseline.json](../../parity/baseline.json), from the Postfix build file and package hash file, or from the licence inventory in [parity/engine-licences](../../parity/engine-licences/summary.generated.md).
     - Admission, `tools/engine/images.py admit`. It reads the image references of a Compose file or a chart, as written or as the deployment tool prints them, and fails unless each is exactly a repository and digest the lock gives. A test-built entry is admitted only with the image record of the run that built it.
     - The definitions, [deploy/engine-a](../../deploy/engine-a/README.md): a Compose file and a Helm chart for three workloads, generated by `tools/engine/definitions.py` from the lock and from the hardening profile [deploy/engine-a/hardening.json](../../deploy/engine-a/hardening.json). No published port, one internal network, read-only root file systems, every capability dropped, limits, the mail and queue volumes. Off by default: a Compose profile, and one chart value that defaults to no engine. The configuration is a marked placeholder: an empty read-only revision directory.
     - The checks, `bash tests/engine.sh`, in the CI job `engine`: self-tests with failing cases, the lock against the baseline, the shipped files against what the lock generates, the hardening profile on both definitions, each substitution of E-3 that can be shown without a deployment, and the release gate, which is closed.
   - **Not delivered (8a).** Nothing is deployed, built, pushed or started. There is no agent, lease process or Engine A adapter, no synthetic peer and no test of mail in CI. No run builds the Postfix image and records its digest. No digest is read from a running workload. The chart has only been through `helm lint` and `helm template`, never a cluster.
   - **Provisional, each the more restrictive reading where this PRD does not decide.** The owner or the next pieces may change them.
     1. The lock deploys a published image by the digest of its `linux/amd64` manifest, as "Engine image lock" says. The baseline pins the digest of the index of every processor type. The lock records both, and the check asks the registry that the first is listed under the second. A node of another processor type therefore gets nothing.
     2. Repositories are written with their registry (`docker.io/…`), so that no registry search order or mirror setting decides where an image comes from.
     3. The shipped definitions hold, for Postfix, a reference under the reserved `.invalid` domain that cannot be pulled, and admission refuses it. A test run generates its own definitions from the lock and its image record. The record must name the lock by hash and the build inputs by hash, and its repository must be in a registry inside the test network, read as a one-label host name or `127.0.0.1`.
     4. The licence gate is read from two places that must agree: `licence_review` in the lock, and the review record no longer saying that nothing is approved. Where the approval is finally recorded is point 7 of the review's open points.
     5. The definitions are written as JSON, which Compose and Helm read as YAML, so that the checks need no YAML reader and refuse anything they cannot read exactly.
     6. Hardening ([decision 7](#owner-decision-register-2026-12-23)). Dovecot and Rspamd run as the users of their images (1000 and 11333) with no capability. Postfix was tried without root first and refuses to start. It runs with a root parent process and five capabilities (CHOWN, DAC_OVERRIDE, FOWNER, SETGID, SETUID), found by removing each in turn. Both are listed exceptions, measured on the bare image with a minimal configuration and not with a rendered one, and not approved by any operator. The check knows this closed set and refuses any other exception.
     7. The limits are starting values, not measured: 0.5 CPU and 256 MiB for Postfix, 1 CPU and 512 MiB for Dovecot, 1 CPU and 1,024 MiB for Rspamd. The process limit exists on Compose only.
     8. The chart creates no volume. It expects five claims with fixed names that the operator creates. It has no value except the engine selection. Its NetworkPolicy allows traffic among the three workloads only: no DNS, no route from Mail, no outbound connection. *Changed 2026-12-25 ("Mail on Kubernetes", below):* the chart has three more values, each one IPv4 address, and its policies allow only the three links of the profile, each on its one port.
     9. Each program has its own revision volume, read-only for the program, and starts from `/revision/current/<program>/`. The Rspamd state directory is a memory file system, because the first slice keeps no filter state.
     10. The agents are not in the definitions. The checks refuse a fourth workload, a second container and an image outside the lock, so the piece that adds the agents must also say how a first-party agent image enters the lock.
     11. The release files searched for an engine image are README.md, package.py, the two Dockerfiles, tools/release.sh, tools/release.py, the Release workflow and the release skill.
   - **Delivered (8b).**
     - The renderer, `src/engine/a/render`: one function from typed values (hosted domains and their state, mailboxes with one salted credential hash each, blocked senders at the three levels, DKIM key names, limits, spam sensitivity, and the names of the three workloads) to the whole revision as a tree of files in memory. It reads nothing, has no clock and no randomness: the same values give the same bytes in whatever order they arrive, and `Revision::hash()` names a revision. Nothing calls it yet.
     - What it writes. Postfix: `main.cf`, `master.cf` and four text tables; inbound on 2525 and submission on 2587 with STARTTLS and sign-in required, no relay for anyone who has not signed in, a sender may use only the own address, new mail for a disabled mailbox or domain is deferred. Dovecot: `dovecot.conf`, the two user files and the Sieve scripts; IMAP only inside TLS on 10993, delivery on 2424, sign-in for Postfix on 12345, hashes in `{ARGON2ID}` only. Rspamd: one `rspamd.conf` with no include; the filter for Postfix on 11332, the scanner on the loopback address, DKIM signing for active domains with a key, one threshold from the sensitivity setting, no controller. Every listener is above 1023 and none is published.
     - Refusal and encoding (E-5, second sentence). Every value has a type with a closed character set and a range. A value outside it is refused when it is made and again when it is rendered, and a refused value stops the whole revision. Only blocked-sender entries may hold arbitrary text ([0067](../Done/0067-mail-blocked-senders.md) stores them), and they are written in one place only, as quoted Sieve strings with the quote and the backslash escaped; control characters and white space are refused. Tests cover newlines, quotes, braces, comment signs, table separators, variables of each program and look-alike letters.
     - E-4, second sentence. `tools/parity/engine_rendered.py` reads a rendered tree in each program's own syntax and reports every identifier it sets or names; it refuses any line it cannot read exactly, an identifier set twice, a listener at or below 1023, a chroot, an include and a variable outside a closed set. `engine_allow_list.py --rendered` fails when one of them is not on the allow-list. The allow-list grew from 83 to 187 identifiers (77 Postfix, 71 Dovecot, 39 Rspamd).
     - The pinned programs read it. `bash tests/engine-render.sh`, in the CI job `engine`: `postconf`, `postfix check` and `postmap -q`; `doveconf`, `sievec` on every script and `doveadm pw` on every hash; `rspamadm configtest` and `configdump -m`, which must name as enabled only the modules the template turns on. No network, no published port, no mail service started.
     - Fixtures, [tests/engine/render-fixtures](../../tests/engine/render-fixtures/README.md): two synthetic organizations (`example.test`, `second.test`), one for every state, and an empty installation, each with its expected tree.
   - **Not delivered (8b).** No agent, no revision switching, no Engine A adapter, no route, no migration. In the rendered configuration:
     1. **The filter scored nothing of its own choosing.** As first written, the configuration gave no symbol a score and did not configure the SPF and DMARC modules, so [decision 12](#owner-decision-register-2026-12-23) was not met. *Corrected 2026-12-25:* the statement that nothing was scored was wrong in one respect. That configuration loaded the program's bundled rule file, and with it about 198 symbols came with the scores those rules give themselves; only the SPF, DKIM and DMARC results had none. "Joined", below, replaces this: the bundled rules are no longer loaded and Mail's own table scores the three checks.
     2. No Rspamd controller, so no statistics, history or web interface, and no password to render. `multimap` and `milter_headers` are not configured.
     3. No route to the synthetic peer or anywhere else: `relayhost` is not on the allow-list (step 6, point 3). Mail between hosted mailboxes is delivered.
     4. One maximum message size for the installation. Postfix has one value, so an organization's own smaller limit is not rendered.
     5. One credential for each mailbox. No alias, no quota, no rule of the member's own.
   - **Seen once by hand, not in CI (8b).** The two-organization fixture was started in the three pinned images on an internal network with no published port, under the hardening profile: mail to a hosted mailbox was delivered; relay, an unknown recipient, the percent path, sign-in without TLS, a wrong credential, a mailbox without a credential and another member's address as sender were refused; a blocked sender was filed as junk at each of the three levels, for each recipient by that recipient's lists. Two things had to differ from the profile, and both are for piece 8c or the owner:
     1. **Dovecot does not start with every capability dropped.** The image's `imap-login`, `anvil` and `lmtp` programs cannot be executed then ("Operation not permitted"). With `SYS_CHROOT` added they run. The rendered configuration asks for no chroot. This is a third hardening exception that [hardening.json](../../deploy/engine-a/hardening.json) does not list; it was not added here, because an exception is the owner's and the operator's to accept (decision 7).
     2. The queue volume must hold more than one and a half times the maximum message size, or Postfix refuses all mail. The 32 MiB used for the first try was too small for the default of 25 MiB.
   - **Provisional (8b), each the more restrictive reading where this PRD does not decide.**
     1. Ports: 2525 inbound, 2587 submission, 10993 IMAP in TLS, 2424 delivery, 12345 sign-in for Postfix, 11332 filter, 11333 scanner on the loopback address.
     2. Secrets are read from `/secrets/tls/cert.pem`, `/secrets/tls/key.pem` and `/secrets/dkim/NAME.key`. The definitions mount these as operator secrets since 2026-12-25 ("Joined"). The DKIM selector is the key's name.
     3. Mail is kept in Maildir under `/srv/vmail/ORGANIZATION/MAILBOX-ID`. The organization's identifier must be one lower-case label; the address is never part of a path.
     4. Step 6, point 1: the server's blocked list is applied in Sieve like the other two levels, so `multimap` is not needed. Three scripts run in order for each recipient (server, the organization of the recipient's domain, the member) and the first that matches files the message with its own keyword (`$fp_blocked_server`, `$fp_blocked_organization`, `$fp_blocked_personal`). No script includes another: the pinned Pigeonhole stops with a memory fault when it loads the saved binary of a script that does.
     5. Step 6, point 2: the six modules are kept off by never being named. The configuration is one file with no include, names the compiled-in modules it wants, and has no section for any other. `configdump -m` is checked for it.
     6. Step 6, point 4: Maildir; the PLAIN mechanism inside TLS only; `ARGON2ID`; `texthash` tables, so a revision holds no compiled file; 17 services in `master.cf`, none in a chroot. The spam verdict reaches Dovecot as the header that the Rspamd proxy adds itself, so `milter_headers` is not needed.
     7. Step 6, point 5: the stricter reading is kept. Every identifier used as a value is listed.
     8. Outbound TLS is required (`smtp_tls_security_level = encrypt`), and mail is deferred when the filter cannot be reached.
     9. A message that the filter's built-in test pattern matches is refused in the SMTP session, not filed. The transcript piece must choose which pattern its junk test uses.
     10. Inbound mail whose envelope sender is in a hosted domain is accepted like any other. Refusing it would also refuse a forwarder or a service the organization uses, and needs the owner's choice; with the SPF and DMARC checks on it would be scored instead.
     11. The inventory gained 44 Rspamd identifiers: the keys of the worker, actions and modules sections of the packaged configuration, which the program does not report any other way (`bind_socket` among them). It is a commit of its own.
   - **What the renderer and the agents must bring to these definitions.** A revision directory for each program with `current` switched atomically; listeners on ports above 1023 inside the private network, since no capability to bind a low port is given; a decision on how the workloads find each other on Kubernetes without DNS, or a listed rule for the cluster's DNS; the operator-approved route from Mail to the engine; operator secret references for TLS and DKIM keys; the Postfix build pushed to a registry inside the test network with its image record; and a new measurement of the hardening profile with a rendered revision.
   - **Delivered (8d): the Engine A test harness. Test code only.** [tests/engine-a](../../tests/engine-a/README.md), run by `bash tests/engine-a.sh` and in the CI job `engine`.
     - It starts the three workloads from the generated Compose definition on one internal Docker network with no published port, beside a synthetic peer mail server, a test resolver that serves only `example.test`, `second.test` and `peer.test`, and a registry inside that network for the Postfix image the run builds. Admission and the hardening check run before every start, and the digests of the running workloads are read back and compared with the lock and the run's image record.
     - The revision directory is an input. It was first a hand-written fixture for two organizations; since 2026-12-25 it is the renderer's output and the fixture is removed ("Joined").
     - Five smoke cases: receive in each organization and read over IMAP with TLS; one session for both organizations; a signed-in reply reaches the peer with a verified DKIM signature; an outsider cannot relay; nothing leaves the network. Then: empty queue, the profile as the runtime reports it, SIGKILL and restart, isolation by the resolver's query log. Seven refusals before start, each leaving no workload or volume.
     - A Helm leg on a local K3s node (`--helm`): start, digests, security settings and network policy only.
   - **Measured (8d), hardening ([decision 7](#owner-decision-register-2026-12-23)).** Piece 8d left [hardening.json](../../deploy/engine-a/hardening.json) unchanged; "Joined" made it stricter.
     - *Dovecot does not run under the recorded profile as the pinned image ships.* Its master starts, but `anvil`, `imap-login` and `lmtp` are refused at execution: those three files carry the file capability `cap_sys_chroot`, and the profile drops every capability. Two ways out: list `SYS_CHROOT` as an exception for Dovecot, or start the three through the dynamic loader, which the fixture does and which leaves Dovecot with no capability at all (measured: none in force, none in the bounding set, on Compose and on K3s). The second is stricter and is what was tested; the renderer does it since 2026-12-25 ("Joined").
     - *Postfix needs all five capabilities for a first start on an empty queue volume*, which is what a new Kubernetes claim is: with any one removed it does not start. On a queue volume that was already initialised, it does not start without SETGID or SETUID; without DAC_OVERRIDE it starts but neither receives nor sends; without CHOWN or without FOWNER it starts, receives and sends. So no capability can be removed while the workload itself initialises its queue. Removing CHOWN and FOWNER would need the queue to be prepared by something else first, which is a design change and not made here.
     - Rspamd runs under the profile unchanged.
   - **Not delivered (8d).** The transcript suites of E-9 to E-23, the renderer, the agent and lease (so `disable` and `revoke` are not available), mail on Helm, any test from outside the host, ARM64. The fixture is not checked against the allow-list.
   - **Provisional (8d), each the more restrictive reading.**
     1. The test network is a fixed documentation range, 192.0.2.0/24, made before Compose and adopted by it, so that the resolver and the peer have known addresses. One run at a time on a host.
     2. The built image reaches Compose through Docker's containerd image store, which keeps the digest a registry gives. On the older image store the harness refuses to run rather than publish a registry port. The CI job switches the hosted runner to that store and fails at that step if the switch did not take. The harness has passed with the classic builder and with BuildKit locally, and not yet on a hosted runner.
     3. Test keys lived in the revision volume under `/revision/secrets`. Replaced on 2026-12-25: they are in operator secrets, and a revision that reads a key from inside the revision is refused ("Joined").
     4. The loader lines for Dovecot, above.
     5. Postfix finds the peer through Docker's resolver on the internal network, since a rendered `main.cf` names no resolver. That resolver forwards nothing on an internal network, which a smoke case asserts.
     6. The registry image is a pinned third-party test tool, pulled by digest, used inside the test network only and shipped nowhere.
     7. Configuration files in the staged revision have mode 0640, not 0440: Pigeonhole gives the directories it creates the mode of the script it runs.
   - **What plugs in next.** [tests/engine-a/README.md](../../tests/engine-a/README.md) lists what the transcript suites need from the harness (ports, accounts from the revision, the adapter verbs, the agent for `disable` and `revoke`).
   - **Joined (2026-12-25): the harness runs what the renderer writes.** Test code and definitions only; nothing is deployed outside the harness.
     - *The revision under test is rendered.* `bash tests/engine-a.sh` builds the Dockerfile's test stage, and a test entry point there writes what the renderer returns for the two-organization settings fixture, with the file modes the renderer states. The renderer itself still writes no file. The harness compares that tree byte for byte with the checked-in expected tree before it runs it. The hand-written fixture revision is deleted; the refusal tests change a copy of the rendered one.
     - *Keys are operator secrets* (Security; "TLS and DKIM private keys are operator secrets"). The profile gives each workload one read-only secret mount and nothing else under `/secrets`: `postfix-tls` and `dovecot-tls` at `/secrets/tls`, `rspamd-dkim` at `/secrets/dkim`. On Compose they are named volumes the operator fills; in the chart they are Kubernetes Secrets named `mail-engine-a-<name>`, mode 0440. The generator, the profile and the closed checks changed together: a secret mounted for writing, a second secret, or a secret from a host path is refused. A revision holds no key: the renderer's tests, the E-4 reader and the harness each refuse a revision that holds key material or reads a key from the revision or from another workload's secret. The harness puts its run-time test keys into those mounts, never into a revision volume.
     - *Dovecot runs with no capability.* `service_executable` is in the inventory, so the renderer starts `anvil`, `imap-login` and `lmtp` through the image's dynamic loader and the setting is on the allow-list with that basis. No `SYS_CHROOT` exception is listed. The E-4 reader accepts that setting only as the loader followed by the same service's own program. Measured in the harness: no capability in force or in the bounding set, on Compose and on K3s.
     - *Modes, queue space, recipients.* The renderer states how a revision is staged: directories 0755, Postfix files 0644, Dovecot and Rspamd files 0640 (the Sieve measurement of 8d). It states the largest message size a setting may take, 150 MiB, and the profile declares that the queue volume needs 225 MiB free (one and a half times that); the definitions check refuses a profile with less, and the harness measures the free space of the queue volume before the start. `local_recipient_maps` is rendered empty and is on the allow-list, as the harness's fixture had it.
     - *The filter.* The rendered Rspamd configuration no longer loads the program's bundled rule file and no longer turns on the module that runs it. It names one compiled-in module (DKIM verification), configures the SPF and DMARC modules with reporting off, and gives a weight to 19 result symbols of those three checks, in the group the pinned program keeps them in. No other symbol has a weight. The identifiers were added to the inventory by introspection (the key paths of the packaged group sections) and to the allow-list, which now has 229 entries (77 Postfix, 72 Dovecot, 80 Rspamd); the option that named the rule file and the module `regexp` were taken off it.
     - *The score table.* **Provisional, 2026-12-25: recommended answer applied so work can continue; the owner may change it.** The weights are Mail's own and are not taken from the packaged configuration. A message is marked as spam, and then filed in Junk, when its sum reaches the threshold of the sensitivity setting: 10 for low, 6 for medium, 4 for high. Every symbol not in the table counts 0.

       | Result | Symbol | Weight |
       | --- | --- | --- |
       | DMARC fails and the domain's policy is reject | `DMARC_POLICY_REJECT` | 8 |
       | DMARC fails and the policy is quarantine | `DMARC_POLICY_QUARANTINE` | 6 |
       | DMARC fails and the policy is none | `DMARC_POLICY_SOFTFAIL` | 1 |
       | SPF: the domain says this host may not send for it | `R_SPF_FAIL` | 3 |
       | SPF: the domain says this host probably may not | `R_SPF_SOFTFAIL` | 1 |
       | A DKIM signature is present and does not verify | `R_DKIM_REJECT` | 1 |
       | Passes, no record, neutral results and lookup failures | `DMARC_POLICY_ALLOW`, `DMARC_NA`, `R_SPF_ALLOW`, `R_SPF_NA`, `R_SPF_NEUTRAL`, `R_SPF_PLUSALL`, `R_SPF_DNSFAIL`, `R_SPF_PERMFAIL`, `R_DKIM_ALLOW`, `R_DKIM_ALIGNED`, `R_DKIM_NA`, `R_DKIM_PERMFAIL`, `R_DKIM_TEMPFAIL` | 0 |

       What follows from it: a reject policy alone files a message at low sensitivity only together with an SPF failure (11), and alone at medium and high; a quarantine policy alone files at medium and high; an SPF failure alone files nowhere, and with a broken signature (4) only at high; nothing is ever refused by score, and a pass earns no credit that could offset anything.
     - *Proved by the harness, with no outside DNS* (the test resolver serves only `.test` zones). Mail in the name of `forged.test`, which publishes "no host sends for us" and a reject policy, sent unsigned by the peer: accepted, filed in the recipient's Junk with the filter's header and the keyword `$fp_spam`, and the filter's log gives `R_SPF_FAIL` 3 and `DMARC_POLICY_REJECT` 8, sum 11 against 6. Mail the peer signs for its own domain, from the address its SPF record names, under its own reject policy: delivered to the inbox unmarked, and the log gives `R_SPF_ALLOW`, `R_DKIM_ALLOW` and `DMARC_POLICY_ALLOW` with sum 0, so the checks ran and passed. With the filter stopped: the transport answers the peer and a signed-in member with a temporary error on every command, nothing is delivered or sent, and mail is delivered again when the filter is back.
     - *[Decision 12](#owner-decision-register-2026-12-23): partly met, and left marked not met.* The SPF, DKIM and DMARC checks are on, through the resolver the settings name, and their results decide. Not met: (a) **no structural signal is scored.** The pinned program computes them only in its bundled rules, and loading those brings about 195 further symbols with the weights the rules give themselves, which could be neither listed one by one from what the program reports without that file nor replaced by Mail's weights within this piece. Decision 4 accepts the bundled rules inside Engine A, so the owner may choose to load them; the choice then needed is whether their own weights stand or Mail zeroes all but a listed few. (b) The member sees the verdict (Junk, the keyword, the header) but not its cause; the cause is in the filter's log only, because the routines that would write it into a header are not in the inventory (step 6, point 4). (c) ARC is not evaluated, so mail that a forwarder re-sends can fail DMARC with nothing to offset it. (d) The filter's built-in test pattern is still refused in the session, not filed (8b provisional 9).
     - *Also in the harness now:* a case for the blocked senders of the fixture at the three levels, each recipient's copy filed by that recipient's lists only, in one SMTP session for both organizations.
     - *First-slice steps, as the harness shows them.* Protocol level only: there is no agent, adapter or route, so nothing below was done from or seen in the Mail interface, and every row of the requirements stays incomplete.

       | Step | Through the harness, on Compose (and since "Mail on Kubernetes", below, the same on K3s for steps 2, 3, 5, 6 and 7) |
       | --- | --- |
       | 1. Administrators enable hosting and create mailboxes | **Not passed.** The settings fixture stands in for it; no route, adapter or agent exists. |
       | 2. The peer's mail arrives in the Inbox | Passes over SMTP and IMAP with TLS. Not seen in the Mail interface. |
       | 3. The reply reaches the peer, signed | Passes: submitted by a raw client as the member, verified by the peer against the test resolver. Not sent from Mail. |
       | 4. Mail reads and changes the mailbox with its client code | **Not run.** The existing service suite has not been pointed at a hosted mailbox (E-11). |
       | 5. A message scored as spam is filed in Junk | Passes for mail that fails SPF and DMARC. Nothing else is scored. |
       | 6. A blocked sender is filed in Junk, by level | Passes for the keyword of each level. "The reader shows which level" needs Mail. |
       | 7. One session, both organizations, each by its own lists | Passes for filing and for reading over IMAP. Nothing can be said about administrators: there is no API. |
       | 8. The same on Compose and on Helm | **Passes for what passes on Compose, at the same level** (2026-12-25, "Mail on Kubernetes"): steps 2, 3, 5, 6 and 7 pass on K3s through the same nine smoke cases, with the same revision. Steps 1 and 4 pass on neither, so step 8 as written is not closed. *Before that change:* on K3s the pods started under the profile and no mail flowed. |
     - *Provisional (joined), each the more restrictive reading.*
       1. One secret per workload, with fixed file names (`key.pem`, `cert.pem`, `SELECTOR.key`); Postfix and Dovecot each have their own TLS secret, so the operator provides the certificate twice. Secret files are group-readable (0440) in the chart, because the kubelet gives them to the pod's group and not to its user.
       2. The loader path is that of the pinned AMD64 image. Another processor type needs its own (decision 14).
       3. 150 MiB as the largest message a setting may ask for, and 225 MiB of free queue space for it. The free space is checked by the harness, not by the definitions at deployment: the chart still creates no claim.
       4. The score table and the dropping of the bundled rules, above. Lookup failures count 0, so a resolver outage lets unauthenticated mail through unmarked rather than deferring it.
       5. The settings fixture carries the harness's inputs beside it: `accounts.txt` (the synthetic credentials its hashes were made from) and `senders.txt`.
   - **Mail on Kubernetes (2026-12-25): the chart carries the rendered revision.** Definitions, their checks and test code; one renderer line. Nothing is deployed outside the harness. **Provisional, 2026-12-25: recommended answers applied so work can continue; the owner may change them.**
     - *The question.* On K3s the pods started and no mail flowed: the transport could not find `dovecot` and `rspamd`, the names the revision uses, because the chart's Services had other names and its policy allowed no name lookup; and the synthetic peer had no way in or out.
     - *The decision: no name lookup inside the engine.* The workloads are named by their programs, `postfix`, `dovecot` and `rspamd`, on Compose and on Kubernetes alike, and these are the names the renderer is given for the transport, the store and the filter. On Compose they are the service names. In the chart the Services of the store and the filter each get one fixed cluster-internal address, which the operator gives as a chart value, and the transport's pod gets a host alias from each name to that address. The other reading, Services named like the programs and a policy that lets the pods ask the cluster's resolver on port 53, was not taken: it opens a path from every engine pod to a resolver that answers for the whole cluster and usually forwards to the outside, for names the deployment already knows. With host aliases the chart opens nothing for lookup at all.
     - *The links.* [hardening.json](../../deploy/engine-a/hardening.json) records, under `network`, the three links between the workloads, and `tools/engine/definitions.py` knows them as a closed set: transport to store on 2424 (delivery) and on 12345 (sign-in check), transport to filter on 11332. The chart's policies are generated from them: one closes every pod of the engine in both directions, and one for each workload allows exactly its links, each on its one TCP port. This is narrower than before, when any port was open among the three. The store and the filter can open no connection at all, and nothing reaches the transport.
     - *The resolver.* A pod is given exactly one resolver address, the chart value `resolver`, which must be the address the settings give the renderer; it never asks the cluster's resolver and has no search list (`dnsPolicy: None`). The chart's policies allow no packet to that address. Reaching it is an opening the operator adds, as is everything else beyond the three links; see the owner questions below.
     - *The renderer, one line.* Postfix's delivery client asks a resolver for the store's name by default and never reads the host table, unlike the filter and sign-in connections, which do. `lmtp_host_lookup = native` is now rendered, so the store is found the way the other two are. Shown on K3s before the change: mail was accepted and then deferred with a name service error for `dovecot`, and the test resolver's log held queries for that name. The identifier is in the inventory and was added to the allow-list, which has 230 entries (78 Postfix, 72 Dovecot, 80 Rspamd). On Compose it changes where the name is looked up from, not the result.
     - *Each opening added, all provisional.* None is public; exposure stage 0 is unchanged.

       | Opening | Where | Why |
       | --- | --- | --- |
       | The store's Service has a cluster-internal address and the ports 2424 and 12345; the filter's has one and the port 11332. Before, every Service was headless with no port. | Chart | A host alias needs an address that does not change when a pod is replaced. The ports are exactly the links. The policies decide who reaches them, and no Service is of another type. |
       | Host aliases `dovecot` and `rspamd` in the transport's pod | Chart | The names the revision connects to, without a lookup |
       | Chart values `addresses.dovecot`, `addresses.rspamd`, `resolver` | Chart | A cluster's Service range and the resolver are the operator's. Each value is one IPv4 address by the chart's schema, and the check accepts each only where the generator writes it. None can name an image, a port, a type or a policy. |
       | `dnsPolicy: None` with the one resolver | Chart | Removes the cluster's resolver from the pods. Opens no traffic. |
       | The `network` section and its three links | Profile and check | So that any other link is refused |
       | `lmtp_host_lookup` | Renderer and allow-list | Above |

     - *The checks refuse anything more.* The definition self-tests and `bash tests/engine.sh`, through `helm template` and on the chart as written, refuse: a policy rule for name lookup, an address block, a namespace, another port or peer, a policy added or removed; a node port, a load balancer, an external address, another Service port, another Service, an Ingress; a host port, the host network; the cluster's resolver, a second resolver, a search list; a host alias added, renamed or pointed elsewhere; an address value that is not one IPv4 address; any chart value beyond the four; a template expression anywhere but where the generator writes an address; and a profile with another link.
     - *The harness on K3s* (`bash tests/engine-a.sh --helm`, [tests/engine-a/README.md](../../tests/engine-a/README.md)). After admission and the hardening check on what Helm renders, and with **only the shipped chart applied**: the transport reaches the store and the filter by name on exactly the three ports; 30 other connections are refused, among the workloads, from pods of another namespace into the engine by pod and by cluster address, and from each workload to a pod of another namespace, the test network, the node and the cluster's API address; and no pod can look a name up. Then the test-only pieces are added, kept in `tests/engine-a/` and in no way part of the chart: a namespace with a second synthetic peer and the smoke client as pods, and three policies that let the peer's pod in on 2525, the client's pod in on 2525, 2587 and 10993, the transport out to the peer's pod on 25, and the transport and the filter out to the test resolver on UDP 53. Twelve further connections are then shown still refused. The nine smoke cases run from the same `smoke.py` and `peer.py` as on Compose and pass, the filter's log gives the same causes (`R_SPF_FAIL` 3 and `DMARC_POLICY_REJECT` 8 for the forged message; SPF, DKIM and DMARC passes with sum 0 for the signed one), with the filter's pod gone mail is deferred and nothing is delivered or sent, and afterwards nothing is queued. The resolver's query log holds no name of the engine.
     - *First-slice steps, on Compose and on K3s alike.* Protocol level only, as in the table above: step 2 (the peer's mail arrives), 3 (the signed reply reaches the peer), 5 (spam is filed in Junk), 6 (a blocked sender is filed by level) and 7 (one session, both organizations) pass on both. Step 1 (administrators enable hosting) and step 4 (Mail's client code on a hosted mailbox) pass on neither: there is no route, adapter or agent, and the service suite has not been pointed at a hosted mailbox. Step 8 is therefore met only for the five steps that pass at all, and at smoke level.
     - *Not done.* The transcript suites on either. SIGKILL and restart of the pods, and the capability measurement, on K3s. A cluster with more than one node, another network plugin, or IPv6: the policies were enforced by the K3s node's own controller only. A reachability test from outside the host. On Compose the three services share one network, where a port cannot be closed between them: the links are enforced on Kubernetes only.
     - *Provisional (Mail on Kubernetes), each the more restrictive reading.*
       1. Host aliases and fixed addresses instead of the cluster's resolver. The cost is two chart values the operator must choose from the cluster's Service range, and IPv4 only.
       2. The shipped chart allows nothing but the three links. As shipped, the engine can therefore receive mail from nowhere and send none, and the filter can look nothing up; with lookup failures counting 0 (joined provisional 4) it would then file nothing by SPF, DKIM or DMARC. A working deployment needs openings that this slice does not ship.
       3. The pods' one resolver is a chart value that the harness, not the chart, checks against the revision.
       4. The names `postfix`, `dovecot` and `rspamd` are fixed in the definitions. The harness refuses a revision that connects to anything else; nothing in Mail yet ties the renderer's inputs to the definitions, because no adapter exists.
       5. The test-only peer and client are pods, because nothing outside a cluster reaches a pod without a published port. The harness's own Python image is copied to the node under a name of the run for them.
     - *Owner questions.*
       1. How Mail reaches the engine on Kubernetes when the adapter exists: which ports (2587, 10993, and the agents' own), from which namespace or pods, and whether the chart takes that as one more closed value or the operator adds the policy.
       2. The resolver and outbound mail in the chart: decision 8 puts the relay in the next slice. Should the chart then open the resolver address on port 53 and the relay, as closed values, or stay closed with the operator adding policies?
       3. Whether fixed cluster addresses as chart values are acceptable for operators, or the cluster's resolver should be opened instead (one policy rule to port 53, Services named `dovecot` and `rspamd`, and the pods' search list back).
9. The conformance harness and the migration test between two Engine A installations (E-24, E-25, E-30 to E-33).
10. Later slices. Then an authorized qualification deployment, and only after it production exposure (E-35, "Exposure stages").
11. Engine B, part by part, on the 0072 to 0092 roadmap.

## Out of scope

- Any change to the external-provider client, its contracts or its default.
- A public listener, a real domain or real mail in the first slice. A qualification deployment and production exposure are later stages with their own prerequisites.
- Free-form configuration, a configuration file editor, or exposing a program's own administration interface.
- Programs other than the three named, and versions other than the pinned ones.
- POP3, ManageSieve, hand-written Sieve, custom Lua, pipes to programs and every item excluded by D-1 to D-9.
- Virus scanning, spam learning, greylisting and third-party block lists in the first slice.
- Running two engines for the same domain at once, except during a move.
- Importing mail from other mail systems (0091).
- Any implementation, dependency exception, release or production approval. The owner's decisions of 2026-12-23 approve the direction and the answers in the register, and nothing in this list.

## Owner decision register (2026-12-23)

On 2026-12-23 the owner answered the 18 open questions of this PRD with the words "all recommended". Each question is decided as its recommended answer said. The entries below state each decision. The numbers are the question numbers and stay stable.

These decisions approve no implementation, dependency exception, production listener or release. Platform 0052 R-7 still gates Engine A implementation (decision 17). The licence review still gates any published or bundled engine image. Decision 9 allows the qualification stage. It is not the recorded authorization that a qualification deployment needs.

1. **Versions.** Engine A uses the pinned versions in parity/baseline.json as they are for the first slice. A security-update rule (new digest, inventory diff, transcripts re-run) is set before any public listener.
2. **Postfix image.** FuzzyPeanut builds and publishes a Postfix image from the pinned packages, with its digest recorded in the engine image lock of each signed release. It is built in tests now, with the digest kept in each run's image record. It is published, and its digest fixed in the lock, only after the licence review passes. Until then no release can carry Engine A.
3. **Blocked senders on hosted mail.** Blocked mail is filed in Junk at all three levels in the first slice, as 0067 does. Refusal at the server comes later, as a separate server-level choice.
4. **Decisions D-1 to D-9 and Engine A.** Rspamd's own bundled rules, which are written in Lua, and Dovecot's own storage format are accepted inside Engine A. Engine A exposes none of the excluded features. Nobody can add Lua, programs, old sign-in methods or excluded protocols through Mail.
5. **Phones and desktop mail programs.** They are not in the first slice. They come later, with per-device credentials checked by Identity. That needs a platform PRD for device credentials.
6. **Several organizations.** One shared engine serves the installation, with the two-organization tests of E-15 in the first slice.
7. **Hardening.** Postfix and Dovecot may need a root parent process or some capabilities. A measured, listed exception that the operator approves is accepted, after trying to run them without root first.
8. **Outbound mail.** Synthetic peer only in the first slice, an approved relay next, direct delivery at qualification.
9. **Public listener gate.** An isolated qualification deployment may open mail listeners before the production gates of 0058, under the limits in "Exposure stages". It needs the owner's recorded authorization for a named host, domain, listeners and end date, synthetic accounts only, and the Gateway and Shell kept private. Production exposure then needs 0058 acceptance items 1 to 5, the 0061 gates and the operator's approval of each listener. It does not need 0092, which closes native parity.
10. **Order against 0072.** The Engine A first slice may start before 0072's remaining open questions are answered. Those questions gate Engine B only.
11. **The interface.** The engine interface is internal to Mail until both engines pass it.
12. **Third-party lookups.** Block lists and shared fuzzy hashes are off by default, and each needs operator approval. SPF, DKIM and DMARC checks stay on, through the operator's resolver.
13. **Replacement order.** Transport first, then filter, then store, for the reason given under "How Engine B replaces Engine A".
14. **Processor types.** Engine A is amd64-only in the first slice. arm64 is added with its own pins and inventory run before qualification.
15. **A rollout that cannot finish.** There is no automatic return to the previous revision. Mail keeps deferring and alerts the administrator, who may withdraw the change. A change that withdraws access or tightens a limit is never returned automatically.
16. **Queue recipients in an unknown state.** They are held and reported, not retried automatically. A second copy cannot be recalled. A restored queue starts held.
17. **Repository transition.** Platform 0052 R-7 gates Engine A's implementation as it gates native hosting, as order step 4 says. Planning, licence review and the inventory extension do not wait.
18. **Delivery ID on outbound mail.** The delivery ID header is removed on mail leaving the installation. The test peer is inside the installation and still sees the header.

## Changes this needs elsewhere

The owner approved the wording below on 2026-12-23 with the word "yes". Each entry gives where the recorded statement is, what it said when this PRD was written ("Now"), and the approved replacement wording, still headed "Proposed" as it was when the owner approved it. Text not quoted stays as it is.

### Platform repository

Items 1 to 8, 16 and 17 are tracked in [platform issue 184](https://github.com/fuzzypeanut/fuzzypeanut/issues/184). The change that records the owner's decisions here does not make them.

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

> For Engine A: items 1 to 5 pass with the pinned programs on an authorized qualification deployment, the licence review is recorded, and every workload hardening exception is approved by the operator. Production exposure also needs the production gates of PRD 0061 and the operator's approval of each listener.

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

**16. PRD 0058, acceptance item 1.** Now: "On a public test host with a delegated test domain, mail is exchanged with at least two major external providers in both directions." Proposed addition after that sentence:

> The public test host is an isolated qualification deployment ([Mail PRD 0093](https://github.com/fuzzypeanut/mail/blob/main/prds/Todo/0093-mail-hosting-engines.md), "Exposure stages"): synthetic accounts only, authorized by the owner for a named host, domain, set of listeners and end date. It is not production exposure.

**17. PRD 0058, Dependencies, first bullet.** Now: "Production security qualification. Public exposure of a FuzzyPeanut installation is blocked until the production gates pass." Proposed addition:

> The one exception is the qualification deployment of acceptance item 1. It opens only its authorized mail listeners, holds synthetic accounts only, and keeps the Gateway and Shell private.

Items 16 and 17 follow from [decision 9](#owner-decision-register-2026-12-23). They are numbered after 15 so that the earlier numbers stay stable.

### Mail repository

Items 9 to 15 are applied by the change that records the owner's decisions here. "Now" quotes the text before that change.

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

This sentence follows from [decision 4](#owner-decision-register-2026-12-23).

**14. `parity/baseline.json`, `statement`.** Now: "The reference programs are disposable test oracles, never part of a Mail image or the Mail runtime." Proposed:

> The reference programs are test oracles for the native implementation and are never part of a Mail image. Engine A (PRD 0093) deploys them as separate containers at these versions.

By [decision 1](#owner-decision-register-2026-12-23), Engine A uses these pins as they are for the first slice, and a security-update rule is set before any public listener. The baseline keeps recording Postfix build inputs only. Image digests for deployment live in the proposed engine image lock, a new file ([decision 2](#owner-decision-register-2026-12-23)).

**15. `prds/README.md`, roadmap paragraph.** Now: "These 21 increments implement optional native Rust hosting with Postfix, Dovecot CE and Rspamd functional parity, not third-party runtime daemons." Proposed:

> These 21 increments implement Engine B: optional native Rust hosting with Postfix, Dovecot CE and Rspamd functional parity, which replaces Engine A ([0093](https://github.com/fuzzypeanut/mail/blob/main/prds/Todo/0093-mail-hosting-engines.md)) part by part.

and "Complete 0072, including the compatibility questions still open, before 0073." stays. By [decision 10](#owner-decision-register-2026-12-23) it gates 0073 and Engine B, not 0093, and the roadmap paragraph now says so.

### No change needed

- 0058's status line and the decision log keep the 0052 R-7 gate. Order step 4 follows it, and the proposed decision-log wording in item 5 repeats it.
- [0072](0072-mail-baseline-and-parity-contract.md) and the later roadmap PRDs already say to follow Mail's 0052 R-7 cleanup before hosting implementation.
- [ADR 015](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/docs/networking-adr.md) already says SMTP and IMAP need explicit authorized configuration.
- The [security baseline](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/docs/security.md) already requires operator policy, evidence and audit for a workload exception, and default-deny egress.
- [0066](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0066-settings-levels.md) and [0067](0067-mail-settings-and-blocked-senders.md) keep their rules. 0067's sentence that refusing mail needs 0058 stays true.
