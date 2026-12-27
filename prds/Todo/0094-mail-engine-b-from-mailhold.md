# PRD 0094 — Mail: Engine B starts from Mailhold

Status: **Owner decision of 2026-12-25 recorded: Engine B starts from the Mailhold source instead of from an empty tree. Nothing is imported, implemented or verified by this PRD.** The evidence below is an audit of one snapshot of Mailhold. The gates of [0093](0093-mail-hosting-engines.md) and of [0072](0072-mail-baseline-and-parity-contract.md) to [0092](0092-mail-production-qualification-and-parity-closure.md) are unchanged. Everything outside the "Decision" section is *proposed* until the owner confirms it. This PRD approves no dependency, licence exception, listener or release. The platform index entry for 0094 is still to be added (see "Changes this needs elsewhere"). H-3 has a first implementation, which contains no Mailhold code and is not closed (see "H-3: state").

## State on 2026-12-26

Still nothing of Mailhold is in this repository. What exists, and what each gate of "Before any source import" stands at:

| Item | State |
| --- | --- |
| The snapshot | Unchanged. The owner's source directory was read, not changed, on 2026-12-26: 70 files, 31,733 lines in `src/`, and the digest of "The audited snapshot" below. [parity/mailhold-snapshot.json](../../parity/mailhold-snapshot.json) now records the SHA-256 of each of the 70 files, so that an import can be compared file by file without the directory. |
| Gate 1, owner sign-off and provenance (H-1) | **Not met.** Only the owner can meet it. |
| Gate 2, an explicit licence grant (H-1) | **Not met.** Only the owner can meet it. |
| Gate 3, Maildir against 0072 D-2 | Open ("Open for the owner", 2). It holds back the store only, not the quarantine. |
| Gate 4, platform pull request 179 | **Met**: merged on the platform's main on 2026-12-26 (commit `dd8feed`), which has no `components/mail`. |
| H-2's check | Exists before the import: `bash tests/mailhold.sh` (CI job `parity`, which checks out the whole history). Today it checks that the record is consistent and is the one this PRD names, that no file outside `engine-b/` names that directory, and that no commit in the history of HEAD touches it. Once `engine-b/` exists it also requires: `engine-b/quarantine/` and nothing beside it; every audited file with its recorded hash, apart from the listed differences (`src/ui/` removed; `Cargo.toml` and `Cargo.lock` changed for the window's crates, the pins and the licence line); no other file; and gates 1, 2 and 4 recorded as met in the record. On every commit of the history that touches `engine-b/`, whether or not the directory still exists, it requires an author who is not an agent and the sign-off of a person, and that the directory as that commit had it passes the same checks against that commit's record. So an import by an agent, or before the owner's grant, fails CI, and still fails after it is removed again. The test exercises a permitted import, and each refusal, on synthetic repositories that it makes. Not checked: that no image, package or release contains the quarantine (H-2's last part), which needs the artifacts. |
| H-3 | [Pull request 38](https://github.com/fuzzypeanut/mail/pull/38), open. |
| Licence point 3 (`acceptable()`) | Fixed: `tools/licenses.py` reads brackets, `AND`, `OR` and `WITH` by their precedence, and an expression it can not read is not acceptable. The inventory of the 392 packages is unchanged. |

*Provisional (2026-12-26), each the more restrictive reading:*

1. The check treats the three identities `noreply@anthropic.com`, `Claude` and `Codex` as agents (the record's `agents`). A commit that touches `engine-b/` needs an author who is none of them and at least one sign-off that is none of them.
2. The quarantine may differ from the audited snapshot only in the paths the record lists. A further difference is a change to the record, with its reason, in the same pull request.
3. `engine-b/` without `engine-b/quarantine/` fails, and so does anything in `engine-b/` beside the quarantine: code enters only through the quarantine (H-9). `engine-b/src/`, its `Cargo.toml` and its `Cargo.lock` ("Where") are refused until the check of a promotion (H-9) is written and admits them.
4. No file outside `engine-b/`, except documents and the check itself, may contain its name. This is stricter than "no build, image or release includes it" and can be narrowed when the quarantine's own CI job is written. One narrowing exists: in two self-tests of the transcript suite (`test_compare.py`, `test_hardening.py`) `"engine-b"` in quotes is the name of a made-up conformance target, not a path, and is allowed there; the path form with a slash is refused in them too. The list is closed and a self-test holds it.
5. Engine B does not yet take part in the contract fixtures of the engine interface (0093 E-2): there is no Engine B code to run them against, and none is written here in Mailhold's place.
6. The history counts. A commit that held `engine-b/` is judged against the record of its own commit, and this PRD must go on naming the digest of that record. An import that failed the checks stays a failure after it is removed; it leaves the history only by not being merged. Each commit of an import must pass by itself, so the record and the import arrive in the same commit.

## Decision

Owner decision, 2026-12-25: Mailhold is the starting point of Engine B.

- Mailhold is a single Rust program (SMTP in and out with a queue, IMAP, POP3, Sieve with ManageSieve, a spam filter, DKIM signing) that the owner had generated in about five hours on 2026-12-24. It is the owner's own work. It is not a git repository and has no licence file.
- The decision changes where Engine B's code comes from. It does not change what Engine B must prove. A part of Engine B replaces a part of Engine A only as [0093, "How Engine B replaces Engine A"](0093-mail-hosting-engines.md#how-engine-b-replaces-engine-a) says: its conformance transcripts pass against Engine A, a mixed installation passes the first-slice tests, and migration for that part passes.
- The decisions D-1 to D-9 of 0072 and the 18 decisions of 0093 stay as recorded. Where Mailhold does something they exclude, Mailhold changes.

## The audited snapshot

- 70 files outside `shots/`, 31,733 lines of Rust in `src/`. SHA-256 of the sorted per-file SHA-256 list: `6d2689d0c77ea8c1bfdf30058961c25d93a7a6493df6a6405feb904be6192681`. An import (H-2) must reproduce this value or say what differs.
- Of those lines, 2,396 are the desktop window (`src/ui/`), 3,274 are parts this PRD removes (program and system-user delivery, replication, the web page and its control endpoints, proxying, POP3, the self-assessment), and 3,192 are importers for old settings and mail.
- 82 unit tests, all inside the source files. No integration, crash, fuzz or transcript tests.
- The audit ran on 2026-12-25 (UTC) in containers on an isolated network with no published port, with synthetic names under `.test` only. The audit's logs are not in this repository. Its cases are, rewritten as oracle transcripts under [tests/engine/transcripts](../../tests/engine/transcripts/README.md) (H-3), without the parts that touched Mailhold's own interfaces.

## Evidence

### Build, tests, licences

| Check | Result |
| --- | --- |
| `cargo build --release --locked --no-default-features` on the Rust image Mail's Dockerfile pins (rustc 1.100.1) | exit 0, 18 warnings (unused code) |
| `cargo test --locked --no-default-features` | exit 0, 82 passed, 0 failed |
| `cargo clippy --locked --no-default-features --release` | exit 0, 110 warnings, none an error; 67 are collapsible `if` statements |
| Third-party crates, server-only build (normal and build dependencies) | 257. Checked with the `acceptable()` function of [tools/licenses.py](../../tools/licenses.py): none fails. No strong copyleft. One MPL-2.0 crate (`option-ext`, through `dirs`), two CDLA-Permissive-2.0 (`webpki-roots`); both are on Mail's accepted list. |
| Third-party crates with the desktop window | 431. The window adds font licences (OFL-1.1, Ubuntu-font-1.0) and is removed by H-4. |
| Mailhold's own licence | None declared. See below. |

Three points for the licence gate:

1. **Mailhold has no licence.** It can enter this repository only as an Apache-2.0 contribution signed off by a person who can certify its origin under the DCO. The owner is that person. An agent's sign-off does not certify the origin of the code.
2. **Independent implementation (0072).** The snapshot has no copied source file that the audit could identify, but three things need the owner's or a reviewer's reading before import: the delivery-report text in `src/queue.rs` (lines 626 to 634 and 672 to 676) repeats the wording of Postfix's default bounce template; the spam checks use Rspamd's symbol names (for example `R_DKIM_ALLOW`, `HFILTER_HELO_BADIP`); and the store writes Dovecot's `dovecot-uidlist` and `dovecot-keywords` file formats. Names and file formats are interfaces. The bounce wording should be replaced.
3. **A defect in Mail's own check.** `acceptable()` reads `(MIT OR Apache-2.0) AND OFL-1.1 AND Ubuntu-font-1.0` as acceptable, because it splits on `OR` before it honours the brackets. It did not matter for the server-only list. It should be fixed before that function judges a new dependency tree.

### Behaviour

Mailhold ran as its container profile does, with third-party lookups and greylisting switched off. "Oracle" is the pinned Dovecot CE 2.4.5 image of [parity/baseline.json](../../parity/baseline.json). The Postfix and Rspamd oracles were not used in this audit.

| Test | Result |
| --- | --- |
| SMTP delivery from a peer, read over IMAP | Pass |
| Unknown recipient refused during the session | Pass |
| STARTTLS on port 25; TLS 1.0 and 1.1 refused | Pass |
| Submission: no sign-in offered or accepted before TLS; wrong secret refused; sender address must belong to the signed-in account; IMAP sign-in without TLS refused | Pass |
| Sign-in methods excluded by D-6 not advertised and refused | Pass |
| Open relay: plain, percent, bang, quoted local part, source route, null sender, forged local sender, a second `@`, and after a failed sign-in; queue empty afterwards (0093 E-18) | Pass, 9 of 9 refused |
| Bare LF in the message body | Refused with 521. Postfix 3.11 normalises by default. Not compared on the oracle. |
| End-of-data smuggling (LF.LF, and CRLF.CR) | Pass, no second message |
| Command line of 5,007 bytes against a limit of 4,096 | **Fail**, accepted |
| `SIZE` above the limit refused; a 3 MiB message line not accepted; 100 MB IMAP literal before sign-in refused | Pass |
| Sieve `fileinto` uploaded over ManageSieve; a program-running extension refused | Pass |
| Web page: no secret and wrong secret refused | Pass |
| Web page returns no credential material (0093 E-6) | **Fail**: the settings endpoint returns the whole file, with password hashes |
| Web page refuses a cross-site request | **Fail**: an origin that only ends with the host name is accepted |
| SIGKILL three times in each of four paced bursts: 13,558 messages acknowledged with 250, to 20,346 recipients | **No message lost. 8 recipient deliveries duplicated.** *Labelled after the audit: measured against an assumption, not against Engine A. See "Two observations measured against an assumption".* |
| The same without pacing | 253,564 messages accepted from one client in 40 seconds. 0 of 273,767 acknowledged messages lost. After restart with about 255,000 queued, the process was killed for exceeding a 2 GiB memory limit. |
| Two IMAP sessions appending, flagging and expunging while a third party delivers; then SIGKILL and a clean restart | Pass: UIDs unique and increasing, nothing lost, UIDVALIDITY stable, no UID reused. The oracle gives the same results. |
| CONDSTORE and QRESYNC, 19 scripted checks | Pass, and identical to the oracle on every normalised observation |
| IMAP capabilities | 26 that the oracle advertises are absent, among them IMAP4rev2, ESEARCH, LIST-STATUS, MULTIAPPEND, BINARY, NOTIFY and COMPRESS. Mailhold alone advertises ACL, METADATA and QUOTA, which the oracle image does not enable. |
| 40 distinct keywords in one folder | **Fail**: all 40 `STORE` commands answer OK, 26 keywords are kept. The oracle keeps 40. |
| A disabled account: new sign-in refused | Pass, after 1.7 seconds |
| A disabled account: open session ended within 5 seconds (0093 E-16) | **Fail**: the open session still fetched and appended after 6 seconds. *Labelled after the audit: measured against an assumption, not against Engine A. See "Two observations measured against an assumption".* |

The kill test proves consistency after a process kill only. Nothing here tests power loss, and the code reading below says power loss would lose mail.

### Two observations measured against an assumption

Two rows of the table were judged against what the audit assumed Engine A's programs do, not against a run of them. The same cases were later run against the pinned Postfix 3.11.8 and Dovecot CE 2.4.5 with a fixture configuration ([pull request 38](https://github.com/fuzzypeanut/mail/pull/38), H-3). The rows stay as measured. They are read as follows.

| Observation in the audit | What it was measured against | What the pinned programs do | What it is |
| --- | --- | --- | --- |
| 8 recipient deliveries duplicated after SIGKILL | The assumption that Engine A's programs deliver nothing twice after a kill | Postfix also delivers again after an interrupted delivery. Duplicates occurred in the oracle runs, and none lost an acknowledged delivery. | Not a difference from Engine A. Still a failure of H-6. |
| An open session still fetched and appended 6 seconds after its account was disabled | The assumption that Dovecot ends the session by itself | With Dovecot alone, an open session stays open until it is disconnected on purpose (kicked). | Not a difference from Engine A. Still a failure of 0093 E-16. |

**The product's acceptance objectives are unchanged.** That the pinned programs behave the same way does not weaken them, and it approves nothing:

- **H-6 stays as written**: every acknowledged message is delivered to each recipient exactly once, with zero duplicates in the kill test. The zero-duplicate target is the product's objective for both engines, whatever Postfix does by itself, and 0093 E-33 counts exactly-once in the same way. The oracle's duplicates are an observation about Postfix, not a target.
- **0093 E-16 stays as written**: access ends within 5 seconds, a new sign-in fails and open sessions are ended. It applies to both engines. Engine A meets it only if Mail disconnects the sessions; Engine B must end them itself.
- Item 1 of the code reading below stands: the cause of Mailhold's duplicates is in its queue design, and H-6 rewrites it.

### The same cases on the oracle

Added with H-3. The audit judged several results against an assumption, not against the oracle. The transcripts ran the cases against the pinned Postfix 3.11.8 and Dovecot 2.4.5 with a fixture configuration (not Engine A's, which does not exist yet). Where the oracle does not do what the audit assumed, the table above is not changed, and this is what the oracle does:

| Case | Audit's assumption | The oracle |
| --- | --- | --- |
| Duplicates after SIGKILL | None. Mailhold's 8 counted as a failure. | **Duplicates too.** Postfix delivers again what was on its way to the store when it was killed, and what the store had saved but not confirmed when the store was killed. 13 to 43 duplicates in runs of about 7,000 acknowledged recipient deliveries with 6 kills (transport, store, both; twice), 0 in one such run, 160 in one run of 9 kills of the transport alone, 38 in one run of 9 kills of the store alone. No acknowledged delivery was lost in any run. |
| Open session after the account is disabled | Ended within 5 seconds. | **Stays open** with Dovecot alone: a session in IDLE, one that fetches and one that appends are all open and answer OK 8 seconds later. They end when Dovecot is told to disconnect the account's sessions: counted from the invocation of that step, which took about 0.1 to 0.2 s, the three sessions were closed after about 0.1 to 0.3 s. The first refused new sign-in was answered about 2 to 3 seconds after the invocation in both cases; Dovecot holds the answer to a failed sign-in for about 2 seconds. These times are observations of the oracle on a monotonic clock, not an E-16 result. |
| Message line of 3 MiB | Not accepted. | **Accepted** with 250 and stored whole, broken into shorter lines. The same for 5,000 bytes. |
| Command line of 5,007 bytes | Refused. | Refused: Postfix reads 2,048 bytes, takes the rest for a command sent out of turn, answers 554 and closes. |
| Forty keywords | All kept. | All kept. |
| Bare LF in the body | Not compared. | Accepted with 250 and delivered once. Both smuggling attempts give one message. |

What follows:

- Mailhold's duplicates are not a difference from Engine A. They fail H-6 and decision 18 of 0093, which ask for more than the oracle gives. The transcript compares only that nothing is lost, and prints the count of duplicates as information. That count is the oracle's at-least-once behaviour. It is not an acceptance result, and it does not replace or relax H-6, whose zero-duplicate target stays a separate objective with its own test.
- 0093 E-16 is not met by Dovecot unless Mail disconnects the sessions. Mailhold's open session is the same behaviour as Dovecot without that step. The oracle's behaviour and the product's bound are kept apart in the transcripts: the two access cases compare what the target did, with no time in it, and a separately named acceptance check applies the 5 seconds of E-16 to the measured times, counted from the invocation of the adapter's verb, for every target except the oracle. A target cannot exempt itself: the oracle is recognised by its name together with its adapter file. No engine has been run against the check.
- Mailhold's refusal of a 3 MiB line and of a bare LF are differences from the oracle. Neither is approved.
- With both programs at their defaults, Postfix opens up to 20 deliveries at once to the store and Dovecot answers 451 to more than 10 at once for one user. Engine A's configuration has to settle this; the fixture limits Postfix to 8.

### Code reading, by severity

File and line numbers refer to the snapshot above. Items marked *(read, not run)* were not exercised by a test.

1. **Deliveries are repeated after a crash.** A queue entry's recipients are written back only when the whole attempt ends (`src/queue.rs` 443 to 608), and a delivery carries no identifier that the store could use to refuse a second copy. This is the cause of the 8 duplicates. 0093 E-33 cannot pass on this design.
2. **Nothing bounds what is accepted.** The per-client message rate limit is off by default, the queue has no size or disk limit, and every queued entry is held in memory (`src/queue.rs` 96, 133 to 160). Each delivery rewrites the folder's whole UID list (`src/store.rs` 391 to 402, 721), so delivery slows as a mailbox grows. This is the cause of the memory kill.
3. **Settings can start programs.** A pipe transport starts any configured program with the server's whole environment, which includes the web page secret (`src/pipe.rs` 57 to 66). Alias and forward commands go through `/bin/sh -c` (`src/localdel.rs` 150 to 152), as the account's user when the server is root (171). The web page can replace the settings file (`src/admin.rs` 280 to 294). So the web page secret is enough to run a program. D-7 excludes all of it.
4. **The web page.** Plain HTTP only (`src/admin.rs` 165). The whole settings file is returned on request (276 to 278). The cross-site check is `ends_with` (202 to 206). A request body up to the message size limit is read before the secret is checked (63 to 67, 167). With no secret set, any caller on the loopback address is the administrator (86 to 88).
5. **A member of one hosted domain can get mail signed as another.** The signing key is chosen by the `From` header's domain (`src/dkim.rs` 101 to 103). Only the envelope sender is checked against the signed-in account (`src/smtp/server.rs` 385). *(read, not run)* This breaks 0093 E-10 and E-15.
6. **Credentials.** A master secret opens every mailbox as `user*master` (`src/auth.rs` 180 to 183). Clear-text, MD5 and unsalted hashes are accepted as stored secrets (316, 340 to 350). `hash_password` falls back to storing clear text if hashing fails (388, 392). Failed sign-ins are counted per client address only, in memory (168 to 177, 246 to 258). Token sign-in checks no issuer or audience and caches a good answer for 60 seconds (90 to 127).
7. **Power loss.** The queue's envelope file and every folder index file are written without `fsync`, and no directory is synced (`src/queue.rs` 162 to 167; `src/store.rs` 349 to 357, 372 to 375, 399 to 401, 412). On start, an unreadable envelope is deleted with a log line (`src/queue.rs` 146 to 149), and a message body without an envelope is neither recovered nor removed (four such files were left by the kill test). A lost UID list gives the folder a new UIDVALIDITY from the clock (`src/store.rs` 485 to 488). *(read, not run)*
8. **Replication.** The listener checks the caller's answer to a challenge, but the caller proves the shared secret to whoever answers (`src/replica.rs` 147 to 151, 350 to 351). A caller that passes can write any file under the mail, public-folder and DKIM key directories (27, 227 to 240). Certificate checking is on by default (`src/config.rs` 374). The roadmap does not ask for this protocol.
9. **Limits.** The line limit is not applied when the line end is already in the buffer (`src/net.rs` 143 to 152). A BDAT chunk of up to twice the size limit is read into memory before the recipients are checked (`src/smtp/server.rs` 556 to 560). Only SMTP has a total connection limit (`src/smtp/server.rs` 140; the accept loop in `src/server.rs` 154 to 175 has none), so IMAP, POP3, ManageSieve, the web page and replication are bounded per client address at most. Timeouts exist on every read and write (`src/net.rs` 118, 189).
10. **Keywords.** A folder holds 26 keywords. The 27th is dropped without an error (`src/store.rs` 637 to 645) while `PERMANENTFLAGS \*` is advertised.
11. **Relay sign-in in clear text.** With the default outgoing TLS level, the relay's user name and secret are sent whether or not TLS was negotiated (`src/smtp/client.rs` 308 to 311). *(read, not run)*
12. **Third-party lookups are on by default**: four public block lists in the default settings, and a public resolver as fallback when the system resolver cannot be read (`src/dns.rs` 37). 0093 decision 12 wants them off until the operator approves each.
13. **The filter fails open**: when the sender checks time out, the message continues with a log line (`src/spam/mod.rs` 1135). 0093 E-12 wants deferral. *(read, not run)*
14. **Good**: the TLS floor is 1.2 with 1.3 preferred (`src/net.rs` 290 to 295); secrets are compared in constant time (`src/util.rs` 337 to 346); new secrets are stored with Argon2id; key files are mode 0600; there is no `unsafe` code.

## Fit

### Against the engine interface

0093 requires that Mail is the only thing that configures an engine, that Mail's PostgreSQL schema is the authority for who exists, and that no listener is public in the first slice. Mailhold is configured by one settings file that its own window, web page and command line all write, and that file holds the accounts and their password hashes.

| Operation | Mailhold today | Needed |
| --- | --- | --- |
| Domains | A list in the settings file; a signing key is made by itself on first use | Add, verify, disable and remove through Mail; no self-made keys |
| Mailboxes | Accounts in the settings file, or read in bulk from SQL or LDAP with the last answer kept on disk, password hashes included | Created and disabled by Mail for a platform account; no account list in the engine |
| Aliases | A map in the settings file, with catch-all and `+tag` addresses | Pushed by Mail; targets that are programs, files or include files removed |
| Credentials | Password hashes in the settings file; a master secret; token sign-in by introspection | Tokens or per-device credentials checked by Identity; issuer and audience checked; revocation within 5 seconds, open sessions included |
| Quotas | Per account and default, shown over IMAP | Set and read by Mail; the bypasses found by reading (move, another member's folder) closed |
| Receive | Works; relay refusal passed | Recipients known from Mail, per organization |
| Submit | Works; envelope ownership enforced | `From` header ownership; exactly-once delivery; a delivery identifier (0093 decision 18) |
| IMAP access | Works for the scripted cases; QRESYNC matches the oracle | The capabilities Mail's client code uses, proven by Mail's existing service suite (0093 E-11); keyword limit removed |
| Spam verdict and Junk filing | Scores and files in Junk | Deferral when a check is unavailable; per-recipient decisions |
| Blocked senders | One server-wide list that adds to the score | The three levels of 0067 with its match table |
| DKIM signing | Signs with RSA-2048 keys kept as files | Keys supplied by Mail as secret references; signing bound to the member's own addresses |
| Status and diagnosis | Counters, queue list, a history that stores subjects and recipients | The configuration revision in force; why a message was filed or refused; no message content |

### Against the roadmap

Shares are rough: the part of each PRD's requirement rows for which Mailhold has code that plausibly does the job, for one tenant, by reading. No row is verified against an oracle, and no PRD's cross-cutting requirements are met anywhere: two-organization isolation, PostgreSQL ownership, settings levels, per-operation authorization and audit.

| PRD | Mailhold parts | Share | Main gaps |
| --- | --- | ---: | --- |
| 0072 baseline and contract | `coverage.rs` (a self-assessment) | 3% | No inventory, crosswalk or transcripts. Violates D-2 and D-7 as it stands. |
| 0073 lifecycle and domains | `config.rs`, `main.rs` | 5% | No control interface for Mail, no domain verification, no tenancy. The account model is replaced, not extended. |
| 0074 authentication and TLS | `auth.rs`, `directory.rs`, `net.rs`, `tlspolicy.rs` | 25% | Credential authority, token validation, no SCRAM or EXTERNAL, certificates read only at start. |
| 0075 SMTP ingress | `smtp/server.rs`, `smtp/restrict.rs`, `smtp/screen.rs` | 50% | Stage I (250 only after a durable commit of every recipient) not met; no tenant context; REQUIRETLS and XCLIENT missing. |
| 0076 rewriting, maps, routing | `routing.rs`, `rewrite.rs` | 30% | No lookup-table engine; program, file and include targets must go. |
| 0077 queue and outbound | `queue.rs`, `smtp/client.rs`, `tlspolicy.rs` | 35% | Stage A not met: duplicates, no bound, no `fsync` of the envelope. No connection reuse, no TLS reports. DSNs, DANE and MTA-STS exist. |
| 0078 transports and extensions | `milter.rs`, `pipe.rs`, `localdel.rs` | 30% | Program execution in three places, against D-7. The milter client and the policy-service client are real. |
| 0079 storage and delivery | `store.rs`, `lda.rs`, `mime.rs` | 25% | A Maildir store with in-process locks, against D-2. LMTP gives one reply for all recipients. One encryption key for everyone. |
| 0080 IMAP | `imap/`, `acl.rs` | 40% | 26 capabilities behind the oracle; whole responses built in memory; conditional store is check-then-write. |
| 0081 POP3, relay, proxying | `pop3.rs`, `proxy.rs` | 35% | Proxying replays the member's secret to one fixed host. Out of scope for 0093's slices. |
| 0082 sharing, quotas, retention | `acl.rs`, `store.rs` | 25% | Quota can be bypassed; no retention model; sharing has no organization boundary. |
| 0083 search and repair | `fts.rs`, `imap/search.rs` | 15% | A per-message filter that skips non-matches, not an index. No repair tooling. |
| 0084 spam core | `spam/mod.rs`, `spam/more.rs` | 40% | One decision for all recipients; fails open; learned state shared by every domain. |
| 0085 Sieve | `sieve.rs`, `managesieve.rs` | 45% | A script with an error is skipped and mail delivered unfiltered; `editheader` can forge `Authentication-Results`; no budget. |
| 0086 SPF, DKIM, DMARC, ARC | `dkim.rs`, `spam/reports.rs` | 35% | Built on the `mail-auth` crate. Key custody, rotation, the cross-domain signing defect. |
| 0087 reputation and greylisting | `spam/`, `limits.rs` | 30% | All counters in one process and lost on restart; blocking is a score. |
| 0088 learning and fuzzy | `spam/bayes.rs`, `spam/extra.rs` | 20% | The classifier is real. The "neural" part is a toy trained on the rules' own verdict. No undo, no isolation. |
| 0089 integrations | `antivirus.rs`, `admin.rs` | 12% | No extension runtime. One scan endpoint that trusts the caller's headers. |
| 0090 administration | `admin.rs`, `control.rs`, `ui/` | 20% | One shared secret, no roles, no audit, diagnostics that carry content and secrets. |
| 0091 migration and recovery | `import/`, `mailimport.rs`, `replica.rs`, `pair.rs` | 25% | Importers for old settings and mail are the best part. No UID preservation, no backup or restore, no cutover. |
| 0092 qualification | `Dockerfile`, `docker-compose.yml` | 3% | Nothing. The Compose file publishes eight mail ports. |

### Removed or switched off before any part is used

- The desktop window (`src/ui/`, the `gui` feature and its crates) and the screenshot mode.
- The web page and its control endpoints. Mail talks to the engine over a private control channel instead.
- Accounts, password hashes and the master secret in the settings file; the password file; system-user accounts.
- Pipe delivery, mailbox commands, forward files, alias targets that are programs, files or include files, and delivery into system users' files (D-7, D-2).
- Replication, in both modes, and proxying to other servers.
- POP3 and hand-written Sieve over ManageSieve, until 0081 and 0085 bring them back behind their own gates (out of scope for 0093's first slice).
- The default block lists, the public resolver fallback, the new-mail web hook and outgoing DMARC reports, until each is an approved destination.
- The self-made certificate and self-made signing keys.
- The `coverage` command. Its count of "67 work, 3 partly, none missing" is not a parity statement and is not repeated anywhere.

What Mailhold has that the roadmap does not ask for: the window, the web page, the two replication modes, and the self-assessment. All four are in the list above.

## Gates

Unchanged from 0093 and 0072. Stated here so that the decision above is not read as lifting any of them.

1. **[Platform 0052 R-7](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0052-component-repositories.md) gates implementation** (0093 order step 4 and decision 17). Importing source is implementation. The platform change that removes the frozen Mail copy was still open on 2026-12-25. This PRD is planning and does not wait. H-2 onward waits, unless the owner records otherwise. That platform change is [platform pull request 179](https://github.com/fuzzypeanut/fuzzypeanut/pull/179). It is the implementation gate: no Mailhold source is imported before it is merged.
2. **0072's open owner questions gate Engine B** (0093 decision 10): storage on NFS, fuzzy-hash exchange, supported platforms, patch floors, rule and data licences, capacity targets.
3. **The licence review is a gate** for anything published. For Mailhold that means the three points under "Build, tests, licences".
4. **Engine A comes first** (0093 order steps 7 to 10). Engine B is step 11. The conformance harness of step 9 is what a native part is measured with. Only its seed exists (H-3): cases, one target, a comparison. It has no second target.
5. **A part replaces a program only** when its transcripts pass against Engine A, a mixed installation passes the first-slice tests on Compose and Helm, and migration for that part passes. The order is transport, then filter, then store (decision 13).
6. **No public listener** outside the two exposure stages of 0093.
7. **AMD64 only** until stable 1.0 ([platform issue 246](https://github.com/fuzzypeanut/fuzzypeanut/issues/246)).

### Before any source import

All four hold before a line of Mailhold source enters this repository, the quarantine included. None is met today.

1. **Owner sign-off and provenance.** The owner signs off the contribution under the DCO, and the three provenance points of "Build, tests, licences" are recorded as cleared or changed (H-1). An agent's sign-off does not count.
2. **An explicit licence grant.** Mailhold has no licence. The owner grants Apache-2.0 for the snapshot in writing, in the signed-off commit and in the licence documents (H-1). No grant is implied by the decision above or by this PRD.
3. **Maildir against 0072 D-2.** The Maildir store conflicts with the storage decision D-2. The owner either decides that the store is rebuilt or changes D-2 with a dated entry in 0072 ("Open for the owner", 2). Until then the store is not promoted and is a development stand-in at most.
4. **Platform pull request 179 is the implementation gate** (gate 1). It removes the frozen Mail copy under platform 0052 R-7. Importing source is implementation and waits for it.

## Import plan

**Where.** A directory `engine-b/` in this repository, with its own `Cargo.toml`, its own `Cargo.lock` and an empty `[workspace]` table, so that it is not part of the `fp-mail` package. 0072 makes this repository the only implementation source, so a separate repository is not proposed. Keeping it out of the root package means the `fp-mail` image, its dependency lock, its licence inventory and its Trivy scan do not change until a native part is selected on purpose.

**Two areas inside it.**

- `engine-b/quarantine/` holds source exactly as audited. It is built and tested only by its own CI job. Nothing else may depend on it, and no image, package or release may contain it. A check enforces both.
- `engine-b/src/` holds reviewed code. A module moves from quarantine in a pull request that a reviewer reads in full, with the hardening it needs and the transcripts that cover it.

**Why not one pull request.** Nobody can review 31,733 lines. A snapshot pull request is checked mechanically instead: the file hashes equal the audited snapshot, the listed removals are the only difference, its own build and its 82 tests pass, and nothing refers to it. That is a provenance check, not a code review, and the quarantine name says so. Review happens module by module on the way out.

**Order of pull requests.**

1. This PRD.
2. The regression suite of the audit, as oracle transcripts: the SMTP, relay, kill, concurrency and CONDSTORE cases, run against the pinned oracles only. No Mailhold code. This is the seed of 0093 step 9 and lands with it.
3. The quarantine snapshot (H-2), without `src/ui/` and its crates, with exact dependency pins, `license = "Apache-2.0"` and the owner's sign-off.
4. Removals (H-4): one pull request of deletions for each group in "Removed or switched off". Deletions are quick to review.
5. The control channel (H-5): the engine takes its settings from Mail as a rendered revision and reports the revision in force. No account list, no secrets in the file.
6. Transport, promoted in this order: network and limits; queue; SMTP server and restrictions; SMTP and LMTP client with TLS policy; milter client; DKIM signing. The queue is promoted by rewriting its persistence (H-6), because Stage A of 0077 fails as it stands.
7. Filter: the scoring core and authentication checks first; learning, fuzzy and reputation later or not at all, as 0087 and 0088 decide.
8. Store, IMAP and Sieve last. The Maildir store conflicts with D-2. Either the store is rebuilt behind the IMAP layer, or the owner changes D-2 with a dated entry in 0072. Until then it is a development stand-in and nothing more.

Each promotion pull request is between a few hundred and about 1,500 lines. That is on the order of 30 pull requests for the server-only code that survives the removals.

## The conformance harness and Mailhold

0093 E-24: one transcript file, two targets, Engine A's result is the expected one.

- **Target shape.** The native target is never Mailhold as a whole. It is one part in a mixed installation: Mailhold's transport in front of the pinned Dovecot (over LMTP) and the pinned Rspamd (over milter), then the transport with a native filter, then all three. Mailhold already has an LMTP client and a milter client, which is why the transport can be first.
- **Same settings.** Both targets are configured by Mail from the same settings fixture. A hand-written settings file for the native target makes the comparison meaningless. Until H-5 exists, the harness may run against quarantine code with a generated file, and its results count as development evidence only.
- **Differences.** A difference from Engine A is a failure unless it is on the approved list with the owner decision it follows from. The bare-LF answer (521 against Postfix's default of normalising) and the 26 missing IMAP capabilities are the first known candidates. Neither is approved by this PRD.
- **What runs first.** The audit's cases, because their Engine A answers are known: relay refusal (E-18), sign-in without TLS (E-19), the CONDSTORE case, the concurrency case, and the kill test. The kill test's Engine A answer is "nothing lost", not "no duplicates" (see "The same cases on the oracle"); a count of duplicates that must be zero is H-6's own test.

## How 0072 to 0092 change

Each keeps its number, its capability identifiers, its requirement rows, its dispositions and its gates. What changes is the first step of each: where Mailhold has a part, the work is **verify and harden the existing part against the oracle**, not write it.

- For each requirement row: write the transcript, run it against the oracle, run it against the Mailhold part, then fix or replace the part. A row closes on evidence, as before. Code that exists is not evidence.
- Where the table above shows no part or a conflicting one (0072, 0073, 0092, the store of 0079, the index of 0083, the extension runtime of 0089), the PRD is carried out as written.
- The shares in the table are not progress. No PRD's status line changes because of this decision. They all stay "Not started" until their own evidence exists.
- The shared paragraph "independently implemented" stands. Mailhold satisfies it only if the provenance points of the licence section are cleared.

## Requirements

Every row is *proposed* and unimplemented, except H-3, whose state is below the table.

| ID | Measurable acceptance criterion | Verification |
| --- | --- | --- |
| H-1 | The owner signs off the contribution of the Mailhold snapshot under Apache-2.0, and the three provenance points are recorded as cleared or changed. | A signed-off commit by the owner; a note in the licence documents; the bounce wording replaced |
| H-2 | The quarantine holds the audited snapshot and nothing else. Its hash list equals the audited one except for the listed removals. No build, image, package, licence inventory or release outside its own CI job includes it. | CI: hash comparison; a check that fails when anything outside `engine-b/` refers to it or when a release artifact contains it |
| H-3 | The audit's cases are oracle transcripts in this repository and pass against the pinned oracles. | The harness of 0093 E-24 |
| H-4 | No setting, alias, script or message can start a program or write outside the store. The window, the web page, replication, system-user delivery, the master secret and account lists in settings do not exist in `engine-b/src/`. | Deletion pull requests; refusal tests for each removed setting (0072 D-7 evidence) |
| H-5 | The engine accepts settings only from Mail, as a rendered revision, and reports the revision in force. It stores no account list and no credential. 0093 E-5 to E-8 and E-16 hold for it. | The 0093 service tests with the native part selected |
| H-6 | After SIGKILL at any point, every message acknowledged with 250 is delivered to each recipient exactly once, counted by delivery identifier. After a simulated power loss the same holds for every message whose 250 was sent. Acceptance stops with a temporary error before memory or disk is exhausted. | The kill test with zero duplicates over at least 100,000 recipient deliveries; a fault-injection test that drops unsynced writes; a flood test under a memory limit |
| H-7 | Every listener has a total connection limit, a per-client limit, a line limit that is enforced on every line, and a bound on memory per connection. | Transcript tests that exceed each limit by one (0093 E-21) |
| H-8 | A member cannot cause a signature for a domain or address they do not own, in the envelope or in the `From` header. | Negative transcripts for each case, with two organizations (0093 E-10, E-15) |
| H-9 | No module leaves quarantine without a full review, its transcripts, and the two-organization tests its PRD requires. | Review record on each promotion pull request |
| H-10 | Third-party lookups, outgoing reports and web hooks are off unless approved (0093 decision 12). | Default-settings test with a resolver that records every query |

### H-3: state

Implemented, not closed.

This is an oracle-only fixture increment. It does not complete H-3.

- **What exists.** [tests/engine/transcripts](../../tests/engine/transcripts/README.md): 14 cases, an adapter for the pinned Postfix and Dovecot oracles on an isolated network, the recorded expectations, a comparison with the three verdicts of 0093 E-24 and its self-test, and an adapter interface. `bash tests/transcripts.sh` runs it, and the CI job `transcripts` runs all of it on AMD64. No Mailhold source, and no adapter that needs any.
- **What passes.** The 14 cases against the oracle, compared with the expectations recorded from the oracle. That shows the cases are stable on the oracle. It compares no second target.
- **Oracle observation and product acceptance are separate.** The two access cases measure, on a monotonic clock from the invocation of the adapter's `disable` or `revoke`, the time to the first refused new sign-in and to the closure of three sessions that were open before: one in IDLE, one fetching, one appending. The sign-in attempts and the watching start at the invocation and run while the verb runs, every 100 ms, until 8 seconds after its return. Against the oracle the times are printed as oracle observations and cannot fail. The acceptance check `ACCEPTANCE E-16` applies the 5 second bound of 0093 E-16 to the same times. A self-test plants a closure after 5.5 seconds: it fails the acceptance check and passes as an oracle observation. The check has run against no engine, because none exists here.
- **The window starts at the invocation.** The adapter cannot expose the instant at which the change is durably committed, so the window is counted conservatively from the moment the verb is invoked. A verb that stalls longer than the bound and then denies quickly fails. Times from the verb's return are information only. The transcripts' README says how a commit instant would be used if a target exposes one.
- **Only the oracle is exempt, by identity.** Every other target is bound. The comparison code decides it from the target's name (`oracle`, a fixed list) together with the bytes of the adapter file the runner started, which must equal the suite's own oracle adapter. The adapter's `TARGET_BOUND_E16` must agree and decides nothing: a target that is not the oracle and declares `false`, and another adapter under the oracle's name, are errors that stop the run. For a bound target, missing times fail the case.
- **H-6 is not touched.** The kill case prints the oracle's duplicate count as information. The zero-duplicate target of H-6 is a separate acceptance objective and has no test yet.
- **Why it is not closed.** The harness of E-24 needs a second target and a self-test with one. The oracle's configuration is a fixture, not the configuration Mail renders for Engine A; the expectations are recorded again when that exists. The Rspamd oracle is not used, so no case covers a filter verdict.
- **Left out.** The three checks of Mailhold's web page, the flood without pacing (H-6), and the comparison of Mailhold's files on disk. The kill case runs two cycles of three kills, where the audit ran four.
- **Order.** The import plan lands this with 0093 step 9. It was written before steps 4 to 8. It is test code against the oracles only, and it does not lift gate 1 for anything else.

## Order

1. This PRD, and the platform index entry.
2. H-1, with the licence points.
3. 0093 order steps 4 to 9 as they stand. H-3 lands with step 9.
4. H-2, after platform 0052 R-7 (gate 1).
5. H-4, H-5, then the transport promotions with H-6, H-7, H-8 and H-10.
6. Filter, then store, each under its own PRDs.

## Open for the owner

1. Whether a quarantined import that is in no build and no release may land before platform 0052 R-7. As recorded today (0093 decision 17), it may not.
2. D-2 and the Maildir store: rebuild the store, or change D-2.
3. Whether the directory and the crates keep the name Mailhold.
4. Whether replication is dropped for good or kept as input to 0091.

## Out of scope

- Importing any Mailhold source. This PRD records the decision and the plan only.
- Any change to Engine A, to the engine interface of 0093, or to the external-provider client.
- Any statement that a part of 0072 to 0092 is done.
- Publishing Mailhold, its container image or its Compose file.

## Changes this needs elsewhere

- **Platform repository, PRD index.** Add 0094 next to 0093: "Engine B starts from Mailhold: the decision, the audit, and the import plan. Changes no gate." Numbers are shared, and this number was the next free one in the index on 2026-12-25.
- **This repository, [prds/README.md](../README.md).** The entry under "Hosting engines" is added with this PRD.
- **0072 to 0092.** No text change. This PRD's section "How 0072 to 0092 change" applies to all of them.
