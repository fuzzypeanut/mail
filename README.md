# Mail

Mail is a native FuzzyPeanut email client for existing IMAP and SMTP providers. It owns its Rust API and workers, PostgreSQL schema, Svelte workspace and signed package. It does not run a mail server. [PRD](prds/Done/0011-mail-proposal.md) · [Verification](VERIFICATION.md) · [API contract](mail.openapi.json)

This is a native application of [FuzzyPeanut](https://github.com/fuzzypeanut/fuzzypeanut). It was split from `components/mail` of the platform repository with its history (PRD 0052, step 4) and follows the layout of the [plugin template](https://github.com/fuzzypeanut/plugin-template-rust) (application option), keeping its existing source layout. During the transition the platform repository still builds and installs its own copy, so a change to Mail lands in both repositories in the same form. The platform switches to this repository's signed releases once those exist (PRD 0052 R-5 to R-7).

## What it does

- Guided account setup with provider presets from the operator's approved list, connection tests that name the failing step, and optional manual servers when the operator allows public hosts.
- Incremental IMAP synchronization keyed by UIDVALIDITY and UID, CONDSTORE flag deltas when available, deletion tracking, newest-first initial download, background body caching for search, and on-demand fetch of large messages.
- Three-pane workspace with unified and per-account views, conversations, cursor-paginated virtualized lists, full-text search with sender, recipient, date, attachment, account and label filters, bulk actions, keyboard shortcuts, and responsive narrow-screen navigation in light and dark themes.
- Sanitized HTML reading in an isolated shadow root, remote images blocked until the reader chooses "Show images" and then fetched by the Mail service (public addresses, ports 80 and 443, four re-validated redirects, 5 MB, raster types only), inline images, attachments, plain-text view, unsubscribe links and meeting invitation replies. A message whose headers are too large to be read safely can be downloaded, moved and deleted, but is not shown, and an enclosed message that is itself encoded is a file to download.
- Rich-text composition with To, Cc and Bcc, chunked attachments, autosaved drafts with revision conflicts, reply, reply-all and forward, signatures with account defaults, templates, undo send, scheduled sending and an outbox with explicit recovery.
- Folder management, archive, trash, junk, permanent delete, IMAP keyword labels, snooze, and standard folders created on first use.
- Ordered mail rules applied on the server to new Inbox mail, local retention of downloaded content, and opt-in new-mail notifications.
- Files interoperability when the optional capabilities are bound ([Files contract](files-resources.openapi.json), [Office contract](office-resources.openapi.json)): **Attach from Files** copies stored files, or exported copies of Documents, Spreadsheets and Presentations resources, into a draft; **Save to Files** stores a received attachment in a Files folder the member can edit. Bytes move through the member's browser in bounded chunks, each provider re-checks access on every chunk, failures leave nothing partial, and recipients never gain access to the originals.
- Shared mailboxes: organization-wide read or full access, individual grants by canonical account ID, organization group grants checked per request through the scoped Authorization group-membership contract, and optional single-use invitation codes.

## Build and verify

You need Docker (with Compose), bash, git and tar. Everything else runs in pinned containers.

```bash
docker build -t fp-mail:dev .                        # backend: static musl binary in a scratch image
docker build -t fp-mail-web:dev -f Web.Dockerfile .  # frontend: /dist/main.js in a scratch image
bash tests/compat.sh                     # unit, manifest, service, browser and performance suites against the pinned platform
bash tests/compat.sh pinned service      # or one suite: service (unit, manifest, service with group phases),
bash tests/compat.sh pinned browser      #   browser (Chromium through the mount-host fixture)
bash tests/compat.sh pinned hosted       #   hosted (the service suite against hosted mailboxes on Engine A, PRD 0093; not part of the whole)
bash tests/compat.sh pinned performance  #   or performance (10,200-message Dovecot workload and interoperability)
bash tests/compat.sh latest              # the same against the latest platform
bash tests/installed.sh                  # PRD 0067: Mail installed by the pinned platform's own installer, through its Gateways and Shells
bash tests/purge.sh                      # the purge of one organization's data (maintenance/README.md) against every migration
bash tests/transcripts.sh                # PRD 0094: the Mailhold audit's cases against the pinned Postfix and Dovecot oracles
bash tools/licenses.sh                   # license policy; regenerates THIRD_PARTY_LICENSES.md
```

The suites use disposable PostgreSQL, the real Authorization service, synthetic Ed25519 proofs, GreenMail 2.1.8 over TLS with a disposable CA (test-only), and a test relay that cuts one SMTP session after DATA to produce a genuinely ambiguous outcome. All identities, credentials and messages are synthetic.

The Rust SDK (`Cargo.toml`) and the design system (`Web.Dockerfile`) come from the platform repository at the exact commit pinned in [compat/suite.json](compat/suite.json), until they are published at the beta (PRD 0052 D-3). `tests/compat.sh` fails if the three pins differ. Pull requests get the fast checks: both images built on AMD64 with an image-contents check, the license policy, DCO and public history. Approved pull requests then go through GitHub's merge queue, which combines them with those queued before them and runs everything on AMD64: both builds, the service, browser and performance suites against the pinned platform, and the release dry run and installs. Only a combination that passes reaches `main`, which runs the same again. The suites also run weekly against the latest platform. Each workflow's `*-required` job is the check the queue requires. [ARM64 builds and architecture-specific CI are paused until stable 1.0](https://github.com/fuzzypeanut/fuzzypeanut/issues/246); until then every check runs on Linux AMD64 only, and the native ARM64 runners return after 1.0. Every compatibility bug becomes a regression test under `tests/compat/` here and in each other repository involved.

`tests/signed/` still runs from the platform repository's `components/mail` until Mail installs from its own releases (PRD 0052 R-6): the signed Compose and Restricted K3s qualification (`qualify.sh`), the persistent owner-dev check (`owner-dev.mjs`), and the Files and Office interoperability qualification (`files-interop.sh`), which installs signed Files, Documents, Spreadsheets and Presentations next to Mail.

## Releasing

A release is a signed package plus a signed **source**: a static tree (`index.json` and `blobs/sha256/`) that installations add in the Administrative Shell to install and upgrade Mail ([sources v1](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/contracts/sources/v1.md)). The workload image is one OCI index with SBOM and provenance attestations for each platform, and each platform's license notices and Trivy report attached as referrers (PRD 0040). The manifest comes from `package.py`, the packager the platform's installer also runs. All steps are in `tools/release.sh`.

**ARM64 is paused until stable 1.0** ([owner decision of 2026-12-24](https://github.com/fuzzypeanut/fuzzypeanut/issues/246)). Pre-1.0 qualification covers Linux AMD64 only, and only AMD64 artifacts are built, signed and advertised: the image index, its referrers, the source index and the offline copy name `linux/amd64` alone, and nothing stands in for an ARM64 artifact. Every check stays for what is shipped: SBOM and provenance attestations, the Trivy scan, the package signature, the signed source index and the installation through the platform's Registry admission. The tools still require both architectures by default: a missing ARM64 output fails. The Release workflow narrows the scope explicitly with `FP_RELEASE_ARCHITECTURES=amd64`; any other value fails. With it each step requires exactly the AMD64 set, so an extra ARM64 output is refused, not dropped, and only a pre-1.0 development version (`0.Y.Z-dev.N`) is accepted. The dry run's `1.0.0-dryrun.N` is a rehearsal version: `tools/release.sh` stages it only inside the dry run, to its loopback registry. `bash tests/release.sh` tests these rules. ARM64 results recorded in this repository describe earlier runs, not current qualification. After stable 1.0, restore the `ubuntu-24.04-arm` entries in the CI, Compatibility and Release workflows and in `tools/protect-main.sh`, remove the override, and repeat qualification on both platforms before advertising ARM64 support.

In the merge queue and on `main`, the Release workflow builds the image natively on AMD64 (on both architectures before the pause), scans it with Trivy (any HIGH or CRITICAL finding fails, except the owner-approved, expiring entries in `tools/trivy-exceptions.txt`; the log lists every suppressed finding; the binary is built with `cargo auditable`, which embeds its dependency list so Trivy checks the Rust crates, and the step fails if Trivy sees none), then signs two releases with test-only keys made in the job and pushes them to a throwaway local registry. It verifies the package signature and the source index, which carries the first release forward, and checks that a version cannot be reused and that a serial cannot go back. Then `tests/install.sh` installs the platform pinned in `compat/suite.json` with its own installer on AMD64. In the Administrative Shell it adds the dry-run source and trusts its publisher key, then disables and uninstalls the platform's own Mail build with its data retained and installs Mail from the release. The platform refuses to change the release of a running stateful application in place. Mail's API must answer through the Gateway and reach the data kept before, and its signed module must mount. The dry-run versions are `1.0.0-dryrun.N`.

**This repository publishes nothing.** The platform repository builds Mail from the commit pinned in its [compat/suite.json](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/compat/suite.json), signs it and publishes it with the rest of the suite (platform [PRD 0095](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0095-stable-releases.md#one-release-path), R-1). A tag here starts no release, and this repository needs no release keys, secrets or Pages site.

**No hosting engine is released** (PRD 0093 E-26 and E-34). `release.sh stage` runs the hosting engine gate before it handles a key, and twice more: on the assembled image before it is copied anywhere (every layer unpacked, the manifests, configurations and attestations except the GitHub event in the build record, and the notices and reports attached to it), and at the end on what it wrote: the package files, the module, the source index and the operator's values. It finds names in files; it does not look inside an archive within a layer or at encoded text, and a layer it cannot unpack fails the release. While the engine image lock holds a test-built entry, or the Engine A licence review is not recorded and approved by the owner, the release fails if a release file, an installation document or any of that output names an image of a hosting engine, the engine's deployment definitions or the build stage of its agent. Mail is then released without an engine, which is the only release there is so far. `bash tools/release.sh engine-gate` runs the check alone, `tools/engine/images.py` holds the list of files and the rules, and `bash tests/release.sh` and `bash tests/engine.sh` test the refusals. The gate opens only when every entry of the lock is published and the lock cites an approval that the review record holds in the same words; nobody but the owner writes that approval.

## Operator inputs

The manifest names two operator-provisioned inputs, `secretRefs: [mail-credential-key]` and `egressProfiles: [mail-destinations]`. The deployment controller delivers them read-only once the operator approves them for the organization ([controller procedure](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/components/deployment-controller/README.md#application-secrets-and-egress-profiles)). Mail does not start without both:

- `/run/fp/application/secrets/mail-credential-key` — 32 random bytes. Mailbox passwords are sealed with AES-256-GCM bound to organization, actor and account. Losing or rotating the key requires members to re-enter passwords.
- `/run/fp/application/egress/mail-destinations.json` — approved providers and policy:

```json
{"allowPublicHosts": false, "providers": [
  {"id": "household", "name": "Household mail", "domains": ["example.org"],
   "imap": {"host": "imap.example.org", "port": 993, "security": "tls"},
   "smtp": {"host": "smtp.example.org", "port": 465, "security": "tls"},
   "sentCopy": "append"}
]}
```

`allowPrivate` and an inline PEM `ca` are only for operator-approved private servers. With `allowPublicHosts`, members may enter other servers; every DNS answer must be public and the validated address is pinned for the connection. The network layer enforces the same profile: Compose attaches only the operator's network for `mail-destinations`, and Kubernetes admits only the operator's `fp-egress-profile-mail-destinations` policy.

## Security model

- Every request rechecks the Gateway's delegated proof with the Authorization service. Queries are always scoped to the actor's own accounts in the current organization; other actors see not-found.
- Synchronization, snooze, delivery and the Sent copy run without a request of the member's. Mail therefore asks Authorization with its own workload key whether the member may still use Mail ([PRD 0098](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0098-background-access.md)): before it takes up work, while it waits for a mail server, after the mail server has accepted SMTP `DATA` and before the first byte of the body, and directly before an IMAP change and each change to the cache. Work ends within 5 seconds of a withdrawal, a disabled account included, with any number of replicas. For a shared mailbox both the sender and the owner must be allowed. A message whose body has begun is not recalled.
- Nothing is lost while access is withdrawn or Authorization does not answer: mailboxes stay and messages wait. A message whose sender or mailbox owner has had no access for more than 24 hours since it was due fails with `ACCESS_PAUSED` instead of leaving late: its draft is open again, and the member sends it with **Try again** or deletes it. Work resumes about a minute after access returns. As an extra limit it also needs a request by the member in the last 30 days.
- `GET /health` reports `background.pausedMembers`, `deniedSince`, `unansweredChecks` and `lastCheckStatus`, and Mail logs the same, without naming anyone. The two figures about members are counted every 30 seconds and are null until the first count; the request itself counts nothing. The member sees a paused mailbox in the account list.
- One member, or one mail server, can't take what the others need. Four mailboxes are synchronized at a time: at most two of one member, three on one mail server and three that a member asked for. A synchronization ends after some minutes, and the next one goes on where it stopped, behind the other mailboxes that are due. What a mail server may send in one answer is limited. The searches for the Sent copies of delivered messages share four places of their own in the same way.
- Each member has at most 1,000 drafts with up to 100 attachments each, 2,000 messages whose content is kept for sending, and 4 GiB for both together. Of downloaded mail the newest 5 GiB stay; older messages are read from the mail server when they are opened. Records of sent and cancelled messages, and the content of failed ones, go 90 days after their last change. Messages that applications send from an address of the organization have limits of their own: 500 messages and 1 GiB for each application, 2,000 and 4 GiB for all of them; an administrator sees each application's use and can remove its failed messages. Nothing of this removes mail from the mail server. The number of listed messages and the audit records have no limit yet.
- A statement of Mail's service ends after 30 seconds, and after 10 when it waits for a lock (300 and 60 for the workers' longer work), so that a request that was given up does not keep its database connection.
- TLS 1.2+ with certificate and hostname verification, implicit TLS or STARTTLS without plaintext fallback, plaintext buffered after STARTTLS discarded.
- HTML is sanitized with ammonia; styles move to inert attributes applied through CSSOM; images draw onto canvas; the Shell CSP forbids script regardless.
- Headers with control characters and invalid addresses are refused. Bcc appears only in the envelope and the Sent copy.
- Submissions are keyed by the draft's Message-ID. `phase=data` is committed before the body is transmitted; a lost connection after that point is reported as unknown and is only resent after explicit confirmation. Sent copies are confirmed by Message-ID; server evidence resolves an unknown outcome as sent.
- Audit records identifiers and outcomes only. The runtime role cannot alter audit records or reach other databases.
- Message content is never sent to AI providers.

## Limitations

- Drafts are stored in Mail, not in the server Drafts folder.
- Snooze is Mail state; the message stays in its server folder.
- Google and Microsoft OAuth sign-in await provider registrations; app passwords work today.
- Mail provides `org.fuzzypeanut.mail.scheduling` 1.0.0 ([contract](prds/Done/mail-calendar-delivery.md)) for a Calendar in the same organization: sender identities, idempotent iTIP REQUEST/CANCEL/REPLY delivery through the existing pipeline, delivery status, deliberate resubmission and unverified email RSVP claims. Files integration and incoming invitation import into Calendar are not implemented.
- Applications have no member directory: owners share with a canonical account ID or a group ID, and invitation-code delegates are labelled by the name they enter.
- Group grants allow reading and organizing. Sending as the mailbox needs ownership, organization-wide full sharing or an individual full grant, because delivery runs later without a live membership check. Group sharing is unavailable until the Authorization group-membership contract is deployed and the operator admits the group for Mail.
