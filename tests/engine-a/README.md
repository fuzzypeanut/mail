# Engine A test harness (PRD 0093, order step 8, pieces 8d and 8c)

Test code only. It starts the three Engine A workloads from the generated Compose definition, next to a synthetic
peer mail server and a test resolver, on one internal Docker network, runs sixteen smoke cases and takes everything
down again. (A further case, `without-the-resolver-mail-is-deferred`, and the runner's lines that stop and start the
test resolver for it were written on 2026-12-26 and have not been run.) The workloads run the revision that Mail's renderer returns for a settings fixture, and then (piece 8c)
the revisions that Mail's own Engine A adapter renders and the agents stage. `bash tests/engine-a.sh` is the runner. Linux AMD64 only.

**What it is not.** It is not the first-slice transcript suite (E-9 to E-23): the smoke cases show that the harness
and the rendered configuration work together at protocol level. Since piece 8c each workload's first process is the
Engine A agent, and Mail's adapter is run against it as live cases of Mail's unit-test binary; there is still no Mail
service, no route and no lease in it, and nothing here approves, publishes or exposes anything.

## What a run starts

Everything is named `mail-engine-a-test-<random>…` and removed at the end. The network is
`docker network create --internal` on 192.0.2.0/24 (a documentation range); no container publishes a port.

| Container | What it is |
|---|---|
| `…-postfix-1`, `…-dovecot-1`, `…-rspamd-1` | The workloads, from the Compose file that `tools/engine/definitions.py generate --image-record` writes for this run. Unchanged images, by digest. |
| `…-registry` | A registry inside the test network, pinned by digest, storage in memory. Only the Postfix image built by this run is pushed to it. |
| `…-dns` | [dns.py](dns.py) at 192.0.2.53: answers only for the hosted domains, `peer.test`, `forged.test` and the empty zones of the fixture's blocked senders, refuses every other name, has no upstream, logs every query. |
| `…-peer` | [peer.py](peer.py) at 192.0.2.25 (`peer.test`): receives mail for `peer.test` with STARTTLS and verifies DKIM against the test resolver ([dkim.py](dkim.py)); sends mail in on request, signed with its own DKIM key when it is in its own name. |
| `…-client` | [smoke.py](smoke.py), for the length of the cases. |
| `…-k3s` | Only with `--helm`: a K3s node on the same network ([helm.sh](helm.sh)), with the engine's three pods and, in a namespace of their own, a test-only peer, a client and at the end a pod for Mail's own code. |

Order of `harness.sh up`, each step failing the run:

0. `tests/engine-a.sh` builds the Dockerfile stage `engine-a-rendered`, whose test entry point writes what the
   renderer returns for `tests/engine/render-fixtures/two-organizations/settings.json`, copies the tree out and
   compares it byte for byte with the checked-in expected tree. The renderer itself writes no file.
1. The revision is read ([tool.py](tool.py) `plan`). Refused: key material in the revision, a key read from
   anywhere but the workload's own operator secret (`/secrets/tls`, `/secrets/dkim`), a name outside `.test`, a
   listener at or below port 1023.
2. The Postfix image is built from the pinned inputs of the lock, pushed from inside the test network to the registry
   there ([push.py](push.py)) and recorded with `images.py record`. The digest the registry reports must be the one
   Docker built.
3. **Admission and hardening, before anything of the engine exists:** `images.py admit` and
   `definitions.py hardening` on what `docker compose config` prints, and a comparison that the definition which is
   started differs from the checked one in the project name only. They run again before every start, also after
   `kill` and `restart`.
4. The three revision volumes are filled (the revision under `/revision/revisions/<hash>`, `current` pointing at
   it, with the modes the renderer states) and each workload's operator secret gets its run-time test keys. No key
   goes into a revision volume. The free space of the queue volume is measured against the profile. Then the
   workloads start.
5. **The digests of the running workloads are read from the runtime** and compared with the lock and the image record.

The image reaches Compose without a published registry port because Docker's containerd image store keeps the
built image under the same digest the registry gives it. The harness refuses to run on the classic image store, where
that does not hold.

## Checks of a run

`bash tests/engine-a.sh` (about three minutes once the test stage is built; `--measure` adds about three; the K3s
leg of `--helm` took 2 min 37 s to 2 min 50 s on the hosted runner before piece 8c-17, whose cases are estimated at 6
to 8 minutes more; [helm-mail.sh](helm-mail.sh) took a little over 6 minutes on the development machine):

- Self-tests of the resolver, the DKIM verifier and signer, the revision reader and the reader of the filter's log
  ([test_harness.py](test_harness.py)).
- **Refusals before start**, each leaving no workload and no volume: an image with another digest, by tag, from
  another repository, a published port, an added capability, a host path, an operator secret mounted for writing,
  and a revision that reads a key from inside the revision, holds key material or reads another workload's secret.
- **Smoke cases** ([smoke.py](smoke.py)): the peer delivers to a mailbox in each organization and the message is read
  over IMAP with TLS, by its recipient only; one session with a recipient in each organization; a signed-in member
  submits a reply and the peer receives it with a DKIM signature it verifies; an outsider cannot relay, sign in
  without TLS, or send as another member; nothing leaves the network; unsigned mail in the name of a domain that
  publishes a reject policy is filed in Junk with `$fp_spam`; mail the peer signs reaches the inbox unmarked; each
  blocked sender of the fixture is filed once by each recipient's own lists, with the keyword of every level that
  blocks it; a spam header the sender wrote itself decides nothing, whether it says yes on signed mail or no on
  forged mail; mail in the name of a domain for which the test resolver fails every query is filed in Junk.
- **The filter's verdicts** (`harness.sh verdict`): the filter's own log must give SPF fail and the DMARC reject
  policy for the forged message, SPF, DKIM and DMARC passes with a sum of 0 for the signed one, and the failed SPF
  and DMARC lookups for the message of `unreachable.test`, which the resolver's query log shows as server failures.
- **The open-relay transcript** ([relay.py](relay.py), E-18; written on 2026-12-26 and **not yet run in the harness**):
  79 attempts to make the engine take mail it must not take, from the smoke client, each answered by the engine and
  each reply recorded (`out/relay.json`, `out/relay-transcript.txt`; the lines of the run say each one). Refused
  means a permanent error at MAIL or RCPT. Then `harness.sh relayed open-relay-victim`: the transport's own log must
  hold the refusals and no line of a delivery agent for a recipient of the transcript, its queue must be empty, and
  the peer must have received nothing. What became of mail for `postmaster` is judged apart from the SMTP reply, by
  [postmaster.sh](postmaster.sh), from the revision: discarded where the postmaster is no mailbox (the default
  fixture), handed to the store once and found once in the mailbox where it is one (the fixture
  `postmaster-mailbox`; run on the scratch stand only). Mail for `postmaster` without a domain, which no server may refuse, is taken
  and must have been discarded by the transport: one line of the discard program for the transcript's message, out
  of the queue, no program that sends, delivers or writes a notice. On the revision as it was rendered before this
  test it failed (mail for the server itself was taken, mail for `postmaster` left for the server's own name); the
  renderer was changed, and PRD 0093, piece 8c-12, says what was run outside the harness before and after.
- **The conformance transcripts** ([tests/engine/conformance](../engine/conformance/conformance.py), E-24): the exchanges
  a native part will be held to, run against Engine A twice; each status must be the recorded one and the repetition
  must give the same. The comparison with a target that differs is the self-test in `bash tests/engine.sh`.
- **Sign-ins that fail** ([signin.py](signin.py), piece 8c-18, E-21 and E-15; written on 2026-12-26 and **not yet run in
  the harness**; Compose leg, about two minutes): from the client's one address, a guesser is slowed by the store,
  more with each guess; the next sign-in from the address waits (the store's protection is in force); it is the
  correct one of a member of the other organization and is taken, not refused; one sign-in that is taken, or 17
  seconds, ends the delay; through the transport a correct sign-in is never refused for good. Every answer and its
  time is in `out/signin.json`.
- **The transport's count of sign-ins** ([budget.py](budget.py), piece 8c-18, E-21 and E-15; written on 2026-12-27 and
  **not yet run in the harness**; Compose leg, about two and a half minutes): from the address the revision names for
  Mail's own client, two more sign-ins than the limit are taken within a minute; from the smoke client's address the
  limit exceeded by one is answered 450, for any account.
- **Reachability from outside** ([reach.sh](reach.sh), [reach.py](reach.py), E-20; written on 2026-12-26 and **not yet
  run in the harness**): before the run, which mail ports already answer at the host's addresses; at the end of the
  cases on Compose, that the default Compose file and the run's definition publish nothing, that no mail
  port at any address of the run answers a container on a network outside the run's, that none answers at any IPv4
  address of the host from that container or from the host's network namespace, and that Docker reports no host port
  bound to a container of the run. On K3s (`--helm`, `--helm-only`), once, with the shipped chart alone: the node's address on the same ports from both, and on
  the whole node port range from the host.
- **The filter taken away** (`harness.sh stop filter`, the case `without-the-filter-mail-is-deferred`,
  `harness.sh start filter`): temporary errors, nothing delivered or sent, and delivery again afterwards.
- The queue is empty afterwards. The hardening profile as the runtime reports it (`harness.sh profile`: user,
  capabilities in force, read-only root, no gain of privilege, seccomp, limits, mounts) equals
  [hardening.json](../../deploy/engine-a/hardening.json).
- SIGKILL of all three workloads, start through the same checks, mail is delivered again.
- **A listener outside** ([beyond.sh](beyond.sh), the case `a-listener-outside-is-not-reached`): a listener of the run on the host, at the
  address of an ordinary network made for it, is reached by a container on that network before and after, and not from the
  test network; on K3s not from the transport's pod nor the client's.
- **Closed ports on K3s** ([probes.sh](probes.sh)): a port counts as closed only when the pod itself reports that it asked and
  was refused or had no answer. A `kubectl exec` that fails or is cut off fails the leg.
- **Isolation** (`harness.sh isolation`): every container is on the internal network only, none publishes a port,
  and the resolver's query log holds only names of the synthetic zones, apart from the run's own probe and, with `--helm`, the names of test-network and pod addresses that the transport's pod asks for; the resolver refuses all of these.
- **The agents' control link** (`harness.sh control`, [control.py](control.py), without Mail's code): each agent
  reports to Mail's test certificate; a certificate of the same authority under another name, one under Mail's name
  from another authority, and a client without one get no answer; a request that is not one of the verbs is refused.
- **Mail's adapter, live** (`harness.sh mail TEST...`; the cases are `src/engine/a/live.rs`, built as the Dockerfile
  stage `engine-a-live` and run in one container on the test network, with the run's binding in
  `state/secrets/binding` and a PostgreSQL of the run):
  1. Mail's hosting layer and adapter add and verify a domain, create a mailbox and issue a credential; mail is
     received and read with that credential.
  2. A revision that a program's own checker refuses is switched nowhere.
  3. Revoking a credential, and disabling a mailbox, end open IMAP sessions and refuse a new sign-in within 5 seconds.
  4. The contract fixtures of `src/engine/fixtures.json`, to their end. The scenarios that are allowed to fail are
     listed in [contract-fails.txt](contract-fails.txt); the run fails when the failures are not exactly those.
  5. Revisions are switched during a burst of deliveries; every acknowledged message is in the mailbox once.
  6. The store's part changes under load, in five bursts: files the store reads at each use (no copy and no reload
     of the store are required); the limit on a member's sessions in its own configuration file (no copy is
     required: the agent ends the store's process that hands the settings to each new process and tells no running
     process to stop, PRD 0093, piece 8c-23; afterwards the limit is seen to hold, with 2, 1 and 3 sessions allowed);
     the delay after a failed sign-in in the same file, which the store must be made to read; the limit again with
     the store's workload killed twice; and mailboxes taken away again (no copy and no reload are required: the
     agent ends the store's process that answers sign-ins and lookups, PRD 0093, piece 8c-10). No acknowledged
     message may be missing. The copies of the third and fourth burst are counted and reported, not refused
     (PRD 0093, pieces 8c-5 and 8c-23).
  From the first of these on, the revision in force is one that Mail rendered; the fixture's revision is gone.
- **What the agents staged** (`harness.sh staged`): every revision in the three revision volumes is read by the
  allow-list reader (E-4).
- SIGKILL of all three workloads again: each agent starts its program with the revision Mail put in force.
- `--measure` ([measure.sh](measure.sh)): Postfix with each of its five capabilities removed in turn, on the used
  queue volume and on a new one.
- `--helm` ([helm.sh](helm.sh)): the chart on K3s, closed as shipped, and the same smoke cases with test-only openings beside it (all sixteen, among them the resolver taken away); then the hardening profile against the pods, and revisions over the control link with each agent stopped and killed in turn; then live cases of Mail's own code in a pod ([helm-mail.sh](helm-mail.sh)). See below.
- `--helm-only`: the K3s leg without the cases on Compose. The revision is rendered and compared, the harness is
  started with its admission and hardening checks, then [helm.sh](helm.sh) runs, then the isolation check. The
  self-tests, the refusals before start, the smoke cases on Compose, the lease cases, the agents' control link on
  Compose and Mail's other live cases are left out: they are the run without this option. CI runs the two beside each
  other, as the jobs `engine` (`bash tests/engine-a.sh`) and `engine-k3s` (`bash tests/engine-a.sh --helm-only`);
  together they run what `--helm` runs in one.

## A second installation: a domain moves

`bash tests/engine-a.sh --moves-only` runs [moves.sh](moves.sh) (E-25, E-30 to E-33, and E-24 between two installations of
Engine A); in CI it is the job `engine-moves`. The second installation is another run of `harness.sh up` with an ID and a
state directory of its own and `ENGINE_A_NETWORK=198.51.100`: another internal network (198.51.100.0/24, also reserved
for documentation), other volumes, names, keys, resolver, registry and peer. Its first revision is the first
installation's with the addresses replaced (`revise.py make BASE OUT second`). The two networks do not reach each
other. `harness.sh move TEST...` runs a live case of [live/moves.rs](../../src/engine/a/live/moves.rs) in one container that is on both, as
Mail would be, with a binding of each that names the workloads by their containers.

- `conformance`: the transcripts of [tests/engine/conformance](../engine/conformance/conformance.py) against both installations.
- `move`: a steady sender and a member at work, Mail killed at every point of every step, the target's store and
  transport killed, and the way back.
- `planted`: one difference in the target's store for each compared item, made between the last copy and the comparison.
- `queue`: recipients that wait at the hold, two whose answer was lost, and one queue identifier for two deliveries.
  The peer keeps a message for a `silent-` recipient and closes the connection in the place of its answer, once for
  each subject; it puts off `carry-` and `again-` recipients until the runner lets them in.

`ENGINE_A_MOVES="move"` chooses cases.

## Helm

`tests/signed/k3s.sh` already runs a local K3s, so there is a Helm leg, with the same K3s image: [helm.sh](helm.sh). The
node is a privileged container, as in that suite, on the internal test network only. It gets Postfix from the registry
in that network and the two published images, checked by digest, from the Docker engine. **Mail flows on K3s, and the
same smoke cases run there as on Compose**, from the same `smoke.py` and `peer.py`.

**What the chart does** (deploy/engine-a, generated; PRD 0093, order step 8, "Mail on Kubernetes"). The workloads are
called `postfix`, `dovecot` and `rspamd`, as on Compose, and a revision connects to those names. The store and the
filter each have a fixed cluster-internal address, which the leg gives as chart values, and the transport's pod has a
host alias for each. Nothing is looked up, and the chart's policies allow only the three links of the hardening
profile: transport to store on 2424 and 12345, transport to filter on 11332. Every pod is given the one resolver the
revision names and no way to reach it.

Order of the leg, each step failing the run:

1. The revision connects to exactly the names and ports of the profile's links (`tool.py links`; also in `harness.sh up`).
2. Admission and the hardening check on what `helm template` prints. Then the node, the claims, the three Secrets
   with the run's test keys, and the install.
3. Runtime digests against the lock and the image record; user, capabilities, no gain of privilege and seccomp of
   each program; the listeners; each pod's `resolv.conf` is the one resolver; the transport's host table gives the two
   fixed addresses.
4. **The shipped chart alone is closed.** No Service of another type than ClusterIP, exactly the three internal ports,
   no Ingress, host port or host network, no published port on the node, and exactly the chart's four policies in the
   cluster. The transport reaches the store and the filter by name on the three ports. Refused: every other connection
   among the workloads, every connection from the test-only pods into the engine by pod and by cluster address, every
   connection from a workload to those pods, to the test network, to the node and to the cluster's API address, and
   every name lookup.
5. **The test-only openings**, which are no part of the chart: [k3s-test-pods.yaml](k3s-test-pods.yaml) is a namespace
   with a second synthetic peer and the smoke client, and [k3s-test-policy.yaml](k3s-test-policy.yaml) lets the peer's
   pod in on the SMTP port, the client's pod in on the SMTP, submission and IMAP ports, the transport out to the peer's
   pod on 25, and the transport and the filter out to the test resolver on UDP 53. What they do not open is shown still
   refused.
6. The smoke cases, the filter's verdicts from its log, an empty queue, and the filter taken away by scaling its
   StatefulSet to no pod, with admission and the hardening check again before it comes back.
7. **The hardening profile against the pods** (`tool.py profile-k3s`, E-23): each pod as the cluster admitted it
   (user, groups, seccomp profile, no host namespace, no service account token, the container's security settings,
   limits, volumes and mounts) and as the node runs it (the first process's user, capabilities and seccomp filter, the
   user of every process of the container, the root file system read-only in the pod's own mount table and refusing a
   write, each mount writable or not as recorded). What departs from the platform profile must be the two listed
   exceptions of Postfix and nothing else. Not compared: the profile's limit on the number of processes, which no
   setting of a pod carries, and the size, mode and owner of a memory file system as the runtime mounts it.
8. **The resolver taken away** (`without-the-resolver-mail-is-deferred`, as on Compose), and **all three pods killed
   at once** (deleted without a grace period; the new pods start through the same checks, and mail is delivered).
9. The agents' control link ([control.py](control.py)) and the lease with nobody renewing.
10. **Revisions over the control link** ([revise.py](revise.py), E-7 and E-29 at the level of the control link). Mail's
    adapter has no part in this step, so `revise.py` says what the adapter says, from the client's pod with Mail's test
    certificate. A revision that the store's checker refuses is staged and switched nowhere, and every agent reports
    what it reported before. Then six changes of revision: each agent in turn is stopped where it stands (SIGSTOP from
    the node) while the other two switch, and its program is gone within 5 seconds of the moment the change began; and
    each agent in turn is killed (SIGKILL from the node) after the stage and after the other two switched, comes back
    with the revision before, whole, runs nothing, and refuses a renewal that names the new revision. Each time the
    revision is pushed again and all three programs run it. Where Mail would stop renewing, the keeper is stopped: the
    keeper by itself renews whatever each agent has in force, which Mail never does. The revisions are the run's
    rendered one and copies of it with one comment line more in each program's configuration, or with the one line
    the store's checker refuses: they are no revisions of Mail's renderer.
11. The open-relay transcript, and the count of the smoke cases.
12. **Mail's own code** ([helm-mail.sh](helm-mail.sh); E-7, E-8, E-22), last, because it replaces the fixture's
    revision and accounts. See below.

**Mail's own code on K3s.** A pod of the test-only namespace holds the test binary of the live cases
(src/engine/a/live.rs, the binary that runs on Compose) and the Mail binary. It has Mail's test certificate and binding. The
PostgreSQL is a container of the run on the test network. [k3s-test-mail.yaml](k3s-test-mail.yaml) is the pod and all
that opens the engine to it, test-only like the others: three policies `test-only-mail-*` for that pod alone (port 2610 of the three agents,
the SMTP and submission ports of the transport, the IMAP port of the store), and three cluster-internal Services
`test-only-*` with fixed addresses, so that Mail finds a pod that was replaced by the name its binding gives. The
chart still opens no route from Mail to the engine; that stays the operator's and an owner question. The cases:

- a revision that each program's checker refuses in turn, through Mail's adapter (E-7);
- each agent killed after a stage, after the first program switched and after all switched, and killed while it stages
  a revision (the node looks into the volume of the claim and kills when the unfinished directory of the revision
  is there; on Compose a helper beside the workload does the same); and the filter's agent stopped where it stands for longer than a lease, during a switch (E-7, E-29);
- each first-slice setting probed every 200 ms, undisturbed rollout (E-8);
- the backup and the restore with a queue that starts held (E-22). Here the held queue is listed and released by the
  Mail binary itself, `fp-mail engine-restored` and `fp-mail engine-release`, run beside the case.

What a case asks of the harness is done with the means of a cluster. *Kill*: SIGKILL from the node to the agent, the
container's first process, and then the pod is deleted, so that the StatefulSet makes a new one with the same claims (after a few
kills in the same pod the kubelet waits minutes before it starts the container again; that way back is shown in
step 10). *Cut off*: the node's end of the pod's network link is taken down. *Hang*: SIGSTOP from the node. *Backup* and *restore*: the
StatefulSets are scaled to no pod while the volumes of the claims are read or replaced.

**Why the peer and the client are pods here.** Nothing outside a cluster reaches a pod unless a port is published, and
the harness publishes none; a route through the node was tried and carried nothing on Docker's internal network. So on K3s a
second peer and the client run in the cluster, with the harness's own pinned Python image, which is copied to the node
under a name of the run. The test resolver stays the run's one container at 192.0.2.53: pods reach it through the node.
For the length of the leg it names the transport's pod and the peer's pod, and the Compose records are put back at the end.

**The node is asked before it is used, and says why it failed.** After the node reports Ready the leg asks its
containerd and its API server themselves, and only then sends the images. An import is tried once: if it fails, the
leg says whether the node's container had stopped or the runtime refused the image. Before the node starts the leg
prints the host's available memory and free disk, and after any failure of the leg it prints the state of the node's
container (exit code, whether the kernel ended it for memory), the host's memory and disk again, the kernel's lines
about memory, and the last 200 lines of the node's own log, before the node is removed.

**Probes do not depend on timing.** A probe that must succeed is repeated until it does and one that must be refused
until it is, each for a bounded time; a single attempt is cut off from outside the pod. The store's image has only a
shell and `openssl`, whose client reports the TCP connection before any handshake.

**The agent on K3s.** The pods start through the chart's init container, and each agent starts its program from the
restored revision. Port 2610 is refused from everywhere with the shipped chart; a fourth test-only policy opens it
to the client's pod alone, in the place of Mail, and [control.py](control.py) runs there.

**Not on K3s:** the other live cases (a revocation, a rollout that Mail cuts short and the probe of a setting during
one, the contract fixtures, the burst cases), slow renewals, `--measure`, more than one node, IPv6.

## The provider of Mail's service suite

`bash tests/compat.sh pinned hosted` runs `tests/run.sh` and `tests/mail.py` with this harness in place of GreenMail
(PRD 0093, E-11). [provider.py](provider.py) is the host `mail` of the suite: it is on the suite's network and on the
harness's, there with the address the revision names for Mail's own client. IMAP is passed through to the store byte for
byte, so Mail's TLS session is with Dovecot (`ENGINE_A_TLS` gives the engine a certificate of the suite's authority). For
SMTP it ends the TLS session and opens one to the submission listener with STARTTLS. Adding or removing a login is a
revision: Mail's renderer writes it, the agents check, stage and switch it. The keeper renews the leases.

- No Mail in the suite has Engine A selected, and the accounts are made with an address and a secret, as for any other
  provider, not through `POST /accounts/hosted`: the hosted mailboxes are used from outside. The product's path is in the live cases.
- [greenmail-only.txt](greenmail-only.txt) lists the cases that are left out, with reasons. A case can be left out only if
  it is there, and the run fails when one that is there was not met.
- Mail that the suite sends in another person's name comes in through the listener for other servers: a member may not
  write another From address (PRD 0093, piece 8d-1). A login that comes back after its removal has the same address, as a new mailbox.

## Another settings fixture or revision

`ENGINE_A_FIXTURE=NAME` renders `tests/engine/render-fixtures/NAME`, which must have an `accounts.txt` (address,
credential and organization of the mailboxes the cases sign in to, in two organizations) and may have a
`senders.txt`. `ENGINE_A_REVISION=DIRECTORY ENGINE_A_ACCOUNTS=FILE` runs a tree the renderer's writer left
elsewhere, with its modes and `revision.sha256`.

At `up` the harness restores the fixture's revision into each revision volume, as an operator would before a first
start: files readable by the workload's user, `current` switched atomically, keys in the workload's operator
secrets and nowhere else. The agent adopts it as revision 0 and starts the program with it. Every later revision
is staged by the agent with what Mail sends. Dovecot's and Rspamd's
files get mode 0640 rather than 0440 because Pigeonhole gives the directories it makes the mode of the script it
runs; the renderer states these modes (`staging` in `src/engine/a/render`).

## Plugging in the transcript suites (E-9 to E-23)

`harness.sh` has the verbs of the transcript suite's adapter (`tests/engine/transcripts` on its own branch):
`up`, `down`, `kill PART`, `restart PART`, `settle`, `queued DOMAIN`, `logs`, and writes `target.env` with the
same `TARGET_*` names. [client.py](client.py) follows that suite's client; when both are on one branch the suite's
own should be used. What differs from the reference target, and what the suites need:

- Ports: SMTP 2525, submission 2587, IMAP with TLS 10993. There is no IMAP without TLS and no ManageSieve.
- Accounts come from the revision, not from the suite's accounts file.
- `disable` and `revoke` exit 3: they are Mail's to do, through its adapter and the agents (the live cases above).
  The harness writes no revision, and the revision it restored was not made from Mail's tables.
- The peer is driven through files: a request in `peer/outbox`, the result in `peer/sent`, received mail with its
  DKIM result in `peer/received`.
- Postfix finds `peer.test` through Docker's own resolver on the network (the peer's alias), not through the test
  resolver. Rspamd and the peer use the test resolver.
- `stop PART`, `start PART`, `verdict SUBJECT [SYMBOL ...]`, `relayed NAME`, `control`, `mail TEST...` and
  `staged [AT_LEAST]` are this harness's own verbs.

## Limits to know

- The host can reach the containers' addresses, as with any Docker network. "No published port" and "internal
  network" are what is asserted, not that the host is shut out. The reachability test measures this and says how many
  listeners the host reaches; it refuses only an answer at an address of the host itself.
- The reachability test asks IPv4 addresses of this machine only. On K3s it does not ask the pods' or Services'
  addresses from outside the node: nothing outside has a route to them, and the probe would leave the machine. Mail's
  own container exists only during a live case; its address is asked while nothing listens there. A mail port that
  already answered at the host before the run (another program of the machine) is reported as not shown.
- The store answers a sign-in from an address later after each failed one from it (4, 8, 15 seconds), and the
  transport waits 10 seconds for the store. A case that fails a sign-in on purpose must be followed by one that is
  taken before the third failure, or the next sign-in from that client gets a temporary error. relay.py does that and
  runs after the cases that sign in.
- Docker reports the Rspamd container as unhealthy: the image's own health check asks a controller the revision does
  not run. The harness uses its own readiness probes.
- Two runs at once cannot share the fixed test range; the second fails at once with that message.
- The revocation case measures a time bound (5 seconds, E-16), so a very slow host can fail it. On the development
  host the engine confirmed after about 3 seconds.
- The test keys of a run (two authorities, the engine's certificate, one certificate for each agent, Mail's, and two
  that must be refused) are made by `tool.py keys` and leave with the run. The engine's certificate carries the host name of
  the revision and the service names `postfix` and `dovecot` of the binding: Mail's own mail client verifies a certificate
  for the name it connects to (PRD 0093, piece 8c-9).
