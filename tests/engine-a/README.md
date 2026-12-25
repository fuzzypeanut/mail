# Engine A test harness (PRD 0093, order step 8, piece 8d)

Test code only. It starts the three Engine A workloads from the generated Compose definition, next to a synthetic
peer mail server and a test resolver, on one internal Docker network, runs nine smoke cases and takes everything
down again. The workloads run the revision that Mail's renderer returns for a settings fixture. `bash tests/engine-a.sh` is the runner. Linux AMD64 only.

**What it is not.** It is not the first-slice transcript suite (E-9 to E-23): the smoke cases show that the harness
and the rendered configuration work together at protocol level. There is no agent, lease or Mail service in it, and
nothing here approves, publishes or exposes anything.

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
| `…-k3s` | Only with `--helm`: a K3s node on the same network ([helm.sh](helm.sh)). |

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

`bash tests/engine-a.sh` (about three minutes once the test stage is built; `--helm` adds about one, `--measure`
about three):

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
  blocked sender of the fixture is filed by each recipient's own lists.
- **The filter's verdicts** (`harness.sh verdict`): the filter's own log must give SPF fail and the DMARC reject
  policy for the forged message, and SPF, DKIM and DMARC passes with a sum of 0 for the signed one.
- **The filter taken away** (`harness.sh stop filter`, the case `without-the-filter-mail-is-deferred`,
  `harness.sh start filter`): temporary errors, nothing delivered or sent, and delivery again afterwards.
- The queue is empty afterwards. The hardening profile as the runtime reports it (`harness.sh profile`: user,
  capabilities in force, read-only root, no gain of privilege, seccomp, limits, mounts) equals
  [hardening.json](../../deploy/engine-a/hardening.json).
- SIGKILL of all three workloads, start through the same checks, mail is delivered again.
- **Isolation** (`harness.sh isolation`): every container is on the internal network only, none publishes a port,
  and the resolver's query log holds only names of the three synthetic zones, apart from the run's own probe.
- `--measure` ([measure.sh](measure.sh)): Postfix with each of its five capabilities removed in turn, on the used
  queue volume and on a new one.
- `--helm` ([helm.sh](helm.sh)): see below.

## Helm

`tests/signed/k3s.sh` already runs a local K3s, so there is a Helm leg, with the same K3s image. It shows what the
chart of piece 8a can show: admission and the hardening check on what `helm template` prints; the three pods become
ready under the chart's security settings, with the digests the runtime reports equal to the lock and the image
record; no Service has a port; and the chart's NetworkPolicy holds in both directions. The node is a privileged
container, as in that suite, on the internal test network only. It gets Postfix from the registry in that network
and the two published images, checked by digest, from the Docker engine.

**Mail does not flow on Helm, so the smoke cases run on Compose only.** The chart's policy allows traffic among the
three workloads and nothing else: no name lookup, no peer, no client. Its Services are named
`mail-engine-a-<program>`, while a revision names `dovecot` and `rspamd`. Postfix greets and then cannot find its
filter. The keys reach the pods as three Kubernetes Secrets, which the leg makes from the run's test keys. Closing that needs a decision on the chart (names, a resolver, a route for the test peer), which is not test
code.

## Another settings fixture or revision

`ENGINE_A_FIXTURE=NAME` renders `tests/engine/render-fixtures/NAME`, which must have an `accounts.txt` (address,
credential and organization of the mailboxes the cases sign in to, in two organizations) and may have a
`senders.txt`. `ENGINE_A_REVISION=DIRECTORY ENGINE_A_ACCOUNTS=FILE` runs a tree the renderer's writer left
elsewhere, with its modes and `revision.sha256`.

The harness stages a revision the way the agent (piece 8c) will have to: files readable by the workload's user,
`current` switched atomically, keys in the workload's operator secret and nowhere else. Dovecot's and Rspamd's
files get mode 0640 rather than 0440 because Pigeonhole gives the directories it makes the mode of the script it
runs; the renderer states these modes (`staging` in `src/engine/a/render`).

## Plugging in the transcript suites (E-9 to E-23)

`harness.sh` has the verbs of the transcript suite's adapter (`tests/engine/transcripts` on its own branch):
`up`, `down`, `kill PART`, `restart PART`, `settle`, `queued DOMAIN`, `logs`, and writes `target.env` with the
same `TARGET_*` names. [client.py](client.py) follows that suite's client; when both are on one branch the suite's
own should be used. What differs from the reference target, and what the suites need:

- Ports: SMTP 2525, submission 2587, IMAP with TLS 10993. There is no IMAP without TLS and no ManageSieve.
- Accounts come from the revision, not from the suite's accounts file.
- `disable` and `revoke` exit 3: they need the agent and the lease of piece 8c.
- The peer is driven through files: a request in `peer/outbox`, the result in `peer/sent`, received mail with its
  DKIM result in `peer/received`.
- Postfix finds `peer.test` through Docker's own resolver on the network (the peer's alias), not through the test
  resolver. Rspamd and the peer use the test resolver.
- `stop PART`, `start PART` and `verdict SUBJECT [SYMBOL ...]` are this harness's own verbs.

## Limits to know

- The host can reach the containers' addresses, as with any Docker network. "No published port" and "internal
  network" are what is asserted, not that the host is shut out.
- Docker reports the Rspamd container as unhealthy: the image's own health check asks a controller the revision does
  not run. The harness uses its own readiness probes.
- Two runs at once cannot share the fixed test range; the second fails at once with that message.
