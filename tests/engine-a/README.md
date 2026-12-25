# Engine A test harness (PRD 0093, order step 8, piece 8d)

Test code only. It starts the three Engine A workloads from the generated Compose definition, next to a synthetic
peer mail server and a test resolver, on one internal Docker network, runs five smoke cases and takes everything
down again. `bash tests/engine-a.sh` is the runner. Linux AMD64 only.

**What it is not.** It is not the first-slice transcript suite (E-9 to E-23): five smoke cases show that the harness
works, on a hand-written [fixture revision](fixture/README.md). There is no renderer, agent or lease in it, and
nothing here approves, publishes or exposes anything.

## What a run starts

Everything is named `mail-engine-a-test-<random>…` and removed at the end. The network is
`docker network create --internal` on 192.0.2.0/24 (a documentation range); no container publishes a port.

| Container | What it is |
|---|---|
| `…-postfix-1`, `…-dovecot-1`, `…-rspamd-1` | The workloads, from the Compose file that `tools/engine/definitions.py generate --image-record` writes for this run. Unchanged images, by digest. |
| `…-registry` | A registry inside the test network, pinned by digest, storage in memory. Only the Postfix image built by this run is pushed to it. |
| `…-dns` | [dns.py](dns.py) at 192.0.2.53: answers only for `example.test`, `second.test` and `peer.test`, refuses every other name, has no upstream, logs every query. |
| `…-peer` | [peer.py](peer.py) at 192.0.2.25 (`peer.test`): receives mail for `peer.test` with STARTTLS and verifies DKIM against the test resolver ([dkim.py](dkim.py)); sends mail in on request. |
| `…-client` | [smoke.py](smoke.py), for the length of the cases. |
| `…-k3s` | Only with `--helm`: a K3s node on the same network ([helm.sh](helm.sh)). |

Order of `harness.sh up`, each step failing the run:

1. The revision is read ([tool.py](tool.py) `plan`). Refused: a path under `/secrets/`, a name outside `.test`, a
   listener at or below port 1023.
2. The Postfix image is built from the pinned inputs of the lock, pushed from inside the test network to the registry
   there ([push.py](push.py)) and recorded with `images.py record`. The digest the registry reports must be the one
   Docker built.
3. **Admission and hardening, before anything of the engine exists:** `images.py admit` and
   `definitions.py hardening` on what `docker compose config` prints, and a comparison that the definition which is
   started differs from the checked one in the project name only. They run again before every start, also after
   `kill` and `restart`.
4. The three revision volumes are filled (the revision under `/revision/revisions/<hash>`, `current` pointing at
   it, test keys under `/revision/secrets`), then the workloads start.
5. **The digests of the running workloads are read from the runtime** and compared with the lock and the image record.

The image reaches Compose without a published registry port because Docker's containerd image store keeps the
built image under the same digest the registry gives it. The harness refuses to run on the classic image store, where
that does not hold.

## Checks of a run

`bash tests/engine-a.sh` (about two minutes; `--helm` adds about one, `--measure` about three):

- Self-tests of the resolver, the DKIM verifier and the revision reader ([test_harness.py](test_harness.py)).
- **Refusals before start**, each leaving no workload and no volume: an image with another digest, by tag, from
  another repository, a published port, an added capability, a host path, and a revision that reads keys from a
  path no workload mounts.
- **Smoke cases** ([smoke.py](smoke.py)): the peer delivers to a mailbox in each organization and the message is read
  over IMAP with TLS, by its recipient only; one session with a recipient in each organization; a signed-in member
  submits a reply and the peer receives it with a DKIM signature it verifies; an outsider cannot relay, sign in
  without TLS, or send as another member; nothing leaves the network.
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
filter. Closing that needs a decision on the chart (names, a resolver, a route for the test peer), which is not test
code.

## Plugging in the renderer (piece 8b)

`ENGINE_A_REVISION=DIRECTORY ENGINE_A_ACCOUNTS=FILE bash tests/engine-a.sh`. The accounts file lists address,
credential and organization of the mailboxes the cases sign in to. The two-organization tree of the renderer branch
passed all five cases with two changes. Without the first the harness refuses it; the second was measured on the fixture:

1. **Keys.** The renderer writes `/secrets/tls/{key,cert}.pem` and `/secrets/dkim/NAME.key`. The definitions mount
   no `/secrets`. Either the definitions get a secrets mount (a change to `definitions.py` and `hardening.json`), or
   the renderer writes `/revision/secrets/…`, which is where this harness puts its test keys. The harness refuses a
   revision that names `/secrets/`, with this explanation.
2. **Dovecot under the profile.** See [the fixture](fixture/README.md), point 2: the loader lines, or a listed
   `SYS_CHROOT` exception.

The harness stages a revision the way the agent (piece 8c) will have to: files readable by the workload's user,
`current` switched atomically. Scripts and configuration get mode 0640 rather than 0440 because Pigeonhole gives
the directories it makes the mode of the script it runs.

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

## Limits to know

- The host can reach the containers' addresses, as with any Docker network. "No published port" and "internal
  network" are what is asserted, not that the host is shut out.
- Docker reports the Rspamd container as unhealthy: the image's own health check asks a controller the revision does
  not run. The harness uses its own readiness probes.
- Two runs at once cannot share the fixed test range; the second fails at once with that message.
