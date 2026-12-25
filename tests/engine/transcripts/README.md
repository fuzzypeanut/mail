# Oracle transcripts

The cases of the Mailhold audit ([PRD 0094](../../../prds/Todo/0094-mail-engine-b-from-mailhold.md), H-3) as a suite that runs
against a mail target and compares what it observes with what the pinned oracles did. It is the seed of the
conformance harness of [PRD 0093](../../../prds/Todo/0093-mail-hosting-engines.md) (E-24): one set of cases, a target
behind an adapter, the oracle's result as the expected one.

There is **no Mailhold code here**, and no adapter that needs any. The only adapter is the oracle's. The harness of
E-24 is not complete: no second target exists, and the Rspamd oracle is not used.

~~~
bash tests/transcripts.sh                 # all cases against the oracle, compared with expected/
bash tests/transcripts.sh smtp-limits     # one or more cases
bash tests/transcripts.sh --record        # run against the oracle and rewrite expected/
bash tests/transcripts.sh --list
~~~

The host needs only Docker and bash. A run takes about two minutes after the images exist. It starts the pinned
Postfix 3.11.8 and Dovecot CE 2.4.5 of [parity/baseline.json](../../../parity/baseline.json), each in its own container on a
Docker network made with `--internal`, with no published port. Names, accounts and mail are synthetic (`.test`).
Certificates and password hashes are made at run time and leave with the containers. Everything the run creates is
named `mail-transcripts-<random>-*` and removed at the end.

## Files

| File | What it is |
| --- | --- |
| [cases.py](cases.py) | The cases. Each returns an observation, which is compared, and information, which is not. |
| [client.py](client.py) | Raw SMTP and IMAP clients, and the request channel to the adapter. |
| [run.py](run.py) | Runs cases inside the client container and writes one result file per case. |
| [compare.py](compare.py), [test_compare.py](test_compare.py) | The comparison and its self-test. |
| [expected/](expected) | One file per case: the oracle's observation, and the information of the recording run. |
| [differences.json](differences.json) | Differences approved for a target, each with its decision. Empty. |
| [accounts.txt](accounts.txt) | The four synthetic accounts every adapter provisions. |
| [adapters/oracle.sh](adapters/oracle.sh), [adapters/oracle/](adapters/oracle) | The oracle adapter and its configuration. |

## What is compared

An observation holds reply codes, the stage that gave the final reply, counts, capability names and yes/no facts. It
never holds reply text, enhanced status codes, queue identifiers, UIDVALIDITY or MODSEQ values, or timings; a time
limit is recorded as kept or not kept. Two observations are equal when every value is equal. A list is one value.

A difference fails the case unless [differences.json](differences.json) names that target, case and value with the owner
decision it follows from. An entry without a decision is refused. Nothing is approved today.

The configuration in [adapters/oracle/](adapters/oracle) was written for this fixture. It is **not** Engine A's
configuration, which Mail will render. 0093 wants both targets configured by Mail from the same settings; when that
exists, the expectations are recorded again from it. Until then a result here is development evidence.

## Cases

| Case | What it observes |
| --- | --- |
| `smtp-delivery` | Delivery from a peer to a hosted address, read back over IMAP once. An unknown recipient is refused in the session. |
| `smtp-tls` | STARTTLS on port 25, no sign-in offered there, the negotiated version, and TLS 1.0 and 1.1 refused on the SMTP, submission and IMAP TLS ports. The client first proves against a listener of its own that it can offer those versions. |
| `submission-sign-in` | Nothing offered or accepted before TLS, the sign-in methods offered, methods that 0072 D-6 excludes, a wrong password, a sender address of another account, a submitted message arriving, and IMAP without TLS. |
| `relay-refusal` | Nine attempts to reach another domain (0093 E-18), and that nothing for it is queued afterwards. |
| `smtp-data-framing` | A bare LF in the body, and end-of-data smuggling with LF.LF and with CRLF.CR. |
| `smtp-limits` | A 5,007-byte command line, a SIZE above the limit, message lines of 5,000 bytes and of 3 MiB, and a 100 MB IMAP literal before sign-in. |
| `sieve-fileinto` | A filter uploaded over ManageSieve files a message. A filter that asks for a program-running extension is refused (0072 D-7). |
| `imap-capabilities` | The capability lists without TLS, before sign-in and after sign-in. |
| `imap-condstore-qresync` | The audit's 19 scripted CONDSTORE and QRESYNC checks, and the normalised replies behind them. |
| `imap-keywords` | Forty different keywords in one folder. |
| `imap-concurrent` | Two sessions append, flag and expunge while a peer delivers 120 messages; then SIGKILL of the store, then a clean restart. |
| `kill-burst` | Eight clients deliver while the transport, the store and both are killed with SIGKILL, in each of two cycles. No acknowledged delivery may be lost. |
| `access-after-disable` | An account is disabled and nothing else is done: a new sign-in, and a session that was already open. |
| `access-after-revoke` | An account's access is ended as 0093 E-16 asks: a new sign-in, and a session that was already open. |

Not brought over from the audit: the three checks of Mailhold's web page, which has no counterpart in the oracle and is
removed by 0094; the flood without pacing, which is a capacity test under a memory limit (H-6) and not a comparable
observation; and the comparison of files on disk, which read Mailhold's own queue format. The kill case runs two
cycles of three kills by default, where the audit ran four; `TRANSCRIPTS_KILL_CYCLES=4` runs four.

## Where the oracle does not do what the audit assumed

These are recorded as the oracle behaves. Each is a fact about Postfix 3.11.8 and Dovecot 2.4.5 with this fixture's
configuration.

- **Duplicates after SIGKILL.** The audit counted 8 duplicated deliveries in Mailhold as a failure. The oracle
  duplicates too. Postfix delivers again every message that was on its way to the store when Postfix was killed, and
  every message the store saved but had not confirmed when the store was killed. Measured on 2026-12-25 with this
  suite: 22 to 43 duplicates in runs of about 7,000 acknowledged recipient deliveries and 6 kills, 0 in one run,
  160 in a run of 9 kills of the transport alone, 38 in a run of 9 kills of the store alone. No run lost an
  acknowledged delivery. So "no duplicates" is not an answer the oracle gives, and the case compares only that
  nothing is lost. The count of duplicates is printed with every run and kept in the expected file as information.
  H-6 of 0094 asks for exactly-once delivery. That is stricter than the oracle and needs its own test.
- **An open session after the account is disabled.** The audit failed Mailhold because the open session still worked
  after 6 seconds. Dovecot by itself does the same: after the account is denied, the open session's FETCH and APPEND
  still answer OK (`access-after-disable`). The session ends only when it is disconnected on purpose, which the
  adapter's `revoke` does with Dovecot's own administration command (`access-after-revoke`). Engine A therefore
  meets 0093 E-16 only if Mail disconnects the sessions. A target that ends the session on `disable` alone differs
  from the oracle in `access-after-disable`; that difference needs an approved entry, and nothing approves it yet.
- **A message line of 3 MiB.** The audit expected it not to be accepted. Postfix accepts it with 250 and the store
  holds all of it, broken into shorter lines. The same holds for a line of 5,000 bytes.
- **A command line of 5,007 bytes.** The audit expected a refusal, and the oracle refuses, but not with a reply about
  length: Postfix reads 2,048 bytes, takes the rest for a command sent out of turn, answers 554 and closes.
- **A bare LF in the body.** The audit did not compare this. Postfix accepts the message and it is delivered once.
- **Forty keywords.** As the audit assumed: all forty are kept.

One more fact found while building the fixture: with both programs at their defaults, Postfix opens up to 20 deliveries
at once to the store and Dovecot answers 451 to more than 10 at once for one user. The fixture limits Postfix to 8.

## Adapter interface

An adapter is an executable that the runner calls with a verb. It reads two variables:

- `TRANSCRIPTS_ID`: a name that begins with `mail-transcripts-`. Everything the adapter creates in Docker is named
  `$TRANSCRIPTS_ID-*`, and the adapter touches nothing else.
- `TRANSCRIPTS_STATE`: a private directory for the adapter's files during one run.

| Verb | What it does |
| --- | --- |
| `up` | Starts the target on an isolated network with no published port, provisions the hosted domain `example.test` and the accounts of [accounts.txt](accounts.txt), waits until every listener answers, and writes `$TRANSCRIPTS_STATE/target.env`. |
| `down` | Removes everything `up` made. Must work after a failed `up`. |
| `kill PART` | Kills the part with SIGKILL, starts it and waits until it answers. `PART` is `transport`, `store` or `all`. A target that is one process treats all three alike. |
| `restart PART` | Stops the part cleanly, starts it and waits. |
| `settle` | Waits until the transport holds no message, for at most 120 seconds. Prints the number still held; exits 0 only for none. |
| `queued DOMAIN` | Prints the number of queued messages with a recipient in that domain. |
| `disable ADDRESS` | Disables the account where the target keeps its accounts, and does nothing else. |
| `revoke ADDRESS` | Ends the account's access with everything the target has for that, open sessions included. |
| `logs [LINES]` | Prints the target's last log lines. The runner calls it when a run fails. |

`target.env` holds `TARGET_NAME`, `TARGET_NETWORK` (the Docker network the client container joins), and host and port
for each listener: `TARGET_SMTP_HOST`, `TARGET_SMTP_PORT`, `TARGET_SUBMISSION_HOST`, `TARGET_SUBMISSION_PORT`,
`TARGET_IMAP_HOST`, `TARGET_IMAP_PORT` (STARTTLS), `TARGET_IMAPS_PORT` (TLS), `TARGET_SIEVE_HOST` and
`TARGET_SIEVE_PORT`. The cases use nothing else to reach the target.

The cases run in a client container that has no access to Docker. A case asks for `kill`, `restart`, `settle`,
`queued`, `disable` or `revoke` by leaving a request for the runner, which checks the verb and the shape of its
argument before it calls the adapter.

**Adding the Engine B adapter later.** Write `adapters/<name>.sh` with these verbs and run
`TRANSCRIPTS_ADAPTER=tests/engine/transcripts/adapters/<name>.sh bash tests/transcripts.sh`. Its `TARGET_NAME` must
not be `oracle`: only the oracle is recorded as the expectation. Per 0094, the native target is one part in a mixed
installation with the remaining pinned programs, not Mailhold as a whole, and it is configured by Mail. The adapter
may not publish a port or reach outside its network.
