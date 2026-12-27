# Oracle transcripts

The cases of the Mailhold audit ([PRD 0094](../../../prds/Todo/0094-mail-engine-b-from-mailhold.md), H-3) as a suite that runs
against a mail target and compares what it observes with what the pinned oracles did. It is the seed of the
conformance harness of [PRD 0093](../../../prds/Todo/0093-mail-hosting-engines.md) (E-24): one set of cases, a target
behind an adapter, the oracle's result as the expected one.

There is **no Mailhold code here**, and no adapter that needs any. The only adapter is the oracle's. This is an
oracle-only fixture: it does not complete H-3, and the harness of E-24 is not complete either. No second target
exists, and the Rspamd oracle is not used.

A run prints two kinds of lines, and they are not the same thing (see "Oracle observation and product acceptance"):

- **Oracle observation.** What the pinned Postfix and Dovecot do. It is the expected side of the comparison, and it
  is not a requirement of the product.
- **Product acceptance.** What FuzzyPeanut requires of an engine, whatever the oracle does. Only one such check is
  here, the 5 second bound of 0093 E-16. It binds every target except the oracle, and no target can exempt itself.
  No other target exists today, so today it is evaluated for nothing.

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
| [compare.py](compare.py), [test_compare.py](test_compare.py) | The comparison, the E-16 acceptance check, the decision which targets it binds, and their self-test. |
| [timing.py](timing.py), [test_timing.py](test_timing.py) | The timing of an access change from the invocation of the adapter's verb, and its self-test against made-up targets. |
| [test_hardening.py](test_hardening.py) | Regression tests of five holes in that measurement and its gate: a session already closed at the invocation, access that comes back after a refusal, values that are no times, a refusal followed only by sign-ins without an answer, and times rounded before they are judged. |
| [expected/](expected) | One file per case: the oracle's observation, and the information of the recording run. |
| [differences.json](differences.json) | Differences approved for a target, each with its decision. Empty. |
| [accounts.txt](accounts.txt) | The four synthetic accounts every adapter provisions. |
| [adapters/oracle.sh](adapters/oracle.sh), [adapters/oracle/](adapters/oracle) | The oracle adapter and its configuration. |

## What is compared

An observation holds reply codes, the stage that gave the final reply, counts, capability names and yes/no facts. It
never holds reply text, enhanced status codes, queue identifiers, UIDVALIDITY or MODSEQ values, or timings. Measured
times are information, and a time limit of the product is judged apart from the comparison (next section). Two
observations are equal when every value is equal. A list is one value.

A difference fails the case unless [differences.json](differences.json) names that target, case and value with the owner
decision it follows from. An entry without a decision is refused. Nothing is approved today.

The configuration in [adapters/oracle/](adapters/oracle) was written for this fixture. It is **not** Engine A's
configuration, which Mail will render. 0093 wants both targets configured by Mail from the same settings; when that
exists, the expectations are recorded again from it. Until then a result here is development evidence.

## Oracle observation and product acceptance

Every line a run prints for a case is one of these:

| Line | What it is | Can it fail the case |
| --- | --- | --- |
| `PASS`, `DIFFERENCE`, `FAIL` and the paths under them | The comparison of the target's observation with the oracle's. | Yes |
| `information, not compared: …` | Numbers of this run: times, counts, samples. For the oracle they are oracle observations. | No |
| `ORACLE OBSERVATION, not product acceptance (the oracle is exempt, E-16 not evaluated). …` | The times of the two access cases on the oracle. 0093 E-16 does not bind the oracle, and binds everything else. | No |
| `ACCEPTANCE E-16 PASS` or `ACCEPTANCE E-16 FAIL` | Product acceptance: the 5 second bound of 0093 E-16 on the same times, for every target that is not the oracle. | Yes |

**0093 E-16 (access ends within 5 seconds).** The cases `access-after-disable` and `access-after-revoke` open three
sessions before the verb: one waits in IDLE, one fetches every 100 ms and one appends every 100 ms. The adapter's
verb is then invoked. From that instant, on a monotonic clock and while the verb is still running, a fresh sign-in is
tried every 100 ms, and the three sessions are watched until the target ends them. Both go on until 8 seconds after
the verb's return. A refusal or a closure is seen at most 100 ms late, and at once in IDLE.
A sign-in counts as refused when its answer arrives, so a target that delays the answer to a failed sign-in is
measured with that delay. A session counts as ended when the target says BYE or closes the connection, not when it
only answers NO.

**The three sessions are alive when the verb is invoked, and show it.** A session that had already ended must not
count as ended by the verb. The verb is not invoked until each session has given a proof of life within the last
250 ms: the fetching and the appending session by the answer to a command, the session in IDLE by something the
target sent by itself (the appends go to the mailbox it has selected, so the target reports them to it). The
proofs are read once more immediately before the invocation. The case fails, for every target, when a proof is then
older than 500 ms, when one is missing, or when a session was seen closed before the invocation. The age of each
proof is recorded with the times, and the comparison refuses times that come without it. A time from the
invocation is never rounded up to zero, and is not rounded at all before it is judged: 5.0004 seconds is more than
5. What this cannot show: a session that ends in the milliseconds between its
last proof and the invocation (0 to 91 ms on the oracle), if it is not in IDLE, is seen only at its next command.
A target must therefore report new messages to a session in IDLE (RFC 2177); one that does not fails these two
cases with "no proof of life", not with a time.

**The sign-ins are tried through the whole observation.** The first refusal does not end them. The time that
counts, and the observation "a new sign-in is refused", is the refusal that still stands at the end: a sign-in
accepted after a refusal resets it, and when the last answered sign-in was accepted, no sign-in counts as refused.
The numbers of attempts, of refusals, of sign-ins accepted after a refusal and of attempts without an answer are
recorded as information. The attempts follow one another, so a target that holds the answer to a failed sign-in
is asked less often. The oracle holds it for 2 seconds and longer on repetition: in five runs of each case on
2026-12-26 it answered 1 or 2 refusals per case, and in some a later attempt got no answer within its 6 seconds.
Whether another sign-in would have been accepted while one was held is not seen.

**A refusal counts only when it is followed to the end.** The refusal that stood is conclusive when no sign-in
after it went without an answer and the last answer came at most 1 second before the end of the observation.
Otherwise, for example a refusal followed only by attempts without an answer, the evidence is inconclusive: the
line says `INCONCLUSIVE` and why, a bound target fails E-16 on the sign-in, and for the oracle it is named in the
observation and does not fail. The comparison decides this from the recorded numbers (sign-ins without an answer
after the refusal, the time of the last answer, the end of the observation); a case without them fails for every
target. The oracle is inconclusive whenever a held attempt outlasts its 6 seconds: on 2026-12-26 after `revoke` in one
run and after `disable` in another.

**The 5 seconds start when the verb is invoked, not when it returns.** The adapter has no way to say at which instant
the change was durably committed, so the earliest instant it can have been is used. A verb that stalls for 30
seconds and then denies within one second fails: its stall counts. This is conservative, since it charges the target
for the adapter's own time. The times from the verb's return are printed as information (0.000 there means at or
before the return), and they decide nothing. If a target later exposes its commit instant, the verb would print it as
a reading of the same monotonic clock (for example `committed_at_monotonic=<seconds>` on its output), the case would
start the window there when that instant lies between the invocation and the return, and at the invocation otherwise,
and it would report all three origins. Nothing reads such a line today.

- The **observation** has no time in it: whether a new sign-in was refused, and whether each session was open or
  closed 8 seconds after the verb's return. That is compared with the oracle.
- The **times** are information. Against the oracle they are observations of Postfix and Dovecot with this fixture.
- The **acceptance check** applies the bound: all four times from the invocation exist and none is above 5 seconds.
  A miss fails the case, even if the observation equals the oracle's. Missing times fail the case too: for a bound
  target there is no skip.
- A **time** is a finite number that is not negative. NaN, an infinity, a negative number, a yes/no value or a text
  in the place of a time fails the case for every target, the oracle included. So does a case without the proofs
  that the sessions were alive, or with one older than 500 ms. These are faults of the measurement, not results.

**Which targets are bound.** Every target except the oracle. The exemption is not something a target can ask for. It
follows from identity, which [compare.py](compare.py) decides: the target's name is `oracle` (a fixed list in the
code), and the adapter file that the runner started has the same bytes as this suite's
[adapters/oracle.sh](adapters/oracle.sh). The adapter's `TARGET_BOUND_E16` decides nothing and must agree with that:

| Target | Adapter file | Declares | Result |
| --- | --- | --- | --- |
| `oracle` | the suite's `adapters/oracle.sh` | `false` | Exempt. Times are oracle observations. |
| `oracle` | any other file | anything | Error: the oracle's name cannot be borrowed. The run stops after `up`. |
| `oracle` | the suite's `adapters/oracle.sh` | not `false` | Error. The run stops. |
| any other name | any | `true` | Bound. `ACCEPTANCE E-16` is enforced. |
| any other name | any | `false`, another value, or nothing | Error: only the oracle is exempt. The run stops after `up`. |

The runner asks for this decision right after `up` and stops on an error; the comparison makes the same decision
again and fails both access cases on an error. A run of chosen cases that leaves out the access cases says in its
last lines that E-16 was not evaluated.

The bound applies to both verbs. For an engine under test, `disable` is the product's own disabling of an account,
and E-16 requires that it ends open sessions. Such a target then differs from the oracle's observation in
`access-after-disable`, where Dovecot leaves the sessions open; that difference needs an approved entry.

Not covered by this check: E-16 also asks that Mail's background work stops, that Mail confirms the state from the
engine, and for the same with the Dovecot agent stalled. Those are service tests of 0093.

**0094 H-6 (zero duplicates).** The `kill-burst` case compares only that no acknowledged delivery is lost. The number
of duplicated deliveries it prints is information about the target, and for the oracle it is at-least-once
behaviour. It is not an acceptance result and not a target. H-6 keeps its own objective: every acknowledged message
delivered to each recipient exactly once, zero duplicates over at least 100,000 recipient deliveries. Nothing here
tests it, and the oracle's count does not replace or relax it.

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
| `kill-burst` | Eight clients deliver while the transport, the store and both are killed with SIGKILL, in each of two cycles. Compared: no acknowledged delivery is lost. Information only: the number of duplicates. H-6's zero-duplicate target is a separate acceptance objective and is not tested here. |
| `access-after-disable` | An account is disabled and nothing else is done. Compared: a new sign-in is refused, and whether sessions that were open (in IDLE, fetching, appending) are open 8 seconds after the verb's return. Information: the measured times. Acceptance, for every target but the oracle: E-16's 5 seconds from the verb's invocation. |
| `access-after-revoke` | An account's access is ended with everything the target has. Compared, information and acceptance as in the case above. |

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
  suite: 13 to 43 duplicates in runs of about 7,000 acknowledged recipient deliveries and 6 kills, 0 in one run,
  160 in a run of 9 kills of the transport alone, 38 in a run of 9 kills of the store alone. No run lost an
  acknowledged delivery. So "no duplicates" is not an answer the oracle gives, and the case compares only that
  nothing is lost. The count of duplicates is printed with every run and kept in the expected file as information.
  This is an observation of the oracle. It changes nothing in what the product requires: H-6 of 0094 asks for
  exactly-once delivery with zero duplicates, which is stricter than the oracle, stays as written and needs its own
  test.
- **An open session after the account is disabled.** The audit failed Mailhold because the open session still worked
  after 6 seconds. Dovecot by itself does the same: after the account is denied, a session in IDLE, one that fetches
  and one that appends are all still open and answering OK 8 seconds later (`access-after-disable`). The sessions end
  only when they are disconnected on purpose, which the adapter's `revoke` does with Dovecot's own administration
  command (`access-after-revoke`). Measured on 2026-12-25 from the verb's invocation, in five runs: with `revoke`,
  which took about 0.1 to 0.2 s, the three sessions were closed after about 0.1 to 0.3 s, the one in IDLE before the
  verb returned; the first refused sign-in was answered after about 2 to 3 s with either verb. The refused attempts
  were started 0.1 to 1.0 s after the invocation, so sign-ins were still accepted for up to that long, and Dovecot
  holds the answer to a failed sign-in for about 2 seconds. The expected
  files keep the times of their recording run, which were counted from the verb's return.
  These are observations of the oracle. They are not an E-16 result: the oracle is not bound by E-16, and the
  fixture is not Engine A. Engine A meets E-16 only if Mail disconnects the sessions, and that is shown by running
  the acceptance check against Engine A. A target that ends the session on `disable` alone differs from the oracle
  in `access-after-disable`; that difference needs an approved entry, and nothing approves it yet.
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

It also holds `TARGET_BOUND_E16`, and every adapter must set it: `true` for every target but the oracle (Engine A,
Engine B, a mixed installation, anything else), `false` in the oracle adapter only. It is a statement that must
agree with the target's identity, not a switch: `false` from any adapter but the suite's own oracle adapter stops the
run with an error, and so does any other value or none ("Which targets are bound").

The cases run in a client container that has no access to Docker. A case asks for `kill`, `restart`, `settle`,
`queued`, `disable` or `revoke` by leaving a request for the runner, which checks the verb and the shape of its
argument before it calls the adapter.

**Adding the Engine B adapter later.** Write `adapters/<name>.sh` with these verbs and run
`TRANSCRIPTS_ADAPTER=tests/engine/transcripts/adapters/<name>.sh bash tests/transcripts.sh`. Its `TARGET_NAME` must
not be `oracle`: only the oracle is recorded as the expectation. It declares `TARGET_BOUND_E16=true`, and the same holds
for an Engine A adapter; declaring `false` there stops the run. Per 0094, the native target is one part in a mixed
installation with the remaining pinned programs, not Mailhold as a whole, and it is configured by Mail. The adapter
may not publish a port or reach outside its network.
