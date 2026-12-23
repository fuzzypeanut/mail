# PRD 0065 — Mail: isolate slow deliveries

Status: **Done** (2026-12-23, implemented and verified in CI). Evidence: [Mail verification](../../VERIFICATION.md#independent-deliveries-prd-0065). A defect fix to the [Mail PRD](0011-mail-proposal.md), which holds the shared context, data and transport boundaries and security obligations. The limits below were implemented and checked by the service and performance suites; the evidence has the measurements.

## Problem

One slow mail server delays outgoing mail for every member. The worker in `src/send.rs` claims up to four submissions, waits for all of them, then checks Sent copies one account at a time, and only then claims more.

One stalled server can hold up everyone for five minutes, the time allowed for sending the message body. It can take longer: each SMTP command before the body has its own 60-second limit, and a message can have 300 recipients.

**Evidence.** Found by reading the code at `d29f197`. The delay has not been measured; the first regression test below does that.

## Risk: duplicate sends

Running deliveries independently is not safe on its own. A claim lasts 10 minutes and is never renewed. When it expires before the message body is sent, the submission is queued again. Today a single worker is protected only because it waits for its own deliveries before checking for expired claims.

If that wait is removed, a slow delivery can be claimed a second time while the first is still running. Both can then pass the check before the body is sent, because that check only looks for `status='sending'`. The message would be sent twice. The same can already happen between two Mail replicas.

R-1 and R-2 must therefore land before or together with R-3.

## Requirements

| ID | Measurable acceptance criterion | Verification |
|---|---|---|
| R-1 | Every claim has a unique token. Renewing the claim, committing `phase='data'` and recording the outcome all require the current token. A worker that has lost its claim does not send the body and changes nothing. | Service: replace the claim during a stalled recipient command; the first worker sends no body. |
| R-2 | A running delivery renews its claim. Committing `phase='data'` extends it past the body time limit. A delivery whose worker has died is still recovered: queued again before the body, `unknown` after it. | Service: a delivery longer than the claim period is sent once; kill the worker in each phase. |
| R-3 | A free delivery slot is filled without waiting for other deliveries. With one server stalled, a message on another server starts within 5 seconds of being due. | Service: stalling relay plus a healthy account. |
| R-4 | Limits are 8 deliveries in each replica, and across all replicas 4 per SMTP host and 1 per account. (Clarified on 2026-12-23 from "8 in total": a shared total would let the claims of a crashed replica hold up everyone.) Messages of one account start in due order. | Service: concurrency counts at the relay. |
| R-5 | All steps before the message body share a limit of 5 minutes, after which the attempt ends and is retried under the existing backoff. | Service, with a shortened test limit: a relay that answers each recipient slowly. |
| R-6 | Sent-copy checks run in their own loop and never delay a delivery. | Service: stalled IMAP server, healthy SMTP server, R-3's time limit. |
| R-7 | Message content held in memory by all deliveries together is at most 96 MiB. A delivery loads its content only when it fits, and otherwise waits for its turn. Mail's limit is 256 MiB (`package.py`), and a message with 25 MiB of attachments is about 34 MiB once encoded, so 8 of the largest would not fit. | Performance suite: 8 due messages of the largest size are delivered with peak memory under the limit. |
| R-8 | Two replicas against one database deliver 200 submissions exactly once each, including with one replica killed part-way. A submission interrupted while its body was being sent may be `unknown`, and is never resent automatically. | Service: message count at the receiving server. |

Two stalled SMTP hosts can still fill all 8 slots, and a few very large messages can use up the content limit. R-5 and the body limit bound that wait to about 10 minutes.

## Migration

One forward-only migration adds the claim token. Submissions being sent during the upgrade are recovered by the existing expiry rule.

## Out of scope

- Several messages over one SMTP connection.
- Limits set by the operator, and per-provider sending quotas.
