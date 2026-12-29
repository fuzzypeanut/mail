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

## Addition of 2026-12-29: shares of members and mail servers

A security review found more places where one member or one mail server could take what the others need. These limits are in place:

- R-7 now holds for deliveries and Sent copies together, with 64 MiB instead of 96, because reading and storing received mail have reservations of their own in Mail's 256 MiB (`src/content.rs`). Sent copies take at most half of the 64 MiB, or one larger copy goes alone, so a server that hangs with them does not hold up deliveries.
- Synchronizations, and the searches for Sent copies, have four places each. One member has at most two of them and one mail server three. A mailbox that can't be opened does not take a turn for each of its messages.
- What a mail server may send in one answer is limited before the IMAP library reads it.

**Provisional, for the owner to confirm.** The restrictive answers are in place so that work can continue. For each member:

| What | Limit |
|---|---|
| Drafts | 1,000 |
| Attachments of one draft | 100 |
| Messages whose content is kept for sending | 2,000 |
| Attachments of drafts and the content of those messages, together | 4 GiB |
| Downloaded mail | the newest 5 GiB; older messages are read from the mail server when they are opened |

At a limit only adding more is refused. What is stored stays readable and can be deleted.

**What was in the Inbox before Mail stays where it is.** Its first synchronization can take several passes (more than 5,000 messages, or longer than 90 seconds). Mail remembers the highest UID of the Inbox when that synchronization begins, before it stores a message, and does so again when the server renumbers the Inbox. Rules and blocked senders apply only to messages above it, also after an interruption. An Inbox from an earlier version gets the UIDNEXT of its last finished synchronization: what was not taken in by then counts as old. Old mail that the earlier version had already stored as new and that still waits for rules at the update (Mail applies them to 500 messages in each synchronization) still gets them.

**After 1.0:**

- The growth of the audit table, and the number of message headers that one member's mailboxes may bring.
- Removing a mailbox is one transaction whose statement may take 300 seconds. That is enough for roughly 190,000 cached messages or 12 GB (estimated from a measurement on 2026-12-29). A larger mailbox can't be removed. Removal in parts must keep the synchronization from the account meanwhile, or old mail counts as new.
- A member can't discard a message that could not be sent. Its content goes after 90 days.
