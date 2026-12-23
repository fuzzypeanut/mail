# PRD 0062 — Mail: bounded Sent-copy reconciliation

Status: **Done** (2026-12-23, implemented and verified in CI). Evidence: [Mail verification](../../VERIFICATION.md#bounded-sent-copy-reconciliation-prd-0062). A defect fix to the [Mail PRD](0011-mail-proposal.md), which holds the shared context, data and transport boundaries and security obligations. The limits below were implemented as proposed; the owner has not separately confirmed them.

## Problem

After a message is sent, Mail looks for it in the account's Sent folder. If it never appears, Mail should give up after 10 minutes and record the copy as `missing`. It never does. Mail logs in to the IMAP server again every few seconds, for as long as the account owner's background authorization lasts.

`reconcile` in `src/send.rs` measures the 10 minutes from `submission.updated_at`, but sets `updated_at` to the current time after every pass that finds nothing. The cutoff can't be reached while the worker is running.

Consequences:

- A refused password is retried in the same loop. Sync stops after an authentication failure (`status='credentials'`); reconciliation does not. The provider may rate-limit or lock the account.
- An `unknown` submission whose message never reached Sent is looked up in the same way.
- Eight such rows can fill every pass (`LIMIT 8`), and each lookup delays delivery, which runs in the same loop ([PRD 0065](0065-mail-delivery-isolation.md)).
- `GET /submissions` lists a sent message for a day after `updated_at`, so an affected message never leaves the list.

**Evidence.** On 2026-12-22 the worker's own SQL at `d29f197` was run against PostgreSQL 16 with the Mail schema. A row last updated 9 minutes 59 seconds earlier stayed `pending` and never became stale over four passes. The loop has not been observed against a live IMAP server.

A related defect is hidden by this one. `/submission/retry` and scheduling `resubmit` queue a message again without resetting `sent_copy`. If it is already `missing` or `not-applicable`, the resent message is never looked up or appended to Sent. Fixing the cutoff alone would make this common.

## Requirements

| ID | Measurable acceptance criterion | Verification |
|---|---|---|
| R-1 | Reconciliation keeps its own start time, next-attempt time and failure count. A pass that changes neither `status` nor `sent_copy` leaves `updated_at` unchanged. | Service: `updatedAt` is identical across at least three passes that find nothing. |
| R-2 | A copy not found by a successful lookup at least 10 minutes after the start becomes `missing`, with at most 8 successful lookups before that. This applies to `relayed` and `unknown`. An `unknown` submission stays `unknown`. | Service, with a shortened test clock: state and IMAP login count for both statuses. |
| R-3 | After a connection failure the next attempt waits 1 minute, doubling to at most 1 hour. After 7 days without a successful connection the copy becomes `missing`. | Unit: schedule. Service: login count with the IMAP server stopped. |
| R-4 | An authentication failure sets the account to `credentials`. Reconciliation makes no further login for that account until its credentials are updated, then starts again with a new start time. | Service: change the password on the server, count logins, restore, expect `reconciled`. |
| R-5 | `/submission/retry` and scheduling `resubmit` reset `sent_copy` to `pending` and clear the reconciliation times and failure count. | Service: resend an `unknown` submission whose copy is `missing`, then one whose copy is `not-applicable`; the resent message is reconciled in Sent. |
| R-6 | A `relayed` submission in a final Sent-copy state keeps neither `raw` nor `copy`. An `unknown` one keeps `raw`, so it can still be resent. | Service: database check for each final state. |

Existing behavior stays: a copy is appended only for a `relayed` submission on an `append` account, never for an `unknown` one, and finding the message in Sent still resolves `unknown` as `relayed`.

## Migration

One forward-only migration adds the reconciliation columns and replaces the `submission_reconcile` index, which does not cover `unknown`. Rows still being reconciled start their clock when the migration runs.

## Out of scope

- Running reconciliation separately from delivery ([PRD 0065](0065-mail-delivery-isolation.md)).
- Telling the member that no Sent copy was found.
