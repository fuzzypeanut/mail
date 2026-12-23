# PRD 0063 — Mail: retrying a failed send keeps draft edits

Status: **Done** (2026-12-23, implemented and verified in CI). Evidence: [Mail verification](../../VERIFICATION.md#retrying-a-failed-send-prd-0063). A defect fix to the [Mail PRD](0011-mail-proposal.md), which holds the shared context, data and transport boundaries and security obligations.

## Problem

A member can lose edits and send the wrong version of a message:

1. A send fails. Mail marks the submission `failed` and reopens its draft for editing.
2. The member edits the draft, for example to correct an address.
3. The member chooses **Try again** in the outbox.
4. Mail sends the message as it was before the edit, then deletes the draft, including the edit.

`retry` in `src/send.rs` queues the stored message without checking or locking the draft. `deliver` then deletes the draft whatever its state. If the member presses **Send** in the editor after step 3, the API returns the queued old submission as if the edited message had been accepted.

Three related gaps in the same code:

- **Two copies.** A failed message is identified by account and Message-ID. If the member changes the sending account and sends, Mail creates a second submission. The first stays `failed` and **Try again** would send it too.
- **Partial update.** `settle` records the failure and reopens the draft in separate statements. A crash between them leaves the draft locked.
- **Leftover draft.** When a message in Sent resolves an `unknown` submission as `relayed`, its draft is never deleted. It stays stored, hidden from the draft list.

**Evidence.** Found by reading the code at `d29f197`. Not yet reproduced end to end; the first regression test below does that.

## Decision proposed

**Try again** means "send the version that failed". It is allowed only while the draft is unchanged. If the draft has changed, Mail refuses, sends nothing, and points the member to **Edit**, where **Send** uses the current text. Sending the edited draft from the outbox was rejected because the member would not see what is being sent.

## Requirements

| ID | Measurable acceptance criterion | Verification |
|---|---|---|
| R-1 | A failed submission records the revision its draft has when it is reopened. Recording the failure and reopening the draft are one transaction. | Service: revision check. Unit or service: an injected failure between the two leaves neither applied. |
| R-2 | Retrying with an unchanged draft queues the message and sets the draft to `submitted` in one transaction. Saves and attachment changes are then refused with `DRAFT_SUBMITTED`. | Service: fail, retry, attempt to save, one delivery. |
| R-3 | Retrying with a changed draft returns 409 `DRAFT_CHANGED`. Nothing is queued, and the draft and its attachments are unchanged. | Service: fail, edit, retry, no delivery; then send from the draft, one delivery with the edited text. |
| R-4 | Delivery deletes a draft only if it is `submitted`. An `editing` draft is never deleted by the worker. | Service: database check after delivery. |
| R-5 | Sending a draft cancels every other `failed` submission of that draft and removes its stored content. | Service: fail, change account, send; the old submission can't be retried and one message is delivered. |
| R-6 | Resolving `unknown` as `relayed` from the Sent folder also deletes the `submitted` draft. | Service: ambiguous delivery, then the message appears in Sent. |
| R-7 | On `DRAFT_CHANGED` the outbox explains that the draft was edited and offers **Edit**. If the draft is open in the editor when a retry starts, its text stays visible and the editor says that the message is being sent. | Browser: both paths, in light and dark themes and with the keyboard. |

If the draft was discarded, **Try again** still sends the stored message, as today.

## Contract and migration

- `mail.openapi.json` adds the `DRAFT_CHANGED` response to `/submission/retry`.
- One forward-only migration adds the recorded draft revision. Submissions that failed before it have none; if their draft still exists, a retry returns `DRAFT_CHANGED`, because Mail can't tell whether it was edited.

## Out of scope

- Version history for drafts.
- Letting a member edit the draft of an `unknown` submission.
