# PRD 0064 — Mail: consistent send authority

Status: **Done** (2026-12-23, implemented and verified in CI). Evidence: [Mail verification](../../VERIFICATION.md#send-permission-prd-0064). A defect fix to [Mail increment 4](0046-mail-automation-and-collaboration.md) (M4-04 and M4-05). The [Mail PRD](0011-mail-proposal.md) holds the shared context and security obligations.

## Problem

A member whose full access to a shared mailbox comes only from a group can press **Accept**, **Maybe** or **Decline** on a meeting invitation. Mail answers 202 and the reply waits in the outbox forever. The organizer never receives it, and the member is not told.

Group access does not allow sending, because delivery runs later without a live membership check. `/send` and scheduling enforce this. `respond_invitation` in `src/send.rs` checks only for full access, which includes group access. The worker then skips the reply on every pass without recording a reason.

The worker skips any submission whose sender has lost permission, so two other cases also wait without an explanation:

- a queued or scheduled message whose sender's individual access was withdrawn
- a message retried through `/submission/retry`, which does not check send permission

There is also a delayed risk. If the member later gains individual access, a reply queued months earlier is sent at once.

**Evidence.** On 2026-12-22 the worker's own claim query at `d29f197` was run against PostgreSQL 16 with the Mail schema. With one submission from the owner and one from a member with a full group grant, it claimed only the owner's. The other stayed `queued` with no attempts and no error.

## Decision

The existing rule does not change: sending needs ownership, organization-wide full sharing or an individual full grant. This PRD applies it everywhere and makes a refusal visible.

## Requirements

| ID | Measurable acceptance criterion | Verification |
|---|---|---|
| R-1 | `/invitation/respond` returns 403 `SEND_NOT_PERMITTED` without send permission and creates no submission. | Service, group phase: refusal and no new row. Owner and individual full delegate still succeed. |
| R-2 | `/submission/retry` returns 403 `SEND_NOT_PERMITTED` without current send permission and leaves the submission unchanged. | Service: fail, withdraw the grant, retry. |
| R-3 | A due submission whose sender lacks send permission becomes `failed` with `SEND_NOT_PERMITTED` within 10 seconds. No SMTP connection is made, and any draft is reopened. The outcome is audited without content. | Service: schedule, withdraw the grant, wait; check status, audit and SMTP connection count. |
| R-4 | Submissions already stuck when the fix is installed become `failed` under R-3. None is sent automatically, even if permission is granted later. | Service: seed a stuck row, start Mail, then grant access; no delivery. |
| R-5 | A submission waits, as today, while the owner's or sender's background authorization is denied or older than 30 days. It is not failed for that reason. | Service: expire the authorization, observe `queued`, renew, one delivery. |
| R-6 | The reader disables the reply buttons when the account's `send` value is false, and shows the existing `SEND_NOT_PERMITTED` explanation. | Browser: group delegate and owner, with the explanation available to a screen reader. |
| R-7 | One shared definition of send permission is used by the API checks and the worker. | Review, plus a service table covering owner, organization full and read, individual full and read, group full, and other organization. |

## Contract and migration

`mail.openapi.json` documents the 403 response on `/invitation/respond` and `/submission/retry`. No schema change is expected.

## Out of scope

- Sending through group access. It would need a membership check that the worker can make at delivery time, which is a separate decision about the Authorization contract.
- Preventing more than one reply to the same invitation.
