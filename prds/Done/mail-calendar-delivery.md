# Mail scheduling delivery capability — `org.example.mail.scheduling` 1.0.0

Status: **approved contract (owner approval with amendments, 2026-12-07).** Mail owns this capability and its authoritative OpenAPI artifact, [`components/mail/mail-scheduling.openapi.json`](../../mail-scheduling.openapi.json). Calendar consumes this exact contract. It adds no platform service, transport, Gateway destination, Authorization mechanism or manifest schema change. Calendar keeps working without Mail, using manual attendees, local reminders and its visible pending and failed states.

## Existing Mail submission interface

All routes are under `/api/v1/plugins/org.example.mail` and authorized as `org.example.mail.mailbox` through Gateway delegation (`mail.openapi.json`).

| Operation | Behavior |
| --- | --- |
| `POST /drafts`, `PUT /draft` | Revisioned drafts with recipients, subject, sanitized HTML and attachments. |
| `POST /send` `{draft, revision, sendAt?}` | Checks the actor's access to the draft's account. The actor must own the account, or hold organization-wide full sharing or an **individual** Full grant (`can_send`); group-derived access returns `SEND_NOT_PERMITTED`. Builds MIME and stores a `submission` keyed by the unique pair (account, Message-ID). Returns 202. |
| `GET /submissions` | The actor's recent submissions: `queued`, `scheduled`, `sending`, `relayed`, `failed`, `unknown`, `cancelled`, with `errorCode` and `attempts`. |
| `POST /submission/cancel?id=` | Cancels while queued or scheduled (undo window). |
| `POST /submission/retry?id=` | Requeues `failed`. `unknown` requeues only with `confirmPossibleDuplicate: true`. |
| `POST /invitation/respond` | Builds an RFC 5546 REPLY for an invitation in the actor's mailbox and queues it through the same pipeline. |

The worker submits over TLS SMTP to the account's operator-approved destination. `relayed` means the submission server accepted the message; Mail does not process DSNs. Mail's audit records actor, submission ID and outcome, never content.

## Binding and call path

Mail declares the capability under `capabilities.provided` on its `mailbox` route with this OpenAPI artifact. Calendar declares it under `capabilities.consumed` with `range: ">=1.0.0 <2.0.0"`, `optional: true` and a contract copy, exactly as Mail consumes `org.example.contacts.lookup`. The Registry binds per organization, so Calendar and Mail must be installed in the same organization. Persistent owner-dev now has both in the unified `owner-contacts` organization, so the binding resolves there once a Calendar release consumes it. The older separate `owner-mail` and `owner-calendar` organizations do not bind.

Calendar's browser module calls Mail through the Shell Gateway with the member's own session, only after a deliberate member action (Send invitations, Send update, Cancel event, Send response). The member therefore also needs the `org.example.mail.mailbox` route permission. Mail re-authorizes the member, organization and sending account on every call. There is no workload-to-workload credential, background sending without a member action, or new Gateway destination.

## Operations

### 1. `GET /scheduling/senders` — canonical sender identity

Returns `{items: [{accountId, address, displayName}]}`: accounts in the current organization that the member owns, or may send from through organization-wide full sharing or an individual full grant. Group-derived and read-only access never qualify. The canonical sender identity is the pair (platform actor, Mail account authorized for sending). Calendar stores `accountId` and `address` as the event's organizer identity.

### 2. `POST /scheduling/messages` — submit

```json
{"operationId": "uuid", "accountId": "uuid", "method": "REQUEST|CANCEL|REPLY",
 "recipients": ["a@example.test"], "subject": "…", "note": "plain text, ≤ 4096",
 "calendar": "BEGIN:VCALENDAR… (≤ 256 KiB)"}
```

**Sending authorization.** Mail requires the account to be a current sender identity of the member (the `can_send` rule). Otherwise it returns 403 `SEND_NOT_PERMITTED`. Calendar decides who is invited; Mail decides whether this member may send from this address. The delivery worker rechecks the same authority before each transport attempt.

**Validation** (400 `INVALID_SCHEDULING_MESSAGE` unless noted). Mail parses the calendar with a bounded reader: at most 5,000 unfolded lines of at most 8 KiB, nesting depth 8, 256 KiB total, no control characters other than tab, CR and LF.

- Exactly one `VCALENDAR`. Its `METHOD` equals `method`. Only `VEVENT`, `VTIMEZONE`, `STANDARD` and `DAYLIGHT` components are allowed; `VALARM`, `VTODO`, `VJOURNAL` and `VFREEBUSY` are rejected, so personal alarms never leave the member's calendar.
- 1–100 `VEVENT` components, all with the same non-empty `UID` (≤ 255 characters) and a `DTSTAMP` in UTC form.
- **Recurrence identifiers.** At most one component without `RECURRENCE-ID` (the series). Each `RECURRENCE-ID` is a valid DATE or DATE-TIME and unique within the object.
- **Organizer.** Every component has one `ORGANIZER` with the same `mailto:` address. For REQUEST and CANCEL it equals the sender address; otherwise 400 `SENDER_IDENTITY_MISMATCH`.
- **Attendee identities.** For REPLY, every component has exactly one `ATTENDEE`, equal to the sender address (otherwise `SENDER_IDENTITY_MISMATCH`), with `PARTSTAT` `ACCEPTED`, `TENTATIVE` or `DECLINED`.
- **Intended recipients.** 1–300 valid addresses, unique ignoring case. For REQUEST and CANCEL each recipient is an `ATTENDEE` of some component and is not the sender; otherwise 400 `RECIPIENT_NOT_PARTICIPANT`. For REPLY the recipients are exactly the organizer.

**Recipient privacy and redaction.** REQUEST and CANCEL recipients are delivered as blind recipients: envelope only, never in visible headers, so no recipient learns another from the message headers. Who appears in the calendar data is Calendar's decision; to withhold a guest list, Calendar submits per-recipient operations whose calendar data lists only that attendee. The message body is the caller's plain-text `note` plus the `text/calendar; method=…` part; Mail adds no event details, tracking or remote content. Status responses carry identifiers and states only. Audit records carry actor, operation outcome and submission ID, never subjects, addresses or calendar content.

**Operation identity and idempotency.** Calendar creates `operationId` once and persists it before the first call. Mail stores the operation durably with the request's SHA-256 digest, in the same transaction as the submission, keyed by (organization, member, operationId). The digest covers `accountId`, `method`, recipients (lowercased, in order), `subject`, `note` and `calendar` exactly as sent. The Message-ID is random per operation and never derived from `operationId`.

- A replay with the same digest returns 200 with the operation in its **current** state. It never queues anything, so a replay cannot resurrect a `cancelled`, `failed` or `unknown` submission. This holds across Mail restarts and transport retries because the operation and digest are persisted before acceptance and never change.
- A replay with a different digest returns 409 `OPERATION_CONFLICT`.
- **Isolation.** Operation identifiers are scoped to the calling member and organization. The same `operationId` from another member, or in another organization, is an independent operation and can neither read nor control the first. Lookups also require current send authority on the operation's account; otherwise 404 `OPERATION_NOT_FOUND`.

**Response.** 202 `{operationId, accountId, method, submission: {id, status, errorCode, attempts, updatedAt}}`.

### 3. `GET /scheduling/message?operation=` — status

Returns the same object, scoped as above. Calendar maps the statuses:

| Mail status | Calendar delivery state |
| --- | --- |
| `queued`, `scheduled`, `sending` | Pending |
| `relayed` | Sent (accepted by the submission server, not proof of delivery) |
| `failed` + `errorCode` | Failed, with an actionable message. Offer deliberate resubmission. |
| `unknown` | Possibly sent. Resubmission requires duplicate-risk confirmation. |
| `cancelled` | Not sent (cancelled in Mail's Outbox). Terminal for this operation; a new attempt uses a new `operationId`. |
| 404 `OPERATION_NOT_FOUND` | Never accepted. Calendar may submit with the same `operationId`. |
| Capability unbound, 503 or network error | Mail unavailable. Keep attendees pending; never fall back to another transport. |

### 4. `POST /scheduling/message/resubmit?operation=` — deliberate resubmission

Body `{confirmPossibleDuplicate?: boolean}`. This is the only way to send an operation again, and it is called only after an explicit member action.

- `failed`: requeued without confirmation.
- `unknown`: requires `confirmPossibleDuplicate: true`; otherwise 409 `DUPLICATE_RISK_UNCONFIRMED`. Calendar must show the possible duplicate before asking.
- Any other status, including `cancelled`: 409 `RESUBMIT_NOT_ALLOWED`.

Send authority is rechecked. The same operation, Message-ID and stored message are reused, so the digest stays consistent.

**Automatic transport retries vs deliberate resubmission.** Mail's worker retries automatically only when the server cannot have accepted the message: connection, TLS or timeout failures before the message data, or an explicit temporary (4xx) refusal, with exponential backoff and at most 8 attempts. If the connection ends after the message data without a server reply, or a worker stops after committing the data phase, the outcome is `unknown`, and Mail never retries it automatically. Authentication, policy and permanent rejections fail immediately. Everything beyond that is a deliberate, member-authorized resubmission through operation 4.

### 5. `GET /scheduling/replies?after=&limit=` — RSVP processing

Returns `{items, next}`. Each item is `{cursor, accountId, organizer, uid, recurrenceId: {value, tzid} | null, sequence, dtstamp, attendee, partstat, receivedAt, assurance: "unverified-email"}`.

**Extraction** happens when Mail caches a message body from an **Inbox** folder. It is bounded and produces data only. Mail takes the first `text/calendar` part of at most 64 KiB with `METHOD:REPLY` and reads at most 20 `VEVENT` components with the same bounded reader. A component yields an entry only if all of the following hold:

- It has exactly one `ATTENDEE`, and that attendee equals the message's From address.
- Its `ORGANIZER` equals the receiving account's address.
- `PARTSTAT` is `ACCEPTED`, `TENTATIVE` or `DECLINED`.
- It has a valid `UID`, UTC `DTSTAMP`, optional `SEQUENCE` and optional valid `RECURRENCE-ID`.

Everything else in the message is ignored, including summary, times, location, other attendees, comments and attachments. Each message component is recorded once, even if the message is fetched again.

**Durable, replay-safe cursor.** Positions come from one counter row updated inside the extracting transaction. Its lock is held until commit, so positions become visible in increasing order with no later insert behind an already-read position. Requests with the same `after` return the same entries. Entries are removed only with their account, or after 180 days. The endpoint shows entries only for the member's **current** sender identities. `next` is the last returned cursor, or the request cursor when no newer entry exists.

**Unverified email claims.** Email REPLY messages are not authenticated; Mail performs no DKIM, ARC or S/MIME evaluation. Every entry carries `assurance: "unverified-email"`, and Calendar labels these responses as received by email, unverified.

**Calendar application rules (consumer obligations).** Calendar applies an entry only when all of the following hold:

- `uid` belongs to an event whose stored organizer identity is this member and `accountId`/`organizer`.
- `attendee` is already on that event (or that occurrence).
- `sequence` and `dtstamp` are not older than the stored response.

An entry may change **only that attendee's participation status** for that event or occurrence. It must never change event ownership, organizer, times, recurrence, location, description, other attendees, or sharing and resource permissions. Response permission stays separate from event edit permission.

## Failure handling summary

Every failure is explicit and fails closed:

- Mail absent or unbound
- Member not permitted to send
- Sender identity or recipient mismatch
- Malformed or oversize iCalendar
- Conflicting operation replay
- Transient transport failure: automatic retry with backoff, only while nothing was transmitted
- Permanent rejection
- Ambiguous acceptance: confirmed resubmission only

No path silently drops a message, resurrects a cancelled one, or sends twice without the member's explicit confirmation.

## Out of scope

- A Calendar SMTP or IMAP client, or any other transport.
- Background or scheduled sending without a member action.
- DSN processing and sender authentication of incoming replies.
- Cross-organization delivery.
- Changes to the platform manifest schema, the Gateway or Authorization.
- **Incoming invitation import into Calendar.** Importing REQUEST and CANCEL messages received by Mail into Calendar is tracked as the next interoperability increment. Mail's existing respond flow covers attendees until then.

## Acceptance

**Mail provider (service suite against real Authorization, PostgreSQL and a TLS mail server):**

- The sender list excludes group-derived and read-only accounts.
- 403 for a non-sender account.
- ORGANIZER, ATTENDEE, recipient, METHOD, UID, RECURRENCE-ID, component and size validation.
- Blind REQUEST recipients, observed at the receiving server.
- Same-digest replay returns the current state without requeueing, including after cancel.
- Conflicting replay returns 409.
- Operation isolation between members and organizations.
- Resubmission after `failed`; `unknown` requires confirmation.
- Operation state and digest survive a Mail restart.
- REPLY extraction: forged and mismatched replies ignored; cursor paging and replay; denial for non-senders.
- Audit records contain no content.

**Calendar consumer (Calendar Increment 3, separate assignment):**

- Mail absent keeps attendees pending.
- Delivery through the synthetic mail service.
- Retry after Calendar restart reuses the operation ID.
- Accept, tentative and decline from a second synthetic account update that attendee once.
- Stale-sequence reply ignored.
- No reply changes event details.

**Signed qualification:** Compose and Restricted K3s with both applications in one organization, after coordinated integration authorization.
