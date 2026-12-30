//! Durable message submission with duplicate-send prevention and Sent reconciliation.
//!
//! A submission is keyed by its account and stable Message-ID, so repeated send requests for one draft
//! create one SMTP transaction. The worker commits `phase='data'` before transmitting the body. A worker
//! that dies after that point leaves an ambiguous outcome, which is reported as `unknown` and never
//! retried automatically.

use std::{sync::{Arc, atomic::{AtomicBool, Ordering::Relaxed}}, time::Duration};
use axum::{body::Bytes, extract::{Query, State}, http::{HeaderMap, StatusCode}, response::IntoResponse, Json};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use uuid::Uuid;
use crate::{App, access, Actor, BACKGROUND_AUTHORIZED, background, Fault, Reply, INVALID, MISSING, actor, accounts, audit, body, content, drafts, imap, invite, messages, routing::{self, authority::{Granted, Sending}},
    mime::{self, Mailbox}, net::Failure, ok, smtp, turns::{Candidate, Turns}};

const MAX_ATTEMPTS: i32 = 8;

/// Deliveries at the same time: in this process, and per SMTP host and per account across all replicas.
const DELIVERIES: usize = 8;
const PER_HOST: i64 = 4;
/// How many of both the messages of applications may have, so that their backlog leaves room for what members send.
const APPLICATIONS: i64 = 4;
const APPLICATIONS_PER_HOST: i64 = 2;
/// Message content held by all deliveries of this process together, in KiB.
const CONTENT_KIB: u32 = 64 * 1024;
/// The part of it that Sent copies may take, in KiB, so that a server that hangs with them does not hold up the deliveries.
/// One copy that is larger goes alone.
const COPIES_KIB: u32 = CONTENT_KIB / 2;
/// The claim's lifetime once the body may be on its way: longer than `smtp::BODY_LIMIT`.
const BODY_CLAIM: i64 = 6 * 60;

/// Time limits of a delivery. Tests may shorten them; nothing can lengthen them.
pub struct Limits {
    /// A claim that is not renewed for this long is recovered.
    pub claim: Duration,
    /// All steps before the message body.
    envelope: Duration,
    content: Arc<tokio::sync::Semaphore>,
    /// A part of `content`. Ask for it first.
    copies: tokio::sync::Semaphore,
}
impl Limits {
    pub fn from_env() -> Limits {
        let limit = |name, most: u64| Duration::from_secs(std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(most).clamp(3, most));
        Limits { claim: limit("FP_MAIL_TEST_CLAIM_SECONDS", 120), envelope: limit("FP_MAIL_TEST_ENVELOPE_SECONDS", 300),
            content: Arc::new(tokio::sync::Semaphore::new(CONTENT_KIB as usize)),
            copies: tokio::sync::Semaphore::new(COPIES_KIB as usize) }
    }
}

impl Limits {
    /// Wait for room for content of this size among all that is on its way out: deliveries and copies for Sent.
    async fn room(&self, size: i32) -> Option<tokio::sync::SemaphorePermit<'_>> {
        self.content.acquire_many((size.max(0) as u32).div_ceil(1024).clamp(1, CONTENT_KIB)).await.ok()
    }
}

/// A copy that a lookup does not find this long after the search started is missing.
const RECONCILE_WINDOW: i64 = 10 * 60;
/// How long one lookup may take, with storing the copy.
const SEARCH_TIME: Duration = Duration::from_secs(120);
/// How many accounts' last searches are remembered for the order of the next ones.
const SERVED: usize = 1000;
/// Without a successful connection for this long, the search ends.
const RECONCILE_GIVE_UP: i64 = 7 * 24 * 60 * 60;
/// Queues a submission's Sent-copy search from the beginning. Whoever was working on the row loses its claim, and the pauses
/// of `put_back` start again from the shortest.
pub const RECONCILE_RESET: &str = "put_back=0, sent_copy='pending', reconcile_since=clock_timestamp(),
    reconcile_next=clock_timestamp() + interval '2 seconds', reconcile_failures=0, claim=NULL, lease_until=NULL";

/// Seconds until the next lookup after one that found nothing `elapsed` seconds into the search. The gap doubles the
/// elapsed time and the last lookup falls on the end of the window, so a search makes at most 8 lookups before it.
fn next_lookup(elapsed: i64) -> i64 {
    elapsed.max(5).min((RECONCILE_WINDOW - elapsed).max(1))
}

/// Seconds until the next attempt after `failures` consecutive connection failures: 1 minute, doubling to 1 hour.
fn next_connection(failures: i32) -> i64 {
    (60i64 << (failures - 1).clamp(0, 6)).min(60 * 60)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Send { draft: Uuid, revision: i64, send_at: Option<chrono::DateTime<chrono::Utc>> }

fn submission_json(row: &sqlx::postgres::PgRow) -> Value {
    json!({
        "id": row.get::<Uuid,_>("id"), "accountId": row.get::<Uuid,_>("account_id"), "draftId": row.get::<Option<Uuid>,_>("draft_id"),
        "subject": row.get::<String,_>("subject"), "status": row.get::<String,_>("status"), "sentCopy": row.get::<String,_>("sent_copy"),
        "errorCode": row.get::<Option<String>,_>("error_code"), "notBefore": row.get::<chrono::DateTime<chrono::Utc>,_>("not_before"),
        "attempts": row.get::<i32,_>("attempts"), "createdAt": row.get::<chrono::DateTime<chrono::Utc>,_>("created_at"),
        "updatedAt": row.get::<chrono::DateTime<chrono::Utc>,_>("updated_at"), "recipients": row.get::<Vec<String>,_>("envelope_to").len(),
    })
}

/// The draft of a delivered message. One that is being edited again is a different message and stays.
const DELETE_SENT_DRAFT: &str = "DELETE FROM draft WHERE id=$1 AND state='submitted'";

const SUBMISSION: &str = "id,account_id,draft_id,subject,status,sent_copy,error_code,not_before,attempts,created_at,updated_at,envelope_to";

pub async fn send(State(app): State<Arc<App>>, headers: HeaderMap, bytes: Bytes) -> Reply {
    let who = actor(&app, &headers).await?;
    let request: Send = body(&headers, &bytes)?;
    // A large message needs a good part of Mail's memory while it is put together: its attachments, and the message itself.
    let size: i64 = sqlx::query_scalar("SELECT coalesce(sum(a.size),0)::int8 FROM draft_attachment a JOIN draft d ON d.id=a.draft_id
        WHERE d.id=$1 AND d.organization=$2 AND d.actor=$3").bind(request.draft).bind(&who.organization).bind(who.id).fetch_one(&app.db).await?;
    let _space = content::reading(who.id, (size.max(0) as usize).saturating_mul(5) / 4).await?;
    let mut tx = app.db.begin().await?;
    let draft = drafts::owned(&mut *tx, &who, request.draft, true).await?;
    let existing = sqlx::query(&format!("SELECT {SUBMISSION} FROM submission WHERE account_id=$1 AND message_id=$2 AND status NOT IN ('cancelled','failed')"))
        .bind(draft.account_id).bind(&draft.message_id).fetch_optional(&mut *tx).await?;
    if draft.state != "editing" {
        // A repeated send request for the same message returns the original submission.
        return existing.map_or(Err(drafts::SUBMITTED), |existing| ok(submission_json(&existing)));
    }
    if draft.revision != request.revision { return Err(crate::STALE) }
    let account = crate::access::account_in(&mut *tx, &who, draft.account_id, crate::access::Level::Full).await?;
    access::require_send(&mut *tx, &who, account.id).await?;
    let recipients: Vec<String> = draft.to_addresses.0.iter().chain(draft.cc_addresses.0.iter()).chain(draft.bcc_addresses.0.iter())
        .map(|m| m.address.clone()).collect();
    if recipients.is_empty() { return Err(Fault(StatusCode::BAD_REQUEST, "RECIPIENT_REQUIRED", "Add at least one recipient.")) }
    if recipients.len() > 300 { return Err(Fault(StatusCode::BAD_REQUEST, "TOO_MANY_RECIPIENTS", "Send to at most 300 recipients.")) }
    let incomplete: i64 = sqlx::query_scalar("SELECT count(*) FROM draft_attachment WHERE draft_id=$1 AND received < size").bind(draft.id).fetch_one(&mut *tx).await?;
    if incomplete > 0 { return Err(Fault(StatusCode::CONFLICT, "ATTACHMENT_UPLOADING", "Wait for attachments to finish uploading.")) }
    // The content is stored twice, with its attachments as text, which is a third longer.
    crate::storage::message(&mut tx, &who, (size + draft.html.len() as i64) * 8 / 3).await?;
    let mut attachments = Vec::new();
    for row in sqlx::query("SELECT id, filename, content_type, content_id FROM draft_attachment WHERE draft_id=$1 ORDER BY created_at, id")
        .bind(draft.id).fetch_all(&mut *tx).await? {
        let data = content::read(&mut tx, "draft_attachment", "data", row.get(0)).await?.ok_or(crate::UNAVAILABLE)?;
        attachments.push((row.get::<String,_>(1), row.get::<String,_>(2), data, row.get::<Option<String>,_>(3)));
    }
    let from = account.sender();
    let message = mime::Outgoing {
        from: &from, to: &draft.to_addresses.0, cc: &draft.cc_addresses.0, bcc: &draft.bcc_addresses.0, subject: &draft.subject,
        html: &draft.html, message_id: &draft.message_id, in_reply_to: draft.in_reply_to.as_deref(), refs: &draft.refs,
        date: request.send_at.unwrap_or_else(chrono::Utc::now).timestamp(), attachments, extra_parts: vec![], automatic: None,
    };
    let now = chrono::Utc::now();
    // A short delay is an undo window (queued and cancellable); a later time is a scheduled send.
    let not_before = request.send_at.filter(|at| *at > now);
    if not_before.is_some_and(|at| at > now + chrono::Duration::days(366)) { return Err(INVALID) }
    let scheduled = not_before.filter(|at| *at > now + chrono::Duration::seconds(30));
    let id = Uuid::new_v4();
    let row = sqlx::query(&format!("INSERT INTO submission (organization,actor,id,account_id,draft_id,message_id,subject,envelope_from,envelope_to,status,not_before)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,coalesce($11,clock_timestamp()))
        ON CONFLICT (account_id,message_id) DO UPDATE SET status=excluded.status, raw=NULL, copy=NULL, not_before=excluded.not_before,
            envelope_to=excluded.envelope_to, subject=excluded.subject, attempts=0, phase='none', error_code=NULL, updated_at=clock_timestamp(),
            draft_id=excluded.draft_id, draft_revision=NULL, {RECONCILE_RESET}
        WHERE submission.status IN ('cancelled','failed') RETURNING {SUBMISSION}"))
        .bind(&who.organization).bind(who.id).bind(id).bind(account.id).bind(draft.id).bind(&draft.message_id).bind(&draft.subject)
        .bind(&account.email).bind(&recipients).bind(if scheduled.is_some() { "scheduled" } else { "queued" }).bind(not_before)
        .fetch_optional(&mut *tx).await?.ok_or(crate::CONFLICT)?;
    for (column, bcc) in [("raw", false), ("copy", true)] {
        let content = mime::assemble(&message, bcc).map_err(|_| crate::UNAVAILABLE)?;
        content::write(&mut tx, row.get("id"), column, &content).await?;
    }
    sqlx::query("UPDATE draft SET state='submitted', updated_at=clock_timestamp() WHERE id=$1").bind(draft.id).execute(&mut *tx).await?;
    // A failed attempt from another account must not send this draft a second time.
    sqlx::query("UPDATE submission SET status='cancelled', raw=NULL, copy=NULL, updated_at=clock_timestamp() WHERE draft_id=$1 AND status='failed'")
        .bind(draft.id).execute(&mut *tx).await?;
    // Audit inside the transaction: nothing after the commit may turn an accepted message into an error response.
    audit(&mut *tx, &who, if scheduled.is_some() { "submission.schedule" } else { "submission.queue" }, Some(row.get("id")), "success").await?;
    tx.commit().await?;
    app.wake.notify_waiters();
    Ok((StatusCode::ACCEPTED, Json(submission_json(&row))).into_response())
}

pub async fn list(State(app): State<Arc<App>>, headers: HeaderMap) -> Reply {
    let who = actor(&app, &headers).await?;
    let rows = sqlx::query(&format!("SELECT {SUBMISSION} FROM submission WHERE organization=$1 AND actor=$2 AND
        (status NOT IN ('relayed','cancelled') OR updated_at > clock_timestamp() - interval '1 day') ORDER BY created_at DESC LIMIT 100"))
        .bind(&who.organization).bind(who.id).fetch_all(&app.db).await?;
    ok(json!({"items": rows.iter().map(submission_json).collect::<Vec<_>>()}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target { id: Uuid }

/// Cancel a queued or scheduled submission that has not started. The draft returns to editing.
pub async fn cancel(State(app): State<Arc<App>>, headers: HeaderMap, Query(target): Query<Target>) -> Reply {
    let who = actor(&app, &headers).await?;
    let mut tx = app.db.begin().await?;
    let row = sqlx::query("UPDATE submission SET status='cancelled', raw=NULL, copy=NULL, updated_at=clock_timestamp()
        WHERE id=$1 AND organization=$2 AND actor=$3 AND status IN ('queued','scheduled') AND (lease_until IS NULL OR lease_until < clock_timestamp())
        RETURNING draft_id").bind(target.id).bind(&who.organization).bind(who.id).fetch_optional(&mut *tx).await?;
    let Some(row) = row else {
        let status: Option<String> = sqlx::query_scalar("SELECT status FROM submission WHERE id=$1 AND organization=$2 AND actor=$3")
            .bind(target.id).bind(&who.organization).bind(who.id).fetch_optional(&mut *tx).await?;
        return Err(match status.as_deref() {
            None => MISSING,
            Some("failed") => Fault(StatusCode::CONFLICT, "NOT_SENT", "This message was not sent."),
            Some(_) => Fault(StatusCode::CONFLICT, "ALREADY_SENDING", "This message is already being sent and can no longer be cancelled."),
        });
    };
    if let Some(draft) = row.get::<Option<Uuid>,_>(0) {
        sqlx::query("UPDATE draft SET state='editing', revision=revision+1, updated_at=clock_timestamp() WHERE id=$1").bind(draft).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    audit(&app.db, &who, "submission.cancel", Some(target.id), "success").await?;
    ok(json!({"cancelled": true, "draftId": row.get::<Option<Uuid>,_>(0)}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Retry { #[serde(default)] confirm_possible_duplicate: bool }

const RETRY_NOT_ALLOWED: Fault = Fault(StatusCode::CONFLICT, "RETRY_NOT_ALLOWED", "This message cannot be sent again from here.");

/// Explicitly send the stored message again after a failure or an ambiguous outcome. Ambiguous outcomes require
/// confirmation. A failed message is sent again only while its draft is as the failure left it: the draft is then locked
/// until the outcome is known. A draft that was edited is sent from the editor instead, where the member sees it.
pub async fn retry(State(app): State<Arc<App>>, headers: HeaderMap, Query(target): Query<Target>, bytes: Bytes) -> Reply {
    let who = actor(&app, &headers).await?;
    let request: Retry = body(&headers, &bytes)?;
    let mut tx = app.db.begin().await?;
    let draft: Option<Uuid> = sqlx::query_scalar("SELECT draft_id FROM submission WHERE id=$1 AND organization=$2 AND actor=$3")
        .bind(target.id).bind(&who.organization).bind(who.id).fetch_optional(&mut *tx).await?.ok_or(MISSING)?;
    // Lock the draft before the submission, in the order `send` uses.
    let draft = match draft {
        Some(id) => sqlx::query("SELECT id, state, revision FROM draft WHERE id=$1 FOR UPDATE").bind(id).fetch_optional(&mut *tx).await?,
        None => None,
    };
    let row = sqlx::query("SELECT status, raw IS NOT NULL, draft_revision, account_id FROM submission WHERE id=$1 FOR UPDATE")
        .bind(target.id).fetch_optional(&mut *tx).await?.ok_or(MISSING)?;
    let status: String = row.get(0);
    if !row.get::<bool,_>(1) || !(status == "failed" || (status == "unknown" && request.confirm_possible_duplicate)) { return Err(RETRY_NOT_ALLOWED) }
    access::require_send(&mut *tx, &who, row.get(3)).await?;
    if let Some(draft) = draft.filter(|_| status == "failed") {
        if draft.get::<String,_>(1) != "editing" || row.get::<Option<i64>,_>(2) != Some(draft.get(2)) {
            return Err(Fault(StatusCode::CONFLICT, "DRAFT_CHANGED", "You edited this message after it failed. Open the draft to send the current version."));
        }
        sqlx::query("UPDATE draft SET state='submitted', updated_at=clock_timestamp() WHERE id=$1").bind(draft.get::<Uuid,_>(0)).execute(&mut *tx).await?;
    }
    sqlx::query(&format!("UPDATE submission SET status='queued', phase='none', attempts=0, error_code=NULL, not_before=clock_timestamp(),
        updated_at=clock_timestamp(), draft_revision=NULL, {RECONCILE_RESET} WHERE id=$1")).bind(target.id).execute(&mut *tx).await?;
    audit(&mut *tx, &who, "submission.retry", Some(target.id), &status).await?;
    tx.commit().await?;
    app.wake.notify_waiters();
    ok(json!({"queued": true}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Respond { message: Uuid, response: String }

/// Answer a meeting invitation with an iTIP REPLY sent through the same submission pipeline.
pub async fn respond_invitation(State(app): State<Arc<App>>, headers: HeaderMap, bytes: Bytes) -> Reply {
    let who = actor(&app, &headers).await?;
    let request: Respond = body(&headers, &bytes)?;
    let partstat = match request.response.as_str() { "accept" => "ACCEPTED", "tentative" => "TENTATIVE", "decline" => "DECLINED", _ => return Err(INVALID) };
    let (located, raw) = messages::raw(&app, &who, request.message).await?;
    // A member who can only read the mailbox gets the same explanation as one whose full access comes from a group.
    let account = access::account(&app, &who, located.account_id, access::Level::Read).await?;
    access::require_send(&app.db, &who, account.id).await?;
    let message = mime::parse(&raw).ok_or(INVALID)?;
    let calendar = message.parts().find(|p| p.is_content_type("text", "calendar")).and_then(|p| p.text()).ok_or(INVALID)?.into_owned();
    let stamp = chrono::Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    let (ics, organizer, summary) = invite::reply(&calendar, &account.email, partstat, &stamp)
        .ok_or(Fault(StatusCode::BAD_REQUEST, "NOT_INVITED", "This invitation does not list this account as an attendee."))?;
    if !mime::valid_address(&organizer) { return Err(INVALID) }
    let label = match partstat { "ACCEPTED" => "Accepted", "TENTATIVE" => "Tentative", _ => "Declined" };
    let subject = mime::clean_line(&format!("{label}: {summary}"), 900);
    let html = format!("<p>{} has {} this invitation.</p>", drafts::clean_html(&account.display_name).unwrap_or_default(),
        match partstat { "ACCEPTED" => "accepted", "TENTATIVE" => "tentatively accepted", _ => "declined" });
    let message_id = drafts::new_message_id(&account.email);
    let to = [Mailbox { name: String::new(), address: organizer.clone() }];
    let parent = mime::summarize(&raw).message_id;
    let (raw_out, copy) = mime::build(mime::Outgoing { from: &account.sender(), to: &to, cc: &[], bcc: &[], subject: &subject, html: &html,
        message_id: &message_id, in_reply_to: parent.as_deref(), refs: &[], date: chrono::Utc::now().timestamp(), attachments: vec![],
        extra_parts: vec![("text/calendar; method=REPLY; charset=utf-8".into(), ics)], automatic: None }).map_err(|_| crate::UNAVAILABLE)?;
    let id = Uuid::new_v4();
    let mut tx = app.db.begin().await?;
    crate::storage::message(&mut tx, &who, (raw_out.len() + copy.len()) as i64).await?;
    sqlx::query("INSERT INTO submission (organization,actor,id,account_id,message_id,subject,envelope_from,envelope_to,raw,copy,status)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'queued')")
        .bind(&who.organization).bind(who.id).bind(id).bind(account.id).bind(&message_id).bind(&subject).bind(&account.email)
        .bind(vec![organizer]).bind(&raw_out).bind(&copy).execute(&mut *tx).await?;
    tx.commit().await?;
    audit(&app.db, &who, "invitation.respond", Some(id), "queued").await?;
    app.wake.notify_waiters();
    Ok((StatusCode::ACCEPTED, Json(json!({"submission": id, "response": partstat}))).into_response())
}

pub fn spawn(app: Arc<App>) {
    tokio::spawn(dispatch(app.clone()));
    // Looking for Sent copies talks to other servers, so it never shares a loop with deliveries.
    tokio::spawn(look_for_copies(app));
}

/// Start searches for Sent copies while there are places (`turns`): one search of an account at a time, and few of one
/// member or one mail server. A server that hangs keeps its place until `SEARCH_TIME`, and nobody else's.
async fn look_for_copies(app: Arc<App>) {
    let searching = Arc::new(Turns::default());
    let mut running = tokio::task::JoinSet::new();
    // The accounts in the order of their last search, the latest last.
    let mut served: Vec<Uuid> = Vec::new();
    loop {
        match copies_due(&app, &searching, &served).await {
            Ok(accounts) => for candidate in accounts {
                served.retain(|account| *account != candidate.account);
                if served.len() >= SERVED { served.remove(0); }
                served.push(candidate.account);
                let (app, account, turn) = (app.clone(), candidate.account, searching.take(candidate));
                running.spawn(async move {
                    let _turn = turn;
                    reconcile(&app, account).await.unwrap_or_else(|error| { eprintln!("mail Sent-copy worker: {error}"); false })
                });
            },
            Err(error) => eprintln!("mail Sent-copy worker: {error}"),
        }
        let pause = tokio::time::sleep(Duration::from_secs(2));
        tokio::pin!(pause);
        loop {
            tokio::select! {
                _ = &mut pause => break,
                // Its place is free for the next one. After an error looking again at once would only repeat it.
                Some(ended) = running.join_next() => if ended.unwrap_or(false) { break },
            }
        }
    }
}

/// SQL: a submission `s` on `account` whose Sent copy is to be looked for now and that nobody holds.
const COPY_DUE: &str = "s.status IN ('relayed','unknown') AND s.sent_copy IN ('pending','appended')
    AND s.reconcile_next <= clock_timestamp() AND (s.lease_until IS NULL OR s.lease_until < clock_timestamp())
    AND account.status NOT IN ('credentials','disabled')";

/// The accounts whose copies are looked for next: whichever has waited longest since its last search, however many messages
/// it has.
async fn copies_due(app: &App, searching: &Arc<Turns>, served: &[Uuid]) -> anyhow::Result<Vec<Candidate>> {
    let limits = searching.limits();
    if limits.places { return Ok(Vec::new()) }
    let (members, granted) = tokio::join!(background::admit(app, "SELECT a.organization, a.actor, s.reconcile_next AS at FROM submission s JOIN account a ON a.id=s.account_id
        WHERE s.application IS NULL AND s.status IN ('relayed','unknown') AND s.sent_copy IN ('pending','appended') AND s.reconcile_next <= clock_timestamp()
          AND a.status NOT IN ('credentials','disabled')"), Granted::to_look(app));
    let members = members?;
    if members.actors.is_empty() && granted.accounts.is_empty() { return Ok(Vec::new()) }
    // Those who have reached a limit are left out here, so that they do not fill the list.
    let waiting: Vec<(Uuid, String, Uuid, String)> = sqlx::query_as(&format!("SELECT id, organization, actor, server FROM (
            SELECT DISTINCT ON (account.id) account.id, account.organization, account.actor, lower(account.imap_host) AS server, s.reconcile_next
            FROM submission s JOIN account ON account.id=s.account_id
            WHERE {COPY_DUE} AND ({BACKGROUND_AUTHORIZED} AND {} OR {}) AND NOT {} AND NOT (lower(account.imap_host) = ANY($5))
            ORDER BY account.id, s.reconcile_next) due
        ORDER BY array_position($6, id) NULLS FIRST, reconcile_next LIMIT 200",
        background::among("account.organization", "account.actor", 1), Granted::sql(7), background::among("account.organization", "account.actor", 3)))
        .bind(&members.organizations).bind(&members.actors).bind(&limits.organizations).bind(&limits.actors).bind(&limits.servers).bind(served)
        .bind(&granted.organizations).bind(&granted.grants).bind(&granted.accounts).fetch_all(&app.db).await?;
    Ok(searching.choose(waiting.into_iter().map(|(account, organization, actor, server)| Candidate { account, member: (organization, actor), server, asked: false }).collect()))
}

/// Fill free delivery slots as messages become due, without waiting for the deliveries that are running.
async fn dispatch(app: Arc<App>) {
    let mut running = tokio::task::JoinSet::new();
    loop {
        // Listen before looking for work, so that a wake during the look is kept for the wait below (see sync::spawn).
        let woken = app.wake.notified();
        tokio::pin!(woken);
        woken.as_mut().enable();
        match due(&app, DELIVERIES - running.len()).await {
            Ok(jobs) => for job in jobs {
                let app = app.clone();
                running.spawn(async move { if let Err(error) = deliver(&app, job).await { eprintln!("mail delivery: {error}") } });
            },
            Err(error) => eprintln!("mail submission worker: {error}"),
        }
        tokio::select! {
            Some(_) = running.join_next() => {}
            _ = tokio::time::sleep(Duration::from_secs(2)) => {}
            _ = &mut woken => {}
        }
    }
}

/// SQL: whether the submission `s` on `account` may be sent now. The first part is the mailbox owner's decision; the
/// second is recent evidence that the owner and the sender may still use Mail at all. A message of an application has neither:
/// an administrator opened the mailbox to applications, and `Right` asks about the grant.
fn sendable() -> String {
    format!("((s.application IS NULL AND {}) OR (s.application IS NOT NULL AND account.organization=s.organization AND account.owner='organization' AND account.applications))",
        access::send_sql("account", "s.organization", "s.actor"))
}
fn evidence() -> String {
    format!("(s.application IS NOT NULL OR {BACKGROUND_AUTHORIZED} AND (s.actor=account.actor OR EXISTS (SELECT FROM actor_access d WHERE d.organization=s.organization AND d.actor=s.actor
        AND d.denied_at IS NULL AND d.authorized_at > clock_timestamp() - interval '30 days')))")
}

#[derive(sqlx::FromRow)]
struct Job { application: Option<String>, grant_id: Option<String>, id: Uuid, claim: Uuid, organization: String, actor: Uuid, account_id: Uuid, draft_id: Option<Uuid>,
    envelope_from: String, envelope_to: Vec<String>, attempts: i32 }

impl Job {
    async fn noted(&self, db: impl sqlx::PgExecutor<'_>, status: &str) -> Result<(), sqlx::Error> {
        if self.application.is_some() { return routing::audit(db, &self.organization, "submission.outcome", self.id, status).await }
        let sender = Actor { organization: self.organization.clone(), id: self.actor, groups: Vec::new() };
        audit(db, &sender, "submission.outcome", Some(self.id), status).await.map_err(|_| sqlx::Error::RowNotFound)
    }
    fn right(&self, owner: Uuid) -> Right { Right::of(&self.organization, vec![owner, self.actor], self.account_id, self.application.as_ref(), self.grant_id.as_ref()) }
}

/// Whose authority work needs: that of members, who must be allowed to use Mail, or an application's grant for the address.
enum Right { Members(String, Vec<Uuid>), Application(Sending) }

impl Right {
    fn of(organization: &str, members: Vec<Uuid>, account: Uuid, application: Option<&String>, grant: Option<&String>) -> Right {
        match (application, grant) {
            (Some(application), Some(grant)) => Right::Application(Sending { organization: organization.into(), application: application.clone(), grant_id: grant.clone(), account_id: account }),
            _ => Right::Members(organization.into(), members),
        }
    }
    /// Whether it is there now.
    async fn holds(&self, app: &App) -> bool {
        match self { Right::Members(organization, members) => background::allowed(app, organization, members).await, Right::Application(sending) => sending.allowed(app).await }
    }
}

const JOB: &str = "application,grant_id,id,claim,organization,actor,account_id,draft_id,envelope_from,envelope_to,attempts";

/// Fail due submissions whose sender may no longer send from the account, before any connection is made. Waiting for
/// permission instead would tell the member nothing and could send an old message months later. An expired or denied
/// background authorization is a different matter: those submissions keep waiting. But when the sender or the mailbox's
/// owner has been denied Mail for more than a day since the message was due, it does not go out late without a question:
/// the member decides whether to send it once access has returned (PRD 0098, D-6).
async fn refuse(app: &App) -> Result<(), sqlx::Error> {
    fail(app, &format!("NOT {}", sendable()), access::SEND_NOT_PERMITTED.1, None).await?;
    // The same rule for an application whose grant has not been valid for a day since its message was due.
    fail(app, "s.application IS NOT NULL AND s.ungranted_since < clock_timestamp() - interval '24 hours'", "GRANT_WITHDRAWN", None).await?;
    refuse_late(app, None).await
}

/// Fail all messages that waited for more than a day without access, or those that some members of an organization sent or
/// that go out from their mailboxes. The denial must still be recorded: it is what tells them from messages that are due.
pub async fn refuse_late(app: &App, of: Option<(&str, &[Uuid])>) -> Result<(), sqlx::Error> {
    let paused = "EXISTS (SELECT FROM actor_access d WHERE d.organization=s.organization AND d.actor IN (s.actor, account.actor)
        AND d.denied_at IS NOT NULL AND greatest(d.denied_at, s.not_before) < clock_timestamp() - interval '24 hours')";
    while fail(app, paused, "ACCESS_PAUSED", of).await? > 0 {}
    Ok(())
}

/// SQL: no message that `refuse_late` returns to its sender is left for the denied member `x`. A claim that ends without an
/// outcome puts its message back in the queue, so one that is claimed counts too, unless its body has begun.
pub const NONE_LATE: &str = "NOT EXISTS (SELECT FROM submission s JOIN account ON account.id=s.account_id
    WHERE x.denied_at IS NOT NULL AND s.organization=x.organization AND x.actor IN (s.actor, account.actor)
      AND (s.status IN ('queued','scheduled') OR (s.status='sending' AND s.phase <> 'data'))
      AND greatest(x.denied_at, s.not_before) < clock_timestamp() - interval '24 hours')";

/// Fail up to 50 due submissions `s` on `account` that meet a condition, with their drafts reopened, and say how many. Each
/// is one transaction: whatever interrupts this leaves the others as they were, and nobody sees a message on its way.
async fn fail(app: &App, condition: &str, code: &str, of: Option<(&str, &[Uuid])>) -> Result<usize, sqlx::Error> {
    let due = format!("FROM submission s JOIN account ON account.id=s.account_id
        WHERE s.status IN ('queued','scheduled') AND s.not_before <= clock_timestamp() AND {condition}");
    let found: Vec<(Uuid, Option<Uuid>)> = sqlx::query_as(&format!("SELECT s.id, s.draft_id {due}
          AND ($1::text IS NULL OR (s.organization=$1 AND (s.actor=ANY($2) OR account.actor=ANY($2)))) ORDER BY s.not_before LIMIT 50"))
        .bind(of.map(|(organization, _)| organization)).bind(of.map(|(_, actors)| actors)).fetch_all(&app.db).await?;
    let mut failed = 0;
    for (id, draft) in found {
        let mut tx = crate::pool::patient(&app.db).await?;
        // The draft before the submission, in the order `send` uses. `cancel` has the other order, so a locked message is left
        // for the next pass.
        if let Some(draft) = draft { sqlx::query("SELECT FROM draft WHERE id=$1 FOR UPDATE").bind(draft).execute(&mut *tx).await?; }
        let job: Option<Job> = sqlx::query_as(&format!("UPDATE submission SET claim=gen_random_uuid()
            WHERE id IN (SELECT s.id {due} AND s.id=$1 FOR UPDATE OF s SKIP LOCKED) RETURNING {JOB}")).bind(id).fetch_optional(&mut *tx).await?;
        let Some(job) = job else { continue };
        if record(&mut tx, &job, "failed", Some(code), None).await? { tx.commit().await?; failed += 1 }
    }
    Ok(failed)
}

/// What the worker does with everything that is due now, for tests.
#[cfg(test)]
pub async fn once(app: &App) { for job in due(app, DELIVERIES).await.expect("the due messages") { deliver(app, job).await.expect("an attempt") } }

/// Claim what is due and send nothing: the messages, for tests.
#[cfg(test)]
pub async fn claimed(app: &App) -> Vec<Uuid> { due(app, DELIVERIES).await.expect("the due messages").into_iter().map(|job| job.id).collect() }

/// Recover expired claims and claim up to `free` due submissions.
async fn due(app: &App, free: usize) -> Result<Vec<Job>, sqlx::Error> {
    // Before DATA it is safe to try again, after DATA the outcome is unknown.
    sqlx::query(&format!("UPDATE submission SET status=CASE WHEN phase='data' THEN 'unknown' ELSE 'queued' END,
        error_code=CASE WHEN phase='data' THEN 'OUTCOME_UNKNOWN' ELSE error_code END, updated_at=clock_timestamp(),
        {RECONCILE_RESET} WHERE status='sending' AND lease_until < clock_timestamp()")).execute(&app.db).await?;
    // An error here must not keep other messages from being sent; the next pass tries again.
    if let Err(error) = refuse(app).await { eprintln!("mail submission worker: {error}") }
    if free == 0 { return Ok(Vec::new()) }
    let (sendable, evidence) = (sendable(), evidence());
    // Both the mailbox owner and the sender must still be allowed to use Mail. Until they are, their messages wait.
    let (members, granted) = tokio::join!(background::admit(app, "SELECT w.organization, w.actor, s.not_before AS at FROM submission s JOIN account a ON a.id=s.account_id
        CROSS JOIN LATERAL (VALUES (a.organization, a.actor), (s.organization, s.actor)) w(organization, actor)
        WHERE s.application IS NULL AND s.status IN ('queued','scheduled') AND s.not_before <= clock_timestamp()"), Granted::to_send(app));
    let members = members?;
    if members.actors.is_empty() && granted.accounts.is_empty() { return Ok(Vec::new()) }
    let permitted = format!("(({} AND {}) OR {})", background::among("account.organization", "account.actor", 3), background::among("s.organization", "s.actor", 3), Granted::sql(5));
    let mut tx = app.db.begin().await?;
    // One replica claims at a time, so that together they keep the limits per account and per host.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('mail submission claims'))").execute(&mut *tx).await?;
    // Each idle account offers its first due message. Hosts share the free slots in due order. Applications' messages first keep
    // their own limits, for the host and then in all, and only those that do count for the places of the others.
    let jobs = sqlx::query_as(&format!("UPDATE submission SET status='sending', phase='connecting', attempts=attempts+1, claim=gen_random_uuid(),
            lease_until=clock_timestamp() + make_interval(secs => $2), updated_at=clock_timestamp()
        WHERE status IN ('queued','scheduled') AND id IN (SELECT id FROM (
            SELECT id, not_before, host, row_number() OVER (PARTITION BY host ORDER BY not_before, id) AS place FROM (
                SELECT *, count(*) FILTER (WHERE program) OVER (ORDER BY not_before, id ROWS UNBOUNDED PRECEDING) AS programs FROM (
                SELECT *, row_number() OVER (PARTITION BY host, program ORDER BY not_before, id) AS turn FROM (
                SELECT DISTINCT ON (s.account_id) s.id, s.account_id, s.not_before, lower(account.smtp_host) AS host, s.application IS NOT NULL AS program
                FROM submission s JOIN account ON account.id=s.account_id
                WHERE s.status IN ('queued','scheduled') AND s.not_before <= clock_timestamp() AND account.status <> 'disabled' AND {sendable} AND {evidence} AND {permitted}
                ORDER BY s.account_id, s.not_before, s.created_at, s.id) first
            WHERE NOT EXISTS (SELECT FROM submission b WHERE b.account_id=first.account_id AND b.status='sending')) idle
                WHERE NOT program OR turn + (SELECT count(*) FROM submission b JOIN account a ON a.id=b.account_id
                    WHERE b.status='sending' AND b.application IS NOT NULL AND lower(a.smtp_host)=idle.host) <= {APPLICATIONS_PER_HOST}) allowed
            WHERE NOT program OR programs + (SELECT count(*) FROM submission b WHERE b.status='sending' AND b.application IS NOT NULL) <= {APPLICATIONS}) candidate
            WHERE place + (SELECT count(*) FROM submission b JOIN account a ON a.id=b.account_id
                WHERE b.status='sending' AND lower(a.smtp_host)=candidate.host) <= {PER_HOST}
            ORDER BY not_before, id LIMIT $1)
        RETURNING {JOB}")).bind(free as i64).bind(app.sending.claim.as_secs_f64())
        .bind(&members.organizations).bind(&members.actors).bind(&granted.organizations).bind(&granted.grants).bind(&granted.accounts).fetch_all(&mut *tx).await?;
    tx.commit().await?;
    Ok(jobs)
}

/// Renew a claim. False when it has been lost.
async fn renew(app: &App, submission: Uuid, claim: Uuid) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query("UPDATE submission SET lease_until=greatest(lease_until, clock_timestamp() + make_interval(secs => $3)) WHERE id=$1 AND claim=$2")
        .bind(submission).bind(claim).bind(app.sending.claim.as_secs_f64()).execute(&app.db).await?.rows_affected() == 1)
}

/// Keep renewing a claim that lasts `period`. Returns only when it has been lost, so whoever holds it must stop.
pub async fn hold<F: Future<Output = Result<bool, sqlx::Error>>>(period: Duration, renew: impl Fn() -> F) {
    let mut renewed = std::time::Instant::now();
    loop {
        tokio::time::sleep(period / 3).await;
        match renew().await {
            Ok(true) => renewed = std::time::Instant::now(),
            Ok(false) => return,
            // Without the database nobody can take the claim either, but it may have expired by the time it is back.
            Err(_) if renewed.elapsed() > period => return,
            Err(_) => {}
        }
    }
}

/// Record an outcome together with what it means for the draft: a failure reopens it and notes the revision it then has,
/// and a delivery deletes it. A draft that is being edited belongs to the member and is never touched.
async fn settle(app: &App, job: &Job, status: &str, code: Option<&str>, retry_in: Option<i64>) -> Result<(), sqlx::Error> {
    // Everything here is undone when the claim turns out to be lost.
    let mut tx = app.db.begin().await?;
    if !record(&mut tx, job, status, code, retry_in).await? { return tx.rollback().await }
    tx.commit().await?;
    if status != "failed" { let _ = job.noted(&app.db, status).await; }
    Ok(())
}

/// The part of `settle` that is one transaction. False when the claim has been lost: then the caller must undo it.
async fn record(tx: &mut sqlx::PgConnection, job: &Job, status: &str, code: Option<&str>, retry_in: Option<i64>) -> Result<bool, sqlx::Error> {
    let mut reopened: Option<i64> = None;
    if let Some(draft) = job.draft_id {
        match status {
            "failed" => reopened = sqlx::query_scalar("UPDATE draft SET state='editing', revision=revision+1 WHERE id=$1 AND state='submitted' RETURNING revision")
                .bind(draft).fetch_optional(&mut *tx).await?,
            "relayed" => { sqlx::query(DELETE_SENT_DRAFT).bind(draft).execute(&mut *tx).await?; }
            _ => {}
        }
    }
    // The search for a Sent copy starts when the outcome is known.
    let settled = sqlx::query(&format!("UPDATE submission SET status=$2, error_code=$3, phase='none', updated_at=clock_timestamp(), draft_revision=$5,
        not_before=CASE WHEN $4::int8 IS NULL THEN not_before ELSE clock_timestamp() + make_interval(secs => $4) END, {RECONCILE_RESET} WHERE id=$1 AND claim=$6"))
        .bind(job.id).bind(status).bind(code).bind(retry_in).bind(reopened).bind(job.claim).execute(&mut *tx).await?;
    if settled.rows_affected() == 0 { return Ok(false) }
    // A failure is recorded together with its audit entry. Nothing may undo the record of a message that was sent.
    if status == "failed" { job.noted(&mut *tx, status).await?; }
    Ok(true)
}

async fn deliver(app: &App, job: Job) -> Result<(), sqlx::Error> {
    // A delivery that has lost its claim is dropped with its connection, and another worker decides what happens next.
    let end = tokio::select! {
        end = attempt(app, &job) => end?,
        _ = hold(app.sending.claim, || renew(app, job.id, job.claim)) => return Ok(()),
    };
    if let Some((status, code, retry_in)) = end { return settle(app, &job, status, code, retry_in).await }
    // Back to waiting for authorization. The interrupted attempt does not count, but the next one waits: 5 seconds, then
    // twice as long each time, up to 5 minutes.
    sqlx::query("UPDATE submission SET status='queued', phase='none', attempts=attempts-1, claim=NULL, lease_until=NULL, updated_at=clock_timestamp(),
        not_before=clock_timestamp() + make_interval(secs => least(300, 5 * 2 ^ least(put_back, 6))), put_back=put_back+1
        WHERE id=$1 AND claim=$2").bind(job.id).bind(job.claim).execute(&app.db).await?;
    Ok(())
}

/// How an attempt ended: the new status, its error code and the seconds until the next attempt. None puts the message back
/// to wait for a background authorization.
type End = Option<(&'static str, Option<&'static str>, Option<i64>)>;

/// The authority of a claimed submission now, which may have changed since it was claimed. Without it nothing is sent.
async fn authority(app: &App, job: &Job, owner: Uuid) -> Result<Result<(), End>, sqlx::Error> {
    let allowed = job.right(owner).holds(app).await;
    let row: Option<(bool, bool)> = sqlx::query_as(&format!("SELECT {}, {} FROM submission s JOIN account ON account.id=s.account_id WHERE s.id=$1",
        sendable(), evidence())).bind(job.id).fetch_optional(&app.db).await?;
    Ok(match row {
        Some((true, true)) if allowed => Ok(()),
        Some((true, _)) => Err(None),
        _ => Err(Some(("failed", Some(access::SEND_NOT_PERMITTED.1), None))),
    })
}

async fn attempt(app: &App, job: &Job) -> Result<End, sqlx::Error> {
    let backoff = Some(60 * 2i64.pow(job.attempts.clamp(0, 6) as u32));
    let again = |code| if job.attempts < MAX_ATTEMPTS { Some(("queued", Some(code), backoff)) } else { Some(("failed", Some(code), None)) };
    let statement = format!("SELECT {} FROM account WHERE id=$1", accounts::COLUMNS);
    let Some(account): Option<accounts::Account> = sqlx::query_as(&statement).bind(job.account_id).fetch_optional(&app.db).await? else {
        return Ok(Some(("failed", Some("ACCOUNT_REMOVED"), None)));
    };
    let size: Option<i32> = sqlx::query_scalar("SELECT octet_length(raw) FROM submission WHERE id=$1").bind(job.id).fetch_one(&app.db).await?;
    let Some(size) = size else { return Ok(Some(("failed", Some("CONTENT_UNAVAILABLE"), None))) };
    // Wait until the content fits in memory next to that of the other deliveries, then load it.
    let _space = app.sending.room(size).await;
    let Some(raw) = content::read(&mut *app.db.acquire().await?, "submission", "raw", job.id).await? else { return Ok(Some(("failed", Some("CONTENT_UNAVAILABLE"), None))) };
    let deadline = tokio::time::Instant::now() + app.sending.envelope;
    if let Err(end) = authority(app, job, account.actor).await? { return Ok(end) }
    let connected = tokio::time::timeout_at(deadline, accounts::connect_smtp(app, &account)).await.unwrap_or(Err(Failure::Timeout));
    let mut connection = match connected {
        Ok(connection) => connection,
        Err(Failure::Authentication) => {
            // Credentials that were replaced while the server refused the old ones deserve another attempt.
            if refused(app, &account, job.id, job.claim).await? || job.attempts >= MAX_ATTEMPTS {
                return Ok(Some(("failed", Some(Failure::Authentication.code()), None)));
            }
            return Ok(Some(("queued", Some(Failure::Authentication.code()), Some(5))));
        }
        Err(Failure::Policy) => return Ok(Some(("failed", Some(Failure::Policy.code()), None))),
        Err(failure) => return Ok(again(failure.code())),
    };
    // Only the holder of the claim may start the body, and it then keeps the claim for longer than the body may take. This
    // is also the last moment at which a withdrawal counts: once it is committed, the message goes out.
    let start = format!("UPDATE submission s SET phase='data', lease_until=clock_timestamp() + make_interval(secs => {BODY_CLAIM}), updated_at=clock_timestamp()
        FROM account WHERE s.id=$1 AND s.claim=$2 AND s.status='sending' AND s.phase='connecting' AND account.id=s.account_id AND {} AND {}", sendable(), evidence());
    let (mut stopped, right) = (false, job.right(account.actor));
    let outcome = smtp::submit(&mut connection, &job.envelope_from, &job.envelope_to, &raw, deadline, || async {
        // The platform's answer is at most four seconds old, and a slow database must not make it older than five: a message
        // that then turns out to be marked as started was not, and `deliver` puts it back.
        let started = right.holds(app).await
            && tokio::time::timeout(Duration::from_secs(1), sqlx::query(&start).bind(job.id).bind(job.claim).execute(&app.db)).await
                .is_ok_and(|marked| marked.is_ok_and(|r| r.rows_affected() == 1));
        stopped = !started;
        started
    }).await;
    if stopped {
        // The server waits for the body, so there is nothing to say goodbye to: the connection is dropped.
        drop(connection);
        // Without the authority the message fails or waits. If it is there after all, the platform or the database only
        // answered too late: then the message waits as well, and the attempt does not count.
        return Ok(authority(app, job, account.actor).await?.err().flatten());
    } else {
        smtp::quit(connection).await;
    }
    Ok(match outcome {
        smtp::Outcome::Relayed => Some(("relayed", None, None)),
        smtp::Outcome::Retry(code) => again(code),
        smtp::Outcome::Rejected(code) => Some(("failed", Some(code), None)),
        smtp::Outcome::Ambiguous => Some(("unknown", Some("OUTCOME_UNKNOWN"), None)),
    })
}

/// Start the account's unfinished Sent-copy searches again, after its credentials work again.
pub async fn restart_reconciliation(db: impl sqlx::PgExecutor<'_>, account: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE submission SET reconcile_since=clock_timestamp(), reconcile_next=clock_timestamp(), reconcile_failures=0,
            claim=NULL, lease_until=NULL
        WHERE account_id=$1 AND status IN ('relayed','unknown') AND sent_copy IN ('pending','appended')").bind(account).execute(db).await?;
    Ok(())
}

/// Append the Sent copy where the server does not save it, then confirm it by Message-ID.
///
/// The search has its own clock (`reconcile_*`), apart from `updated_at`, and always ends: a copy not found by a lookup
/// after the window is missing, connection failures back off and end after a week, and refused credentials pause the
/// account's searches until they are renewed. While the owner may not use Mail nobody searches, and the clock starts anew
/// when access returns (`background::returned`).
///
/// This makes one search of the account, the one that has been due longest. True if it came to a result, also that the
/// server could not be reached.
async fn reconcile(app: &App, account: Uuid) -> anyhow::Result<bool> {
    // Choosing and claiming are one statement on the locked row. A row that another replica is finishing, or has put off,
    // is therefore never taken with what it said before.
    let next = format!("UPDATE submission t SET claim=gen_random_uuid(), lease_until=clock_timestamp() + make_interval(secs => $1)
        WHERE t.id=(SELECT s.id FROM submission s JOIN account ON account.id=s.account_id
            WHERE s.account_id=$2 AND {COPY_DUE} AND (s.application IS NOT NULL OR {BACKGROUND_AUTHORIZED})
            ORDER BY s.reconcile_next LIMIT 1 FOR UPDATE OF s SKIP LOCKED)
        RETURNING id, claim, account_id, message_id, sent_copy, status='relayed',
            extract(epoch FROM clock_timestamp() - reconcile_since)::int8, reconcile_failures, application, grant_id");
    let Some(row) = sqlx::query(&next).bind(app.sending.claim.as_secs_f64()).bind(account).fetch_optional(&app.db).await? else { return Ok(false) };
    let (id, claim): (Uuid, Uuid) = (row.get(0), row.get(1));
    let elapsed = row.get::<i64, _>(6).max(0);
    let failures = row.get::<i32, _>(7).saturating_add(1);
    let statement = format!("SELECT {} FROM account WHERE id=$1", accounts::COLUMNS);
    let Some(account): Option<accounts::Account> = sqlx::query_as(&statement).bind(row.get::<Uuid, _>(2)).fetch_optional(&app.db).await? else { return Ok(false) };
    // Whether the server opened the folder: a failure before that concerns the mailbox, a later one perhaps only this message.
    let opened = AtomicBool::new(false);
    // A search that is started again meanwhile (resent or renewed credentials) takes the claim away.
    let right = Right::of(&account.organization, vec![account.actor], account.id, row.get::<Option<String>, _>(8).as_ref(), row.get::<Option<String>, _>(9).as_ref());
    let search = async {
        tokio::time::timeout(SEARCH_TIME, reconcile_one(app, &account, &right, id, claim, row.get(3), row.get(4), elapsed >= RECONCILE_WINDOW, row.get(5), &opened)).await
            .unwrap_or(Err(Failure::Timeout))
    };
    let allowed = async {
        match &right {
            Right::Members(..) => background::during(app, &account.organization, account.actor, search).await,
            Right::Application(sending) => sending.during(app, search).await,
        }
    };
    let looked = tokio::select! {
        looked = allowed => looked,
        _ = hold(app.sending.claim, || renew(app, id, claim)) => return Ok(false),
    };
    if let Err(Failure::Access) = looked {
        // The search waits as it was until the owner may use Mail again. That of an application lets others pass meanwhile,
        // which have a grant of their own (`routing::outbound::forget` ends it).
        sqlx::query("UPDATE submission SET claim=NULL, lease_until=NULL,
            reconcile_next=CASE WHEN application IS NULL THEN reconcile_next ELSE clock_timestamp() + interval '5 minutes' END WHERE id=$1 AND claim=$2").bind(id).bind(claim).execute(&app.db).await?;
        return Ok(false);
    }
    let (state, wait, failures) = match looked {
        Ok(Some(state)) => (Some(state), 0, 0),
        Ok(None) => (None, next_lookup(elapsed), 0),
        Err(Failure::Authentication) => {
            refused(app, &account, id, claim).await?;
            (None, 1, 0)
        }
        Err(_) if elapsed >= RECONCILE_GIVE_UP => (Some("missing"), 0, 0),
        Err(_) => (None, next_connection(failures), failures),
    };
    // Server evidence of an otherwise ambiguous submission resolves it as relayed. A finished search of a delivered
    // message drops its content; an unknown one keeps it, so it can still be resent. Appending restarts the clock,
    // because the server has only now received the copy that the next lookups confirm. Without the claim nothing changes.
    let mut tx = crate::pool::patient(&app.db).await?;
    let synchronize = matches!(state, Some("appended" | "reconciled"));
    if synchronize { sqlx::query("SELECT FROM account WHERE id=$1 FOR NO KEY UPDATE").bind(account.id).execute(&mut *tx).await?; }
    // Lock the draft before the submission, in the order `retry` uses.
    sqlx::query("SELECT FROM draft WHERE id=(SELECT draft_id FROM submission WHERE id=$1) FOR UPDATE").bind(id).execute(&mut *tx).await?;
    let updated = sqlx::query("UPDATE submission SET sent_copy=coalesce($2,sent_copy), claim=NULL, lease_until=NULL,
        status=CASE WHEN status='unknown' AND $2='reconciled' THEN 'relayed' ELSE status END,
        error_code=CASE WHEN status='unknown' AND $2='reconciled' THEN NULL ELSE error_code END,
        updated_at=CASE WHEN status='unknown' AND $2='reconciled' THEN clock_timestamp() ELSE updated_at END,
        raw=CASE WHEN $2='reconciled' OR (status='relayed' AND $2 IS NOT NULL) THEN NULL ELSE raw END,
        copy=CASE WHEN $2='reconciled' OR (status='relayed' AND $2 IS NOT NULL) THEN NULL ELSE copy END,
        reconcile_since=CASE WHEN $2='appended' THEN clock_timestamp() ELSE reconcile_since END,
        reconcile_next=clock_timestamp() + make_interval(secs => CASE WHEN $2='appended' THEN 5 ELSE $3::int8 END),
        reconcile_failures=$4 WHERE id=$1 AND status IN ('relayed','unknown') AND claim=$5 RETURNING status, draft_id")
        .bind(id).bind(state).bind(wait).bind(failures).bind(claim).fetch_optional(&mut *tx).await?;
    let synchronize = synchronize && updated.is_some();
    if synchronize { sqlx::query("UPDATE account SET sync_requested=true WHERE id=$1").bind(account.id).execute(&mut *tx).await?; }
    if let Some((status, Some(draft))) = updated.map(|r| (r.get::<String,_>(0), r.get::<Option<Uuid>,_>(1))) {
        if status == "relayed" { sqlx::query(DELETE_SENT_DRAFT).bind(draft).execute(&mut *tx).await?; }
    }
    tx.commit().await?;
    if synchronize { app.wake.notify_waiters(); }
    // A mailbox that can't be opened is not tried again for each of its messages in turn.
    if failures > 0 && !opened.load(Relaxed) {
        sqlx::query(&format!("UPDATE submission SET reconcile_next=clock_timestamp() + make_interval(secs => $2::int8), reconcile_failures=greatest(reconcile_failures, $3)
            WHERE id IN (SELECT s.id FROM submission s JOIN account ON account.id=s.account_id WHERE s.account_id=$1 AND {COPY_DUE} FOR UPDATE OF s SKIP LOCKED)"))
            .bind(account.id).bind(wait).bind(failures).execute(&app.db).await?;
    }
    Ok(true)
}

/// Record on the account that the server refused its credentials, so that the member is asked for new ones. Only the holder
/// of the claim may, and only for the credentials that it used: they may have been replaced since.
///
/// Both rows are locked before the claim is read, so it can't change until the refusal is recorded. The order is account,
/// draft, submission, as in `reconcile` and when an account is deleted.
async fn refused(app: &App, account: &accounts::Account, submission: Uuid, claim: Uuid) -> Result<bool, sqlx::Error> {
    let mut tx = crate::pool::patient(&app.db).await?;
    sqlx::query("SELECT FROM account WHERE id=$1 FOR NO KEY UPDATE").bind(account.id).execute(&mut *tx).await?;
    let held = sqlx::query("SELECT FROM submission WHERE id=$1 AND claim=$2 FOR UPDATE").bind(submission).bind(claim).fetch_optional(&mut *tx).await?;
    if held.is_none() { return Ok(false) }
    let recorded = sqlx::query("UPDATE account SET status='credentials', status_code=$2 WHERE id=$1 AND revision=$3")
        .bind(account.id).bind(Failure::Authentication.code()).bind(account.revision).execute(&mut *tx).await?.rows_affected() == 1;
    tx.commit().await?;
    Ok(recorded)
}

#[allow(clippy::too_many_arguments)]
async fn reconcile_one(app: &App, account: &accounts::Account, right: &Right, submission: Uuid, claim: Uuid, message_id: String, sent_copy: String, stale: bool,
    relayed: bool, opened: &AtomicBool) -> Result<Option<&'static str>, Failure>
{
    let sent: Option<String> = sqlx::query_scalar("SELECT name FROM folder WHERE account_id=$1 AND role='sent'").bind(account.id)
        .fetch_optional(&app.db).await.map_err(|_| Failure::Protocol)?;
    let sent = match sent {
        Some(sent) => sent,
        // Without a Sent folder, keep a copy by creating one, unless the provider saves sent mail itself.
        None if relayed && account.sent_copy == "append" && !right.holds(app).await => return Err(Failure::Access),
        None if relayed && account.sent_copy == "append" => crate::folders::ensure_role(app, account, "sent").await
            .map_err(|fault| if fault.1 == Failure::Authentication.code() { Failure::Authentication } else { Failure::Protocol })?,
        None => return Ok(Some("not-applicable")),
    };
    if !message_id.chars().all(|c| c.is_ascii_graphic() && c != '"' && c != '\\') { return Ok(Some("missing")) }
    let mut connection = accounts::connect_imap(app, account).await?;
    let result = async {
        imap::select(&mut connection, &sent).await?;
        opened.store(true, Relaxed);
        let found = !imap::uid_search(&mut connection, &format!("HEADER Message-ID \"{message_id}\"")).await?.is_empty();
        if found { return Ok(Some("reconciled")) }
        // Ambiguous submissions are only looked up; appending could claim a delivery that never happened. The copy is
        // loaded only when it is needed and when there is room for it.
        let copy = if relayed && sent_copy == "pending" && account.sent_copy == "append" {
            let size: Option<i32> = sqlx::query_scalar("SELECT octet_length(copy) FROM submission WHERE id=$1").bind(submission)
                .fetch_one(&app.db).await.map_err(|_| Failure::Protocol)?;
            let size = size.unwrap_or(0);
            let part = app.sending.copies.acquire_many((size.max(0) as u32).div_ceil(1024).clamp(1, COPIES_KIB)).await.map_err(|_| Failure::Protocol)?;
            let room = (part, app.sending.room(size).await);
            let mut db = app.db.acquire().await.map_err(|_| Failure::Protocol)?;
            content::read(&mut db, "submission", "copy", submission).await.map_err(|_| Failure::Protocol)?.map(|copy| (copy, room))
        } else { None };
        match copy {
            Some((copy, _room)) => {
                // The server may store the copy even if its answer is lost. The next lookup then finds it; but a search that
                // now belongs to someone else must not add a second one.
                if !renew(app, submission, claim).await.map_err(|_| Failure::Protocol)? { return Err(Failure::Protocol) }
                if !right.holds(app).await { return Err(Failure::Access) }
                imap::append(&mut connection, &sent, "(\\Seen)", &copy).await?;
                Ok(Some("appended"))
            }
            _ if stale => Ok(Some("missing")),
            _ => Ok(None),
        }
    }.await;
    imap::logout(connection).await;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The lookup times of a search that never finds the copy, up to and including the one that ends it.
    fn lookups(first: i64) -> Vec<i64> {
        let mut times = vec![first];
        while times[times.len() - 1] < RECONCILE_WINDOW { times.push(times[times.len() - 1] + next_lookup(times[times.len() - 1])) }
        times
    }

    #[test]
    fn a_search_ends_after_at_most_eight_lookups_and_the_window() {
        assert_eq!(lookups(2), [2, 7, 14, 28, 56, 112, 224, 448, 600]);
        // After an append the clock restarts and the first confirmation is 5 seconds later.
        assert_eq!(lookups(5), [5, 10, 20, 40, 80, 160, 320, 600]);
        for first in 0..RECONCILE_WINDOW {
            let times = lookups(first);
            assert!(times.len() - 1 <= 9 && times.windows(2).all(|w| w[1] > w[0]) && times[times.len() - 1] <= RECONCILE_WINDOW + 1, "{first}: {times:?}");
        }
    }

    #[test]
    fn connection_failures_back_off_to_an_hour() {
        let waits: Vec<i64> = (1..=9).map(next_connection).collect();
        assert_eq!(waits, [60, 120, 240, 480, 960, 1920, 3600, 3600, 3600]);
        assert_eq!(next_connection(i32::MAX), 3600);
        // A week of failures makes fewer than 200 attempts.
        let (mut at, mut attempts) = (0, 0);
        while at < RECONCILE_GIVE_UP { attempts += 1; at += next_connection(attempts); }
        assert!(attempts < 200, "{attempts}");
    }
}
