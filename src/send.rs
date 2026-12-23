//! Durable message submission with duplicate-send prevention and Sent reconciliation.
//!
//! A submission is keyed by its account and stable Message-ID, so repeated send requests for one draft
//! create one SMTP transaction. The worker commits `phase='data'` before transmitting the body. A worker
//! that dies after that point leaves an ambiguous outcome, which is reported as `unknown` and never
//! retried automatically.

use std::{sync::Arc, time::Duration};
use axum::{body::Bytes, extract::{Query, State}, http::{HeaderMap, StatusCode}, response::IntoResponse, Json};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use uuid::Uuid;
use crate::{App, access, Actor, BACKGROUND_AUTHORIZED, Fault, Reply, INVALID, MISSING, actor, accounts, audit, body, drafts, imap, invite, messages,
    mime::{self, Mailbox}, net::Failure, ok, smtp};

const MAX_ATTEMPTS: i32 = 8;

/// A copy that a lookup does not find this long after the search started is missing.
const RECONCILE_WINDOW: i64 = 10 * 60;
/// Without a successful connection for this long, the search ends.
const RECONCILE_GIVE_UP: i64 = 7 * 24 * 60 * 60;
/// Queues a submission's Sent-copy search from the beginning.
pub const RECONCILE_RESET: &str = "sent_copy='pending', reconcile_since=clock_timestamp(),
    reconcile_next=clock_timestamp() + interval '2 seconds', reconcile_failures=0";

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
    let mut tx = app.db.begin().await?;
    let draft = drafts::owned(&mut *tx, &who, request.draft, true).await?;
    let existing = sqlx::query(&format!("SELECT {SUBMISSION} FROM submission WHERE account_id=$1 AND message_id=$2 AND status NOT IN ('cancelled','failed')"))
        .bind(draft.account_id).bind(&draft.message_id).fetch_optional(&mut *tx).await?;
    if draft.state != "editing" {
        // A repeated send request for the same message returns the original submission.
        return existing.map_or(Err(drafts::SUBMITTED), |existing| ok(submission_json(&existing)));
    }
    if draft.revision != request.revision { return Err(crate::STALE) }
    let account = crate::access::account(&app, &who, draft.account_id, crate::access::Level::Full).await?;
    access::require_send(&mut *tx, &who, account.id).await?;
    let recipients: Vec<String> = draft.to_addresses.0.iter().chain(draft.cc_addresses.0.iter()).chain(draft.bcc_addresses.0.iter())
        .map(|m| m.address.clone()).collect();
    if recipients.is_empty() { return Err(Fault(StatusCode::BAD_REQUEST, "RECIPIENT_REQUIRED", "Add at least one recipient.")) }
    if recipients.len() > 300 { return Err(Fault(StatusCode::BAD_REQUEST, "TOO_MANY_RECIPIENTS", "Send to at most 300 recipients.")) }
    let incomplete: i64 = sqlx::query_scalar("SELECT count(*) FROM draft_attachment WHERE draft_id=$1 AND received < size").bind(draft.id).fetch_one(&mut *tx).await?;
    if incomplete > 0 { return Err(Fault(StatusCode::CONFLICT, "ATTACHMENT_UPLOADING", "Wait for attachments to finish uploading.")) }
    let attachments = sqlx::query("SELECT filename, content_type, data, content_id FROM draft_attachment WHERE draft_id=$1 ORDER BY created_at, id")
        .bind(draft.id).fetch_all(&mut *tx).await?.into_iter()
        .map(|r| (r.get::<String,_>(0), r.get::<String,_>(1), r.get::<Vec<u8>,_>(2), r.get::<Option<String>,_>(3))).collect();
    let (raw, copy) = mime::build(mime::Outgoing {
        from: &account.sender(), to: &draft.to_addresses.0, cc: &draft.cc_addresses.0, bcc: &draft.bcc_addresses.0, subject: &draft.subject,
        html: &draft.html, message_id: &draft.message_id, in_reply_to: draft.in_reply_to.as_deref(), refs: &draft.refs,
        date: request.send_at.unwrap_or_else(chrono::Utc::now).timestamp(), attachments, extra_parts: vec![],
    }).map_err(|_| crate::UNAVAILABLE)?;
    let now = chrono::Utc::now();
    // A short delay is an undo window (queued and cancellable); a later time is a scheduled send.
    let not_before = request.send_at.filter(|at| *at > now);
    if not_before.is_some_and(|at| at > now + chrono::Duration::days(366)) { return Err(INVALID) }
    let scheduled = not_before.filter(|at| *at > now + chrono::Duration::seconds(30));
    let id = Uuid::new_v4();
    let row = sqlx::query(&format!("INSERT INTO submission (organization,actor,id,account_id,draft_id,message_id,subject,envelope_from,envelope_to,raw,copy,status,not_before)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,coalesce($13,clock_timestamp()))
        ON CONFLICT (account_id,message_id) DO UPDATE SET status=excluded.status, raw=excluded.raw, copy=excluded.copy, not_before=excluded.not_before,
            envelope_to=excluded.envelope_to, subject=excluded.subject, attempts=0, phase='none', error_code=NULL, updated_at=clock_timestamp(),
            draft_id=excluded.draft_id, draft_revision=NULL, {RECONCILE_RESET}
        WHERE submission.status IN ('cancelled','failed') RETURNING {SUBMISSION}"))
        .bind(&who.organization).bind(who.id).bind(id).bind(account.id).bind(draft.id).bind(&draft.message_id).bind(&draft.subject)
        .bind(&account.email).bind(&recipients).bind(&raw).bind(&copy).bind(if scheduled.is_some() { "scheduled" } else { "queued" }).bind(not_before)
        .fetch_optional(&mut *tx).await?.ok_or(crate::CONFLICT)?;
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
        let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM submission WHERE id=$1 AND organization=$2 AND actor=$3)")
            .bind(target.id).bind(&who.organization).bind(who.id).fetch_one(&mut *tx).await?;
        return Err(if exists { Fault(StatusCode::CONFLICT, "ALREADY_SENDING", "This message is already being sent and can no longer be cancelled.") } else { MISSING });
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
    let html = format!("<p>{} has {} this invitation.</p>", drafts::clean_html(&account.display_name),
        match partstat { "ACCEPTED" => "accepted", "TENTATIVE" => "tentatively accepted", _ => "declined" });
    let message_id = drafts::new_message_id(&account.email);
    let to = [Mailbox { name: String::new(), address: organizer.clone() }];
    let parent = mime::summarize(&raw).message_id;
    let (raw_out, copy) = mime::build(mime::Outgoing { from: &account.sender(), to: &to, cc: &[], bcc: &[], subject: &subject, html: &html,
        message_id: &message_id, in_reply_to: parent.as_deref(), refs: &[], date: chrono::Utc::now().timestamp(), attachments: vec![],
        extra_parts: vec![("text/calendar; method=REPLY; charset=utf-8".into(), ics)] }).map_err(|_| crate::UNAVAILABLE)?;
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO submission (organization,actor,id,account_id,message_id,subject,envelope_from,envelope_to,raw,copy,status)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'queued')")
        .bind(&who.organization).bind(who.id).bind(id).bind(account.id).bind(&message_id).bind(&subject).bind(&account.email)
        .bind(vec![organizer]).bind(&raw_out).bind(&copy).execute(&app.db).await?;
    audit(&app.db, &who, "invitation.respond", Some(id), "queued").await?;
    app.wake.notify_waiters();
    Ok((StatusCode::ACCEPTED, Json(json!({"submission": id, "response": partstat}))).into_response())
}

pub fn spawn(app: Arc<App>) {
    tokio::spawn(async move {
        loop {
            if let Err(error) = cycle(&app).await { eprintln!("mail submission worker: {error}") }
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                _ = app.wake.notified() => {}
            }
        }
    });
}

#[derive(sqlx::FromRow)]
struct Job { id: Uuid, organization: String, actor: Uuid, account_id: Uuid, draft_id: Option<Uuid>,
    envelope_from: String, envelope_to: Vec<String>, raw: Option<Vec<u8>>, attempts: i32 }

const JOB: &str = "id,organization,actor,account_id,draft_id,envelope_from,envelope_to,raw,attempts";

/// Fail due submissions whose sender may no longer send from the account, before any connection is made. Waiting for
/// permission instead would tell the member nothing and could send an old message months later. An expired or denied
/// background authorization is a different matter: those submissions keep waiting.
async fn refuse(app: &App) -> Result<(), sqlx::Error> {
    let sendable = sendable();
    let jobs: Vec<Job> = sqlx::query_as(&format!("UPDATE submission SET status='sending', lease_until=clock_timestamp()+interval '1 minute'
        WHERE id IN (SELECT s.id FROM submission s JOIN account ON account.id=s.account_id
            WHERE s.status IN ('queued','scheduled') AND s.not_before <= clock_timestamp() AND NOT {sendable}
            ORDER BY s.not_before LIMIT 50 FOR UPDATE OF s SKIP LOCKED)
        RETURNING {JOB}")).fetch_all(&app.db).await?;
    for job in jobs { settle(app, &job, "failed", Some(access::SEND_NOT_PERMITTED.1), None).await?; }
    Ok(())
}

/// SQL: whether the submission `s` on `account` may be sent now. The first part is the mailbox owner's decision; the
/// second is recent evidence that the owner and the sender may still use Mail at all.
fn sendable() -> String { access::send_sql("account", "s.organization", "s.actor") }
fn evidence() -> String {
    format!("({BACKGROUND_AUTHORIZED} AND (s.actor=account.actor OR EXISTS (SELECT FROM actor_access d WHERE d.organization=s.organization AND d.actor=s.actor
        AND d.denied_at IS NULL AND d.authorized_at > clock_timestamp() - interval '30 days')))")
}

#[derive(PartialEq)]
enum Authority { Granted, Withdrawn, Waiting }

/// The authority of a claimed submission now, which may have changed since it was claimed.
async fn authority(app: &App, job: &Job) -> Result<Authority, sqlx::Error> {
    let row: Option<(bool, bool)> = sqlx::query_as(&format!("SELECT {}, {} FROM submission s JOIN account ON account.id=s.account_id WHERE s.id=$1",
        sendable(), evidence())).bind(job.id).fetch_optional(&app.db).await?;
    Ok(match row { Some((true, true)) => Authority::Granted, Some((true, false)) => Authority::Waiting, _ => Authority::Withdrawn })
}

/// Without authority nothing is sent. A withdrawn permission fails the message; missing evidence puts it back to wait, and
/// the interrupted attempt does not count.
async fn stop(app: &App, job: &Job, authority: Authority) -> Result<(), sqlx::Error> {
    if authority == Authority::Withdrawn { return settle(app, job, "failed", Some(access::SEND_NOT_PERMITTED.1), None).await }
    sqlx::query("UPDATE submission SET status='queued', phase='none', attempts=attempts-1, lease_until=NULL, updated_at=clock_timestamp()
        WHERE id=$1 AND status='sending'").bind(job.id).execute(&app.db).await?;
    Ok(())
}

async fn cycle(app: &Arc<App>) -> anyhow::Result<()> {
    // Recover expired leases: before DATA it is safe to retry, after DATA the outcome is unknown.
    sqlx::query(&format!("UPDATE submission SET status=CASE WHEN phase='data' THEN 'unknown' ELSE 'queued' END,
        error_code=CASE WHEN phase='data' THEN 'OUTCOME_UNKNOWN' ELSE error_code END, lease_until=NULL, updated_at=clock_timestamp(),
        {RECONCILE_RESET} WHERE status='sending' AND lease_until < clock_timestamp()")).execute(&app.db).await?;
    refuse(app).await?;
    let (sendable, evidence) = (sendable(), evidence());
    let jobs: Vec<Job> = sqlx::query_as(&format!("UPDATE submission SET status='sending', phase='connecting', attempts=attempts+1,
            lease_until=clock_timestamp()+interval '10 minutes', updated_at=clock_timestamp()
        WHERE id IN (SELECT s.id FROM submission s JOIN account ON account.id=s.account_id
            WHERE s.status IN ('queued','scheduled') AND s.not_before <= clock_timestamp() AND {sendable} AND {evidence}
            ORDER BY s.not_before LIMIT 4 FOR UPDATE OF s SKIP LOCKED)
        RETURNING {JOB}")).fetch_all(&app.db).await?;
    let mut tasks = Vec::new();
    for job in jobs {
        let app = app.clone();
        tasks.push(tokio::spawn(async move { deliver(&app, job).await }));
    }
    for task in tasks { let _ = task.await; }
    reconcile(app).await?;
    Ok(())
}

/// Record an outcome together with what it means for the draft: a failure reopens it and notes the revision it then has,
/// and a delivery deletes it. A draft that is being edited belongs to the member and is never touched.
async fn settle(app: &App, job: &Job, status: &str, code: Option<&str>, retry_in: Option<i64>) -> Result<(), sqlx::Error> {
    let mut tx = app.db.begin().await?;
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
    sqlx::query(&format!("UPDATE submission SET status=$2, error_code=$3, phase='none', lease_until=NULL, updated_at=clock_timestamp(), draft_revision=$5,
        not_before=CASE WHEN $4::int8 IS NULL THEN not_before ELSE clock_timestamp() + make_interval(secs => $4) END, {RECONCILE_RESET} WHERE id=$1"))
        .bind(job.id).bind(status).bind(code).bind(retry_in).bind(reopened).execute(&mut *tx).await?;
    let who = Actor { organization: job.organization.clone(), id: job.actor, groups: Vec::new() };
    // A failure is recorded together with its audit entry. Nothing may undo the record of a message that was sent.
    if status == "failed" { audit(&mut *tx, &who, "submission.outcome", Some(job.id), status).await.map_err(|_| sqlx::Error::RowNotFound)?; }
    tx.commit().await?;
    if status != "failed" { let _ = audit(&app.db, &who, "submission.outcome", Some(job.id), status).await; }
    Ok(())
}

async fn deliver(app: &App, job: Job) -> Result<(), sqlx::Error> {
    let backoff = Some(60 * 2i64.pow(job.attempts.clamp(0, 6) as u32));
    let Some(raw) = job.raw.as_deref() else { return settle(app, &job, "failed", Some("CONTENT_UNAVAILABLE"), None).await };
    let statement = format!("SELECT {} FROM account WHERE id=$1", accounts::COLUMNS);
    let Some(account): Option<accounts::Account> = sqlx::query_as(&statement).bind(job.account_id).fetch_optional(&app.db).await? else {
        return settle(app, &job, "failed", Some("ACCOUNT_REMOVED"), None).await;
    };
    let now = authority(app, &job).await?;
    if now != Authority::Granted { return stop(app, &job, now).await }
    let mut connection = match accounts::connect_smtp(app, &account).await {
        Ok(connection) => connection,
        Err(Failure::Authentication) => {
            accounts::record_failure(app, account.id, Failure::Authentication).await;
            return settle(app, &job, "failed", Some(Failure::Authentication.code()), None).await;
        }
        Err(Failure::Policy) => return settle(app, &job, "failed", Some(Failure::Policy.code()), None).await,
        Err(failure) if job.attempts < MAX_ATTEMPTS => return settle(app, &job, "queued", Some(failure.code()), backoff).await,
        Err(failure) => return settle(app, &job, "failed", Some(failure.code()), None).await,
    };
    // Starting the body is the last moment at which a withdrawal counts: once this is committed, the message goes out.
    let start = format!("UPDATE submission s SET phase='data', updated_at=clock_timestamp() FROM account
        WHERE s.id=$1 AND s.status='sending' AND account.id=s.account_id AND {} AND {}", sendable(), evidence());
    let mut stopped = false;
    let outcome = smtp::submit(&mut connection, &job.envelope_from, &job.envelope_to, raw, || async {
        let started = sqlx::query(&start).bind(job.id).execute(&app.db).await.is_ok_and(|r| r.rows_affected() == 1);
        stopped = !started;
        started
    }).await;
    if stopped {
        // The server waits for the body, so there is nothing to say goodbye to: the connection is dropped.
        drop(connection);
        let now = authority(app, &job).await?;
        if now != Authority::Granted { return stop(app, &job, now).await }
    } else {
        smtp::quit(connection).await;
    }
    match outcome {
        smtp::Outcome::Relayed => settle(app, &job, "relayed", None, None).await,
        smtp::Outcome::Retry(code) if job.attempts < MAX_ATTEMPTS => settle(app, &job, "queued", Some(code), backoff).await,
        smtp::Outcome::Retry(code) | smtp::Outcome::Rejected(code) => settle(app, &job, "failed", Some(code), None).await,
        smtp::Outcome::Ambiguous => settle(app, &job, "unknown", Some("OUTCOME_UNKNOWN"), None).await,
    }
}

/// Start the account's unfinished Sent-copy searches again, after its credentials work again.
pub async fn restart_reconciliation(db: impl sqlx::PgExecutor<'_>, account: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE submission SET reconcile_since=clock_timestamp(), reconcile_next=clock_timestamp(), reconcile_failures=0
        WHERE account_id=$1 AND status IN ('relayed','unknown') AND sent_copy IN ('pending','appended')").bind(account).execute(db).await?;
    Ok(())
}

/// Append the Sent copy where the server does not save it, then confirm it by Message-ID.
///
/// The search has its own clock (`reconcile_*`), apart from `updated_at`, and always ends: a copy not found by a lookup
/// after the window is missing, connection failures back off and end after a week, and refused credentials pause the
/// account's searches until they are renewed.
async fn reconcile(app: &App) -> anyhow::Result<()> {
    let statement = "SELECT s.id, s.account_id, s.message_id, s.sent_copy, s.copy, s.status='relayed',
            extract(epoch FROM clock_timestamp() - s.reconcile_since)::int8, s.reconcile_failures, s.reconcile_since
        FROM submission s JOIN account ON account.id=s.account_id
        WHERE s.status IN ('relayed','unknown') AND s.sent_copy IN ('pending','appended')
          AND s.reconcile_next <= clock_timestamp() AND (s.lease_until IS NULL OR s.lease_until < clock_timestamp())
          AND account.status NOT IN ('credentials','disabled') AND {BACKGROUND}
        ORDER BY s.reconcile_next LIMIT 8".replace("{BACKGROUND}", BACKGROUND_AUTHORIZED);
    let rows = sqlx::query(&statement).fetch_all(&app.db).await?;
    for row in rows {
        let id: Uuid = row.get(0);
        let account: Uuid = row.get(1);
        // Lease the row while talking to the server. An earlier row of this pass may have paused the account.
        let leased = sqlx::query("UPDATE submission s SET lease_until=clock_timestamp()+interval '5 minutes' FROM account a
            WHERE s.id=$1 AND (s.lease_until IS NULL OR s.lease_until < clock_timestamp())
              AND a.id=s.account_id AND a.status NOT IN ('credentials','disabled')").bind(id).execute(&app.db).await?;
        if leased.rows_affected() == 0 { continue }
        let elapsed = row.get::<i64, _>(6).max(0);
        let failures = row.get::<i32, _>(7).saturating_add(1);
        let (state, wait, failures) = match reconcile_one(app, account, row.get(2), row.get(3), row.get(4), elapsed >= RECONCILE_WINDOW, row.get(5)).await {
            Ok(Some(state)) => (Some(state), 0, 0),
            Ok(None) => (None, next_lookup(elapsed), 0),
            Err(Failure::Authentication) => {
                accounts::record_failure(app, account, Failure::Authentication).await;
                (None, 0, 0)
            }
            Err(_) if elapsed >= RECONCILE_GIVE_UP => (Some("missing"), 0, 0),
            Err(_) => (None, next_connection(failures), failures),
        };
        // Server evidence of an otherwise ambiguous submission resolves it as relayed. A finished search of a delivered
        // message drops its content; an unknown one keeps it, so it can still be resent. Appending restarts the clock,
        // because the server has only now received the copy that the next lookups confirm. A search that was restarted
        // meanwhile (resent or renewed credentials) ignores this result.
        let mut tx = app.db.begin().await?;
        // Lock the draft before the submission, in the order `retry` uses.
        sqlx::query("SELECT FROM draft WHERE id=(SELECT draft_id FROM submission WHERE id=$1) FOR UPDATE").bind(id).execute(&mut *tx).await?;
        let updated = sqlx::query("UPDATE submission SET sent_copy=coalesce($2,sent_copy), lease_until=NULL,
            status=CASE WHEN status='unknown' AND $2='reconciled' THEN 'relayed' ELSE status END,
            error_code=CASE WHEN status='unknown' AND $2='reconciled' THEN NULL ELSE error_code END,
            updated_at=CASE WHEN status='unknown' AND $2='reconciled' THEN clock_timestamp() ELSE updated_at END,
            raw=CASE WHEN $2='reconciled' OR (status='relayed' AND $2 IS NOT NULL) THEN NULL ELSE raw END,
            copy=CASE WHEN $2='reconciled' OR (status='relayed' AND $2 IS NOT NULL) THEN NULL ELSE copy END,
            reconcile_since=CASE WHEN $2='appended' THEN clock_timestamp() ELSE reconcile_since END,
            reconcile_next=clock_timestamp() + make_interval(secs => CASE WHEN $2='appended' THEN 5 ELSE $3::int8 END),
            reconcile_failures=$4 WHERE id=$1 AND status IN ('relayed','unknown') AND reconcile_since=$5 RETURNING status, draft_id")
            .bind(id).bind(state).bind(wait).bind(failures).bind(row.get::<chrono::DateTime<chrono::Utc>, _>(8)).fetch_optional(&mut *tx).await?;
        if updated.is_none() { release(&mut *tx, id).await?; }
        if let Some((status, Some(draft))) = updated.map(|r| (r.get::<String,_>(0), r.get::<Option<Uuid>,_>(1))) {
            if status == "relayed" { sqlx::query(DELETE_SENT_DRAFT).bind(draft).execute(&mut *tx).await?; }
        }
        tx.commit().await?;
    }
    Ok(())
}

/// Let the next pass look at a restarted search at once. A message that is being resent holds its own lease.
async fn release(db: impl sqlx::PgExecutor<'_>, submission: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE submission SET lease_until=NULL WHERE id=$1 AND status IN ('relayed','unknown')").bind(submission).execute(db).await?;
    Ok(())
}

async fn reconcile_one(app: &App, account_id: Uuid, message_id: String, sent_copy: String, copy: Option<Vec<u8>>, stale: bool, relayed: bool)
    -> Result<Option<&'static str>, Failure>
{
    let statement = format!("SELECT {} FROM account WHERE id=$1", accounts::COLUMNS);
    let account: accounts::Account = sqlx::query_as(&statement).bind(account_id).fetch_optional(&app.db).await
        .map_err(|_| Failure::Protocol)?.ok_or(Failure::Protocol)?;
    let sent: Option<String> = sqlx::query_scalar("SELECT name FROM folder WHERE account_id=$1 AND role='sent'").bind(account_id)
        .fetch_optional(&app.db).await.map_err(|_| Failure::Protocol)?;
    let sent = match sent {
        Some(sent) => sent,
        // Without a Sent folder, keep a copy by creating one, unless the provider saves sent mail itself.
        None if relayed && account.sent_copy == "append" => crate::folders::ensure_role(app, &account, "sent").await
            .map_err(|fault| if fault.1 == Failure::Authentication.code() { Failure::Authentication } else { Failure::Protocol })?,
        None => return Ok(Some("not-applicable")),
    };
    if !message_id.chars().all(|c| c.is_ascii_graphic() && c != '"' && c != '\\') { return Ok(Some("missing")) }
    let mut connection = accounts::connect_imap(app, &account).await?;
    let result = async {
        imap::select(&mut connection, &sent).await?;
        let found = !imap::uid_search(&mut connection, &format!("HEADER Message-ID \"{message_id}\"")).await?.is_empty();
        if found { return Ok(Some("reconciled")) }
        match (sent_copy.as_str(), account.sent_copy.as_str(), copy) {
            // Ambiguous submissions are only looked up; appending could claim a delivery that never happened.
            ("pending", "append", Some(copy)) if relayed => {
                imap::append(&mut connection, &sent, "(\\Seen)", &copy).await?;
                Ok(Some("appended"))
            }
            _ if stale => Ok(Some("missing")),
            _ => Ok(None),
        }
    }.await;
    imap::logout(connection).await;
    if matches!(result, Ok(Some("appended") | Some("reconciled"))) {
        let _ = sqlx::query("UPDATE account SET sync_requested=true WHERE id=$1").bind(account_id).execute(&app.db).await;
        app.wake.notify_waiters();
    }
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
