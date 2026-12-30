//! Capability `org.fuzzypeanut.mail.scheduling` 1.0.0 (prds/mail-calendar-delivery.md, mail-scheduling.openapi.json).
//!
//! A consuming application's browser module submits iTIP messages on a member's deliberate action. Delivery
//! uses the existing submission pipeline and operator-approved transport. Operations are scoped to the member
//! and organization and keep their request digest, so a replay never queues anything again.

use std::sync::Arc;
use axum::{body::Bytes, extract::{Query, State}, http::{HeaderMap, StatusCode}, response::IntoResponse, Json};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::Row;
use uuid::Uuid;
use crate::{App, Actor, Fault, Reply, actor, audit, body, ok, access::{self, Level}, accounts::{Account, COLUMNS}, drafts, invite,
    mime::{self, Mailbox}};

const NOT_PERMITTED: Fault = Fault(StatusCode::FORBIDDEN, "SEND_NOT_PERMITTED", "This account is not one of your sender identities.");
const NOT_FOUND: Fault = Fault(StatusCode::NOT_FOUND, "OPERATION_NOT_FOUND", "This scheduling message could not be found.");
const CONFLICT: Fault = Fault(StatusCode::CONFLICT, "OPERATION_CONFLICT", "This operation identifier was already used for a different message.");
const NOT_ALLOWED: Fault = Fault(StatusCode::CONFLICT, "RESUBMIT_NOT_ALLOWED", "This message cannot be sent again.");
const UNCONFIRMED: Fault = Fault(StatusCode::CONFLICT, "DUPLICATE_RISK_UNCONFIRMED",
    "This message may already have been delivered. Confirm the possible duplicate before sending it again.");

fn invalid(code: &'static str) -> Fault {
    match code {
        invite::SENDER_MISMATCH => Fault(StatusCode::BAD_REQUEST, code, "The organizer or responding attendee must be the sending account."),
        invite::NOT_PARTICIPANT => Fault(StatusCode::BAD_REQUEST, code, "Every recipient must be a participant of this event."),
        _ => Fault(StatusCode::BAD_REQUEST, invite::INVALID_MESSAGE, "Check the scheduling message."),
    }
}

/// Accounts in the current organization the member may send from: owned, organization-wide full sharing or an
/// individual full grant. Placeholders: $1 organization, $2 actor, $3 the actor's matched groups.
fn sendable(alias: &str) -> String {
    format!("{} AND {}", access::predicate(alias, "$1", "$2", "$3", Level::Full), access::send_sql(alias, "$1", "$2"))
}

pub async fn senders(State(app): State<Arc<App>>, headers: HeaderMap) -> Reply {
    let who = actor(&app, &headers).await?;
    let rows: Vec<(Uuid, String, String)> = sqlx::query_as(&format!(
        "SELECT a.id, a.email, a.display_name FROM account a WHERE {} ORDER BY lower(a.email), a.id LIMIT 200", sendable("a")))
        .bind(&who.organization).bind(who.id).bind(&who.groups).fetch_all(&app.db).await?;
    ok(json!({"items": rows.into_iter().map(|(id, address, name)| json!({"accountId": id, "address": address, "displayName": name})).collect::<Vec<_>>()}))
}

async fn sender(app: &App, who: &Actor, id: Uuid) -> Result<Account, Fault> {
    sqlx::query_as(&format!("SELECT {COLUMNS} FROM account a WHERE a.id=$4 AND {}", sendable("a")))
        .bind(&who.organization).bind(who.id).bind(&who.groups).bind(id).fetch_optional(&app.db).await?.ok_or(NOT_PERMITTED)
}

/// The member's operation with its submission. `authorized` also requires current send authority on its account.
async fn operation(app: &App, who: &Actor, id: Uuid, authorized: bool) -> Result<Option<(Value, Vec<u8>, Uuid, String, bool)>, Fault> {
    let authority = if authorized { format!("AND EXISTS (SELECT FROM account a WHERE a.id=o.account_id AND {})", sendable("a")) } else { String::new() };
    let row = sqlx::query(&format!("SELECT o.operation_id, o.account_id, o.method, o.request_digest, s.id, s.status, s.error_code, s.attempts,
            s.updated_at, s.raw IS NOT NULL AS stored
        FROM scheduling_operation o JOIN submission s ON s.id=o.submission_id
        WHERE o.organization=$1 AND o.actor=$2 AND o.operation_id=$4 AND ($3::text[] IS NOT NULL) {authority}"))
        .bind(&who.organization).bind(who.id).bind(&who.groups).bind(id).fetch_optional(&app.db).await?;
    Ok(row.map(|r| {
        let status: String = r.get("status");
        let value = json!({
            "operationId": r.get::<Uuid,_>("operation_id"), "accountId": r.get::<Uuid,_>("account_id"), "method": r.get::<String,_>("method"),
            "submission": {"id": r.get::<Uuid,_>("id"), "status": status, "errorCode": r.get::<Option<String>,_>("error_code"),
                "attempts": r.get::<i32,_>("attempts"), "updatedAt": r.get::<chrono::DateTime<chrono::Utc>,_>("updated_at")},
        });
        (value, r.get("request_digest"), r.get("id"), status, r.get("stored"))
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Submit {
    operation_id: Uuid, account_id: Uuid, method: String, recipients: Vec<String>, subject: String,
    #[serde(default)] note: String, calendar: String,
}

/// SHA-256 over the request fields exactly as sent (recipients lowercased), length-prefixed so fields cannot run together.
fn digest(request: &Submit, recipients: &[String]) -> Vec<u8> {
    let mut hash = Sha256::new();
    let mut field = |value: &[u8]| { hash.update((value.len() as u64).to_be_bytes()); hash.update(value); };
    field(request.account_id.as_bytes());
    field(request.method.as_bytes());
    field(&(recipients.len() as u64).to_be_bytes());
    for recipient in recipients { field(recipient.as_bytes()) }
    field(request.subject.as_bytes());
    field(request.note.as_bytes());
    field(request.calendar.as_bytes());
    hash.finalize().to_vec()
}

pub fn escape(text: &str) -> String {
    text.chars().filter(|c| *c == '\n' || !c.is_control()).map(|c| match c {
        '&' => "&amp;".into(), '<' => "&lt;".into(), '>' => "&gt;".into(), '"' => "&quot;".into(), '\'' => "&#39;".into(), '\n' => "<br>".into(),
        c => c.to_string(),
    }).collect()
}

pub async fn submit(State(app): State<Arc<App>>, headers: HeaderMap, bytes: Bytes) -> Reply {
    let who = actor(&app, &headers).await?;
    let request: Submit = body(&headers, &bytes)?;
    let recipients: Vec<String> = request.recipients.iter().map(|r| r.trim().to_ascii_lowercase()).collect();
    let digest = digest(&request, &recipients);
    if let Some(replayed) = replay(&app, &who, request.operation_id, &digest).await? { return Ok(replayed) }

    let method = match request.method.as_str() { "REQUEST" => "REQUEST", "CANCEL" => "CANCEL", "REPLY" => "REPLY", _ => return Err(invalid("")) };
    let account = sender(&app, &who, request.account_id).await?;
    let unique: std::collections::HashSet<&String> = recipients.iter().collect();
    if recipients.is_empty() || recipients.len() > 300 || unique.len() != recipients.len() || !recipients.iter().all(|r| mime::valid_address(r)) {
        return Err(invalid(""));
    }
    let subject = mime::clean_line(&request.subject, 900);
    if subject.is_empty() || request.subject.chars().count() > 900 || request.note.len() > 4096 || request.calendar.len() > invite::MAX_CALENDAR {
        return Err(invalid(""));
    }
    invite::validate(method, &request.calendar, &account.email.to_ascii_lowercase(), &recipients).map_err(invalid)?;
    let calendar = request.calendar.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l)).filter(|l| !l.is_empty()).collect::<Vec<_>>().join("\r\n") + "\r\n";
    let mailboxes: Vec<Mailbox> = recipients.iter().map(|address| Mailbox { name: String::new(), address: address.clone() }).collect();
    // REQUEST and CANCEL recipients are blind (envelope only). A REPLY goes to its single organizer.
    let (to, bcc): (&[Mailbox], &[Mailbox]) = if method == "REPLY" { (&mailboxes, &[]) } else { (&[], &mailboxes) };
    let message_id = drafts::new_message_id(&account.email);
    let (raw, copy) = mime::build(mime::Outgoing {
        from: &account.sender(), to, cc: &[], bcc, subject: &subject, html: &format!("<p>{}</p>", escape(&request.note)),
        message_id: &message_id, in_reply_to: None, refs: &[], date: chrono::Utc::now().timestamp(), attachments: vec![],
        extra_parts: vec![(format!("text/calendar; method={method}; charset=utf-8"), calendar)], automatic: None,
    }).map_err(|_| crate::UNAVAILABLE)?;

    let submission = Uuid::new_v4();
    let mut tx = app.db.begin().await?;
    crate::storage::message(&mut tx, &who, (raw.len() + copy.len()) as i64).await?;
    sqlx::query("INSERT INTO submission (organization,actor,id,account_id,message_id,subject,envelope_from,envelope_to,raw,copy,status)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'queued')")
        .bind(&who.organization).bind(who.id).bind(submission).bind(account.id).bind(&message_id).bind(&subject)
        .bind(&account.email).bind(&recipients).bind(&raw).bind(&copy).execute(&mut *tx).await?;
    let inserted = sqlx::query("INSERT INTO scheduling_operation (organization,actor,operation_id,account_id,submission_id,method,request_digest)
        VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING")
        .bind(&who.organization).bind(who.id).bind(request.operation_id).bind(account.id).bind(submission).bind(method).bind(&digest)
        .execute(&mut *tx).await?;
    if inserted.rows_affected() == 0 {
        // A concurrent identical call won: answer as its replay.
        tx.rollback().await?;
        return replay(&app, &who, request.operation_id, &digest).await?.ok_or(crate::UNAVAILABLE);
    }
    tx.commit().await?;
    audit(&app.db, &who, "scheduling.submit", Some(submission), "queued").await?;
    app.wake.notify_waiters();
    let (value, ..) = operation(&app, &who, request.operation_id, false).await?.ok_or(crate::UNAVAILABLE)?;
    Ok((StatusCode::ACCEPTED, Json(value)).into_response())
}

/// An existing operation answers with its current state and is never queued again.
async fn replay(app: &App, who: &Actor, id: Uuid, digest: &[u8]) -> Result<Option<axum::response::Response>, Fault> {
    let Some((value, stored, ..)) = operation(app, who, id, false).await? else { return Ok(None) };
    if stored != digest { return Err(CONFLICT) }
    if operation(app, who, id, true).await?.is_none() { return Err(NOT_PERMITTED) }
    Ok(Some(Json(value).into_response()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target { operation: Uuid }

pub async fn status(State(app): State<Arc<App>>, headers: HeaderMap, Query(target): Query<Target>) -> Reply {
    let who = actor(&app, &headers).await?;
    let (value, ..) = operation(&app, &who, target.operation, true).await?.ok_or(NOT_FOUND)?;
    ok(value)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Resubmit { #[serde(default)] confirm_possible_duplicate: bool }

/// Deliberate, member-authorized resubmission of the same stored message after `failed` or a confirmed `unknown`.
pub async fn resubmit(State(app): State<Arc<App>>, headers: HeaderMap, Query(target): Query<Target>, bytes: Bytes) -> Reply {
    let who = actor(&app, &headers).await?;
    let request: Resubmit = body(&headers, &bytes)?;
    let (_, _, submission, status, stored) = operation(&app, &who, target.operation, true).await?.ok_or(NOT_FOUND)?;
    match status.as_str() {
        "failed" => {}
        "unknown" if request.confirm_possible_duplicate => {}
        "unknown" => return Err(UNCONFIRMED),
        _ => return Err(NOT_ALLOWED),
    }
    if !stored { return Err(NOT_ALLOWED) }
    let updated = sqlx::query(&format!("UPDATE submission SET status='queued', phase='none', attempts=0, error_code=NULL, not_before=clock_timestamp(),
        updated_at=clock_timestamp(), {} WHERE id=$1 AND status=$2 AND raw IS NOT NULL", crate::send::RECONCILE_RESET)).bind(submission).bind(&status).execute(&app.db).await?;
    if updated.rows_affected() == 0 { return Err(NOT_ALLOWED) }
    audit(&app.db, &who, "scheduling.resubmit", Some(submission), &status).await?;
    app.wake.notify_waiters();
    let (value, ..) = operation(&app, &who, target.operation, false).await?.ok_or(crate::UNAVAILABLE)?;
    Ok((StatusCode::ACCEPTED, Json(value)).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Page { after: Option<String>, limit: Option<i64> }

pub async fn replies(State(app): State<Arc<App>>, headers: HeaderMap, Query(page): Query<Page>) -> Reply {
    let who = actor(&app, &headers).await?;
    let after = match page.after.as_deref() {
        None => 0,
        Some(value) if value.bytes().all(|b| b.is_ascii_digit()) && (value == "0" || (!value.starts_with('0') && value.len() <= 19)) => value.parse::<i64>().map_err(|_| crate::INVALID)?,
        Some(_) => return Err(crate::INVALID),
    };
    let limit = page.limit.unwrap_or(50);
    if !(1..=100).contains(&limit) { return Err(crate::INVALID) }
    let rows = sqlx::query(&format!("SELECT r.position, r.account_id, r.organizer, r.uid, r.recurrence_id, r.recurrence_zone, r.sequence,
            r.dtstamp, r.attendee, r.partstat, r.received_at
        FROM scheduling_reply r JOIN account a ON a.id=r.account_id
        WHERE r.position > $4 AND {} ORDER BY r.position LIMIT $5", sendable("a")))
        .bind(&who.organization).bind(who.id).bind(&who.groups).bind(after).bind(limit).fetch_all(&app.db).await?;
    let next = rows.last().map(|r| r.get::<i64,_>("position")).unwrap_or(after);
    let items: Vec<Value> = rows.iter().map(|r| json!({
        "cursor": r.get::<i64,_>("position").to_string(), "accountId": r.get::<Uuid,_>("account_id"), "organizer": r.get::<String,_>("organizer"),
        "uid": r.get::<String,_>("uid"),
        "recurrenceId": r.get::<Option<String>,_>("recurrence_id").map(|value| json!({"value": value, "tzid": r.get::<Option<String>,_>("recurrence_zone")})),
        "sequence": r.get::<i32,_>("sequence"), "dtstamp": r.get::<String,_>("dtstamp"), "attendee": r.get::<String,_>("attendee"),
        "partstat": r.get::<String,_>("partstat"), "receivedAt": r.get::<chrono::DateTime<chrono::Utc>,_>("received_at"),
        "assurance": "unverified-email",
    })).collect();
    ok(json!({"items": items, "next": next.to_string()}))
}

/// Record attendance claims from a cached Inbox message, inside the caller's body-caching transaction. A message from a
/// blocked sender is never passed to Calendar, even while its move to Junk is still outstanding (PRD 0067 B-12).
pub async fn record(tx: &mut sqlx::PgConnection, message: Uuid, raw: &[u8]) -> Result<(), sqlx::Error> {
    // Of more authors than Mail reads, none is the one who answers.
    if !crate::headers::whole(raw) { return Ok(()) }
    let Some(parsed) = mime::parse(raw) else { return Ok(()) };
    let Some(text) = parsed.parts().find(|p| p.is_content_type("text", "calendar")).and_then(|p| p.text()) else { return Ok(()) };
    if text.len() > invite::MAX_INCOMING { return Ok(()) }
    let Some((account, email)) = sqlx::query_as::<_, (Uuid, String)>("SELECT m.account_id, a.email FROM message m
        JOIN folder f ON f.id=m.folder_id JOIN account a ON a.id=m.account_id WHERE m.id=$1 AND f.role='inbox' AND NOT m.blocked")
        .bind(message).fetch_optional(&mut *tx).await? else { return Ok(()) };
    let from = mime::summarize(raw).from.address.trim().to_ascii_lowercase();
    let organizer = email.to_ascii_lowercase();
    let claims = invite::claims(&text, &from, &organizer);
    if claims.is_empty() { return Ok(()) }
    let source = Sha256::digest(raw).to_vec();
    for claim in claims {
        let known: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM scheduling_reply WHERE account_id=$1 AND source=$2 AND component=$3)")
            .bind(account).bind(&source).bind(claim.component).fetch_one(&mut *tx).await?;
        if known { continue }
        let position: i64 = sqlx::query_scalar("UPDATE scheduling_reply_position SET position=position+1 RETURNING position")
            .fetch_one(&mut *tx).await?;
        let (recurrence, zone) = claim.recurrence.map_or((None, None), |(value, zone)| (Some(value), zone));
        sqlx::query("INSERT INTO scheduling_reply (position,account_id,source,component,organizer,uid,recurrence_id,recurrence_zone,sequence,dtstamp,attendee,partstat)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) ON CONFLICT (account_id,source,component) DO NOTHING")
            .bind(position).bind(account).bind(&source).bind(claim.component).bind(&organizer).bind(&claim.uid).bind(recurrence).bind(zone)
            .bind(claim.sequence).bind(&claim.dtstamp).bind(&claim.attendee).bind(claim.partstat).execute(&mut *tx).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn request(note: &str) -> Submit {
        Submit { operation_id: Uuid::nil(), account_id: Uuid::nil(), method: "REQUEST".into(), recipients: vec![], subject: "s".into(),
            note: note.into(), calendar: "c".into() }
    }
    #[test]
    fn digest_separates_fields_and_escape_neutralizes_markup() {
        let one = digest(&request("ab"), &["x@example.test".into()]);
        assert_eq!(one, digest(&request("ab"), &["x@example.test".into()]));
        assert_ne!(one, digest(&request("a"), &["x@example.test".into()]));
        assert_ne!(one, digest(&request("ab"), &["y@example.test".into()]));
        assert_eq!(escape("<b>&\"x'\n"), "&lt;b&gt;&amp;&quot;x&#39;<br>");
    }
}
