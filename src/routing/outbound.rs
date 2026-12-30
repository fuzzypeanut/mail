//! Capability `org.fuzzypeanut.mail.submission` 1.0.0 (mail-submission.openapi.json): another application sends from an address of the
//! organization. The platform says who calls and with which grant, and the grant names the address. A message goes through the
//! queue of `send`, which asks again about the grant before it connects and before the message leaves.

use std::sync::Arc;
use axum::{Json, body::Bytes, extract::{OriginalUri, Path, Query, State}, http::{HeaderMap, StatusCode}, response::{IntoResponse, Response}};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool, Row};
use uuid::Uuid;
use crate::{Actor, App, Fault, MISSING, PREFIX, Reply, accounts::{Account, COLUMNS}, content, drafts, html, mime::{self, Mailbox}, ok, scheduling, single, storage};
use super::{NOBODY, administrator, administrator_at, audit, authority::Sending, platform::{self, Caller, Failed}};

pub const INTERFACE: &str = "org.fuzzypeanut.mail.submission";
pub const MAJOR: i32 = 1;
/// The route that Mail's manifest names for this capability.
pub const ROUTE: &str = "/application-mail";

const RECIPIENTS: usize = 300;
const CONTENT: usize = 1024 * 1024;
const PART: usize = 2 * 1024 * 1024;
/// How often applications may have passed on a conversation without a person when Mail sends another automatic message in it.
const HOPS: i32 = 5;
/// Attachments of one application that no message uses yet.
const UPLOADS: i64 = 200;
const UPLOAD_BYTES: i64 = 1 << 30;
/// Recipients within an hour, of one address and of the organization, and messages of one application within a minute.
const HOURLY: i64 = 2_000;
const HOURLY_TOGETHER: i64 = 10_000;
const MINUTELY: i64 = 60;

/// An answer of this capability instead of what was asked for. It names no content.
pub struct Problem(StatusCode, &'static str, Option<i64>);
type Answer<T = Response> = Result<T, Problem>;

const GONE: Problem = Problem(StatusCode::NOT_FOUND, "DESTINATION_GONE", None);
const UNKNOWN: Problem = Problem(StatusCode::NOT_FOUND, "OPERATION_UNKNOWN", None);
const DENIED: Problem = Problem(StatusCode::FORBIDDEN, "CALL_DENIED", None);
const NOT_NOW: Problem = Problem(StatusCode::SERVICE_UNAVAILABLE, "SENDER_BUSY", Some(5));
/// The application's own share is used up. It frees some by cancelling messages that wait or failed.
const FULL: Problem = Problem(StatusCode::SERVICE_UNAVAILABLE, "STORAGE_FULL", Some(600));
const TOO_LARGE: Problem = Problem(StatusCode::UNPROCESSABLE_ENTITY, "MESSAGE_TOO_LARGE", None);
const fn invalid(code: &'static str) -> Problem { Problem(StatusCode::UNPROCESSABLE_ENTITY, code, None) }
const fn busy(seconds: i64) -> Problem { Problem(StatusCode::SERVICE_UNAVAILABLE, "SENDER_BUSY", Some(seconds)) }
const fn conflict(code: &'static str) -> Problem { Problem(StatusCode::CONFLICT, code, None) }

impl IntoResponse for Problem {
    fn into_response(self) -> Response {
        let mut body = json!({"code": self.1});
        if let Some(seconds) = self.2 { body["retryAfterSeconds"] = json!(seconds) }
        (self.0, Json(body)).into_response()
    }
}
impl From<sqlx::Error> for Problem {
    fn from(error: sqlx::Error) -> Problem { eprintln!("mail submission by an application: {error}"); NOT_NOW }
}
/// Of the parts of Mail that answer members: no room, or no thread. Limits of what is stored are told apart where they arise.
impl From<Fault> for Problem { fn from(_: Fault) -> Problem { NOT_NOW } }

/// Who calls, and the address that the grant is for. The token works once, so the whole request is checked with it.
async fn caller(app: &App, headers: &HeaderMap, method: &str, uri: &axum::http::Uri, body: &[u8]) -> Answer<(Caller, Account)> {
    let token = single(headers, "x-fp-service-call").ok_or(DENIED)?;
    let operation = uri.path_and_query().and_then(|all| all.as_str().strip_prefix(PREFIX)).and_then(|rest| rest.strip_prefix(ROUTE)).ok_or(DENIED)?;
    let caller = platform::verify(app, token, method, operation, body, platform::authorization(headers)).await.map_err(|failed| if matches!(failed, Failed::Refused { .. }) { DENIED } else { NOT_NOW })?;
    if (caller.interface.as_str(), caller.major, caller.direction.as_str()) != (INTERFACE, MAJOR, "call") { return Err(DENIED) }
    let account: Option<Account> = match Uuid::parse_str(&caller.destination) {
        Ok(id) if id.to_string() == caller.destination => sqlx::query_as(&format!("SELECT {COLUMNS} FROM account WHERE organization=$1 AND id=$2 AND owner='organization' AND applications"))
            .bind(&caller.organization).bind(id).fetch_optional(&app.db).await?,
        _ => None,
    };
    let account = account.ok_or(GONE)?;
    renewed(&app.db, &caller, account.id).await?;
    Ok((caller, account))
}

/// Directly before a lasting effect. Preparing it can take longer than the answer about the caller may be relied on.
async fn still(app: &App, caller: &Caller, account: Uuid) -> Answer<()> {
    if std::time::Instant::now() < caller.until { return Ok(()) }
    let sending = Sending { organization: caller.organization.clone(), application: caller.plugin.clone(), grant_id: caller.grant.clone(), account_id: account };
    if sending.allowed(app).await { Ok(()) } else { Err(NOT_NOW) }
}

/// The application has a grant for this address. If messages of it wait because the grant they were given with has ended, they
/// go on with this one: an administrator confirmed it for the same application and the same address.
async fn renewed(db: &PgPool, caller: &Caller, account: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE submission SET grant_id=$4, ungranted_since=NULL WHERE id IN (SELECT id FROM submission WHERE organization=$1 AND application=$2 AND account_id=$3
            AND grant_id<>$4 AND ungranted_since > clock_timestamp() - interval '24 hours' AND status IN ('queued','scheduled') FOR UPDATE SKIP LOCKED)")
        .bind(&caller.organization).bind(&caller.plugin).bind(account).bind(&caller.grant).execute(db).await?;
    Ok(())
}

// For the browser of an administrator, and for the platform when a grant is requested.

fn limits() -> Value { json!({"maxMessageBytes": drafts::MESSAGE_LIMIT, "acceptsAttachments": true, "maxAttachments": 100, "maxAttachmentBytes": drafts::ATTACHMENT_LIMIT}) }

/// Whether messages can be sent from the address now, and why not.
fn availability(account: &Account) -> Value {
    match account.status.as_str() {
        "credentials" => json!({"availability": "unavailable", "code": "CREDENTIALS_REFUSED"}),
        "disabled" => json!({"availability": "unavailable", "code": "MAILBOX_DISABLED"}),
        _ => json!({"availability": "available"}),
    }
}

fn destination(account: &Account) -> Value {
    let mut shown = availability(account);
    shown["destinationId"] = json!(account.id);
    shown["label"] = json!(account.email.chars().take(200).collect::<String>());
    shown["limits"] = limits();
    shown
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Page { after: Option<Uuid>, limit: Option<i64> }

pub async fn destinations(State(app): State<Arc<App>>, headers: HeaderMap, Query(page): Query<Page>) -> Reply {
    let who = administrator_at(&app, &headers, "application-mail").await?;
    let limit = page.limit.unwrap_or(50);
    if !(1..=100).contains(&limit) { return Err(crate::INVALID) }
    let mut accounts: Vec<Account> = sqlx::query_as(&format!("SELECT {COLUMNS} FROM account WHERE organization=$1 AND owner='organization' AND applications AND id > $2 ORDER BY id LIMIT $3"))
        .bind(&who.organization).bind(page.after.unwrap_or(NOBODY)).bind(limit + 1).fetch_all(&app.db).await?;
    let more = accounts.len() as i64 > limit;
    accounts.truncate(limit as usize);
    let mut answer = json!({"items": accounts.iter().map(destination).collect::<Vec<_>>()});
    if let Some(last) = accounts.last().filter(|_| more) { answer["next"] = json!(last.id) }
    ok(answer)
}

pub async fn one_destination(State(app): State<Arc<App>>, headers: HeaderMap, Path(id): Path<String>) -> Reply {
    let who = administrator_at(&app, &headers, "application-mail").await?;
    let id = Uuid::parse_str(&id).ok().filter(|parsed| parsed.to_string() == id).ok_or(MISSING)?;
    let account: Account = sqlx::query_as(&format!("SELECT {COLUMNS} FROM account WHERE organization=$1 AND id=$2 AND owner='organization' AND applications"))
        .bind(&who.organization).bind(id).fetch_optional(&app.db).await?.ok_or(MISSING)?;
    ok(destination(&account))
}

/// SQL: a submission whose content only waits for somebody to send it again.
const GIVEN_UP: &str = "raw IS NOT NULL AND (status='failed' OR (status='unknown' AND sent_copy NOT IN ('pending','appended')))";

/// Which applications use the space for messages. Numbers only.
pub async fn applications(State(app): State<Arc<App>>, headers: HeaderMap) -> Reply {
    let who = administrator(&app, &headers).await?;
    let rows: Vec<(String, i64, i64, i64)> = sqlx::query_as(&format!("SELECT application, count(*), sum(octet_length(raw)::int8 + coalesce(octet_length(copy), 0))::int8, count(*) FILTER (WHERE {GIVEN_UP})
        FROM submission WHERE organization=$1 AND actor=$2 AND application IS NOT NULL AND raw IS NOT NULL GROUP BY application ORDER BY 2 DESC, 1"))
        .bind(&who.organization).bind(NOBODY).fetch_all(&app.db).await?;
    let items: Vec<Value> = rows.into_iter().map(|(application, messages, bytes, failed)| json!({"application": application, "messages": messages, "bytes": bytes, "failed": failed,
        "mostMessages": storage::APPLICATION_MESSAGES, "mostBytes": storage::APPLICATION_BYTES})).collect();
    ok(json!({"items": items}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Removal { application: String }

/// Remove the content of an application's messages that were not sent. Their state stays, and nobody can send them again.
pub async fn discard(State(app): State<Arc<App>>, headers: HeaderMap, bytes: Bytes) -> Reply {
    let who = administrator(&app, &headers).await?;
    let removal: Removal = crate::body(&headers, &bytes)?;
    ok(json!({"discarded": remove(&app.db, &who, &removal.application).await?}))
}

pub async fn remove(db: &PgPool, who: &Actor, application: &str) -> Result<u64, Fault> {
    let mut tx = db.begin().await?;
    waits(&mut tx, &who.organization, application).await?;
    let discarded = sqlx::query(&format!("UPDATE submission SET raw=NULL, copy=NULL WHERE organization=$1 AND actor=$2 AND application=$3 AND {GIVEN_UP}"))
        .bind(&who.organization).bind(NOBODY).bind(application).execute(&mut *tx).await?.rows_affected();
    // Only an application that has messages is named: nothing else comes from the request into the audit.
    crate::audit(&mut *tx, who, "application.discard", None, &if discarded > 0 { format!("success {application}") } else { "nothing".into() }).await?;
    tx.commit().await?;
    Ok(discarded)
}

// By grant.

pub async fn check(State(app): State<Arc<App>>, headers: HeaderMap, OriginalUri(uri): OriginalUri) -> Answer {
    let (_, account) = caller(&app, &headers, "GET", &uri, b"").await?;
    let mut state = availability(&account);
    let sender = account.sender();
    state["address"] = json!(sender.address);
    state["name"] = json!(sender.name);
    state["limits"] = limits();
    state["maxRecipients"] = json!(RECIPIENTS);
    Ok(Json(state).into_response())
}

/// One application's requests that store something wait for each other, so that together they keep its limits.
async fn alone(tx: &mut PgConnection, caller: &Caller) -> Result<(), sqlx::Error> { waits(tx, &caller.organization, &caller.plugin).await }
async fn waits(tx: &mut PgConnection, organization: &str, application: &str) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('mail application ' || $1 || ' ' || $2, 0))").bind(organization).bind(application).execute(tx).await?;
    Ok(())
}

pub async fn upload(State(app): State<Arc<App>>, headers: HeaderMap, OriginalUri(uri): OriginalUri, Path(id): Path<String>, bytes: Bytes) -> Answer {
    let (caller, account) = caller(&app, &headers, "PUT", &uri, &bytes).await?;
    let id = Uuid::parse_str(&id).map_err(|_| invalid("PART_INVALID"))?;
    let [Some(offset), Some(size)] = numbers(uri.query().unwrap_or_default(), ["offset", "size"]) else { return Err(invalid("PART_INVALID")) };
    if size > drafts::ATTACHMENT_LIMIT { return Err(Problem(StatusCode::PAYLOAD_TOO_LARGE, "MESSAGE_TOO_LARGE", None)) }
    let length = bytes.len() as i64;
    if length == 0 || bytes.len() > PART || offset + length > size { return Err(invalid("PART_INVALID")) }
    let mut tx = app.db.begin().await?;
    alone(&mut tx, &caller).await?;
    let known: Option<(Uuid, i32, i32, Uuid)> = sqlx::query_as("SELECT id, size, received, account_id FROM application_attachment WHERE organization=$1 AND application=$2 AND attachment_id=$3 FOR UPDATE")
        .bind(&caller.organization).bind(&caller.plugin).bind(id).fetch_optional(&mut *tx).await?;
    let (row, received) = match known {
        Some((row, stated, received, of)) => {
            if i64::from(stated) != size || of != account.id { return Err(conflict("SIZE_MISMATCH")) }
            (row, i64::from(received))
        }
        None => {
            let (waiting, stored): (i64, i64) = sqlx::query_as("SELECT count(*), coalesce(sum(size), 0)::int8 FROM application_attachment WHERE organization=$1 AND application=$2")
                .bind(&caller.organization).bind(&caller.plugin).fetch_one(&mut *tx).await?;
            if waiting >= UPLOADS || stored + size > UPLOAD_BYTES { return Err(busy(600)) }
            let row = Uuid::new_v4();
            sqlx::query("INSERT INTO application_attachment (organization,application,attachment_id,account_id,id,size) VALUES ($1,$2,$3,$4,$5,$6)")
                .bind(&caller.organization).bind(&caller.plugin).bind(id).bind(account.id).bind(row).bind(size as i32).execute(&mut *tx).await?;
            (row, 0)
        }
    };
    let received = if offset + length <= received { received } else {
        if offset != received { return Err(conflict("OFFSET_MISMATCH")) }
        sqlx::query("UPDATE application_attachment SET data=data||$2, received=received+$3 WHERE id=$1").bind(row).bind(&bytes[..]).bind(length as i32).execute(&mut *tx).await?;
        received + length
    };
    still(&app, &caller, account.id).await?;
    tx.commit().await?;
    Ok(Json(json!({"received": received, "size": size})).into_response())
}

/// These parameters of a query, each once and nothing else.
pub fn numbers<const N: usize>(query: &str, names: [&str; N]) -> [Option<i64>; N] {
    let mut found = [None; N];
    for pair in query.split('&') {
        let known = pair.split_once('=').and_then(|(name, value)| Some((names.iter().position(|known| *known == name)?, value)));
        let Some((at, value)) = known else { return [None; N] };
        let digits = (1..=9).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_digit());
        if !digits || found[at].replace(value.parse().unwrap_or(0)).is_some() { return [None; N] }
    }
    found
}

#[derive(Serialize, Deserialize)]
struct Person { address: String, #[serde(default, skip_serializing_if = "String::is_empty")] name: String }
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Attached { attachment_id: Uuid, filename: String, media_type: String }
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Answered { #[serde(default, skip_serializing_if = "Option::is_none")] delivery_id: Option<Uuid>, #[serde(default, skip_serializing_if = "Option::is_none")] operation_id: Option<Uuid> }

/// Its serialization is what the digest of a request is made of. A later version may only add fields that are left out when
/// they are not there.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Message {
    operation_id: Uuid,
    to: Vec<Person>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")] cc: Vec<Person>,
    subject: String,
    #[serde(default, skip_serializing_if = "Option::is_none")] text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] html: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")] attachments: Vec<Attached>,
    #[serde(default, skip_serializing_if = "Option::is_none")] reply_to: Option<Answered>,
    automatic: bool,
    #[serde(default)] hops: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")] send_at: Option<DateTime<Utc>>,
}

fn digest(account: Uuid, message: &Message) -> Vec<u8> {
    let mut hash = Sha256::new();
    hash.update(account.as_bytes());
    hash.update(serde_json::to_vec(message).unwrap_or_default());
    hash.finalize().to_vec()
}

fn people(list: &[Person]) -> Option<Vec<Mailbox>> {
    let list: Vec<Mailbox> = list.iter().map(|p| Mailbox { name: p.name.trim().to_owned(), address: p.address.trim().to_owned() }).collect();
    drafts::valid_mailboxes(&list).then_some(list)
}

/// What a message answers: its thread headers, the first message of the conversation, and the hops so far.
#[derive(Default)]
struct Thread { parent: Option<String>, refs: Vec<String>, conversation: Option<Uuid>, hops: i32 }

/// Only what this application had from this address: a delivery that it accepted, or a message of its own.
async fn thread(tx: &mut PgConnection, caller: &Caller, account: Uuid, answered: &Answered) -> Answer<Thread> {
    let found: Option<(Option<String>, Option<String>, Uuid, i32)> = match (answered.delivery_id, answered.operation_id) {
        (Some(delivery), None) => sqlx::query_as("SELECT m.message_id, coalesce(f.message_id, s.message_id), coalesce(m.conversation, m.id), m.hops
                FROM route_delivery d JOIN routed_message m ON m.organization=d.organization AND m.id=d.message JOIN mail_route r ON r.organization=d.organization AND r.id=d.route_id
                    LEFT JOIN routed_message f ON f.organization=m.organization AND f.id=m.conversation LEFT JOIN submission s ON s.organization=m.organization AND s.id=m.conversation
                WHERE d.organization=$1 AND d.provider=$2 AND d.id=$4 AND d.status='accepted' AND coalesce(m.account_id, r.account_id)=$3")
            .bind(&caller.organization).bind(&caller.plugin).bind(account).bind(delivery).fetch_optional(tx).await?,
        (None, Some(operation)) => sqlx::query_as("SELECT s.message_id, coalesce(f.message_id, e.message_id), coalesce(s.conversation, s.id), s.hops
                FROM application_message o JOIN submission s ON s.id=o.submission_id
                    LEFT JOIN routed_message f ON f.organization=s.organization AND f.id=s.conversation LEFT JOIN submission e ON e.organization=s.organization AND e.id=s.conversation
                WHERE o.organization=$1 AND o.application=$2 AND o.account_id=$3 AND o.operation_id=$4")
            .bind(&caller.organization).bind(&caller.plugin).bind(account).bind(operation).fetch_optional(tx).await?,
        _ => return Err(invalid("MESSAGE_INVALID")),
    };
    let (parent, first, conversation, hops) = found.ok_or(invalid("REPLY_UNKNOWN"))?;
    // They come from a message from outside. One that would not be a message ID in a header is left out.
    let safe = |id: &String| id.len() <= 900 && id.bytes().all(|b| b.is_ascii_graphic() && b != b'<' && b != b'>');
    let parent = parent.filter(safe);
    let refs = first.filter(safe).filter(|first| Some(first) != parent.as_ref()).into_iter().chain(parent.clone()).collect();
    Ok(Thread { parent, refs, conversation: Some(conversation), hops })
}

/// Seconds to wait, if a limit is reached.
async fn limited(tx: &mut PgConnection, caller: &Caller, account: Uuid, recipients: i64) -> Result<Option<i64>, sqlx::Error> {
    // Of the organization together, so that two applications can't both take the last place.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('mail application limits ' || $1, 0))").bind(&caller.organization).execute(&mut *tx).await?;
    type Used = (i64, i64, i64, i64, i64);
    let (address, together, own_address, own, messages): Used = sqlx::query_as("SELECT coalesce(sum(recipients) FILTER (WHERE account_id=$2), 0)::int8, coalesce(sum(recipients), 0)::int8,
            coalesce(sum(recipients) FILTER (WHERE application=$3 AND account_id=$2), 0)::int8, coalesce(sum(recipients) FILTER (WHERE application=$3), 0)::int8,
            count(*) FILTER (WHERE application=$3 AND created_at > clock_timestamp() - interval '1 minute')
        FROM application_message WHERE organization=$1 AND created_at > clock_timestamp() - interval '1 hour'")
        .bind(&caller.organization).bind(account).bind(&caller.plugin).fetch_one(tx).await?;
    // One application has at most three quarters of each, so that something is left for another one.
    let used_up = address + recipients > HOURLY || together + recipients > HOURLY_TOGETHER || own_address + recipients > HOURLY / 4 * 3 || own + recipients > HOURLY_TOGETHER / 4 * 3;
    Ok(if used_up { Some(600) } else if messages >= MINUTELY { Some(30) } else { None })
}

const OPERATION: &str = "o.operation_id, o.request_digest, s.id, s.status, s.error_code, s.attempts, s.not_before, s.updated_at, coalesce(s.conversation, s.id) AS conversation,
    s.raw IS NOT NULL AS stored FROM application_message o JOIN submission s ON s.id=o.submission_id
    WHERE o.organization=$1 AND o.application=$2 AND o.account_id=$3 AND o.operation_id=$4";

fn operation(row: &sqlx::postgres::PgRow) -> Value {
    let mut shown = json!({"operationId": row.get::<Uuid, _>("operation_id"), "status": row.get::<String, _>("status"), "attempts": row.get::<i32, _>("attempts"),
        "conversationId": row.get::<Uuid, _>("conversation"), "notBefore": row.get::<DateTime<Utc>, _>("not_before"), "updatedAt": row.get::<DateTime<Utc>, _>("updated_at")});
    if let Some(code) = row.get::<Option<String>, _>("error_code") { shown["code"] = json!(code) }
    shown
}

async fn find(db: impl sqlx::PgExecutor<'_>, caller: &Caller, account: Uuid, id: Uuid, lock: bool) -> Result<Option<sqlx::postgres::PgRow>, sqlx::Error> {
    sqlx::query(&format!("SELECT {OPERATION}{}", if lock { " FOR UPDATE OF s" } else { "" })).bind(&caller.organization).bind(&caller.plugin).bind(account).bind(id).fetch_optional(db).await
}

pub async fn submit(State(app): State<Arc<App>>, headers: HeaderMap, OriginalUri(uri): OriginalUri, bytes: Bytes) -> Answer {
    let (caller, account) = caller(&app, &headers, "POST", &uri, &bytes).await?;
    let message: Message = crate::body(&headers, &bytes).map_err(|_| invalid("MESSAGE_INVALID"))?;
    drop(bytes);
    let digest = digest(account.id, &message);
    // The same message again, whatever became of it.
    let known: Option<Vec<u8>> = sqlx::query_scalar("SELECT request_digest FROM application_message WHERE organization=$1 AND application=$2 AND operation_id=$3")
        .bind(&caller.organization).bind(&caller.plugin).bind(message.operation_id).fetch_optional(&app.db).await?;
    if let Some(known) = known { return repeated(&app.db, &caller, account.id, message.operation_id, known == digest).await }

    let (Some(to), Some(cc)) = (people(&message.to), people(&message.cc)) else { return Err(invalid("RECIPIENT_INVALID")) };
    if to.is_empty() { return Err(invalid("RECIPIENT_INVALID")) }
    let recipients: Vec<String> = to.iter().chain(&cc).map(|m| m.address.clone()).collect();
    if recipients.len() > RECIPIENTS { return Err(invalid("TOO_MANY_RECIPIENTS")) }
    if message.subject.chars().count() > 900 || message.subject.chars().any(char::is_control) || !(0..=25).contains(&message.hops) || message.attachments.len() > 100 { return Err(invalid("MESSAGE_INVALID")) }
    let now = Utc::now();
    if message.send_at.is_some_and(|at| at > now + chrono::Duration::days(366)) { return Err(invalid("MESSAGE_INVALID")) }
    let source = match (&message.text, &message.html) {
        (Some(text), None) => scheduling::escape(text),
        (None, Some(html)) => html.clone(),
        _ => return Err(invalid("MESSAGE_INVALID")),
    };
    if message.text.as_ref().or(message.html.as_ref()).is_some_and(|content| content.len() > CONTENT) { return Err(TOO_LARGE) }

    let ids: Vec<Uuid> = message.attachments.iter().map(|a| a.attachment_id).collect();
    let size: i64 = sqlx::query_scalar("SELECT coalesce(sum(size), 0)::int8 FROM application_attachment WHERE organization=$1 AND application=$2 AND attachment_id=ANY($3)")
        .bind(&caller.organization).bind(&caller.plugin).bind(&ids).fetch_one(&app.db).await?;
    if size + source.len() as i64 > drafts::MESSAGE_LIMIT { return Err(TOO_LARGE) }
    let html = html::apart(account.id, move || drafts::clean_html(&source)).await?.ok_or(TOO_LARGE)?;
    // As when a member sends: a message takes several times the size of its attachments while it is put together.
    let _space = content::reading(account.id, (size.max(0) as usize).saturating_mul(5) / 4).await?;

    let mut tx = app.db.begin().await?;
    alone(&mut tx, &caller).await?;
    // The address may have been closed or removed since, and a request with the same ID may have been first.
    let open: Option<bool> = sqlx::query_scalar("SELECT applications FROM account WHERE organization=$1 AND id=$2 FOR SHARE").bind(&caller.organization).bind(account.id).fetch_optional(&mut *tx).await?;
    if open != Some(true) { return Err(GONE) }
    let known: Option<Vec<u8>> = sqlx::query_scalar("SELECT request_digest FROM application_message WHERE organization=$1 AND application=$2 AND operation_id=$3")
        .bind(&caller.organization).bind(&caller.plugin).bind(message.operation_id).fetch_optional(&mut *tx).await?;
    if let Some(known) = known {
        tx.rollback().await?;
        return repeated(&app.db, &caller, account.id, message.operation_id, known == digest).await;
    }
    let thread = match &message.reply_to { Some(answered) => thread(&mut tx, &caller, account.id, answered).await?, None => Thread::default() };
    let hops = if message.automatic { message.hops.max(thread.hops) } else { 0 };
    if hops >= HOPS { return Err(invalid("LOOP_DETECTED")) }
    if let Some(seconds) = limited(&mut tx, &caller, account.id, recipients.len() as i64).await? { return Err(busy(seconds)) }
    let bytes = (size + html.len() as i64) * 8 / 3;
    if !storage::application(&mut tx, &caller.organization, &caller.plugin, bytes).await? { return Err(FULL) }
    let nobody = Actor { organization: caller.organization.clone(), id: NOBODY, groups: Vec::new() };
    storage::message(&mut tx, &nobody, bytes).await.map_err(|fault| if fault.0 == StatusCode::CONFLICT { busy(600) } else { NOT_NOW })?;

    let mut attachments = Vec::with_capacity(ids.len());
    for attached in &message.attachments {
        let kind = attached.media_type.to_ascii_lowercase();
        if attached.filename.trim().is_empty() || attached.filename.len() > 255 || !drafts::valid_content_type(&kind) { return Err(invalid("MESSAGE_INVALID")) }
        let row: Option<Uuid> = sqlx::query_scalar("SELECT id FROM application_attachment WHERE organization=$1 AND application=$2 AND attachment_id=$3 AND account_id=$4 AND received=size FOR UPDATE")
            .bind(&caller.organization).bind(&caller.plugin).bind(attached.attachment_id).bind(account.id).fetch_optional(&mut *tx).await?;
        let row = row.ok_or(invalid("ATTACHMENT_UNKNOWN"))?;
        let data = content::read(&mut tx, "application_attachment", "data", row).await?.ok_or(NOT_NOW)?;
        // Removed here, so the same one can't be there twice.
        sqlx::query("DELETE FROM application_attachment WHERE id=$1").bind(row).execute(&mut *tx).await?;
        attachments.push((mime::safe_filename(&attached.filename), kind, data, None));
    }
    let not_before = message.send_at.filter(|at| *at > now);
    let scheduled = not_before.is_some_and(|at| at > now + chrono::Duration::seconds(30));
    let (from, message_id, id) = (account.sender(), drafts::new_message_id(&account.email), Uuid::new_v4());
    let outgoing = mime::Outgoing { from: &from, to: &to, cc: &cc, bcc: &[], subject: message.subject.trim(), html: &html, message_id: &message_id, in_reply_to: thread.parent.as_deref(),
        refs: &thread.refs, date: not_before.unwrap_or(now).timestamp(), attachments, extra_parts: vec![],
        automatic: message.automatic.then_some(if message.reply_to.is_some() { "auto-replied" } else { "auto-generated" }) };
    // There is no Bcc, so what is sent is also the copy for Sent.
    let raw = mime::assemble(&outgoing, false).map_err(|_| NOT_NOW)?;
    sqlx::query("INSERT INTO submission (organization,actor,id,account_id,message_id,subject,envelope_from,envelope_to,status,not_before,application,grant_id,conversation,hops)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,coalesce($10,clock_timestamp()),$11,$12,$13,$14)")
        .bind(&caller.organization).bind(NOBODY).bind(id).bind(account.id).bind(&message_id).bind(message.subject.trim()).bind(&account.email).bind(&recipients)
        .bind(if scheduled { "scheduled" } else { "queued" }).bind(not_before).bind(&caller.plugin).bind(&caller.grant).bind(thread.conversation).bind(hops).execute(&mut *tx).await?;
    for column in ["raw", "copy"] { content::write(&mut tx, id, column, &raw).await?; }
    sqlx::query("INSERT INTO application_message (organization,application,operation_id,account_id,submission_id,request_digest,recipients) VALUES ($1,$2,$3,$4,$5,$6,$7)")
        .bind(&caller.organization).bind(&caller.plugin).bind(message.operation_id).bind(account.id).bind(id).bind(&digest).bind(recipients.len() as i32).execute(&mut *tx).await?;
    audit(&mut *tx, &caller.organization, "application.submit", id, if scheduled { "scheduled" } else { "queued" }).await?;
    still(&app, &caller, account.id).await?;
    tx.commit().await?;
    app.wake.notify_waiters();
    repeated(&app.db, &caller, account.id, message.operation_id, true).await
}

/// The state of a message that was given before. An ID of a message from another address is a conflict too.
async fn repeated(db: &PgPool, caller: &Caller, account: Uuid, id: Uuid, same: bool) -> Answer {
    if !same { return Err(conflict("OPERATION_CONFLICT")) }
    let row = find(db, caller, account, id, false).await?.ok_or(conflict("OPERATION_CONFLICT"))?;
    Ok(Json(operation(&row)).into_response())
}

pub async fn status(State(app): State<Arc<App>>, headers: HeaderMap, OriginalUri(uri): OriginalUri, Path(id): Path<String>) -> Answer {
    let (caller, account) = caller(&app, &headers, "GET", &uri, b"").await?;
    let row = find(&app.db, &caller, account.id, Uuid::parse_str(&id).map_err(|_| UNKNOWN)?, false).await?.ok_or(UNKNOWN)?;
    Ok(Json(operation(&row)).into_response())
}

pub async fn cancel(State(app): State<Arc<App>>, headers: HeaderMap, OriginalUri(uri): OriginalUri, Path(id): Path<String>, bytes: Bytes) -> Answer {
    let (caller, account) = caller(&app, &headers, "POST", &uri, &bytes).await?;
    let id = Uuid::parse_str(&id).map_err(|_| UNKNOWN)?;
    let mut tx = app.db.begin().await?;
    let row = find(&mut *tx, &caller, account.id, id, true).await?.ok_or(UNKNOWN)?;
    match row.get::<&str, _>("status") {
        "cancelled" => return Ok(Json(operation(&row)).into_response()),
        // One that failed is given up, and its content goes.
        "queued" | "scheduled" | "failed" => {}
        _ => return Err(conflict("ALREADY_SENDING")),
    }
    let submission: Uuid = row.get("id");
    sqlx::query("UPDATE submission SET status='cancelled', raw=NULL, copy=NULL, claim=NULL, lease_until=NULL, ungranted_since=NULL, updated_at=clock_timestamp() WHERE id=$1").bind(submission).execute(&mut *tx).await?;
    audit(&mut *tx, &caller.organization, "application.cancel", submission, "success").await?;
    still(&app, &caller, account.id).await?;
    tx.commit().await?;
    repeated(&app.db, &caller, account.id, id, true).await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Resubmission { #[serde(default)] confirm_possible_duplicate: bool }

pub async fn resubmit(State(app): State<Arc<App>>, headers: HeaderMap, OriginalUri(uri): OriginalUri, Path(id): Path<String>, bytes: Bytes) -> Answer {
    let (caller, account) = caller(&app, &headers, "POST", &uri, &bytes).await?;
    let request: Resubmission = crate::body(&headers, &bytes).map_err(|_| invalid("MESSAGE_INVALID"))?;
    let id = Uuid::parse_str(&id).map_err(|_| UNKNOWN)?;
    let mut tx = app.db.begin().await?;
    alone(&mut tx, &caller).await?;
    let row = find(&mut *tx, &caller, account.id, id, true).await?.ok_or(UNKNOWN)?;
    let status: String = row.get("status");
    match status.as_str() {
        "failed" => {}
        "unknown" if request.confirm_possible_duplicate => {}
        "unknown" => return Err(conflict("DUPLICATE_RISK_UNCONFIRMED")),
        _ => return Err(conflict("RESUBMIT_NOT_ALLOWED")),
    }
    if !row.get::<bool, _>("stored") { return Err(conflict("CONTENT_UNAVAILABLE")) }
    let submission: Uuid = row.get("id");
    // With the grant of this request. It counts for the limits as a message of its own.
    let recipients: i32 = sqlx::query_scalar("SELECT cardinality(envelope_to) FROM submission WHERE id=$1").bind(submission).fetch_one(&mut *tx).await?;
    if let Some(seconds) = limited(&mut tx, &caller, account.id, i64::from(recipients)).await? { return Err(busy(seconds)) }
    sqlx::query(&format!("UPDATE submission SET status='queued', phase='none', attempts=0, error_code=NULL, not_before=clock_timestamp(), updated_at=clock_timestamp(),
        grant_id=$2, ungranted_since=NULL, {} WHERE id=$1", crate::send::RECONCILE_RESET)).bind(submission).bind(&caller.grant).execute(&mut *tx).await?;
    sqlx::query("UPDATE application_message SET created_at=clock_timestamp() WHERE submission_id=$1").bind(submission).execute(&mut *tx).await?;
    audit(&mut *tx, &caller.organization, "application.resubmit", submission, &status).await?;
    still(&app, &caller, account.id).await?;
    tx.commit().await?;
    app.wake.notify_waiters();
    repeated(&app.db, &caller, account.id, id, true).await
}

/// Attachments that no message used, and searches for a copy in Sent that had no valid grant until their time was over.
pub async fn forget(db: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE submission SET sent_copy='missing', claim=NULL, lease_until=NULL, raw=CASE WHEN status='relayed' THEN NULL ELSE raw END, copy=CASE WHEN status='relayed' THEN NULL ELSE copy END
        WHERE id IN (SELECT id FROM submission WHERE application IS NOT NULL AND status IN ('relayed','unknown') AND sent_copy IN ('pending','appended')
            AND reconcile_since < clock_timestamp() - interval '8 days' LIMIT 100 FOR UPDATE SKIP LOCKED)").execute(db).await?;
    sqlx::query("DELETE FROM application_attachment WHERE id IN (SELECT id FROM application_attachment WHERE created_at < clock_timestamp() - interval '24 hours' LIMIT 100)").execute(db).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(text: &str) -> Message { serde_json::from_value(json!({"operationId": Uuid::nil(), "to": [{"address": "a@b.test"}], "subject": "s", "text": text, "automatic": false, "later": 1})).unwrap() }

    #[test]
    fn a_digest_covers_the_address_and_everything_that_is_sent() {
        let (one, other) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let own = digest(one, &message("x"));
        assert_eq!(own, digest(one, &message("x")));
        assert_ne!(own, digest(other, &message("x")));
        assert_ne!(own, digest(one, &message("y")));
        assert_ne!(own, digest(one, &Message { automatic: true, ..message("x") }));
        // As this version made it: a repeat after an update of Mail has to have the same one.
        assert_eq!(serde_json::to_string(&message("x")).unwrap(), r#"{"operationId":"00000000-0000-0000-0000-000000000000","to":[{"address":"a@b.test"}],"subject":"s","text":"x","automatic":false,"hops":0}"#);
    }

    #[test]
    fn a_part_is_named_by_two_numbers() {
        assert_eq!(numbers("offset=0&size=5", ["offset", "size"]), [Some(0), Some(5)]);
        for wrong in ["", "offset=0&size=-5", "offset=0&size=5&size=5", "offset=0&size=5&x=1", "offset=0&size=9999999999"] { assert_ne!(numbers(wrong, ["offset", "size"]).map(|n| n.is_some()), [true, true], "{wrong}") }
    }
}
