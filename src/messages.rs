//! Message listing, search, reading, attachments and server-side message operations.

use std::{collections::BTreeMap, sync::Arc};
use axum::{body::Bytes, extract::{Query, State}, http::{HeaderMap, StatusCode}};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{Postgres, QueryBuilder, Row};
use uuid::Uuid;
use crate::{access::{self, Level}, App, Actor, Fault, Reply, INVALID, MISSING, TOO_LARGE, actor, accounts, audit, body, imap, mime, ok, sync};

const PAGE: i64 = 100;
pub const CHUNK: usize = 2 * 1024 * 1024;

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Listing {
    folder: Option<Uuid>,
    /// `inbox` (all accounts' inboxes), `flagged`, `snoozed` or `all` (search scope).
    view: Option<String>,
    account: Option<Uuid>,
    q: Option<String>,
    from: Option<String>,
    to: Option<String>,
    after: Option<chrono::NaiveDate>,
    before: Option<chrono::NaiveDate>,
    attachment: Option<bool>,
    unread: Option<bool>,
    label: Option<String>,
    cursor: Option<String>,
    limit: Option<i64>,
}

fn like(value: &str) -> String { format!("%{}%", value.replace('!', "!!").replace('%', "!%").replace('_', "!_")) }

/// Prefix full-text query from user words. Only letters, digits and address punctuation survive.
fn tsquery(q: &str) -> Option<String> {
    let terms: Vec<String> = q.split_whitespace().take(12).map(|w| w.chars().filter(|c| c.is_alphanumeric() || matches!(c, '@' | '.' | '-' | '_')).collect::<String>())
        .map(|w| w.trim_matches(['.', '-', '_']).to_lowercase()).filter(|w| !w.is_empty() && w.len() <= 100)
        .map(|w| format!("'{w}':*")).collect();
    (!terms.is_empty()).then(|| terms.join(" & "))
}

fn decode_cursor(cursor: &str) -> Option<(chrono::DateTime<chrono::Utc>, Uuid)> {
    let (micros, id) = cursor.split_once('.')?;
    Some((chrono::DateTime::from_timestamp_micros(micros.parse().ok()?)?, Uuid::parse_str(id).ok()?))
}

const ITEM: &str = "m.id, m.account_id, m.folder_id, m.subject, m.from_name, m.from_address, m.recipients, m.sent_at, m.seen, m.flagged,
    m.answered, m.has_attachments, m.keywords, m.preview, m.size, m.snoozed_until, f.role,
    (SELECT count(*) FROM message t WHERE t.account_id=m.account_id AND t.thread_key=m.thread_key) AS thread_count";

fn item(row: &sqlx::postgres::PgRow) -> Value {
    json!({
        "id": row.get::<Uuid,_>(0), "accountId": row.get::<Uuid,_>(1), "folderId": row.get::<Uuid,_>(2), "subject": row.get::<String,_>(3),
        "from": {"name": row.get::<String,_>(4), "address": row.get::<String,_>(5)}, "recipients": row.get::<Value,_>(6),
        "sentAt": row.get::<chrono::DateTime<chrono::Utc>,_>(7), "seen": row.get::<bool,_>(8), "flagged": row.get::<bool,_>(9),
        "answered": row.get::<bool,_>(10), "hasAttachments": row.get::<bool,_>(11), "keywords": row.get::<Value,_>(12),
        "preview": row.get::<String,_>(13), "size": row.get::<i32,_>(14), "snoozedUntil": row.get::<Option<chrono::DateTime<chrono::Utc>>,_>(15),
        "folderRole": row.get::<Option<String>,_>(16), "threadCount": row.get::<i64,_>(17),
    })
}

/// Restrict every query to accounts the actor may read in the current organization.
pub fn scope<'a>(query: &mut QueryBuilder<'a, Postgres>, who: &'a Actor) {
    query.push(" JOIN account a ON a.id=m.account_id AND a.organization=").push_bind(who.organization.as_str())
        .push(" AND (a.actor=").push_bind(who.id).push(" OR a.shared IN ('read','full') OR EXISTS (SELECT FROM account_grant g WHERE g.account_id=a.id AND g.actor=")
        .push_bind(who.id).push(") OR EXISTS (SELECT FROM account_group_grant gg WHERE gg.account_id=a.id AND gg.group_id = ANY(")
        .push_bind(who.groups.as_slice()).push(")))");
}

pub async fn list(State(app): State<Arc<App>>, headers: HeaderMap, query: Result<Query<Listing>, axum::extract::rejection::QueryRejection>) -> Reply {
    let who = actor(&app, &headers).await?;
    let Query(listing) = query.map_err(|_| INVALID)?;
    let limit = listing.limit.unwrap_or(50).clamp(1, PAGE);
    for text in [&listing.q, &listing.from, &listing.to, &listing.label].into_iter().flatten() {
        if text.len() > 200 || text.chars().any(char::is_control) { return Err(INVALID) }
    }
    let mut query = QueryBuilder::<Postgres>::new(format!("SELECT {ITEM} FROM message m JOIN folder f ON f.id=m.folder_id"));
    scope(&mut query, &who);
    // Mail from a blocked sender waits for its move to Junk unseen, so it causes no notification (PRD 0067 B-2).
    query.push(" WHERE NOT m.blocked");
    match (&listing.folder, listing.view.as_deref()) {
        (Some(folder), None) => { query.push(" AND m.folder_id=").push_bind(*folder); }
        (None, Some("inbox")) => { query.push(" AND f.role='inbox' AND (m.snoozed_until IS NULL OR m.snoozed_until <= clock_timestamp())"); }
        (None, Some("flagged")) => { query.push(" AND m.flagged AND coalesce(f.role,'') NOT IN ('trash','junk')"); }
        (None, Some("snoozed")) => { query.push(" AND m.snoozed_until > clock_timestamp()"); }
        (None, Some("all")) => { query.push(" AND coalesce(f.role,'') NOT IN ('trash','junk')"); }
        _ => return Err(INVALID),
    }
    if listing.folder.is_some() && listing.q.is_none() {
        // Snoozed messages leave the Inbox until their time arrives.
        query.push(" AND (f.role IS DISTINCT FROM 'inbox' OR m.snoozed_until IS NULL OR m.snoozed_until <= clock_timestamp())");
    }
    if let Some(account) = listing.account { query.push(" AND m.account_id=").push_bind(account); }
    if let Some(q) = listing.q.as_deref().filter(|q| !q.trim().is_empty()) {
        let Some(ts) = tsquery(q) else { return Err(INVALID) };
        query.push(" AND m.search @@ to_tsquery('simple', ").push_bind(ts).push(")");
    }
    if let Some(from) = listing.from.as_deref().filter(|v| !v.trim().is_empty()) {
        let pattern = like(from.trim());
        query.push(" AND (m.from_address ILIKE ").push_bind(pattern.clone()).push(" ESCAPE '!' OR m.from_name ILIKE ").push_bind(pattern).push(" ESCAPE '!')");
    }
    if let Some(to) = listing.to.as_deref().filter(|v| !v.trim().is_empty()) {
        query.push(" AND m.recipients::text ILIKE ").push_bind(like(to.trim())).push(" ESCAPE '!'");
    }
    if let Some(after) = listing.after { query.push(" AND m.sent_at >= ").push_bind(after.and_hms_opt(0, 0, 0).map(|d| d.and_utc())); }
    if let Some(before) = listing.before { query.push(" AND m.sent_at < ").push_bind(before.succ_opt().and_then(|d| d.and_hms_opt(0, 0, 0)).map(|d| d.and_utc())); }
    if listing.attachment == Some(true) { query.push(" AND m.has_attachments"); }
    if listing.unread == Some(true) { query.push(" AND NOT m.seen"); }
    if let Some(label) = listing.label.as_deref() { query.push(" AND m.keywords ? ").push_bind(label.to_owned()); }
    if let Some(cursor) = listing.cursor.as_deref() {
        let (at, id) = decode_cursor(cursor).ok_or(INVALID)?;
        query.push(" AND (m.sent_at, m.id) < (").push_bind(at).push(", ").push_bind(id).push(")");
    }
    query.push(" ORDER BY m.sent_at DESC, m.id DESC LIMIT ").push_bind(limit + 1);
    let mut rows = query.build().fetch_all(&app.db).await?;
    let next = (rows.len() as i64 > limit).then(|| {
        rows.truncate(limit as usize);
        rows.last().map(|r| format!("{}.{}", r.get::<chrono::DateTime<chrono::Utc>,_>(7).timestamp_micros(), r.get::<Uuid,_>(0)))
    }).flatten();
    ok(json!({"items": rows.iter().map(item).collect::<Vec<_>>(), "nextCursor": next}))
}

#[derive(sqlx::FromRow)]
pub struct Located { pub id: Uuid, pub account_id: Uuid, pub folder: String, pub uidvalidity: i64, pub uid: i64, pub size: i32 }

pub async fn locate(app: &App, who: &Actor, ids: &[Uuid], need: Level) -> Result<Vec<Located>, Fault> {
    let statement = format!("SELECT m.id, m.account_id, f.name AS folder, m.uidvalidity, m.uid, m.size FROM message m
        JOIN folder f ON f.id=m.folder_id JOIN account a ON a.id=m.account_id
        WHERE m.id = ANY($1) AND {}", crate::access::predicate("a", "$2", "$3", "$4", need));
    Ok(sqlx::query_as(&statement).bind(ids).bind(&who.organization).bind(who.id).bind(&who.groups).fetch_all(&app.db).await?)
}

/// Return the raw message, fetching it from the server on demand when it is not cached.
pub async fn raw(app: &App, who: &Actor, id: Uuid) -> Result<(Located, Vec<u8>), Fault> {
    let located = locate(app, who, &[id], Level::Read).await?.pop().ok_or(MISSING)?;
    if let Some(raw) = sqlx::query_scalar::<_, Vec<u8>>("SELECT raw FROM message_body WHERE message_id=$1").bind(id).fetch_optional(&app.db).await? {
        return Ok((located, raw));
    }
    if located.size as usize > mime::MAX_MESSAGE_BYTES { return Err(TOO_LARGE) }
    let account = access::account(app, who, located.account_id, Level::Read).await?;
    let mut connection = accounts::connect_imap(app, &account).await.map_err(Fault::server)?;
    let result = async {
        let selected = imap::select(&mut connection, &located.folder).await?;
        if selected.uidvalidity as i64 != located.uidvalidity { return Ok(None) }
        let fetched = imap::fetch(&mut connection, &[located.uid as u32], "(UID BODY.PEEK[])").await?;
        Ok(fetched.iter().find(|f| f.uid == Some(located.uid as u32)).and_then(|f| f.body()).map(<[u8]>::to_vec))
    }.await;
    imap::logout(connection).await;
    let raw = result.map_err(Fault::server)?.ok_or(Fault(StatusCode::GONE, "MESSAGE_GONE", "This message is no longer on the server."))?;
    if raw.len() > mime::MAX_MESSAGE_BYTES { return Err(TOO_LARGE) }
    sync::store_body(app.db.begin().await?, id, &raw).await?;
    Ok((located, raw))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target { id: Uuid }

pub async fn read(State(app): State<Arc<App>>, headers: HeaderMap, Query(target): Query<Target>) -> Reply {
    let who = actor(&app, &headers).await?;
    let (located, raw) = raw(&app, &who, target.id).await?;
    let mut query = QueryBuilder::<Postgres>::new(format!("SELECT {ITEM} FROM message m JOIN folder f ON f.id=m.folder_id"));
    scope(&mut query, &who);
    query.push(" WHERE m.id=").push_bind(target.id);
    let row = query.build().fetch_optional(&app.db).await?.ok_or(MISSING)?;
    let Some((view, _)) = mime::view(&raw) else {
        return Err(Fault(StatusCode::UNPROCESSABLE_ENTITY, "MALFORMED_MESSAGE", "This message could not be read safely."));
    };
    let summary = mime::summarize(&raw);
    let mut value = item(&row);
    value["body"] = serde_json::to_value(view).map_err(|_| crate::UNAVAILABLE)?;
    value["messageId"] = json!(summary.message_id);
    value["allAttachments"] = json!(mime::all_attachments(&raw));
    if row.get::<Option<String>, _>(16).as_deref() == Some("junk") {
        value["blockedBy"] = blocked_by(&app, &who, located.account_id, &raw).await?;
    }
    ok(value)
}

/// The levels whose blocked senders match a message in Junk now (PRD 0067 B-8), found as for new mail: the lists that
/// apply to the mailbox (`blocking::levels`: the owner's personal list, and the lists above only in the mail domains)
/// and every From address. The lists are those of this moment; an entry removed since no longer counts (B-6).
async fn blocked_by(app: &App, who: &Actor, account: Uuid, raw: &[u8]) -> Result<Value, Fault> {
    let (owner, address): (Uuid, String) = sqlx::query_as("SELECT actor, email FROM account WHERE id=$1 AND organization=$2")
        .bind(account).bind(&who.organization).fetch_optional(&app.db).await?.ok_or(MISSING)?;
    let lists = crate::blocking::Lists::from_levels(crate::blocking::levels(&app.db, &who.organization, owner, &address).await?);
    Ok(crate::blocking::shown(&lists.blocking(mime::senders(raw).iter().map(String::as_str)), owner == who.id))
}

pub async fn thread(State(app): State<Arc<App>>, headers: HeaderMap, Query(target): Query<Target>) -> Reply {
    let who = actor(&app, &headers).await?;
    let mut query = QueryBuilder::<Postgres>::new(format!("SELECT {ITEM} FROM message m JOIN folder f ON f.id=m.folder_id"));
    scope(&mut query, &who);
    query.push(" JOIN message seed ON seed.account_id=m.account_id AND seed.thread_key=m.thread_key WHERE seed.id=").push_bind(target.id)
        .push(" AND (coalesce(f.role,'') NOT IN ('trash','junk') OR m.id=seed.id) AND NOT m.blocked ORDER BY m.id<>seed.id, m.sent_at, m.id LIMIT 200");
    let mut rows = query.build().fetch_all(&app.db).await?;
    if rows.is_empty() { return Err(MISSING) }
    // The same message can appear in several folders (for example Inbox and All Mail); show it once. The opened copy comes
    // first here, so that it is the one that stays: the reader expands it by its id.
    let mut seen = std::collections::HashSet::new();
    rows.retain(|row| {
        let i = item(row);
        seen.insert(format!("{}|{}|{}", i["sentAt"], i["from"]["address"], i["subject"]))
    });
    rows.sort_by_key(|row| (row.get::<chrono::DateTime<chrono::Utc>,_>(7), row.get::<Uuid,_>(0)));
    ok(json!({"items": rows.iter().map(item).collect::<Vec<_>>()}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Part { message: Uuid, index: usize, #[serde(default)] offset: usize }

pub async fn attachment(State(app): State<Arc<App>>, headers: HeaderMap, Query(part): Query<Part>) -> Reply {
    let who = actor(&app, &headers).await?;
    let (_, raw) = raw(&app, &who, part.message).await?;
    let message = mime::parse(&raw).ok_or(MISSING)?;
    let (info, bytes) = mime::attachment_bytes(&message, part.index).ok_or(MISSING)?;
    if part.offset > bytes.len() { return Err(INVALID) }
    let end = (part.offset + CHUNK).min(bytes.len());
    ok(json!({"name": info.name, "contentType": info.content_type, "size": bytes.len(), "offset": part.offset,
        "data": STANDARD.encode(&bytes[part.offset..end]), "done": end == bytes.len()}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FlagChange {
    ids: Vec<Uuid>,
    seen: Option<bool>,
    flagged: Option<bool>,
    add_label: Option<String>,
    remove_label: Option<String>,
    snooze_until: Option<Option<chrono::DateTime<chrono::Utc>>>,
}

fn valid_keyword(label: &str) -> bool {
    !label.is_empty() && label.len() <= 64 && !label.starts_with('\\')
        && label.chars().all(|c| c.is_ascii_graphic() && !matches!(c, '(' | ')' | '{' | ' ' | '%' | '*' | '"' | '\\' | ']'))
}

/// A server-side operation applied to the selected UIDs of one folder.
enum Operation<'a> { Store(&'a [String]), Move(&'a BTreeMap<Uuid, String>), Expunge }

/// Run an operation per account and folder over one IMAP connection per account.
async fn per_folder(app: &App, who: &Actor, located: &[Located], operation: Operation<'_>) -> Result<Vec<Uuid>, Fault> {
    let mut groups: BTreeMap<Uuid, BTreeMap<(String, i64), Vec<&Located>>> = BTreeMap::new();
    for item in located { groups.entry(item.account_id).or_default().entry((item.folder.clone(), item.uidvalidity)).or_default().push(item); }
    let mut done = Vec::new();
    for (account_id, folders) in groups {
        let account = access::account(app, who, account_id, Level::Full).await?;
        let mut connection = accounts::connect_imap(app, &account).await.map_err(Fault::server)?;
        let result: Result<(), crate::net::Failure> = async {
            for ((folder, uidvalidity), items) in folders {
                let selected = imap::select(&mut connection, &folder).await?;
                if selected.uidvalidity as i64 != uidvalidity { continue }
                let uids: Vec<u32> = items.iter().map(|i| i.uid as u32).collect();
                match &operation {
                    Operation::Store(changes) => for change in changes.iter() { imap::store(&mut connection, &uids, change).await? },
                    Operation::Move(targets) => imap::move_to(&mut connection, &uids, targets.get(&account_id).ok_or(crate::net::Failure::Protocol)?,
                        imap::Removal::Mailbox, || async { Ok(()) }).await?,
                    Operation::Expunge => imap::expunge(&mut connection, &uids).await?,
                }
                done.extend(items.iter().map(|i| i.id));
            }
            Ok(())
        }.await;
        imap::logout(connection).await;
        sqlx::query("UPDATE account SET sync_requested=true WHERE id=$1").bind(account_id).execute(&app.db).await?;
        result.map_err(Fault::server)?;
    }
    app.wake.notify_waiters();
    Ok(done)
}

fn ids(list: &[Uuid]) -> Result<(), Fault> { if list.is_empty() || list.len() > 1000 { Err(INVALID) } else { Ok(()) } }

pub async fn flags(State(app): State<Arc<App>>, headers: HeaderMap, bytes: Bytes) -> Reply {
    let who = actor(&app, &headers).await?;
    let change: FlagChange = body(&headers, &bytes)?;
    ids(&change.ids)?;
    for label in [&change.add_label, &change.remove_label].into_iter().flatten() { if !valid_keyword(label) { return Err(INVALID) } }
    let located = locate(&app, &who, &change.ids, Level::Full).await?;
    if let Some(until) = change.snooze_until {
        // Snooze is local workspace state; the message stays in its server folder.
        sqlx::query("UPDATE message SET snoozed_until=$2 WHERE id = ANY($1)").bind(located.iter().map(|l| l.id).collect::<Vec<_>>()).bind(until)
            .execute(&app.db).await?;
    }
    let mut changes = Vec::new();
    if let Some(seen) = change.seen { changes.push(format!("{}FLAGS.SILENT (\\Seen)", if seen { '+' } else { '-' })) }
    if let Some(flagged) = change.flagged { changes.push(format!("{}FLAGS.SILENT (\\Flagged)", if flagged { '+' } else { '-' })) }
    if let Some(label) = &change.add_label { changes.push(format!("+FLAGS.SILENT ({label})")) }
    if let Some(label) = &change.remove_label { changes.push(format!("-FLAGS.SILENT ({label})")) }
    let done = if changes.is_empty() { located.iter().map(|l| l.id).collect() } else {
        per_folder(&app, &who, &located, Operation::Store(&changes)).await?
    };
    sqlx::query("UPDATE message SET seen=coalesce($2,seen), flagged=coalesce($3,flagged),
        keywords=CASE WHEN $4::text IS NOT NULL AND NOT keywords ? $4 THEN keywords || to_jsonb($4::text) ELSE keywords END - coalesce($5,'')
        WHERE id = ANY($1)")
        .bind(&done).bind(change.seen).bind(change.flagged).bind(&change.add_label).bind(&change.remove_label).execute(&app.db).await?;
    ok(json!({"updated": done}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Move { ids: Vec<Uuid>, folder: Option<Uuid>, role: Option<String> }

pub async fn move_messages(State(app): State<Arc<App>>, headers: HeaderMap, bytes: Bytes) -> Reply {
    let who = actor(&app, &headers).await?;
    let request: Move = body(&headers, &bytes)?;
    ids(&request.ids)?;
    let located = locate(&app, &who, &request.ids, Level::Full).await?;
    // Resolve the destination per account: an explicit folder (single account) or a standard role.
    let mut targets: BTreeMap<Uuid, String> = BTreeMap::new();
    match (&request.folder, request.role.as_deref()) {
        (Some(folder), None) => {
            let folder = crate::folders::usable(&app, &who, *folder, Level::Full).await?;
            targets.insert(folder.account_id, folder.name);
        }
        (None, Some("inbox")) => {
            let statement = format!("SELECT f.account_id, f.name FROM folder f JOIN account a ON a.id=f.account_id
                WHERE f.role='inbox' AND {}", access::predicate("a", "$1", "$2", "$3", Level::Full));
            for row in sqlx::query(&statement).bind(&who.organization).bind(who.id).bind(&who.groups).fetch_all(&app.db).await? {
                targets.insert(row.get(0), row.get(1));
            }
        }
        (None, Some(role @ ("archive" | "trash" | "junk"))) => {
            // Standard folders are created on the server the first time they are needed.
            let mut needed: Vec<Uuid> = located.iter().map(|l| l.account_id).collect();
            needed.sort();
            needed.dedup();
            for account_id in needed {
                let account = access::account(&app, &who, account_id, Level::Full).await?;
                targets.insert(account_id, crate::folders::ensure_role(&app, &account, role).await?);
            }
        }
        _ => return Err(INVALID),
    }
    let movable: Vec<Located> = located.into_iter().filter(|l| targets.get(&l.account_id).is_some_and(|t| *t != l.folder)).collect();
    if movable.iter().any(|l| !targets.contains_key(&l.account_id)) || (movable.is_empty() && targets.is_empty()) {
        return Err(Fault(StatusCode::BAD_REQUEST, "NO_DESTINATION", "This account has no matching folder."));
    }
    let done = per_folder(&app, &who, &movable, Operation::Move(&targets)).await?;
    sqlx::query("DELETE FROM message WHERE id = ANY($1)").bind(&done).execute(&app.db).await?;
    ok(json!({"moved": done}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Delete { ids: Vec<Uuid> }

/// Permanently delete messages from the server.
pub async fn delete(State(app): State<Arc<App>>, headers: HeaderMap, bytes: Bytes) -> Reply {
    let who = actor(&app, &headers).await?;
    let request: Delete = body(&headers, &bytes)?;
    ids(&request.ids)?;
    let located = locate(&app, &who, &request.ids, Level::Full).await?;
    let done = per_folder(&app, &who, &located, Operation::Expunge).await?;
    sqlx::query("DELETE FROM message WHERE id = ANY($1)").bind(&done).execute(&app.db).await?;
    audit(&app.db, &who, "message.delete", None, "success").await?;
    ok(json!({"deleted": done}))
}
