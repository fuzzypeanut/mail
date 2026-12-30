//! Message listing, search, reading, attachments and server-side message operations.

use std::{collections::{BTreeMap, BTreeSet}, sync::{Arc, Mutex}, time::Duration};
use axum::{body::Bytes, extract::{Query, State}, http::{HeaderMap, StatusCode}};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Postgres, QueryBuilder, Row, ValueRef, types::{Json, JsonRawValue}};
use uuid::Uuid;
use crate::{access::{self, Level}, App, Actor, Fault, Reply, INVALID, MISSING, TOO_LARGE, actor, accounts, audit, body, content::{self, Raw, Space}, imap, mime, net::Failure, ok, sync};

const PAGE: i64 = 100;
pub const CHUNK: usize = 2 * 1024 * 1024;
/// How long the download of one message may take in all: less than others wait for the memory that it needs.
const DOWNLOAD: Duration = Duration::from_secs(20);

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

/// Many recipients are read apart (`long_recipients`).
const ITEM: &str = "m.id, m.account_id, m.folder_id, m.subject, m.from_name, m.from_address,
    CASE WHEN octet_length(m.recipients::text) <= 1024 THEN m.recipients END, m.sent_at, m.seen, m.flagged,
    m.answered, m.has_attachments, m.keywords, m.preview, m.size, m.snoozed_until, f.role,
    (SELECT count(*) FROM message t WHERE t.account_id=m.account_id AND t.thread_key=m.thread_key) AS thread_count";

/// Rows of a message and its recipients, for messages with many of them.
type Long = BTreeMap<Uuid, sqlx::postgres::PgRow>;

/// The recipients of the messages that have more than fit in a list where each has few, and the room for the answer.
async fn long_recipients(app: &App, member: Uuid, rows: &[sqlx::postgres::PgRow]) -> Result<(Long, Option<Space>), Fault> {
    let ids: Vec<Uuid> = rows.iter().filter(|row| row.try_get_raw(6).is_ok_and(|value| value.is_null())).map(|row| row.get(0)).collect();
    if ids.is_empty() { return Ok((BTreeMap::new(), None)) }
    let size: i64 = sqlx::query_scalar("SELECT coalesce(sum(octet_length(recipients::text)),0)::int8 FROM message WHERE id = ANY($1)").bind(&ids).fetch_one(&app.db).await?;
    // They stay the text that the database has, so their number does not matter.
    let space = content::answering(member, size, 0, 0).await?;
    let long = sqlx::query("SELECT id, recipients FROM message WHERE id = ANY($1)").bind(&ids).fetch_all(&app.db).await?;
    Ok((long.into_iter().map(|row| (row.get(0), row)).collect(), space))
}

/// A message in an answer.
#[derive(Serialize)]
struct Item<'a> { #[serde(flatten)] head: Value, recipients: &'a JsonRawValue, #[serde(skip_serializing_if = "Option::is_none")] body: Option<mime::View> }

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Items<'a> { items: Vec<Item<'a>>, #[serde(skip_serializing_if = "Option::is_none")] next_cursor: Option<Option<String>> }

fn item<'a>(row: &'a sqlx::postgres::PgRow, long: &'a Long) -> Item<'a> {
    static NONE: std::sync::LazyLock<mime::Recipients> = std::sync::LazyLock::new(mime::no_recipients);
    let recipients = row.get::<Option<Json<&JsonRawValue>>,_>(6).or_else(|| long.get(&row.get::<Uuid,_>(0)).map(|row| row.get(1)));
    // A message with many recipients that is removed meanwhile is shown without them.
    Item { recipients: recipients.map_or(&**NONE, |all| all.0), body: None, head: json!({
        "id": row.get::<Uuid,_>(0), "accountId": row.get::<Uuid,_>(1), "folderId": row.get::<Uuid,_>(2), "subject": row.get::<String,_>(3),
        "from": {"name": row.get::<String,_>(4), "address": row.get::<String,_>(5)},
        "sentAt": row.get::<chrono::DateTime<chrono::Utc>,_>(7), "seen": row.get::<bool,_>(8), "flagged": row.get::<bool,_>(9),
        "answered": row.get::<bool,_>(10), "hasAttachments": row.get::<bool,_>(11), "keywords": row.get::<Value,_>(12),
        "preview": row.get::<String,_>(13), "size": row.get::<i32,_>(14), "snoozedUntil": row.get::<Option<chrono::DateTime<chrono::Utc>>,_>(15),
        "folderRole": row.get::<Option<String>,_>(16), "threadCount": row.get::<i64,_>(17),
    }) }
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
    let (long, space) = long_recipients(&app, who.id, &rows).await?;
    content::answer(space, ok(Items { items: rows.iter().map(|row| item(row, &long)).collect(), next_cursor: Some(next) }))
}

#[derive(sqlx::FromRow)]
pub struct Located { pub id: Uuid, pub account_id: Uuid, pub folder: String, pub uidvalidity: i64, pub uid: i64, pub size: i32 }

pub async fn locate(app: &App, who: &Actor, ids: &[Uuid], need: Level) -> Result<Vec<Located>, Fault> {
    let statement = format!("SELECT m.id, m.account_id, f.name AS folder, m.uidvalidity, m.uid, m.size FROM message m
        JOIN folder f ON f.id=m.folder_id JOIN account a ON a.id=m.account_id
        WHERE m.id = ANY($1) AND {}", crate::access::predicate("a", "$2", "$3", "$4", need));
    Ok(sqlx::query_as(&statement).bind(ids).bind(&who.organization).bind(who.id).bind(&who.groups).fetch_all(&app.db).await?)
}

/// Return the raw message, fetching it from the server on demand when it is not cached. The memory for it is reserved until
/// it is dropped.
pub async fn raw(app: &App, who: &Actor, id: Uuid) -> Result<(Located, Raw), Fault> {
    let located = locate(app, who, &[id], Level::Read).await?.pop().ok_or(MISSING)?;
    let stored: Option<i32> = sqlx::query_scalar("SELECT octet_length(raw) FROM message_body WHERE message_id=$1").bind(id).fetch_optional(&app.db).await?;
    let size = stored.unwrap_or(located.size);
    // A size that the server gave wrongly as negative or too large.
    if !(0..=mime::MAX_MESSAGE_BYTES as i32).contains(&size) { return Err(TOO_LARGE) }
    let mut space = content::reading(who.id, size as usize).await?;
    if stored.is_some() && let Some(raw) = content::read(&mut *app.db.acquire().await?, "message_body", "raw", id).await? {
        return Ok((located, Raw::new(raw, space)));
    }
    let account = access::account(app, who, located.account_id, Level::Read).await?;
    let in_parts = size > sync::BODY_CACHE_LIMIT;
    let mut raw = download(app, &account, &located, size as usize, in_parts).await;
    if in_parts && size as usize <= WHOLE && matches!(raw, Err(Failure::Protocol)) {
        // For a server that writes the answer with a part so that it can't be read. In one piece it takes three times the size.
        drop(space);
        space = content::reading(who.id, size as usize * 3 / 2).await?;
        raw = download(app, &account, &located, size as usize, false).await;
    }
    let raw = raw.map_err(Fault::server)?.ok_or(Fault(StatusCode::GONE, "MESSAGE_GONE", "This message is no longer on the server."))?;
    // A message that the database can't keep is shown all the same.
    match sync::store_body(app.db.begin().await?, id, &raw).await {
        Err(error) if sync::refuses(&error) => eprintln!("mail: the content of a message could not be stored"),
        stored => stored?,
    }
    Ok((located, Raw::new(raw, space)))
}

/// The largest message that is fetched in one piece, from a server that sends no readable parts: more would not fit in Mail's
/// memory.
pub const WHOLE: usize = 32 * 1024 * 1024;

/// There is one limit for everything that is asked of the server, because the memory stays reserved meanwhile.
async fn download(app: &App, account: &accounts::Account, located: &Located, size: usize, in_parts: bool) -> Result<Option<Vec<u8>>, Failure> {
    tokio::time::timeout(DOWNLOAD, async {
        let mut connection = accounts::connect_imap(app, account).await?;
        let raw = async {
            let selected = imap::select(&mut connection, &located.folder).await?;
            if selected.uidvalidity as i64 != located.uidvalidity { return Ok(None) }
            whole(&mut connection, located.uid as u32, size, in_parts).await
        }.await;
        tokio::spawn(imap::logout(connection));
        raw
    }).await.unwrap_or(Err(Failure::Timeout))
}

/// Fetch a message, a large one in parts, so that it is held only once. The size is the server's, for which the memory is
/// reserved. Some servers name it a little wrongly; a message that is much larger or smaller than that is refused.
pub async fn whole(connection: &mut imap::Connection, uid: u32, size: usize, in_parts: bool) -> Result<Option<Vec<u8>>, Failure> {
    if !in_parts {
        let fetched = imap::fetch(connection, &[uid], "(UID BODY.PEEK[])").await?;
        let raw = fetched.iter().find(|f| f.uid == Some(uid)).and_then(|f| f.body());
        return if raw.is_some_and(|raw| raw.len() > most(size)) { Err(Failure::Protocol) } else { Ok(raw.map(<[u8]>::to_vec)) };
    }
    connection.session.as_mut().expected(true);
    let mut raw = Vec::with_capacity(size);
    loop {
        let fetched = imap::fetch(connection, &[uid], &format!("(UID BODY.PEEK[]<{}.{CHUNK}>)", raw.len())).await?;
        // It is not there any more.
        let Some(part) = fetched.iter().find(|f| f.uid == Some(uid)) else { return Ok(None) };
        if add_part(&mut raw, part.body().unwrap_or_default(), size)? { return Ok(Some(raw)) }
    }
}

fn most(size: usize) -> usize { size + size / 4 + CHUNK }

/// Add the next part of a message. Whether the message is complete: a server may send less than it was asked for, so a short
/// part is not the end. The end is a part without content, or the size that the server named.
fn add_part(raw: &mut Vec<u8>, part: &[u8], size: usize) -> Result<bool, Failure> {
    // A server that knows no parts sends the whole message.
    let all = raw.is_empty() && part.len() > CHUNK;
    if part.len() > CHUNK && !all || raw.len() + part.len() > most(size) { return Err(Failure::Protocol) }
    raw.extend_from_slice(part);
    let complete = all || part.is_empty() || raw.len() == size;
    if complete && raw.len() < size - size / 4 { return Err(Failure::Protocol) }
    Ok(complete)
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
    let (raw, view, summary, attachments) = crate::html::apart(who.id, move || {
        let (view, summary, attachments) = (mime::view(&raw), mime::summarize(&raw), mime::all_attachments(&raw));
        (raw, view, summary, attachments)
    }).await?;
    let Some((view, _)) = view else {
        return Err(Fault(StatusCode::UNPROCESSABLE_ENTITY, "MALFORMED_MESSAGE", "This message could not be read safely."));
    };
    let long = sqlx::query("SELECT id, recipients FROM message WHERE id=$1 AND octet_length(recipients::text) > 1024").bind(target.id)
        .fetch_optional(&app.db).await?.into_iter().map(|row| (row.get(0), row)).collect();
    let mut value = Item { body: Some(view), ..item(&row, &long) };
    value.head["messageId"] = json!(summary.message_id);
    value.head["allAttachments"] = json!(attachments);
    if row.get::<Option<String>, _>(16).as_deref() == Some("junk") {
        value.head["blockedBy"] = blocked_by(&app, &who, located.account_id, &raw).await?;
    }
    content::answer(Some(raw.done()), ok(value))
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

/// The most raw content one conversation request reads to compare copies. What is beyond it is not known to be a copy.
const COMPARED: i64 = 64 * 1024 * 1024;
/// Digests of messages whose content is cached. A message's content never changes under its ID.
static DIGESTS: Mutex<BTreeMap<Uuid, Option<[u8; 32]>>> = Mutex::new(BTreeMap::new());

/// What is known of the content of these messages (`mime::digest`). A message whose content is not cached has no entry:
/// it was not downloaded yet, is large and was never opened, or is older than the retention period.
async fn digests(app: &App, member: Uuid, ids: &[Uuid]) -> Result<BTreeMap<Uuid, [u8; 32]>, Fault> {
    let mut found = BTreeMap::new();
    if ids.is_empty() { return Ok(found) }
    let cached: Vec<(Uuid, i32)> = sqlx::query_as("SELECT message_id, octet_length(raw) FROM message_body WHERE message_id = ANY($1) ORDER BY 2, 1")
        .bind(ids).fetch_all(&app.db).await?;
    let mut left = COMPARED;
    let until = tokio::time::Instant::now() + Duration::from_secs(5);
    for (id, size) in cached {
        let known = DIGESTS.lock().map_err(|_| crate::UNAVAILABLE)?.get(&id).copied();
        let digest = match known {
            Some(digest) => digest,
            None => {
                left -= size as i64;
                if left < 0 { break }
                // Without room for it in time this one is not known; the conversation is shown all the same.
                let Ok(Ok(space)) = tokio::time::timeout_at(until, content::reading(member, size as usize)).await else { continue };
                let Some(raw) = content::read(&mut *app.db.acquire().await?, "message_body", "raw", id).await? else { continue };
                let raw = Raw::new(raw, space);
                let Ok(Ok(digest)) = tokio::time::timeout_at(until, crate::html::apart(member, move || mime::digest(&raw))).await else { continue };
                let mut kept = DIGESTS.lock().map_err(|_| crate::UNAVAILABLE)?;
                if kept.len() >= 50_000 { kept.clear() }
                kept.insert(id, digest);
                digest
            }
        };
        if let Some(digest) = digest { found.insert(id, digest); }
    }
    Ok(found)
}

/// A message of a conversation, as far as finding its copies needs it.
struct Copy<'a> { id: Uuid, folder: Uuid, role: Option<&'a str>, message_id: Option<&'a str> }

/// For each message that is shown, the other copies it stands for, by index. Copies are in different folders and have the same
/// Message-ID and the same content. The sender chooses the Message-ID, the date and the subject, so without the content a
/// message could hide another one: if it is not known, each is shown. The first message is the opened one and always shown;
/// otherwise a received copy is preferred to the one in Sent. A message in Trash or Junk does not stand for one elsewhere.
fn merged(messages: &[Copy<'_>], content: &BTreeMap<Uuid, [u8; 32]>) -> Vec<(usize, Vec<usize>)> {
    let rank = |index: usize| match messages[index].role {
        _ if index == 0 => 0,
        Some("inbox") => 1,
        None | Some("archive") => 2,
        Some("sent") => 4,
        Some("drafts") => 5,
        _ => 3,
    };
    let mut order: Vec<usize> = (0..messages.len()).collect();
    order.sort_by_key(|index| (rank(*index), *index));
    let mut shown: Vec<(usize, Vec<usize>)> = Vec::new();
    let mut by_content: BTreeMap<(&str, &[u8; 32]), Vec<usize>> = BTreeMap::new();
    for index in order {
        let message = &messages[index];
        let removed = matches!(message.role, Some("trash" | "junk"));
        if let (Some(id), Some(digest), false) = (message.message_id, content.get(&message.id), removed) {
            let same = by_content.entry((id, digest)).or_default();
            if let Some(place) = same.iter().copied().find(|place| {
                let (first, copies) = &shown[*place];
                messages[*first].folder != message.folder && copies.iter().all(|copy| messages[*copy].folder != message.folder)
            }) {
                shown[place].1.push(index);
                continue;
            }
            same.push(shown.len());
        }
        shown.push((index, Vec::new()));
    }
    shown
}

pub async fn thread(State(app): State<Arc<App>>, headers: HeaderMap, Query(target): Query<Target>) -> Reply {
    let who = actor(&app, &headers).await?;
    let mut query = QueryBuilder::<Postgres>::new(format!("SELECT {ITEM}, m.message_id FROM message m JOIN folder f ON f.id=m.folder_id"));
    scope(&mut query, &who);
    query.push(" JOIN message seed ON seed.account_id=m.account_id AND seed.thread_key=m.thread_key WHERE seed.id=").push_bind(target.id)
        .push(" AND (coalesce(f.role,'') NOT IN ('trash','junk') OR m.id=seed.id) AND NOT m.blocked ORDER BY m.id<>seed.id, m.sent_at, m.id LIMIT 200");
    let rows = query.build().fetch_all(&app.db).await?;
    if rows.is_empty() { return Err(MISSING) }
    // The same message can be in several folders (for example Inbox and Sent, or Inbox and All Mail). It is shown once, and
    // "copies" names the others, so that an action on the conversation reaches them.
    let messages: Vec<Copy> = rows.iter().map(|row| Copy { id: row.get(0), folder: row.get(2), role: row.get(16),
        message_id: row.get::<Option<&str>, _>(18).filter(|id| !id.is_empty()) }).collect();
    let mut folders: BTreeMap<&str, BTreeSet<Uuid>> = BTreeMap::new();
    for message in &messages { if let Some(id) = message.message_id { folders.entry(id).or_default().insert(message.folder); } }
    let candidates: Vec<Uuid> = messages.iter().filter(|m| m.message_id.is_some_and(|id| folders[id].len() > 1)).map(|m| m.id).collect();
    let content = digests(&app, who.id, &candidates).await?;
    let mut shown = merged(&messages, &content);
    shown.sort_by_key(|(index, _)| (rows[*index].get::<chrono::DateTime<chrono::Utc>,_>(7), messages[*index].id));
    let (long, space) = long_recipients(&app, who.id, &rows).await?;
    content::answer(space, ok(Items { next_cursor: None, items: shown.iter().map(|(index, copies)| {
        let mut value = item(&rows[*index], &long);
        // Unread or starred in one place is unread or starred here.
        let all = || std::iter::once(index).chain(copies);
        value.head["seen"] = json!(all().all(|i| rows[*i].get::<bool,_>(8)));
        value.head["flagged"] = json!(all().any(|i| rows[*i].get::<bool,_>(9)));
        value.head["copies"] = json!(copies.iter().map(|i| json!({"id": messages[*i].id, "folderId": messages[*i].folder, "folderRole": messages[*i].role})).collect::<Vec<_>>());
        value
    }).collect() }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Part { message: Uuid, index: usize, #[serde(default)] offset: usize }

pub async fn attachment(State(app): State<Arc<App>>, headers: HeaderMap, Query(part): Query<Part>) -> Reply {
    let who = actor(&app, &headers).await?;
    let (_, raw) = raw(&app, &who, part.message).await?;
    let (answer, space) = crate::html::apart(who.id, move || {
        let message = mime::parse(&raw);
        let (info, bytes) = match &message {
            Some(message) => mime::attachment_bytes(message, part.index).ok_or(MISSING)?,
            None if part.index == 0 && mime::not_shown(&raw) => (mime::itself(&raw), std::borrow::Cow::Borrowed(&raw[..])),
            None => return Err(MISSING),
        };
        if part.offset > bytes.len() { return Err(INVALID) }
        let end = part.offset.saturating_add(CHUNK).min(bytes.len());
        let answer = json!({"name": info.name, "contentType": info.content_type, "size": bytes.len(), "offset": part.offset,
            "data": STANDARD.encode(&bytes[part.offset..end]), "done": end == bytes.len()});
        drop(bytes);
        drop(message);
        Ok((answer, raw.done()))
    }).await??;
    content::answer(Some(space), ok(answer))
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

/// Of the messages to move, those with a copy in the destination already: moving them there would make two of it. A copy is
/// what a conversation shows once: the same Message-ID and the same content, if both are known. Trash and Junk take every
/// message, because it is to leave the place where it is.
async fn present(app: &App, member: Uuid, movable: &[Located], targets: &BTreeMap<Uuid, String>) -> Result<BTreeSet<Uuid>, Fault> {
    let pairs: Vec<(Uuid, Uuid)> = sqlx::query_as("SELECT m.id, c.id FROM message m
        JOIN unnest($2::uuid[], $3::text[]) AS target(account_id, name) ON target.account_id=m.account_id
        JOIN folder f ON f.account_id=m.account_id AND f.name=target.name AND coalesce(f.role,'') NOT IN ('trash','junk')
        JOIN message c ON c.account_id=m.account_id AND c.message_id=m.message_id AND c.folder_id=f.id AND NOT c.blocked
        WHERE m.id = ANY($1) AND m.message_id<>''")
        .bind(movable.iter().map(|l| l.id).collect::<Vec<_>>()).bind(targets.keys().copied().collect::<Vec<_>>()).bind(targets.values().cloned().collect::<Vec<_>>())
        .fetch_all(&app.db).await?;
    let ids: BTreeSet<Uuid> = pairs.iter().flat_map(|(message, copy)| [*message, *copy]).collect();
    let content = digests(app, member, &ids.into_iter().collect::<Vec<_>>()).await?;
    Ok(pairs.iter().filter(|(message, copy)| content.get(message).is_some_and(|digest| content.get(copy) == Some(digest))).map(|(message, _)| *message).collect())
}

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
    let present = present(&app, who.id, &movable, &targets).await?;
    let (staying, movable): (Vec<Located>, Vec<Located>) = movable.into_iter().partition(|l| present.contains(&l.id));
    if !staying.is_empty() {
        // The copy in the destination can be gone from the server already. Look at once, so that it does not stand in the way for long.
        sqlx::query("UPDATE account SET sync_requested=true WHERE id = ANY($1)").bind(staying.iter().map(|l| l.account_id).collect::<Vec<_>>()).execute(&app.db).await?;
        app.wake.notify_waiters();
    }
    let done = per_folder(&app, &who, &movable, Operation::Move(&targets)).await?;
    sqlx::query("DELETE FROM message WHERE id = ANY($1)").bind(&done).execute(&app.db).await?;
    ok(json!({"moved": done, "present": present}))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_large_message_is_whole_whatever_parts_the_server_sends() {
        let message: Vec<u8> = (0..5 * 1024 * 1024 + 7).map(|n| (n % 251) as u8).collect();
        fn download<'a>(size: usize, part: impl Fn(usize) -> &'a [u8]) -> Result<Vec<u8>, Failure> {
            let mut raw = Vec::new();
            loop { let next = part(raw.len()); if add_part(&mut raw, next, size)? { return Ok(raw) } }
        }
        // The server names a size that is right, a little too small or a little too large, and sends parts of this many bytes.
        for named in [message.len(), message.len() - 100, message.len() + 100] {
            for step in [CHUNK, CHUNK - 1, 700_001] {
                let raw = download(named, |from| &message[from..(from + step).min(message.len())]).unwrap();
                assert!(raw == message, "{named} {step} {}", raw.len());
            }
            assert!(download(named, |_| &message).unwrap() == message);
        }
        // Over much too early, and without an end.
        assert!(download(message.len(), |from| if from == 0 { &message[..CHUNK] } else { &[] }).is_err());
        assert!(download(message.len() - 1, |_| &message[..CHUNK]).is_err());
    }

    #[test]
    fn only_copies_with_the_same_content_in_different_folders_are_shown_once() {
        let id = Uuid::from_u128;
        let (inbox, sent, all) = (id(101), id(102), id(103));
        let copy = |n: u128, folder: Uuid, message_id: &'static str| Copy { id: id(n), folder, message_id: (!message_id.is_empty()).then_some(message_id),
            role: Some(if folder == inbox { "inbox" } else if folder == sent { "sent" } else { "all" }) };
        let content = |known: &[(u128, u8)]| known.iter().map(|(n, c)| (id(*n), [*c; 32])).collect::<BTreeMap<_, _>>();
        let mut opened = copy(1, inbox, "other");
        opened.role = Some("inbox");
        // The received copy is preferred to the one in Sent, wherever it stands, and the opened one to both.
        let note = [opened, copy(2, sent, "note"), copy(3, all, "note"), copy(4, inbox, "note")];
        let known = content(&[(1, 9), (2, 1), (3, 1), (4, 1)]);
        assert_eq!(merged(&note, &known), [(0, vec![]), (3, vec![2, 1])]);
        assert_eq!(merged(&note[1..], &known), [(0, vec![2, 1])]);
        // Other content under the same Message-ID, unknown content, the same folder and no Message-ID: each is shown.
        assert_eq!(merged(&note[1..], &content(&[(2, 1), (3, 2), (4, 3)])).len(), 3);
        assert_eq!(merged(&note[1..], &content(&[(2, 1)])).len(), 3);
        assert_eq!(merged(&[copy(1, inbox, "a"), copy(2, inbox, "a"), copy(3, sent, "a")], &content(&[(1, 1), (2, 1), (3, 1)])), [(0, vec![2]), (1, vec![])]);
        let mut deleted = copy(1, all, "a");
        deleted.role = Some("trash");
        assert_eq!(merged(&[deleted, copy(2, inbox, "a")], &content(&[(1, 1), (2, 1)])).len(), 2);
        assert_eq!(merged(&[copy(1, inbox, ""), copy(2, sent, "")], &content(&[(1, 1), (2, 1)])).len(), 2);
        assert_eq!(merged(&[copy(1, inbox, "a"), copy(2, sent, "b")], &content(&[(1, 1), (2, 1)])).len(), 2);
    }
}
