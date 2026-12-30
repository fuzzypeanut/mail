//! New mail of an organization's mailbox becomes deliveries, as a part of its synchronization.
//!
//! A message is taken once: its place on the server (account, folder, UIDVALIDITY, UID) is unique. Its content, its record and
//! its delivery are committed together. Whether everything was taken never depends on a position that moves: every listed
//! message above the route's fixed beginning that has no record is taken, also after an interruption.

use std::collections::HashSet;
use sha2::Digest;
use tokio::time::Instant;
use uuid::Uuid;
use crate::{App, accounts::Account, content, imap, messages, mime, net::Failure, sync::{self, Held}};
use super::state::{self, Beginning, POSSIBLE_DUPLICATE, RENUMBERED, ROUTE, Route, TOO_LARGE, UNREADABLE, WAITED};

/// Messages in one pass of the synchronization.
const TOGETHER: usize = 200;

fn database(error: sqlx::Error) -> Failure { eprintln!("mail routing intake: {error}"); Failure::Protocol }

/// The active route of a mailbox.
pub async fn route(app: &App, account: &Account) -> Result<Option<Route>, Failure> {
    sqlx::query_as(&format!("SELECT {ROUTE} FROM mail_route WHERE organization=$1 AND account_id=$2 AND state='active'"))
        .bind(&account.organization).bind(account.id).fetch_optional(&app.db).await.map_err(database)
}

/// Where a route that is activated now begins: behind everything that the Inbox holds.
pub async fn beginning(connection: &mut imap::Connection) -> Result<Beginning, Failure> {
    let status = imap::status(connection, "INBOX").await?;
    let uid = if status.uidnext > 0 { status.uidnext - 1 } else {
        // The server does not say which number is next.
        imap::select(connection, "INBOX").await?;
        imap::all_uids(connection).await?.into_iter().max().unwrap_or(0)
    };
    Ok(Beginning { uidvalidity: status.uidvalidity as i64, uid: uid as i64 })
}

/// The Inbox as the synchronization has it open.
pub struct Inbox<'a> { pub id: Uuid, pub name: &'a str, pub uidvalidity: i64,
    /// The highest UID of the mail that was there when this numbering was first seen.
    pub old: i64,
    /// Whether every message on the server is listed in the cache.
    pub listed: bool }

/// SQL: a listed message `m` of the Inbox ($1, $2) that can be taken and has no record. Mail of a blocked sender goes to Junk.
const NEW: &str = "FROM message m JOIN folder f ON f.id=m.folder_id WHERE m.folder_id=$1 AND m.uidvalidity=$2 AND NOT m.blocked AND (m.uid > $3 OR m.uid = ANY($4))
    AND NOT EXISTS (SELECT FROM routed_message t WHERE t.account_id=m.account_id AND t.folder=f.name AND t.uidvalidity=m.uidvalidity AND t.uid=m.uid)";

/// Whether an Inbox that has not changed still has messages to take.
pub async fn waiting(app: &App, route: &Route, inbox: Uuid, uidvalidity: i64) -> Result<bool, Failure> {
    let (true, Some(from)) = (route.from_uidvalidity == Some(uidvalidity), route.from_uid) else { return Ok(true) };
    sqlx::query_scalar(&format!("SELECT EXISTS (SELECT {NEW})")).bind(inbox).bind(uidvalidity).bind(from).bind(Vec::<i64>::new()).fetch_one(&app.db).await.map_err(database)
}

/// Take what is new. Whether more is left that the next pass can take at once, and how many were taken. The Inbox is open on
/// `connection`, and is again on return.
pub async fn take(app: &App, held: &Held, connection: &mut imap::Connection, route: &Route, inbox: &Inbox<'_>, until: Instant) -> Result<(bool, u64), Failure> {
    let begun: chrono::DateTime<chrono::Utc> = sqlx::query_scalar("SELECT clock_timestamp()").fetch_one(&app.db).await.map_err(database)?;
    // The server numbered its messages anew. Nobody can tell which of the old ones were taken before, so those that came
    // since shortly before the last complete intake are held for a person. What came after the new numbering is new.
    let renumbered = route.from_uidvalidity != Some(inbox.uidvalidity);
    let (from, doubtful): (i64, Vec<i64>) = match route.from_uid {
        Some(from) if !renumbered => (from, Vec::new()),
        _ => {
            let since = route.checked_at.unwrap_or(begun) - chrono::Duration::days(1);
            let recent: HashSet<u32> = imap::uid_search(connection, &format!("SINCE {}", since.format("%-d-%b-%Y"))).await?;
            let recent: Vec<u32> = recent.into_iter().filter(|uid| i64::from(*uid) <= inbox.old).collect();
            (inbox.old, since_activation(connection, route, &recent).await?)
        }
    };
    let new: Vec<(i64, i32)> = sqlx::query_as(&format!("SELECT m.uid, m.size {NEW} ORDER BY m.uid LIMIT {}", TOGETHER + 1))
        .bind(inbox.id).bind(inbox.uidvalidity).bind(from).bind(&doubtful).fetch_all(&app.db).await.map_err(database)?;
    let mut taken = 0;
    for (uid, size) in new.iter().take(TOGETHER) {
        if taken > 0 && Instant::now() >= until { return Ok((true, taken)) }
        let doubt = doubtful.contains(uid).then_some(RENUMBERED);
        let message = match fetch(app, held, connection, inbox, *uid as u32, *size).await? {
            Fetched::Gone => continue,
            Fetched::Without(code) => Message { uid: *uid, size: (*size).max(0), doubt, without: Some(code), content: None },
            Fetched::Content(content) => Message { uid: *uid, size: content.raw.len() as i32, doubt, without: None, content: Some(content) },
        };
        if let Some(full) = store(app, held, route.id, inbox, &message).await? {
            // The message waits in the mailbox. The next regular synchronization tries again.
            sqlx::query("UPDATE mail_route SET intake_code=$3 WHERE organization=$1 AND id=$2").bind(&route.organization).bind(route.id).bind(full).execute(&app.db).await.map_err(database)?;
            return Ok((false, taken));
        }
        taken += 1;
    }
    if new.len() > TOGETHER { return Ok((true, taken)) }
    if inbox.listed {
        let mut tx = held.begin(app).await?;
        sqlx::query("UPDATE mail_route SET checked_at=$3, intake_code=NULL, from_uidvalidity=$4, from_uid=$5, from_at=coalesce(from_at, $3), waited_uid=NULL
            WHERE organization=$1 AND id=$2 AND state='active' AND from_uidvalidity IS NOT DISTINCT FROM $6 AND activated_at IS NOT DISTINCT FROM $7")
            .bind(&route.organization).bind(route.id).bind(begun).bind(inbox.uidvalidity).bind(from).bind(route.from_uidvalidity).bind(route.activated_at).execute(&mut *tx).await.map_err(database)?;
        tx.commit().await.map_err(database)?;
    }
    Ok((false, taken))
}

/// Those that the server received after the route was first activated. A search knows only days. The clocks may differ by a few
/// minutes, so a message from shortly before can be among them; it is held.
async fn since_activation(connection: &mut imap::Connection, route: &Route, uids: &[u32]) -> Result<Vec<i64>, Failure> {
    let Some(first) = route.from_at.map(|at| at - chrono::Duration::minutes(5)) else { return Ok(uids.iter().map(|uid| i64::from(*uid)).collect()) };
    let mut since = Vec::new();
    for some in uids.chunks(500) {
        for item in imap::fetch_batch(connection, some, "(UID INTERNALDATE)", 0).await? {
            // Without a date nobody knows, and a person decides.
            if let Some(uid) = item.uid && item.internal_date().is_none_or(|at| at >= first) { since.push(i64::from(uid)) }
        }
    }
    Ok(since)
}

struct Content { raw: Vec<u8>, message_id: Option<String>, earlier: Vec<String>, automatic: bool, digest: Option<[u8; 32]>, exact: [u8; 32], _space: content::Space }
/// `doubt`: it may have been taken before. `without`: why there is no content.
struct Message { uid: i64, size: i32, doubt: Option<&'static str>, without: Option<&'static str>, content: Option<Content> }
enum Fetched { Content(Content), Without(&'static str), Gone }

/// The whole message. One that the server doesn't give in a readable way is held without content, so that it keeps no other
/// message from being taken.
async fn fetch(app: &App, held: &Held, connection: &mut imap::Connection, inbox: &Inbox<'_>, uid: u32, size: i32) -> Result<Fetched, Failure> {
    let Some(size) = usize::try_from(size).ok().filter(|size| *size <= mime::MAX_MESSAGE_BYTES) else { return Ok(Fetched::Without(TOO_LARGE)) };
    let in_parts = size > sync::BODY_CACHE_LIMIT as usize;
    // The message, and its decoded content beside it.
    let mut space = content::fetching(2 * size + 64 * 1024).await;
    let mut raw = messages::whole(connection, uid, size, in_parts).await;
    if matches!(raw, Err(Failure::Protocol | Failure::Answer)) {
        sync::again(app, held, connection, inbox.name, inbox.uidvalidity).await?;
        if in_parts && size <= messages::WHOLE {
            // For a server whose answer with a part can't be read. In one piece it takes three times the size.
            drop(space);
            space = content::fetching(3 * size).await;
            raw = messages::whole(connection, uid, size, false).await;
            if matches!(raw, Err(Failure::Protocol | Failure::Answer)) { sync::again(app, held, connection, inbox.name, inbox.uidvalidity).await?; }
        }
    }
    let raw = match raw {
        Ok(Some(raw)) => raw,
        Ok(None) => return Ok(Fetched::Gone),
        Err(Failure::Protocol | Failure::Answer) => { eprintln!("mail routing intake: a message could not be read from the server"); return Ok(Fetched::Without(UNREADABLE)) }
        Err(other) => return Err(other),
    };
    if raw.len() > mime::MAX_MESSAGE_BYTES { return Ok(Fetched::Without(TOO_LARGE)) }
    let taken_apart = tokio::task::spawn_blocking(move || {
        let summary = mime::summarize(&raw);
        let message_id = summary.message_id;
        let earlier = summary.refs.into_iter().chain(summary.in_reply_to).collect();
        let automatic = mime::parse(&raw).is_some_and(|message| super::envelope::automatic(&message));
        let (digest, exact) = (mime::digest(&raw), sha2::Sha256::digest(&raw).into());
        Content { raw, message_id, earlier, automatic, digest, exact, _space: space }
    }).await;
    Ok(match taken_apart { Ok(content) => Fetched::Content(content), Err(_) => Fetched::Without(UNREADABLE) })
}

/// Commit the message with its delivery. Why there is no room for it, if there is none.
async fn store(app: &App, held: &Held, route: Uuid, inbox: &Inbox<'_>, message: &Message) -> Result<Option<&'static str>, Failure> {
    let organization = &held.account.organization;
    let mut tx = held.begin(app).await?;
    state::alone(&mut tx, organization).await.map_err(database)?;
    // As it is now: the route may have been paused or changed since this pass began.
    let route: Option<Route> = sqlx::query_as(&format!("SELECT {ROUTE} FROM mail_route WHERE organization=$1 AND id=$2 AND account_id=$3 AND state='active' FOR UPDATE"))
        .bind(organization).bind(route).bind(held.account.id).fetch_optional(&mut *tx).await.map_err(database)?;
    let route = route.ok_or(Failure::Access)?;
    let bytes = message.content.as_ref().map_or(0, |content| content.raw.len() as i64);
    if let Some(full) = state::full(&mut tx, organization, route.id, bytes).await.map_err(database)? { return Ok(Some(full)) }
    // From the route of now: this pass may have begun before it was given another destination and activated for that.
    let waited = route.waited_uid.filter(|last| route.from_uidvalidity == Some(inbox.uidvalidity) && message.uid <= *last).map(|_| WAITED);
    let mut hold = message.doubt.or(waited).or(message.without);
    let (message_id, digest, exact) = message.content.as_ref().map_or((None, None, None), |c| (c.message_id.as_deref(), c.digest.as_ref(), Some(&c.exact)));
    if hold.is_none() && message_id.is_some() {
        // The same message arrived again, or a copy was put back. If what they say can't be compared, a person decides too.
        let twice: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM routed_message WHERE route_id=$1 AND message_id=$2 AND (digest=$3 OR digest IS NULL OR $3 IS NULL))")
            .bind(route.id).bind(message_id).bind(digest.map(|d| &d[..])).fetch_one(&mut *tx).await.map_err(database)?;
        if twice { hold = Some(POSSIBLE_DUPLICATE) }
    }
    let earlier = message.content.as_ref().map(|c| c.earlier.as_slice()).unwrap_or_default();
    // What this route took, and what its application sent from this address. An automatic answer to an automatic message is one
    // more step of a conversation without a person.
    let (conversation, passed): (Option<Uuid>, i32) = sqlx::query_as("SELECT (array_agg(first ORDER BY at, first))[1], coalesce(max(hops), 0) FROM (
            SELECT coalesce(conversation, id) AS first, taken_at AS at, hops FROM routed_message WHERE route_id=$1 AND message_id = ANY($2)
            UNION ALL SELECT coalesce(conversation, id), created_at, hops FROM submission WHERE account_id=$3 AND application=$4 AND message_id = ANY($2)) earlier")
        .bind(route.id).bind(earlier).bind(held.account.id).bind(&route.provider).fetch_one(&mut *tx).await.map_err(database)?;
    let hops = if message.content.as_ref().is_some_and(|c| c.automatic) { (passed + 1).min(super::envelope::HOPS) } else { 0 };
    let id = Uuid::new_v4();
    let stored = sqlx::query("INSERT INTO routed_message (organization,id,route_id,account_id,folder,uidvalidity,uid,message_id,digest,raw_digest,size,conversation,hops)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) ON CONFLICT (account_id,folder,uidvalidity,uid) DO NOTHING")
        .bind(organization).bind(id).bind(route.id).bind(held.account.id).bind(inbox.name).bind(inbox.uidvalidity).bind(message.uid).bind(message_id)
        .bind(digest.map(|d| &d[..])).bind(exact.map(|d| &d[..])).bind(message.size).bind(conversation).bind(hops).execute(&mut *tx).await.map_err(database)?;
    if stored.rows_affected() == 1 {
        if let Some(content) = &message.content { content::write_routed(&mut tx, id, &content.raw).await.map_err(database)?; }
        state::add(&mut tx, &route, id, hold).await.map_err(database)?;
    }
    tx.commit().await.map_err(database)?;
    Ok(None)
}
