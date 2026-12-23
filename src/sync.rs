//! Background IMAP synchronization into the Mail-owned cache.
//!
//! Each folder is keyed by (UIDVALIDITY, UID). Messages are inserted with conflict-free upserts, so
//! retries and restarts never duplicate. A UIDVALIDITY change discards only that folder's cache.

use std::{collections::{HashMap, HashSet}, sync::Arc, time::Duration};
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;
use crate::{App, BACKGROUND_AUTHORIZED, accounts::{self, Account}, imap, mime, net::Failure};

fn database(error: sqlx::Error) -> Failure {
    eprintln!("mail sync database error: {error}");
    Failure::Protocol
}

pub const BODY_CACHE_LIMIT: i32 = 4 * 1024 * 1024;
const HEADER_BATCH: usize = 250;
const NEW_PER_CYCLE: usize = 5000;
const BODIES_PER_CYCLE: i64 = 400;
/// Bound the bytes fetched in one body request so memory stays flat for large messages.
const BODY_BATCH_BYTES: i64 = 8 * 1024 * 1024;
const POLL: &str = "60 seconds";

pub fn spawn(app: Arc<App>) {
    tokio::spawn(async move {
        let mut housekeeping = tokio::time::Instant::now();
        loop {
            if let Err(error) = claim(&app).await { eprintln!("mail sync scheduler: {error}") }
            if housekeeping.elapsed() >= Duration::from_secs(30) {
                housekeeping = tokio::time::Instant::now();
                if let Err(error) = return_snoozed(&app).await { eprintln!("mail snooze: {error}") }
                if let Err(error) = apply_retention(&app).await { eprintln!("mail retention: {error}") }
            }
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                _ = app.wake.notified() => {}
            }
        }
    });
}

async fn claim(app: &Arc<App>) -> anyhow::Result<()> {
    let available = app.sync_slots.available_permits();
    if available == 0 { return Ok(()) }
    // Leases make claiming safe across replicas and expire if a worker dies mid-sync.
    let statement = format!("UPDATE account SET sync_lease_until=clock_timestamp()+interval '10 minutes', sync_requested=false,
        status=CASE WHEN status IN ('pending','connected','error') THEN 'syncing' ELSE status END
        WHERE id IN (SELECT id FROM account WHERE status <> 'disabled' AND (status <> 'credentials' OR sync_requested)
            AND (next_sync_at <= clock_timestamp() OR sync_requested)
            AND (sync_lease_until IS NULL OR sync_lease_until < clock_timestamp()) AND {BACKGROUND_AUTHORIZED}
            ORDER BY sync_requested DESC, next_sync_at LIMIT $1 FOR UPDATE SKIP LOCKED)
        RETURNING {}", accounts::COLUMNS);
    let claimed: Vec<Account> = sqlx::query_as(&statement).bind(available as i64).fetch_all(&app.db).await?;
    for account in claimed {
        let Ok(permit) = app.sync_slots.clone().try_acquire_owned() else {
            sqlx::query("UPDATE account SET sync_lease_until=NULL, sync_requested=true WHERE id=$1").bind(account.id).execute(&app.db).await?;
            continue;
        };
        let app = app.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let result = sync_account(&app, &account).await;
            finish(&app, &account, result).await;
        });
    }
    Ok(())
}

async fn finish(app: &App, account: &Account, result: Result<bool, Failure>) {
    // Refused credentials that work again also resume the account's paused Sent-copy searches.
    if result.is_ok() && account.status == "credentials" {
        if let Err(error) = crate::send::restart_reconciliation(&app.db, account.id).await { eprintln!("mail sync status: {error}") }
    }
    let outcome = match result {
        Ok(more) => sqlx::query(&format!("UPDATE account SET status='connected', status_code=NULL, last_sync_at=clock_timestamp(),
            next_sync_at=clock_timestamp()+interval '{POLL}', sync_lease_until=NULL, sync_requested=sync_requested OR $2 WHERE id=$1"))
            .bind(account.id).bind(more).execute(&app.db).await,
        Err(failure) => {
            let status = if failure == Failure::Authentication { "credentials" } else { "error" };
            // An error with settings that were replaced meanwhile says nothing about the new ones.
            sqlx::query("UPDATE account SET status=CASE WHEN revision=$4 THEN $2 ELSE status END, status_code=CASE WHEN revision=$4 THEN $3 ELSE status_code END,
                    next_sync_at=CASE WHEN revision=$4 THEN clock_timestamp()+interval '2 minutes' ELSE next_sync_at END, sync_lease_until=NULL WHERE id=$1")
                .bind(account.id).bind(status).bind(failure.code()).bind(account.revision).execute(&app.db).await
        }
    };
    if let Err(error) = outcome { eprintln!("mail sync status: {error}") }
}

#[derive(sqlx::FromRow)]
struct FolderRow { id: Uuid, name: String, role: Option<String>, uidvalidity: Option<i64>, uidnext: Option<i64>,
    highest_modseq: Option<i64>, total: i32, unread: i32, full_flags_due: bool, cached: i64 }

/// Returns whether more work remains for an immediate follow-up cycle.
pub async fn sync_account(app: &App, account: &Account) -> Result<bool, Failure> {
    let mut connection = accounts::connect_imap(app, account).await?;
    let result = sync_connected(app, account, &mut connection).await;
    imap::logout(connection).await;
    result
}

async fn sync_connected(app: &App, account: &Account, connection: &mut imap::Connection) -> Result<bool, Failure> {
    let remote = imap::folders(connection).await?;
    let mut tx = app.db.begin().await.map_err(database)?;
    sqlx::query("UPDATE folder SET present=false WHERE account_id=$1").bind(account.id).execute(&mut *tx).await.map_err(database)?;
    for folder in &remote {
        sqlx::query("INSERT INTO folder (account_id,id,name,display_name,delimiter,role,selectable,present) VALUES ($1,$2,$3,$4,$5,$6,$7,true)
            ON CONFLICT (account_id,name) DO UPDATE SET present=true, role=excluded.role, selectable=excluded.selectable, delimiter=excluded.delimiter,
            display_name=excluded.display_name")
            .bind(account.id).bind(Uuid::new_v4()).bind(&folder.name).bind(imap::decode_utf7(&folder.name)).bind(&folder.delimiter)
            .bind(folder.role).bind(folder.selectable).execute(&mut *tx).await.map_err(database)?;
    }
    sqlx::query("DELETE FROM folder WHERE account_id=$1 AND NOT present").bind(account.id).execute(&mut *tx).await.map_err(database)?;
    tx.commit().await.map_err(database)?;

    let folders: Vec<FolderRow> = sqlx::query_as("SELECT id,name,role,uidvalidity,uidnext,highest_modseq,total,unread,
        (full_flags_at IS NULL OR full_flags_at < clock_timestamp() - interval '1 hour') AS full_flags_due,
        (SELECT count(*) FROM message m WHERE m.folder_id=folder.id) AS cached
        FROM folder WHERE account_id=$1 AND selectable ORDER BY (role='inbox') DESC NULLS LAST, role NULLS LAST, name LIMIT 500")
        .bind(account.id).fetch_all(&app.db).await.map_err(database)?;
    let mut more = false;
    // Known only when this pass selected the Inbox; an unchanged Inbox keeps the stored value.
    let mut keywords: Option<bool> = None;
    for folder in folders {
        let status = match imap::status(connection, &folder.name).await {
            Ok(status) => status,
            Err(Failure::Protocol) => continue, // The folder vanished or is not accessible; the next listing reconciles it.
            Err(other) => return Err(other),
        };
        let unchanged = folder.uidvalidity == Some(status.uidvalidity as i64) && folder.uidnext == Some(status.uidnext as i64)
            && folder.total == status.messages as i32 && folder.unread == status.unseen as i32
            && status.highest_modseq.map(|m| m as i64) == folder.highest_modseq && !folder.full_flags_due
            // A partially downloaded folder keeps going until the cache holds every server message.
            && folder.cached == status.messages as i64;
        if unchanged { continue }
        let (folder_more, folder_keywords) = sync_folder(app, account, connection, &folder, &status).await?;
        more |= folder_more;
        if folder.role.as_deref() == Some("inbox") { keywords = Some(folder_keywords) }
    }
    if let Some(keywords) = keywords.filter(|k| *k != account.keywords_supported) {
        let _ = sqlx::query("UPDATE account SET keywords_supported=$2 WHERE id=$1").bind(account.id).bind(keywords).execute(&app.db).await;
    }
    more |= cache_bodies(app, account, connection).await?;
    Ok(more)
}

async fn sync_folder(app: &App, account: &Account, connection: &mut imap::Connection, folder: &FolderRow, status: &imap::Status)
    -> Result<(bool, bool), Failure>
{
    let selected = imap::select(connection, &folder.name).await?;
    let uidvalidity = selected.uidvalidity as i64;
    let reset = folder.uidvalidity.is_some_and(|v| v != uidvalidity);
    if reset {
        // UIDs from the previous validity epoch no longer identify server messages.
        sqlx::query("DELETE FROM message WHERE folder_id=$1").bind(folder.id).execute(&app.db).await.map_err(database)?;
        sqlx::query("UPDATE folder SET highest_modseq=NULL, synced_uid=0, full_flags_at=NULL WHERE id=$1").bind(folder.id).execute(&app.db).await.map_err(database)?;
    }
    let server: HashSet<u32> = imap::all_uids(connection).await?;
    let cached: HashSet<u32> = sqlx::query_scalar::<_, i64>("SELECT uid FROM message WHERE folder_id=$1 AND uidvalidity=$2")
        .bind(folder.id).bind(uidvalidity).fetch_all(&app.db).await.map_err(database)?.into_iter().map(|u| u as u32).collect();
    let removed: Vec<i64> = cached.difference(&server).map(|u| *u as i64).collect();
    if !removed.is_empty() {
        sqlx::query("DELETE FROM message WHERE folder_id=$1 AND uidvalidity=$2 AND uid = ANY($3)")
            .bind(folder.id).bind(uidvalidity).bind(&removed).execute(&app.db).await.map_err(database)?;
    }
    let pending_rules = folder.role.as_deref() == Some("inbox") && folder.uidvalidity.is_some() && !reset;
    let mut new: Vec<u32> = server.difference(&cached).copied().collect();
    new.sort_unstable_by(|a, b| b.cmp(a));
    let more = new.len() > NEW_PER_CYCLE;
    new.truncate(NEW_PER_CYCLE);
    for batch in new.chunks(HEADER_BATCH) {
        let fetched = imap::fetch(connection, batch, "(UID FLAGS INTERNALDATE RFC822.SIZE BODY.PEEK[HEADER])").await?;
        insert_headers(app, account, folder.id, uidvalidity, &fetched, pending_rules).await.map_err(database)?;
    }
    // Flag changes: CONDSTORE deltas when available, otherwise a bounded recent window plus an hourly full pass.
    let previous_modseq = if reset { None } else { folder.highest_modseq };
    let mut full_pass = false;
    let flag_updates = match (connection.condstore, previous_modseq) {
        (true, Some(since)) => imap::changed_flags(connection, since as u64).await?,
        _ => {
            let mut known: Vec<u32> = server.intersection(&cached).copied().collect();
            known.sort_unstable_by(|a, b| b.cmp(a));
            if !folder.full_flags_due { known.truncate(2000) } else { full_pass = true }
            let mut out = Vec::new();
            for batch in known.chunks(2000) { out.extend(imap::fetch(connection, batch, "(UID FLAGS)").await?) }
            out
        }
    };
    apply_flags(app, folder.id, uidvalidity, &flag_updates).await.map_err(database)?;
    if folder.role.as_deref() == Some("inbox") { crate::rules::apply(app, account.id, folder.id, connection).await?; }
    sqlx::query("UPDATE folder SET uidvalidity=$2, uidnext=$3, highest_modseq=$4, total=$5, unread=$6, last_sync_at=clock_timestamp(),
        full_flags_at=CASE WHEN $7 OR full_flags_at IS NULL THEN clock_timestamp() ELSE full_flags_at END WHERE id=$1")
        .bind(folder.id).bind(uidvalidity).bind(status.uidnext as i64).bind(status.highest_modseq.map(|m| m as i64))
        .bind(status.messages as i32).bind(status.unseen as i32).bind(full_pass || connection.condstore).execute(&app.db).await.map_err(database)?;
    Ok((more, selected.keywords))
}

async fn insert_headers(app: &App, account: &Account, folder: Uuid, uidvalidity: i64, fetched: &[async_imap::types::Fetch], pending_rules: bool) -> Result<(), sqlx::Error> {
    let mut ids = Vec::new(); let mut uids = Vec::new(); let mut message_ids: Vec<Option<String>> = Vec::new();
    let mut threads = Vec::new(); let mut subjects = Vec::new(); let mut from_names = Vec::new(); let mut from_addresses = Vec::new();
    let mut recipients = Vec::new(); let mut dates = Vec::new(); let mut sizes = Vec::new(); let mut seen = Vec::new();
    let mut flagged = Vec::new(); let mut answered = Vec::new(); let mut keywords = Vec::new(); let mut attachments = Vec::new();
    let mut modseqs: Vec<Option<i64>> = Vec::new(); let mut states = Vec::new();
    for item in fetched {
        let Some(uid) = item.uid else { continue };
        let header = item.header().unwrap_or_default();
        let summary = mime::summarize(header);
        let id = Uuid::new_v4();
        let (is_seen, is_flagged, is_answered, words) = imap::flags(item);
        let size = item.size.unwrap_or(0) as i32;
        threads.push(mime::thread_key(&summary, &id.to_string()));
        ids.push(id); uids.push(uid as i64); message_ids.push(summary.message_id.clone());
        subjects.push(summary.subject.clone()); from_names.push(summary.from.name.clone()); from_addresses.push(summary.from.address.clone());
        recipients.push(summary.recipients.clone());
        dates.push(summary.sent_at.or_else(|| item.internal_date().map(|d| d.with_timezone(&chrono::Utc))).unwrap_or_else(chrono::Utc::now));
        sizes.push(size); seen.push(is_seen); flagged.push(is_flagged); answered.push(is_answered); keywords.push(json!(words));
        attachments.push(summary.has_attachments); modseqs.push(item.modseq.map(|m| m as i64));
        states.push(if size > BODY_CACHE_LIMIT { "large" } else { "pending" });
    }
    if ids.is_empty() { return Ok(()) }
    sqlx::query("INSERT INTO message (account_id,folder_id,uidvalidity,id,uid,message_id,thread_key,subject,from_name,from_address,recipients,
            sent_at,size,seen,flagged,answered,keywords,has_attachments,modseq,body_state,search,rules_applied)
        SELECT $1,$2,$3,u.*, setweight(to_tsvector('simple', coalesce(u.subject,'')),'A') || setweight(to_tsvector('simple', u.from_name||' '||u.from_address||' '||u.recipients::text),'B'), NOT $21
        FROM UNNEST($4::uuid[],$5::int8[],$6::text[],$7::text[],$8::text[],$9::text[],$10::text[],$11::jsonb[],$12::timestamptz[],$13::int4[],
            $14::bool[],$15::bool[],$16::bool[],$17::jsonb[],$18::bool[],$19::int8[],$20::text[])
            AS u(id,uid,message_id,thread_key,subject,from_name,from_address,recipients,sent_at,size,seen,flagged,answered,keywords,has_attachments,modseq,body_state)
        ON CONFLICT (folder_id,uidvalidity,uid) DO NOTHING")
        .bind(account.id).bind(folder).bind(uidvalidity).bind(&ids).bind(&uids).bind(&message_ids).bind(&threads).bind(&subjects)
        .bind(&from_names).bind(&from_addresses).bind(&recipients).bind(&dates).bind(&sizes).bind(&seen).bind(&flagged).bind(&answered)
        .bind(&keywords).bind(&attachments).bind(&modseqs).bind(&states).bind(pending_rules).execute(&app.db).await?;
    Ok(())
}

async fn apply_flags(app: &App, folder: Uuid, uidvalidity: i64, fetched: &[async_imap::types::Fetch]) -> Result<(), sqlx::Error> {
    let mut uids = Vec::new(); let mut seen = Vec::new(); let mut flagged = Vec::new(); let mut answered = Vec::new(); let mut keywords = Vec::new();
    for item in fetched {
        let Some(uid) = item.uid else { continue };
        let (s, f, a, k) = imap::flags(item);
        uids.push(uid as i64); seen.push(s); flagged.push(f); answered.push(a); keywords.push(json!(k));
    }
    if uids.is_empty() { return Ok(()) }
    sqlx::query("UPDATE message m SET seen=u.seen, flagged=u.flagged, answered=u.answered, keywords=u.keywords
        FROM UNNEST($3::int8[],$4::bool[],$5::bool[],$6::bool[],$7::jsonb[]) AS u(uid,seen,flagged,answered,keywords)
        WHERE m.folder_id=$1 AND m.uidvalidity=$2 AND m.uid=u.uid
          AND (m.seen,m.flagged,m.answered,m.keywords) IS DISTINCT FROM (u.seen,u.flagged,u.answered,u.keywords)")
        .bind(folder).bind(uidvalidity).bind(&uids).bind(&seen).bind(&flagged).bind(&answered).bind(&keywords).execute(&app.db).await?;
    Ok(())
}

/// Store a fetched raw message and index its text.
pub async fn store_body(db: &sqlx::PgPool, message: Uuid, raw: &[u8]) -> Result<(), sqlx::Error> {
    let (text, has_attachments) = mime::index_text(raw);
    let preview = mime::preview(&text);
    let mut tx = db.begin().await?;
    sqlx::query("INSERT INTO message_body (message_id,raw) VALUES ($1,$2) ON CONFLICT (message_id) DO UPDATE SET raw=excluded.raw, cached_at=clock_timestamp()")
        .bind(message).bind(raw).execute(&mut *tx).await?;
    sqlx::query("UPDATE message SET body_state='cached', body_text=$2, preview=$3, has_attachments=$4,
        search=setweight(to_tsvector('simple', coalesce(subject,'')),'A') || setweight(to_tsvector('simple', from_name||' '||from_address||' '||recipients::text),'B')
            || setweight(to_tsvector('simple', $2),'C') WHERE id=$1")
        .bind(message).bind(text).bind(preview).bind(has_attachments).execute(&mut *tx).await?;
    crate::scheduling::record(&mut *tx, message, raw).await?;
    tx.commit().await
}

async fn cache_bodies(app: &App, account: &Account, connection: &mut imap::Connection) -> Result<bool, Failure> {
    let pending = sqlx::query("SELECT m.id, m.uid, m.uidvalidity, f.name, m.size FROM message m JOIN folder f ON f.id=m.folder_id
        WHERE m.account_id=$1 AND m.body_state='pending' ORDER BY m.sent_at DESC LIMIT $2")
        .bind(account.id).bind(BODIES_PER_CYCLE + 1).fetch_all(&app.db).await.map_err(database)?;
    let more = pending.len() as i64 > BODIES_PER_CYCLE;
    let mut by_folder: HashMap<String, Vec<(Uuid, u32, i64, i64)>> = HashMap::new();
    for row in pending.into_iter().take(BODIES_PER_CYCLE as usize) {
        by_folder.entry(row.get::<String, _>(3)).or_default().push((row.get(0), row.get::<i64, _>(1) as u32, row.get(2), row.get::<i32, _>(4) as i64));
    }
    for (folder, items) in by_folder {
        let selected = match imap::select(connection, &folder).await { Ok(s) => s, Err(Failure::Protocol) => continue, Err(e) => return Err(e) };
        let mut batches: Vec<Vec<(Uuid, u32, i64, i64)>> = vec![Vec::new()];
        let mut bytes = 0;
        for item in items {
            if let Some(last) = batches.last_mut() {
                if !last.is_empty() && (bytes + item.3 > BODY_BATCH_BYTES || last.len() >= 50) { batches.push(Vec::new()); bytes = 0; }
            }
            bytes += item.3;
            if let Some(last) = batches.last_mut() { last.push(item) }
        }
        for batch in batches.iter().filter(|b| !b.is_empty()) {
            let current: Vec<_> = batch.iter().filter(|(_, _, v, _)| *v == selected.uidvalidity as i64).collect();
            let uids: Vec<u32> = current.iter().map(|(_, uid, _, _)| *uid).collect();
            let fetched = imap::fetch(connection, &uids, "(UID BODY.PEEK[])").await?;
            let mut seen_ids = HashSet::new();
            for item in &fetched {
                let (Some(uid), Some(raw)) = (item.uid, item.body()) else { continue };
                if let Some((id, _, _, _)) = current.iter().find(|(_, u, _, _)| *u == uid) {
                    seen_ids.insert(*id);
                    if raw.len() > BODY_CACHE_LIMIT as usize {
                        sqlx::query("UPDATE message SET body_state='large' WHERE id=$1").bind(id).execute(&app.db).await.map_err(database)?;
                    } else {
                        store_body(&app.db, *id, raw).await.map_err(database)?;
                    }
                }
            }
            for (id, _, _, _) in current.iter().filter(|(id, _, _, _)| !seen_ids.contains(id)) {
                sqlx::query("UPDATE message SET body_state='failed' WHERE id=$1").bind(id).execute(&app.db).await.map_err(database)?;
            }
        }
    }
    Ok(more)
}

/// Snoozed messages whose time has come return to the Inbox as unread on the server.
async fn return_snoozed(app: &Arc<App>) -> anyhow::Result<()> {
    let due: Vec<(Uuid, Uuid)> = sqlx::query_as(&format!("SELECT m.id, m.account_id FROM message m JOIN account ON account.id=m.account_id
        WHERE m.snoozed_until <= clock_timestamp() AND {BACKGROUND_AUTHORIZED} ORDER BY m.snoozed_until LIMIT 200")).fetch_all(&app.db).await?;
    let mut accounts: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
    for (message, account) in due { accounts.entry(account).or_default().push(message); }
    for (account_id, ids) in accounts {
        let statement = format!("SELECT {} FROM account WHERE id=$1", accounts::COLUMNS);
        let Some(account): Option<Account> = sqlx::query_as(&statement).bind(account_id).fetch_optional(&app.db).await? else { continue };
        let rows: Vec<(Uuid, String, i64, i64)> = sqlx::query_as("SELECT m.id, f.name, m.uidvalidity, m.uid FROM message m JOIN folder f ON f.id=m.folder_id WHERE m.id = ANY($1)")
            .bind(&ids).fetch_all(&app.db).await?;
        let Ok(mut connection) = accounts::connect_imap(app, &account).await else { continue };
        let mut done = Vec::new();
        let mut by_folder: HashMap<(String, i64), Vec<(Uuid, u32)>> = HashMap::new();
        for (id, folder, validity, uid) in rows { by_folder.entry((folder, validity)).or_default().push((id, uid as u32)); }
        for ((folder, validity), items) in by_folder {
            let Ok(selected) = imap::select(&mut connection, &folder).await else { continue };
            if selected.uidvalidity as i64 != validity { done.extend(items.iter().map(|(id, _)| *id)); continue }
            let uids: Vec<u32> = items.iter().map(|(_, uid)| *uid).collect();
            if imap::store(&mut connection, &uids, "-FLAGS.SILENT (\\Seen)").await.is_ok() { done.extend(items.iter().map(|(id, _)| *id)) }
        }
        imap::logout(connection).await;
        sqlx::query("UPDATE message SET snoozed_until=NULL, seen=false WHERE id = ANY($1)").bind(&done).execute(&app.db).await?;
    }
    Ok(())
}

/// Remove cached message content older than each account's retention period. Headers stay listed and
/// content is fetched again from the server on demand.
async fn apply_retention(app: &Arc<App>) -> anyhow::Result<()> {
    sqlx::query("WITH expired AS (
            DELETE FROM message_body b USING message m, account a
            WHERE b.message_id=m.id AND m.account_id=a.id AND a.retention_days IS NOT NULL
              AND m.sent_at < clock_timestamp() - make_interval(days => a.retention_days)
            RETURNING b.message_id)
        UPDATE message SET body_state='expired', body_text=NULL,
            search=setweight(to_tsvector('simple', coalesce(subject,'')),'A') || setweight(to_tsvector('simple', from_name||' '||from_address||' '||recipients::text),'B')
        WHERE id IN (SELECT message_id FROM expired)").execute(&app.db).await?;
    sqlx::query("DELETE FROM scheduling_reply WHERE received_at < clock_timestamp() - interval '180 days'").execute(&app.db).await?;
    Ok(())
}
