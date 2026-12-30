//! Background IMAP synchronization into the Mail-owned cache.
//!
//! Each folder is keyed by (UIDVALIDITY, UID). Messages are inserted with conflict-free upserts, so
//! retries and restarts never duplicate. A UIDVALIDITY change discards only that folder's cache.

use std::{collections::{HashMap, HashSet}, sync::{Arc, Mutex, PoisonError}, time::Duration};
use serde_json::json;
use sqlx::{FromRow, Row};
use tokio::time::Instant;
use uuid::Uuid;
use crate::{App, BACKGROUND_AUTHORIZED, background, routing, accounts::{self, Account}, headers, imap, mime, net::Failure, storage::{REMOVED_TOGETHER, beyond_cache, expire}, turns::{self, Candidate}};

fn database(error: sqlx::Error) -> Failure {
    eprintln!("mail sync database error: {error}");
    Failure::Protocol
}

/// An account that this process holds while it synchronizes. Another replica takes it over once the claim has expired.
pub struct Held { pub account: Account, claim: Uuid }

impl Held {
    /// The mailbox of a test, held by the test itself.
    #[cfg(test)]
    pub async fn alone(app: &App, account: Account) -> Held {
        let claim = Uuid::new_v4();
        sqlx::query("UPDATE account SET sync_claim=$2, sync_lease_until=clock_timestamp() + interval '5 minutes' WHERE id=$1").bind(account.id).bind(claim).execute(&app.db).await.expect("a claim");
        Held { account, claim }
    }

    /// A transaction that changes the cache. It locks the account's claim, so that nobody can take the account over before
    /// it ends, and fails when that has already happened. It also fails when the owner may no longer use Mail, or the
    /// organization's route may no longer work.
    pub async fn begin(&self, app: &App) -> Result<sqlx::Transaction<'static, sqlx::Postgres>, Failure> {
        self.permitted(app).await?;
        let mut tx = crate::pool::patient(&app.db).await.map_err(database)?;
        let held = sqlx::query("SELECT FROM account WHERE id=$1 AND sync_claim=$2 FOR SHARE").bind(self.account.id).bind(self.claim)
            .fetch_optional(&mut *tx).await.map_err(database)?;
        if held.is_some() { Ok(tx) } else { Err(Failure::Timeout) }
    }

    /// Extend the claim. False when it has been lost.
    async fn renew(&self, app: &App) -> Result<bool, sqlx::Error> {
        Ok(sqlx::query("UPDATE account SET sync_lease_until=clock_timestamp() + make_interval(secs => $3) WHERE id=$1 AND sync_claim=$2")
            .bind(self.account.id).bind(self.claim).bind(app.sending.claim.as_secs_f64()).execute(&app.db).await?.rows_affected() == 1)
    }

    /// Before a change on the mail server, which no transaction can undo: the claim must still be held, and is extended,
    /// and the owner must still be allowed to use Mail.
    pub async fn confirm(&self, app: &App) -> Result<(), Failure> {
        if !self.renew(app).await.map_err(database)? { return Err(Failure::Timeout) }
        self.permitted(app).await
    }

    async fn permitted(&self, app: &App) -> Result<(), Failure> {
        let allowed = if self.account.organizational() { routing::authority::source(app, &self.account).await }
            else { background::allowed(app, &self.account.organization, &[self.account.actor]).await };
        if allowed { Ok(()) } else { Err(Failure::Access) }
    }
}

pub const BODY_CACHE_LIMIT: i32 = 4 * 1024 * 1024;
const HEADER_BATCH: usize = 250;
/// The most bytes of headers that one account fetches at once.
const HEADER_BYTES: usize = 2 * 1024 * 1024;
/// Room for the header of a message whose size the server gives without it.
const UNREPORTED: usize = 32 * 1024;
const NEW_PER_CYCLE: usize = 5000;
const BODIES_PER_CYCLE: i64 = 400;
/// The most bytes of contents that one account fetches at once: as much as the largest that is kept.
const BODY_BATCH_BYTES: i64 = BODY_CACHE_LIMIT as i64;
/// How much old mail is looked up at once, and the pause between two removals, for everybody else's work.
const TIDY_ROUND: i64 = 5000;
const TIDY_PAUSE: Duration = Duration::from_millis(50);
const POLL: &str = "60 seconds";
/// How long one synchronization works on the Inbox, on all folders and on the bodies. What is left then waits behind the
/// other mailboxes that are due, and the next synchronization goes on with it.
const INBOX_TIME: Duration = Duration::from_secs(90);
const FOLDERS_TIME: Duration = Duration::from_secs(180);
const BODIES_TIME: Duration = Duration::from_secs(120);
/// When a synchronization is ended wherever it is. These limits are looked at between commands, each of which has its own.
const PASS_TIME: Duration = Duration::from_secs(600);
/// Snoozed messages: accounts at a time, messages of one account at a time, and the time for them.
const SNOOZE_ACCOUNTS: i64 = 4;
const SNOOZE_MESSAGES: i64 = 50;
const SNOOZE_TIME: Duration = Duration::from_secs(120);

pub fn spawn(app: Arc<App>) {
    let snoozing = app.clone();
    tokio::spawn(return_snoozed(snoozing));
    // Removing old mail can take long, so it never shares a loop with the synchronizations.
    tokio::spawn(tidy(app.clone()));
    tokio::spawn(async move {
        let mut housekeeping = tokio::time::Instant::now();
        let mut report = background::Report::default();
        if let Err(error) = report.write(&app).await { eprintln!("mail background access: {error}") }
        loop {
            // Listen before looking for work. A wake that arrives while this pass is still looking (a request for a
            // synchronization, or one that has just ended with more to do) is then kept for the wait below. A listener
            // that starts only after the pass would miss it, and the work would wait for the next five-second tick.
            let woken = app.wake.notified();
            tokio::pin!(woken);
            woken.as_mut().enable();
            if let Err(error) = claim(&app).await { eprintln!("mail sync scheduler: {error}") }
            if housekeeping.elapsed() >= Duration::from_secs(30) {
                housekeeping = tokio::time::Instant::now();
                if let Err(error) = report.write(&app).await { eprintln!("mail background access: {error}") }
            }
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                _ = &mut woken => {}
            }
        }
    });
}

/// SQL: accounts to synchronize now that nobody holds.
const DUE: &str = "status <> 'disabled' AND (status <> 'credentials' OR sync_requested OR sync_lease_until IS NOT NULL)
    AND (next_sync_at <= clock_timestamp() OR sync_requested OR sync_lease_until IS NOT NULL)
    AND (sync_lease_until IS NULL OR sync_lease_until < clock_timestamp())";

/// Start synchronizations while there are places and mailboxes that may have one (`turns`): first those that a member
/// asked for, then whichever has been due longest.
pub async fn claim(app: &Arc<App>) -> anyhow::Result<()> {
    if app.syncing.limits().places { return Ok(()) }
    // The mailboxes of organizations have no member. Their authority is a route's. Members do not wait for it, nor for its errors.
    let due = format!("SELECT organization, actor, next_sync_at AS at FROM account WHERE owner='member' AND {DUE}");
    let (members, sources) = tokio::join!(background::admit(app, &due), routing::authority::admit(app, DUE));
    let members = members?;
    let sources = sources.unwrap_or_else(|error| { eprintln!("mail routing: {error}"); Vec::new() });
    if members.actors.is_empty() && sources.is_empty() { return Ok(()) }
    // Those who have reached a limit are left out here, so that they do not fill the list. A choice can bring others to
    // their limit, so the list is read again until nothing is chosen.
    let due = format!("SELECT id, organization, actor, server, sync_requested FROM (
            SELECT id, organization, actor, lower(imap_host) AS server, sync_requested, next_sync_at,
                row_number() OVER (PARTITION BY organization, actor ORDER BY sync_requested DESC, next_sync_at, id) AS nth
            FROM account WHERE {DUE} AND ({BACKGROUND_AUTHORIZED} AND {} OR id = ANY($7)) AND NOT {} AND NOT (lower(imap_host) = ANY($5)) AND NOT (sync_requested AND $6)) due
        WHERE nth <= {} ORDER BY sync_requested DESC, next_sync_at LIMIT 200",
        background::among("account.organization", "account.actor", 1), background::among("account.organization", "account.actor", 3), turns::PER_MEMBER);
    // The claim makes this safe across replicas. It is renewed while the synchronization runs, and expires when Mail stops.
    // An expired claim is an unfinished synchronization, which is due at once: whatever asked for it was cleared when it started.
    let take = format!("UPDATE account SET sync_claim=gen_random_uuid(), sync_lease_until=clock_timestamp() + make_interval(secs => $2), sync_requested=false, sync_continues=false,
        status=CASE WHEN status IN ('pending','connected','error') THEN 'syncing' ELSE status END
        WHERE id IN (SELECT id FROM account WHERE id = ANY($1) AND {DUE} AND ({BACKGROUND_AUTHORIZED} OR id = ANY($3)) FOR UPDATE SKIP LOCKED)
        RETURNING {}, sync_claim", accounts::COLUMNS);
    for _ in 0..turns::PLACES {
        let limits = app.syncing.limits();
        if limits.places { break }
        let waiting: Vec<(Uuid, String, Uuid, String, bool)> = sqlx::query_as(&due).bind(&members.organizations).bind(&members.actors)
            .bind(&limits.organizations).bind(&limits.actors).bind(&limits.servers).bind(limits.asked).bind(&sources).fetch_all(&app.db).await?;
        let mut chosen: HashMap<Uuid, Candidate> = app.syncing.choose(waiting.into_iter()
            .map(|(account, organization, actor, server, asked)| Candidate { account, member: (organization, actor), server, asked }).collect())
            .into_iter().map(|candidate| (candidate.account, candidate)).collect();
        if chosen.is_empty() { break }
        let claimed = sqlx::query(&take).bind(chosen.keys().copied().collect::<Vec<_>>()).bind(app.sending.claim.as_secs_f64()).bind(&sources).fetch_all(&app.db).await?;
        for row in &claimed {
            let held = Held { account: Account::from_row(row)?, claim: row.get("sync_claim") };
            let Some(candidate) = chosen.remove(&held.account.id) else { continue };
            synchronize(app.clone(), held, app.syncing.take(candidate));
        }
    }
    Ok(())
}

fn synchronize(app: Arc<App>, held: Held, turn: turns::Turn) {
    tokio::spawn(async move {
        // A synchronization that has lost its claim is dropped with its connection. Its account belongs to another one.
        let again = tokio::select! {
            // A long download from a slow server ends with the owner's access, not at its next change.
            result = watched(&app, &held) => finish(&app, &held, result).await.unwrap_or_else(|error| { eprintln!("mail sync status: {error}"); false }),
            _ = crate::send::hold(app.sending.claim, || held.renew(&app)) => false,
        };
        // An account that is due again at once (more to download, or asked for while this pass ran) is taken up now,
        // not at the scheduler's next tick. So is an account that found no place, or whose member or server had none
        // left: this one is free before the scheduler looks again.
        let limited = app.syncing.limits().any();
        drop(turn);
        if again || limited { app.wake.notify_waiters() }
    });
}

/// The synchronization, for as long as the owner may use Mail or the organization's route may work.
async fn watched(app: &App, held: &Held) -> Result<bool, Failure> {
    let (account, work) = (&held.account, sync_account(app, held));
    if account.organizational() { routing::authority::during(app, account, work).await } else { background::during(app, &account.organization, account.actor, work).await }
}

/// Record the result and give the account back. Only the holder of the claim changes anything. True if the account is
/// due again at once: a synchronization that succeeded has more to do, or another one was asked for while it ran. After a
/// failure the account waits for its next time.
async fn finish(app: &App, held: &Held, result: Result<bool, Failure>) -> Result<bool, sqlx::Error> {
    let account = &held.account;
    let (recorded, again) = match &result {
        Ok(more) => {
            let due: Option<bool> = sqlx::query_scalar(&format!("UPDATE account SET status='connected', status_code=NULL, last_sync_at=clock_timestamp(),
                next_sync_at=CASE WHEN $2 THEN clock_timestamp() ELSE clock_timestamp()+interval '{POLL}' END, sync_continues=$2,
                sync_claim=NULL, sync_lease_until=NULL WHERE id=$1 AND sync_claim=$3 RETURNING sync_requested OR sync_continues"))
                .bind(account.id).bind(more).bind(held.claim).fetch_optional(&app.db).await?;
            (due.is_some(), due.unwrap_or(false))
        }
        // The account waits as it was. It is due again at once, but claimed only when its owner may use Mail.
        Err(Failure::Access) => {
            sqlx::query("UPDATE account SET status=CASE WHEN status='syncing' THEN CASE WHEN last_sync_at IS NULL THEN 'pending' ELSE 'connected' END ELSE status END,
                    next_sync_at=clock_timestamp(), sync_claim=NULL, sync_lease_until=NULL WHERE id=$1 AND sync_claim=$2")
                .bind(account.id).bind(held.claim).execute(&app.db).await?;
            (false, false)
        }
        Err(failure) => {
            let status = if *failure == Failure::Authentication { "credentials" } else { "error" };
            // An error with settings that were replaced meanwhile says nothing about the new ones.
            sqlx::query("UPDATE account SET status=CASE WHEN revision=$4 THEN $2 ELSE status END, status_code=CASE WHEN revision=$4 THEN $3 ELSE status_code END,
                    next_sync_at=CASE WHEN revision=$4 THEN clock_timestamp()+interval '2 minutes' ELSE next_sync_at END, sync_claim=NULL, sync_lease_until=NULL
                    WHERE id=$1 AND sync_claim=$5")
                .bind(account.id).bind(status).bind(failure.code()).bind(account.revision).bind(held.claim).execute(&app.db).await?;
            (false, false)
        }
    };
    // Refused credentials that work again also resume the account's paused Sent-copy searches.
    if recorded && account.status == "credentials" {
        crate::send::restart_reconciliation(&app.db, account.id).await?;
    }
    Ok(again)
}

#[derive(sqlx::FromRow)]
struct FolderRow { id: Uuid, name: String, role: Option<String>, uidvalidity: Option<i64>, uidnext: Option<i64>,
    old_uidvalidity: Option<i64>, old_uid: Option<i64>,
    highest_modseq: Option<i64>, total: i32, unread: i32, full_flags_due: bool, cached: i64, pending: bool }

/// One synchronization: when it began, and with which folder the next one goes on (none: all of them).
struct Pass { begun: Instant, next: Mutex<Option<String>> }

impl Pass {
    fn next(&self) -> Option<String> { self.next.lock().unwrap_or_else(PoisonError::into_inner).clone() }
    fn go_on_with(&self, folder: Option<&FolderRow>) { *self.next.lock().unwrap_or_else(PoisonError::into_inner) = folder.map(|folder| folder.name.clone()) }
}

/// Returns whether more work remains for an immediate follow-up cycle.
async fn sync_account(app: &App, held: &Held) -> Result<bool, Failure> {
    let resume: Option<String> = sqlx::query_scalar("SELECT sync_resume FROM account WHERE id=$1").bind(held.account.id).fetch_one(&app.db).await.map_err(database)?;
    let pass = Pass { begun: Instant::now(), next: Mutex::new(resume.clone()) };
    let result = tokio::time::timeout(PASS_TIME, async {
        let mut connection = accounts::connect_imap(app, &held.account).await?;
        let result = sync_connected(app, held, &mut connection, &pass).await;
        imap::logout(connection).await;
        result
    }).await.unwrap_or(Err(Failure::Timeout));
    // After a failure too: the next synchronization goes on behind the folder that failed, not up to it again.
    let next = pass.next();
    if next != resume {
        sqlx::query("UPDATE account SET sync_resume=$2 WHERE id=$1 AND sync_claim=$3").bind(held.account.id).bind(next).bind(held.claim).execute(&app.db).await.map_err(database)?;
    }
    result
}

/// The folders of this synchronization, in order: the Inbox, then the one to go on with and those behind it.
fn from_resume(mut folders: Vec<FolderRow>, resume: Option<&str>) -> Vec<FolderRow> {
    let inboxes = folders.iter().take_while(|folder| folder.inbox()).count();
    if let Some(at) = resume.and_then(|name| folders.iter().position(|folder| folder.name == name)) {
        if at > inboxes { folders.drain(inboxes..at); }
    }
    folders
}

impl FolderRow {
    fn inbox(&self) -> bool { self.role.as_deref() == Some("inbox") }
}

async fn sync_connected(app: &App, held: &Held, connection: &mut imap::Connection, pass: &Pass) -> Result<bool, Failure> {
    let account = &held.account;
    let route = if account.organizational() { Some(routing::intake::route(app, account).await?.ok_or(Failure::Access)?) } else { None };
    // The administrator wants the mail in the application only.
    let only_inbox = route.as_ref().is_some_and(|route| !route.mailbox_copy);
    let remote = imap::folders(connection).await?;
    let mut tx = held.begin(app).await?;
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

    let folders: Vec<FolderRow> = sqlx::query_as("SELECT id,name,role,uidvalidity,uidnext,old_uidvalidity,old_uid,highest_modseq,total,unread,
        (full_flags_at IS NULL OR full_flags_at < clock_timestamp() - interval '1 hour') AS full_flags_due,
        (SELECT count(*) FROM message m WHERE m.folder_id=folder.id) AS cached,
        EXISTS (SELECT FROM message m WHERE m.folder_id=folder.id AND NOT m.rules_applied) AS pending
        FROM folder WHERE account_id=$1 AND selectable ORDER BY (role='inbox') DESC NULLS LAST, role NULLS LAST, name LIMIT 500")
        .bind(account.id).fetch_all(&app.db).await.map_err(database)?;
    let mut folders = from_resume(folders, pass.next().as_deref());
    if only_inbox { folders.retain(FolderRow::inbox) }
    let mut more = false;
    // What this pass took in: new headers, and bodies stored or settled. A pass that reports more to do continues at once
    // only if it got somewhere.
    let mut progress = 0;
    // Known only when this pass selected the Inbox; an unchanged Inbox keeps the stored value.
    let mut keywords: Option<bool> = None;
    let mut others = 0;
    for (at, folder) in folders.iter().enumerate() {
        if !folder.inbox() {
            // One other folder has its turn in every synchronization, however long the Inbox took.
            if others > 0 && pass.begun.elapsed() >= FOLDERS_TIME {
                pass.go_on_with(Some(folder));
                more = true;
                progress += 1;
                break;
            }
            others += 1;
            pass.go_on_with(folders.get(at + 1));
        }
        let until = if folder.inbox() { pass.begun + INBOX_TIME } else { pass.begun + FOLDERS_TIME };
        let status = match imap::status(connection, &folder.name).await {
            Ok(status) => status,
            Err(Failure::Protocol) => continue, // The folder vanished or is not accessible; the next listing reconciles it.
            Err(other) => return Err(other),
        };
        let unchanged = folder.uidvalidity == Some(status.uidvalidity as i64) && folder.uidnext == Some(status.uidnext as i64)
            && folder.total == status.messages as i32 && folder.unread == status.unseen as i32
            && status.highest_modseq.map(|m| m as i64) == folder.highest_modseq && !folder.full_flags_due
            // A partially downloaded folder keeps going until the cache holds every server message.
            && folder.cached == status.messages as i64
            // New mail that still waits, such as blocked mail whose move to Junk failed, is retried (PRD 0067 B-11).
            && !folder.pending;
        let route = route.as_ref().filter(|_| folder.inbox());
        if unchanged && match route { Some(route) => !routing::intake::waiting(app, route, folder.id, status.uidvalidity as i64).await?, None => true } { continue }
        let (folder_more, folder_keywords, taken) = sync_folder(app, held, connection, folder, &status, route, until).await?;
        more |= folder_more;
        progress += taken;
        if folder.inbox() { keywords = Some(folder_keywords) }
    }
    if let Some(keywords) = keywords.filter(|k| *k != account.keywords_supported) {
        let _ = sqlx::query("UPDATE account SET keywords_supported=$2 WHERE id=$1 AND sync_claim=$3").bind(account.id).bind(keywords).bind(held.claim).execute(&app.db).await;
    }
    // Nobody reads them here.
    if only_inbox { return Ok(more && progress > 0) }
    let (bodies_more, settled) = cache_bodies(app, held, connection).await?;
    more |= bodies_more;
    progress += settled;
    // More to do and nothing done: the provider gives no new header that it lists, or no body. Asking again at once would
    // ask the same thing without end, so the account waits for its next regular time.
    Ok(more && progress > 0)
}

/// Whether the folder has more new messages than one pass takes, whether it keeps keywords, and how many new headers this
/// pass stored. After `until` it takes no more, and leaves the rest for later.
async fn sync_folder(app: &App, held: &Held, connection: &mut imap::Connection, folder: &FolderRow, status: &imap::Status, route: Option<&routing::state::Route>,
    until: Instant)
    -> Result<(bool, bool, u64), Failure>
{
    let selected = imap::select(connection, &folder.name).await?;
    let uidvalidity = selected.uidvalidity as i64;
    let reset = folder.uidvalidity.is_some_and(|v| v != uidvalidity);
    if reset {
        // UIDs from the previous validity epoch no longer identify server messages. The folder gets its new epoch at the end
        // of this pass, so what an interrupted pass leaves is removed by the next one.
        loop {
            let mut tx = held.begin(app).await?;
            crate::pool::brief(&mut tx).await.map_err(database)?;
            let removed = sqlx::query("DELETE FROM message WHERE id IN (SELECT id FROM message WHERE folder_id=$1 AND uidvalidity <> $2 LIMIT $3)")
                .bind(folder.id).bind(uidvalidity).bind(REMOVED_TOGETHER as i64).execute(&mut *tx).await.map_err(database)?.rows_affected();
            tx.commit().await.map_err(database)?;
            if removed == 0 { break }
        }
        let mut tx = held.begin(app).await?;
        sqlx::query("UPDATE folder SET highest_modseq=NULL, synced_uid=0, full_flags_at=NULL WHERE id=$1").bind(folder.id).execute(&mut *tx).await.map_err(database)?;
        tx.commit().await.map_err(database)?;
    }
    let server: HashSet<u32> = imap::all_uids(connection).await?;
    let cached: HashSet<u32> = sqlx::query_scalar::<_, i64>("SELECT uid FROM message WHERE folder_id=$1 AND uidvalidity=$2")
        .bind(folder.id).bind(uidvalidity).fetch_all(&app.db).await.map_err(database)?.into_iter().map(|u| u as u32).collect();
    let removed: Vec<i64> = cached.difference(&server).map(|u| *u as i64).collect();
    for removed in removed.chunks(REMOVED_TOGETHER) {
        let mut tx = held.begin(app).await?;
        crate::pool::brief(&mut tx).await.map_err(database)?;
        sqlx::query("DELETE FROM message WHERE folder_id=$1 AND uidvalidity=$2 AND uid = ANY($3)")
            .bind(folder.id).bind(uidvalidity).bind(removed).execute(&mut *tx).await.map_err(database)?;
        tx.commit().await.map_err(database)?;
    }
    let old = match route.filter(|route| route.from_uidvalidity == Some(uidvalidity)).and_then(|route| route.from_uid) {
        // What came after the activation is new, also before the first synchronization.
        Some(from) => Some(from),
        None if folder.inbox() => Some(old_mail(app, held, folder, uidvalidity, &server).await?),
        None => None,
    };
    let mut new: Vec<u32> = server.difference(&cached).copied().collect();
    new.sort_unstable_by(|a, b| b.cmp(a));
    let mut more = new.len() > NEW_PER_CYCLE;
    new.truncate(NEW_PER_CYCLE);
    // PRD 0067: new Inbox mail is checked against the blocked senders that apply now, once, as it arrives (B-6). The lists
    // are the mailbox owner's, also in a shared mailbox (B-5).
    let blocked = if old.is_some_and(|old| new.iter().any(|uid| *uid as i64 > old)) {
        crate::blocking::Lists::from_levels(crate::blocking::levels(&app.db, &held.account.organization, held.account.actor, &held.account.email).await.map_err(database)?)
    } else {
        crate::blocking::Lists::default()
    };
    let mut taken = 0;
    for batch in new.chunks(HEADER_BATCH) {
        if taken > 0 && Instant::now() >= until { more = true; break }
        // The size of a message bounds that of its header, so it says how many are fetched at once. Some servers leave the
        // header out of it, so no more of any header is asked for than Mail reads.
        let sizes: Vec<(u32, usize)> = imap::fetch_batch(connection, batch, "(UID RFC822.SIZE)", 0).await?.iter()
            .filter_map(|f| Some((f.uid?, f.size.map_or(usize::MAX, |size| size as usize)))).collect();
        for (uids, bytes) in together(&sizes) {
            // What was received, and the same taken apart.
            let mut _space = Some(crate::content::fetching(2 * bytes).await);
            let mut answers = Vec::new();
            match fetch_headers(connection, &uids, bytes).await {
                // A server that gives no part of a header. Those that can't be too large are asked for as a whole; the others
                // are listed without what their senders wrote.
                Err(Failure::Protocol) => {
                    eprintln!("mail sync: the server refused a part of a header");
                    let (small, large): (Vec<u32>, Vec<u32>) = uids.iter().partition(|uid| sizes.iter().any(|(of, size)| of == *uid && *size <= headers::BYTES));
                    answers.push(imap::fetch_batch(connection, &small, "(UID FLAGS INTERNALDATE RFC822.SIZE BODY.PEEK[HEADER])", bytes).await?);
                    answers.push(imap::fetch_batch(connection, &large, "(UID FLAGS INTERNALDATE RFC822.SIZE)", 0).await?);
                }
                // The headers are far larger than the sizes say. One by one there is room for each. A message that brings more
                // than was asked for is listed without what its sender wrote, so that it does not keep the folder from going on.
                Err(Failure::Answer) => {
                    eprintln!("mail sync: headers are larger than the server reported");
                    // Given back first: who holds room does not ask for more.
                    _space = None;
                    again(app, held, connection, &folder.name, uidvalidity).await?;
                    _space = Some(crate::content::fetching(2 * headers::BYTES).await);
                    for uid in &uids {
                        let one = match fetch_headers(connection, &[*uid], headers::BYTES + 1).await {
                            Err(Failure::Answer) => {
                                again(app, held, connection, &folder.name, uidvalidity).await?;
                                imap::fetch_batch(connection, &[*uid], "(UID FLAGS INTERNALDATE RFC822.SIZE)", 0).await?
                            }
                            one => one?,
                        };
                        taken += insert_headers(app, held, folder.id, uidvalidity, &one, old, &blocked).await?;
                    }
                }
                fetched => answers.push(fetched?),
            }
            for fetched in &answers {
                taken += insert_headers(app, held, folder.id, uidvalidity, fetched, old, &blocked).await?;
            }
        }
    }
    // Flag changes: CONDSTORE deltas when available, otherwise a bounded recent window plus an hourly full pass.
    let previous_modseq = if reset { None } else { folder.highest_modseq };
    let mut full_pass = false;
    let mut known: Vec<u32> = server.intersection(&cached).copied().collect();
    known.sort_unstable_by(|a, b| b.cmp(a));
    // Each batch is stored before the next one is asked for. Changes that were not all taken in are asked for again: the
    // folder keeps the position it had.
    let mut complete = true;
    if let (true, Some(since)) = (connection.condstore, previous_modseq) {
        for batch in known.chunks(imap::CHANGED_BATCH) {
            if Instant::now() >= until { complete = false; break }
            let changed = imap::changed_flags(connection, batch, since as u64).await?;
            apply_flags(app, held, folder.id, uidvalidity, &changed).await?;
        }
    } else {
        if !folder.full_flags_due { known.truncate(imap::FLAG_BATCH) } else { full_pass = true }
        for batch in known.chunks(imap::FLAG_BATCH) {
            if Instant::now() >= until { complete = false; break }
            let current = imap::current_flags(connection, batch).await?;
            apply_flags(app, held, folder.id, uidvalidity, &current).await?;
        }
    }
    // Before a rule can move it. A blocked sender's mail is not taken.
    if let (Some(route), Some(old)) = (route, old) {
        let inbox = routing::intake::Inbox { id: folder.id, name: &folder.name, uidvalidity, old, listed: !more };
        let (left, routed) = routing::intake::take(app, held, connection, route, &inbox, until).await?;
        more |= left;
        taken += routed;
    }
    if folder.role.as_deref() == Some("inbox") { crate::rules::apply(app, held, folder.id, uidvalidity, connection).await?; }
    let mut tx = held.begin(app).await?;
    sqlx::query("UPDATE folder SET uidvalidity=$2, uidnext=$3, highest_modseq=$4, total=$5, unread=$6, last_sync_at=clock_timestamp(),
        full_flags_at=CASE WHEN $7 OR full_flags_at IS NULL THEN clock_timestamp() ELSE full_flags_at END WHERE id=$1")
        .bind(folder.id).bind(uidvalidity).bind(status.uidnext as i64).bind(if complete { status.highest_modseq.map(|m| m as i64) } else { previous_modseq })
        .bind(status.messages as i32).bind(status.unseen as i32).bind(complete && (full_pass || connection.condstore)).execute(&mut *tx).await.map_err(database)?;
    tx.commit().await.map_err(database)?;
    Ok((more, selected.keywords, taken))
}

/// The highest UID of the mail that was in the Inbox when its first synchronization began, also the first one after the
/// server renumbered it. No rule and no blocked sender applies to that mail, however many synchronizations take it in.
/// It is stored before any of the mail, so that a synchronization that goes on after an interruption keeps it.
async fn old_mail(app: &App, held: &Held, folder: &FolderRow, uidvalidity: i64, server: &HashSet<u32>) -> Result<i64, Failure> {
    if let (true, Some(old)) = (folder.old_uidvalidity == Some(uidvalidity), folder.old_uid) { return Ok(old) }
    let old = match folder.uidnext {
        // Synchronized by an earlier version, perhaps not to the end. What came after its last synchronization is new.
        Some(next) if next > 0 && folder.uidvalidity == Some(uidvalidity) => next - 1,
        _ => server.iter().max().map_or(0, |uid| *uid as i64),
    };
    let mut tx = held.begin(app).await?;
    sqlx::query("UPDATE folder SET old_uidvalidity=$2, old_uid=$3 WHERE id=$1").bind(folder.id).bind(uidvalidity).bind(old).execute(&mut *tx).await.map_err(database)?;
    tx.commit().await.map_err(database)?;
    Ok(old)
}

/// The headers of these messages, no more of any than Mail reads.
async fn fetch_headers(connection: &mut imap::Connection, uids: &[u32], bytes: usize) -> Result<Vec<async_imap::types::Fetch>, Failure> {
    connection.session.as_mut().expected(true);
    let fetched = imap::fetch_batch(connection, uids, &format!("(UID FLAGS INTERNALDATE RFC822.SIZE BODY.PEEK[HEADER]<0.{}>)", headers::BYTES + 1), bytes).await;
    connection.session.as_mut().expected(false);
    fetched
}

/// A new connection in place of one that a refused answer has ended, with the same folder open.
pub async fn again(app: &App, held: &Held, connection: &mut imap::Connection, folder: &str, uidvalidity: i64) -> Result<(), Failure> {
    held.confirm(app).await?;
    *connection = accounts::connect_imap(app, &held.account).await?;
    if imap::select(connection, folder).await?.uidvalidity as i64 == uidvalidity { Ok(()) } else { Err(Failure::Protocol) }
}

/// Messages whose headers are fetched at once, and the most bytes that these have together.
fn together(messages: &[(u32, usize)]) -> Vec<(Vec<u32>, usize)> {
    let mut out: Vec<(Vec<u32>, usize)> = Vec::new();
    for (uid, size) in messages {
        let size = (*size).min(headers::BYTES + 1);
        match out.last_mut() {
            Some((uids, bytes)) if *bytes + size <= HEADER_BYTES => { uids.push(*uid); *bytes += size }
            _ => out.push((vec![*uid], size)),
        }
    }
    out
}

/// What is stored of a new message before its content is downloaded.
struct Header { id: Uuid, uid: i64, message_id: Option<String>, thread: String, subject: String, from_name: String, from_address: String,
    recipients: mime::Recipients, sent_at: chrono::DateTime<chrono::Utc>, size: i32, seen: bool, flagged: bool, answered: bool,
    keywords: serde_json::Value, attachments: bool, modseq: Option<i64>, state: &'static str, blocked: bool,
    /// Its header is over the limits: no rule is applied to it.
    overlong: bool,
    /// It arrived in the Inbox after the first synchronization began: rules and blocked senders apply to it.
    arrived: bool }

impl Header {
    /// The same message without anything that its sender wrote. It is listed without a subject and a sender, and read from
    /// the mail server when a member opens it.
    fn bare(&self) -> Header {
        Header { id: self.id, uid: self.uid, message_id: None, thread: self.id.to_string(), subject: String::new(), from_name: String::new(),
            from_address: String::new(), recipients: mime::no_recipients(), sent_at: self.sent_at, size: self.size, seen: self.seen,
            flagged: self.flagged, answered: self.answered, keywords: json!([]), attachments: self.attachments, modseq: self.modseq,
            state: "failed", blocked: self.blocked, overlong: self.overlong, arrived: self.arrived }
    }
}

/// The database refused a value: it can't hold it (class 22), a constraint forbids it (23), or it is too large (54). Trying
/// again gives the same answer. Every other error says nothing about the value.
pub fn refuses(error: &sqlx::Error) -> bool {
    error.as_database_error().and_then(|e| e.code()).is_some_and(|code| ["22", "23", "54"].iter().any(|class| code.starts_with(class)))
}

/// Store the headers of new messages. The number of messages stored. `old`: in the Inbox, the highest UID of its old mail.
async fn insert_headers(app: &App, held: &Held, folder: Uuid, uidvalidity: i64, fetched: &[async_imap::types::Fetch], old: Option<i64>,
    lists: &crate::blocking::Lists) -> Result<u64, Failure>
{
    let headers: Vec<Header> = fetched.iter().filter_map(|item| {
        let header = item.header().unwrap_or_default();
        let summary = mime::summarize(header);
        let id = Uuid::new_v4();
        let (seen, flagged, answered, words) = imap::flags(item);
        let size = item.size.unwrap_or(0).min(i32::MAX as u32) as i32;
        let uid = item.uid? as i64;
        let arrived = old.is_some_and(|old| uid > old);
        Some(Header { id, uid, arrived, thread: mime::thread_key(&summary, &id.to_string()), message_id: summary.message_id, subject: summary.subject,
            from_name: summary.from.name, from_address: summary.from.address, recipients: summary.recipients,
            sent_at: summary.sent_at.or_else(|| item.internal_date().map(|d| d.with_timezone(&chrono::Utc))).unwrap_or_else(chrono::Utc::now),
            size, seen, flagged, answered, keywords: json!(words), attachments: summary.has_attachments, modseq: item.modseq.map(|m| m as i64),
            state: if size > BODY_CACHE_LIMIT { "large" } else { "pending" },
            // Any From address on a list blocks the message (B-2).
            overlong: item.header().is_none() || !headers::whole(header),
            blocked: arrived && !lists.is_empty() && !lists.blocking(mime::senders(header).iter().map(String::as_str)).is_empty() })
    }).collect();
    store_headers(app, held, folder, uidvalidity, &headers).await
}

/// All headers together. If the database refuses one, each by itself, so that no message keeps the others from being stored;
/// the refused one is stored without what its sender wrote.
async fn store_headers(app: &App, held: &Held, folder: Uuid, uidvalidity: i64, headers: &[Header]) -> Result<u64, Failure> {
    if headers.is_empty() { return Ok(0) }
    let mut tx = held.begin(app).await?;
    match write_headers(&mut tx, held.account.id, folder, uidvalidity, headers).await {
        Ok(stored) => { tx.commit().await.map_err(database)?; return Ok(stored) }
        Err(error) if refuses(&error) => tx.rollback().await.map_err(database)?,
        Err(error) => return Err(database(error)),
    }
    let mut stored = 0;
    for header in headers {
        for header in [header, &header.bare()] {
            let mut tx = held.begin(app).await?;
            match write_headers(&mut tx, held.account.id, folder, uidvalidity, std::slice::from_ref(header)).await {
                Ok(count) => { tx.commit().await.map_err(database)?; stored += count; break }
                Err(error) if refuses(&error) => { eprintln!("mail sync: a message header could not be stored as it is"); tx.rollback().await.map_err(database)? }
                Err(error) => return Err(database(error)),
            }
        }
    }
    Ok(stored)
}

/// SQL: what the search finds of a message without its content. The database limits what one message may add to the search.
pub const SEARCH: &str = "setweight(to_tsvector('simple', coalesce(subject,'')),'A') || setweight(to_tsvector('simple', from_name||' '||from_address||' '||left(recipients::text, 65536)),'B')";

async fn write_headers(db: &mut sqlx::PgConnection, account: Uuid, folder: Uuid, uidvalidity: i64, headers: &[Header]) -> Result<u64, sqlx::Error> {
    fn column<T>(headers: &[Header], value: impl Fn(&Header) -> T) -> Vec<T> { headers.iter().map(value).collect() }
    let h = headers;
    let stored = sqlx::query(&format!("INSERT INTO message (account_id,folder_id,uidvalidity,id,uid,message_id,thread_key,subject,from_name,from_address,recipients,
            sent_at,size,seen,flagged,answered,keywords,has_attachments,modseq,body_state,blocked,search,rules_applied)
        SELECT $1,$2,$3,u.*, {SEARCH}, NOT u.id = ANY($22)
        FROM UNNEST($4::uuid[],$5::int8[],$6::text[],$7::text[],$8::text[],$9::text[],$10::text[],$11::jsonb[],$12::timestamptz[],$13::int4[],
            $14::bool[],$15::bool[],$16::bool[],$17::jsonb[],$18::bool[],$19::int8[],$20::text[],$21::bool[])
            AS u(id,uid,message_id,thread_key,subject,from_name,from_address,recipients,sent_at,size,seen,flagged,answered,keywords,has_attachments,modseq,body_state,blocked)
        ON CONFLICT (folder_id,uidvalidity,uid) DO NOTHING"))
        .bind(account).bind(folder).bind(uidvalidity).bind(column(h, |m| m.id)).bind(column(h, |m| m.uid)).bind(column(h, |m| m.message_id.clone()))
        .bind(column(h, |m| m.thread.clone())).bind(column(h, |m| m.subject.clone())).bind(column(h, |m| m.from_name.clone()))
        .bind(column(h, |m| m.from_address.clone())).bind(column(h, |m| sqlx::types::Json(m.recipients.clone()))).bind(column(h, |m| m.sent_at))
        .bind(column(h, |m| m.size)).bind(column(h, |m| m.seen)).bind(column(h, |m| m.flagged)).bind(column(h, |m| m.answered))
        .bind(column(h, |m| m.keywords.clone())).bind(column(h, |m| m.attachments)).bind(column(h, |m| m.modseq))
        .bind(column(h, |m| m.state)).bind(column(h, |m| m.blocked))
        // Those that wait for rules. A blocked one still has to go to Junk, also with a header that is over the limits.
        .bind(h.iter().filter(|m| m.arrived && (!m.overlong || m.blocked)).map(|m| m.id).collect::<Vec<_>>()).execute(&mut *db).await?;
    let overlong: Vec<Uuid> = h.iter().filter(|m| m.overlong).map(|m| m.id).collect();
    if !overlong.is_empty() {
        sqlx::query("UPDATE message SET preview=$2 WHERE id=ANY($1)").bind(overlong).bind(mime::preview(mime::NOT_SHOWN)).execute(db).await?;
    }
    Ok(stored.rows_affected())
}

async fn apply_flags(app: &App, held: &Held, folder: Uuid, uidvalidity: i64, updates: &[imap::Flags]) -> Result<(), Failure> {
    let mut uids = Vec::new(); let mut seen = Vec::new(); let mut flagged = Vec::new(); let mut answered = Vec::new(); let mut keywords = Vec::new();
    for item in updates {
        uids.push(item.uid as i64); seen.push(item.seen); flagged.push(item.flagged); answered.push(item.answered); keywords.push(json!(item.keywords));
    }
    if uids.is_empty() { return Ok(()) }
    let mut tx = held.begin(app).await?;
    sqlx::query("UPDATE message m SET seen=u.seen, flagged=u.flagged, answered=u.answered, keywords=u.keywords
        FROM UNNEST($3::int8[],$4::bool[],$5::bool[],$6::bool[],$7::jsonb[]) AS u(uid,seen,flagged,answered,keywords)
        WHERE m.folder_id=$1 AND m.uidvalidity=$2 AND m.uid=u.uid
          AND (m.seen,m.flagged,m.answered,m.keywords) IS DISTINCT FROM (u.seen,u.flagged,u.answered,u.keywords)")
        .bind(folder).bind(uidvalidity).bind(&uids).bind(&seen).bind(&flagged).bind(&answered).bind(&keywords).execute(&mut *tx).await.map_err(database)?;
    tx.commit().await.map_err(database)
}

/// Store a fetched raw message and index its text.
pub async fn store_body(mut tx: sqlx::Transaction<'static, sqlx::Postgres>, message: Uuid, raw: &[u8]) -> Result<(), sqlx::Error> {
    let (text, has_attachments) = mime::index_text(raw);
    let preview = mime::preview(&text);
    crate::content::write_message(&mut *tx, message, raw).await?;
    sqlx::query(&format!("UPDATE message SET body_state='cached', body_text=$2, preview=$3, has_attachments=$4,
        search={SEARCH} || setweight(to_tsvector('simple', $2),'C') WHERE id=$1"))
        .bind(message).bind(text).bind(preview).bind(has_attachments).execute(&mut *tx).await?;
    // An answer to an invitation that can't be stored doesn't keep the message from being read.
    let mut answers = sqlx::Acquire::begin(&mut *tx).await?;
    match crate::scheduling::record(&mut answers, message, raw).await {
        Err(error) if refuses(&error) => { eprintln!("mail sync: an answer to an invitation could not be stored"); answers.rollback().await? }
        recorded => { recorded?; answers.commit().await? }
    }
    tx.commit().await
}

async fn set_body_state(app: &App, held: &Held, message: Uuid, state: &str) -> Result<(), Failure> {
    let mut tx = held.begin(app).await?;
    sqlx::query("UPDATE message SET body_state=$2 WHERE id=$1").bind(message).bind(state).execute(&mut *tx).await.map_err(database)?;
    tx.commit().await.map_err(database)
}

/// Download the bodies that are still missing, newest first, up to BODIES_PER_CYCLE in one pass. Whether more are left
/// that a next pass could download, and how many this pass stored or settled (too large, or gone from the server).
///
/// A folder that the provider lists but does not let Mail open keeps its bodies pending. They are left out for the rest
/// of the pass and of its count: otherwise the newest 400 of them would fill every pass, nothing older in any other
/// folder would ever be downloaded, and every pass would report more to do.
async fn cache_bodies(app: &App, held: &Held, connection: &mut imap::Connection) -> Result<(bool, u64), Failure> {
    let until = Instant::now() + BODIES_TIME;
    let waiting: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM message WHERE account_id=$1 AND body_state='pending')").bind(held.account.id).fetch_one(&app.db).await.map_err(database)?;
    if !waiting { return Ok((false, 0)) }
    for messages in beyond_cache(&app.db, &held.account.organization, held.account.actor).await.map_err(database)?.chunks(REMOVED_TOGETHER) {
        // Between two of these the claim is renewed, and what is done stays done.
        let mut tx = held.begin(app).await?;
        expire(&mut tx, messages).await.map_err(database)?;
        tx.commit().await.map_err(database)?;
    }
    let mut refused: Vec<String> = Vec::new();
    let mut left = BODIES_PER_CYCLE;
    let mut settled = 0;
    loop {
        let pending = sqlx::query("SELECT m.id, m.uid, m.uidvalidity, f.name, m.size FROM message m JOIN folder f ON f.id=m.folder_id
            WHERE m.account_id=$1 AND m.body_state='pending' AND NOT (f.name = ANY($3)) ORDER BY m.sent_at DESC LIMIT $2")
            .bind(held.account.id).bind(left + 1).bind(&refused).fetch_all(&app.db).await.map_err(database)?;
        let more = pending.len() as i64 > left;
        let mut by_folder: HashMap<String, Vec<(Uuid, u32, i64, i64)>> = HashMap::new();
        for row in pending.into_iter().take(left as usize) {
            by_folder.entry(row.get::<String, _>(3)).or_default().push((row.get(0), row.get::<i64, _>(1) as u32, row.get(2), row.get::<i32, _>(4) as i64));
        }
        let known = refused.len();
        for (folder, items) in by_folder {
            let selected = match imap::select(connection, &folder).await {
                Ok(selected) => selected,
                Err(Failure::Protocol) => { refused.push(folder); continue }
                Err(other) => return Err(other),
            };
            left -= items.len() as i64;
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
                if settled > 0 && Instant::now() >= until { return Ok((true, settled)) }
                // A message of an earlier validity epoch is left as it is: the folder's next synchronization removes it.
                let current: Vec<_> = batch.iter().filter(|(_, _, v, _)| *v == selected.uidvalidity as i64).collect();
                // Some servers leave the headers out of the size.
                let bytes = current.iter().map(|(_, _, _, size)| (*size).max(0) as usize + UNREPORTED).sum::<usize>();
                match fetch_bodies(app, held, connection, &current, bytes).await {
                    // They are larger than the server reported. One by one there is room for each that is kept.
                    Err(Failure::Answer) => {
                        eprintln!("mail sync: contents are larger than the server reported");
                        again(app, held, connection, &folder, selected.uidvalidity as i64).await?;
                        for one in &current {
                            match fetch_bodies(app, held, connection, std::slice::from_ref(one), BODY_CACHE_LIMIT as usize).await {
                                // It is read from the mail server when a member opens it.
                                Err(Failure::Answer) => {
                                    set_body_state(app, held, one.0, "large").await?;
                                    again(app, held, connection, &folder, selected.uidvalidity as i64).await?;
                                }
                                fetched => fetched?,
                            }
                        }
                    }
                    fetched => fetched?,
                }
                settled += current.len() as u64;
            }
        }
        // Without a refusal this was the whole pass. After one, the room the refused folder took is used for the others.
        if refused.len() == known || left <= 0 { return Ok((more, settled)) }
    }
}

/// Fetch the contents of these messages of the open folder, for which there is room for so many bytes, and store them.
async fn fetch_bodies(app: &App, held: &Held, connection: &mut imap::Connection, messages: &[&(Uuid, u32, i64, i64)], bytes: usize) -> Result<(), Failure> {
    // What was received, for which the connection may keep twice the room, and the text of one message.
    let _space = crate::content::fetching(3 * bytes).await;
    let uids: Vec<u32> = messages.iter().map(|(_, uid, _, _)| *uid).collect();
    // Whole messages, not a part of each: some servers answer that in a way that the IMAP library does not read
    // (GreenMail leaves out a space).
    let fetched = imap::fetch_batch(connection, &uids, "(UID BODY.PEEK[])", bytes).await?;
    let mut seen_ids = HashSet::new();
    for item in &fetched {
        let (Some(uid), Some(raw)) = (item.uid, item.body()) else { continue };
        let Some((id, _, _, _)) = messages.iter().find(|(_, u, _, _)| *u == uid) else { continue };
        seen_ids.insert(*id);
        if raw.len() > BODY_CACHE_LIMIT as usize {
            set_body_state(app, held, *id, "large").await?;
        } else {
            match store_body(held.begin(app).await?, *id, raw).await {
                // It is read from the mail server when a member opens it.
                Err(error) if refuses(&error) => { eprintln!("mail sync: the content of a message could not be stored"); set_body_state(app, held, *id, "failed").await? }
                stored => stored.map_err(database)?,
            }
        }
    }
    for (id, _, _, _) in messages.iter().filter(|(id, _, _, _)| !seen_ids.contains(id)) {
        set_body_state(app, held, *id, "failed").await?;
    }
    Ok(())
}

/// SQL: snoozed messages whose time has come. One that could not be returned waits for its next attempt.
const RETURNING: &str = "m.snoozed_until <= clock_timestamp() AND (m.snooze_retry_at IS NULL OR m.snooze_retry_at <= clock_timestamp()) AND account.status <> 'disabled'";

/// Snoozed messages whose time has come return to the Inbox as unread on the server. A few accounts of different members at
/// a time, whoever has waited longest first. Each has its own place until it is done: a slow server keeps nobody else's.
async fn return_snoozed(app: Arc<App>) {
    let mut tasks = tokio::task::JoinSet::new();
    let mut members: HashMap<tokio::task::Id, (String, Uuid)> = HashMap::new();
    loop {
        match snoozed(&app, &members.values().cloned().collect::<Vec<_>>()).await {
            Ok(accounts) => for (organization, actor, account) in accounts {
                let app = app.clone();
                let task = tasks.spawn(async move { return_snoozed_of(&app, account).await.unwrap_or_else(|error| { eprintln!("mail snooze: {error}"); 0 }) });
                members.insert(task.id(), (organization, actor));
            },
            Err(error) => eprintln!("mail snooze: {error}"),
        }
        let pause = tokio::time::sleep(Duration::from_secs(15));
        tokio::pin!(pause);
        loop {
            let (id, returned) = tokio::select! {
                _ = &mut pause => break,
                Some(ended) = tasks.join_next_with_id() => ended.unwrap_or_else(|error| (error.id(), 0)),
            };
            members.remove(&id);
            // More may be due than one account's turn takes. Where nothing returned, looking again at once would not help.
            if returned > 0 { break }
        }
    }
}

/// The accounts whose snoozed messages return next: organization, member and account. None of the members who have a place.
async fn snoozed(app: &App, busy: &[(String, Uuid)]) -> anyhow::Result<Vec<(String, Uuid, Uuid)>> {
    let free = SNOOZE_ACCOUNTS - busy.len() as i64;
    if free <= 0 { return Ok(Vec::new()) }
    let members = background::admit(app, &format!("SELECT account.organization, account.actor, m.snoozed_until AS at FROM message m JOIN account ON account.id=m.account_id WHERE {RETURNING}")).await?;
    if members.actors.is_empty() { return Ok(Vec::new()) }
    let (organizations, actors): (Vec<&str>, Vec<Uuid>) = busy.iter().map(|(organization, actor)| (organization.as_str(), *actor)).unzip();
    Ok(sqlx::query_as(&format!("SELECT organization, actor, account_id FROM (
            SELECT DISTINCT ON (account.organization, account.actor) account.organization, account.actor, m.account_id, m.snoozed_until
            FROM message m JOIN account ON account.id=m.account_id WHERE {RETURNING} AND {BACKGROUND_AUTHORIZED} AND {} AND NOT {}
            ORDER BY account.organization, account.actor, m.snoozed_until) first ORDER BY snoozed_until LIMIT $5",
        background::among("account.organization", "account.actor", 1), background::among("account.organization", "account.actor", 3)))
        .bind(&members.organizations).bind(&members.actors).bind(organizations).bind(actors).bind(free).fetch_all(&app.db).await?)
}

async fn return_snoozed_of(app: &App, account: Uuid) -> Result<usize, sqlx::Error> {
    let statement = format!("SELECT {} FROM account WHERE id=$1", accounts::COLUMNS);
    let Some(account): Option<Account> = sqlx::query_as(&statement).bind(account).fetch_optional(&app.db).await? else { return Ok(0) };
    let rows: Vec<(Uuid, String, i64, i64)> = sqlx::query_as(&format!("SELECT m.id, f.name, m.uidvalidity, m.uid FROM message m JOIN folder f ON f.id=m.folder_id
        JOIN account ON account.id=m.account_id WHERE m.account_id=$1 AND {RETURNING} ORDER BY m.snoozed_until LIMIT {SNOOZE_MESSAGES}"))
        .bind(account.id).fetch_all(&app.db).await?;
    let all: Vec<Uuid> = rows.iter().map(|row| row.0).collect();
    let mut by_folder: HashMap<(String, i64), Vec<(Uuid, u32)>> = HashMap::new();
    for (id, folder, validity, uid) in rows { by_folder.entry((folder, validity)).or_default().push((id, uid as u32)); }
    let mut done: Vec<Uuid> = Vec::new();
    let work = tokio::time::timeout(SNOOZE_TIME, async {
        let mut connection = accounts::connect_imap(app, &account).await?;
        for ((folder, validity), items) in by_folder {
            let Ok(selected) = imap::select(&mut connection, &folder).await else { continue };
            if selected.uidvalidity as i64 != validity { done.extend(items.iter().map(|(id, _)| *id)); continue }
            let uids: Vec<u32> = items.iter().map(|(_, uid)| *uid).collect();
            if !background::allowed(app, &account.organization, &[account.actor]).await { return Err(Failure::Access) }
            if imap::store(&mut connection, &uids, "-FLAGS.SILENT (\\Seen)").await.is_ok() { done.extend(items.iter().map(|(id, _)| *id)) }
        }
        imap::logout(connection).await;
        Ok(())
    });
    let result = background::during(app, &account.organization, account.actor, async { work.await.unwrap_or(Err(Failure::Timeout)) }).await;
    // Only what is still due: the member may have chosen another time meanwhile.
    sqlx::query("UPDATE message SET snoozed_until=NULL, snooze_retry_at=NULL, seen=false WHERE id = ANY($1) AND snoozed_until <= clock_timestamp()").bind(&done).execute(&app.db).await?;
    // What failed is passed over for a while. When access ended, nothing failed: it stays due for when access returns.
    if result != Err(Failure::Access) {
        sqlx::query("UPDATE message SET snooze_retry_at=clock_timestamp() + interval '10 minutes' WHERE id = ANY($1) AND NOT (id = ANY($2)) AND snoozed_until <= clock_timestamp()")
            .bind(&all).bind(&done).execute(&app.db).await?;
    }
    Ok(done.len())
}

/// Remove what is too old, every 30 seconds, or again at once while there is more.
async fn tidy(app: Arc<App>) {
    let mut together = REMOVED_TOGETHER;
    loop {
        let more = apply_retention(&app, &mut together).await.unwrap_or_else(|error| { eprintln!("mail retention: {error}"); false });
        if let Err(error) = forget(&app).await { eprintln!("mail retention: {error}") }
        tokio::time::sleep(if more { TIDY_PAUSE } else { Duration::from_secs(30) }).await;
    }
}

async fn forget(app: &App) -> Result<(), sqlx::Error> {
    crate::storage::forget_messages(&app.db).await?;
    routing::state::forget(&app.db).await?;
    routing::outbound::forget(&app.db).await?;
    sqlx::query("DELETE FROM scheduling_reply WHERE received_at < clock_timestamp() - interval '180 days'").execute(&app.db).await?;
    // A settings write retried after a week is checked against the revision alone.
    sqlx::query("DELETE FROM setting_request WHERE created_at < clock_timestamp() - interval '7 days'").execute(&app.db).await?;
    Ok(())
}

/// Remove cached message content older than each account's retention period: the owner's choice, within the most days
/// that the server and the account's organization allow (PRD 0067, rule limit). An account without a choice keeps content
/// for as long as those levels allow. Headers stay listed and content is fetched again from the server on demand; nothing
/// is ever removed from the mail server.
///
/// So many messages `together`, each time in a transaction of its own. Where that fails the others go on, and the next round
/// tries with fewer. True if something was removed and there may be more.
async fn apply_retention(app: &App, together: &mut usize) -> Result<bool, sqlx::Error> {
    let old: Vec<Uuid> = sqlx::query_scalar("SELECT b.message_id FROM message_body b JOIN message m ON m.id=b.message_id JOIN account a ON a.id=m.account_id
            LEFT JOIN level_setting s ON s.level='server' AND s.organization=''
            LEFT JOIN level_setting o ON o.level='organization' AND o.organization=a.organization
        WHERE m.sent_at < clock_timestamp() - make_interval(days => least(a.retention_days, s.retention_max, o.retention_max)) LIMIT $1")
        .bind(TIDY_ROUND).fetch_all(&app.db).await?;
    let (mut done, mut failed, mut in_a_row) = (0, 0, 0);
    for messages in old.chunks(*together) {
        let removed = async { let mut tx = app.db.begin().await?; expire(&mut tx, messages).await?; tx.commit().await };
        match removed.await {
            Ok(()) => { done += 1; in_a_row = 0 }
            Err(error) => { eprintln!("mail retention: {error}"); failed += 1; in_a_row += 1 }
        }
        // The database has a fault, not one of the messages.
        if in_a_row >= 3 { break }
        tokio::time::sleep(TIDY_PAUSE).await;
    }
    *together = if failed > 0 { (*together / 4).max(1) } else { (*together * 2).min(REMOVED_TOGETHER) };
    Ok(done > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_synchronization_goes_on_where_the_last_one_stopped() {
        let folders = |names: &[&str]| names.iter().map(|name| FolderRow { id: Uuid::new_v4(), name: (*name).into(), role: (*name == "INBOX").then(|| "inbox".into()),
            uidvalidity: None, uidnext: None, old_uidvalidity: None, old_uid: None, highest_modseq: None, total: 0, unread: 0, full_flags_due: false, cached: 0, pending: false }).collect::<Vec<_>>();
        let order = |names: &[&str], resume| from_resume(folders(names), resume).into_iter().map(|folder| folder.name).collect::<Vec<_>>();
        let all = ["INBOX", "Archive", "Sent", "Work"];
        assert_eq!(order(&all, None), all);
        assert_eq!(order(&all, Some("Sent")), ["INBOX", "Sent", "Work"], "the Inbox has a turn every time");
        assert_eq!(order(&all, Some("Archive")), all);
        assert_eq!(order(&all, Some("Removed")), all, "a folder that is gone");
        assert_eq!(order(&all[1..], Some("Work")), ["Work"], "without an Inbox");
    }
}
