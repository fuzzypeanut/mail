//! Bounded, ordered mail rules evaluated by Mail (never by a model) on new Inbox messages.

use std::{collections::BTreeMap, sync::Arc};
use axum::{body::Bytes, extract::{Query, State}, http::{HeaderMap, header}, response::IntoResponse, Json};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;
use crate::{App, Reply, INVALID, STALE, accounts, actor, body, imap, mime, net::Failure};

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Condition { field: String, op: String, value: String }

#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Actions {
    #[serde(default)] folder: Option<Uuid>,
    #[serde(default)] mark_read: bool,
    #[serde(default)] star: bool,
    #[serde(default)] label: Option<String>,
    #[serde(default)] stop: bool,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Rule {
    id: Uuid,
    name: String,
    #[serde(default = "yes")] enabled: bool,
    #[serde(default = "all")] matching: String,
    conditions: Vec<Condition>,
    actions: Actions,
}
fn yes() -> bool { true }
fn all() -> String { "all".into() }

fn valid_keyword(label: &str) -> bool {
    !label.is_empty() && label.len() <= 64 && !label.starts_with('\\')
        && label.chars().all(|c| c.is_ascii_graphic() && !matches!(c, '(' | ')' | '{' | ' ' | '%' | '*' | '"' | '\\' | ']'))
}

impl Rule {
    fn valid(&self) -> bool {
        mime::header_safe(&self.name, 80) && !self.name.trim().is_empty() && matches!(self.matching.as_str(), "all" | "any")
            && !self.conditions.is_empty() && self.conditions.len() <= 10
            && self.conditions.iter().all(|c| matches!(c.field.as_str(), "from" | "to" | "subject") && matches!(c.op.as_str(), "contains" | "is")
                && !c.value.trim().is_empty() && mime::header_safe(&c.value, 200))
            && self.actions.label.as_deref().is_none_or(valid_keyword)
            && (self.actions.folder.is_some() || self.actions.mark_read || self.actions.star || self.actions.label.is_some())
    }
    /// Whether the rule applies: `None` when that depends on something that is not known.
    fn applies(&self, facts: &Facts) -> Option<bool> {
        let any = self.matching == "any";
        let mut unknown = false;
        for condition in &self.conditions {
            match condition.holds(facts) {
                Some(true) if any => return Some(true),
                Some(false) if !any => return Some(false),
                None => unknown = true,
                _ => {}
            }
        }
        if unknown { None } else { Some(!any) }
    }
}

impl Condition {
    fn holds(&self, facts: &Facts) -> Option<bool> {
        let value = self.value.trim().to_lowercase();
        let test = |field: &str| if self.op == "is" { field == value } else { field.contains(&value) };
        let mut unknown = false;
        match self.field.as_str() {
            "from" => for field in [&facts.from_name, &facts.from_address] {
                match field { Some(field) if test(field) => return Some(true), Some(_) => {}, None => unknown = true }
            },
            "subject" => match &facts.subject { Some(field) => return Some(test(field)), None => unknown = true },
            _ => match &facts.recipients { Some(fields) => return Some(fields.iter().any(|f| test(f))), None => unknown = true },
        }
        if unknown { None } else { Some(false) }
    }
}

/// What is known about a message, in lower case. Live mail knows everything; an administrator's check knows only what was
/// entered.
pub struct Facts { from_name: Option<String>, from_address: Option<String>, subject: Option<String>, recipients: Option<Vec<String>> }

/// The combined actions of the rules that apply, in order. The first rule that names a folder decides it.
fn combine(rules: &[Rule], facts: &Facts) -> (Actions, Vec<String>) {
    let mut action = Actions::default();
    let mut labels = Vec::new();
    for rule in rules.iter().filter(|r| r.enabled && r.applies(facts) == Some(true)) {
        action.mark_read |= rule.actions.mark_read;
        action.star |= rule.actions.star;
        if let Some(label) = &rule.actions.label { labels.push(label.clone()) }
        if action.folder.is_none() { action.folder = rule.actions.folder }
        if rule.actions.stop { break }
    }
    (action, labels)
}

/// Whether the rules move a message about which only `facts` are known (PRD 0067, B-9).
#[derive(Debug, PartialEq)]
pub enum Moves<'a> {
    /// The folder is certain. The rule is too if there is one; otherwise it is one of these, in order, because an earlier
    /// rule that may apply moves the message to the same folder.
    Yes { rules: Vec<&'a str>, folder: Uuid },
    No,
    /// The first rule on which the answer depends, and what is missing: "sender name", "sender address", "subject" or "recipient".
    Unknown { rule: &'a str, missing: Vec<&'static str> },
}

/// The same conditions and order as live mail (`combine`). `exists` tells which folders are still there: a rule that names
/// a deleted one moves nothing, and no later rule does either.
pub fn moves<'a>(rules: &'a [Rule], facts: &Facts, exists: impl Fn(Uuid) -> bool) -> Moves<'a> {
    let target = |rule: &Rule| rule.actions.folder.filter(|f| exists(*f));
    // Rules that may apply and would then settle where the message ends up.
    let mut possible: Vec<(&Rule, Option<Uuid>)> = Vec::new();
    let mut certain: Option<(&Rule, Uuid)> = None;
    for rule in rules.iter().filter(|r| r.enabled && (r.actions.folder.is_some() || r.actions.stop)) {
        match rule.applies(facts) {
            Some(false) => {}
            None => possible.push((rule, target(rule))),
            Some(true) => { certain = target(rule).map(|folder| (rule, folder)); break }
        }
    }
    let end = certain.map(|(_, folder)| folder);
    if let Some((rule, _)) = possible.iter().find(|(_, other)| *other != end) {
        let mut missing: Vec<&'static str> = rule.conditions.iter().filter(|c| c.holds(facts).is_none()).flat_map(|c| match c.field.as_str() {
            "from" => [(facts.from_name.is_none(), "sender name"), (facts.from_address.is_none(), "sender address")].into_iter().filter(|m| m.0).map(|m| m.1).collect(),
            "subject" => vec!["subject"],
            _ => vec!["recipient"],
        }).collect();
        missing.sort_unstable();
        missing.dedup();
        return Moves::Unknown { rule: &rule.name, missing };
    }
    certain.map_or(Moves::No, |(rule, folder)| Moves::Yes { rules: possible.iter().map(|(other, _)| other.name.as_str()).chain([rule.name.as_str()]).collect(), folder })
}

/// The administrator's check of a sender (PRD 0067, B-9): whether the rules of `account` move a message of which only
/// the sender's address and, if it was entered, display name are known. It reads the rules and the account's folders and
/// nothing else: no message, subject or recipient. Call it inside the transaction that read the blocked senders.
/// - `{"moves": "yes", "rules", "folder"}`: the rule, or the rules of which one decides, and the folder's path.
/// - `{"moves": "no"}`.
/// - `{"moves": "unknown", "rule", "missing"}`: the first rule the answer depends on and the kinds of information missing.
/// - `{"moves": "unreadable"}`: the stored rules are not rules that this version knows. It is an answer and no error: rules
///   are read only for a sender that is not blocked, so a refusal here would tell which senders are.
pub async fn check(db: &mut sqlx::PgConnection, account: Uuid, address: &str, name: Option<&str>) -> Result<Value, sqlx::Error> {
    let stored: Option<Value> = sqlx::query_scalar("SELECT rules FROM rule_set WHERE account_id=$1").bind(account).fetch_optional(&mut *db).await?;
    // The folders as live mail reads them (`apply`): a rule whose folder is gone moves nothing.
    let folders: BTreeMap<Uuid, String> = sqlx::query_as::<_, (Uuid, String)>("SELECT id, name FROM folder WHERE account_id=$1")
        .bind(account).fetch_all(&mut *db).await?.into_iter().collect();
    Ok(decide(stored.unwrap_or_else(|| json!([])), &entered(address, name), &folders))
}

fn decide(stored: Value, facts: &Facts, folders: &BTreeMap<Uuid, String>) -> Value {
    let Ok(rules) = serde_json::from_value::<Vec<Rule>>(stored) else { return json!({"moves": "unreadable"}) };
    answer(&moves(&rules, facts, |folder| folders.contains_key(&folder)), folders)
}

/// What an administrator entered about a sender, in lower case as live mail compares it. Nothing else is known.
fn entered(address: &str, name: Option<&str>) -> Facts {
    Facts { from_name: name.map(str::to_lowercase), from_address: Some(crate::mime::first_address(address).unwrap_or_else(|| address.to_owned()).to_lowercase()), subject: None, recipients: None }
}

fn answer(moves: &Moves, folders: &BTreeMap<Uuid, String>) -> Value {
    match moves {
        Moves::Yes { rules, folder } => json!({"moves": "yes", "rules": rules, "folder": folders.get(folder)}),
        Moves::No => json!({"moves": "no"}),
        Moves::Unknown { rule, missing } => json!({"moves": "unknown", "rule": rule, "missing": missing}),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target { account: Uuid }

pub async fn read(State(app): State<Arc<App>>, headers: HeaderMap, Query(target): Query<Target>) -> Reply {
    let who = actor(&app, &headers).await?;
    let account = accounts::owned(&app, &who, target.account).await?;
    let size: Option<i64> = sqlx::query_scalar("SELECT octet_length(rules::text)::int8 FROM rule_set WHERE account_id=$1").bind(account.id).fetch_optional(&app.db).await?;
    let space = crate::content::answering(who.id, size.unwrap_or(0), 0, 0).await?;
    let row: Option<(i64, sqlx::types::Json<Vec<Rule>>)> = sqlx::query_as("SELECT revision, rules FROM rule_set WHERE account_id=$1")
        .bind(account.id).fetch_optional(&app.db).await?;
    let (revision, rules) = row.map(|(r, j)| (r, j.0)).unwrap_or((0, Vec::new()));
    #[derive(Serialize)]
    struct Shown { revision: i64, rules: Vec<Rule> }
    crate::content::answer(space, Ok(([(header::ETAG, format!("\"{revision}\""))], Json(Shown { revision, rules })).into_response()))
}

/// Replace the ordered rule list. Revision 0 creates it.
pub async fn write(State(app): State<Arc<App>>, headers: HeaderMap, Query(target): Query<Target>, bytes: Bytes) -> Reply {
    let who = actor(&app, &headers).await?;
    let revision = crate::single(&headers, "if-match").and_then(|v| v.trim_matches('"').parse::<i64>().ok()).filter(|v| *v >= 0).ok_or(crate::REVISION)?;
    let account = accounts::owned(&app, &who, target.account).await?;
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body { rules: Vec<Rule> }
    let input: Body = body(&headers, &bytes)?;
    if input.rules.len() > 100 || !input.rules.iter().all(Rule::valid) { return Err(INVALID) }
    let folders: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM folder WHERE account_id=$1").bind(account.id).fetch_all(&app.db).await?;
    if input.rules.iter().any(|r| r.actions.folder.is_some_and(|f| !folders.contains(&f))) { return Err(INVALID) }
    let next = revision + 1;
    let updated = if revision == 0 {
        sqlx::query("INSERT INTO rule_set (account_id,revision,rules) VALUES ($1,1,$2) ON CONFLICT DO NOTHING")
            .bind(account.id).bind(sqlx::types::Json(&input.rules)).execute(&app.db).await?
    } else {
        sqlx::query("UPDATE rule_set SET rules=$2, revision=$3 WHERE account_id=$1 AND revision=$4")
            .bind(account.id).bind(sqlx::types::Json(&input.rules)).bind(next).bind(revision).execute(&app.db).await?
    };
    if updated.rows_affected() == 0 { return Err(STALE) }
    crate::audit(&app.db, &who, "rules.update", Some(account.id), "success").await?;
    Ok(([(header::ETAG, format!("\"{next}\""))], Json(json!({"revision": next, "rules": input.rules}))).into_response())
}

/// At most this many messages for the rules, and as many blocked ones, in one pass.
const PASS: usize = 500;

/// At most this many target messages with the Message-ID are examined, each at most this large.
const VERIFY_CANDIDATES: usize = 5;
const VERIFY_BYTES: u32 = 32 * 1024 * 1024;

#[derive(Debug, PartialEq)]
enum Earlier { Copied, Absent, Unresolved }

fn unresolved(why: &str) { eprintln!("mail rules: a message whose earlier move may have been copied stays in the Inbox: {why}") }

/// The target messages worth comparing: those the size of the source. None if the source's or a candidate's size is
/// missing, or there are too many candidates, or they are too large to compare.
fn shortlist(found: &[u32], sizes: &std::collections::HashMap<u32, u32>, size: Option<u32>) -> Option<Vec<u32>> {
    let size = size?;
    if found.len() > VERIFY_CANDIDATES || found.iter().any(|u| !sizes.contains_key(u)) { return None }
    let same: Vec<u32> = found.iter().copied().filter(|u| sizes[u] == size).collect();
    if !same.is_empty() && size > VERIFY_BYTES { return None }
    Some(same)
}

/// The digest of one message's full content, or None if the server returned less than the size it reported.
async fn digest(connection: &mut imap::Connection, uid: u32, size: u32) -> Result<Option<[u8; 32]>, Failure> {
    use sha2::{Digest, Sha256};
    let _space = crate::content::reserve(2 * size as usize).await;
    let fetched = imap::fetch(connection, &[uid], "(UID BODY.PEEK[])").await?;
    Ok(fetched.iter().find(|f| f.uid == Some(uid))
        .and_then(|f| f.body().filter(|b| complete(b, size) || {
            eprintln!("mail rules: a message read {} bytes where the server reported {size}", b.len());
            false
        }).map(|b| Sha256::digest(b).into())))
}

/// A read is incomplete when it holds less than the reported size. Some servers report less than they send (GreenMail
/// reports the size of the body alone), which is not a truncation.
fn complete(body: &[u8], size: u32) -> bool {
    u32::try_from(body.len()).is_ok_and(|len| len >= size)
}

/// Whether an earlier COPY reached the target, given the digests of the target messages of the source's size. The copy
/// is absent only if no target message has that size. One of that size with other content may be a twin or a partial
/// read, so the outcome is then unresolved.
fn judge(source: Option<[u8; 32]>, candidates: &[Option<[u8; 32]>]) -> Earlier {
    if candidates.is_empty() { return Earlier::Absent }
    let (Some(source), true) = (source, candidates.iter().all(Option::is_some)) else { return Earlier::Unresolved };
    if candidates.contains(&Some(source)) { Earlier::Copied } else { Earlier::Unresolved }
}

/// A Message-ID that can be sent as an IMAP quoted string.
fn searchable(message_id: &str) -> bool {
    !message_id.is_empty() && message_id.len() <= 998 && message_id.bytes().all(|b| (0x20..0x7f).contains(&b) && b != b'"' && b != b'\\')
}

fn database(error: sqlx::Error) -> Failure { eprintln!("mail rules database error: {error}"); Failure::Protocol }

/// Messages by ID with what a retried move needs: the Message-ID, and the folder an unfinished COPY went to.
type Prior = BTreeMap<Uuid, (Option<String>, Option<Uuid>)>;

/// Apply blocked senders and rules to pending Inbox messages. The Inbox must be selected on `connection`, with `uidvalidity`.
/// A message waiting for its arrival to be handled: id, UID, sender name and address, subject, Message-ID, the
/// target of a move that may have been sent, and whether its sender is blocked.
type Pending = (Uuid, i64, String, String, String, Option<String>, Option<Uuid>, bool);
/// So many messages have their recipients in memory at a time.
const TOGETHER: usize = 20;

pub async fn apply(app: &App, held: &crate::sync::Held, inbox: Uuid, uidvalidity: i64, connection: &mut imap::Connection) -> Result<(), Failure> {
    let account = held.account.id;
    let mut tx = crate::pool::patient(&app.db).await.map_err(database)?;
    let rules: Vec<Rule> = sqlx::query_scalar::<_, sqlx::types::Json<Vec<Rule>>>("SELECT rules FROM rule_set WHERE account_id=$1")
        .bind(account).fetch_optional(&mut *tx).await.map_err(database)?.map(|j| j.0).unwrap_or_default()
        .into_iter().filter(|r| r.enabled).collect();
    tx.commit().await.map_err(database)?;
    // Mail for the rules and blocked mail on its way to Junk are bounded separately, so that neither holds up the other:
    // blocked mail that can't move yet stays pending. It is tried again oldest attempt first, so that messages that stay
    // behind do not hold up later blocked mail either.
    const COLUMNS: &str = "id, uid, from_name, from_address, subject, message_id, move_target, blocked";
    let rows: Vec<Pending> = sqlx::query_as(&format!("SELECT {COLUMNS} FROM message WHERE folder_id=$1 AND NOT rules_applied AND NOT blocked
        ORDER BY uid LIMIT {PASS}")).bind(inbox).fetch_all(&app.db).await.map_err(database)?;
    let blocked: Vec<Pending> = sqlx::query_as(&format!("SELECT {COLUMNS} FROM message WHERE folder_id=$1 AND NOT rules_applied AND blocked
        ORDER BY junk_tried_at NULLS FIRST, uid LIMIT {PASS}")).bind(inbox).fetch_all(&app.db).await.map_err(database)?;
    if rows.is_empty() && blocked.is_empty() { return Ok(()) }
    let folders: BTreeMap<Uuid, String> = sqlx::query_as::<_, (Uuid, String)>("SELECT id, name FROM folder WHERE account_id=$1")
        .bind(account).fetch_all(&app.db).await.map_err(database)?.into_iter().collect();
    let inbox_name = folders.get(&inbox).ok_or(Failure::Protocol)?.clone();
    let prior: Prior = rows.iter().chain(&blocked).map(|r| (r.0, (r.5.clone(), r.6))).collect();
    // Messages whose arrival has been handled, and those of them that left the Inbox.
    let mut done: Vec<Uuid> = rows.iter().map(|r| r.0).collect();
    let mut moved = Vec::new();

    // PRD 0067 B-2: blocked mail moves to Junk before rules run, and rules never run on it. If Junk can't be made, the
    // provider refuses the move, or it can't be told whether an earlier copy arrived, the messages stay in the Inbox,
    // hidden and pending, and the next synchronization tries again (B-11). Only a message that has left the Inbox is done.
    if !blocked.is_empty() && !connection.moves_exactly() {
        // Junk is not even created: nothing could be moved to it (see `move_items`).
        eprintln!("mail blocking: blocked messages stay in the Inbox: the server has neither MOVE nor UIDPLUS");
    } else if !blocked.is_empty() {
        let items: Vec<(Uuid, u32)> = blocked.iter().map(|r| (r.0, r.1 as u32)).collect();
        let result = async {
            let (junk, name) = junk(app, held, connection).await?;
            move_items(app, held, connection, &inbox_name, uidvalidity, junk, &name, &items, &prior).await
        }.await;
        match result {
            Ok(left) => { done.extend(&left); moved.extend(left) }
            // The server answered, but refused. Whatever is selected now, the rules need the Inbox of this epoch.
            Err(Failure::Protocol) => {
                eprintln!("mail blocking: blocked messages stay in the Inbox until the next synchronization");
                if imap::select(connection, &inbox_name).await?.uidvalidity as i64 != uidvalidity { return Err(Failure::Protocol) }
            }
            Err(other) => return Err(other),
        }
    }

    let mut stores: BTreeMap<String, Vec<(Uuid, u32)>> = BTreeMap::new();
    let mut moves: BTreeMap<(Uuid, String), Vec<(Uuid, u32)>> = BTreeMap::new();
    if !rules.is_empty() {
        #[derive(Default, Deserialize)]
        struct Recipients { #[serde(default)] to: Vec<crate::mime::Mailbox>, #[serde(default)] cc: Vec<crate::mime::Mailbox> }
        let mut stored = BTreeMap::new();
        for (index, (id, uid, from_name, from_address, subject, ..)) in rows.iter().enumerate() {
            if index % TOGETHER == 0 {
                let ids: Vec<Uuid> = rows[index..].iter().take(TOGETHER).map(|r| r.0).collect();
                stored = sqlx::query_as::<_, (Uuid, sqlx::types::Json<Recipients>)>("SELECT id, recipients FROM message WHERE id = ANY($1)")
                    .bind(ids).fetch_all(&app.db).await.map_err(database)?.into_iter().map(|(id, all)| (id, all.0)).collect();
            }
            // A message that was removed meanwhile can't be moved or marked either.
            let Some(Recipients { to, cc }) = stored.remove(id) else { continue };
            let (id, uid) = (*id, *uid);
            let addresses = to.iter().chain(&cc).flat_map(|m| [m.address.to_lowercase(), m.name.to_lowercase()]).collect();
            let facts = Facts { from_name: Some(from_name.to_lowercase()), from_address: Some(from_address.to_lowercase()), subject: Some(subject.to_lowercase()),
                recipients: Some(addresses) };
            let (action, labels) = combine(&rules, &facts);
            let item = (id, uid as u32);
            if action.mark_read { stores.entry("+FLAGS.SILENT (\\Seen)".into()).or_default().push(item) }
            if action.star { stores.entry("+FLAGS.SILENT (\\Flagged)".into()).or_default().push(item) }
            for label in labels { stores.entry(format!("+FLAGS.SILENT ({label})")).or_default().push(item) }
            if let Some((folder, name)) = action.folder.and_then(|f| folders.get_key_value(&f)) { moves.entry((*folder, name.clone())).or_default().push(item) }
        }
    }
    for (change, items) in &stores {
        held.confirm(app).await?;
        imap::store(connection, &items.iter().map(|i| i.1).collect::<Vec<_>>(), change).await?;
    }
    for ((folder, target), items) in &moves {
        moved.extend(move_items(app, held, connection, &inbox_name, uidvalidity, *folder, target, items, &prior).await?);
    }
    // Recording completion after the server operations makes a retried pass idempotent.
    let mut tx = held.begin(app).await?;
    sqlx::query("UPDATE message SET rules_applied=true WHERE id = ANY($1)").bind(&done).execute(&mut *tx).await.map_err(database)?;
    let waiting: Vec<Uuid> = blocked.iter().map(|r| r.0).filter(|id| !done.contains(id)).collect();
    sqlx::query("UPDATE message SET junk_tried_at=clock_timestamp() WHERE id = ANY($1)").bind(&waiting).execute(&mut *tx).await.map_err(database)?;
    sqlx::query("DELETE FROM message WHERE id = ANY($1)").bind(&moved).execute(&mut *tx).await.map_err(database)?;
    tx.commit().await.map_err(database)
}

/// The account's Junk folder, created on the server when it has none (PRD 0067 B-11).
async fn junk(app: &App, held: &crate::sync::Held, connection: &mut imap::Connection) -> Result<(Uuid, String), Failure> {
    let known: Option<(Uuid, String)> = sqlx::query_as("SELECT id, name FROM folder WHERE account_id=$1 AND role='junk' ORDER BY name LIMIT 1")
        .bind(held.account.id).fetch_optional(&app.db).await.map_err(database)?;
    if let Some(known) = known { return Ok(known) }
    held.confirm(app).await?;
    imap::create(connection, "Junk").await?;
    let mut tx = held.begin(app).await?;
    let id: Uuid = sqlx::query_scalar("INSERT INTO folder (account_id,id,name,display_name,role) VALUES ($1,$2,'Junk','Junk','junk')
        ON CONFLICT (account_id,name) DO UPDATE SET role='junk' RETURNING id")
        .bind(held.account.id).bind(Uuid::new_v4()).fetch_one(&mut *tx).await.map_err(database)?;
    tx.commit().await.map_err(database)?;
    Ok((id, "Junk".into()))
}

/// Move Inbox messages to one folder and return those that left the Inbox. Every change on the server is confirmed with the
/// synchronization's claim first. On return the Inbox of `uidvalidity` is selected again.
///
/// Mail moves these messages on its own, so it removes exactly them from the Inbox or nothing. On a server with neither
/// MOVE nor UIDPLUS that is not possible: EXPUNGE would also remove what another client marked deleted. Nothing is copied
/// there, and every message stays in the Inbox.
#[expect(clippy::too_many_arguments, reason = "one pass's state, passed down unchanged")]
async fn move_items(app: &App, held: &crate::sync::Held, connection: &mut imap::Connection, inbox_name: &str, uidvalidity: i64,
    folder: Uuid, target: &str, items: &[(Uuid, u32)], prior: &Prior) -> Result<Vec<Uuid>, Failure>
{
    if !connection.moves_exactly() {
        eprintln!("mail rules: {} messages stay in the Inbox: the server has neither MOVE nor UIDPLUS", items.len());
        return Ok(Vec::new());
    }
    // A COPY whose pass did not finish may already have reached the target. Such messages are only removed from the Inbox
    // if the target holds their Message-ID; if that can't be established they stay in the Inbox. This is decided from what
    // was recorded for the message, before this session's capabilities are looked at: the earlier session may have had no
    // MOVE where this one has it, and a MOVE now would put a second copy in the target.
    let (retried, mut fresh): (Vec<_>, Vec<_>) = items.iter().copied().partition(|i| prior[&i.0].1 == Some(folder));
    let mut copied = Vec::new();
    if !retried.is_empty() {
        // A target message counts as the copy only if it has the same Message-ID and the same content. Messages are
        // compared one at a time by digest, and only when few candidates of the right size exist.
        // The sizes of the Inbox messages, read now: a cached size may be missing.
        let sizes: std::collections::HashMap<u32, u32> = imap::fetch(connection, &retried.iter().map(|i| i.1).collect::<Vec<_>>(), "(UID RFC822.SIZE)")
            .await?.iter().filter_map(|f| Some((f.uid?, f.size?))).collect();
        imap::select(connection, target).await?;
        let mut pending = Vec::new();
        for item in retried {
            let (message_id, _) = &prior[&item.0];
            let size = sizes.get(&item.1).copied();
            let Some(message_id) = message_id.as_deref().filter(|m| searchable(m)) else { unresolved("no searchable Message-ID"); continue };
            let found: Vec<u32> = imap::uid_search(connection, &format!("HEADER Message-ID \"{message_id}\"")).await?.into_iter().collect();
            if found.is_empty() { fresh.push(item); continue }
            let sizes = if found.len() <= VERIFY_CANDIDATES { imap::fetch(connection, &found, "(UID RFC822.SIZE)").await? } else { Vec::new() };
            let Some(shortlist) = shortlist(&found, &sizes.iter().filter_map(|f| Some((f.uid?, f.size?))).collect(), size) else { unresolved("too many, too large or unsized candidates"); continue };
            let mut digests = Vec::new();
            for uid in &shortlist { digests.push(digest(connection, *uid, size.unwrap_or(0)).await?) }
            pending.push((item, digests, size));
        }
        // The Inbox UIDs are only meaningful in the validity epoch this pass read them in.
        if imap::select(connection, inbox_name).await?.uidvalidity as i64 != uidvalidity {
            return Err(Failure::Protocol)
        }
        for (item, digests, size) in pending {
            let source = match (digests.is_empty(), size) { (false, Some(size)) => digest(connection, item.1, size).await?, _ => None };
            match judge(source, &digests) {
                Earlier::Copied => copied.push(item),
                Earlier::Absent => fresh.push(item),
                Earlier::Unresolved => unresolved("a message could not be read completely"),
            }
        }
    }
    if !connection.move_supported {
        // MOVE is one command at the server. COPY is not, so the target is recorded before it is sent.
        let mut tx = held.begin(app).await?;
        sqlx::query("UPDATE message SET move_target=$2 WHERE id = ANY($1)").bind(fresh.iter().map(|i| i.0).collect::<Vec<_>>()).bind(folder)
            .execute(&mut *tx).await.map_err(database)?;
        tx.commit().await.map_err(database)?;
    }
    imap::move_to(connection, &fresh.iter().map(|i| i.1).collect::<Vec<_>>(), target, imap::Removal::Targeted, || held.confirm(app)).await?;
    // A message whose copy is confirmed only has to leave the Inbox. That takes UID EXPUNGE; a server with MOVE but
    // without UIDPLUS can't do it exactly, and the message stays pending there.
    if !removes_copied(connection.uidplus) {
        if !copied.is_empty() { eprintln!("mail rules: {} copied messages stay in the Inbox: the server has no UIDPLUS", copied.len()) }
        copied.clear();
    }
    imap::delete_confirmed(connection, &copied.iter().map(|i| i.1).collect::<Vec<_>>(), || held.confirm(app)).await?;
    Ok(fresh.iter().chain(&copied).map(|i| i.0).collect())
}

/// Whether the Inbox original of a message that is already in its target can be removed, and nothing else with it.
fn removes_copied(uidplus: bool) -> bool { uidplus }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_rules_that_can_not_be_read_are_an_answer_and_no_error() {
        let facts = entered(None);
        for stored in [json!(null), json!({}), json!([{"name": "A"}]), json!([{"id": Uuid::nil(), "name": "A", "conditions": [], "actions": {}, "later": true}])] {
            assert_eq!(decide(stored, &facts, &BTreeMap::new()), json!({"moves": "unreadable"}));
        }
        assert_eq!(decide(json!([]), &facts, &BTreeMap::new()), json!({"moves": "no"}));
    }

    #[test]
    fn a_confirmed_copy_is_only_removed_exactly() {
        assert!(removes_copied(true));
        assert!(!removes_copied(false), "without UIDPLUS the original stays pending, whether or not the server has MOVE");
    }

    #[test]
    fn retried_moves_are_judged_only_on_complete_reads() {
        let (a, b) = ([1u8; 32], [2u8; 32]);
        assert_eq!(judge(None, &[]), Earlier::Absent);
        assert_eq!(judge(Some(a), &[Some(b), Some(a)]), Earlier::Copied);
        assert_eq!(judge(Some(a), &[Some(b)]), Earlier::Unresolved, "the same size, other content: a twin or a short read");
        assert_eq!(judge(Some(a), &[Some(b), None]), Earlier::Unresolved, "a missing candidate body");
        assert_eq!(judge(None, &[Some(a)]), Earlier::Unresolved, "a missing source body");
        let sizes = std::collections::HashMap::from([(1, 10), (2, 11), (3, 10)]);
        assert_eq!(shortlist(&[1, 2, 3], &sizes, Some(10)), Some(vec![1, 3]));
        assert_eq!(shortlist(&[1, 2], &sizes, Some(12)), Some(vec![]));
        assert_eq!(shortlist(&[1, 2], &sizes, None), None, "a missing source size");
        assert_eq!(shortlist(&[1, 4], &sizes, Some(10)), None, "a missing candidate size");
        assert_eq!(shortlist(&[1, 2, 3, 4, 5, 6], &sizes, Some(10)), None, "too many candidates");
        let large = std::collections::HashMap::from([(1, VERIFY_BYTES + 1)]);
        assert_eq!(shortlist(&[1], &large, Some(VERIFY_BYTES + 1)), None, "too large");
    }

    #[test]
    fn short_reads_are_incomplete() {
        // Two messages of the same size with a common prefix can come back as the same short read.
        assert!(!complete(b"", 10) && !complete(b"Subject: a", 20), "a short read");
        assert!(complete(b"abc", 3));
        assert!(complete(b"Subject: a\r\n\r\nHello", 5), "a server that reports the body's size alone");
    }

    #[test]
    fn only_plain_message_ids_are_searched() {
        assert!(searchable("<a.b@example.test>"));
        for id in ["", "<a\"b@example.test>", "<a\\b@example.test>", "<a\r\nb@example.test>", "<ä@example.test>"] { assert!(!searchable(id), "{id:?}") }
    }

    const FOLDERS: [Uuid; 3] = [Uuid::from_u128(1), Uuid::from_u128(2), Uuid::from_u128(3)];
    fn rule(name: &str, matching: &str, conditions: &[(&str, &str, &str)], folder: Option<usize>, stop: bool) -> Rule {
        Rule { id: Uuid::nil(), name: name.into(), enabled: true, matching: matching.into(),
            conditions: conditions.iter().map(|c| Condition { field: c.0.into(), op: c.1.into(), value: c.2.into() }).collect(),
            actions: Actions { folder: folder.map(|f| FOLDERS[f]), mark_read: folder.is_none(), stop, ..Actions::default() } }
    }
    fn entered(name: Option<&str>) -> Facts {
        Facts { from_name: name.map(str::to_lowercase), from_address: Some("alice@example.test".into()), subject: None, recipients: None }
    }
    const ALICE: (&str, &str, &str) = ("from", "is", "alice@example.test");
    const BOB: (&str, &str, &str) = ("from", "is", "bob@example.test");
    const INVOICE: (&str, &str, &str) = ("subject", "contains", "invoice");
    fn yes(rule: &str) -> Moves<'_> { Moves::Yes { rules: vec![rule], folder: FOLDERS[0] } }
    fn unknown<'a>(rule: &'a str, missing: &[&'static str]) -> Moves<'a> { Moves::Unknown { rule, missing: missing.to_vec() } }

    #[test]
    fn the_required_cases_of_prd_0067() {
        let alice = entered(Some("Alice"));
        let check = |rules: &[Rule], facts: &Facts, expected: Moves| assert_eq!(moves(rules, facts, |_| true), expected);
        check(&[rule("a", "all", &[ALICE, INVOICE], Some(0), false)], &alice, unknown("a", &["subject"]));
        check(&[rule("a", "any", &[ALICE, INVOICE], Some(0), false)], &alice, yes("a"));
        check(&[rule("a", "all", &[BOB, INVOICE], Some(0), false)], &alice, Moves::No);
        check(&[rule("a", "any", &[BOB, INVOICE], Some(0), false)], &alice, unknown("a", &["subject"]));
        check(&[rule("a", "all", &[("from", "contains", "Alice Smith")], Some(0), false)], &entered(None), unknown("a", &["sender name"]));
        check(&[rule("a", "all", &[INVOICE], None, true), rule("b", "all", &[ALICE], Some(0), false)], &alice, unknown("a", &["subject"]));
        check(&[rule("a", "all", &[ALICE], Some(0), false), rule("b", "all", &[INVOICE], Some(1), false)], &alice, yes("a"));
    }

    /// B-9: the answer of the check holds the rule, the folder's path and the kinds of information missing, nothing else.
    #[test]
    fn the_answer_names_the_rule_the_folder_and_what_is_missing() {
        let folders: BTreeMap<Uuid, String> = [(FOLDERS[0], "Clients/Alice".to_owned())].into();
        let exists = |folder: Uuid| folders.contains_key(&folder);
        // As live mail stores the first author's address.
        for written in ["<alice@example.test>", "alice@example.test;", "\"alice\"@example.test"] {
            assert_eq!(super::entered(written, None).from_address.as_deref(), Some("alice@example.test"));
        }
        let facts = super::entered("Alice@Example.TEST", Some("Alice"));
        assert_eq!(answer(&moves(&[rule("a", "any", &[ALICE, INVOICE], Some(0), false)], &facts, exists), &folders),
            json!({"moves": "yes", "rules": ["a"], "folder": "Clients/Alice"}));
        assert_eq!(answer(&moves(&[rule("a", "all", &[BOB, INVOICE], Some(0), false)], &facts, exists), &folders), json!({"moves": "no"}));
        assert_eq!(answer(&moves(&[rule("a", "all", &[ALICE, INVOICE], Some(0), false)], &facts, exists), &folders),
            json!({"moves": "unknown", "rule": "a", "missing": ["subject"]}));
        // Without a name the sender's name is missing; a rule whose folder is gone moves nothing.
        assert_eq!(answer(&moves(&[rule("a", "all", &[("from", "contains", "Alice Smith")], Some(0), false)], &super::entered("alice@example.test", None), exists), &folders),
            json!({"moves": "unknown", "rule": "a", "missing": ["sender name"]}));
        assert_eq!(answer(&moves(&[rule("a", "all", &[ALICE], Some(1), false)], &facts, exists), &folders), json!({"moves": "no"}));
    }

    #[test]
    fn a_doubtful_rule_matters_only_if_it_changes_the_result() {
        let alice = entered(Some("Alice"));
        // It would only mark the message as read, move it to the same folder, or stop rules that move nothing.
        assert_eq!(moves(&[rule("a", "all", &[INVOICE], None, false), rule("b", "all", &[ALICE], Some(0), false)], &alice, |_| true), yes("b"));
        assert_eq!(moves(&[rule("a", "all", &[INVOICE], Some(0), false), rule("b", "all", &[ALICE], Some(0), false)], &alice, |_| true),
            Moves::Yes { rules: vec!["a", "b"], folder: FOLDERS[0] });
        assert_eq!(moves(&[rule("a", "all", &[INVOICE], None, true), rule("b", "all", &[BOB], Some(0), false)], &alice, |_| true), Moves::No);
        // A true rule that stops the others ends the search; one with a deleted folder moves nothing, as in live mail.
        assert_eq!(moves(&[rule("a", "all", &[ALICE], None, true), rule("b", "all", &[ALICE], Some(0), false)], &alice, |_| true), Moves::No);
        assert_eq!(moves(&[rule("a", "all", &[ALICE], Some(1), false), rule("b", "all", &[ALICE], Some(0), false)], &alice, |f| f != FOLDERS[1]), Moves::No);
        let mut disabled = rule("a", "all", &[ALICE], Some(0), false);
        disabled.enabled = false;
        assert_eq!(moves(&[disabled], &alice, |_| true), Moves::No);
        assert_eq!(moves(&[rule("a", "all", &[("to", "contains", "x"), INVOICE], Some(0), false)], &alice, |_| true), unknown("a", &["recipient", "subject"]));
    }

    /// B-15. With everything known, the check gives what live mail does. With less known, it never contradicts live mail.
    #[test]
    fn the_check_agrees_with_live_mail() {
        let mut seed = 67u64;
        let mut pick = |n: usize| { seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (seed >> 33) as usize % n };
        let (names, words) = (["alice", "bob", "carol"], ["invoice", "alice", "report"]);
        let (mut definite, mut open) = (0, 0);
        for _ in 0..20_000 {
            let rules: Vec<Rule> = (0..1 + pick(4)).map(|n| {
                let conditions: Vec<_> = (0..1 + pick(3)).map(|_| (["from", "to", "subject"][pick(3)], ["is", "contains"][pick(2)], [names, words][pick(2)][pick(3)])).collect();
                let mut rule = rule(["a", "b", "c", "d"][n], ["all", "any"][pick(2)], &conditions, [None, Some(0), Some(1), Some(2)][pick(4)], pick(3) == 0);
                rule.enabled = pick(6) > 0;
                rule
            }).collect();
            let (name, address, subject, to) = (names[pick(3)], names[pick(3)], words[pick(3)], names[pick(3)]);
            let full = Facts { from_name: Some(name.into()), from_address: Some(address.into()), subject: Some(subject.into()), recipients: Some(vec![to.into()]) };
            let exists = |f: Uuid| f != FOLDERS[2];
            let live = combine(&rules, &full).0.folder.filter(|f| exists(*f));
            // The rule that decides in live mail: the first that applies and names a folder.
            let mover = rules.iter().filter(|r| r.enabled && r.applies(&full) == Some(true)).find(|r| r.actions.folder.is_some() || r.actions.stop).map(|r| r.name.as_str());
            let names = |m: &Moves, unique: bool| if let Moves::Yes { rules, .. } = m {
                assert!(rules.contains(&mover.unwrap()) && (!unique || rules.len() == 1), "{rules:?} {mover:?}");
            };
            let answer = |m: Moves| match m { Moves::Yes { folder, .. } => Some(Some(folder)), Moves::No => Some(None), Moves::Unknown { .. } => None };
            names(&moves(&rules, &full, exists), true);
            assert_eq!(answer(moves(&rules, &full, exists)), Some(live));
            let partial = Facts { from_name: (pick(2) == 0).then(|| name.into()), from_address: Some(address.into()), subject: None, recipients: None };
            names(&moves(&rules, &partial, exists), false);
            match answer(moves(&rules, &partial, exists)) { Some(known) => { definite += 1; assert_eq!(known, live) } None => open += 1 }
        }
        assert!(definite > 1000 && open > 1000, "{definite} {open}");
    }
}
