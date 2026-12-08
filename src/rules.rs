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
    fn matches(&self, message: &Candidate) -> bool {
        let test = |c: &Condition| {
            let value = c.value.trim().to_lowercase();
            let fields: Vec<String> = match c.field.as_str() {
                "from" => vec![message.from_name.to_lowercase(), message.from_address.to_lowercase()],
                "subject" => vec![message.subject.to_lowercase()],
                _ => message.recipients.clone(),
            };
            fields.iter().any(|f| if c.op == "is" { *f == value } else { f.contains(&value) })
        };
        if self.matching == "any" { self.conditions.iter().any(test) } else { self.conditions.iter().all(test) }
    }
}

pub struct Candidate { pub id: Uuid, pub uid: u32, pub from_name: String, pub from_address: String, pub subject: String, pub recipients: Vec<String> }

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target { account: Uuid }

pub async fn read(State(app): State<Arc<App>>, headers: HeaderMap, Query(target): Query<Target>) -> Reply {
    let who = actor(&app, &headers).await?;
    let account = accounts::owned(&app, &who, target.account).await?;
    let row: Option<(i64, sqlx::types::Json<Vec<Rule>>)> = sqlx::query_as("SELECT revision, rules FROM rule_set WHERE account_id=$1")
        .bind(account.id).fetch_optional(&app.db).await?;
    let (revision, rules) = row.map(|(r, j)| (r, j.0)).unwrap_or((0, Vec::new()));
    Ok(([(header::ETAG, format!("\"{revision}\""))], Json(json!({"revision": revision, "rules": rules}))).into_response())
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

fn database(error: sqlx::Error) -> Failure { eprintln!("mail rules database error: {error}"); Failure::Protocol }

/// Apply rules to pending Inbox messages. The Inbox must be selected on `connection`.
pub async fn apply(app: &App, account: Uuid, inbox: Uuid, connection: &mut imap::Connection) -> Result<(), Failure> {
    let rules: Vec<Rule> = sqlx::query_scalar::<_, sqlx::types::Json<Vec<Rule>>>("SELECT rules FROM rule_set WHERE account_id=$1")
        .bind(account).fetch_optional(&app.db).await.map_err(database)?.map(|j| j.0).unwrap_or_default()
        .into_iter().filter(|r| r.enabled).collect();
    let rows: Vec<(Uuid, i64, String, String, String, Value)> = sqlx::query_as("SELECT id, uid, from_name, from_address, subject, recipients
        FROM message WHERE folder_id=$1 AND NOT rules_applied ORDER BY uid LIMIT 500").bind(inbox).fetch_all(&app.db).await.map_err(database)?;
    if rows.is_empty() { return Ok(()) }
    let ids: Vec<Uuid> = rows.iter().map(|r| r.0).collect();
    if rules.is_empty() {
        sqlx::query("UPDATE message SET rules_applied=true WHERE id = ANY($1)").bind(&ids).execute(&app.db).await.map_err(database)?;
        return Ok(());
    }
    let folders: BTreeMap<Uuid, String> = sqlx::query_as::<_, (Uuid, String)>("SELECT id, name FROM folder WHERE account_id=$1")
        .bind(account).fetch_all(&app.db).await.map_err(database)?.into_iter().collect();
    let mut stores: BTreeMap<String, Vec<(Uuid, u32)>> = BTreeMap::new();
    let mut moves: BTreeMap<String, Vec<(Uuid, u32)>> = BTreeMap::new();
    for (id, uid, from_name, from_address, subject, recipients) in rows {
        let addresses = ["to", "cc"].iter().flat_map(|k| recipients[*k].as_array().cloned().unwrap_or_default())
            .flat_map(|m| [m["address"].as_str().unwrap_or("").to_lowercase(), m["name"].as_str().unwrap_or("").to_lowercase()]).collect();
        let candidate = Candidate { id, uid: uid as u32, from_name, from_address, subject, recipients: addresses };
        let mut action = Actions::default();
        let mut labels = Vec::new();
        for rule in rules.iter().filter(|r| r.matches(&candidate)) {
            action.mark_read |= rule.actions.mark_read;
            action.star |= rule.actions.star;
            if let Some(label) = &rule.actions.label { labels.push(label.clone()) }
            if action.folder.is_none() { action.folder = rule.actions.folder }
            if rule.actions.stop { break }
        }
        let item = (candidate.id, candidate.uid);
        if action.mark_read { stores.entry("+FLAGS.SILENT (\\Seen)".into()).or_default().push(item) }
        if action.star { stores.entry("+FLAGS.SILENT (\\Flagged)".into()).or_default().push(item) }
        for label in labels { stores.entry(format!("+FLAGS.SILENT ({label})")).or_default().push(item) }
        if let Some(name) = action.folder.and_then(|f| folders.get(&f)) { moves.entry(name.clone()).or_default().push(item) }
    }
    for (change, items) in &stores {
        imap::store(connection, &items.iter().map(|i| i.1).collect::<Vec<_>>(), change).await?;
    }
    let mut moved = Vec::new();
    for (target, items) in &moves {
        imap::move_to(connection, &items.iter().map(|i| i.1).collect::<Vec<_>>(), target).await?;
        moved.extend(items.iter().map(|i| i.0));
    }
    // Recording completion after the server operations makes a retried pass idempotent.
    sqlx::query("UPDATE message SET rules_applied=true WHERE id = ANY($1)").bind(&ids).execute(&app.db).await.map_err(database)?;
    sqlx::query("DELETE FROM message WHERE id = ANY($1)").bind(&moved).execute(&app.db).await.map_err(database)?;
    Ok(())
}
