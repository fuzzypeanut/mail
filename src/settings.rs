//! Settings v1 for Mail (the platform's contracts/settings, PRD 0066 S-3): the member's own personal settings and own
//! effective settings. They are served on the mailbox route and authorized like every other Mail request: the personal level
//! needs only the member's own access to Mail in the delegated organization. Mail stores one setting so far, the personal
//! level of blocked senders (PRD 0067). The server, organization and diagnosis routes are not served: they need the
//! platform's settings permissions, which Mail cannot verify yet.

use std::sync::Arc;
use axum::{body::Bytes, extract::State, http::{HeaderMap, StatusCode}, response::IntoResponse, Json};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use crate::{App, INVALID, Reply, actor, audit, blocking, body, ok};

/// The ID of the blocked senders. A settings declaration must give it the levels server, organization and personal, the
/// type list and the rule merge.
pub const BLOCKED_SENDERS: &str = "org.fuzzypeanut.mail.blocked-senders";
/// The most entries in one stored list (settings v1). PRD 0067 B-13 measures 1,000 personal entries.
pub const MAX_ENTRIES: usize = 10_000;
/// The longest entry before normalization: a 64-character local part, `@` and a 253-character domain, with some room.
const MAX_ENTRY: usize = 320;
const MAX_REVISION: i64 = 9_007_199_254_740_991;
/// Request IDs are scoped by route as well as by organization and member.
const PERSONAL: &str = "personal";

/// A settings conflict, in the contract's exact shape.
fn conflict(code: &'static str) -> Reply { Ok((StatusCode::CONFLICT, Json(json!({"code": code}))).into_response()) }

/// The explicitly stored values of the member's personal level.
fn snapshot(revision: i64, blocked: Option<Vec<String>>) -> Value {
    let mut values = Map::new();
    if let Some(entries) = blocked { values.insert(BLOCKED_SENDERS.into(), json!(entries)); }
    json!({"revision": revision, "values": values})
}

/// The request ID in its canonical form: lower-case hexadecimal with hyphens.
fn request_id(value: &str) -> Option<Uuid> {
    let canonical = value.len() == 36 && value.bytes().enumerate()
        .all(|(i, b)| if matches!(i, 8 | 13 | 18 | 23) { b == b'-' } else { b.is_ascii_digit() || (b'a'..=b'f').contains(&b) });
    canonical.then(|| Uuid::parse_str(value).ok()).flatten()
}

/// A personal blocked-senders value: null clears the member's list, an array of strings replaces it. Entries are
/// normalized as they are matched, and a repeated entry is kept once, where it first appears.
fn blocked_senders(value: &Value) -> Option<Option<Vec<String>>> {
    let items = match value { Value::Null => return Some(None), Value::Array(items) if items.len() <= MAX_ENTRIES => items, _ => return None };
    let mut seen = std::collections::HashSet::new();
    let mut entries = Vec::new();
    for item in items {
        let entry = item.as_str().filter(|s| s.len() <= MAX_ENTRY).and_then(blocking::entry)?;
        if seen.insert(entry.clone()) { entries.push(entry) }
    }
    Some(Some(entries))
}

pub async fn personal(State(app): State<Arc<App>>, headers: HeaderMap) -> Reply {
    let who = actor(&app, &headers).await?;
    let mut tx = app.db.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY").execute(&mut *tx).await?;
    let revision: Option<i64> = sqlx::query_scalar("SELECT revision FROM personal_setting WHERE organization=$1 AND actor=$2")
        .bind(&who.organization).bind(who.id).fetch_optional(&mut *tx).await?;
    let blocked = blocking::personal(&mut *tx, &who.organization, who.id).await?;
    tx.commit().await?;
    ok(snapshot(revision.unwrap_or(0), blocked))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Write { revision: i64, request_id: String, values: Map<String, Value>, #[serde(default)] confirmation: Option<Value> }

/// Change the member's own personal settings. Only the named settings change, atomically. An exact retry under the same
/// request ID returns the stored answer; a different payload under it is refused. A write must name the current revision.
pub async fn write_personal(State(app): State<Arc<App>>, headers: HeaderMap, bytes: Bytes) -> Reply {
    let who = actor(&app, &headers).await?;
    let input: Write = body(&headers, &bytes)?;
    let id = request_id(&input.request_id).ok_or(INVALID)?;
    // A personal write never needs a confirmation: only a higher level's conflicting limit does.
    if !(0..=MAX_REVISION).contains(&input.revision) || input.confirmation.is_some() || input.values.is_empty() { return Err(INVALID) }
    let mut blocked = None;
    for (setting, value) in &input.values {
        // Mail has no other personal setting under settings v1.
        if setting != BLOCKED_SENDERS { return Err(INVALID) }
        blocked = Some(blocked_senders(value).ok_or(INVALID)?);
    }
    let blocked = blocked.ok_or(INVALID)?;
    let digest = Sha256::digest(serde_json::to_vec(&json!({"revision": input.revision, "values": input.values})).map_err(|_| INVALID)?).to_vec();

    let mut tx = app.db.begin().await?;
    // The member's row serializes their writes: the replay record, the revision and the update are checked and made together.
    sqlx::query("INSERT INTO personal_setting (organization,actor) VALUES ($1,$2) ON CONFLICT DO NOTHING")
        .bind(&who.organization).bind(who.id).execute(&mut *tx).await?;
    let current: i64 = sqlx::query_scalar("SELECT revision FROM personal_setting WHERE organization=$1 AND actor=$2 FOR UPDATE")
        .bind(&who.organization).bind(who.id).fetch_one(&mut *tx).await?;
    let replay: Option<(Vec<u8>, sqlx::types::Json<Value>)> = sqlx::query_as("SELECT digest, response FROM setting_request
        WHERE organization=$1 AND actor=$2 AND route=$3 AND request_id=$4")
        .bind(&who.organization).bind(who.id).bind(PERSONAL).bind(id).fetch_optional(&mut *tx).await?;
    if let Some((stored, response)) = replay {
        return if stored == digest { ok(response.0) } else { conflict("REQUEST_ID_REUSED") };
    }
    // A stale write changes nothing: the transaction is dropped.
    if input.revision != current { return conflict("STALE_REVISION") }
    let next = current + 1;
    match &blocked {
        None => {
            sqlx::query("DELETE FROM personal_blocked_sender WHERE organization=$1 AND actor=$2").bind(&who.organization).bind(who.id).execute(&mut *tx).await?;
        }
        Some(entries) => {
            // Entries that stay keep when they were added.
            sqlx::query("DELETE FROM personal_blocked_sender WHERE organization=$1 AND actor=$2 AND NOT (entry = ANY($3))")
                .bind(&who.organization).bind(who.id).bind(entries).execute(&mut *tx).await?;
            sqlx::query("INSERT INTO personal_blocked_sender (organization,actor,position,entry)
                    SELECT $1, $2, u.position::int, u.entry FROM UNNEST($3::text[]) WITH ORDINALITY AS u(entry, position)
                ON CONFLICT (organization,actor,entry) DO UPDATE SET position=excluded.position")
                .bind(&who.organization).bind(who.id).bind(entries).execute(&mut *tx).await?;
        }
    }
    sqlx::query("UPDATE personal_setting SET revision=$3, blocked_senders_set=$4 WHERE organization=$1 AND actor=$2")
        .bind(&who.organization).bind(who.id).bind(next).bind(blocked.is_some()).execute(&mut *tx).await?;
    let response = snapshot(next, blocked);
    sqlx::query("INSERT INTO setting_request (organization,actor,route,request_id,digest,response) VALUES ($1,$2,$3,$4,$5,$6)")
        .bind(&who.organization).bind(who.id).bind(PERSONAL).bind(id).bind(&digest).bind(sqlx::types::Json(&response)).execute(&mut *tx).await?;
    // Content-free, like the rest of Mail's audit: neither the entries nor their number.
    audit(&mut *tx, &who, "settings.personal.update", None, "success").await?;
    tx.commit().await?;
    ok(response)
}

/// The member's own effective settings: the lists of every level that apply to the mailboxes they own, combined by the
/// SDK's merge rule, each entry with the level it comes from.
pub async fn effective(State(app): State<Arc<App>>, headers: HeaderMap) -> Reply {
    let who = actor(&app, &headers).await?;
    let levels = blocking::levels(&app.db, &who.organization, who.id).await?;
    ok(json!({"values": {BLOCKED_SENDERS: fuzzypeanut_sdk::settings::merge_lists(&levels)}}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_ids_must_be_canonical() {
        assert!(request_id("0f8fad5b-d9cb-469f-a165-70867728950e").is_some());
        for value in ["0F8FAD5B-D9CB-469F-A165-70867728950E", "0f8fad5bd9cb469fa16570867728950e", "{0f8fad5b-d9cb-469f-a165-70867728950e}", "", "x"] {
            assert!(request_id(value).is_none(), "{value}");
        }
    }

    #[test]
    fn blocked_senders_are_validated_normalized_and_deduplicated() {
        assert_eq!(blocked_senders(&Value::Null), Some(None));
        assert_eq!(blocked_senders(&json!([])), Some(Some(vec![])));
        assert_eq!(blocked_senders(&json!(["Spammer.COM.", "a@Bücher.example", "spammer.com"])),
            Some(Some(vec!["spammer.com".to_owned(), "a@xn--bcher-kva.example".into()])));
        for refused in [json!("spammer.com"), json!([1]), json!(["com"]), json!([null]), json!({"value": ["spammer.com"], "locked": true}),
                        json!(true), json!([format!("{}.example", "a".repeat(MAX_ENTRY))])] {
            assert_eq!(blocked_senders(&refused), None, "{refused}");
        }
        let most: Vec<String> = (0..MAX_ENTRIES).map(|n| format!("s{n}.example")).collect();
        assert_eq!(blocked_senders(&json!(most)).unwrap().unwrap().len(), MAX_ENTRIES);
        let more: Vec<String> = (0..=MAX_ENTRIES).map(|n| format!("s{n}.example")).collect();
        assert_eq!(blocked_senders(&json!(more)), None);
    }
}
