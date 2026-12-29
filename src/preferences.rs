//! Per-actor Mail preferences, including signatures with account defaults and reusable templates.

use std::{collections::BTreeMap, sync::Arc};
use axum::{body::Bytes, extract::State, http::{HeaderMap, header}, response::IntoResponse, Json};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;
use fuzzypeanut_sdk::settings::OverrideResult;
use crate::{App, Reply, INVALID, STALE, actor, body, drafts, mime, settings};

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Signature { id: Uuid, name: String, text: String }

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Template { id: Uuid, name: String, subject: String, html: String }

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Preferences {
    /// Absent while the member has made no choice: then Mail's clients use their own default (on, on, 10 seconds and on).
    #[serde(default, skip_serializing_if = "Option::is_none")] mark_read: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")] advance_after_action: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")] undo_seconds: Option<u8>,
    /// The shortcuts of a single key. Off is for members whose speech input or hands press keys they do not mean (WCAG 2.1.4).
    #[serde(default, skip_serializing_if = "Option::is_none")] keyboard_shortcuts: Option<bool>,
    /// The member's own choice of new-mail notifications. None, written as null, while the member has made none: then the
    /// server's or the organization's value applies (PRD 0067).
    #[serde(default)] notifications: Option<bool>,
    #[serde(default)] default_account: Option<Uuid>,
    #[serde(default)] signatures: Vec<Signature>,
    /// Account id to signature id. The key "*" applies to accounts without their own default.
    #[serde(default)] account_signatures: BTreeMap<String, Uuid>,
    #[serde(default)] templates: Vec<Template>,
}
impl Default for Preferences {
    fn default() -> Self {
        Preferences { mark_read: None, advance_after_action: None, undo_seconds: None, keyboard_shortcuts: None, notifications: None, default_account: None,
            signatures: Vec::new(), account_signatures: BTreeMap::new(), templates: Vec::new() }
    }
}

/// The longest time to undo an action, in seconds.
pub const MAX_UNDO: u8 = 30;

/// The member's choices that are also settings of the personal level (settings v1, `/settings/personal`). They are
/// stored only here, in the preferences document: both routes read and write these same values.
#[derive(Clone, Copy, Default, PartialEq, Debug)]
pub struct Own { pub mark_read: Option<bool>, pub advance_after_action: Option<bool>, pub undo_seconds: Option<u8>, pub keyboard_shortcuts: Option<bool>, pub notifications: Option<bool> }

/// The member's stored choices; none without a document.
pub async fn own(db: &mut sqlx::PgConnection, organization: &str, member: Uuid) -> Result<Own, sqlx::Error> {
    let row: Option<sqlx::types::Json<Preferences>> = sqlx::query_scalar("SELECT value FROM preference WHERE organization=$1 AND actor=$2")
        .bind(organization).bind(member).fetch_optional(db).await?;
    Ok(row.map(|value| value.0.own()).unwrap_or_default())
}

/// Store the member's choices in the preferences document, which gets its next revision (and is created at revision 1
/// if there was none): a preferences write that still names the earlier revision is stale. The caller holds the member's
/// `personal_setting` row, which every writer of the document takes first.
pub async fn set_own(db: &mut sqlx::PgConnection, organization: &str, member: Uuid, own: Own) -> Result<(), sqlx::Error> {
    let row: Option<sqlx::types::Json<Preferences>> = sqlx::query_scalar("SELECT value FROM preference WHERE organization=$1 AND actor=$2 FOR UPDATE")
        .bind(organization).bind(member).fetch_optional(&mut *db).await?;
    let mut value = row.map(|value| value.0).unwrap_or_default();
    (value.mark_read, value.advance_after_action, value.undo_seconds, value.keyboard_shortcuts, value.notifications) =
        (own.mark_read, own.advance_after_action, own.undo_seconds, own.keyboard_shortcuts, own.notifications);
    sqlx::query("INSERT INTO preference (organization,actor,revision,value) VALUES ($1,$2,1,$3)
        ON CONFLICT (organization,actor) DO UPDATE SET value=excluded.value, revision=preference.revision+1")
        .bind(organization).bind(member).bind(sqlx::types::Json(&value)).execute(db).await?;
    Ok(())
}

fn named(name: &str) -> bool { !name.trim().is_empty() && mime::header_safe(name, 80) }

impl Preferences {
    fn own(&self) -> Own {
        Own { mark_read: self.mark_read, advance_after_action: self.advance_after_action, undo_seconds: self.undo_seconds, keyboard_shortcuts: self.keyboard_shortcuts, notifications: self.notifications }
    }

    fn validate(mut self) -> Option<Self> {
        if self.undo_seconds.is_some_and(|seconds| seconds > MAX_UNDO) || self.signatures.len() > 20 || self.templates.len() > 50 || self.account_signatures.len() > 25 { return None }
        for signature in &self.signatures {
            if !named(&signature.name) || signature.text.len() > 2000 || signature.text.chars().any(|c| c.is_control() && c != '\n') { return None }
        }
        for template in &mut self.templates {
            if !named(&template.name) || !mime::header_safe(&template.subject, 900) || template.html.len() > 64 * 1024 { return None }
            template.html = drafts::clean_html(&template.html)?;
        }
        let ids: Vec<Uuid> = self.signatures.iter().map(|s| s.id).collect();
        if self.account_signatures.iter().any(|(key, id)| !ids.contains(id) || (key != "*" && Uuid::parse_str(key).is_err())) { return None }
        Some(self)
    }
}

/// The stored document and, beside it, what applies. `value.notifications` is the member's own choice: true, false, or
/// null while the member has made none. `effective.notifications` is read-only and no part of what a client sends back,
/// so saving the document never turns an inherited value into a choice of the member's (PRD 0067):
/// - `value`, `source` and `locked`: the effective value, the level it comes from (null if no level set one) and whether
///   a level above the member locked it.
/// - `default`: what applies while the member has no choice of their own.
fn shown(revision: i64, value: &Preferences, (effective, inherited): (Option<OverrideResult>, Option<OverrideResult>)) -> Reply {
    let on = |resolved: &Option<OverrideResult>| resolved.as_ref().and_then(|resolved| resolved.value.as_bool()).unwrap_or(false);
    let notifications = json!({"value": on(&effective), "source": effective.as_ref().map(|resolved| resolved.source),
        "locked": effective.as_ref().is_some_and(|resolved| resolved.locked), "default": on(&inherited)});
    #[derive(Serialize)]
    struct Shown<'a> { revision: i64, value: &'a Preferences, effective: serde_json::Value }
    Ok(([(header::ETAG, format!("\"{revision}\""))],
        Json(Shown { revision, value, effective: json!({"notifications": notifications}) })).into_response())
}

/// Two writes of the same document at once: the later one is stale, as if it had named an old revision.
fn stale(error: sqlx::Error) -> crate::Fault {
    if error.as_database_error().and_then(|database| database.code()).as_deref() == Some("40001") { STALE } else { error.into() }
}

pub async fn read(State(app): State<Arc<App>>, headers: HeaderMap) -> Reply {
    let who = actor(&app, &headers).await?;
    let size: Option<i64> = sqlx::query_scalar("SELECT octet_length(value::text)::int8 FROM preference WHERE organization=$1 AND actor=$2")
        .bind(&who.organization).bind(who.id).fetch_optional(&app.db).await?;
    let space = crate::content::answering(who.id, size.unwrap_or(0), 0, 0).await?;
    // The document and the levels above it, as they were at one moment.
    let mut tx = settings::consistent(&app.db).await?;
    let row: Option<(i64, sqlx::types::Json<Preferences>)> = sqlx::query_as("SELECT revision, value FROM preference WHERE organization=$1 AND actor=$2")
        .bind(&who.organization).bind(who.id).fetch_optional(&mut *tx).await?;
    let (revision, value) = row.map(|(r, v)| (r, v.0)).unwrap_or((0, Preferences::default()));
    let resolved = settings::notifications_in(&mut tx, &who.organization, value.notifications).await?;
    tx.commit().await?;
    crate::content::answer(space, shown(revision, &value, resolved))
}

/// Replace the preferences document. Revision 0 creates it. `notifications` is stored as it is sent: true, false, or null
/// (or left out) for no choice of the member's own. While the server or the organization locks notifications, the member's
/// stored choice is kept as it is. The lock, the stored choice, the write and the answer all belong to one view of the
/// database.
///
/// Five values of the document are also the member's personal settings (`Own`). When a write changes one of them, the
/// personal settings get their next revision too, so a settings write that still names the earlier one is stale. A write
/// that changes none of them leaves that revision alone.
pub async fn write(State(app): State<Arc<App>>, headers: HeaderMap, bytes: Bytes) -> Reply {
    let who = actor(&app, &headers).await?;
    let revision = crate::single(&headers, "if-match").and_then(|v| v.trim_matches('"').parse::<i64>().ok()).filter(|v| *v >= 0)
        .ok_or(crate::REVISION)?;
    let value = body::<Preferences>(&headers, &bytes)?;
    let mut value: Preferences = crate::html::apart(who.id, move || value.validate()).await?.ok_or(INVALID)?;
    let mut tx = app.db.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ").execute(&mut *tx).await?;
    // The member's settings row first, as a settings write takes it: the two kinds of write wait for each other here.
    sqlx::query("INSERT INTO personal_setting (organization,actor) VALUES ($1,$2) ON CONFLICT DO NOTHING")
        .bind(&who.organization).bind(who.id).execute(&mut *tx).await.map_err(stale)?;
    sqlx::query("SELECT 1 FROM personal_setting WHERE organization=$1 AND actor=$2 FOR UPDATE")
        .bind(&who.organization).bind(who.id).execute(&mut *tx).await.map_err(stale)?;
    let before = own(&mut tx, &who.organization, who.id).await?;
    // A reference is checked against what the member can use now, before it is stored: their own account, one shared with
    // the organization or one they have a grant for. Anything else is refused like a malformed document, whether it is
    // another member's account, another organization's or no account at all, so the answer says nothing about what
    // exists. The reference that is already stored may stay as it is, also when it no longer resolves: it is then
    // reported as no choice (settings::levels), and the rest of the document can still be saved.
    if let Some(account) = value.default_account {
        let kept: Option<Option<String>> = sqlx::query_scalar("SELECT value->>'defaultAccount' FROM preference WHERE organization=$1 AND actor=$2")
            .bind(&who.organization).bind(who.id).fetch_optional(&mut *tx).await?;
        if kept.flatten().as_deref() != Some(account.to_string().as_str()) && !crate::access::usable(&mut tx, &who, account).await? { return Err(INVALID) }
    }
    if settings::notifications_in(&mut tx, &who.organization, None).await?.1.is_some_and(|resolved| resolved.locked) {
        value.notifications = before.notifications;
    }
    let next = revision + 1;
    let updated = if revision == 0 {
        sqlx::query("INSERT INTO preference (organization,actor,revision,value) VALUES ($1,$2,1,$3) ON CONFLICT DO NOTHING")
            .bind(&who.organization).bind(who.id).bind(sqlx::types::Json(&value)).execute(&mut *tx).await.map_err(stale)?
    } else {
        sqlx::query("UPDATE preference SET value=$3, revision=$4 WHERE organization=$1 AND actor=$2 AND revision=$5")
            .bind(&who.organization).bind(who.id).bind(sqlx::types::Json(&value)).bind(next).bind(revision).execute(&mut *tx).await.map_err(stale)?
    };
    if updated.rows_affected() == 0 { return Err(STALE) }
    if value.own() != before {
        sqlx::query("UPDATE personal_setting SET revision=revision+1 WHERE organization=$1 AND actor=$2")
            .bind(&who.organization).bind(who.id).execute(&mut *tx).await.map_err(stale)?;
    }
    let resolved = settings::notifications_in(&mut tx, &who.organization, value.notifications).await?;
    tx.commit().await.map_err(stale)?;
    shown(next, &value, resolved)
}
