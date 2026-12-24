//! Per-actor Mail preferences, including signatures with account defaults and reusable templates.

use std::{collections::BTreeMap, sync::Arc};
use axum::{body::Bytes, extract::State, http::{HeaderMap, header}, response::IntoResponse, Json};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;
use crate::{App, Reply, INVALID, STALE, actor, body, drafts, mime};

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Signature { id: Uuid, name: String, text: String }

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Template { id: Uuid, name: String, subject: String, html: String }

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Preferences {
    #[serde(default = "yes")] mark_read: bool,
    #[serde(default = "yes")] advance_after_action: bool,
    #[serde(default = "undo")] undo_seconds: u8,
    /// The member's own choice of new-mail notifications. None until the member has made one; the effective value also
    /// depends on the server and the organization (PRD 0067).
    #[serde(default)] notifications: Option<bool>,
    #[serde(default)] default_account: Option<Uuid>,
    #[serde(default)] signatures: Vec<Signature>,
    /// Account id to signature id. The key "*" applies to accounts without their own default.
    #[serde(default)] account_signatures: BTreeMap<String, Uuid>,
    #[serde(default)] templates: Vec<Template>,
}
fn yes() -> bool { true }
fn undo() -> u8 { 10 }

impl Default for Preferences {
    fn default() -> Self {
        Preferences { mark_read: true, advance_after_action: true, undo_seconds: 10, notifications: None, default_account: None,
            signatures: Vec::new(), account_signatures: BTreeMap::new(), templates: Vec::new() }
    }
}

fn named(name: &str) -> bool { !name.trim().is_empty() && mime::header_safe(name, 80) }

impl Preferences {
    fn validate(mut self) -> Option<Self> {
        if self.undo_seconds > 30 || self.signatures.len() > 20 || self.templates.len() > 50 || self.account_signatures.len() > 25 { return None }
        for signature in &self.signatures {
            if !named(&signature.name) || signature.text.len() > 2000 || signature.text.chars().any(|c| c.is_control() && c != '\n') { return None }
        }
        for template in &mut self.templates {
            if !named(&template.name) || !mime::header_safe(&template.subject, 900) || template.html.len() > 64 * 1024 { return None }
            template.html = drafts::clean_html(&template.html);
        }
        let ids: Vec<Uuid> = self.signatures.iter().map(|s| s.id).collect();
        if self.account_signatures.iter().any(|(key, id)| !ids.contains(id) || (key != "*" && Uuid::parse_str(key).is_err())) { return None }
        Some(self)
    }
}

/// The document as the member's client uses it: `notifications` is the effective value, which the server or the
/// organization may have set or locked. The stored document keeps the member's own choice.
async fn shown(app: &App, organization: &str, revision: i64, value: &Preferences) -> Reply {
    let effective = crate::settings::notifications_for(&app.db, organization, value.notifications).await?;
    let mut document = serde_json::to_value(value).map_err(|_| crate::UNAVAILABLE)?;
    document["notifications"] = json!(effective.and_then(|resolved| resolved.value.as_bool()).unwrap_or(false));
    Ok(([(header::ETAG, format!("\"{revision}\""))], Json(json!({"revision": revision, "value": document}))).into_response())
}

pub async fn read(State(app): State<Arc<App>>, headers: HeaderMap) -> Reply {
    let who = actor(&app, &headers).await?;
    let row: Option<(i64, sqlx::types::Json<Preferences>)> = sqlx::query_as("SELECT revision, value FROM preference WHERE organization=$1 AND actor=$2")
        .bind(&who.organization).bind(who.id).fetch_optional(&app.db).await?;
    let (revision, value) = row.map(|(r, v)| (r, v.0)).unwrap_or((0, Preferences::default()));
    shown(&app, &who.organization, revision, &value).await
}

/// Replace the preferences document. Revision 0 creates it. While the server or the organization locks notifications, the
/// member's stored choice is kept as it is: the document a client sends back holds the locked value, not that choice.
pub async fn write(State(app): State<Arc<App>>, headers: HeaderMap, bytes: Bytes) -> Reply {
    let who = actor(&app, &headers).await?;
    let revision = crate::single(&headers, "if-match").and_then(|v| v.trim_matches('"').parse::<i64>().ok()).filter(|v| *v >= 0)
        .ok_or(crate::REVISION)?;
    let mut value: Preferences = body::<Preferences>(&headers, &bytes)?.validate().ok_or(INVALID)?;
    if crate::settings::notifications_for(&app.db, &who.organization, None).await?.is_some_and(|resolved| resolved.locked) {
        value.notifications = sqlx::query_scalar("SELECT (value->>'notifications')::boolean FROM preference WHERE organization=$1 AND actor=$2")
            .bind(&who.organization).bind(who.id).fetch_optional(&app.db).await?.flatten();
    }
    let next = revision + 1;
    let updated = if revision == 0 {
        sqlx::query("INSERT INTO preference (organization,actor,revision,value) VALUES ($1,$2,1,$3) ON CONFLICT DO NOTHING")
            .bind(&who.organization).bind(who.id).bind(sqlx::types::Json(&value)).execute(&app.db).await?
    } else {
        sqlx::query("UPDATE preference SET value=$3, revision=$4 WHERE organization=$1 AND actor=$2 AND revision=$5")
            .bind(&who.organization).bind(who.id).bind(sqlx::types::Json(&value)).bind(next).bind(revision).execute(&app.db).await?
    };
    if updated.rows_affected() == 0 { return Err(STALE) }
    shown(&app, &who.organization, next, &value).await
}
