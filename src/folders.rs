//! Folder listing and server-side folder management.

use std::sync::Arc;
use axum::{body::Bytes, extract::{Query, State}, http::{HeaderMap, StatusCode}};
use serde::Deserialize;
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;
use crate::{App, Fault, Reply, INVALID, MISSING, actor, accounts, audit, body, imap, ok};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope { account: Option<Uuid> }

pub async fn list(State(app): State<Arc<App>>, headers: HeaderMap, Query(scope): Query<Scope>) -> Reply {
    let who = actor(&app, &headers).await?;
    let statement = format!("SELECT f.id, f.account_id, f.name, f.display_name, f.delimiter, f.role, f.selectable, f.total, f.unread, f.last_sync_at,
            (SELECT count(*) FROM message m WHERE m.folder_id=f.id) AS cached
        FROM folder f JOIN account a ON a.id=f.account_id
        WHERE {} AND ($3::uuid IS NULL OR a.id=$3)
        ORDER BY a.created_at, CASE f.role WHEN 'inbox' THEN 0 WHEN 'drafts' THEN 1 WHEN 'sent' THEN 2 WHEN 'archive' THEN 3
            WHEN 'junk' THEN 4 WHEN 'trash' THEN 5 ELSE 6 END, lower(f.display_name) LIMIT 5000",
        crate::access::predicate("a", "$1", "$2", "$4", crate::access::Level::Read));
    let rows = sqlx::query(&statement)
        .bind(&who.organization).bind(who.id).bind(scope.account).bind(&who.groups).fetch_all(&app.db).await?;
    let items: Vec<_> = rows.iter().map(|r| json!({
        "id": r.get::<Uuid,_>(0), "accountId": r.get::<Uuid,_>(1), "path": r.get::<String,_>(2), "name": r.get::<String,_>(3),
        "delimiter": r.get::<Option<String>,_>(4), "role": r.get::<Option<String>,_>(5), "selectable": r.get::<bool,_>(6),
        "total": r.get::<i32,_>(7), "unread": r.get::<i32,_>(8), "lastSyncAt": r.get::<Option<chrono::DateTime<chrono::Utc>>,_>(9),
        "cached": r.get::<i64,_>(10),
    })).collect();
    ok(json!({"items": items}))
}

#[derive(sqlx::FromRow)]
pub struct Folder { pub id: Uuid, pub account_id: Uuid, pub name: String, pub delimiter: Option<String>, pub role: Option<String> }

pub async fn owned(app: &App, who: &crate::Actor, id: Uuid) -> Result<Folder, Fault> { usable(app, who, id, crate::access::Level::Owner).await }

pub async fn usable(app: &App, who: &crate::Actor, id: Uuid, need: crate::access::Level) -> Result<Folder, Fault> {
    let statement = format!("SELECT f.id, f.account_id, f.name, f.delimiter, f.role FROM folder f JOIN account a ON a.id=f.account_id
        WHERE f.id=$3 AND {}", crate::access::predicate("a", "$1", "$2", "$4", need));
    sqlx::query_as(&statement).bind(&who.organization).bind(who.id).bind(id).bind(&who.groups).fetch_optional(&app.db).await?.ok_or(MISSING)
}

fn valid_name(name: &str) -> bool {
    !name.trim().is_empty() && name.chars().count() <= 100 && !name.chars().any(|c| c.is_control() || matches!(c, '/' | '\\' | '*' | '%' | '"'))
        && !name.eq_ignore_ascii_case("inbox")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Create { account: Uuid, name: String, parent: Option<Uuid> }

pub async fn create(State(app): State<Arc<App>>, headers: HeaderMap, bytes: Bytes) -> Reply {
    let who = actor(&app, &headers).await?;
    let request: Create = body(&headers, &bytes)?;
    if !valid_name(&request.name) { return Err(INVALID) }
    let account = accounts::owned(&app, &who, request.account).await?;
    let delimiter: Option<String> = sqlx::query_scalar("SELECT delimiter FROM folder WHERE account_id=$1 AND role='inbox'")
        .bind(account.id).fetch_optional(&app.db).await?.flatten();
    let leaf = imap::encode_utf7(request.name.trim());
    let path = match request.parent {
        Some(parent) => {
            let parent = owned(&app, &who, parent).await?;
            if parent.account_id != account.id { return Err(INVALID) }
            format!("{}{}{}", parent.name, parent.delimiter.as_deref().unwrap_or("/"), leaf)
        }
        None => leaf,
    };
    let mut connection = accounts::connect_imap(&app, &account).await.map_err(Fault::server)?;
    let result = imap::create(&mut connection, &path).await;
    imap::logout(connection).await;
    result.map_err(|_| Fault(StatusCode::CONFLICT, "FOLDER_NOT_CREATED", "The mail server did not create this folder. It may already exist."))?;
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO folder (account_id,id,name,display_name,delimiter) VALUES ($1,$2,$3,$4,$5) ON CONFLICT (account_id,name) DO NOTHING")
        .bind(account.id).bind(id).bind(&path).bind(imap::decode_utf7(&path)).bind(&delimiter).execute(&app.db).await?;
    audit(&app.db, &who, "folder.create", Some(account.id), "success").await?;
    ok(json!({"id": id, "path": path}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target { id: Uuid }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rename { name: String }

pub async fn rename(State(app): State<Arc<App>>, headers: HeaderMap, Query(target): Query<Target>, bytes: Bytes) -> Reply {
    let who = actor(&app, &headers).await?;
    let request: Rename = body(&headers, &bytes)?;
    if !valid_name(&request.name) { return Err(INVALID) }
    let folder = owned(&app, &who, target.id).await?;
    if folder.role.is_some() { return Err(Fault(StatusCode::BAD_REQUEST, "STANDARD_FOLDER", "Standard folders cannot be renamed.")) }
    let leaf = imap::encode_utf7(request.name.trim());
    let path = match folder.delimiter.as_deref().and_then(|d| folder.name.rsplit_once(d).map(|(parent, _)| format!("{parent}{d}"))) {
        Some(parent) => format!("{parent}{leaf}"),
        None => leaf,
    };
    let account = accounts::owned(&app, &who, folder.account_id).await?;
    let mut connection = accounts::connect_imap(&app, &account).await.map_err(Fault::server)?;
    let result = imap::rename(&mut connection, &folder.name, &path).await;
    imap::logout(connection).await;
    result.map_err(|_| Fault(StatusCode::CONFLICT, "FOLDER_NOT_RENAMED", "The mail server did not rename this folder."))?;
    // Renaming moves child folders too; the next synchronization rebuilds them from the server listing.
    sqlx::query("UPDATE folder SET name=$2, display_name=$3 WHERE id=$1").bind(folder.id).bind(&path).bind(imap::decode_utf7(&path)).execute(&app.db).await?;
    sqlx::query("UPDATE account SET sync_requested=true WHERE id=$1").bind(account.id).execute(&app.db).await?;
    app.wake.notify_waiters();
    audit(&app.db, &who, "folder.rename", Some(account.id), "success").await?;
    ok(json!({"id": folder.id, "path": path}))
}

pub async fn remove(State(app): State<Arc<App>>, headers: HeaderMap, Query(target): Query<Target>) -> Reply {
    let who = actor(&app, &headers).await?;
    let folder = owned(&app, &who, target.id).await?;
    if folder.role.is_some() { return Err(Fault(StatusCode::BAD_REQUEST, "STANDARD_FOLDER", "Standard folders cannot be deleted.")) }
    let account = accounts::owned(&app, &who, folder.account_id).await?;
    let mut connection = accounts::connect_imap(&app, &account).await.map_err(Fault::server)?;
    let result = imap::delete(&mut connection, &folder.name).await;
    imap::logout(connection).await;
    result.map_err(|_| Fault(StatusCode::CONFLICT, "FOLDER_NOT_DELETED", "The mail server did not delete this folder. Remove its subfolders first."))?;
    sqlx::query("DELETE FROM folder WHERE id=$1").bind(folder.id).execute(&app.db).await?;
    audit(&app.db, &who, "folder.delete", Some(account.id), "success").await?;
    ok(json!({"deleted": true}))
}

/// Return the account's folder for a standard role, creating it on the server when it does not exist.
pub async fn ensure_role(app: &App, account: &crate::accounts::Account, role: &str) -> Result<String, Fault> {
    if let Some(name) = sqlx::query_scalar::<_, String>("SELECT name FROM folder WHERE account_id=$1 AND role=$2 LIMIT 1")
        .bind(account.id).bind(role).fetch_optional(&app.db).await? {
        return Ok(name);
    }
    let name = match role { "archive" => "Archive", "trash" => "Trash", "junk" => "Junk", "sent" => "Sent", "drafts" => "Drafts", _ => return Err(INVALID) };
    let mut connection = accounts::connect_imap(app, account).await.map_err(Fault::server)?;
    // An existing folder of that name (created elsewhere) is adopted; otherwise create it.
    let folders = imap::folders(&mut connection).await.unwrap_or_default();
    // Of a mailbox of the organization only the Inbox may be cached, so the server is the first to name the folder.
    let named = folders.iter().find(|f| account.organizational() && f.selectable && f.role == Some(role)).map(|f| f.name.clone());
    let result = if named.is_some() || folders.iter().any(|f| f.name == name) { Ok(()) } else { imap::create(&mut connection, name).await };
    let name = named.as_deref().unwrap_or(name);
    imap::logout(connection).await;
    result.map_err(|_| Fault(StatusCode::CONFLICT, "FOLDER_NOT_CREATED", "The mail server did not create the standard folder."))?;
    sqlx::query("INSERT INTO folder (account_id,id,name,display_name,role) VALUES ($1,$2,$3,$3,$4)
        ON CONFLICT (account_id,name) DO UPDATE SET role=excluded.role")
        .bind(account.id).bind(Uuid::new_v4()).bind(name).bind(role).execute(&app.db).await?;
    Ok(name.to_owned())
}
