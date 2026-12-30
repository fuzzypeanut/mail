//! The mailbox of the organization that new mail for an application arrives in. An administrator connects it. It belongs to no
//! member, nobody's request can use its credential, and it is synchronized only while its route may work.

use std::sync::Arc;
use axum::{Json, body::Bytes, extract::{Query, State}, http::{HeaderMap, StatusCode}, response::{IntoResponse, Response}};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::PgConnection;
use uuid::Uuid;
use crate::{App, CONFLICT, Fault, INVALID, MISSING, Reply, STALE, UNAVAILABLE, accounts::{self, Account, COLUMNS, Checked, Settings}, audit, body, if_match, ok};
use super::{NOBODY, administrator, conflict};

/// Mailboxes of one organization.
const MOST: i64 = 50;

fn shown(account: &Account) -> Value {
    json!({"id": account.id, "revision": account.revision, "displayName": account.display_name, "email": account.email, "provider": account.provider,
        "imap": account.imap(), "smtp": account.smtp(), "username": account.username, "sentCopy": account.sent_copy, "status": account.status,
        "statusCode": account.status_code, "lastSyncAt": account.last_sync_at, "retentionDays": account.retention_days,
        "applications": account.applications})
}

async fn find(db: impl sqlx::PgExecutor<'_>, organization: &str, id: Uuid) -> Result<Account, Fault> {
    sqlx::query_as(&format!("SELECT {COLUMNS} FROM account WHERE organization=$1 AND id=$2 AND owner='organization'"))
        .bind(organization).bind(id).fetch_optional(db).await?.ok_or(MISSING)
}

pub async fn list(State(app): State<Arc<App>>, headers: HeaderMap) -> Reply {
    let who = administrator(&app, &headers).await?;
    let mailboxes: Vec<Account> = sqlx::query_as(&format!("SELECT {COLUMNS} FROM account WHERE organization=$1 AND owner='organization' ORDER BY email, id"))
        .bind(&who.organization).fetch_all(&app.db).await?;
    ok(json!({"items": mailboxes.iter().map(shown).collect::<Vec<_>>()}))
}

/// The approved mail servers, for an administrator who may not use Mail.
pub async fn providers(State(app): State<Arc<App>>, headers: HeaderMap) -> Reply {
    administrator(&app, &headers).await?;
    accounts::presets(&app)
}

pub async fn test(State(app): State<Arc<App>>, headers: HeaderMap, bytes: Bytes) -> Reply {
    administrator(&app, &headers).await?;
    let settings: Settings = body(&headers, &bytes)?;
    let checked = accounts::check(&app, &settings)?;
    let (passed, steps) = accounts::probe(&app, &checked, settings.password.as_deref().ok_or(INVALID)?).await;
    ok(json!({"passed": passed, "steps": steps}))
}

fn refused(steps: &[accounts::Probe]) -> Response {
    (StatusCode::UNPROCESSABLE_ENTITY, Json(json!({"code":"CONNECTION_TEST_FAILED","message":"The mail server connection test failed.","steps":steps}))).into_response()
}

pub async fn create(State(app): State<Arc<App>>, headers: HeaderMap, bytes: Bytes) -> Reply {
    let who = administrator(&app, &headers).await?;
    let settings: Settings = body(&headers, &bytes)?;
    let checked = accounts::check(&app, &settings)?;
    let password = settings.password.as_deref().ok_or(INVALID)?;
    let (passed, steps) = accounts::probe(&app, &checked, password).await;
    if !passed {
        audit(&app.db, &who, "routing.mailbox.create", None, "connection-failed").await?;
        return Ok(refused(&steps));
    }
    let id = Uuid::new_v4();
    let sealed = app.sealer.seal(password, &who.organization, NOBODY, id).map_err(|_| UNAVAILABLE)?;
    let mut tx = app.db.begin().await?;
    super::state::alone(&mut tx, &who.organization).await?;
    let existing: i64 = sqlx::query_scalar("SELECT count(*) FROM account WHERE organization=$1 AND owner='organization'").bind(&who.organization).fetch_one(&mut *tx).await?;
    if existing >= MOST { return Err(CONFLICT) }
    if let Some(refused) = crate::settings::retention_held(&mut tx, &who.organization, checked.retention_days).await? { return Ok(refused) }
    let inserted = sqlx::query("INSERT INTO account (organization,actor,owner,id,display_name,email,provider,imap_host,imap_port,imap_security,
        smtp_host,smtp_port,smtp_security,username,sealed_credential,sent_copy,status,retention_days) VALUES ($1,$2,'organization',$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,'connected',$16)
        ON CONFLICT (organization,actor,email) DO NOTHING")
        .bind(&who.organization).bind(NOBODY).bind(id).bind(&checked.display_name).bind(&checked.email).bind(&checked.provider)
        .bind(&checked.imap.host).bind(checked.imap.port as i32).bind(checked.imap.security.as_str())
        .bind(&checked.smtp.host).bind(checked.smtp.port as i32).bind(checked.smtp.security.as_str())
        .bind(&checked.username).bind(sealed).bind(&checked.sent_copy).bind(checked.retention_days).execute(&mut *tx).await?;
    if inserted.rows_affected() == 0 { return Err(conflict("ACCOUNT_EXISTS", "This email address is already connected.")) }
    audit(&mut *tx, &who, "routing.mailbox.create", Some(id), "success").await?;
    let account = find(&mut *tx, &who.organization, id).await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(shown(&account))).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target { pub id: Uuid }

/// Whether the settings name another mailbox than before: other servers or another user.
fn elsewhere(account: &Account, checked: &Checked) -> bool {
    checked.provider != account.provider || checked.imap != account.imap() || checked.smtp != account.smtp() || checked.username != account.username
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Opening { open: bool }

/// Open the mailbox to applications as a sender address, or close it. Each application still needs a grant of the platform.
/// When it is closed, messages of applications that wait are not sent and fail.
pub async fn applications(State(app): State<Arc<App>>, headers: HeaderMap, Query(target): Query<Target>, bytes: Bytes) -> Reply {
    let who = administrator(&app, &headers).await?;
    let (revision, opening): (i64, Opening) = (if_match(&headers)?, body(&headers, &bytes)?);
    let mut tx = app.db.begin().await?;
    let account = find(&mut *tx, &who.organization, target.id).await?;
    let changed = sqlx::query("UPDATE account SET applications=$4, revision=revision+1 WHERE organization=$1 AND id=$2 AND revision=$3").bind(&who.organization).bind(account.id).bind(revision)
        .bind(opening.open).execute(&mut *tx).await?.rows_affected();
    if changed == 0 { return Err(STALE) }
    audit(&mut *tx, &who, if opening.open { "routing.mailbox.open" } else { "routing.mailbox.close" }, Some(account.id), "success").await?;
    let account = find(&mut *tx, &who.organization, account.id).await?;
    tx.commit().await?;
    app.wake.notify_waiters();
    ok(shown(&account))
}

/// Whether that can be another Inbox. The server for sending has none, and the name of the provider or the way to encrypt changes none.
pub fn other_inbox(account: &Account, checked: &Checked) -> bool {
    let before = account.imap();
    (&checked.imap.host, checked.imap.port, &checked.username) != (&before.host, before.port, &account.username)
}

pub async fn update(State(app): State<Arc<App>>, headers: HeaderMap, Query(target): Query<Target>, bytes: Bytes) -> Reply {
    let who = administrator(&app, &headers).await?;
    let revision = if_match(&headers)?;
    let settings: Settings = body(&headers, &bytes)?;
    let checked = accounts::check(&app, &settings)?;
    let current = find(&app.db, &who.organization, target.id).await?;
    if current.revision != revision { return Err(STALE) }
    if checked.email != current.email { return Err(INVALID) }
    let sealed = match settings.password.as_deref() {
        Some(password) => {
            let (passed, steps) = accounts::probe(&app, &checked, password).await;
            if !passed {
                audit(&app.db, &who, "routing.mailbox.update", Some(current.id), "connection-failed").await?;
                return Ok(refused(&steps));
            }
            Some(app.sealer.seal(password, &who.organization, NOBODY, current.id).map_err(|_| UNAVAILABLE)?)
        }
        // The stored password is never sent to a new server.
        None if elsewhere(&current, &checked) => return Err(Fault(StatusCode::BAD_REQUEST, "PASSWORD_REQUIRED", "Enter the password to change mail servers.")),
        None => None,
    };
    let mut tx = crate::pool::patient(&app.db).await?;
    let refused = crate::settings::retention_held(&mut tx, &who.organization, checked.retention_days).await?;
    // The mailbox first and then its route, as the intake locks them.
    let locked: Account = sqlx::query_as(&format!("SELECT {COLUMNS} FROM account WHERE organization=$1 AND id=$2 AND owner='organization' AND revision=$3 FOR UPDATE"))
        .bind(&who.organization).bind(current.id).bind(revision).fetch_optional(&mut *tx).await?.ok_or(STALE)?;
    if let Some(refused) = refused.filter(|_| locked.retention_days != checked.retention_days) { return Ok(refused) }
    if other_inbox(&locked, &checked) { moved(&mut tx, &locked).await?; }
    sqlx::query("UPDATE account SET display_name=$3, provider=$4, imap_host=$5, imap_port=$6, imap_security=$7, smtp_host=$8, smtp_port=$9, smtp_security=$10,
        username=$11, sealed_credential=coalesce($12,sealed_credential), sent_copy=$13, retention_days=$14, revision=revision+1, sync_requested=true,
        status=CASE WHEN $12 IS NULL THEN status ELSE 'connected' END, status_code=CASE WHEN $12 IS NULL THEN status_code END WHERE organization=$1 AND id=$2")
        .bind(&who.organization).bind(current.id).bind(&checked.display_name).bind(&checked.provider)
        .bind(&checked.imap.host).bind(checked.imap.port as i32).bind(checked.imap.security.as_str())
        .bind(&checked.smtp.host).bind(checked.smtp.port as i32).bind(checked.smtp.security.as_str())
        .bind(&checked.username).bind(sealed).bind(&checked.sent_copy).bind(checked.retention_days).execute(&mut *tx).await?;
    audit(&mut *tx, &who, "routing.mailbox.update", Some(current.id), "success").await?;
    let account = find(&mut *tx, &who.organization, current.id).await?;
    tx.commit().await?;
    app.wake.notify_waiters();
    ok(shown(&account))
}

/// Another server for reading or another user may be another mailbox, whose numbers mean nothing for what was taken before. So its route
/// begins anew when an administrator activates it again, and what is known of the old place is forgotten. Mail that waited in
/// the Inbox is then not taken any more, which mail.openapi.json and the page say.
async fn moved(tx: &mut PgConnection, account: &Account) -> Result<(), Fault> {
    let route: Option<(Uuid, String)> = sqlx::query_as("SELECT id, state FROM mail_route WHERE organization=$1 AND account_id=$2 FOR UPDATE")
        .bind(&account.organization).bind(account.id).fetch_optional(&mut *tx).await?;
    if route.as_ref().is_some_and(|(_, state)| state == "active") {
        return Err(conflict("ROUTE_ACTIVE", "Pause the route of this mailbox before you change its mail servers."));
    }
    if let Some((route, _)) = route {
        sqlx::query("UPDATE mail_route SET state='draft', grant_id=NULL, blocked_code=NULL, blocked_since=NULL, from_uidvalidity=NULL, from_uid=NULL, from_at=NULL, waited_uid=NULL, checked_at=NULL,
            intake_code=NULL, revision=revision+1, updated_at=clock_timestamp() WHERE organization=$1 AND id=$2").bind(&account.organization).bind(route).execute(&mut *tx).await?;
    }
    sqlx::query("UPDATE routed_message SET account_id=NULL, folder=NULL, uidvalidity=NULL, uid=NULL WHERE organization=$1 AND account_id=$2")
        .bind(&account.organization).bind(account.id).execute(&mut *tx).await?;
    // A synchronization that still runs loses its claim, and stores nothing more.
    sqlx::query("UPDATE account SET sync_claim=NULL, sync_lease_until=NULL, sync_resume=NULL WHERE id=$1").bind(account.id).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM folder WHERE account_id=$1").bind(account.id).execute(tx).await?;
    Ok(())
}

/// Disconnect the mailbox. Nothing changes on its server. Its route is removed first, which decides about waiting mail.
pub async fn remove(State(app): State<Arc<App>>, headers: HeaderMap, Query(target): Query<Target>) -> Reply {
    let who = administrator(&app, &headers).await?;
    let revision = if_match(&headers)?;
    let mut tx = crate::pool::patient(&app.db).await?;
    let account: Account = sqlx::query_as(&format!("SELECT {COLUMNS} FROM account WHERE organization=$1 AND id=$2 AND owner='organization' FOR UPDATE"))
        .bind(&who.organization).bind(target.id).fetch_optional(&mut *tx).await?.ok_or(MISSING)?;
    if account.revision != revision { return Err(STALE) }
    let routed: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM mail_route WHERE organization=$1 AND account_id=$2)").bind(&who.organization).bind(account.id).fetch_one(&mut *tx).await?;
    if routed { return Err(conflict("ROUTE_EXISTS", "Remove the route of this mailbox first.")) }
    let waiting: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM submission WHERE account_id=$1 AND status IN ('queued','scheduled','sending'))").bind(account.id).fetch_one(&mut *tx).await?;
    if waiting { return Err(conflict("MESSAGES_WAITING", "Messages of applications wait to be sent from this mailbox. Close it to applications first.")) }
    sqlx::query("DELETE FROM account WHERE id=$1").bind(account.id).execute(&mut *tx).await?;
    audit(&mut *tx, &who, "routing.mailbox.remove", Some(account.id), "success").await?;
    tx.commit().await?;
    ok(json!({"deleted": true}))
}
