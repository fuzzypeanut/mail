//! Mail accounts: approved provider presets, connection tests, sealed credentials and settings.

use std::sync::Arc;
use axum::{body::Bytes, extract::{Query, State}, http::{HeaderMap, StatusCode}, response::IntoResponse, Json};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;
use crate::{App, Actor, Fault, Reply, INVALID, MISSING, STALE, CONFLICT, UNAVAILABLE, actor, audit, body, if_match, imap, mime, net::{Endpoint, Failure, Security}, ok, smtp};

#[derive(sqlx::FromRow, Clone)]
pub struct Account {
    pub organization: String,
    pub actor: Uuid,
    pub id: Uuid,
    pub revision: i64,
    pub display_name: String,
    pub email: String,
    pub provider: String,
    pub imap_host: String,
    pub imap_port: i32,
    pub imap_security: String,
    pub smtp_host: String,
    pub smtp_port: i32,
    pub smtp_security: String,
    pub username: String,
    pub sealed_credential: Option<Vec<u8>>,
    pub sent_copy: String,
    pub status: String,
    pub status_code: Option<String>,
    pub last_sync_at: Option<chrono::DateTime<chrono::Utc>>,
    pub keywords_supported: bool,
    pub sync_pending: bool,
    pub retention_days: Option<i32>,
    pub shared: String,
}

pub const COLUMNS: &str = "organization,actor,id,revision,display_name,email,provider,imap_host,imap_port,imap_security,smtp_host,smtp_port,
    smtp_security,username,sealed_credential,sent_copy,status,status_code,last_sync_at,keywords_supported,
    (sync_requested OR sync_continues OR coalesce(sync_lease_until > clock_timestamp(), false)) AS sync_pending, retention_days, shared";

impl Account {
    pub fn imap(&self) -> Endpoint {
        Endpoint { host: self.imap_host.clone(), port: self.imap_port as u16, security: Security::parse(&self.imap_security).unwrap_or(Security::Tls) }
    }
    pub fn smtp(&self) -> Endpoint {
        Endpoint { host: self.smtp_host.clone(), port: self.smtp_port as u16, security: Security::parse(&self.smtp_security).unwrap_or(Security::Tls) }
    }
    pub fn sender(&self) -> mime::Mailbox { mime::Mailbox { name: self.display_name.clone(), address: self.email.clone() } }
    pub fn json(&self) -> serde_json::Value { self.json_for(crate::access::Level::Owner) }
    pub fn json_for(&self, level: crate::access::Level) -> serde_json::Value {
        if level != crate::access::Level::Owner {
            // Members of a shared mailbox see what they need to use it, not the owner's settings.
            return json!({"id": self.id, "revision": self.revision, "displayName": self.display_name, "email": self.email,
                "status": self.status, "statusCode": self.status_code, "lastSyncAt": self.last_sync_at, "keywordsSupported": self.keywords_supported,
                "syncPending": self.sync_pending, "access": level.name(), "shared": true});
        }
        json!({"access": "owner", "shared": self.shared != "none",
            "id": self.id, "revision": self.revision, "displayName": self.display_name, "email": self.email, "provider": self.provider,
            "imap": self.imap(), "smtp": self.smtp(), "username": self.username, "sentCopy": self.sent_copy,
            "status": self.status, "statusCode": self.status_code, "lastSyncAt": self.last_sync_at,
            "keywordsSupported": self.keywords_supported, "syncPending": self.sync_pending, "retentionDays": self.retention_days, "hasCredential": self.sealed_credential.is_some(),
        })
    }
}

/// Load an account owned by the actor. Other actors and organizations see not-found.
pub async fn owned(app: &App, who: &Actor, id: Uuid) -> Result<Account, Fault> {
    let statement = format!("SELECT {COLUMNS} FROM account WHERE id=$1 AND organization=$2 AND actor=$3");
    sqlx::query_as(&statement).bind(id).bind(&who.organization).bind(who.id).fetch_optional(&app.db).await?.ok_or(MISSING)
}

pub async fn connect_imap(app: &App, account: &Account) -> Result<imap::Connection, Failure> {
    if account.status == "disabled" { return Err(Failure::Disabled) }
    let credential = account.sealed_credential.as_ref()
        .and_then(|sealed| app.sealer.open(sealed, &account.organization, account.actor, account.id))
        .ok_or(Failure::Authentication)?;
    imap::connect(&app.policy, imap::Login { provider: &account.provider, endpoint: account.imap(), username: &account.username, credential: &credential }).await
}

pub async fn connect_smtp(app: &App, account: &Account) -> Result<lettre::transport::smtp::client::AsyncSmtpConnection, Failure> {
    if account.status == "disabled" { return Err(Failure::Disabled) }
    let credential = account.sealed_credential.as_ref()
        .and_then(|sealed| app.sealer.open(sealed, &account.organization, account.actor, account.id))
        .ok_or(Failure::Authentication)?;
    let hello = account.email.rsplit_once('@').map(|(_, d)| d.to_owned()).unwrap_or_default();
    smtp::connect(&app.policy, &smtp::Login { provider: &account.provider, endpoint: account.smtp(), username: &account.username,
        credential: &credential, hello: &hello }).await
}

pub async fn providers(State(app): State<Arc<App>>, headers: HeaderMap) -> Reply {
    actor(&app, &headers).await?;
    let presets: Vec<_> = app.policy.providers.iter().map(|p| json!({
        "id": p.id, "name": p.name, "imap": p.imap, "smtp": p.smtp, "domains": p.domains,
    })).collect();
    ok(json!({"providers": presets, "allowCustom": app.policy.allow_public_hosts}))
}

pub async fn list(State(app): State<Arc<App>>, headers: HeaderMap) -> Reply {
    let who = actor(&app, &headers).await?;
    let statement = format!("SELECT {COLUMNS}, {} AS level, {} AS can_send,
            NOT EXISTS (SELECT FROM actor_access x WHERE x.organization=a.organization AND x.actor=a.actor AND x.denied_at IS NULL
                AND x.authorized_at > clock_timestamp() - interval '30 days') AS paused FROM account a WHERE {} ORDER BY a.actor<>$2, a.created_at, a.id",
        crate::access::level_sql("a", "$2", "$3"), crate::access::send_sql("a", "$1", "$2"),
        crate::access::predicate("a", "$1", "$2", "$3", crate::access::Level::Read));
    let rows = sqlx::query(&statement).bind(&who.organization).bind(who.id).bind(&who.groups).fetch_all(&app.db).await?;
    let mut items = Vec::new();
    for row in &rows {
        use sqlx::{FromRow, Row};
        let account = Account::from_row(row)?;
        let level = match row.get::<String, _>("level").as_str() { "owner" => crate::access::Level::Owner, "full" => crate::access::Level::Full, _ => crate::access::Level::Read };
        let mut item = account.json_for(level);
        item["send"] = json!(row.get::<bool, _>("can_send"));
        // Synchronization and sending stand still because the owner may not use Mail or has not for 30 days. Not why.
        item["paused"] = json!(row.get::<bool, _>("paused"));
        items.push(item);
    }
    // The member's own canonical account ID, which an owner can use to share a mailbox with them.
    ok(json!({"items": items, "accountId": who.id}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Settings {
    display_name: String,
    email: String,
    provider: String,
    #[serde(default)]
    imap: Option<Endpoint>,
    #[serde(default)]
    smtp: Option<Endpoint>,
    username: String,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    sent_copy: Option<String>,
    #[serde(default)]
    retention_days: Option<i32>,
}

struct Checked { display_name: String, email: String, provider: String, imap: Endpoint, smtp: Endpoint, username: String, sent_copy: String, retention_days: Option<i32> }

fn check(app: &App, settings: &Settings) -> Result<Checked, Fault> {
    let display_name = settings.display_name.trim().to_owned();
    let email = settings.email.trim().to_ascii_lowercase();
    let username = settings.username.trim().to_owned();
    if display_name.is_empty() || !mime::header_safe(&display_name, 120) || !mime::valid_address(&email)
        || username.is_empty() || !mime::header_safe(&username, 254) {
        return Err(INVALID);
    }
    if settings.password.as_ref().is_some_and(|p| p.is_empty() || p.len() > 1024 || p.chars().any(|c| c == '\r' || c == '\n' || c == '\0')) {
        return Err(INVALID);
    }
    let (imap, smtp, default_copy) = if settings.provider == "custom" {
        let (Some(imap), Some(smtp)) = (settings.imap.clone(), settings.smtp.clone()) else { return Err(INVALID) };
        (imap, smtp, "append")
    } else {
        let preset = app.policy.provider(&settings.provider).ok_or(Fault::server(Failure::Policy))?;
        (preset.imap.clone(), preset.smtp.clone(), preset.sent_copy.as_deref().unwrap_or("append"))
    };
    let sent_copy = settings.sent_copy.clone().unwrap_or_else(|| default_copy.to_owned());
    if !matches!(sent_copy.as_str(), "append" | "server") { return Err(INVALID) }
    if settings.retention_days.is_some_and(|d| !(7..=3650).contains(&d)) { return Err(INVALID) }
    app.policy.admit(&settings.provider, &imap).map_err(Fault::server)?;
    app.policy.admit(&settings.provider, &smtp).map_err(Fault::server)?;
    Ok(Checked { display_name, email, provider: settings.provider.clone(), imap, smtp, username, sent_copy, retention_days: settings.retention_days })
}

#[derive(Serialize)]
struct Probe { step: &'static str, outcome: &'static str, code: Option<&'static str> }

/// Test IMAP login and SMTP authentication with the supplied password.
async fn probe(app: &App, checked: &Checked, password: &str) -> (bool, Vec<Probe>) {
    let credential = crate::secret::Credential::from(password);
    let mut steps = Vec::new();
    let imap_ok = match imap::connect(&app.policy, imap::Login { provider: &checked.provider, endpoint: checked.imap.clone(),
        username: &checked.username, credential: &credential }).await
    {
        Ok(mut connection) => {
            let folders = imap::folders(&mut connection).await;
            imap::logout(connection).await;
            match folders {
                Ok(_) => { steps.push(Probe { step: "imap", outcome: "ok", code: None }); true }
                Err(f) => { steps.push(Probe { step: "imap", outcome: "failed", code: Some(f.code()) }); false }
            }
        }
        Err(f) => { steps.push(Probe { step: "imap", outcome: "failed", code: Some(f.code()) }); false }
    };
    let hello = checked.email.rsplit_once('@').map(|(_, d)| d.to_owned()).unwrap_or_default();
    let smtp_ok = match smtp::connect(&app.policy, &smtp::Login { provider: &checked.provider, endpoint: checked.smtp.clone(),
        username: &checked.username, credential: &credential, hello: &hello }).await
    {
        Ok(connection) => { smtp::quit(connection).await; steps.push(Probe { step: "smtp", outcome: "ok", code: None }); true }
        Err(f) => { steps.push(Probe { step: "smtp", outcome: "failed", code: Some(f.code()) }); false }
    };
    (imap_ok && smtp_ok, steps)
}

pub async fn test(State(app): State<Arc<App>>, headers: HeaderMap, bytes: Bytes) -> Reply {
    actor(&app, &headers).await?;
    let settings: Settings = body(&headers, &bytes)?;
    let checked = check(&app, &settings)?;
    let password = settings.password.as_deref().ok_or(INVALID)?;
    let (passed, steps) = probe(&app, &checked, password).await;
    ok(json!({"passed": passed, "steps": steps}))
}

pub async fn create(State(app): State<Arc<App>>, headers: HeaderMap, bytes: Bytes) -> Reply {
    let who = actor(&app, &headers).await?;
    let settings: Settings = body(&headers, &bytes)?;
    let checked = check(&app, &settings)?;
    // Before the connection test, only to save it: the check that counts is made with the write.
    if let Some(refused) = crate::settings::retention_refused_now(&app.db, &who.organization, checked.retention_days).await? { return Ok(refused) }
    let password = settings.password.as_deref().ok_or(INVALID)?;
    let existing: i64 = sqlx::query_scalar("SELECT count(*) FROM account WHERE organization=$1 AND actor=$2")
        .bind(&who.organization).bind(who.id).fetch_one(&app.db).await?;
    if existing >= 20 { return Err(CONFLICT) }
    let (passed, steps) = probe(&app, &checked, password).await;
    if !passed {
        audit(&app.db, &who, "account.create", None, "connection-failed").await?;
        return Ok((StatusCode::UNPROCESSABLE_ENTITY, Json(json!({"code":"CONNECTION_TEST_FAILED","message":"The mail server connection test failed.","steps":steps}))).into_response());
    }
    let id = Uuid::new_v4();
    let sealed = app.sealer.seal(password, &who.organization, who.id, id).map_err(|_| crate::UNAVAILABLE)?;
    // The limits are checked and the choice is stored in one transaction that holds both levels, after the connection
    // test: no transaction is open across network I/O, and a limit cannot be lowered between the check and the write.
    let mut tx = app.db.begin().await?;
    if let Some(refused) = crate::settings::retention_held(&mut tx, &who.organization, checked.retention_days).await? { return Ok(refused) }
    let inserted = sqlx::query("INSERT INTO account (organization,actor,id,display_name,email,provider,imap_host,imap_port,imap_security,
        smtp_host,smtp_port,smtp_security,username,sealed_credential,sent_copy,status,retention_days) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,'connected',$16)
        ON CONFLICT (organization,actor,email) DO NOTHING")
        .bind(&who.organization).bind(who.id).bind(id).bind(&checked.display_name).bind(&checked.email).bind(&checked.provider)
        .bind(&checked.imap.host).bind(checked.imap.port as i32).bind(checked.imap.security.as_str())
        .bind(&checked.smtp.host).bind(checked.smtp.port as i32).bind(checked.smtp.security.as_str())
        .bind(&checked.username).bind(sealed).bind(&checked.sent_copy).bind(checked.retention_days).execute(&mut *tx).await?;
    if inserted.rows_affected() == 0 {
        return Err(Fault(StatusCode::CONFLICT, "ACCOUNT_EXISTS", "This email address is already connected."));
    }
    tx.commit().await?;
    audit(&app.db, &who, "account.create", Some(id), "success").await?;
    app.wake.notify_waiters();
    let account = owned(&app, &who, id).await?;
    Ok((StatusCode::CREATED, Json(account.json())).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hosted { mailbox: Uuid }

/// Why the hosting layer did nothing, as an answer. Another organization's mailbox is not found, like one that
/// does not exist; no engine selected is the same answer for every request.
fn hosting_refused(refused: crate::hosting::Refused) -> Fault {
    use crate::{engine::Refusal, hosting::Refused};
    match refused {
        Refused::NoEngine => Fault(StatusCode::NOT_FOUND, "HOSTING_NOT_ENABLED", "This installation hosts no mail."),
        Refused::Because(refusal) | Refused::Denied(refusal) => match refusal {
            Refusal::NotFound => MISSING,
            Refusal::Invalid => INVALID,
            Refusal::Disabled => Fault(StatusCode::CONFLICT, "HOSTED_MAILBOX_DISABLED", "This mailbox is disabled."),
            Refusal::Conflict => CONFLICT,
            Refusal::Deferred => Fault(StatusCode::SERVICE_UNAVAILABLE, "HOSTING_CHANGE_WAITS", "An earlier change of mail hosting is not finished. Nothing was changed. Try again shortly."),
            _ => crate::UNAVAILABLE,
        },
    }
}

/// PRD 0093 E-11: connects Mail's own client to a hosted mailbox, for the member the mailbox belongs to. The
/// request is an administrator's: Authorization is asked for the permission to manage the organization's hosting,
/// for this request, before the body is read. The mailbox is looked up in the organization of that decision only,
/// so another organization's mailbox is not found, like one that does not exist. The answer holds no secret.
pub async fn connect_hosted(State(app): State<Arc<App>>, headers: HeaderMap, bytes: Bytes) -> Reply {
    use crate::hosting::{Admitted, Hosting, client::NotConnected};
    let who = Admitted::organization(&app, &headers).await?;
    let request: Hosted = body(&headers, &bytes)?;
    match Hosting::of(&app).account_connect(&who, request.mailbox, &app.policy).await {
        Ok(connected) => {
            app.wake.notify_waiters();
            Ok((StatusCode::CREATED, Json(json!({"account": connected.account, "member": connected.member, "revision": connected.change.revision,
                "state": connected.change.state}))).into_response())
        }
        Err(NotConnected::NotApproved) => Err(Fault::server(Failure::Policy)),
        Err(NotConnected::Refused(crate::hosting::Refused::Because(crate::engine::Refusal::Deferred))) => Err(Fault(StatusCode::SERVICE_UNAVAILABLE, "HOSTING_CHANGE_WAITS",
            "An earlier change of mail hosting is not finished, so the mailbox was not connected. It is finished when the mail engine can be reached. Try again then.")),
        Err(NotConnected::Refused(refused)) => Err(hosting_refused(refused)),
    }
}

/// PRD 0093 E-16, for an administrator, admitted like `connect_hosted`: disables a hosted mailbox. The layer commits
/// the change, stops the account of the mailbox in that commit, and asks the engine to end the access. `state` is
/// active only when the engine answered that no session is left. A disabling that waits for an older change of the same
/// mailbox changes nothing, and that wait has no bound of its own: the answer names what ends the access meanwhile.
pub async fn disable_hosted(State(app): State<Arc<App>>, headers: HeaderMap, bytes: Bytes) -> Reply {
    use crate::hosting::{Admitted, Hosting};
    let who = Admitted::organization(&app, &headers).await?;
    let request: Hosted = body(&headers, &bytes)?;
    let changed = Hosting::of(&app).mailbox_disable(&who, request.mailbox).await.map_err(|refused| match refused {
        crate::hosting::Refused::Because(crate::engine::Refusal::Deferred) => Fault(StatusCode::SERVICE_UNAVAILABLE, "HOSTING_CHANGE_WAITS",
            "An earlier change of this mailbox is not finished, so it was not disabled. Try again shortly. To end its access now, revoke its credential: that waits for no other change."),
        other => hosting_refused(other),
    })?;
    ok(json!({"mailbox": request.mailbox, "revision": changed.revision, "state": changed.state}))
}

/// Restores a disabled hosted mailbox, for an administrator. Its account synchronizes again by itself.
pub async fn restore_hosted(State(app): State<Arc<App>>, headers: HeaderMap, bytes: Bytes) -> Reply {
    use crate::hosting::{Admitted, Hosting};
    let who = Admitted::organization(&app, &headers).await?;
    let request: Hosted = body(&headers, &bytes)?;
    let changed = Hosting::of(&app).mailbox_restore(&who, request.mailbox).await.map_err(hosting_refused)?;
    app.wake.notify_waiters();
    ok(json!({"mailbox": request.mailbox, "revision": changed.revision, "state": changed.state}))
}

/// Revokes the credential of a hosted mailbox, for an administrator. Mail refuses the credential and stops the
/// account from the commit of the revocation; `confirmed` says whether the engine confirmed that sign-in is refused
/// and no session is left. Asking again asks the engine again, until it is confirmed.
pub async fn revoke_hosted(State(app): State<Arc<App>>, headers: HeaderMap, bytes: Bytes) -> Reply {
    use crate::hosting::{Admitted, Hosting};
    let who = Admitted::organization(&app, &headers).await?;
    let request: Hosted = body(&headers, &bytes)?;
    let revoked = Hosting::of(&app).access_revoke(&who, request.mailbox).await.map_err(hosting_refused)?;
    ok(json!({"mailbox": request.mailbox, "revision": revoked.revision, "confirmed": revoked.confirmed}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target { id: Uuid }

pub async fn update(State(app): State<Arc<App>>, headers: HeaderMap, Query(target): Query<Target>, bytes: Bytes) -> Reply {
    let who = actor(&app, &headers).await?;
    let revision = if_match(&headers)?;
    let settings: Settings = body(&headers, &bytes)?;
    let checked = check(&app, &settings)?;
    let current = owned(&app, &who, target.id).await?;
    if current.revision != revision { return Err(STALE) }
    if checked.email != current.email { return Err(INVALID) }
    // The account of a hosted mailbox is connected by the hosting layer: its servers are the operator's and nobody
    // types its secret. The member changes the name, the Sent copy and the retention only.
    if crate::hosting::client::hosted(&app.db, &current.organization, current.actor, current.id).await?
        && (settings.password.is_some() || checked.imap != current.imap() || checked.smtp != current.smtp() || checked.username != current.username || checked.provider != current.provider) {
        return Err(Fault(StatusCode::CONFLICT, "HOSTED_ACCOUNT", "This mailbox is hosted here. Its connection is managed by your administrator."));
    }
    // A choice stored before a lower limit was set stays stored and is clamped when it is used; only a new choice is refused.
    // Here only to save a connection test: the check that counts is made with the write.
    if checked.retention_days != current.retention_days {
        if let Some(refused) = crate::settings::retention_refused_now(&app.db, &who.organization, checked.retention_days).await? { return Ok(refused) }
    }
    let servers_changed = checked.imap != current.imap() || checked.smtp != current.smtp() || checked.username != current.username
        || checked.provider != current.provider;
    let sealed = match settings.password.as_deref() {
        Some(password) => {
            let (passed, steps) = probe(&app, &checked, password).await;
            if !passed {
                audit(&app.db, &who, "account.update", Some(current.id), "connection-failed").await?;
                return Ok((StatusCode::UNPROCESSABLE_ENTITY, Json(json!({"code":"CONNECTION_TEST_FAILED","message":"The mail server connection test failed.","steps":steps}))).into_response());
            }
            Some(app.sealer.seal(password, &who.organization, who.id, current.id).map_err(|_| crate::UNAVAILABLE)?)
        }
        // Changing servers requires re-entering the password so it is never sent to a new destination silently.
        None if servers_changed => return Err(Fault(StatusCode::BAD_REQUEST, "PASSWORD_REQUIRED", "Enter the password to change mail servers.")),
        None => None,
    };
    // The limits are checked and the choice is stored in one transaction, after the connection test. It holds both
    // levels first, as the level writes take them, and then this account's row at the revision the request names. The
    // choice that is stored in that row is the one a new choice is compared with, not what was read before the test.
    let mut tx = app.db.begin().await?;
    let refused = crate::settings::retention_held(&mut tx, &who.organization, checked.retention_days).await?;
    let stored: Option<Option<i32>> = sqlx::query_scalar("SELECT retention_days FROM account WHERE id=$1 AND organization=$2 AND actor=$3 AND revision=$4 FOR UPDATE")
        .bind(current.id).bind(&who.organization).bind(who.id).bind(revision).fetch_optional(&mut *tx).await?;
    let Some(stored) = stored else { return Err(STALE) };
    if let Some(refused) = refused.filter(|_| stored != checked.retention_days) { return Ok(refused) }
    let updated = sqlx::query("UPDATE account SET display_name=$4, provider=$5, imap_host=$6, imap_port=$7, imap_security=$8, smtp_host=$9,
        smtp_port=$10, smtp_security=$11, username=$12, sealed_credential=coalesce($13,sealed_credential), sent_copy=$14, retention_days=$16, revision=revision+1,
        status=CASE WHEN $13 IS NULL THEN status ELSE 'connected' END, status_code=CASE WHEN $13 IS NULL THEN status_code ELSE NULL END,
        sync_requested=true WHERE id=$1 AND organization=$2 AND actor=$3 AND revision=$15")
        .bind(current.id).bind(&who.organization).bind(who.id).bind(&checked.display_name).bind(&checked.provider)
        .bind(&checked.imap.host).bind(checked.imap.port as i32).bind(checked.imap.security.as_str())
        .bind(&checked.smtp.host).bind(checked.smtp.port as i32).bind(checked.smtp.security.as_str()).bind(&checked.username)
        .bind(sealed).bind(&checked.sent_copy).bind(revision).bind(checked.retention_days).execute(&mut *tx).await?;
    if updated.rows_affected() == 0 { return Err(STALE) }
    tx.commit().await?;
    if settings.password.is_some() { crate::send::restart_reconciliation(&app.db, current.id).await?; }
    audit(&app.db, &who, "account.update", Some(current.id), "success").await?;
    app.wake.notify_waiters();
    ok(owned(&app, &who, current.id).await?.json())
}

pub async fn remove(State(app): State<Arc<App>>, headers: HeaderMap, Query(target): Query<Target>) -> Reply {
    let who = actor(&app, &headers).await?;
    let revision = if_match(&headers)?;
    // With a large mailbox this takes longer than somebody may wait. It goes on when the request is given up.
    let (removing, remover) = (app.clone(), who.clone());
    let removed = tokio::spawn(async move {
        // Its messages first, in parts that stay done, so that a very large mailbox can be removed at all. If the account is
        // changed meanwhile this ends, and the next synchronization brings back what is missing.
        let messages: Vec<Uuid> = sqlx::query_scalar("SELECT m.id FROM message m JOIN account a ON a.id=m.account_id WHERE a.id=$1 AND a.organization=$2 AND a.actor=$3 AND a.revision=$4")
            .bind(target.id).bind(&remover.organization).bind(remover.id).bind(revision).fetch_all(&removing.db).await?;
        for some in messages.chunks(crate::storage::REMOVED_TOGETHER) {
            sqlx::query("DELETE FROM message WHERE id = ANY($1) AND EXISTS (SELECT FROM account WHERE id=$2 AND revision=$3)").bind(some).bind(target.id).bind(revision).execute(&removing.db).await?;
        }
        let mut tx = crate::pool::patient(&removing.db).await?;
        let deleted = sqlx::query("DELETE FROM account WHERE id=$1 AND organization=$2 AND actor=$3 AND revision=$4")
            .bind(target.id).bind(&remover.organization).bind(remover.id).bind(revision).execute(&mut *tx).await?.rows_affected() == 1;
        if deleted {
            audit(&mut *tx, &remover, "account.remove", Some(target.id), "success").await?;
            tx.commit().await?;
        }
        Ok::<bool, Fault>(deleted)
    }).await.map_err(|_| UNAVAILABLE)??;
    if !removed {
        owned(&app, &who, target.id).await?;
        return Err(STALE);
    }
    ok(json!({"deleted": true}))
}

pub async fn sync_now(State(app): State<Arc<App>>, headers: HeaderMap, Query(target): Query<Target>) -> Reply {
    let who = actor(&app, &headers).await?;
    let account = crate::access::account(&app, &who, target.id, crate::access::Level::Read).await?;
    sqlx::query("UPDATE account SET sync_requested=true WHERE id=$1").bind(account.id).execute(&app.db).await?;
    app.wake.notify_waiters();
    ok(json!({"requested": true}))
}

// ---- Sharing ----

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountTarget { account: Uuid, #[serde(default)] actor: Option<Uuid>, #[serde(default)] group: Option<String> }

pub(crate) async fn recipient_search(
    State(app): State<Arc<App>>, headers: HeaderMap, Query(target): Query<AccountTarget>, bytes: Bytes,
) -> Reply {
    let who = actor(&app, &headers).await?;
    let search: crate::sharing_directory::Search = body(&headers, &bytes)?;
    let account = owned(&app, &who, target.account).await?;
    ok(crate::sharing_directory::directory(&app,&who,&headers,account.id,
        json!({"kind":"search","query":search.query,"cursor":search.cursor})).await?)
}

pub async fn sharing(State(app): State<Arc<App>>, headers: HeaderMap, Query(target): Query<AccountTarget>) -> Reply {
    let who = actor(&app, &headers).await?;
    let account = owned(&app, &who, target.account).await?;
    let grants: Vec<(Uuid, String, String, chrono::DateTime<chrono::Utc>)> = sqlx::query_as(
        "SELECT actor, access, label, created_at FROM account_grant WHERE account_id=$1 ORDER BY created_at")
        .bind(account.id).fetch_all(&app.db).await?;
    let pending: i64 = sqlx::query_scalar("SELECT count(*) FROM account_invitation WHERE account_id=$1 AND expires_at > clock_timestamp()")
        .bind(account.id).fetch_one(&app.db).await?;
    let groups: Vec<(String, String, chrono::DateTime<chrono::Utc>)> = sqlx::query_as(
        "SELECT group_id, access, created_at FROM account_group_grant WHERE account_id=$1 ORDER BY created_at")
        .bind(account.id).fetch_all(&app.db).await?;
    let mut grants: Vec<_> = grants.iter().map(|g| json!({"actor":g.0,"access":g.1,"label":g.2,"createdAt":g.3})).collect();
    let mut groups: Vec<_> = groups.iter().map(|g| json!({"groupId":g.0,"access":g.1,"createdAt":g.2})).collect();
    crate::sharing_directory::labels(&app,&who,&headers,account.id,&mut grants).await;
    crate::sharing_directory::labels(&app,&who,&headers,account.id,&mut groups).await;
    ok(json!({"shared":account.shared,"pendingInvitations":pending,"grants":grants,"groups":groups}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Share { shared: String }

/// Share the mailbox with every Mail member of the organization, or stop sharing it.
pub async fn share(State(app): State<Arc<App>>, headers: HeaderMap, Query(target): Query<AccountTarget>, bytes: Bytes) -> Reply {
    let who = actor(&app, &headers).await?;
    let request: Share = body(&headers, &bytes)?;
    if !matches!(request.shared.as_str(), "none" | "read" | "full") { return Err(INVALID) }
    let account = owned(&app, &who, target.account).await?;
    sqlx::query("UPDATE account SET shared=$2 WHERE id=$1").bind(account.id).bind(&request.shared).execute(&app.db).await?;
    audit(&app.db, &who, "account.share", Some(account.id), &request.shared).await?;
    ok(json!({"shared": request.shared}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Invite { access: String }

fn invitation_hash(code: &str) -> Vec<u8> {
    use sha2::Digest;
    let normalized: String = code.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_uppercase();
    sha2::Sha256::digest(normalized.as_bytes()).to_vec()
}

/// Create a single-use invitation code, shown once, that grants one person access for seven days.
pub async fn invite(State(app): State<Arc<App>>, headers: HeaderMap, Query(target): Query<AccountTarget>, bytes: Bytes) -> Reply {
    let who = actor(&app, &headers).await?;
    let request: Invite = body(&headers, &bytes)?;
    if !matches!(request.access.as_str(), "read" | "full") { return Err(INVALID) }
    let account = owned(&app, &who, target.account).await?;
    let pending: i64 = sqlx::query_scalar("SELECT count(*) FROM account_invitation WHERE account_id=$1 AND expires_at > clock_timestamp()")
        .bind(account.id).fetch_one(&app.db).await?;
    if pending >= 20 { return Err(CONFLICT) }
    use ring::rand::SecureRandom;
    let mut random = [0u8; 20];
    ring::rand::SystemRandom::new().fill(&mut random).map_err(|_| crate::UNAVAILABLE)?;
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let raw: String = random.iter().map(|b| ALPHABET[(*b as usize) % ALPHABET.len()] as char).collect();
    let code = raw.as_bytes().chunks(5).map(|c| std::str::from_utf8(c).unwrap_or("")).collect::<Vec<_>>().join("-");
    let expires: chrono::DateTime<chrono::Utc> = sqlx::query_scalar("INSERT INTO account_invitation (account_id,code_hash,access,expires_at)
        VALUES ($1,$2,$3,clock_timestamp()+interval '7 days') RETURNING expires_at")
        .bind(account.id).bind(invitation_hash(&code)).bind(&request.access).fetch_one(&app.db).await?;
    audit(&app.db, &who, "account.invite", Some(account.id), &request.access).await?;
    ok(json!({"code": code, "access": request.access, "expiresAt": expires}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Join { code: String, #[serde(default)] label: String }

/// Redeem an invitation for the signed-in member of the same organization.
pub async fn join(State(app): State<Arc<App>>, headers: HeaderMap, bytes: Bytes) -> Reply {
    let who = actor(&app, &headers).await?;
    let request: Join = body(&headers, &bytes)?;
    let label = request.label.trim().to_owned();
    if request.code.len() > 64 || !mime::header_safe(&label, 80) { return Err(INVALID) }
    let mut tx = app.db.begin().await?;
    let found: Option<(Uuid, String)> = sqlx::query_as("DELETE FROM account_invitation i USING account a
        WHERE i.code_hash=$1 AND i.account_id=a.id AND a.organization=$2 AND i.expires_at > clock_timestamp() RETURNING a.id, i.access")
        .bind(invitation_hash(&request.code)).bind(&who.organization).fetch_optional(&mut *tx).await?;
    let invalid = Fault(StatusCode::NOT_FOUND, "INVITATION_INVALID", "This invitation code is not valid or has expired.");
    let (account, access) = found.ok_or(invalid)?;
    let owner: Uuid = sqlx::query_scalar("SELECT actor FROM account WHERE id=$1").bind(account).fetch_one(&mut *tx).await?;
    if owner == who.id { return Err(invalid) }
    sqlx::query("INSERT INTO account_grant (account_id,actor,access,label) VALUES ($1,$2,$3,$4)
        ON CONFLICT (account_id,actor) DO UPDATE SET access=excluded.access, label=excluded.label")
        .bind(account).bind(who.id).bind(&access).bind(&label).execute(&mut *tx).await?;
    tx.commit().await?;
    audit(&app.db, &who, "account.join", Some(account), &access).await?;
    ok(json!({"account": account, "access": access}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Grant {
    #[serde(default)] grantee_id: Option<Uuid>,
    #[serde(default)] group_id: Option<String>,
    access: String,
    #[serde(default)] label: String,
}

/// Grant one canonical account, or one organization group, read or full access.
/// The grantee still needs current Mail access on every request; group membership is checked then.
pub async fn grant(State(app): State<Arc<App>>, headers: HeaderMap, Query(target): Query<AccountTarget>, bytes: Bytes) -> Reply {
    let who = actor(&app, &headers).await?;
    let request: Grant = body(&headers, &bytes)?;
    let label = request.label.trim().to_owned();
    if !matches!(request.access.as_str(), "read" | "full") || !mime::header_safe(&label, 80) { return Err(INVALID) }
    let account = owned(&app, &who, target.account).await?;
    let recipient = match (request.grantee_id, request.group_id.as_deref()) {
        (Some(id), None) if id == who.id || id.is_nil() => return Err(INVALID),
        (Some(id), None) => json!({"kind":"account","id":id}),
        (None, Some(id)) => json!({"kind":"group","id":id}),
        _ => return Err(INVALID),
    };
    let decision = crate::sharing_directory::directory(&app,&who,&headers,account.id,
        json!({"kind":"validate","recipient":recipient})).await?;
    if decision["eligible"] != true { return Err(crate::DENIED); }
    match (request.grantee_id, request.group_id) {
        (Some(grantee), None) => {
            if grantee == who.id || grantee.is_nil() { return Err(INVALID) }
            sqlx::query("INSERT INTO account_grant (account_id,actor,access,label) VALUES ($1,$2,$3,$4)
                ON CONFLICT (account_id,actor) DO UPDATE SET access=excluded.access, label=excluded.label")
                .bind(account.id).bind(grantee).bind(&request.access).bind(&label).execute(&app.db).await?;
            audit(&app.db, &who, "account.grant", Some(account.id), &request.access).await?;
            ok(json!({"granteeId": grantee, "access": request.access}))
        }
        (None, Some(group)) => {
            if group.is_empty() || group.len() > 128 || group.chars().any(|c| c.is_control() || c.is_whitespace()) { return Err(INVALID) }
            let others: i64 = sqlx::query_scalar("SELECT count(DISTINCT g.group_id) FROM account_group_grant g JOIN account a ON a.id=g.account_id
                WHERE a.organization=$1 AND g.group_id<>$2").bind(&who.organization).bind(&group).fetch_one(&app.db).await?;
            if others >= crate::groups::MAX_GROUPS { return Err(CONFLICT) }
            // The operator must admit this group for Mail before it can carry access.
            let resource = crate::route_resource(&who.organization);
            match crate::groups::check(&app, &who, &resource, crate::bearer(&headers)?, std::slice::from_ref(&group)).await {
                crate::groups::Outcome::Matched(_) => {}
                crate::groups::Outcome::NotAdmitted => return Err(Fault(StatusCode::FORBIDDEN, "GROUP_NOT_ADMITTED",
                    "Your administrator has not approved this group for Mail sharing.")),
                crate::groups::Outcome::Unavailable => return Err(Fault(StatusCode::SERVICE_UNAVAILABLE, "GROUP_SHARING_UNAVAILABLE",
                    "Group sharing is not available right now.")),
            }
            sqlx::query("INSERT INTO account_group_grant (account_id,group_id,access) VALUES ($1,$2,$3)
                ON CONFLICT (account_id,group_id) DO UPDATE SET access=excluded.access")
                .bind(account.id).bind(&group).bind(&request.access).execute(&app.db).await?;
            audit(&app.db, &who, "account.grant-group", Some(account.id), &request.access).await?;
            ok(json!({"groupId": group, "access": request.access}))
        }
        _ => Err(INVALID),
    }
}

/// The owner removes a person's or group's access, or a member leaves a shared mailbox. Effective on the next request.
pub async fn revoke(State(app): State<Arc<App>>, headers: HeaderMap, Query(target): Query<AccountTarget>) -> Reply {
    let who = actor(&app, &headers).await?;
    if let Some(group) = &target.group {
        let account = owned(&app, &who, target.account).await?;
        let removed = sqlx::query("DELETE FROM account_group_grant WHERE account_id=$1 AND group_id=$2")
            .bind(account.id).bind(group).execute(&app.db).await?;
        if removed.rows_affected() == 0 { return Err(MISSING) }
        audit(&app.db, &who, "account.revoke-group", Some(account.id), "success").await?;
        return ok(json!({"revoked": true}));
    }
    let member = target.actor.ok_or(INVALID)?;
    if member != who.id { owned(&app, &who, target.account).await?; }
    let removed = sqlx::query("DELETE FROM account_grant g USING account a WHERE g.account_id=$1 AND g.actor=$2 AND a.id=g.account_id AND a.organization=$3")
        .bind(target.account).bind(member).bind(&who.organization).execute(&app.db).await?;
    if removed.rows_affected() == 0 { return Err(MISSING) }
    audit(&app.db, &who, "account.revoke", Some(target.account), "success").await?;
    ok(json!({"revoked": true}))
}
