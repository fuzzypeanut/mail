//! Mail's own state for hosted mail (PRD 0093, Engine A first slice): hosted domains, mailboxes, credentials,
//! configuration revisions and delivery IDs, in Mail's PostgreSQL schema (migration 0016), and the only code that asks
//! an engine for them.
//!
//! - Mail's database is the authority. An engine is told through `engine::Engine`, with the proof of Authorization
//!   (`engine::Checked`) that only `Admitted` gives. An engine never decides who may do something.
//! - No engine is the default. Then every operation here is refused as `Refused::NoEngine` before a value is read, a
//!   row is written or anything is contacted (E-1).
//! - Input is made into the engine's typed values first (`Domain`, `Address`). Nothing takes configuration text.
//! - A change writes its rows, its configuration revision and its one audit record in one transaction, and asks the
//!   engine before that transaction commits. A refusal, by Mail or by the engine, rolls all of it back: nothing is
//!   written and no revision changes.
//! - A revision is recorded as active only when the engine answered active and its status agrees. Pending never
//!   counts as in force (`Revisions`).
//! - A revocation is different on purpose: Mail records it and refuses the credential itself even when the engine can
//!   not confirm it, and says so (`Revoked::confirmed`). Only the engine's confirmation counts as revoked (E-16).
//! - An audit record holds who, the kind of change, the identifier of the domain or mailbox, the revision and the
//!   result. Never an address, a domain name, a credential, a hash, message content or an engine's log line (E-17).
//! - A credential's secret is made here, handed to the engine in memory and returned sealed. Mail's tables keep a
//!   salted Argon2id hash only, in the form Dovecot checks.
//!
//! Nothing calls this yet: the routes, screens and settings declarations are another piece, and they wait for the
//! platform permission that lets an administrator manage hosting.
#![allow(dead_code)]

use axum::http::HeaderMap;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use fuzzypeanut_sdk::SettingsPermission;
use argon2::{Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version, password_hash::SaltString};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;
use crate::{Actor, App, Fault, secret::{Credential, Sealer}, settings};
use crate::engine::{Address, Blocked, Change, Checked, CredentialId, DeliveryId, Diagnosis, Domain, Engine, Entry, KeyReference, Mailbox, MailboxId, Reach, Refusal,
    RevisionState, Sensitivity, ServerChecked, SignIn, Status};

#[cfg(test)]
mod tests;

/// How the salted hash of a credential is made: Argon2id, version 19, kept as the standard PHC string
/// (`$argon2id$v=19$m=65536,t=3,p=1$salt$hash`) with a 16-byte salt and a 32-byte hash. Dovecot's ARGON2ID scheme
/// checks exactly this string, so Engine A can render it into its user file unchanged, after `{ARGON2ID}`.
/// Provisional: the costs below are the ones the pinned Dovecot 2.4.5 itself writes (`doveadm pw -s ARGON2ID`).
pub const SCHEME: &str = "argon2id";
/// Memory in KiB (64 MiB), passes and lanes.
pub const COSTS: (u32, u32, u32) = (65_536, 3, 1);

/// Why nothing was done. Nothing was written and no revision changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// No engine is selected: Mail hosts no mail. The answer is the same for every operation, input and caller.
    NoEngine,
    /// Mail or the engine refused, with the interface's own reason. A database that can not be reached is
    /// `Refusal::Unavailable`.
    Because(Refusal),
}
impl From<Refusal> for Refused { fn from(refusal: Refusal) -> Refused { Refused::Because(refusal) } }
impl From<sqlx::Error> for Refused { fn from(_: sqlx::Error) -> Refused { Refused::Because(Refusal::Unavailable) } }

/// Proof that Authorization admitted this request to manage hosting for the actor's organization. Every operation
/// needs one, and it is the only source of the `engine::Checked` an engine is asked with.
pub struct Admitted { who: Actor }
impl Admitted {
    /// Asks Authorization, for this request only. Provisional: which platform permission lets an administrator manage
    /// hosting is not decided, so this takes the most restrictive one Mail has for an organization, the settings
    /// permission of an organization administrator, checked together with the delegation as `settings::permitted` does.
    pub async fn organization(app: &App, headers: &HeaderMap) -> Result<Admitted, Fault> {
        Ok(Admitted { who: settings::permitted(app, headers, SettingsPermission::Organization, None).await? })
    }
    pub fn actor(&self) -> &Actor { &self.who }
    #[cfg(test)]
    pub fn synthetic(organization: &str, actor: Uuid) -> Admitted { Admitted { who: Actor { organization: organization.to_owned(), id: actor, groups: Vec::new() } } }
}

/// Proof that Authorization admitted this request to manage hosting for the whole server: the spam sensitivity and
/// the server's blocked senders. Provisional like `Admitted`: the settings permission of a server administrator.
pub struct AdmittedServer { who: Actor }
impl AdmittedServer {
    pub async fn server(app: &App, headers: &HeaderMap) -> Result<AdmittedServer, Fault> {
        Ok(AdmittedServer { who: settings::permitted(app, headers, SettingsPermission::Server, None).await? })
    }
    pub fn actor(&self) -> &Actor { &self.who }
    #[cfg(test)]
    pub fn synthetic(organization: &str, actor: Uuid) -> AdmittedServer { AdmittedServer { who: Actor { organization: organization.to_owned(), id: actor, groups: Vec::new() } } }
}

/// The most entries a list of the server or of an organization holds, and a member's own list (PRD 0067 B-13).
pub const SHARED_ENTRIES_MOST: usize = 10_000;
pub const PERSONAL_ENTRIES_MOST: usize = 1_000;

fn sensitivity_name(sensitivity: Sensitivity) -> &'static str { match sensitivity { Sensitivity::Low => "low", Sensitivity::Medium => "medium", Sensitivity::High => "high" } }
fn sensitivity_named(name: &str) -> Option<Sensitivity> { match name { "low" => Some(Sensitivity::Low), "medium" => Some(Sensitivity::Medium), "high" => Some(Sensitivity::High), _ => None } }

/// A list as the engine's typed entries: each in its stored form (PRD 0067 B-1), none twice, and no more than the level holds.
fn entries(values: &[String], most: usize) -> Result<Vec<Entry>, Refused> {
    if values.len() > most { return Err(Refusal::Invalid.into()) }
    let entries = values.iter().map(|value| Entry::parse(value)).collect::<Result<Vec<_>, _>>()?;
    let mut seen = std::collections::BTreeSet::new();
    if !entries.iter().all(|entry| seen.insert(entry.as_str())) { return Err(Refusal::Invalid.into()) }
    Ok(entries)
}
fn texts(entries: &[Entry]) -> Vec<String> { entries.iter().map(|entry| entry.as_str().to_owned()).collect() }

/// Proof that the DNS records of a domain were found by Mail's own check. Provisional: that check is not built, so
/// outside tests nothing can make this and no domain can be verified. An administrator's word is not a proof.
pub struct DnsProof { domain: Domain }
impl DnsProof {
    pub fn domain(&self) -> &Domain { &self.domain }
    #[cfg(test)]
    pub fn synthetic(domain: &str) -> DnsProof { DnsProof { domain: Domain::parse(domain).expect("a domain") } }
}

/// The revision a change made, in the organization's own numbering, and whether the engine confirmed that change in
/// force. The organization's revision in force is `Revisions::active`, which also waits for every earlier revision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Changed { pub revision: u64, pub state: RevisionState }

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostedDomain { pub id: Uuid, pub name: String, pub verified: bool, pub disabled: bool }

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostedMailbox { pub id: MailboxId, pub address: String, pub account: Uuid, pub disabled: bool }

/// A credential of a mailbox. `revoked` is None while it is in use, and otherwise whether the engine confirmed it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostedCredential { pub id: CredentialId, pub revoked: Option<bool> }

/// A new credential. `sealed` is the secret under the workload key, bound to the organization, the member and the
/// mailbox, for the account row that Mail's own client signs in with. The secret itself leaves this module only to
/// the engine.
pub struct Issued { pub credential: CredentialId, pub sealed: Vec<u8>, pub change: Changed }

/// A recorded revocation. Only `confirmed` means the engine refuses the credential and holds no session of it.
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Revoked { pub confirmed: bool, pub revision: u64 }

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Revision { pub revision: u64, pub hash: String }

/// The configuration revisions of one organization. `target` is the newest, what Mail's tables say. `active` is the one
/// in force: the newest up to which the engine confirmed every revision. `pending` is the newest one after it that the
/// engine has and has not confirmed. A pending or target revision is never in force.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Revisions { pub target: Option<Revision>, pub pending: Option<Revision>, pub active: Option<Revision> }

/// The hosting state of Mail and the engine the operator selected.
pub struct Hosting<'a> { db: &'a PgPool, engine: Option<&'a dyn Engine>, sealer: &'a Sealer }

/// A change in progress: the organization's row is locked, so its changes happen one after another.
struct Open<'a> { tx: Transaction<'static, Postgres>, engine: &'a dyn Engine, checked: Checked, who: &'a Actor }

fn stored(value: u64) -> Result<i64, Refused> { i64::try_from(value).map_err(|_| Refused::Because(Refusal::Unavailable)) }
fn number(value: i64) -> u64 { u64::try_from(value).unwrap_or_default() }
fn hex(bytes: &[u8]) -> String { bytes.iter().map(|byte| format!("{byte:02x}")).collect() }
/// A unique index refused the row: the name, address or identifier is taken.
fn taken_error(error: sqlx::Error) -> Refused {
    if error.as_database_error().is_some_and(|error| error.is_unique_violation()) { Refused::Because(Refusal::Conflict) } else { error.into() }
}

fn argon2id() -> Result<Argon2<'static>, Refused> {
    let params = Params::new(COSTS.0, COSTS.1, COSTS.2, Some(32)).map_err(|_| Refused::Because(Refusal::Unavailable))?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

/// The salted hash of a credential, as `SCHEME` says: the PHC string.
fn hashed(secret: &Credential, salt: &[u8; 16]) -> Result<String, Refused> {
    let unavailable = |_| Refused::Because(Refusal::Unavailable);
    let salt = SaltString::encode_b64(salt).map_err(unavailable)?;
    Ok(argon2id()?.hash_password(secret.expose().as_bytes(), &salt).map_err(unavailable)?.to_string())
}

/// Whether a stored hash is the hash of this secret. Only an Argon2id hash of version 19 counts; the costs and the
/// salt are the stored ones. The comparison of the two hashes takes the same time wherever they differ.
fn verified(secret: &Credential, hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(hash) else { return false };
    if parsed.algorithm.as_str() != "argon2id" || parsed.version != Some(19) { return false }
    // A stored hash never makes Mail spend more than this: 1 GiB, 16 passes, 16 lanes.
    let Ok(costs) = Params::try_from(&parsed) else { return false };
    if costs.m_cost() > 1_048_576 || costs.t_cost() > 16 || costs.p_cost() > 16 { return false }
    Argon2::default().verify_password(secret.expose().as_bytes(), &parsed).is_ok()
}

/// The hash of a new secret, made off the request's thread: 64 MiB and three passes take a moment.
async fn hash_of(secret: Credential, salt: [u8; 16]) -> Result<(Credential, String), Refused> {
    tokio::task::spawn_blocking(move || hashed(&secret, &salt).map(|hash| (secret, hash))).await.map_err(|_| Refused::Because(Refusal::Unavailable))?
}

/// A new random machine credential (256 bits) and the salt for its hash.
fn generated() -> Result<(Credential, [u8; 16]), Refused> {
    let random = SystemRandom::new();
    let (mut raw, mut salt) = ([0u8; 32], [0u8; 16]);
    random.fill(&mut raw).and_then(|()| random.fill(&mut salt)).map_err(|_| Refused::Because(Refusal::Unavailable))?;
    let mut text = URL_SAFE_NO_PAD.encode(raw).into_bytes();
    raw.fill(0);
    let secret = Credential::from(std::str::from_utf8(&text).map_err(|_| Refused::Because(Refusal::Unavailable))?);
    text.fill(0);
    Ok((secret, salt))
}

/// An engine's own queue identifier: letters and digits only, never text an engine logged.
fn queue_identifier(value: &str) -> Result<&str, Refused> {
    if !value.is_empty() && value.len() <= 64 && value.bytes().all(|byte| byte.is_ascii_alphanumeric()) { Ok(value) } else { Err(Refusal::Invalid.into()) }
}

/// The one audit record of an operation: identifiers, the revision and the result.
async fn audit(db: impl sqlx::PgExecutor<'_>, who: &Actor, action: &str, target: Option<Uuid>, outcome: &str, revision: Option<i64>) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO mail_audit (organization,actor,action,target,outcome,revision) VALUES ($1,$2,$3,$4,$5,$6)")
        .bind(&who.organization).bind(who.id).bind(action).bind(target).bind(outcome).bind(revision).execute(db).await?;
    Ok(())
}

/// SHA-256 over what the organization's tables say now: its domains, mailboxes and credentials in use, in a fixed order.
async fn content_hash(db: &mut sqlx::PgConnection, organization: &str) -> Result<Vec<u8>, sqlx::Error> {
    let domains: Vec<(Uuid, String, String, bool)> = sqlx::query_as("SELECT id,name,verification,disabled FROM hosted_domain
        WHERE organization=$1 AND removed_at IS NULL ORDER BY id").bind(organization).fetch_all(&mut *db).await?;
    let mailboxes: Vec<(Uuid, Uuid, String, Uuid, bool)> = sqlx::query_as("SELECT id,domain_id,local_part,account,disabled FROM hosted_mailbox
        WHERE organization=$1 AND removed_at IS NULL ORDER BY id").bind(organization).fetch_all(&mut *db).await?;
    let credentials: Vec<(Uuid, Uuid, String, String)> = sqlx::query_as("SELECT id,mailbox_id,scheme,hash FROM hosted_credential
        WHERE organization=$1 AND revoked_at IS NULL ORDER BY id").bind(organization).fetch_all(&mut *db).await?;
    let keys: Vec<(Uuid, String)> = sqlx::query_as("SELECT id,dkim_key FROM hosted_domain WHERE organization=$1 AND removed_at IS NULL AND dkim_key IS NOT NULL ORDER BY id")
        .bind(organization).fetch_all(&mut *db).await?;
    let blocked: Vec<String> = sqlx::query_scalar("SELECT entry FROM hosted_blocked_organization WHERE organization=$1 ORDER BY position").bind(organization).fetch_all(&mut *db).await?;
    let personal: Vec<(Uuid, i32, String)> = sqlx::query_as("SELECT b.mailbox_id,b.position,b.entry FROM hosted_blocked_personal b JOIN hosted_mailbox m ON m.organization=b.organization AND m.id=b.mailbox_id
        WHERE b.organization=$1 AND m.removed_at IS NULL ORDER BY b.mailbox_id,b.position").bind(organization).fetch_all(&mut *db).await?;
    let content = json!({"version": 2, "domains": domains, "mailboxes": mailboxes, "credentials": credentials, "dkim": keys, "blocked": blocked, "personal": personal});
    Ok(Sha256::digest(serde_json::to_vec(&content).map_err(|error| sqlx::Error::Encode(error.into()))?).to_vec())
}

/// SHA-256 over the server's own values: the sensitivity and the server's blocked senders in their order.
async fn server_hash(db: &mut sqlx::PgConnection) -> Result<Vec<u8>, sqlx::Error> {
    let sensitivity: String = sqlx::query_scalar("SELECT sensitivity FROM hosting_server").fetch_one(&mut *db).await?;
    let blocked: Vec<String> = sqlx::query_scalar("SELECT entry FROM hosting_server_blocked ORDER BY position").fetch_all(&mut *db).await?;
    let content = json!({"version": 1, "sensitivity": sensitivity, "blocked": blocked});
    Ok(Sha256::digest(serde_json::to_vec(&content).map_err(|error| sqlx::Error::Encode(error.into()))?).to_vec())
}

/// A change of the server in progress: the server's one row is locked, so its changes happen one after another.
struct OpenServer<'a> { tx: Transaction<'static, Postgres>, engine: &'a dyn Engine, checked: ServerChecked, who: &'a Actor }
impl OpenServer<'_> {
    /// The end of an accepted change of the server: its revision in the server's own numbering, its one audit record
    /// (who, what kind of change, the revision and the result; never a value) and the commit.
    async fn changed(mut self, action: &'static str, change: Change) -> Result<Changed, Refused> {
        let agreed = change.state == RevisionState::Active && self.engine.status(Reach::Server(&self.checked)).await.is_ok_and(|status| in_force(&status, change.revision));
        let state = if agreed { "active" } else { "pending" };
        let hash = server_hash(&mut self.tx).await?;
        let revision: i64 = sqlx::query_scalar("UPDATE hosting_server SET revision=revision+1 RETURNING revision").fetch_one(&mut *self.tx).await?;
        sqlx::query("INSERT INTO hosting_server_revision (revision,state,content_hash,engine_revision,operation,activated_at) VALUES ($1,$2,$3,$4,$5,CASE WHEN $2='active' THEN clock_timestamp() END)")
            .bind(revision).bind(state).bind(hash).bind(stored(change.revision)?).bind(action).execute(&mut *self.tx).await?;
        audit(&mut *self.tx, self.who, action, None, state, Some(revision)).await?;
        self.tx.commit().await?;
        Ok(Changed { revision: number(revision), state: if agreed { RevisionState::Active } else { RevisionState::Pending } })
    }
}

fn state_name(state: RevisionState) -> &'static str { match state { RevisionState::Active => "active", RevisionState::Pending => "pending" } }

/// Whether the engine's status shows this revision of its own in force on every part.
fn in_force(status: &Status, engine_revision: u64) -> bool {
    status.healthy && status.active_revision >= engine_revision && status.pending_revision.is_none_or(|pending| pending > engine_revision)
        && status.parts.iter().all(|part| part.healthy && part.revision == status.active_revision)
}

impl Open<'_> {
    /// What the engine's answer to a change counts for. Active only if its status agrees; anything else is pending.
    async fn settled(&self, change: Change) -> (&'static str, Option<u64>) {
        let agreed = change.state == RevisionState::Active
            && self.engine.status(Reach::Organization(&self.checked)).await.is_ok_and(|status| in_force(&status, change.revision));
        (if agreed { "active" } else { "pending" }, Some(change.revision))
    }

    /// Records the next revision of the organization from what its tables say now.
    async fn revise(&mut self, operation: &str, state: &'static str, engine_revision: Option<u64>) -> Result<i64, Refused> {
        let hash = content_hash(&mut self.tx, &self.who.organization).await?;
        let revision: i64 = sqlx::query_scalar("UPDATE hosting_organization SET revision=revision+1 WHERE organization=$1 RETURNING revision")
            .bind(&self.who.organization).fetch_one(&mut *self.tx).await?;
        sqlx::query("INSERT INTO hosting_revision (organization,revision,state,content_hash,engine_revision,operation,activated_at)
            VALUES ($1,$2,$3,$4,$5,$6,CASE WHEN $3='active' THEN clock_timestamp() END)")
            .bind(&self.who.organization).bind(revision).bind(state).bind(hash).bind(engine_revision.map(stored).transpose()?).bind(operation)
            .execute(&mut *self.tx).await?;
        Ok(revision)
    }

    /// The end of an accepted change: its revision, its one audit record and the commit.
    async fn changed(mut self, action: &'static str, target: Uuid, change: Change) -> Result<Changed, Refused> {
        let (state, engine_revision) = self.settled(change).await;
        let revision = self.revise(action, state, engine_revision).await?;
        audit(&mut *self.tx, self.who, action, Some(target), state, Some(revision)).await?;
        self.tx.commit().await?;
        Ok(Changed { revision: number(revision), state: if state == "active" { RevisionState::Active } else { RevisionState::Pending } })
    }

    /// A domain of this organization that is not removed, locked: its identifier, whether it is verified and disabled.
    async fn domain(&mut self, domain: &Domain) -> Result<(Uuid, bool, bool), Refused> {
        let found: Option<(Uuid, String, bool)> = sqlx::query_as("SELECT id,verification,disabled FROM hosted_domain
            WHERE organization=$1 AND name=$2 AND removed_at IS NULL FOR UPDATE").bind(&self.who.organization).bind(domain.as_str())
            .fetch_optional(&mut *self.tx).await?;
        found.map(|(id, verification, disabled)| (id, verification == "verified", disabled)).ok_or(Refusal::NotFound.into())
    }

    /// A mailbox of this organization that is not removed, locked: its member and whether it is disabled.
    async fn mailbox(&mut self, mailbox: Uuid) -> Result<(Uuid, bool), Refused> {
        sqlx::query_as("SELECT account,disabled FROM hosted_mailbox WHERE organization=$1 AND id=$2 AND removed_at IS NULL FOR UPDATE")
            .bind(&self.who.organization).bind(mailbox).fetch_optional(&mut *self.tx).await?.ok_or(Refusal::NotFound.into())
    }
}

impl<'a> Hosting<'a> {
    pub fn of(app: &'a App) -> Hosting<'a> { Hosting { db: &app.db, engine: app.engine.as_deref(), sealer: &app.sealer } }
    pub fn new(db: &'a PgPool, engine: Option<&'a dyn Engine>, sealer: &'a Sealer) -> Hosting<'a> { Hosting { db, engine, sealer } }

    /// The selected engine. Asked first by every operation, before input is read or the database is reached.
    fn engine(&self) -> Result<&'a dyn Engine, Refused> { self.engine.ok_or(Refused::NoEngine) }

    async fn open(&self, who: &'a Admitted) -> Result<Open<'a>, Refused> {
        let engine = self.engine()?;
        let mut tx = self.db.begin().await?;
        // Creates or locks the organization's row. A refusal rolls a new row back with everything else.
        sqlx::query("INSERT INTO hosting_organization (organization) VALUES ($1) ON CONFLICT (organization) DO UPDATE SET organization=excluded.organization")
            .bind(&who.who.organization).execute(&mut *tx).await?;
        Ok(Open { tx, engine, checked: Checked::after(&who.who), who: &who.who })
    }

    async fn open_server(&self, who: &'a AdmittedServer) -> Result<OpenServer<'a>, Refused> {
        let engine = self.engine()?;
        let mut tx = self.db.begin().await?;
        // Creates or locks the server's one row. A refusal rolls a new row back with everything else.
        sqlx::query("INSERT INTO hosting_server (id) VALUES (true) ON CONFLICT (id) DO UPDATE SET id=excluded.id").execute(&mut *tx).await?;
        Ok(OpenServer { tx, engine, checked: ServerChecked::after(&who.who), who: &who.who })
    }

    // What an engine is configured from besides domains, mailboxes and credentials. Each value is typed; none is
    // configuration text. A change writes its rows, its revision and its one audit record, and asks the engine before
    // it commits; a refusal writes nothing.

    /// Sets the spam sensitivity of the server: a choice of three.
    pub async fn sensitivity_set(&self, who: &'a AdmittedServer, sensitivity: Sensitivity) -> Result<Changed, Refused> {
        let mut open = self.open_server(who).await?;
        sqlx::query("UPDATE hosting_server SET sensitivity=$1").bind(sensitivity_name(sensitivity)).execute(&mut *open.tx).await?;
        let change = open.engine.spam_sensitivity_set(&open.checked, sensitivity).await?;
        open.changed("hosting.sensitivity.set", change).await
    }

    /// The spam sensitivity Mail's tables hold. No engine is asked.
    pub async fn sensitivity(&self, _who: &AdmittedServer) -> Result<Sensitivity, Refused> {
        self.engine()?;
        let name: Option<String> = sqlx::query_scalar("SELECT sensitivity FROM hosting_server").fetch_optional(self.db).await?;
        Ok(name.as_deref().and_then(sensitivity_named).unwrap_or(Sensitivity::Medium))
    }

    /// Replaces the server's blocked senders.
    pub async fn blocked_server_set(&self, who: &'a AdmittedServer, list: &[String]) -> Result<Changed, Refused> {
        self.engine()?;
        let list = entries(list, SHARED_ENTRIES_MOST)?;
        let mut open = self.open_server(who).await?;
        sqlx::query("DELETE FROM hosting_server_blocked").execute(&mut *open.tx).await?;
        sqlx::query("INSERT INTO hosting_server_blocked (position,entry) SELECT ordinality - 1, entry FROM unnest($1::text[]) WITH ORDINALITY AS t(entry, ordinality)")
            .bind(texts(&list)).execute(&mut *open.tx).await?;
        let change = open.engine.blocked_senders_set(Blocked::Server(&open.checked), &list).await?;
        open.changed("hosting.blocked.server.set", change).await
    }

    /// The server's blocked senders as Mail's tables hold them. No engine is asked.
    pub async fn blocked_server(&self, _who: &AdmittedServer) -> Result<Vec<String>, Refused> {
        self.engine()?;
        Ok(sqlx::query_scalar("SELECT entry FROM hosting_server_blocked ORDER BY position").fetch_all(self.db).await?)
    }

    /// Replaces the organization's blocked senders.
    pub async fn blocked_organization_set(&self, who: &'a Admitted, list: &[String]) -> Result<Changed, Refused> {
        self.engine()?;
        let list = entries(list, SHARED_ENTRIES_MOST)?;
        let mut open = self.open(who).await?;
        sqlx::query("DELETE FROM hosted_blocked_organization WHERE organization=$1").bind(&open.who.organization).execute(&mut *open.tx).await?;
        sqlx::query("INSERT INTO hosted_blocked_organization (organization,position,entry) SELECT $1, ordinality - 1, entry FROM unnest($2::text[]) WITH ORDINALITY AS t(entry, ordinality)")
            .bind(&open.who.organization).bind(texts(&list)).execute(&mut *open.tx).await?;
        let change = open.engine.blocked_senders_set(Blocked::Organization(&open.checked), &list).await?;
        // The organization has no identifier of its own in Mail's tables: the record names none.
        let (state, engine_revision) = open.settled(change).await;
        let revision = open.revise("hosting.blocked.organization.set", state, engine_revision).await?;
        audit(&mut *open.tx, open.who, "hosting.blocked.organization.set", None, state, Some(revision)).await?;
        open.tx.commit().await?;
        Ok(Changed { revision: number(revision), state: if state == "active" { RevisionState::Active } else { RevisionState::Pending } })
    }

    /// The organization's blocked senders as Mail's tables hold them. No engine is asked.
    pub async fn blocked_organization(&self, who: &Admitted) -> Result<Vec<String>, Refused> {
        self.engine()?;
        Ok(sqlx::query_scalar("SELECT entry FROM hosted_blocked_organization WHERE organization=$1 ORDER BY position").bind(&who.who.organization).fetch_all(self.db).await?)
    }

    /// Replaces the blocked senders of one mailbox's member. Provisional: PRD 0067 lets the member set this list;
    /// until the routes exist the hosting layer takes it from whoever may manage the organization's hosting.
    pub async fn blocked_personal_set(&self, who: &'a Admitted, mailbox: Uuid, list: &[String]) -> Result<Changed, Refused> {
        self.engine()?;
        let list = entries(list, PERSONAL_ENTRIES_MOST)?;
        let mut open = self.open(who).await?;
        open.mailbox(mailbox).await?;
        sqlx::query("DELETE FROM hosted_blocked_personal WHERE organization=$1 AND mailbox_id=$2").bind(&open.who.organization).bind(mailbox).execute(&mut *open.tx).await?;
        sqlx::query("INSERT INTO hosted_blocked_personal (organization,mailbox_id,position,entry) SELECT $1, $2, ordinality - 1, entry FROM unnest($3::text[]) WITH ORDINALITY AS t(entry, ordinality)")
            .bind(&open.who.organization).bind(mailbox).bind(texts(&list)).execute(&mut *open.tx).await?;
        let change = open.engine.blocked_senders_set(Blocked::Personal(&open.checked, MailboxId(mailbox)), &list).await?;
        open.changed("hosting.blocked.personal.set", mailbox, change).await
    }

    /// The blocked senders of one mailbox's member as Mail's tables hold them. No engine is asked.
    pub async fn blocked_personal(&self, who: &Admitted, mailbox: Uuid) -> Result<Vec<String>, Refused> {
        self.engine()?;
        let own: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM hosted_mailbox WHERE organization=$1 AND id=$2 AND removed_at IS NULL)")
            .bind(&who.who.organization).bind(mailbox).fetch_one(self.db).await?;
        if !own { return Err(Refusal::NotFound.into()) }
        Ok(sqlx::query_scalar("SELECT entry FROM hosted_blocked_personal WHERE organization=$1 AND mailbox_id=$2 ORDER BY position")
            .bind(&who.who.organization).bind(mailbox).fetch_all(self.db).await?)
    }

    /// Names the operator secret that holds a domain's DKIM key, or with None turns signing off. Never the key.
    pub async fn dkim_set(&self, who: &'a Admitted, domain: &str, key: Option<&str>) -> Result<Changed, Refused> {
        self.engine()?;
        let domain = Domain::parse(domain)?;
        // The name is kept exactly as it was accepted: a key reference has one form.
        let name = key;
        let key = name.map(KeyReference::parse).transpose()?;
        let mut open = self.open(who).await?;
        let (id, _, _) = open.domain(&domain).await?;
        sqlx::query("UPDATE hosted_domain SET dkim_key=$3 WHERE organization=$1 AND id=$2").bind(&open.who.organization).bind(id).bind(name)
            .execute(&mut *open.tx).await?;
        let change = open.engine.dkim_set(&open.checked, &domain, key.as_ref()).await?;
        open.changed("hosting.dkim.set", id, change).await
    }

    /// The name of the operator secret a domain signs with, as Mail's tables hold it. No engine is asked.
    pub async fn dkim(&self, who: &Admitted, domain: &str) -> Result<Option<String>, Refused> {
        self.engine()?;
        let domain = Domain::parse(domain)?;
        let found: Option<Option<String>> = sqlx::query_scalar("SELECT dkim_key FROM hosted_domain WHERE organization=$1 AND name=$2 AND removed_at IS NULL")
            .bind(&who.who.organization).bind(domain.as_str()).fetch_optional(self.db).await?;
        found.ok_or(Refusal::NotFound.into())
    }

    // Domains.

    /// Adds a domain for the organization, not verified. A name that is taken, or that overlaps a domain of another
    /// organization, is a conflict.
    pub async fn domain_add(&self, who: &'a Admitted, domain: &str) -> Result<(Uuid, Changed), Refused> {
        self.engine()?;
        let domain = Domain::parse(domain)?;
        let mut open = self.open(who).await?;
        // One lock for every organization: two of them can not claim overlapping names at the same time.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('org.fuzzypeanut.mail.hosted-domain', 0))").execute(&mut *open.tx).await?;
        let taken: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM hosted_domain WHERE removed_at IS NULL AND (name=$2 OR (organization<>$1
            AND (right($2, length(name) + 1) = '.' || name OR right(name, length($2) + 1) = '.' || $2))))")
            .bind(&open.who.organization).bind(domain.as_str()).fetch_one(&mut *open.tx).await?;
        if taken { return Err(Refusal::Conflict.into()) }
        let id = Uuid::new_v4();
        sqlx::query("INSERT INTO hosted_domain (organization,id,name) VALUES ($1,$2,$3)").bind(&open.who.organization).bind(id).bind(domain.as_str())
            .execute(&mut *open.tx).await.map_err(taken_error)?;
        let change = open.engine.domain_add(&open.checked, &domain).await?;
        Ok((id, open.changed("hosting.domain.add", id, change).await?))
    }

    /// Marks a domain verified. The proof comes from Mail's DNS check, never from the request.
    pub async fn domain_verify(&self, who: &'a Admitted, proof: &DnsProof) -> Result<Changed, Refused> {
        let mut open = self.open(who).await?;
        let (id, verified, _) = open.domain(&proof.domain).await?;
        if verified { return Err(Refusal::Conflict.into()) }
        sqlx::query("UPDATE hosted_domain SET verification='verified', verified_at=clock_timestamp() WHERE organization=$1 AND id=$2")
            .bind(&open.who.organization).bind(id).execute(&mut *open.tx).await?;
        let change = open.engine.domain_verify(&open.checked, &proof.domain).await?;
        open.changed("hosting.domain.verify", id, change).await
    }

    /// Disables a domain. The interface has no call that enables it again.
    pub async fn domain_disable(&self, who: &'a Admitted, domain: &str) -> Result<Changed, Refused> {
        self.engine()?;
        let domain = Domain::parse(domain)?;
        let mut open = self.open(who).await?;
        let (id, _, disabled) = open.domain(&domain).await?;
        if disabled { return Err(Refusal::Conflict.into()) }
        sqlx::query("UPDATE hosted_domain SET disabled=true WHERE organization=$1 AND id=$2").bind(&open.who.organization).bind(id).execute(&mut *open.tx).await?;
        let change = open.engine.domain_disable(&open.checked, &domain).await?;
        open.changed("hosting.domain.disable", id, change).await
    }

    /// Removes a domain that has no mailbox left. Its row stays, so its identifier is never used again.
    pub async fn domain_remove(&self, who: &'a Admitted, domain: &str) -> Result<Changed, Refused> {
        self.engine()?;
        let domain = Domain::parse(domain)?;
        let mut open = self.open(who).await?;
        let (id, _, _) = open.domain(&domain).await?;
        let used: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM hosted_mailbox WHERE organization=$1 AND domain_id=$2 AND removed_at IS NULL)")
            .bind(&open.who.organization).bind(id).fetch_one(&mut *open.tx).await?;
        if used { return Err(Refusal::Conflict.into()) }
        sqlx::query("UPDATE hosted_domain SET removed_at=clock_timestamp() WHERE organization=$1 AND id=$2").bind(&open.who.organization).bind(id)
            .execute(&mut *open.tx).await?;
        let change = open.engine.domain_remove(&open.checked, &domain).await?;
        open.changed("hosting.domain.remove", id, change).await
    }

    /// The organization's domains that are not removed. Mail's own tables answer; no engine is asked.
    pub async fn domains(&self, who: &Admitted) -> Result<Vec<HostedDomain>, Refused> {
        self.engine()?;
        let rows: Vec<(Uuid, String, String, bool)> = sqlx::query_as("SELECT id,name,verification,disabled FROM hosted_domain
            WHERE organization=$1 AND removed_at IS NULL ORDER BY name").bind(&who.who.organization).fetch_all(self.db).await?;
        Ok(rows.into_iter().map(|(id, name, verification, disabled)| HostedDomain { id, name, verified: verification == "verified", disabled }).collect())
    }

    // Mailboxes.

    /// Creates a mailbox for a member of the organization in one of its domains. Mail chooses the identifier.
    /// Provisional: the member must be known to Mail as currently authorized in this organization (`actor_access`),
    /// and has at most one mailbox in a domain.
    pub async fn mailbox_create(&self, who: &'a Admitted, address: &str, account: Uuid) -> Result<(MailboxId, Changed), Refused> {
        self.engine()?;
        let address = Address::parse(address)?;
        let mut open = self.open(who).await?;
        let (domain, _, disabled) = open.domain(&address.domain()).await?;
        if disabled { return Err(Refusal::Disabled.into()) }
        let member: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM actor_access WHERE organization=$1 AND actor=$2 AND denied_at IS NULL)")
            .bind(&open.who.organization).bind(account).fetch_one(&mut *open.tx).await?;
        if !member { return Err(Refusal::NotFound.into()) }
        let local = address.as_str().split_once('@').map(|(local, _)| local).unwrap_or_default();
        let mailbox = Mailbox { id: MailboxId(Uuid::new_v4()), address: address.clone(), account };
        sqlx::query("INSERT INTO hosted_mailbox (organization,id,domain_id,local_part,account) VALUES ($1,$2,$3,$4,$5)")
            .bind(&open.who.organization).bind(mailbox.id.0).bind(domain).bind(local).bind(account).execute(&mut *open.tx).await.map_err(taken_error)?;
        let change = open.engine.mailbox_create(&open.checked, &mailbox).await?;
        Ok((mailbox.id, open.changed("hosting.mailbox.create", mailbox.id.0, change).await?))
    }

    /// Disables a mailbox: the engine takes no sign-in for it and defers its mail.
    pub async fn mailbox_disable(&self, who: &'a Admitted, mailbox: Uuid) -> Result<Changed, Refused> {
        let mut open = self.open(who).await?;
        let (_, disabled) = open.mailbox(mailbox).await?;
        if disabled { return Err(Refusal::Conflict.into()) }
        sqlx::query("UPDATE hosted_mailbox SET disabled=true WHERE organization=$1 AND id=$2").bind(&open.who.organization).bind(mailbox).execute(&mut *open.tx).await?;
        let change = open.engine.mailbox_disable(&open.checked, MailboxId(mailbox)).await?;
        open.changed("hosting.mailbox.disable", mailbox, change).await
    }

    /// Restores a disabled mailbox.
    pub async fn mailbox_restore(&self, who: &'a Admitted, mailbox: Uuid) -> Result<Changed, Refused> {
        let mut open = self.open(who).await?;
        let (_, disabled) = open.mailbox(mailbox).await?;
        if !disabled { return Err(Refusal::Conflict.into()) }
        sqlx::query("UPDATE hosted_mailbox SET disabled=false WHERE organization=$1 AND id=$2").bind(&open.who.organization).bind(mailbox).execute(&mut *open.tx).await?;
        let change = open.engine.mailbox_restore(&open.checked, MailboxId(mailbox)).await?;
        open.changed("hosting.mailbox.restore", mailbox, change).await
    }

    /// Removes a mailbox whose every credential is revoked with the engine's confirmation. Its row stays, so its
    /// identifier, which names its storage, is never used again.
    pub async fn mailbox_remove(&self, who: &'a Admitted, mailbox: Uuid) -> Result<Changed, Refused> {
        let mut open = self.open(who).await?;
        open.mailbox(mailbox).await?;
        let usable: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM hosted_credential WHERE organization=$1 AND mailbox_id=$2 AND confirmed_at IS NULL)")
            .bind(&open.who.organization).bind(mailbox).fetch_one(&mut *open.tx).await?;
        if usable { return Err(Refusal::Conflict.into()) }
        sqlx::query("UPDATE hosted_mailbox SET removed_at=clock_timestamp() WHERE organization=$1 AND id=$2").bind(&open.who.organization).bind(mailbox)
            .execute(&mut *open.tx).await?;
        let change = open.engine.mailbox_remove(&open.checked, MailboxId(mailbox)).await?;
        open.changed("hosting.mailbox.remove", mailbox, change).await
    }

    /// The organization's mailboxes that are not removed. Mail's own tables answer; no engine is asked.
    pub async fn mailboxes(&self, who: &Admitted) -> Result<Vec<HostedMailbox>, Refused> {
        self.engine()?;
        let rows: Vec<(Uuid, String, Uuid, bool)> = sqlx::query_as("SELECT m.id, m.local_part || '@' || d.name, m.account, m.disabled FROM hosted_mailbox m
            JOIN hosted_domain d ON d.organization=m.organization AND d.id=m.domain_id WHERE m.organization=$1 AND m.removed_at IS NULL ORDER BY 2")
            .bind(&who.who.organization).fetch_all(self.db).await?;
        Ok(rows.into_iter().map(|(id, address, account, disabled)| HostedMailbox { id: MailboxId(id), address, account, disabled }).collect())
    }

    // Credentials.

    /// Issues the machine credential of a mailbox. The secret is random, goes to the engine in memory and comes back
    /// sealed; the table keeps its salted hash. Provisional: a mailbox has one credential in use, so a second is a conflict.
    pub async fn credential_issue(&self, who: &'a Admitted, mailbox: Uuid) -> Result<Issued, Refused> {
        let mut open = self.open(who).await?;
        let (account, disabled) = open.mailbox(mailbox).await?;
        if disabled { return Err(Refusal::Disabled.into()) }
        let (secret, salt) = generated()?;
        let (secret, hash) = hash_of(secret, salt).await?;
        let credential = CredentialId(Uuid::new_v4());
        sqlx::query("INSERT INTO hosted_credential (organization,id,mailbox_id,scheme,hash,issued_by) VALUES ($1,$2,$3,$4,$5,$6)")
            .bind(&open.who.organization).bind(credential.0).bind(mailbox).bind(SCHEME).bind(&hash).bind(open.who.id)
            .execute(&mut *open.tx).await.map_err(taken_error)?;
        let sealed = self.sealer.seal(secret.expose(), &open.who.organization, account, mailbox).map_err(|_| Refused::Because(Refusal::Unavailable))?;
        // The engine is asked before this transaction commits and can not read the row: it reads the hash from `credential_hash`.
        let _issuing = Issuing::of(credential.0, &hash);
        let change = open.engine.credential_issue(&open.checked, MailboxId(mailbox), credential, &secret).await?;
        Ok(Issued { credential, sealed, change: open.changed("hosting.credential.issue", mailbox, change).await? })
    }

    /// Whether the engine accepts a credential now. The sealed secret must be this credential's own, which Mail checks
    /// against its stored hash first. Mail refuses a revoked one itself, confirmed or not, without asking.
    pub async fn credential_check(&self, who: &Admitted, mailbox: Uuid, credential: Uuid, sealed: &[u8]) -> Result<SignIn, Refused> {
        let engine = self.engine()?;
        let found: Option<(Uuid, bool, String)> = sqlx::query_as("SELECT m.account, c.revoked_at IS NOT NULL, c.hash FROM hosted_credential c
            JOIN hosted_mailbox m ON m.organization=c.organization AND m.id=c.mailbox_id
            WHERE c.organization=$1 AND c.mailbox_id=$2 AND c.id=$3 AND m.removed_at IS NULL")
            .bind(&who.who.organization).bind(mailbox).bind(credential).fetch_optional(self.db).await?;
        let (account, revoked, hash) = found.ok_or(Refusal::NotFound)?;
        let secret = self.sealer.open(sealed, &who.who.organization, account, mailbox).ok_or(Refusal::Invalid)?;
        let (secret, own) = tokio::task::spawn_blocking(move || { let own = verified(&secret, &hash); (secret, own) }).await
            .map_err(|_| Refused::Because(Refusal::Unavailable))?;
        if !own { return Err(Refusal::Invalid.into()) }
        let answer = if revoked { SignIn { accepted: false } } else { engine.credential_check(&Checked::after(&who.who), MailboxId(mailbox), &secret).await? };
        audit(self.db, &who.who, "hosting.credential.check", Some(mailbox), if answer.accepted { "accepted" } else { "refused" }, None).await?;
        Ok(answer)
    }

    /// Revokes a credential. Mail records the revocation and refuses the credential from then on, whatever the engine
    /// answers. `confirmed` is true only if the engine confirmed that sign-in is refused and no session remains; until
    /// then the revision stays a target, and asking again asks the engine again. A confirmed revocation can not be repeated.
    pub async fn credential_revoke(&self, who: &'a Admitted, mailbox: Uuid, credential: Uuid) -> Result<Revoked, Refused> {
        let mut open = self.open(who).await?;
        open.mailbox(mailbox).await?;
        let found: Option<(Option<i64>, bool)> = sqlx::query_as("SELECT revoked_revision, confirmed_at IS NOT NULL FROM hosted_credential
            WHERE organization=$1 AND mailbox_id=$2 AND id=$3 FOR UPDATE").bind(&open.who.organization).bind(mailbox).bind(credential)
            .fetch_optional(&mut *open.tx).await?;
        let (recorded, done) = found.ok_or(Refusal::NotFound)?;
        if done { return Err(Refusal::Conflict.into()) }
        let confirmed = open.engine.credential_revoke(&open.checked, MailboxId(mailbox), CredentialId(credential)).await
            .is_ok_and(|answer| answer.sign_in_refused && answer.open_sessions == 0);
        let revision = match recorded {
            None => {
                sqlx::query("UPDATE hosted_credential SET revoked_at=clock_timestamp(), revoked_by=$4, revoked_revision=0 WHERE organization=$1 AND mailbox_id=$2 AND id=$3")
                    .bind(&open.who.organization).bind(mailbox).bind(credential).bind(open.who.id).execute(&mut *open.tx).await?;
                let revision = open.revise("hosting.credential.revoke", if confirmed { "active" } else { "target" }, None).await?;
                sqlx::query("UPDATE hosted_credential SET revoked_revision=$3 WHERE organization=$1 AND id=$2").bind(&open.who.organization).bind(credential).bind(revision)
                    .execute(&mut *open.tx).await?;
                revision
            }
            Some(revision) => {
                if confirmed {
                    sqlx::query("UPDATE hosting_revision SET state='active', activated_at=clock_timestamp() WHERE organization=$1 AND revision=$2 AND state='target'")
                        .bind(&open.who.organization).bind(revision).execute(&mut *open.tx).await?;
                }
                revision
            }
        };
        if confirmed {
            sqlx::query("UPDATE hosted_credential SET confirmed_at=clock_timestamp() WHERE organization=$1 AND id=$2").bind(&open.who.organization).bind(credential)
                .execute(&mut *open.tx).await?;
        }
        audit(&mut *open.tx, open.who, "hosting.credential.revoke", Some(mailbox), if confirmed { "confirmed" } else { "unconfirmed" }, Some(revision)).await?;
        open.tx.commit().await?;
        Ok(Revoked { confirmed, revision: number(revision) })
    }

    /// The credentials of a mailbox, without their hashes. Mail's own tables answer; no engine is asked.
    pub async fn credentials(&self, who: &Admitted, mailbox: Uuid) -> Result<Vec<HostedCredential>, Refused> {
        self.engine()?;
        let rows: Vec<(Uuid, bool, bool)> = sqlx::query_as("SELECT id, revoked_at IS NOT NULL, confirmed_at IS NOT NULL FROM hosted_credential
            WHERE organization=$1 AND mailbox_id=$2 ORDER BY issued_at, id").bind(&who.who.organization).bind(mailbox).fetch_all(self.db).await?;
        Ok(rows.into_iter().map(|(id, revoked, confirmed)| HostedCredential { id: CredentialId(id), revoked: revoked.then_some(confirmed) }).collect())
    }

    // Configuration revisions.

    /// The organization's revisions. Mail's own tables answer; no engine is asked.
    pub async fn revisions(&self, who: &Admitted) -> Result<Revisions, Refused> {
        self.engine()?;
        Ok(revisions(self.db, &who.who.organization).await?)
    }

    /// Asks the engine's status and records as active each pending revision that it shows in force. A target revision
    /// is never confirmed this way: only what recorded it can.
    pub async fn revisions_confirm(&self, who: &'a Admitted) -> Result<Revisions, Refused> {
        let mut open = self.open(who).await?;
        let status = open.engine.status(Reach::Organization(&open.checked)).await?;
        let pending: Vec<(i64, Option<i64>)> = sqlx::query_as("SELECT revision, engine_revision FROM hosting_revision WHERE organization=$1 AND state='pending'
            ORDER BY revision FOR UPDATE").bind(&open.who.organization).fetch_all(&mut *open.tx).await?;
        for (revision, engine_revision) in pending {
            if engine_revision.is_some_and(|engine_revision| in_force(&status, number(engine_revision))) {
                sqlx::query("UPDATE hosting_revision SET state='active', activated_at=clock_timestamp() WHERE organization=$1 AND revision=$2")
                    .bind(&open.who.organization).bind(revision).execute(&mut *open.tx).await?;
            }
        }
        let now = revisions(&mut *open.tx, &open.who.organization).await?;
        let settled = now.active == now.target;
        audit(&mut *open.tx, open.who, "hosting.revision.confirm", None, if settled { "active" } else { "pending" },
            now.active.as_ref().map(|active| stored(active.revision)).transpose()?).await?;
        open.tx.commit().await?;
        Ok(now)
    }

    // Status and diagnosis.

    /// The engine's status as this organization may see it.
    pub async fn status(&self, who: &Admitted) -> Result<Status, Refused> {
        let status = self.engine()?.status(Reach::Organization(&Checked::after(&who.who))).await?;
        audit(self.db, &who.who, "hosting.status.read", None, "success", None).await?;
        Ok(status)
    }

    /// Records a delivery the engine accepted for a mailbox, with the engine's own queue identifier if it has one. The
    /// organization is the mailbox's in Mail's tables, never the caller's word. No member asks for this: whatever
    /// takes mail from the engine does, so there is no actor and no audit record here.
    pub async fn delivery_record(&self, mailbox: MailboxId, delivery: DeliveryId, queue: Option<&str>) -> Result<(), Refused> {
        let engine = self.engine()?;
        let queue = queue.map(queue_identifier).transpose()?;
        let recorded = sqlx::query("INSERT INTO hosted_delivery (organization,id,mailbox_id,engine,engine_queue_id)
            SELECT organization,$2,id,$3,$4 FROM hosted_mailbox WHERE id=$1 AND removed_at IS NULL")
            .bind(mailbox.0).bind(delivery.0).bind(engine.describe().name).bind(queue).execute(self.db).await.map_err(taken_error)?;
        if recorded.rows_affected() == 1 { Ok(()) } else { Err(Refusal::NotFound.into()) }
    }

    /// Why a delivery was filed where it is. Only a delivery that Mail recorded for a mailbox of this organization is
    /// asked about, and an answer about another mailbox is not passed on.
    pub async fn diagnose(&self, who: &Admitted, delivery: Uuid) -> Result<Diagnosis, Refused> {
        let engine = self.engine()?;
        let mailbox: Option<Uuid> = sqlx::query_scalar("SELECT mailbox_id FROM hosted_delivery WHERE organization=$1 AND id=$2")
            .bind(&who.who.organization).bind(delivery).fetch_optional(self.db).await?;
        let mailbox = mailbox.ok_or(Refusal::NotFound)?;
        let diagnosis = engine.diagnose(&Checked::after(&who.who), DeliveryId(delivery)).await?;
        if diagnosis.mailbox != MailboxId(mailbox) || diagnosis.delivery != DeliveryId(delivery) { return Err(Refusal::Unavailable.into()) }
        audit(self.db, &who.who, "hosting.delivery.diagnose", Some(mailbox), "success", None).await?;
        Ok(diagnosis)
    }
}

// What an engine's adapter reads from this layer. Engine A renders its whole configuration from Mail's tables.

/// The hashes of the credentials being issued right now. `credential_issue` asks the engine before its transaction
/// commits, so an engine that needs the hash Mail keeps can not read the row yet.
static ISSUING: std::sync::Mutex<std::collections::BTreeMap<Uuid, String>> = std::sync::Mutex::new(std::collections::BTreeMap::new());
struct Issuing(Uuid);
impl Issuing {
    fn of(credential: Uuid, hash: &str) -> Issuing {
        ISSUING.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).insert(credential, hash.to_owned());
        Issuing(credential)
    }
}
impl Drop for Issuing {
    fn drop(&mut self) { ISSUING.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).remove(&self.0); }
}

/// The salted hash of a credential an engine is asked to issue, as `SCHEME` says: the one this layer is writing to
/// its table for that credential. Where this layer did not ask (the contract fixtures ask an engine directly), a hash
/// made the same way. An engine renders it and never sees another form of the secret at rest.
pub async fn credential_hash(credential: CredentialId, secret: &Credential) -> Result<String, Refusal> {
    let issuing = ISSUING.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).get(&credential.0).cloned();
    if let Some(hash) = issuing { return Ok(hash) }
    let mut salt = [0u8; 16];
    SystemRandom::new().fill(&mut salt).map_err(|_| Refusal::Unavailable)?;
    match hash_of(Credential::from(secret.expose()), salt).await { Ok((_, hash)) => Ok(hash), Err(_) => Err(Refusal::Unavailable) }
}

/// What Mail's tables hold for the server and for every organization, for an engine that is configured from them.
pub struct HeldAll { pub sensitivity: Sensitivity, pub blocked: Vec<String>, pub organizations: Vec<Held> }
/// `blocked` is the organization's own list, in its order.
pub struct Held { pub organization: String, pub domains: Vec<HeldDomain>, pub mailboxes: Vec<HeldMailbox>, pub blocked: Vec<String> }
/// `key` names the operator secret with the domain's DKIM key.
pub struct HeldDomain { pub name: String, pub verified: bool, pub disabled: bool, pub key: Option<String> }
/// `credential` is the one in use, with its hash. `revoking` are credentials whose revocation is recorded and that the
/// engine has not confirmed yet.
/// `blocked` is the list of the mailbox's member, in its order.
pub struct HeldMailbox { pub id: Uuid, pub address: String, pub account: Uuid, pub disabled: bool, pub credential: Option<(Uuid, String)>, pub revoking: Vec<Uuid>, pub blocked: Vec<String> }

/// The server's sensitivity and blocked senders, and every organization's domains with their DKIM key names, mailboxes,
/// credential hashes and blocked senders that are not removed, as one consistent reading.
/// No member asks for this: the adapter of the selected engine does, once, when it starts to configure the engine.
pub async fn held(db: &PgPool) -> Result<HeldAll, sqlx::Error> {
    let mut tx = db.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY").execute(&mut *tx).await?;
    let domains: Vec<(String, String, String, bool, Option<String>)> = sqlx::query_as("SELECT organization,name,verification,disabled,dkim_key FROM hosted_domain WHERE removed_at IS NULL ORDER BY organization,name")
        .fetch_all(&mut *tx).await?;
    let sensitivity: Option<String> = sqlx::query_scalar("SELECT sensitivity FROM hosting_server").fetch_optional(&mut *tx).await?;
    let server: Vec<String> = sqlx::query_scalar("SELECT entry FROM hosting_server_blocked ORDER BY position").fetch_all(&mut *tx).await?;
    let shared: Vec<(String, String)> = sqlx::query_as("SELECT organization,entry FROM hosted_blocked_organization ORDER BY organization,position").fetch_all(&mut *tx).await?;
    let personal: Vec<(Uuid, String)> = sqlx::query_as("SELECT mailbox_id,entry FROM hosted_blocked_personal ORDER BY organization,mailbox_id,position").fetch_all(&mut *tx).await?;
    let mailboxes: Vec<(String, Uuid, String, Uuid, bool)> = sqlx::query_as("SELECT m.organization, m.id, m.local_part || '@' || d.name, m.account, m.disabled FROM hosted_mailbox m
        JOIN hosted_domain d ON d.organization=m.organization AND d.id=m.domain_id WHERE m.removed_at IS NULL ORDER BY 1,3").fetch_all(&mut *tx).await?;
    let credentials: Vec<(Uuid, Uuid, String, bool)> = sqlx::query_as("SELECT mailbox_id, id, hash, revoked_at IS NOT NULL FROM hosted_credential WHERE confirmed_at IS NULL ORDER BY issued_at, id")
        .fetch_all(&mut *tx).await?;
    tx.commit().await?;
    let mut held: Vec<Held> = Vec::new();
    let of = |held: &mut Vec<Held>, organization: &str| -> usize {
        held.iter().position(|found| found.organization == organization).unwrap_or_else(|| { held.push(Held { organization: organization.to_owned(), domains: Vec::new(), mailboxes: Vec::new(), blocked: Vec::new() }); held.len() - 1 })
    };
    for (organization, name, verification, disabled, key) in domains { let at = of(&mut held, &organization); held[at].domains.push(HeldDomain { name, verified: verification == "verified", disabled, key }); }
    for (organization, entry) in shared { let at = of(&mut held, &organization); held[at].blocked.push(entry); }
    for (organization, id, address, account, disabled) in mailboxes {
        let at = of(&mut held, &organization);
        let credential = credentials.iter().find(|(mailbox, _, _, revoked)| *mailbox == id && !revoked).map(|(_, credential, hash, _)| (*credential, hash.clone()));
        let revoking = credentials.iter().filter(|(mailbox, _, _, revoked)| *mailbox == id && *revoked).map(|(_, credential, _, _)| *credential).collect();
        let blocked = personal.iter().filter(|(mailbox, _)| *mailbox == id).map(|(_, entry)| entry.clone()).collect();
        held[at].mailboxes.push(HeldMailbox { id, address, account, disabled, credential, revoking, blocked });
    }
    Ok(HeldAll { sensitivity: sensitivity.as_deref().and_then(sensitivity_named).unwrap_or(Sensitivity::Medium), blocked: server, organizations: held })
}

/// The revisions of an organization as `Revisions` defines them.
async fn revisions(db: impl sqlx::PgExecutor<'_>, organization: &str) -> Result<Revisions, sqlx::Error> {
    let rows: Vec<(i64, String, Vec<u8>)> = sqlx::query_as("SELECT revision, state, content_hash FROM hosting_revision WHERE organization=$1 ORDER BY revision")
        .bind(organization).fetch_all(db).await?;
    let of = |(revision, _, hash): &(i64, String, Vec<u8>)| Revision { revision: number(*revision), hash: hex(hash) };
    let confirmed = rows.iter().take_while(|(_, state, _)| state == "active").count();
    Ok(Revisions {
        target: rows.last().map(of),
        pending: rows[confirmed..].iter().rev().find(|(_, state, _)| state == "pending").map(of),
        active: confirmed.checked_sub(1).map(|last| of(&rows[last])),
    })
}
