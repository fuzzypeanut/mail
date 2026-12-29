//! Mail's own state for hosted mail (PRD 0093, Engine A first slice): hosted domains, mailboxes, credentials,
//! configuration revisions and delivery IDs, in Mail's PostgreSQL schema (migration 0016), and the only code that asks
//! an engine for them.
//!
//! - Mail's database is the authority. An engine is told through `engine::Engine`, with the proof of Authorization
//!   (`engine::Checked`) that `Admitted` holds. That proof is made only where Authorization answered for the hosting
//!   permission of one organization (`engine::proof`); every operation here acts on the proof's organization and checks
//!   each row it reads against it. An engine never decides who may do something.
//! - No engine is the default. Then every operation here is refused as `Refused::NoEngine` before a value is read, a
//!   row is written or anything is contacted (E-1).
//! - Input is made into the engine's typed values first (`Domain`, `Address`). Nothing takes configuration text.
//! - Mail's own record comes first, and is durable before an engine is asked (`Intent`). A change commits, in one
//!   transaction: its rows, its configuration revision as a target that is not in force, an intent that names the
//!   operation and its identifiers and nothing else, and an audit record. Only then is the engine asked. Its answer
//!   is recorded in a second transaction: the generation it acknowledged, and the intent as acknowledged. Until then
//!   the revision is not in force, and the organization's next change waits for it (`Refusal::Deferred`).
//! - What Mail refuses itself writes nothing. What the engine refuses is taken back: the rows as they were, the
//!   revision recorded as refused and never in force, and an audit record that says so.
//! - A crash or a failed commit at any point leaves either nothing, or an intent that `reconcile` replays: at the
//!   start of the service and whenever it is asked. Replaying asks the engine again, for the same operation: the proof
//!   names the intent's identifier and a hash of what is asked (`Intent::intended`), and an engine remembers the
//!   operations it applied (`engine::Ledger`). So the engine itself answers a repetition as applied, with the revision
//!   it runs. A refusal is never read as "already done": a conflict or "not found" is a refusal on the first question
//!   and on any later one, and the change is taken back. Replaying an intent that is acknowledged does nothing, so
//!   the reconciler can run twice, or beside a request.
//! - Each revision records the generation the engine acknowledged for it: the engine's own number for the change and
//!   the content hash of the revision that was made for it (`engine::Change`). The revision is active only while the
//!   engine's status shows in force, on every part, exactly that number with exactly that hash (`generation`,
//!   `proven`). A higher number alone proves nothing. A later generation counts only if Mail's own ordered record of
//!   this organization's revisions holds that number and hash for a later revision of the same organization. An engine
//!   that reports a number with other content, or goes back behind what it acknowledged, takes the revision out of
//!   force again. Pending never counts as in force (`Revisions`).
//! - A revocation fails closed at every step: once its intent is committed Mail refuses the credential itself,
//!   whether or not the engine was asked, answered or confirmed, and says which (`Revoked::confirmed`). Only the
//!   engine's confirmation counts as revoked (E-16), and a revocation never waits for another change.
//! - Taking access away (a revocation, disabling a domain or a mailbox, removing a mailbox) is in force only on the
//!   engine's own answer to that operation that sign-in is refused and no session is left. The generation in force
//!   says what the engine is configured with and proves neither, so it never makes such a change active. Until the
//!   engine says so the intent stays, Mail's tables stay closed, and the reconciler asks again.
//! - A new credential's secret exists only in memory. If the engine does not take the credential while Mail still holds
//!   the secret, the credential is withdrawn (recorded as revoked) rather than replayed: an intent never holds a secret.
//! - An audit record holds who, the kind of change, the identifier of the domain or mailbox, the revision and the
//!   result. A change has one when its intent is committed and one for each result that changes its state. Never an address, a domain name, a credential, a hash, message content or an engine's log line (E-17).
//! - A credential's secret is made here, handed to the engine in memory and returned sealed. Mail's tables keep a
//!   salted Argon2id hash only, in the form Dovecot checks.
//!
//! - The server's own values (the spam sensitivity, the server's blocked senders) belong to no organization and change
//!   the same way, with an intent of the server (`ServerIntent`, migration 0017): rows, the server's revision as a
//!   target, the intent and an audit record in one transaction, then the engine, then its answer. The intent is asked
//!   again under the server's proof and no other (`ServerChecked::replayed`), the server's next change waits for it,
//!   the reconciler replays it, and what the engine refuses is taken back from the value the change kept.
//!
//! - A withdrawal of access (a revocation, disabling a domain or a mailbox, removing a mailbox) is said to the engine
//!   as owed at the moment its intent is committed, before anything is waited for (`Engine::withdrawal_owed`), and
//!   its question takes the turn before every other change that waits (`Turn::first`). So a change that is slow at
//!   the engine does not keep the old access alive (E-16). The recovery (`recovering`) runs beside the service for
//!   as long as it runs: it asks first for every withdrawal that is not confirmed, then reconciles, and tries again
//!   after a pause that grows to a bound, with nobody asking. PRD 0093, piece 8c-20.
//!
//! Nothing calls this yet: the routes, screens and settings declarations are another piece, and they wait for the
//! platform permission that lets an administrator manage hosting.
#![allow(dead_code)]

use axum::http::HeaderMap;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use argon2::{Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version, password_hash::SaltString};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;
use crate::{App, Fault, secret::{Credential, Sealer}};
use crate::engine::{Address, Blocked, Change, Checked, content, CredentialId, DeliveryId, Diagnosis, Domain, Engine, Entry, Intended, KeyReference, Mailbox, MailboxId, Reach, Refusal,
    RevisionState, Scope, Sensitivity, ServerChecked, SignIn, Status, Withdrawal};

pub mod client;
pub mod moves;
#[cfg(test)]
mod tests;
#[cfg(test)]
pub mod shape;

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
    /// The reconciler only: an engine refused, with this reason, a change it had acknowledged, when it was asked for
    /// it again. That change's revision stays pending. Everything else was reconciled.
    Denied(Refusal),
}
impl From<Refusal> for Refused { fn from(refusal: Refusal) -> Refused { Refused::Because(refusal) } }
impl From<sqlx::Error> for Refused { fn from(_: sqlx::Error) -> Refused { Refused::Because(Refusal::Unavailable) } }

/// Proof that Authorization admitted this request to manage hosting for one organization. Every operation needs one.
/// It holds the `engine::Checked` that Authorization's decision made, and an engine is asked with that same proof:
/// nothing here makes a proof from an actor, a claim or an organization's name.
pub struct Admitted { proof: Checked }
impl Admitted {
    /// Asks Authorization, for this request only (`Checked::admit`). Provisional: which platform permission lets an
    /// administrator manage hosting is not decided, so the proof is for the most restrictive one Mail has for an
    /// organization (`Checked::PERMISSION`).
    pub async fn organization(app: &App, headers: &HeaderMap) -> Result<Admitted, Fault> { Ok(Admitted { proof: Checked::admit(app, headers).await? }) }
    pub fn proof(&self) -> &Checked { &self.proof }
    pub fn actor(&self) -> Uuid { self.proof.actor() }
    #[cfg(test)]
    pub fn synthetic(organization: &str, actor: Uuid) -> Admitted { Admitted { proof: Checked::synthetic(organization, actor) } }
}

/// Proof that Authorization admitted this request to manage hosting for the whole server: the spam sensitivity and
/// the server's blocked senders. Provisional like `Admitted`: the settings permission of a server administrator.
pub struct AdmittedServer { proof: ServerChecked }
impl AdmittedServer {
    /// Asks Authorization for the server's permission, for this request only (`ServerChecked::admit`).
    pub async fn server(app: &App, headers: &HeaderMap) -> Result<AdmittedServer, Fault> { Ok(AdmittedServer { proof: ServerChecked::admit(app, headers).await? }) }
    pub fn proof(&self) -> &ServerChecked { &self.proof }
    pub fn actor(&self) -> Uuid { self.proof.actor() }
    /// The administrator's own organization, which the audit record of a change of the server names.
    pub fn organization(&self) -> &str { self.proof.organization() }
    #[cfg(test)]
    pub fn synthetic(organization: &str, actor: Uuid) -> AdmittedServer { AdmittedServer { proof: ServerChecked::synthetic_of(organization, actor) } }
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

/// The configuration revisions of one organization, without those an engine refused and Mail took back. `target` is
/// the newest, what Mail's tables say. `active` is the one
/// in force: the newest up to which the engine confirmed every revision. `pending` is the newest one after it that the
/// engine has and has not confirmed. A pending or target revision is never in force.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Revisions { pub target: Option<Revision>, pub pending: Option<Revision>, pub active: Option<Revision> }

/// The operations that change what an engine hosts. Each has an intent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind { DomainAdd, DomainVerify, DomainDisable, DomainRemove, MailboxCreate, MailboxDisable, MailboxRestore, MailboxRemove, CredentialIssue, CredentialRevoke,
    BlockedOrganizationSet, BlockedPersonalSet, DkimSet }
impl Kind {
    const ALL: [Kind; 13] = [Kind::DomainAdd, Kind::DomainVerify, Kind::DomainDisable, Kind::DomainRemove, Kind::MailboxCreate, Kind::MailboxDisable,
        Kind::MailboxRestore, Kind::MailboxRemove, Kind::CredentialIssue, Kind::CredentialRevoke, Kind::BlockedOrganizationSet, Kind::BlockedPersonalSet, Kind::DkimSet];
    /// The name in the intent, the revision and the audit record.
    fn action(self) -> &'static str {
        match self {
            Kind::DomainAdd => "hosting.domain.add", Kind::DomainVerify => "hosting.domain.verify", Kind::DomainDisable => "hosting.domain.disable",
            Kind::DomainRemove => "hosting.domain.remove", Kind::MailboxCreate => "hosting.mailbox.create", Kind::MailboxDisable => "hosting.mailbox.disable",
            Kind::MailboxRestore => "hosting.mailbox.restore", Kind::MailboxRemove => "hosting.mailbox.remove", Kind::CredentialIssue => "hosting.credential.issue",
            Kind::CredentialRevoke => "hosting.credential.revoke", Kind::BlockedOrganizationSet => "hosting.blocked.organization.set",
            Kind::BlockedPersonalSet => "hosting.blocked.personal.set", Kind::DkimSet => "hosting.dkim.set",
        }
    }
    fn named(action: &str) -> Option<Kind> { Kind::ALL.into_iter().find(|kind| kind.action() == action) }
    /// A change that takes access away from users who may be signed in: disabling a domain, and disabling or removing a
    /// mailbox. (A revocation does too, and has its own answer: `engine::Revocation`.) That the engine runs the
    /// configuration without the access proves nothing about a session that is open. Such a change is in force only
    /// by the engine's own answer to this operation that it is finished, which an engine gives only when no session
    /// is left, and never by a generation alone.
    fn withdraws(self) -> bool { matches!(self, Kind::DomainDisable | Kind::MailboxDisable | Kind::MailboxRemove) }
    /// The names of those, for a query.
    fn withdrawals() -> Vec<String> { Kind::ALL.into_iter().filter(|kind| kind.withdraws()).map(|kind| kind.action().to_owned()).collect() }
    /// Takes the change back in Mail's tables, for an engine that refused it: the row as it was before ($1 the
    /// organization, $2 the domain or mailbox). A credential is withdrawn instead, and a list of blocked senders or the
    /// name of a DKIM key is put back from what the change kept of the value before it (`restore`).
    fn undo(self) -> Option<&'static str> {
        match self {
            Kind::DomainAdd => Some("UPDATE hosted_domain SET removed_at=clock_timestamp() WHERE organization=$1 AND id=$2"),
            Kind::DomainVerify => Some("UPDATE hosted_domain SET verification='unverified', verified_at=NULL WHERE organization=$1 AND id=$2"),
            Kind::DomainDisable => Some("UPDATE hosted_domain SET disabled=false WHERE organization=$1 AND id=$2"),
            Kind::DomainRemove => Some("UPDATE hosted_domain SET removed_at=NULL WHERE organization=$1 AND id=$2"),
            Kind::MailboxCreate => Some("UPDATE hosted_mailbox SET removed_at=clock_timestamp() WHERE organization=$1 AND id=$2"),
            Kind::MailboxDisable => Some("UPDATE hosted_mailbox SET disabled=false WHERE organization=$1 AND id=$2"),
            Kind::MailboxRestore => Some("UPDATE hosted_mailbox SET disabled=true WHERE organization=$1 AND id=$2"),
            Kind::MailboxRemove => Some("UPDATE hosted_mailbox SET removed_at=NULL WHERE organization=$1 AND id=$2"),
            Kind::CredentialIssue | Kind::CredentialRevoke | Kind::BlockedOrganizationSet | Kind::BlockedPersonalSet | Kind::DkimSet => None,
        }
    }
}

/// A committed intent to tell the engine about one change (migration 0016, `hosting_intent`): the organization, the
/// revision the change made, the operation, the identifier of the domain, mailbox or credential, and the administrator
/// whom Authorization admitted for it. No name, address, secret, hash or content: what the engine is told is read
/// from Mail's tables by the identifier when it is told. Only this module makes one, from a row it wrote under an
/// `Admitted` proof, which is why a replay may ask the engine in that administrator's name (`Checked::replayed`).
///
/// `desired` is the content hash of the organization's tables as the change left them, the one its revision records.
#[derive(Clone)]
pub struct Intent { organization: String, id: Uuid, revision: i64, kind: Kind, target: Uuid, actor: Uuid, desired: Vec<u8> }
impl Intent {
    pub fn organization(&self) -> &str { &self.organization }
    pub fn actor(&self) -> Uuid { self.actor }
    /// The operation as an engine is told of it: the intent's identifier, and one hash over the organization, the kind
    /// of change, its target, its revision and the content Mail wants after it. Every part is read from the committed
    /// rows, so a replay names exactly the operation the first question named, and an engine can tell that it is the
    /// same one (`engine::Ledger`). The hash gives away no name, address or secret.
    pub fn intended(&self) -> Intended {
        let mut hash = Sha256::new().chain_update(b"org.fuzzypeanut.mail.hosting.operation\0");
        let revision = self.revision.to_be_bytes();
        let parts: [&[u8]; 5] = [self.organization.as_bytes(), self.kind.action().as_bytes(), self.target.as_bytes(), &revision, &self.desired];
        for part in parts {
            hash.update(u64::try_from(part.len()).unwrap_or(u64::MAX).to_be_bytes());
            hash.update(part);
        }
        Intended { id: self.id, content: hash.finalize().into() }
    }
}
type IntentRow = (String, Uuid, i64, String, Uuid, Uuid, Vec<u8>);
const INTENT: &str = "hosting_intent.organization, hosting_intent.id, hosting_intent.revision, hosting_intent.operation, hosting_intent.target, hosting_intent.actor,
    (SELECT content_hash FROM hosting_revision WHERE hosting_revision.organization=hosting_intent.organization AND hosting_revision.revision=hosting_intent.revision)";
fn intent_of((organization, id, revision, operation, target, actor, desired): IntentRow) -> Result<Intent, Refused> {
    Ok(Intent { organization, id, revision, kind: Kind::named(&operation).ok_or(Refusal::Unavailable)?, target, actor, desired })
}

/// The two changes of the server's own values. Each has an intent of the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ServerKind { SensitivitySet, BlockedSet }
impl ServerKind {
    /// The name in the intent, the server's revision and the audit record.
    fn action(self) -> &'static str { match self { ServerKind::SensitivitySet => "hosting.sensitivity.set", ServerKind::BlockedSet => "hosting.blocked.server.set" } }
    fn named(action: &str) -> Option<ServerKind> { [ServerKind::SensitivitySet, ServerKind::BlockedSet].into_iter().find(|kind| kind.action() == action) }
}

/// A committed intent to tell the engine about one change of the server's own values (migration 0017,
/// `hosting_server_intent`): the server's revision the change made, the operation, and the administrator whom
/// Authorization admitted for it, with that administrator's own organization for the audit records. It belongs to no
/// organization and holds no value: what the engine is told is read from the server's tables when it is told. Only
/// this module makes one, from a row it wrote under an `AdmittedServer` proof, which is why a replay may ask the
/// engine under the server's proof in that administrator's name (`ServerChecked::replayed`).
///
/// `desired` is the content hash of the server's tables as the change left them, the one its revision records.
pub struct ServerIntent { id: Uuid, revision: i64, kind: ServerKind, actor: Uuid, administrator: String, desired: Vec<u8> }
impl ServerIntent {
    pub fn actor(&self) -> Uuid { self.actor }
    /// The administrator's own organization, for the audit record only. The intent is not that organization's.
    pub fn organization(&self) -> &str { &self.administrator }
    /// The operation as an engine is told of it, like `Intent::intended`: the intent's identifier, and one hash over
    /// the kind of change, the server's revision and the content Mail wants after it. The hash starts with a name of
    /// its own, so no organization's operation has it.
    pub fn intended(&self) -> Intended {
        let mut hash = Sha256::new().chain_update(b"org.fuzzypeanut.mail.hosting.server.operation\0");
        let revision = self.revision.to_be_bytes();
        let parts: [&[u8]; 3] = [self.kind.action().as_bytes(), &revision, &self.desired];
        for part in parts {
            hash.update(u64::try_from(part.len()).unwrap_or(u64::MAX).to_be_bytes());
            hash.update(part);
        }
        Intended { id: self.id, content: hash.finalize().into() }
    }
}
type ServerIntentRow = (Uuid, i64, String, Uuid, String, Vec<u8>);
const SERVER_INTENT: &str = "i.id, i.revision, i.operation, i.actor, i.administrator, (SELECT content_hash FROM hosting_server_revision r WHERE r.revision=i.revision)";
fn server_intent_of((id, revision, operation, actor, administrator, desired): ServerIntentRow) -> Result<ServerIntent, Refused> {
    Ok(ServerIntent { id, revision, kind: ServerKind::named(&operation).ok_or(Refusal::Unavailable)?, actor, administrator, desired })
}

/// What became of an intent when the engine was asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Settled {
    /// The engine has the change and runs the generation it acknowledged for it.
    Active,
    /// Recorded by Mail and not in force: the engine was not reached, or has it and does not run it everywhere yet.
    Pending,
    /// The engine refused it, and Mail took it back.
    Refused(Refusal),
}

/// What the running service writes of a run of the reconciler, where Mail writes its other operational failures: one
/// line, or none when everything is settled or no engine is selected. A count and the interface's fixed words for a
/// refusal; never an organization, a domain, an address or an identifier.
pub fn report(result: &Result<Reconciled, Refused>) -> Option<String> {
    match result {
        Ok(Reconciled { remaining: 0, .. }) | Err(Refused::NoEngine) => None,
        Ok(Reconciled { remaining, .. }) => Some(format!("mail hosting reconciler: {remaining} changes are not settled with the engine; each is asked for again with its organization's next change")),
        Err(Refused::Denied(refusal)) => Some(format!("mail hosting reconciler: the engine refused a change it had acknowledged ({}); the revision of that change stays pending", refusal.message())),
        Err(Refused::Because(refusal)) => Some(format!("mail hosting reconciler: stopped before it was done ({})", refusal.message())),
    }
}

/// What `reconcile` found and left. `remaining` counts the server's intents that are not settled too, when the
/// reconciler ran for everything.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reconciled { pub organizations: usize, pub remaining: u64 }

/// One at a time: asking the engine about an intent and recording its answer. A request and the reconciler, or two
/// requests, never interleave their questions to the engine. Provisional: one Mail service drives one engine.
/// A withdrawal of access takes the turn first: while one waits or asks, no other question begins, and the ones that
/// waited before it wait on (`Turn`).
static SETTLING: Turn = Turn::new();

/// The turn at the engine. `lock` is the turn of an ordinary change or of the reconciler, in the order of arrival.
/// `first` is the turn of a withdrawal of access: it waits only for the question that is being asked now, and every
/// `lock`, whenever it began to wait, comes after it.
struct Turn { one: tokio::sync::Mutex<()>, withdrawing: std::sync::atomic::AtomicUsize, passed: tokio::sync::Notify }
/// A withdrawal that waits for the turn or has it.
struct Withdrawing<'a>(&'a Turn);
impl Drop for Withdrawing<'_> {
    fn drop(&mut self) { if self.0.withdrawing.fetch_sub(1, std::sync::atomic::Ordering::SeqCst) == 1 { self.0.passed.notify_waiters() } }
}
/// The turn, until it is dropped.
struct Turned<'a> { _one: tokio::sync::MutexGuard<'a, ()>, _withdrawing: Option<Withdrawing<'a>> }
impl Turn {
    const fn new() -> Turn { Turn { one: tokio::sync::Mutex::const_new(()), withdrawing: std::sync::atomic::AtomicUsize::new(0), passed: tokio::sync::Notify::const_new() } }
    fn waiting(&self) -> bool { self.withdrawing.load(std::sync::atomic::Ordering::SeqCst) > 0 }
    async fn lock(&self) -> Turned<'_> {
        loop {
            let passed = self.passed.notified();
            tokio::pin!(passed);
            passed.as_mut().enable();
            if self.waiting() { passed.await; continue }
            let one = self.one.lock().await;
            // A withdrawal began to wait meanwhile: the turn is given up to it.
            if !self.waiting() { return Turned { _one: one, _withdrawing: None } }
        }
    }
    /// An ordinary turn that is waited for no longer than `wait`. Nothing was asked when it gives up.
    async fn lock_within(&self, wait: std::time::Duration) -> Option<Turned<'_>> { tokio::time::timeout(wait, self.lock()).await.ok() }
    async fn first(&self) -> Turned<'_> {
        self.withdrawing.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let withdrawing = Withdrawing(self);
        Turned { _one: self.one.lock().await, _withdrawing: Some(withdrawing) }
    }
}

/// How long a withdrawal of access that is ordered after an older change of the same mailbox or domain
/// (`Hosting::open_withdrawal`) waits for the turn to tell that change. Provisional: two seconds.
const ORDERED_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// Wakes the recovery (`recovering`) when a request left a withdrawal of access unconfirmed.
static RECOVER: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// What a change that takes access away withdraws, as Mail's tables name it: a credential of a mailbox, a mailbox,
/// or a domain. What the engine is told is owed (`Engine::withdrawal_owed`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Access { Credential(Uuid, Uuid), Mailbox(Uuid), Domain(Domain) }
impl Access {
    pub fn of(&self) -> Withdrawal<'_> {
        match self {
            Access::Credential(mailbox, credential) => Withdrawal::Credential(MailboxId(*mailbox), CredentialId(*credential)),
            Access::Mailbox(mailbox) => Withdrawal::Mailbox(MailboxId(*mailbox)),
            Access::Domain(domain) => Withdrawal::Domain(domain),
        }
    }
}
/// The access an operation withdraws, read from the rows of its target. None for an operation that withdraws none.
async fn access(db: &mut sqlx::PgConnection, organization: &str, operation: &str, target: Uuid) -> Result<Option<Access>, sqlx::Error> {
    Ok(match Kind::named(operation) {
        Some(Kind::CredentialRevoke) => sqlx::query_scalar("SELECT mailbox_id FROM hosted_credential WHERE organization=$1 AND id=$2").bind(organization).bind(target)
            .fetch_optional(&mut *db).await?.map(|mailbox| Access::Credential(mailbox, target)),
        Some(Kind::MailboxDisable | Kind::MailboxRemove) => Some(Access::Mailbox(target)),
        Some(Kind::DomainDisable) => sqlx::query_scalar::<_, String>("SELECT name FROM hosted_domain WHERE organization=$1 AND id=$2").bind(organization).bind(target)
            .fetch_optional(&mut *db).await?.and_then(|name| Domain::parse(&name).ok()).map(Access::Domain),
        _ => None,
    })
}

/// A withdrawal of access that is owed at the engine and whose end Mail has not recorded.
struct Fence { intent: Intent, access: Access }
/// Every fence of this process. A request sets one BEFORE it commits its withdrawal, so nothing that ends the request
/// (the client goes away, the answer to the commit is lost) comes between the commit and the engine's hold. Only two
/// things take a fence away: the withdrawal is settled (`Hosting::settle`), or Mail has read, after the request's
/// transaction was over, that no withdrawal is pending (`Hosting::doubted`). Until then the engine lets nothing run
/// on: what became of a commit is unknown to the safe side. Provisional, like `SETTLING`: one Mail service drives one engine.
static FENCES: std::sync::Mutex<Vec<Fence>> = std::sync::Mutex::new(Vec::new());
fn fences() -> std::sync::MutexGuard<'static, Vec<Fence>> { FENCES.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) }
/// The withdrawal is owed at the engine from here on. Said again for the same intent, it changes nothing.
fn fence(engine: &dyn Engine, who: &Checked, intent: &Intent, access: &Access) {
    let mut fences = fences();
    if !fences.iter().any(|fence| fence.intent.id == intent.id) { fences.push(Fence { intent: intent.clone(), access: access.clone() }) }
    engine.withdrawal_owed(who, access.of());
}
/// The withdrawal of this intent is owed no longer. The engine knows a withdrawal by what it takes away, so it is told
/// only when no other withdrawal of the same access is fenced. Both under one lock: a fence set meanwhile stays.
fn unfence(engine: &dyn Engine, who: &Checked, intent: &Intent, access: &Access) {
    let mut fences = fences();
    fences.retain(|fence| fence.intent.id != intent.id);
    if !fences.iter().any(|fence| fence.intent.organization == intent.organization && fence.access == *access) { engine.withdrawal_settled(who, access.of()) }
}
/// Wakes the recovery when a request that withdraws access ends before it has the engine's answer, dropped or failed.
struct Unanswered(bool);
impl Drop for Unanswered { fn drop(&mut self) { if self.0 { RECOVER.notify_one() } } }

/// Whether the organization has a pending change of this mailbox or domain that is not a credential's revocation: a
/// withdrawal of access to it is then ordered after that change (`Hosting::open_withdrawal`).
async fn depends(db: &mut sqlx::PgConnection, organization: &str, mailbox: Option<Uuid>, domain: Option<&Domain>) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT FROM hosting_intent i WHERE i.organization=$1 AND i.state='pending' AND i.operation<>$2
        AND (i.target=$3 OR i.target IN (SELECT id FROM hosted_domain WHERE organization=$1 AND name=$4)))")
        .bind(organization).bind(Kind::CredentialRevoke.action()).bind(mailbox).bind(domain.map(Domain::as_str)).fetch_one(db).await
}

/// The pauses of the recovery (`Hosting::recovering`). After a pass that left something unsettled it waits `first`,
/// then twice as long each time, up to `most`. After a pass that left nothing it waits `idle`, and begins at `first` again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pauses { pub first: std::time::Duration, pub most: std::time::Duration, pub idle: std::time::Duration }
/// Provisional: one second, doubled to thirty; a look every fifteen seconds when nothing is unsettled.
pub const PAUSES: Pauses = Pauses { first: std::time::Duration::from_secs(1), most: std::time::Duration::from_secs(30), idle: std::time::Duration::from_secs(15) };
impl Pauses {
    /// The pause after a pass, and the pause after the next one that leaves something unsettled.
    fn after(&self, settled: bool, next: std::time::Duration) -> (std::time::Duration, std::time::Duration) {
        if settled { (self.idle, self.first) } else { (next.min(self.most), (next * 2).min(self.most)) }
    }
}

/// Runs the recovery beside the service for as long as it runs (`Hosting::recovering`), supervised: a pass that ends
/// unexpectedly is written down and the recovery starts again. Without an engine it does nothing and ends.
pub fn recover(app: std::sync::Arc<App>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while app.engine.is_some() {
            let run = { let app = app.clone(); tokio::spawn(async move { Hosting::of(&app).recovering(PAUSES, |_| false).await }) };
            if run.await.is_ok() { return }
            eprintln!("mail hosting recovery: ended unexpectedly; it starts again");
            tokio::time::sleep(PAUSES.first).await;
        }
    })
}

/// Where a test stops the layer, as a crash or a failed commit would.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Step { IntentCommit = 1, AfterIntent = 2, AfterEngine = 3, AcknowledgementCommit = 4,
    /// The request of a withdrawal of access stands still, for a test that drops it there: before its commit, and
    /// between the commit and everything after it.
    Committing = 5, Committed = 6,
    /// The commit of a withdrawal of access is made and its answer is lost.
    CommitLost = 7 }

/// The hosting state of Mail and the engine the operator selected.
pub struct Hosting<'a> { db: &'a PgPool, engine: Option<&'a dyn Engine>, sealer: &'a Sealer, #[cfg(test)] breaks: std::sync::atomic::AtomicU8 }

/// A change in progress: the organization's row is locked, so its changes happen one after another.
struct Open<'a> { tx: Transaction<'static, Postgres>, checked: &'a Checked, installation: &'a str }

/// Records the next revision of an organization from what its tables say now, as a target: not in force.
async fn revise(db: &mut sqlx::PgConnection, organization: &str, operation: &str) -> Result<(i64, Vec<u8>), Refused> {
    let hash = content_hash(&mut *db, organization).await?;
    let revision: i64 = sqlx::query_scalar("UPDATE hosting_organization SET revision=revision+1 WHERE organization=$1 RETURNING revision")
        .bind(organization).fetch_one(&mut *db).await?;
    sqlx::query("INSERT INTO hosting_revision (organization,revision,state,content_hash,operation) VALUES ($1,$2,'target',$3,$4)")
        .bind(organization).bind(revision).bind(&hash).bind(operation).execute(&mut *db).await?;
    Ok((revision, hash))
}

/// The generation to record for a change the engine answered as applied, and whether it is in force now: the engine
/// said active and its status shows exactly the number and the hash it acknowledged. Only the engine's own answer for
/// this operation gives a generation. A refusal never does, whatever it is: a conflict on the first question is a
/// conflict, and an engine that is asked twice for one operation answers the second time as applied (`engine::Ledger`).
fn acknowledgement(change: crate::engine::Change, generation: Option<(u64, [u8; 32])>) -> ((u64, Option<[u8; 32]>), bool) {
    ((change.revision, change.hash), change.state == RevisionState::Active && change.hash.is_some_and(|hash| generation == Some((change.revision, hash))))
}

/// Creates or locks the organization's row, which orders its changes.
async fn lock(db: &mut sqlx::PgConnection, organization: &str) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO hosting_organization (organization) VALUES ($1) ON CONFLICT (organization) DO UPDATE SET organization=excluded.organization")
        .bind(organization).execute(db).await.map(|_| ())
}

fn stored(value: u64) -> Result<i64, Refused> { i64::try_from(value).map_err(|_| Refused::Because(Refusal::Unavailable)) }
fn number(value: i64) -> u64 { u64::try_from(value).unwrap_or_default() }
fn number_of(value: i64) -> u64 { number(value) }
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

/// Whether a secret is the one a stored hash was made from, checked off the request's thread. For an engine that
/// presents to its programs only what Mail's own tables say they hold.
pub(crate) async fn credential_verified(secret: &Credential, hash: &str) -> bool {
    let (secret, hash) = (Credential::from(secret.expose()), hash.to_owned());
    tokio::task::spawn_blocking(move || verified(&secret, &hash)).await.unwrap_or(false)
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
async fn audit(db: impl sqlx::PgExecutor<'_>, who: &Checked, action: &str, target: Option<Uuid>, outcome: &str, revision: Option<i64>) -> Result<(), sqlx::Error> {
    audit_of(db, who.organization(), who.actor(), action, target, outcome, revision).await
}
/// The same for a change of the server, under the administrator's own organization.
async fn audit_of(db: impl sqlx::PgExecutor<'_>, organization: &str, actor: Uuid, action: &str, target: Option<Uuid>, outcome: &str, revision: Option<i64>) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO mail_audit (organization,actor,action,target,outcome,revision) VALUES ($1,$2,$3,$4,$5,$6)")
        .bind(organization).bind(actor).bind(action).bind(target).bind(outcome).bind(revision).execute(db).await?;
    Ok(())
}

/// Puts back the list of blocked senders or the name of a DKIM key that a refused change replaced, from the rows the
/// change kept of the value before it (`hosting_intent_before`), and removes those rows. For an intent that settled
/// any other way it only removes them.
async fn restore(db: &mut sqlx::PgConnection, intent: &Intent, refused: bool) -> Result<(), Refused> {
    if refused {
        match intent.kind {
            Kind::BlockedOrganizationSet => {
                sqlx::query("DELETE FROM hosted_blocked_organization WHERE organization=$1").bind(&intent.organization).execute(&mut *db).await?;
                sqlx::query("INSERT INTO hosted_blocked_organization (organization,position,entry) SELECT organization,position,value FROM hosting_intent_before WHERE organization=$1 AND id=$2")
                    .bind(&intent.organization).bind(intent.id).execute(&mut *db).await?;
            }
            Kind::BlockedPersonalSet => {
                sqlx::query("DELETE FROM hosted_blocked_personal WHERE organization=$1 AND mailbox_id=$2").bind(&intent.organization).bind(intent.target).execute(&mut *db).await?;
                sqlx::query("INSERT INTO hosted_blocked_personal (organization,mailbox_id,position,entry) SELECT organization,$3,position,value FROM hosting_intent_before WHERE organization=$1 AND id=$2")
                    .bind(&intent.organization).bind(intent.id).bind(intent.target).execute(&mut *db).await?;
            }
            Kind::DkimSet => {
                sqlx::query("UPDATE hosted_domain SET dkim_key=(SELECT value FROM hosting_intent_before WHERE organization=$1 AND id=$3 AND position=0) WHERE organization=$1 AND id=$2")
                    .bind(&intent.organization).bind(intent.target).bind(intent.id).execute(&mut *db).await?;
            }
            _ => {}
        }
    }
    sqlx::query("DELETE FROM hosting_intent_before WHERE organization=$1 AND id=$2").bind(&intent.organization).bind(intent.id).execute(&mut *db).await?;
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

/// Creates or locks the server's one row, which orders the server's changes.
async fn lock_server(db: &mut sqlx::PgConnection) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO hosting_server (id) VALUES (true) ON CONFLICT (id) DO UPDATE SET id=excluded.id").execute(db).await.map(|_| ())
}

/// A change of the server in progress: the server's one row is locked, so its changes happen one after another.
struct OpenServer<'a> { tx: Transaction<'static, Postgres>, checked: &'a ServerChecked }
impl OpenServer<'_> {
    /// The end of what a change of the server writes before the engine hears of it: its revision in the server's own
    /// numbering as a target, its intent and an audit record (who, what kind of change, the revision; never a value).
    /// Nothing is committed here.
    async fn intend(&mut self, kind: ServerKind) -> Result<ServerIntent, Refused> {
        let desired = server_hash(&mut self.tx).await?;
        let revision: i64 = sqlx::query_scalar("UPDATE hosting_server SET revision=revision+1 RETURNING revision").fetch_one(&mut *self.tx).await?;
        sqlx::query("INSERT INTO hosting_server_revision (revision,state,content_hash,operation) VALUES ($1,'target',$2,$3)")
            .bind(revision).bind(&desired).bind(kind.action()).execute(&mut *self.tx).await?;
        let intent = ServerIntent { id: Uuid::new_v4(), revision, kind, actor: self.checked.actor(), administrator: self.checked.organization().to_owned(), desired };
        sqlx::query("INSERT INTO hosting_server_intent (id,revision,operation,actor,administrator) VALUES ($1,$2,$3,$4,$5)")
            .bind(intent.id).bind(revision).bind(kind.action()).bind(intent.actor).bind(&intent.administrator).execute(&mut *self.tx).await?;
        audit_of(&mut *self.tx, &intent.administrator, intent.actor, kind.action(), None, "intent", Some(revision)).await?;
        Ok(intent)
    }

    /// Keeps the value a change of the server replaced, with its intent and until the intent is settled, so that an
    /// engine's refusal can be taken back (`restore_server`).
    async fn before(&mut self, intent: &ServerIntent, values: &[String]) -> Result<(), Refused> {
        sqlx::query("INSERT INTO hosting_server_intent_before (id,position,value) SELECT $1, ordinality - 1, value FROM unnest($2::text[]) WITH ORDINALITY AS t(value, ordinality)")
            .bind(intent.id).bind(values).execute(&mut *self.tx).await?;
        Ok(())
    }
}

/// Puts back the sensitivity or the server's list that a refused change replaced, from the rows the change kept of
/// the value before it (`hosting_server_intent_before`), and removes those rows. For an intent that settled any
/// other way it only removes them.
async fn restore_server(db: &mut sqlx::PgConnection, intent: &ServerIntent, refused: bool) -> Result<(), Refused> {
    if refused {
        match intent.kind {
            ServerKind::SensitivitySet => {
                let before: Option<String> = sqlx::query_scalar("SELECT value FROM hosting_server_intent_before WHERE id=$1 AND position=0").bind(intent.id).fetch_optional(&mut *db).await?;
                // Without the value before, nothing is known to put back, and the change can not be taken back here.
                let before = before.filter(|name| sensitivity_named(name).is_some()).ok_or(Refusal::Unavailable)?;
                sqlx::query("UPDATE hosting_server SET sensitivity=$1").bind(before).execute(&mut *db).await?;
            }
            ServerKind::BlockedSet => {
                sqlx::query("DELETE FROM hosting_server_blocked").execute(&mut *db).await?;
                sqlx::query("INSERT INTO hosting_server_blocked (position,entry) SELECT position,value FROM hosting_server_intent_before WHERE id=$1").bind(intent.id).execute(&mut *db).await?;
            }
        }
    }
    sqlx::query("DELETE FROM hosting_server_intent_before WHERE id=$1").bind(intent.id).execute(&mut *db).await?;
    Ok(())
}

/// `proven` for a revision of the server: the generation in force is the one the engine acknowledged for it, or a
/// later one that the server's own ordered record holds, number and hash, for a later revision of the server. An
/// organization's record proves nothing about the server, and a higher number alone proves nothing.
async fn proven_server(db: &mut sqlx::PgConnection, revision: i64, acknowledged: (u64, Option<[u8; 32]>), generation: &(u64, [u8; 32])) -> Result<Proven, Refused> {
    let (number, hash) = generation;
    if *number == acknowledged.0 { return Ok(if acknowledged.1.as_ref() == Some(hash) { Proven::Exact } else { Proven::No }) }
    if *number < acknowledged.0 { return Ok(Proven::No) }
    let recorded: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM hosting_server_revision WHERE revision>$1 AND engine_revision=$2 AND engine_hash=$3)")
        .bind(revision).bind(stored(*number)?).bind(hash.as_slice()).fetch_one(&mut *db).await?;
    Ok(if recorded { Proven::Superseded } else { Proven::No })
}

/// `settle_pending` for the server: each pending revision of the server that the generation in force proves is
/// active, and one recorded as active whose own generation is ahead of the one in force, or has its number with
/// other content, is pending again. A revision without an acknowledged hash is never proven.
async fn settle_pending_server(db: &mut sqlx::PgConnection, generation: &(u64, [u8; 32])) -> Result<(), Refused> {
    let (number, hash) = generation;
    sqlx::query("UPDATE hosting_server_revision SET state='pending', activated_at=NULL WHERE state='active' AND engine_hash IS NOT NULL
        AND (engine_revision>$1 OR (engine_revision=$1 AND engine_hash<>$2))").bind(stored(*number)?).bind(hash.as_slice()).execute(&mut *db).await?;
    let pending: Vec<(i64, i64, Vec<u8>)> = sqlx::query_as("SELECT revision, engine_revision, engine_hash FROM hosting_server_revision
        WHERE state='pending' AND engine_revision IS NOT NULL AND engine_hash IS NOT NULL ORDER BY revision FOR UPDATE").fetch_all(&mut *db).await?;
    for (revision, engine_revision, engine_hash) in pending {
        let acknowledged = (number_of(engine_revision), <[u8; 32]>::try_from(engine_hash).ok());
        if proven_server(&mut *db, revision, acknowledged, generation).await? == Proven::No { continue }
        sqlx::query("UPDATE hosting_server_revision SET state='active', activated_at=clock_timestamp() WHERE revision=$1 AND state='pending'").bind(revision).execute(&mut *db).await?;
    }
    Ok(())
}

fn state_name(state: RevisionState) -> &'static str { match state { RevisionState::Active => "active", RevisionState::Pending => "pending" } }

/// Whether the engine's status shows exactly this revision of its own in force on every part. A higher number is
/// another revision, and says nothing about this one.
fn in_force(status: &Status, engine_revision: u64) -> bool {
    status.healthy && status.active_revision == engine_revision && status.pending_revision.is_none_or(|pending| pending > engine_revision)
        && !status.parts.is_empty() && status.parts.iter().all(|part| part.healthy && part.revision == status.active_revision)
}

/// The generation an engine's status shows in force: its number and the one content hash that every part reports for
/// it. None while the parts disagree, a part is unhealthy or a hash is not 32 bytes in hexadecimal.
fn generation(status: &Status) -> Option<(u64, [u8; 32])> {
    if !in_force(status, status.active_revision) { return None }
    let hash = &status.parts.first()?.hash;
    if !status.parts.iter().all(|part| &part.hash == hash) { return None }
    Some((status.active_revision, content(hash)?))
}

/// What a generation in force proves about a change. `acknowledged` is what the engine answered for the change: its
/// own number for it and the content hash of the revision it made for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Proven {
    /// The engine runs exactly the revision it acknowledged for the change: the same number and the same content hash.
    Exact,
    /// The engine runs a later generation that Mail's ordered record of the organization holds, number and hash, as
    /// acknowledged for a later revision of the same organization. That later desired state includes this change,
    /// and an engine makes each revision from the one before.
    Superseded,
    No,
}

/// Compares a generation in force with what the engine acknowledged for one revision of the organization and with
/// Mail's ordered record of the organization's revisions. A number is never enough: the number and the hash must be
/// the change's own, or those Mail recorded for a later revision.
async fn proven(db: &mut sqlx::PgConnection, organization: &str, revision: i64, acknowledged: (u64, Option<[u8; 32]>), generation: Option<&(u64, [u8; 32])>) -> Result<Proven, Refused> {
    let Some((number, hash)) = generation else { return Ok(Proven::No) };
    if *number == acknowledged.0 && acknowledged.1.as_ref() == Some(hash) { return Ok(Proven::Exact) }
    // The number in force may be under the acknowledged one, or be it with other content: an engine that lost its
    // revisions (a restore, a new volume) numbers from the beginning again. What proves is the order of Mail's record.
    let recorded: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM hosting_revision WHERE organization=$1 AND revision>$2 AND engine_revision=$3 AND engine_hash=$4)")
        .bind(organization).bind(revision).bind(stored(*number)?).bind(hash.as_slice()).fetch_one(&mut *db).await?;
    Ok(if recorded { Proven::Superseded } else { Proven::No })
}

/// Records as active each pending revision of the organization that the generation in force proves. And the other
/// way: a revision recorded as active whose own generation is ahead of the one in force, or has the number in force
/// with other content, is not in force any more and is pending again. A change that takes access away is never made
/// active here: a generation says what the engine is configured with, not that sessions ended (`Kind::withdraws`).
/// The engine is asked for that change again (`again`).
async fn settle_pending(db: &mut sqlx::PgConnection, organization: &str, generation: Option<&(u64, [u8; 32])>) -> Result<(), Refused> {
    let Some((number, hash)) = generation else { return Ok(()) };
    sqlx::query("UPDATE hosting_revision SET state='pending', activated_at=NULL WHERE organization=$1 AND state='active' AND engine_hash IS NOT NULL
        AND (engine_revision>$2 OR (engine_revision=$2 AND engine_hash<>$3))").bind(organization).bind(stored(*number)?).bind(hash.as_slice()).execute(&mut *db).await?;
    let pending: Vec<(i64, i64, Option<Vec<u8>>)> = sqlx::query_as("SELECT revision, engine_revision, engine_hash FROM hosting_revision
        WHERE organization=$1 AND state='pending' AND engine_revision IS NOT NULL AND operation<>ALL($2) ORDER BY revision FOR UPDATE")
        .bind(organization).bind(Kind::withdrawals()).fetch_all(&mut *db).await?;
    for (revision, engine_revision, engine_hash) in pending {
        let acknowledged = (number_of(engine_revision), engine_hash.and_then(|hash| <[u8; 32]>::try_from(hash).ok()));
        if proven(&mut *db, organization, revision, acknowledged, generation).await? == Proven::No { continue }
        sqlx::query("UPDATE hosting_revision SET state='active', activated_at=clock_timestamp() WHERE organization=$1 AND revision=$2 AND state='pending'")
            .bind(organization).bind(revision).execute(&mut *db).await?;
    }
    // An account of Mail's own client that waited for a revision goes on when it is in force (`client::follow`).
    client::follow(&mut *db, organization).await?;
    Ok(())
}

impl Open<'_> {
    /// The end of what a change writes before the engine hears of it: its revision as a target, its intent and an
    /// audit record. Nothing is committed here. `audited` is the domain or mailbox the audit record names.
    async fn intend(&mut self, kind: Kind, target: Uuid, audited: Option<Uuid>, outstanding: bool) -> Result<Intent, Refused> {
        let organization = self.checked.organization();
        // Under the lock of the organization's row, which a move takes for its hold and its switch as well.
        moves::admits(&mut self.tx, organization, self.installation, kind, target).await?;
        let (revision, desired) = revise(&mut self.tx, organization, kind.action()).await?;
        let intent = Intent { organization: organization.to_owned(), id: Uuid::new_v4(), revision, kind, target, actor: self.checked.actor(), desired };
        sqlx::query("INSERT INTO hosting_intent (organization,id,revision,operation,target,actor,outstanding) VALUES ($1,$2,$3,$4,$5,$6,$7)")
            .bind(organization).bind(intent.id).bind(revision).bind(kind.action()).bind(target).bind(intent.actor).bind(outstanding).execute(&mut *self.tx).await?;
        audit(&mut *self.tx, self.checked, kind.action(), audited, "intent", Some(revision)).await?;
        // Mail's own client on a hosted mailbox stops with the commit of the change that takes its access away,
        // before the engine is asked (`client::follow`).
        client::follow(&mut *self.tx, organization).await?;
        Ok(intent)
    }

    /// Keeps the value a change of a list or a key name replaced, with its intent and until the intent is settled, so
    /// that an engine's refusal can be taken back (`restore`).
    async fn before(&mut self, intent: &Intent, values: &[String]) -> Result<(), Refused> {
        sqlx::query("INSERT INTO hosting_intent_before (organization,id,position,value) SELECT $1, $2, ordinality - 1, value FROM unnest($3::text[]) WITH ORDINALITY AS t(value, ordinality)")
            .bind(&intent.organization).bind(intent.id).bind(values).execute(&mut *self.tx).await?;
        Ok(())
    }

    /// A domain of this organization that is not removed, locked: its identifier, whether it is verified and disabled.
    async fn domain(&mut self, domain: &Domain) -> Result<(Uuid, bool, bool), Refused> {
        let found: Option<(String, Uuid, String, bool)> = sqlx::query_as("SELECT organization,id,verification,disabled FROM hosted_domain
            WHERE organization=$1 AND name=$2 AND removed_at IS NULL FOR UPDATE").bind(self.checked.organization()).bind(domain.as_str())
            .fetch_optional(&mut *self.tx).await?;
        let (organization, id, verification, disabled) = found.ok_or(Refusal::NotFound)?;
        // The row's own organization, checked against the proof: the query is not the only thing that keeps them apart.
        self.checked.admits(Scope::Organization(&organization))?;
        Ok((id, verification == "verified", disabled))
    }

    /// A mailbox of this organization that is not removed, locked: its member and whether it is disabled.
    async fn mailbox(&mut self, mailbox: Uuid) -> Result<(Uuid, bool), Refused> {
        let found: Option<(String, Uuid, bool)> = sqlx::query_as("SELECT organization,account,disabled FROM hosted_mailbox WHERE organization=$1 AND id=$2 AND removed_at IS NULL FOR UPDATE")
            .bind(self.checked.organization()).bind(mailbox).fetch_optional(&mut *self.tx).await?;
        let (organization, account, disabled) = found.ok_or(Refusal::NotFound)?;
        self.checked.admits(Scope::Organization(&organization))?;
        Ok((account, disabled))
    }
}

impl<'a> Hosting<'a> {
    pub fn of(app: &'a App) -> Hosting<'a> { Hosting::new(&app.db, app.engine.as_deref(), &app.sealer) }
    pub fn new(db: &'a PgPool, engine: Option<&'a dyn Engine>, sealer: &'a Sealer) -> Hosting<'a> {
        Hosting { db, engine, sealer, #[cfg(test)] breaks: std::sync::atomic::AtomicU8::new(0) }
    }
    /// For tests: the layer stops at this step from now on, as if the service died or the database refused the commit.
    #[cfg(test)]
    pub fn breaking(&self, step: Option<Step>) { self.breaks.store(step.map_or(0, |step| step as u8), std::sync::atomic::Ordering::SeqCst) }
    fn reached(&self, step: Step) -> Result<(), Refused> {
        #[cfg(test)]
        if self.breaks.load(std::sync::atomic::Ordering::SeqCst) == step as u8 { return Err(Refusal::Unavailable.into()) }
        let _ = step;
        Ok(())
    }

    /// For tests: a request stands still at this step until it is dropped.
    async fn halted(&self, step: Step) {
        #[cfg(test)]
        if self.breaks.load(std::sync::atomic::Ordering::SeqCst) == step as u8 { std::future::pending::<()>().await }
        let _ = step;
    }
    /// The commit of a withdrawal of access: owed at the engine first, then committed. The caller holds `Unanswered`,
    /// so a request that is dropped anywhere in here wakes the recovery. A commit without an answer may have been made:
    /// the withdrawal stays owed until Mail has read what became of it, here if the database answers now, or in the
    /// recovery.
    async fn committed(&self, who: &Checked, tx: Transaction<'static, Postgres>, intent: &Intent, access: &Access) -> Result<(), Refused> {
        let engine = self.engine()?;
        fence(engine, who, intent, access);
        self.halted(Step::Committing).await;
        let made = match tx.commit().await { Ok(()) => { self.halted(Step::Committed).await; self.reached(Step::CommitLost) } Err(error) => Err(error.into()) };
        if made.is_err() { let _ = self.doubted(engine, intent, access).await; }
        made
    }

    /// What became of a withdrawal that is owed at the engine: with no pending intent of it in Mail's tables it was
    /// never committed, or is settled, and is owed no longer. A pending one stays owed until it is settled. The
    /// organization's row is locked first, which the withdrawal's own transaction holds until it is over: what is read
    /// then is final. Without an answer in time nothing changes.
    async fn doubted(&self, engine: &dyn Engine, intent: &Intent, access: &Access) -> Result<(), Refused> {
        let mut tx = self.db.begin().await?;
        sqlx::query("SET LOCAL lock_timeout='1s'").execute(&mut *tx).await?;
        sqlx::query("SELECT FROM hosting_organization WHERE organization=$1 FOR UPDATE").bind(&intent.organization).execute(&mut *tx).await?;
        let pending: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM hosting_intent WHERE organization=$1 AND id=$2 AND state='pending')")
            .bind(&intent.organization).bind(intent.id).fetch_one(&mut *tx).await?;
        if !pending { unfence(engine, &Checked::replayed(intent), intent, access) }
        tx.rollback().await?;
        Ok(())
    }
    /// `doubted` for every fence (or those of one organization). One that can not be read keeps the engine held, and
    /// is the result; the others are gone through all the same.
    async fn doubts(&self, only: Option<&str>) -> Result<(), Refused> {
        let engine = self.engine()?;
        let owed: Vec<(Intent, Access)> = fences().iter().filter(|fence| only.is_none_or(|only| fence.intent.organization == only)).map(|fence| (fence.intent.clone(), fence.access.clone())).collect();
        let mut failed = None;
        for (intent, access) in owed { if let Err(refused) = self.doubted(engine, &intent, &access).await { failed.get_or_insert(refused); } }
        failed.map_or(Ok(()), Err)
    }

    /// The selected engine. Asked first by every operation, before input is read or the database is reached.
    fn engine(&self) -> Result<&'a dyn Engine, Refused> { self.engine.ok_or(Refused::NoEngine) }

    /// Begins a change. `ordered`: the change waits for the organization's earlier changes to reach the engine, so the
    /// engine hears them in the order of their revisions. A revocation does not wait.
    async fn open(&self, who: &'a Admitted, ordered: bool) -> Result<Open<'a>, Refused> { self.opening(who, ordered, None).await }
    /// Tells the engine the organization's earlier changes, before a question whose answer depends on them. Deferred if one
    /// still waits. A revocation is not one of them, as in `opening`. Nothing is locked: `opening` looks again.
    async fn told_first(&self, who: &'a Admitted) -> Result<(), Refused> {
        let waiting = || sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT FROM hosting_intent WHERE organization=$1 AND state='pending' AND operation<>$2)")
            .bind(who.proof.organization()).bind(Kind::CredentialRevoke.action()).fetch_one(self.db);
        if !waiting().await? { return Ok(()) }
        let _ = self.replay(who.proof.organization()).await;
        if waiting().await? { return Err(Refusal::Deferred.into()) }
        Ok(())
    }
    /// `within`: the turn to tell the earlier changes is waited for no longer than this; then the change is deferred
    /// with nothing written.
    async fn opening(&self, who: &'a Admitted, ordered: bool, within: Option<std::time::Duration>) -> Result<Open<'a>, Refused> {
        let installation = self.engine()?.installation();
        // A proof that covers no organization opens nothing.
        who.proof.admits(who.proof.scope())?;
        // An earlier change the engine has not heard of is told first, if the engine can be reached now. With none
        // there is nothing to tell and nothing to wait for: a change that takes access away is then committed, and
        // owed at the engine, without waiting for the turn of another organization's change.
        if ordered {
            let unsettled: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM hosting_intent WHERE organization=$1 AND state='pending')").bind(who.proof.organization()).fetch_one(self.db).await?;
            if unsettled {
                match within {
                    None => { let _ = self.replay(who.proof.organization()).await; }
                    Some(wait) => {
                        let Some(_turn) = SETTLING.lock_within(wait).await else { return Err(Refusal::Deferred.into()) };
                        let _ = self.replaying(who.proof.organization()).await;
                    }
                }
            }
        }
        let mut tx = self.db.begin().await?;
        // A refusal rolls a new row back with everything else.
        lock(&mut tx, who.proof.organization()).await?;
        if ordered {
            let waiting: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM hosting_intent WHERE organization=$1 AND state='pending' AND operation<>$2)")
                .bind(who.proof.organization()).bind(Kind::CredentialRevoke.action()).fetch_one(&mut *tx).await?;
            if waiting { return Err(Refusal::Deferred.into()) }
        }
        Ok(Open { tx, checked: &who.proof, installation })
    }

    /// Begins a withdrawal of access (a mailbox or a domain disabled, a mailbox removed). Like a revocation it does not
    /// wait: its intent is committed, and owed at the engine, whatever else the organization has pending, and the
    /// engine is asked for it before those changes (it defers them while a withdrawal is owed). One case can not go
    /// that way: an older change of the same mailbox or domain that the engine has not heard of. The withdrawal's
    /// outcome depends on it (the engine would not find what it is to disable, or a restoration replayed later would
    /// undo it), and the engine can not be told of it while a withdrawal is owed. That one is ordered like every
    /// other change: the older change is told first, and the withdrawal is deferred, with nothing committed, if it
    /// can not be.
    async fn open_withdrawal(&self, who: &'a Admitted, mailbox: Option<Uuid>, domain: Option<&Domain>) -> Result<(Open<'a>, bool), Refused> {
        self.engine()?;
        who.proof.admits(who.proof.scope())?;
        let mut db = self.db.acquire().await?;
        let depends = depends(&mut db, who.proof.organization(), mailbox, domain).await?;
        drop(db);
        // The request does not wait for the turn without a limit: it is answered, as deferred, when the turn to tell
        // the older change does not come within `ORDERED_WAIT`.
        Ok((self.opening(who, depends, depends.then_some(ORDERED_WAIT)).await?, depends))
    }

    /// Commits what a change wrote, then asks the engine and records its answer.
    async fn told(&self, mut open: Open<'a>, intent: Intent, secret: Option<&Credential>) -> Result<Changed, Refused> {
        // What a change that takes access away withdraws is read with the change, before the commit, and is owed at the
        // engine before the commit (`committed`): nothing can end this request between the two.
        let withdrawn = access(&mut open.tx, &intent.organization, intent.kind.action(), intent.target).await?;
        let who = open.checked;
        self.reached(Step::IntentCommit)?;
        let mut unanswered = Unanswered(withdrawn.is_some());
        match &withdrawn { Some(access) => self.committed(who, open.tx, &intent, access).await?, None => open.tx.commit().await? }
        self.reached(Step::AfterIntent)?;
        let settled = match &withdrawn {
            Some(access) => self.withdrawing(who, &intent, access).await?,
            None => {
                let settled = { let _turn = SETTLING.lock().await; self.settle(&intent, secret, true).await };
                self.followed(&intent.organization).await;
                settled?
            }
        };
        unanswered.0 = false;
        let revision = number(intent.revision);
        match settled {
            Settled::Active => Ok(Changed { revision, state: RevisionState::Active }),
            Settled::Pending => Ok(Changed { revision, state: RevisionState::Pending }),
            Settled::Refused(refusal) => Err(refusal.into()),
        }
    }

    /// A withdrawal of access whose intent a request just committed, under that request's proof. It is owed at the
    /// engine already, from before the commit (`committed`), and here for one that an earlier request committed: an engine that lets its programs run only while Mail
    /// renews their leases renews none from here on, whatever holds the turn and for however long. Then the
    /// withdrawal is asked for before every other change that waits. It is owed no longer only when Mail's record of
    /// it is settled (`settle`); left unconfirmed, the recovery is woken to ask again.
    async fn withdrawing(&self, who: &Checked, intent: &Intent, access: &Access) -> Result<Settled, Refused> {
        who.admits(Scope::Organization(&intent.organization))?;
        fence(self.engine()?, who, intent, access);
        let settled = { let _turn = SETTLING.first().await; self.settle(intent, None, true).await };
        self.followed(&intent.organization).await;
        if !matches!(settled, Ok(Settled::Active | Settled::Refused(_))) { RECOVER.notify_one() }
        settled
    }

    /// Every withdrawal of access that is committed and not confirmed, of every organization (or of one), asked for
    /// again, each before the changes that wait for the turn. Each is owed at the engine already (a request said so
    /// when it committed it, and an engine that starts reads them, `owed`), and `settle` says it again. What is
    /// still not confirmed stays owed.
    async fn withdrawals(&self, only: Option<&str>) -> Result<(), Refused> {
        self.engine()?;
        let rows: Vec<IntentRow> = sqlx::query_as(&format!("SELECT {INTENT} FROM hosting_intent WHERE state='pending' AND (operation=$1 OR operation=ANY($2))
            AND ($3::text IS NULL OR organization=$3) ORDER BY created_at, organization, revision")).bind(Kind::CredentialRevoke.action()).bind(Kind::withdrawals()).bind(only).fetch_all(self.db).await?;
        let mut failed = None;
        for row in rows {
            let intent = intent_of(row)?;
            let settled = { let _turn = SETTLING.first().await; self.settle(&intent, None, false).await };
            self.followed(&intent.organization).await;
            if let Err(refused) = settled { failed.get_or_insert(refused); }
        }
        failed.map_or(Ok(()), Err)
    }

    /// One pass of the recovery: what became of withdrawals whose requests ended at their commit, the withdrawals of access that are not confirmed first, then the reconciler.
    pub async fn recovered(&self) -> Result<Reconciled, Refused> { self.recovered_of(None).await }
    async fn recovered_of(&self, only: Option<&str>) -> Result<Reconciled, Refused> {
        // What became of a withdrawal whose request ended at its commit is read first: it is one of the pending ones
        // asked for next, or it was never made and is owed no longer.
        let doubts = self.doubts(only).await;
        let first = doubts.and(self.withdrawals(only).await);
        let rest = self.reconciling(only, only.is_none()).await;
        first.and(rest)
    }

    /// The recovery: passes (`recovered`) for as long as the service runs, with nobody asking. What a pass leaves
    /// unsettled (an engine that was not reached, an agent that was stopped) is asked for again after a pause that
    /// grows to a bound (`Pauses`); a request that leaves a withdrawal unconfirmed wakes it at once. What it writes
    /// is `report`'s line, when that changes. `ended`: for tests, which stop it after a pass.
    pub async fn recovering(&self, pauses: Pauses, ended: impl FnMut(&Result<Reconciled, Refused>) -> bool) { self.recovering_of(None, pauses, ended).await }
    async fn recovering_of(&self, only: Option<&str>, pauses: Pauses, mut ended: impl FnMut(&Result<Reconciled, Refused>) -> bool) {
        if self.engine.is_none() { return }
        let (mut next, mut written) = (pauses.first, None);
        loop {
            let result = self.recovered_of(only).await;
            let line = report(&result);
            if line != written {
                eprintln!("{}", line.as_deref().unwrap_or("mail hosting reconciler: every change is settled with the engine"));
                written = line;
            }
            if ended(&result) { return }
            let (pause, after) = pauses.after(matches!(result, Ok(Reconciled { remaining: 0, .. })), next);
            next = after;
            tokio::select! { _ = tokio::time::sleep(pause) => {}, _ = RECOVER.notified() => {} }
        }
    }
    /// For tests, which share one database and have an engine each: the recovery for one organization.
    #[cfg(test)]
    pub async fn recovering_for(&self, organization: &str, pauses: Pauses, ended: impl FnMut(&Result<Reconciled, Refused>) -> bool) { self.recovering_of(Some(organization), pauses, ended).await }

    /// The identifier an audit record names for an intent: the domain, the mailbox, or the mailbox of the credential.
    /// The organization's list of blocked senders has none: an organization has no identifier in Mail's tables.
    async fn audited(&self, intent: &Intent) -> Result<Option<Uuid>, Refused> {
        if intent.kind == Kind::BlockedOrganizationSet { return Ok(None) }
        if !matches!(intent.kind, Kind::CredentialIssue | Kind::CredentialRevoke) { return Ok(Some(intent.target)) }
        Ok(sqlx::query_scalar("SELECT mailbox_id FROM hosted_credential WHERE organization=$1 AND id=$2").bind(&intent.organization).bind(intent.target).fetch_one(self.db).await?)
    }

    /// Asks the engine for the change of an intent. What it is told is read from Mail's tables by the intent's
    /// identifier, so a replay tells it exactly what the first attempt did.
    async fn ask(&self, engine: &dyn Engine, checked: &Checked, intent: &Intent) -> Result<crate::engine::Change, Refusal> {
        let (organization, target) = (intent.organization.as_str(), intent.target);
        let unavailable = |_: sqlx::Error| Refusal::Unavailable;
        match intent.kind {
            Kind::DomainAdd | Kind::DomainVerify | Kind::DomainDisable | Kind::DomainRemove => {
                let name: String = sqlx::query_scalar("SELECT name FROM hosted_domain WHERE organization=$1 AND id=$2").bind(organization).bind(target)
                    .fetch_one(self.db).await.map_err(unavailable)?;
                let domain = Domain::parse(&name)?;
                match intent.kind {
                    Kind::DomainAdd => engine.domain_add(checked, &domain).await,
                    Kind::DomainVerify => engine.domain_verify(checked, &domain).await,
                    Kind::DomainDisable => engine.domain_disable(checked, &domain).await,
                    _ => engine.domain_remove(checked, &domain).await,
                }
            }
            Kind::MailboxCreate => {
                let (address, account): (String, Uuid) = sqlx::query_as("SELECT m.local_part || '@' || d.name, m.account FROM hosted_mailbox m
                    JOIN hosted_domain d ON d.organization=m.organization AND d.id=m.domain_id WHERE m.organization=$1 AND m.id=$2").bind(organization).bind(target)
                    .fetch_one(self.db).await.map_err(unavailable)?;
                engine.mailbox_create(checked, &Mailbox { id: MailboxId(target), address: Address::parse(&address)?, account }).await
            }
            Kind::MailboxDisable => engine.mailbox_disable(checked, MailboxId(target)).await,
            Kind::MailboxRestore => engine.mailbox_restore(checked, MailboxId(target)).await,
            Kind::MailboxRemove => engine.mailbox_remove(checked, MailboxId(target)).await,
            Kind::BlockedOrganizationSet | Kind::BlockedPersonalSet => {
                let shared = intent.kind == Kind::BlockedOrganizationSet;
                let kept: Vec<String> = if shared {
                    sqlx::query_scalar("SELECT entry FROM hosted_blocked_organization WHERE organization=$1 ORDER BY position").bind(organization).fetch_all(self.db).await.map_err(unavailable)?
                } else {
                    sqlx::query_scalar("SELECT entry FROM hosted_blocked_personal WHERE organization=$1 AND mailbox_id=$2 ORDER BY position").bind(organization).bind(target)
                        .fetch_all(self.db).await.map_err(unavailable)?
                };
                let list = kept.iter().map(|entry| Entry::parse(entry)).collect::<Result<Vec<_>, _>>().map_err(|_| Refusal::Unavailable)?;
                engine.blocked_senders_set(if shared { Blocked::Organization(checked) } else { Blocked::Personal(checked, MailboxId(target)) }, &list).await
            }
            Kind::DkimSet => {
                let (name, key): (String, Option<String>) = sqlx::query_as("SELECT name, dkim_key FROM hosted_domain WHERE organization=$1 AND id=$2").bind(organization).bind(target)
                    .fetch_one(self.db).await.map_err(unavailable)?;
                let key = key.as_deref().map(KeyReference::parse).transpose().map_err(|_| Refusal::Unavailable)?;
                engine.dkim_set(checked, &Domain::parse(&name)?, key.as_ref()).await
            }
            // A credential is asked for with its secret, which only `issue` holds, and a revocation by `revoke`.
            Kind::CredentialIssue | Kind::CredentialRevoke => Err(Refusal::Unavailable),
        }
    }

    /// Asks the engine about one intent and records what it answered. The caller holds `SETTLING`. `secret` is the new
    /// credential's, while the request that made it still holds it. `direct`: a request asks, not the reconciler.
    async fn settle(&self, intent: &Intent, secret: Option<&Credential>, direct: bool) -> Result<Settled, Refused> {
        let engine = self.engine()?;
        let checked = Checked::replayed(intent);
        // The proof made from an intent is for that intent's organization and nothing else.
        checked.admits(Scope::Organization(&intent.organization))?;
        // Only the installation that writes the domain is asked: another one's answer would confirm nothing.
        { let mut db = self.db.acquire().await?; moves::written_here(&mut db, &intent.organization, engine.installation(), intent.kind, intent.target).await?; }
        // A withdrawal of access is owed at the engine while it is asked for (it is already, when a request made
        // it or the engine started with it), and owed no longer only when Mail's record of it is settled.
        let withdrawn = match intent.kind.withdraws() || intent.kind == Kind::CredentialRevoke {
            true => { let mut db = self.db.acquire().await?; access(&mut db, &intent.organization, intent.kind.action(), intent.target).await? }
            false => None,
        };
        if let Some(access) = &withdrawn { fence(engine, &checked, intent, access) }
        let settled = self.asking(engine, &checked, intent, secret, direct).await;
        if let Some(access) = &withdrawn {
            let over = match &settled {
                Ok(Settled::Active | Settled::Refused(_)) => true,
                // Not in force by the generation the engine reports now, and settled all the same: the engine
                // confirmed it when it was acknowledged, and nothing asks for it under this name again.
                Ok(Settled::Pending) => sqlx::query_scalar::<_, bool>("SELECT state<>'pending' FROM hosting_intent WHERE organization=$1 AND id=$2").bind(&intent.organization).bind(intent.id)
                    .fetch_optional(self.db).await.ok().flatten().unwrap_or(false),
                Err(_) => false,
            };
            if over { unfence(engine, &checked, intent, access) }
        }
        settled
    }

    /// `settle`, with the proof it made from the intent.
    async fn asking(&self, engine: &dyn Engine, checked: &Checked, intent: &Intent, secret: Option<&Credential>, direct: bool) -> Result<Settled, Refused> {
        let now: Option<(String, i32)> = sqlx::query_as("SELECT state, attempts FROM hosting_intent WHERE organization=$1 AND id=$2").bind(&intent.organization).bind(intent.id)
            .fetch_optional(self.db).await?;
        let (state, attempts) = now.ok_or(Refusal::NotFound)?;
        if state != "pending" {
            // Replaying an intent that was settled asks nothing and changes nothing.
            if state == "refused" { return Ok(Settled::Refused(Refusal::Conflict)) }
            let in_force: bool = sqlx::query_scalar("SELECT state='active' FROM hosting_revision WHERE organization=$1 AND revision=$2").bind(&intent.organization).bind(intent.revision)
                .fetch_one(self.db).await?;
            return Ok(if in_force { Settled::Active } else { Settled::Pending })
        }
        if intent.kind == Kind::CredentialRevoke { return Ok(if self.revoke(engine, &checked, intent, direct).await? { Settled::Active } else { Settled::Pending }) }
        // From here on the engine may have the change, whatever Mail learns of its answer.
        sqlx::query("UPDATE hosting_intent SET outstanding=true, attempts=attempts+1 WHERE organization=$1 AND id=$2").bind(&intent.organization).bind(intent.id).execute(self.db).await?;
        let answer = if intent.kind == Kind::CredentialIssue { self.issue(engine, &checked, intent, secret).await } else { self.ask(engine, &checked, intent).await };
        self.reached(Step::AfterEngine)?;
        // `attempts` counts the questions that were put to the engine. It is counted before the question, so that a
        // question whose answer Mail never recorded is counted, and taken back when the engine answers that it could
        // not be reached. `outstanding` is not taken back: the engine may have the change.
        if answer.as_ref().err() == Some(&Refusal::Unavailable) { self.unasked(&intent.organization, intent.id).await?; }
        let change = match answer {
            Ok(change) => change,
            Err(refusal) if intent.kind == Kind::CredentialIssue => return self.withdraw(engine, &checked, intent, refusal).await,
            Err(Refusal::Unavailable | Refusal::Deferred) => {
                // Not reached, or not now: the intent stays, and the reconciler asks again.
                if direct && attempts == 0 { audit(self.db, &checked, intent.kind.action(), self.audited(intent).await?, "deferred", Some(intent.revision)).await?; }
                return Ok(Settled::Pending)
            }
            // Every other refusal is one, also "conflict" and "not found", and also when the engine was asked before:
            // an engine that applied this operation answers a repetition as applied, never with a refusal.
            Err(refusal) => return self.refuse(&checked, intent, refusal).await,
        };
        let generation = engine.status(Reach::Organization(&checked)).await.ok().as_ref().and_then(generation);
        let (acknowledged, active) = acknowledgement(change, generation);
        let audited = self.audited(intent).await?;
        if intent.kind.withdraws() && !active {
            // Access is not known to be gone: the engine did not say that it is finished (a session is open, or it
            // does not run the revision everywhere). Nothing is acknowledged. Mail's tables stay closed, the intent
            // stays, and the engine is asked for this operation again until it says so.
            if direct && attempts == 0 { audit(self.db, &checked, intent.kind.action(), audited, "pending", Some(intent.revision)).await?; }
            return Ok(Settled::Pending)
        }
        let mut tx = self.db.begin().await?;
        lock(&mut tx, &intent.organization).await?;
        let recorded = sqlx::query("UPDATE hosting_intent SET state='acknowledged', outstanding=false, settled_at=clock_timestamp() WHERE organization=$1 AND id=$2 AND state='pending'")
            .bind(&intent.organization).bind(intent.id).execute(&mut *tx).await?.rows_affected();
        if recorded == 1 {
            sqlx::query("UPDATE hosting_revision SET state=$3, engine_revision=$4, engine_hash=$5, activated_at=CASE WHEN $3='active' THEN clock_timestamp() END
                WHERE organization=$1 AND revision=$2 AND state IN ('target','pending')").bind(&intent.organization).bind(intent.revision)
                .bind(if active { "active" } else { "pending" }).bind(stored(acknowledged.0)?).bind(acknowledged.1.map(|hash| hash.to_vec())).execute(&mut *tx).await?;
            audit(&mut *tx, &checked, intent.kind.action(), audited, if active { "active" } else { "pending" }, Some(intent.revision)).await?;
            restore(&mut tx, intent, false).await?;
        }
        self.reached(Step::AcknowledgementCommit)?;
        tx.commit().await?;
        Ok(if active { Settled::Active } else { Settled::Pending })
    }

    /// The engine answered that it could not be reached: the question counted for this intent was not put (`settle`).
    async fn unasked(&self, organization: &str, intent: Uuid) -> Result<(), Refused> {
        sqlx::query("UPDATE hosting_intent SET attempts=attempts-1 WHERE organization=$1 AND id=$2 AND attempts>0").bind(organization).bind(intent).execute(self.db).await?;
        Ok(())
    }

    /// The engine refused a change that Mail's tables allowed. Mail takes it back: the rows as they were, the revision
    /// refused and never in force, the intent closed, and an audit record.
    async fn refuse(&self, checked: &Checked, intent: &Intent, refusal: Refusal) -> Result<Settled, Refused> {
        let audited = self.audited(intent).await?;
        let mut tx = self.db.begin().await?;
        lock(&mut tx, &intent.organization).await?;
        let closed = sqlx::query("UPDATE hosting_intent SET state='refused', outstanding=false, settled_at=clock_timestamp() WHERE organization=$1 AND id=$2 AND state='pending'")
            .bind(&intent.organization).bind(intent.id).execute(&mut *tx).await?.rows_affected();
        if closed == 1 {
            if let Some(undo) = intent.kind.undo() { sqlx::query(undo).bind(&intent.organization).bind(intent.target).execute(&mut *tx).await?; }
            restore(&mut tx, intent, true).await?;
            sqlx::query("UPDATE hosting_revision SET state='refused' WHERE organization=$1 AND revision=$2 AND state='target'").bind(&intent.organization).bind(intent.revision)
                .execute(&mut *tx).await?;
            audit(&mut *tx, checked, intent.kind.action(), audited, "refused", Some(intent.revision)).await?;
        }
        self.reached(Step::AcknowledgementCommit)?;
        tx.commit().await?;
        Ok(Settled::Refused(refusal))
    }

    /// Asks the engine to take a new credential, with the secret the request still holds. Without the secret (a replay)
    /// it can not be asked.
    async fn issue(&self, engine: &dyn Engine, checked: &Checked, intent: &Intent, secret: Option<&Credential>) -> Result<crate::engine::Change, Refusal> {
        let Some(secret) = secret else { return Err(Refusal::Unavailable) };
        let (mailbox, hash): (Uuid, String) = sqlx::query_as("SELECT mailbox_id, hash FROM hosted_credential WHERE organization=$1 AND id=$2").bind(&intent.organization).bind(intent.target)
            .fetch_one(self.db).await.map_err(|_| Refusal::Unavailable)?;
        // An engine that renders the hash reads the one Mail keeps (`credential_hash`).
        let _issuing = Issuing::of(intent.target, &hash);
        engine.credential_issue(checked, MailboxId(mailbox), CredentialId(intent.target), secret).await
    }

    /// A new credential that the engine did not take while Mail held its secret is never offered again: nobody holds
    /// the secret. It is recorded as revoked, in the same transaction that closes its intent, with an intent to revoke
    /// it at the engine in case the engine has it after all.
    async fn withdraw(&self, engine: &dyn Engine, checked: &Checked, intent: &Intent, refusal: Refusal) -> Result<Settled, Refused> {
        let audited = self.audited(intent).await?;
        let mut tx = self.db.begin().await?;
        lock(&mut tx, &intent.organization).await?;
        let closed = sqlx::query("UPDATE hosting_intent SET state='refused', outstanding=false, settled_at=clock_timestamp() WHERE organization=$1 AND id=$2 AND state='pending'")
            .bind(&intent.organization).bind(intent.id).execute(&mut *tx).await?.rows_affected();
        if closed != 1 { return Ok(Settled::Refused(refusal)) }
        sqlx::query("UPDATE hosting_revision SET state='refused' WHERE organization=$1 AND revision=$2 AND state='target'").bind(&intent.organization).bind(intent.revision)
            .execute(&mut *tx).await?;
        audit(&mut *tx, checked, intent.kind.action(), audited, "refused", Some(intent.revision)).await?;
        sqlx::query("UPDATE hosted_credential SET revoked_at=clock_timestamp(), revoked_by=$3, revoked_revision=0 WHERE organization=$1 AND id=$2 AND revoked_at IS NULL")
            .bind(&intent.organization).bind(intent.target).bind(intent.actor).execute(&mut *tx).await?;
        // The engine may have taken the credential without Mail learning of it: its "no such credential" then confirms.
        let mut open = Open { tx, checked, installation: engine.installation() };
        let revocation = open.intend(Kind::CredentialRevoke, intent.target, audited, true).await?;
        sqlx::query("UPDATE hosted_credential SET revoked_revision=$3 WHERE organization=$1 AND id=$2").bind(&intent.organization).bind(intent.target).bind(revocation.revision)
            .execute(&mut *open.tx).await?;
        self.reached(Step::AcknowledgementCommit)?;
        open.tx.commit().await?;
        // Asked as the revocation's own operation. Under the operation of the credential's issue, an engine that took the
        // credential would answer it as a repetition of that and keep the credential until the next replay.
        let _ = self.revoke(engine, &Checked::replayed(&revocation), &revocation, false).await;
        Ok(Settled::Refused(refusal))
    }

    /// Asks the engine to withdraw a credential whose revocation Mail has committed, and records the answer. True only
    /// if the engine confirmed: sign-in refused and no session left. The caller holds `SETTLING`.
    async fn revoke(&self, engine: &dyn Engine, checked: &Checked, intent: &Intent, direct: bool) -> Result<bool, Refused> {
        let (mailbox, done): (Uuid, bool) = sqlx::query_as("SELECT mailbox_id, confirmed_at IS NOT NULL FROM hosted_credential WHERE organization=$1 AND id=$2")
            .bind(&intent.organization).bind(intent.target).fetch_one(self.db).await?;
        if done { return Ok(true) }
        sqlx::query("UPDATE hosting_intent SET outstanding=true, attempts=attempts+1 WHERE organization=$1 AND id=$2").bind(&intent.organization).bind(intent.id).execute(self.db).await?;
        // A credential that was never issued: the engine did not take it while Mail held the secret (`withdraw`), and
        // nobody was ever given the secret.
        let never: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM hosting_intent WHERE organization=$1 AND target=$2 AND operation=$3 AND state='refused')")
            .bind(&intent.organization).bind(intent.target).bind(Kind::CredentialIssue.action()).fetch_one(self.db).await?;
        let answer = engine.credential_revoke(checked, MailboxId(mailbox), CredentialId(intent.target)).await;
        self.reached(Step::AfterEngine)?;
        if answer.as_ref().err() == Some(&Refusal::Unavailable) { self.unasked(&intent.organization, intent.id).await?; }
        let (confirmed, answered) = match answer {
            // The engine's own evidence, and the only kind that confirms a credential someone held: it refuses the
            // sign-in and no session is left. An engine asked again for a revocation it applied answers this again
            // (`engine::Ledger`), so "no such credential" is never read as the end of a session.
            Ok(answer) => (answer.sign_in_refused && answer.open_sessions == 0, true),
            // For a credential that was never issued, the engine's "no such credential" is all there is to confirm:
            // no secret exists that could sign in, and no session was ever opened with it.
            Err(Refusal::NotFound) => (never, true),
            Err(Refusal::Unavailable | Refusal::Deferred) => (false, false),
            Err(_) => (false, true),
        };
        let mut tx = self.db.begin().await?;
        lock(&mut tx, &intent.organization).await?;
        if confirmed {
            sqlx::query("UPDATE hosted_credential SET confirmed_at=clock_timestamp() WHERE organization=$1 AND id=$2 AND confirmed_at IS NULL").bind(&intent.organization).bind(intent.target)
                .execute(&mut *tx).await?;
            sqlx::query("UPDATE hosting_revision SET state='active', activated_at=clock_timestamp() WHERE organization=$1 AND revision=$2 AND state='target'")
                .bind(&intent.organization).bind(intent.revision).execute(&mut *tx).await?;
            sqlx::query("UPDATE hosting_intent SET state='acknowledged', outstanding=false, settled_at=clock_timestamp() WHERE organization=$1 AND id=$2 AND state='pending'")
                .bind(&intent.organization).bind(intent.id).execute(&mut *tx).await?;
        } else if answered {
            sqlx::query("UPDATE hosting_intent SET outstanding=false WHERE organization=$1 AND id=$2").bind(&intent.organization).bind(intent.id).execute(&mut *tx).await?;
        }
        if direct || confirmed { audit(&mut *tx, checked, intent.kind.action(), Some(mailbox), if confirmed { "confirmed" } else { "unconfirmed" }, Some(intent.revision)).await?; }
        self.reached(Step::AcknowledgementCommit)?;
        tx.commit().await?;
        Ok(confirmed)
    }

    /// Asks the engine again about each intent of an organization that is not settled, in the order of their
    /// revisions. A change that still can not be told stops the changes after it; a revocation is always asked.
    /// A failure (Mail could not record an answer, or could not ask) is not passed over: every intent is still gone
    /// through as above, and the first failure is the result.
    async fn replay(&self, organization: &str) -> Result<(), Refused> {
        self.engine()?;
        let _turn = SETTLING.lock().await;
        self.replaying(organization).await
    }
    /// `replay`, for a caller that has the turn.
    async fn replaying(&self, organization: &str) -> Result<(), Refused> {
        let rows: Vec<IntentRow> = sqlx::query_as(&format!("SELECT {INTENT} FROM hosting_intent WHERE organization=$1 AND state='pending' ORDER BY revision"))
            .bind(organization).fetch_all(self.db).await?;
        let (mut waiting, mut failed) = (false, None);
        for row in rows {
            let intent = intent_of(row)?;
            if intent.kind != Kind::CredentialRevoke && waiting { continue }
            let settled = self.settle(&intent, None, false).await;
            if let Err(failure) = settled { failed.get_or_insert(failure); }
            self.followed(organization).await;
            if intent.kind != Kind::CredentialRevoke && !matches!(settled, Ok(Settled::Active | Settled::Refused(_))) {
                // Told and not in force yet does not hold the next change back; not told does.
                let told: bool = sqlx::query_scalar("SELECT state<>'pending' FROM hosting_intent WHERE organization=$1 AND id=$2").bind(organization).bind(intent.id)
                    .fetch_one(self.db).await?;
                waiting = !told;
            }
        }
        failed.map_or(Ok(()), Err)
    }

    /// Asks the engine once more for a change it acknowledged and that is not proven in force, and records the
    /// generation it answers with now. Whatever else it answers changes nothing in Mail's tables: the change stays
    /// acknowledged and pending. An engine that can not be reached or says "not now" is asked the next time. Any other
    /// refusal is the answer (`Some`): the engine denies a change it acknowledged, and the reconciler reports it.
    /// The caller holds `SETTLING`.
    async fn again(&self, engine: &dyn Engine, intent: &Intent) -> Result<Option<Refusal>, Refused> {
        let checked = Checked::replayed(intent);
        let change = match self.ask(engine, &checked, intent).await {
            Ok(change) => change,
            Err(Refusal::Unavailable | Refusal::Deferred) => return Ok(None),
            Err(refusal) => return Ok(Some(refusal)),
        };
        let generation = engine.status(Reach::Organization(&checked)).await.ok().as_ref().and_then(generation);
        let (acknowledged, active) = acknowledgement(change, generation);
        let mut tx = self.db.begin().await?;
        lock(&mut tx, &intent.organization).await?;
        let recorded = sqlx::query("UPDATE hosting_revision SET state=$3, engine_revision=$4, engine_hash=$5, activated_at=CASE WHEN $3='active' THEN clock_timestamp() END
            WHERE organization=$1 AND revision=$2 AND state='pending'").bind(&intent.organization).bind(intent.revision)
            .bind(if active { "active" } else { "pending" }).bind(stored(acknowledged.0)?).bind(acknowledged.1.map(|hash| hash.to_vec())).execute(&mut *tx).await?.rows_affected();
        if recorded == 1 && active { audit(&mut *tx, &checked, intent.kind.action(), self.audited(intent).await?, "active", Some(intent.revision)).await?; }
        tx.commit().await?;
        Ok(None)
    }

    /// The reconciler: replays every intent that is not settled and brings the revisions up to what the engine runs.
    /// It runs when the service starts and whenever it is asked, and running it again changes nothing more. No member
    /// asks for it: each intent was admitted by Authorization when it was committed, and is replayed as that decision.
    /// An engine that refuses a change it had acknowledged, when asked for it again, is not passed over: every
    /// organization is still reconciled, and the server's own intents after them, that change stays pending, and the
    /// first such refusal is the result.
    pub async fn reconcile(&self) -> Result<Reconciled, Refused> { self.reconciling(None, true).await }
    /// For tests, which share one database: the reconciler for the server's own values only, by the reconciler's own
    /// path with no organization chosen. The server's intents that are still not settled.
    #[cfg(test)]
    pub async fn reconcile_server(&self) -> Result<u64, Refused> { self.reconciling(Some(""), true).await.map(|reconciled| reconciled.remaining) }
    /// The organizations (all, or one), and then, with `server`, the server's own intents, which belong to no
    /// organization. A refusal among the organizations does not keep the server's intents from being reconciled.
    async fn reconciling(&self, only: Option<&str>, server: bool) -> Result<Reconciled, Refused> {
        let organizations = self.reconciled(only).await;
        let server = if server { self.reconciled_server().await? } else { 0 };
        let organizations = organizations?;
        Ok(Reconciled { remaining: organizations.remaining + server, ..organizations })
    }
    /// The engine's status for the reconciler, asked in the name of the latest admitted change of the organization,
    /// or of any organization when none is named. None: no change was ever admitted, or the engine did not answer.
    async fn status_under(&self, engine: &dyn Engine, organization: Option<&str>) -> Result<Option<Status>, Refused> {
        let latest: Option<IntentRow> = match organization {
            Some(organization) => sqlx::query_as(&format!("SELECT {INTENT} FROM hosting_intent WHERE organization=$1 ORDER BY revision DESC LIMIT 1")).bind(organization).fetch_optional(self.db).await?,
            None => sqlx::query_as(&format!("SELECT {INTENT} FROM hosting_intent ORDER BY created_at DESC, revision DESC LIMIT 1")).fetch_optional(self.db).await?,
        };
        let Some(latest) = latest else { return Ok(None) };
        let checked = Checked::replayed(&intent_of(latest)?);
        Ok(engine.status(Reach::Organization(&checked)).await.ok())
    }
    /// For tests, which share one database and have an engine each: the reconciler for one organization.
    #[cfg(test)]
    pub async fn reconcile_of(&self, organization: &str) -> Result<Reconciled, Refused> { self.reconciling(Some(organization), false).await }
    async fn reconciled(&self, only: Option<&str>) -> Result<Reconciled, Refused> {
        let engine = self.engine()?;
        let mut denied = None;
        let mut organizations: Vec<String> = sqlx::query_scalar("SELECT organization FROM hosting_intent WHERE state='pending' AND ($1::text IS NULL OR organization=$1)
            UNION SELECT organization FROM hosting_revision WHERE state='pending' AND ($1::text IS NULL OR organization=$1) ORDER BY 1").bind(only).fetch_all(self.db).await?;
        // An organization with nothing waiting is looked at too when the engine does not run what Mail recorded as in
        // force for it: the engine went back to an older generation, or runs a recorded number with other content.
        // One status, asked in the name of the latest admitted change, says which organizations those are.
        if let Some((number, hash)) = self.status_under(engine, only).await?.as_ref().and_then(generation) {
            let behind: Vec<String> = sqlx::query_scalar("SELECT DISTINCT organization FROM hosting_revision WHERE state='active' AND engine_hash IS NOT NULL
                AND ($1::text IS NULL OR organization=$1) AND (engine_revision>$2 OR (engine_revision=$2 AND engine_hash<>$3))")
                .bind(only).bind(stored(number)?).bind(hash.as_slice()).fetch_all(self.db).await?;
            organizations.extend(behind);
            organizations.sort();
            organizations.dedup();
        }
        for organization in &organizations {
            self.replay(organization).await?;
            let Some(status) = self.status_under(engine, Some(organization)).await? else { continue };
            let Some(generation) = generation(&status) else { continue };
            // The highest number the engine says it has: the one in force, or the one it has taken and not put in force.
            let has = status.pending_revision.map_or(generation.0, |pending| pending.max(generation.0));
            let mut tx = self.db.begin().await?;
            lock(&mut tx, organization).await?;
            settle_pending(&mut tx, organization, Some(&generation)).await?;
            // A change that took access away and is not in force any more (the engine went back behind it) is asked
            // for again too: only the engine's answer to that operation says that sessions are ended.
            // The engine has moved past a change it acknowledged, to a generation this organization's record does not
            // hold (another organization's change). Its number proves nothing, so the change is asked for again: the
            // engine answers the repetition as applied, with the generation it runs. A credential is not asked again.
            // And the engine is behind a change it acknowledged (`settle_pending` made its revision pending again): its
            // recorded number is above every number the engine has, or is the number in force with other content.
            // That change is asked for again too. One the engine has taken and not put in force yet is not.
            let passed: Vec<IntentRow> = sqlx::query_as(&format!("SELECT {INTENT} FROM hosting_intent
                JOIN hosting_revision r ON r.organization=hosting_intent.organization AND r.revision=hosting_intent.revision
                WHERE hosting_intent.organization=$1 AND hosting_intent.state='acknowledged' AND r.state='pending'
                AND (r.engine_revision<$2 OR r.engine_revision>$6 OR (r.engine_revision=$2 AND r.engine_hash IS NOT NULL AND r.engine_hash<>$7) OR hosting_intent.operation=ANY($5))
                AND hosting_intent.operation NOT IN ($3,$4) ORDER BY hosting_intent.revision"))
                .bind(organization).bind(stored(generation.0)?).bind(Kind::CredentialIssue.action()).bind(Kind::CredentialRevoke.action()).bind(Kind::withdrawals())
                .bind(stored(has)?).bind(generation.1.as_slice())
                .fetch_all(&mut *tx).await?;
            tx.commit().await?;
            let _turn = SETTLING.lock().await;
            for row in passed { if let Some(refusal) = self.again(engine, &intent_of(row)?).await? { denied.get_or_insert(refusal); } }
            // A change this run found in force lets an account that waited for it go on (`client::follow`).
            self.followed(organization).await;
        }
        let remaining: i64 = sqlx::query_scalar("SELECT count(*) FROM hosting_intent WHERE state='pending' AND ($1::text IS NULL OR organization=$1)").bind(only).fetch_one(self.db).await?;
        if let Some(refusal) = denied { return Err(Refused::Denied(refusal)) }
        Ok(Reconciled { organizations: organizations.len(), remaining: number(remaining) })
    }

    /// Begins a change of the server. It waits for the server's earlier change to reach the engine, so the engine
    /// hears the server's changes in the order of their revisions and the value kept for a refusal is the right one.
    async fn open_server(&self, who: &'a AdmittedServer) -> Result<OpenServer<'a>, Refused> {
        let engine = self.engine()?;
        // Only the server's own proof opens a change of the server.
        who.proof.admits(Scope::Server)?;
        // An earlier change of the server that the engine has not heard of is told first, if the engine can be reached now.
        let _ = self.replay_server().await;
        let mut tx = self.db.begin().await?;
        // A refusal rolls a new row back with everything else.
        lock_server(&mut tx).await?;
        moves::admits_server(&mut tx, engine.installation()).await?;
        let waiting: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM hosting_server_intent WHERE state='pending')").fetch_one(&mut *tx).await?;
        if waiting { return Err(Refusal::Deferred.into()) }
        Ok(OpenServer { tx, checked: &who.proof })
    }

    /// Commits what a change of the server wrote, then asks the engine and records its answer.
    async fn told_server(&self, open: OpenServer<'a>, intent: ServerIntent) -> Result<Changed, Refused> {
        self.reached(Step::IntentCommit)?;
        open.tx.commit().await?;
        self.reached(Step::AfterIntent)?;
        let settled = { let _turn = SETTLING.lock().await; self.settle_server(&intent, true).await? };
        let revision = number(intent.revision);
        match settled {
            Settled::Active => Ok(Changed { revision, state: RevisionState::Active }),
            Settled::Pending => Ok(Changed { revision, state: RevisionState::Pending }),
            Settled::Refused(refusal) => Err(refusal.into()),
        }
    }

    /// Asks the engine for the change of a server's intent, under the server's proof. What it is told is read from
    /// the server's tables, so a replay tells it exactly what the first attempt did.
    async fn ask_server(&self, engine: &dyn Engine, checked: &ServerChecked, intent: &ServerIntent) -> Result<Change, Refusal> {
        let unavailable = |_: sqlx::Error| Refusal::Unavailable;
        match intent.kind {
            ServerKind::SensitivitySet => {
                let name: String = sqlx::query_scalar("SELECT sensitivity FROM hosting_server").fetch_one(self.db).await.map_err(unavailable)?;
                engine.spam_sensitivity_set(checked, sensitivity_named(&name).ok_or(Refusal::Unavailable)?).await
            }
            ServerKind::BlockedSet => {
                let kept: Vec<String> = sqlx::query_scalar("SELECT entry FROM hosting_server_blocked ORDER BY position").fetch_all(self.db).await.map_err(unavailable)?;
                let list = kept.iter().map(|entry| Entry::parse(entry)).collect::<Result<Vec<_>, _>>().map_err(|_| Refusal::Unavailable)?;
                engine.blocked_senders_set(Blocked::Server(checked), &list).await
            }
        }
    }

    /// `settle` for an intent of the server: asks the engine about it and records what it answered. The caller holds
    /// `SETTLING`. `direct`: a request asks, not the reconciler.
    async fn settle_server(&self, intent: &ServerIntent, direct: bool) -> Result<Settled, Refused> {
        let engine = self.engine()?;
        let checked = ServerChecked::replayed(intent);
        // The proof made from a server's intent is for the server and nothing else.
        checked.admits(Scope::Server)?;
        let now: Option<(String, i32)> = sqlx::query_as("SELECT state, attempts FROM hosting_server_intent WHERE id=$1").bind(intent.id).fetch_optional(self.db).await?;
        let (state, attempts) = now.ok_or(Refusal::NotFound)?;
        if state != "pending" {
            // Replaying an intent that was settled asks nothing and changes nothing.
            if state == "refused" { return Ok(Settled::Refused(Refusal::Conflict)) }
            let in_force: bool = sqlx::query_scalar("SELECT state='active' FROM hosting_server_revision WHERE revision=$1").bind(intent.revision).fetch_one(self.db).await?;
            return Ok(if in_force { Settled::Active } else { Settled::Pending })
        }
        // From here on the engine may have the change, whatever Mail learns of its answer.
        sqlx::query("UPDATE hosting_server_intent SET outstanding=true, attempts=attempts+1 WHERE id=$1").bind(intent.id).execute(self.db).await?;
        let answer = self.ask_server(engine, &checked, intent).await;
        self.reached(Step::AfterEngine)?;
        // `attempts` as for an organization's intent (`settle`): the questions that were put to the engine.
        if answer.as_ref().err() == Some(&Refusal::Unavailable) {
            sqlx::query("UPDATE hosting_server_intent SET attempts=attempts-1 WHERE id=$1 AND attempts>0").bind(intent.id).execute(self.db).await?;
        }
        let (who, action) = (intent.administrator.as_str(), intent.kind.action());
        let change = match answer {
            Ok(change) => change,
            Err(Refusal::Unavailable | Refusal::Deferred) => {
                // Not reached, or not now: the intent stays, and the reconciler asks again.
                if direct && attempts == 0 { audit_of(self.db, who, intent.actor, action, None, "deferred", Some(intent.revision)).await?; }
                return Ok(Settled::Pending)
            }
            // Every other refusal is one, on the first question and on any later one. Mail takes the change back: the
            // value as it was, the revision refused and never in force, the intent closed, and an audit record.
            Err(refusal) => {
                let mut tx = self.db.begin().await?;
                lock_server(&mut tx).await?;
                let closed = sqlx::query("UPDATE hosting_server_intent SET state='refused', outstanding=false, settled_at=clock_timestamp() WHERE id=$1 AND state='pending'")
                    .bind(intent.id).execute(&mut *tx).await?.rows_affected();
                if closed == 1 {
                    restore_server(&mut tx, intent, true).await?;
                    sqlx::query("UPDATE hosting_server_revision SET state='refused' WHERE revision=$1 AND state='target'").bind(intent.revision).execute(&mut *tx).await?;
                    audit_of(&mut *tx, who, intent.actor, action, None, "refused", Some(intent.revision)).await?;
                }
                self.reached(Step::AcknowledgementCommit)?;
                tx.commit().await?;
                return Ok(Settled::Refused(refusal))
            }
        };
        let generation = engine.status(Reach::Server(&checked)).await.ok().as_ref().and_then(generation);
        let (acknowledged, active) = acknowledgement(change, generation);
        let mut tx = self.db.begin().await?;
        lock_server(&mut tx).await?;
        let recorded = sqlx::query("UPDATE hosting_server_intent SET state='acknowledged', outstanding=false, settled_at=clock_timestamp() WHERE id=$1 AND state='pending'")
            .bind(intent.id).execute(&mut *tx).await?.rows_affected();
        if recorded == 1 {
            sqlx::query("UPDATE hosting_server_revision SET state=$2, engine_revision=$3, engine_hash=$4, activated_at=CASE WHEN $2='active' THEN clock_timestamp() END
                WHERE revision=$1 AND state IN ('target','pending')").bind(intent.revision)
                .bind(if active { "active" } else { "pending" }).bind(stored(acknowledged.0)?).bind(acknowledged.1.map(|hash| hash.to_vec())).execute(&mut *tx).await?;
            audit_of(&mut *tx, who, intent.actor, action, None, if active { "active" } else { "pending" }, Some(intent.revision)).await?;
            restore_server(&mut tx, intent, false).await?;
        }
        self.reached(Step::AcknowledgementCommit)?;
        tx.commit().await?;
        Ok(if active { Settled::Active } else { Settled::Pending })
    }

    /// Asks the engine again about each intent of the server that is not settled, in the order of the server's
    /// revisions. A change that still can not be told stops the changes after it.
    async fn replay_server(&self) -> Result<(), Refused> {
        self.engine()?;
        let _turn = SETTLING.lock().await;
        let rows: Vec<ServerIntentRow> = sqlx::query_as(&format!("SELECT {SERVER_INTENT} FROM hosting_server_intent i WHERE i.state='pending' ORDER BY i.revision")).fetch_all(self.db).await?;
        for row in rows {
            let intent = server_intent_of(row)?;
            // A failure is not an answer that is still awaited: Mail could not record what the engine said, or could
            // not ask. It is the result, and the intent stays for the next run.
            if matches!(self.settle_server(&intent, false).await?, Settled::Active | Settled::Refused(_)) { continue }
            // Told and not in force yet does not hold the next change back; not told does.
            let told: bool = sqlx::query_scalar("SELECT state<>'pending' FROM hosting_server_intent WHERE id=$1").bind(intent.id).fetch_one(self.db).await?;
            if !told { break }
        }
        Ok(())
    }

    /// `again` for the server: asks the engine once more for a change of the server it acknowledged and that is not
    /// proven in force, and records the generation it answers with now. Whatever else it answers changes nothing in
    /// Mail's tables. An engine that can not be reached or says "not now" is asked the next time. Any other refusal is
    /// the answer (`Some`), as for an organization's change (`again`). The caller holds `SETTLING`.
    async fn again_server(&self, engine: &dyn Engine, intent: &ServerIntent) -> Result<Option<Refusal>, Refused> {
        let checked = ServerChecked::replayed(intent);
        let change = match self.ask_server(engine, &checked, intent).await {
            Ok(change) => change,
            Err(Refusal::Unavailable | Refusal::Deferred) => return Ok(None),
            Err(refusal) => return Ok(Some(refusal)),
        };
        let generation = engine.status(Reach::Server(&checked)).await.ok().as_ref().and_then(generation);
        let (acknowledged, active) = acknowledgement(change, generation);
        let mut tx = self.db.begin().await?;
        lock_server(&mut tx).await?;
        let recorded = sqlx::query("UPDATE hosting_server_revision SET state=$2, engine_revision=$3, engine_hash=$4, activated_at=CASE WHEN $2='active' THEN clock_timestamp() END
            WHERE revision=$1 AND state='pending'").bind(intent.revision)
            .bind(if active { "active" } else { "pending" }).bind(stored(acknowledged.0)?).bind(acknowledged.1.map(|hash| hash.to_vec())).execute(&mut *tx).await?.rows_affected();
        if recorded == 1 && active { audit_of(&mut *tx, &intent.administrator, intent.actor, intent.kind.action(), None, "active", Some(intent.revision)).await?; }
        tx.commit().await?;
        Ok(None)
    }

    /// The reconciler for the server's own values: replays the server's intents that are not settled and brings the
    /// server's revisions up to what the engine runs. Running it again changes nothing more. The server's intents
    /// that are still not settled.
    async fn reconciled_server(&self) -> Result<u64, Refused> {
        let engine = self.engine()?;
        let mut denied = None;
        let unsettled: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM hosting_server_intent WHERE state='pending')
            OR EXISTS (SELECT FROM hosting_server_revision WHERE state='pending' AND engine_hash IS NOT NULL)").fetch_one(self.db).await?;
        if unsettled { self.replay_server().await?; }
        // The engine is asked for its status in the name of the server's latest admitted change, also when nothing of
        // the server waits: it may have gone back behind what Mail recorded as in force, to an older generation or
        // to a recorded number with other content.
        let latest: Option<ServerIntentRow> = sqlx::query_as(&format!("SELECT {SERVER_INTENT} FROM hosting_server_intent i ORDER BY i.revision DESC LIMIT 1")).fetch_optional(self.db).await?;
        if let Some(latest) = latest {
            let checked = ServerChecked::replayed(&server_intent_of(latest)?);
            if let Ok(status) = engine.status(Reach::Server(&checked)).await {
                if let Some(generation) = generation(&status) {
                    // The highest number the engine says it has, as for an organization (`reconciled`).
                    let has = status.pending_revision.map_or(generation.0, |pending| pending.max(generation.0));
                    let mut tx = self.db.begin().await?;
                    lock_server(&mut tx).await?;
                    settle_pending_server(&mut tx, &generation).await?;
                    // The engine has moved past a change of the server it acknowledged, to a generation the server's
                    // record does not hold (an organization's change). Its number proves nothing, so the change is
                    // asked for again: the engine answers the repetition as applied, with the generation it runs.
                    // And a change the engine is behind is asked for again, as for an organization (`reconciled`).
                    let passed: Vec<ServerIntentRow> = sqlx::query_as(&format!("SELECT {SERVER_INTENT} FROM hosting_server_intent i
                        JOIN hosting_server_revision s ON s.revision=i.revision WHERE i.state='acknowledged' AND s.state='pending'
                        AND (s.engine_revision<$1 OR s.engine_revision>$2 OR (s.engine_revision=$1 AND s.engine_hash IS NOT NULL AND s.engine_hash<>$3)) ORDER BY i.revision"))
                        .bind(stored(generation.0)?).bind(stored(has)?).bind(generation.1.as_slice()).fetch_all(&mut *tx).await?;
                    tx.commit().await?;
                    let _turn = SETTLING.lock().await;
                    for row in passed { if let Some(refusal) = self.again_server(engine, &server_intent_of(row)?).await? { denied.get_or_insert(refusal); } }
                }
            }
        }
        let remaining: i64 = sqlx::query_scalar("SELECT count(*) FROM hosting_server_intent WHERE state='pending'").fetch_one(self.db).await?;
        if let Some(refusal) = denied { return Err(refusal.into()) }
        Ok(number(remaining))
    }

    // What an engine is configured from besides domains, mailboxes and credentials. Each value is typed; none is
    // configuration text. An organization's values (its list, a member's list, the name of a domain's DKIM key) are
    // changes like every other of the organization: rows, a revision as a target and an intent, committed before the
    // engine is asked. The server's two values belong to no organization and change the same way, with an intent of
    // the server (`ServerIntent`): what the engine refuses is taken back, and what it was not told is replayed.

    /// Sets the spam sensitivity of the server: a choice of three.
    pub async fn sensitivity_set(&self, who: &'a AdmittedServer, sensitivity: Sensitivity) -> Result<Changed, Refused> {
        let mut open = self.open_server(who).await?;
        let before: String = sqlx::query_scalar("SELECT sensitivity FROM hosting_server").fetch_one(&mut *open.tx).await?;
        sqlx::query("UPDATE hosting_server SET sensitivity=$1").bind(sensitivity_name(sensitivity)).execute(&mut *open.tx).await?;
        let intent = open.intend(ServerKind::SensitivitySet).await?;
        open.before(&intent, &[before]).await?;
        self.told_server(open, intent).await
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
        let before: Vec<String> = sqlx::query_scalar("SELECT entry FROM hosting_server_blocked ORDER BY position").fetch_all(&mut *open.tx).await?;
        sqlx::query("DELETE FROM hosting_server_blocked").execute(&mut *open.tx).await?;
        sqlx::query("INSERT INTO hosting_server_blocked (position,entry) SELECT ordinality - 1, entry FROM unnest($1::text[]) WITH ORDINALITY AS t(entry, ordinality)")
            .bind(texts(&list)).execute(&mut *open.tx).await?;
        let intent = open.intend(ServerKind::BlockedSet).await?;
        open.before(&intent, &before).await?;
        self.told_server(open, intent).await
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
        let mut open = self.open(who, true).await?;
        let organization = open.checked.organization();
        let before: Vec<String> = sqlx::query_scalar("SELECT entry FROM hosted_blocked_organization WHERE organization=$1 ORDER BY position").bind(organization).fetch_all(&mut *open.tx).await?;
        sqlx::query("DELETE FROM hosted_blocked_organization WHERE organization=$1").bind(organization).execute(&mut *open.tx).await?;
        sqlx::query("INSERT INTO hosted_blocked_organization (organization,position,entry) SELECT $1, ordinality - 1, entry FROM unnest($2::text[]) WITH ORDINALITY AS t(entry, ordinality)")
            .bind(organization).bind(texts(&list)).execute(&mut *open.tx).await?;
        // The organization has no identifier of its own in Mail's tables: the intent's target is the nil identifier,
        // and the audit record names none.
        let intent = open.intend(Kind::BlockedOrganizationSet, Uuid::nil(), None, false).await?;
        open.before(&intent, &before).await?;
        self.told(open, intent, None).await
    }

    /// The organization's blocked senders as Mail's tables hold them. No engine is asked.
    pub async fn blocked_organization(&self, who: &Admitted) -> Result<Vec<String>, Refused> {
        self.engine()?;
        Ok(sqlx::query_scalar("SELECT entry FROM hosted_blocked_organization WHERE organization=$1 ORDER BY position").bind(who.proof.organization()).fetch_all(self.db).await?)
    }

    /// Replaces the blocked senders of one mailbox's member. Provisional: PRD 0067 lets the member set this list;
    /// until the routes exist the hosting layer takes it from whoever may manage the organization's hosting.
    pub async fn blocked_personal_set(&self, who: &'a Admitted, mailbox: Uuid, list: &[String]) -> Result<Changed, Refused> {
        self.engine()?;
        let list = entries(list, PERSONAL_ENTRIES_MOST)?;
        let mut open = self.open(who, true).await?;
        open.mailbox(mailbox).await?;
        let organization = open.checked.organization();
        let before: Vec<String> = sqlx::query_scalar("SELECT entry FROM hosted_blocked_personal WHERE organization=$1 AND mailbox_id=$2 ORDER BY position").bind(organization).bind(mailbox)
            .fetch_all(&mut *open.tx).await?;
        sqlx::query("DELETE FROM hosted_blocked_personal WHERE organization=$1 AND mailbox_id=$2").bind(organization).bind(mailbox).execute(&mut *open.tx).await?;
        sqlx::query("INSERT INTO hosted_blocked_personal (organization,mailbox_id,position,entry) SELECT $1, $2, ordinality - 1, entry FROM unnest($3::text[]) WITH ORDINALITY AS t(entry, ordinality)")
            .bind(organization).bind(mailbox).bind(texts(&list)).execute(&mut *open.tx).await?;
        let intent = open.intend(Kind::BlockedPersonalSet, mailbox, Some(mailbox), false).await?;
        open.before(&intent, &before).await?;
        self.told(open, intent, None).await
    }

    /// The blocked senders of one mailbox's member as Mail's tables hold them. No engine is asked.
    pub async fn blocked_personal(&self, who: &Admitted, mailbox: Uuid) -> Result<Vec<String>, Refused> {
        self.engine()?;
        let own: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM hosted_mailbox WHERE organization=$1 AND id=$2 AND removed_at IS NULL)")
            .bind(who.proof.organization()).bind(mailbox).fetch_one(self.db).await?;
        if !own { return Err(Refusal::NotFound.into()) }
        Ok(sqlx::query_scalar("SELECT entry FROM hosted_blocked_personal WHERE organization=$1 AND mailbox_id=$2 ORDER BY position")
            .bind(who.proof.organization()).bind(mailbox).fetch_all(self.db).await?)
    }

    /// Names the operator secret that holds a domain's DKIM key, or with None turns signing off. Never the key.
    pub async fn dkim_set(&self, who: &'a Admitted, domain: &str, key: Option<&str>) -> Result<Changed, Refused> {
        self.engine()?;
        let domain = Domain::parse(domain)?;
        // The name is kept exactly as it was accepted: a key reference has one form.
        key.map(KeyReference::parse).transpose()?;
        let mut open = self.open(who, true).await?;
        let (id, _, _) = open.domain(&domain).await?;
        let organization = open.checked.organization();
        // A name is not a right to a key: the secrets of every organization are read from one directory of the filter.
        // The domain signs only with a key the server's administrator granted to this very domain (`dkim_grant`).
        // Whatever else the name is, a key of another organization, of another domain of this one, or of nobody, the
        // answer is the same, and nothing is written and no engine asked: it does not say which keys exist.
        if let Some(key) = key {
            let granted: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM hosting_dkim_grant WHERE organization=$1 AND domain_id=$2 AND key=$3)")
                .bind(organization).bind(id).bind(key).fetch_one(&mut *open.tx).await?;
            if !granted { return Err(Refusal::NotFound.into()) }
        }
        let before: Option<String> = sqlx::query_scalar("SELECT dkim_key FROM hosted_domain WHERE organization=$1 AND id=$2").bind(organization).bind(id).fetch_one(&mut *open.tx).await?;
        sqlx::query("UPDATE hosted_domain SET dkim_key=$3 WHERE organization=$1 AND id=$2").bind(organization).bind(id).bind(key).execute(&mut *open.tx).await?;
        let intent = open.intend(Kind::DkimSet, id, Some(id), false).await?;
        open.before(&intent, before.as_slice()).await?;
        self.told(open, intent, None).await
    }

    /// Grants one operator secret that holds a DKIM key to one domain of one organization, by its name. Only the
    /// server's administrator does: the key is the operator's. The grant is of the domain's own row, so a domain that
    /// is removed and added again, by this organization or another, has none, and a key is granted to one domain only
    /// (a second grant of the name is a conflict). Granting again what is granted changes nothing. No engine is asked:
    /// a grant signs nothing until the organization names the key (`dkim_set`). The audit record names the domain.
    /// Provisional: the routes do not exist, and whether the grant is the server administrator's is the owner's.
    pub async fn dkim_grant(&self, who: &AdmittedServer, organization: &str, domain: &str, key: &str) -> Result<(), Refused> {
        self.engine()?;
        who.proof.admits(Scope::Server)?;
        let domain = Domain::parse(domain)?;
        KeyReference::parse(key)?;
        let mut tx = self.db.begin().await?;
        let id: Option<Uuid> = sqlx::query_scalar("SELECT id FROM hosted_domain WHERE organization=$1 AND name=$2 AND removed_at IS NULL FOR UPDATE")
            .bind(organization).bind(domain.as_str()).fetch_optional(&mut *tx).await?;
        let id = id.ok_or(Refusal::NotFound)?;
        let granted = sqlx::query("INSERT INTO hosting_dkim_grant (organization,domain_id,key,granted_by) VALUES ($1,$2,$3,$4) ON CONFLICT (organization,domain_id,key) DO NOTHING")
            .bind(organization).bind(id).bind(key).bind(who.actor()).execute(&mut *tx).await.map_err(taken_error)?.rows_affected();
        if granted == 1 { audit_of(&mut *tx, who.organization(), who.actor(), "hosting.dkim.grant", Some(id), "granted", None).await?; }
        tx.commit().await?;
        Ok(())
    }

    /// Takes a grant back. Refused as a conflict while the domain signs with the key or a change of its key is not
    /// settled: the organization turns signing off first (`dkim_set` with None), so no revision in force names a key
    /// that is not granted.
    pub async fn dkim_grant_withdraw(&self, who: &AdmittedServer, organization: &str, domain: &str, key: &str) -> Result<(), Refused> {
        self.engine()?;
        who.proof.admits(Scope::Server)?;
        let domain = Domain::parse(domain)?;
        KeyReference::parse(key)?;
        let mut tx = self.db.begin().await?;
        // The domain's rows are locked, as `dkim_set` locks the one it changes: the two never interleave.
        let rows: Vec<(Uuid, bool, Option<String>)> = sqlx::query_as("SELECT id, removed_at IS NULL, dkim_key FROM hosted_domain WHERE organization=$1 AND name=$2 FOR UPDATE")
            .bind(organization).bind(domain.as_str()).fetch_all(&mut *tx).await?;
        let ids: Vec<Uuid> = rows.iter().map(|(id, _, _)| *id).collect();
        let unsettled: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM hosting_intent WHERE organization=$1 AND target=ANY($2) AND operation=$3 AND state='pending')")
            .bind(organization).bind(&ids).bind(Kind::DkimSet.action()).fetch_one(&mut *tx).await?;
        if unsettled || rows.iter().any(|(_, live, named)| *live && named.as_deref() == Some(key)) { return Err(Refusal::Conflict.into()) }
        let withdrawn: Vec<Uuid> = sqlx::query_scalar("DELETE FROM hosting_dkim_grant WHERE organization=$1 AND domain_id=ANY($2) AND key=$3 RETURNING domain_id")
            .bind(organization).bind(&ids).bind(key).fetch_all(&mut *tx).await?;
        if withdrawn.is_empty() { return Err(Refusal::NotFound.into()) }
        for id in withdrawn { audit_of(&mut *tx, who.organization(), who.actor(), "hosting.dkim.grant", Some(id), "withdrawn", None).await?; }
        tx.commit().await?;
        Ok(())
    }

    /// The name of the operator secret a domain signs with, as Mail's tables hold it. No engine is asked.
    pub async fn dkim(&self, who: &Admitted, domain: &str) -> Result<Option<String>, Refused> {
        self.engine()?;
        let domain = Domain::parse(domain)?;
        let found: Option<Option<String>> = sqlx::query_scalar("SELECT dkim_key FROM hosted_domain WHERE organization=$1 AND name=$2 AND removed_at IS NULL")
            .bind(who.proof.organization()).bind(domain.as_str()).fetch_optional(self.db).await?;
        found.ok_or(Refusal::NotFound.into())
    }

    // Domains.

    /// Adds a domain for the organization, not verified. A name that is taken, or that overlaps a domain of another
    /// organization, is a conflict.
    pub async fn domain_add(&self, who: &'a Admitted, domain: &str) -> Result<(Uuid, Changed), Refused> {
        self.engine()?;
        let domain = Domain::parse(domain)?;
        let mut open = self.open(who, true).await?;
        // One lock for every organization: two of them can not claim overlapping names at the same time.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('org.fuzzypeanut.mail.hosted-domain', 0))").execute(&mut *open.tx).await?;
        let taken: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM hosted_domain WHERE removed_at IS NULL AND (name=$2 OR (organization<>$1
            AND (right($2, length(name) + 1) = '.' || name OR right(name, length($2) + 1) = '.' || $2))))")
            .bind(open.checked.organization()).bind(domain.as_str()).fetch_one(&mut *open.tx).await?;
        if taken { return Err(Refusal::Conflict.into()) }
        let id = Uuid::new_v4();
        sqlx::query("INSERT INTO hosted_domain (organization,id,name) VALUES ($1,$2,$3)").bind(open.checked.organization()).bind(id).bind(domain.as_str())
            .execute(&mut *open.tx).await.map_err(taken_error)?;
        let intent = open.intend(Kind::DomainAdd, id, Some(id), false).await?;
        Ok((id, self.told(open, intent, None).await?))
    }

    /// Marks a domain verified. The proof comes from Mail's DNS check, never from the request.
    pub async fn domain_verify(&self, who: &'a Admitted, proof: &DnsProof) -> Result<Changed, Refused> {
        let mut open = self.open(who, true).await?;
        let (id, verified, _) = open.domain(&proof.domain).await?;
        if verified { return Err(Refusal::Conflict.into()) }
        sqlx::query("UPDATE hosted_domain SET verification='verified', verified_at=clock_timestamp() WHERE organization=$1 AND id=$2")
            .bind(open.checked.organization()).bind(id).execute(&mut *open.tx).await?;
        let intent = open.intend(Kind::DomainVerify, id, Some(id), false).await?;
        self.told(open, intent, None).await
    }

    /// Disables a domain. The interface has no call that enables it again.
    pub async fn domain_disable(&self, who: &'a Admitted, domain: &str) -> Result<Changed, Refused> {
        self.engine()?;
        let domain = Domain::parse(domain)?;
        let (mut open, ordered) = self.open_withdrawal(who, None, Some(&domain)).await?;
        let (id, _, disabled) = open.domain(&domain).await?;
        if disabled { return Err(Refusal::Conflict.into()) }
        // A change of this domain that was committed meanwhile: asked again, the withdrawal is ordered after it.
        if !ordered && depends(&mut open.tx, open.checked.organization(), None, Some(&domain)).await? { return Err(Refusal::Deferred.into()) }
        sqlx::query("UPDATE hosted_domain SET disabled=true WHERE organization=$1 AND id=$2").bind(open.checked.organization()).bind(id).execute(&mut *open.tx).await?;
        let intent = open.intend(Kind::DomainDisable, id, Some(id), false).await?;
        self.told(open, intent, None).await
    }

    /// Removes a domain that has no mailbox left. Its row stays, so its identifier is never used again.
    pub async fn domain_remove(&self, who: &'a Admitted, domain: &str) -> Result<Changed, Refused> {
        self.engine()?;
        let domain = Domain::parse(domain)?;
        let mut open = self.open(who, true).await?;
        let (id, _, _) = open.domain(&domain).await?;
        let used: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM hosted_mailbox WHERE organization=$1 AND domain_id=$2 AND removed_at IS NULL)")
            .bind(open.checked.organization()).bind(id).fetch_one(&mut *open.tx).await?;
        if used { return Err(Refusal::Conflict.into()) }
        sqlx::query("UPDATE hosted_domain SET removed_at=clock_timestamp() WHERE organization=$1 AND id=$2").bind(open.checked.organization()).bind(id)
            .execute(&mut *open.tx).await?;
        let intent = open.intend(Kind::DomainRemove, id, Some(id), false).await?;
        self.told(open, intent, None).await
    }

    /// The organization's domains that are not removed. Mail's own tables answer; no engine is asked.
    pub async fn domains(&self, who: &Admitted) -> Result<Vec<HostedDomain>, Refused> {
        self.engine()?;
        let rows: Vec<(Uuid, String, String, bool)> = sqlx::query_as("SELECT id,name,verification,disabled FROM hosted_domain
            WHERE organization=$1 AND removed_at IS NULL ORDER BY name").bind(who.proof.organization()).fetch_all(self.db).await?;
        Ok(rows.into_iter().map(|(id, name, verification, disabled)| HostedDomain { id, name, verified: verification == "verified", disabled }).collect())
    }

    // Mailboxes.

    /// Creates a mailbox for a member of the organization in one of its domains. Mail chooses the identifier.
    /// Provisional: the member must be known to Mail as currently authorized in this organization (`actor_access`),
    /// and has at most one mailbox in a domain.
    pub async fn mailbox_create(&self, who: &'a Admitted, address: &str, account: Uuid) -> Result<(MailboxId, Changed), Refused> {
        self.engine()?;
        let address = Address::parse(address)?;
        // The address of a removed mailbox is free at once, also for another organization that now has the domain: the
        // engine keeps what it accepted for a mailbox under the mailbox's identifier, never under its address, and
        // returns it when the mailbox is gone (PRD 0093, piece 8c-21; Engine A: `engine::a::render`).
        let mut open = self.open(who, true).await?;
        let (domain, _, disabled) = open.domain(&address.domain()).await?;
        if disabled { return Err(Refusal::Disabled.into()) }
        let member: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM actor_access WHERE organization=$1 AND actor=$2 AND denied_at IS NULL)")
            .bind(open.checked.organization()).bind(account).fetch_one(&mut *open.tx).await?;
        if !member { return Err(Refusal::NotFound.into()) }
        let local = address.as_str().split_once('@').map(|(local, _)| local).unwrap_or_default();
        let mailbox = Mailbox { id: MailboxId(Uuid::new_v4()), address: address.clone(), account };
        sqlx::query("INSERT INTO hosted_mailbox (organization,id,domain_id,local_part,account) VALUES ($1,$2,$3,$4,$5)")
            .bind(open.checked.organization()).bind(mailbox.id.0).bind(domain).bind(local).bind(account).execute(&mut *open.tx).await.map_err(taken_error)?;
        let intent = open.intend(Kind::MailboxCreate, mailbox.id.0, Some(mailbox.id.0), false).await?;
        Ok((mailbox.id, self.told(open, intent, None).await?))
    }

    /// Disables a mailbox: the engine takes no sign-in for it and defers its mail.
    pub async fn mailbox_disable(&self, who: &'a Admitted, mailbox: Uuid) -> Result<Changed, Refused> {
        let (mut open, ordered) = self.open_withdrawal(who, Some(mailbox), None).await?;
        let (_, disabled) = open.mailbox(mailbox).await?;
        if disabled { return Err(Refusal::Conflict.into()) }
        if !ordered && depends(&mut open.tx, open.checked.organization(), Some(mailbox), None).await? { return Err(Refusal::Deferred.into()) }
        sqlx::query("UPDATE hosted_mailbox SET disabled=true WHERE organization=$1 AND id=$2").bind(open.checked.organization()).bind(mailbox).execute(&mut *open.tx).await?;
        let intent = open.intend(Kind::MailboxDisable, mailbox, Some(mailbox), false).await?;
        self.told(open, intent, None).await
    }

    /// Restores a disabled mailbox.
    pub async fn mailbox_restore(&self, who: &'a Admitted, mailbox: Uuid) -> Result<Changed, Refused> {
        let mut open = self.open(who, true).await?;
        let (_, disabled) = open.mailbox(mailbox).await?;
        if !disabled { return Err(Refusal::Conflict.into()) }
        sqlx::query("UPDATE hosted_mailbox SET disabled=false WHERE organization=$1 AND id=$2").bind(open.checked.organization()).bind(mailbox).execute(&mut *open.tx).await?;
        let intent = open.intend(Kind::MailboxRestore, mailbox, Some(mailbox), false).await?;
        self.told(open, intent, None).await
    }

    /// Removes a mailbox whose every credential is revoked with the engine's confirmation. Its row stays, so its
    /// identifier, which names its storage, is never used again.
    pub async fn mailbox_remove(&self, who: &'a Admitted, mailbox: Uuid) -> Result<Changed, Refused> {
        let (mut open, ordered) = self.open_withdrawal(who, Some(mailbox), None).await?;
        open.mailbox(mailbox).await?;
        if !ordered && depends(&mut open.tx, open.checked.organization(), Some(mailbox), None).await? { return Err(Refusal::Deferred.into()) }
        let usable: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM hosted_credential WHERE organization=$1 AND mailbox_id=$2 AND confirmed_at IS NULL)")
            .bind(open.checked.organization()).bind(mailbox).fetch_one(&mut *open.tx).await?;
        if usable { return Err(Refusal::Conflict.into()) }
        sqlx::query("UPDATE hosted_mailbox SET removed_at=clock_timestamp() WHERE organization=$1 AND id=$2").bind(open.checked.organization()).bind(mailbox)
            .execute(&mut *open.tx).await?;
        let intent = open.intend(Kind::MailboxRemove, mailbox, Some(mailbox), false).await?;
        self.told(open, intent, None).await
    }

    /// The organization's mailboxes that are not removed. Mail's own tables answer; no engine is asked.
    pub async fn mailboxes(&self, who: &Admitted) -> Result<Vec<HostedMailbox>, Refused> {
        self.engine()?;
        let rows: Vec<(Uuid, String, Uuid, bool)> = sqlx::query_as("SELECT m.id, m.local_part || '@' || d.name, m.account, m.disabled FROM hosted_mailbox m
            JOIN hosted_domain d ON d.organization=m.organization AND d.id=m.domain_id WHERE m.organization=$1 AND m.removed_at IS NULL ORDER BY 2")
            .bind(who.proof.organization()).fetch_all(self.db).await?;
        Ok(rows.into_iter().map(|(id, address, account, disabled)| HostedMailbox { id: MailboxId(id), address, account, disabled }).collect())
    }

    // Credentials.

    /// Issues the machine credential of a mailbox. The secret is random, goes to the engine in memory and comes back
    /// sealed; the table keeps its salted hash. Provisional: a mailbox has one credential in use, so a second is a conflict.
    pub async fn credential_issue(&self, who: &'a Admitted, mailbox: Uuid) -> Result<Issued, Refused> {
        let mut open = self.open(who, true).await?;
        let (account, disabled) = open.mailbox(mailbox).await?;
        if disabled { return Err(Refusal::Disabled.into()) }
        let (secret, salt) = generated()?;
        let (secret, hash) = hash_of(secret, salt).await?;
        let credential = CredentialId(Uuid::new_v4());
        sqlx::query("INSERT INTO hosted_credential (organization,id,mailbox_id,scheme,hash,issued_by) VALUES ($1,$2,$3,$4,$5,$6)")
            .bind(open.checked.organization()).bind(credential.0).bind(mailbox).bind(SCHEME).bind(&hash).bind(open.checked.actor())
            .execute(&mut *open.tx).await.map_err(taken_error)?;
        let sealed = self.sealer.seal(secret.expose(), open.checked.organization(), account, mailbox).map_err(|_| Refused::Because(Refusal::Unavailable))?;
        // The secret goes to the engine from here, in memory, after the row and the intent are committed. If the
        // engine does not take it now, the credential is withdrawn: the sealed secret is returned only for a
        // credential the engine has.
        let intent = open.intend(Kind::CredentialIssue, credential.0, Some(mailbox), false).await?;
        Ok(Issued { credential, sealed, change: self.told(open, intent, Some(&secret)).await? })
    }

    /// Whether the engine accepts a credential now. The sealed secret must be this credential's own, which Mail checks
    /// against its stored hash first. Mail refuses a revoked one itself, confirmed or not, without asking.
    pub async fn credential_check(&self, who: &Admitted, mailbox: Uuid, credential: Uuid, sealed: &[u8]) -> Result<SignIn, Refused> {
        let engine = self.engine()?;
        let found: Option<(String, Uuid, bool, String)> = sqlx::query_as("SELECT c.organization, m.account, c.revoked_at IS NOT NULL, c.hash FROM hosted_credential c
            JOIN hosted_mailbox m ON m.organization=c.organization AND m.id=c.mailbox_id
            WHERE c.organization=$1 AND c.mailbox_id=$2 AND c.id=$3 AND m.removed_at IS NULL")
            .bind(who.proof.organization()).bind(mailbox).bind(credential).fetch_optional(self.db).await?;
        let (organization, account, revoked, hash) = found.ok_or(Refusal::NotFound)?;
        who.proof.admits(Scope::Organization(&organization))?;
        let secret = self.sealer.open(sealed, who.proof.organization(), account, mailbox).ok_or(Refusal::Invalid)?;
        let (secret, own) = tokio::task::spawn_blocking(move || { let own = verified(&secret, &hash); (secret, own) }).await
            .map_err(|_| Refused::Because(Refusal::Unavailable))?;
        if !own { return Err(Refusal::Invalid.into()) }
        let answer = if revoked { SignIn { accepted: false } } else { engine.credential_check(&who.proof, MailboxId(mailbox), &secret).await? };
        audit(self.db, &who.proof, "hosting.credential.check", Some(mailbox), if answer.accepted { "accepted" } else { "refused" }, None).await?;
        Ok(answer)
    }

    /// Revokes a credential. Mail commits the revocation and its intent first, and refuses the credential from that
    /// commit on, whatever happens next: the engine not asked, not reached, not confirming, or the service dying.
    /// `confirmed` is true only if the engine confirmed that sign-in is refused and no session remains; until then the
    /// revision stays a target, and asking again, or the reconciler, asks the engine again. A confirmed revocation can
    /// not be repeated. A revocation never waits for another change of the organization.
    pub async fn credential_revoke(&self, who: &'a Admitted, mailbox: Uuid, credential: Uuid) -> Result<Revoked, Refused> {
        let mut open = self.open(who, false).await?;
        let proof = open.checked;
        open.mailbox(mailbox).await?;
        let found: Option<(String, Option<i64>, bool)> = sqlx::query_as("SELECT organization, revoked_revision, confirmed_at IS NOT NULL FROM hosted_credential
            WHERE organization=$1 AND mailbox_id=$2 AND id=$3 FOR UPDATE").bind(open.checked.organization()).bind(mailbox).bind(credential)
            .fetch_optional(&mut *open.tx).await?;
        let (organization, recorded, done) = found.ok_or(Refusal::NotFound)?;
        open.checked.admits(Scope::Organization(&organization))?;
        if done { return Err(Refusal::Conflict.into()) }
        let access = Access::Credential(mailbox, credential);
        let mut unanswered = Unanswered(true);
        let intent = match recorded {
            None => {
                sqlx::query("UPDATE hosted_credential SET revoked_at=clock_timestamp(), revoked_by=$4, revoked_revision=0 WHERE organization=$1 AND mailbox_id=$2 AND id=$3")
                    .bind(open.checked.organization()).bind(mailbox).bind(credential).bind(open.checked.actor()).execute(&mut *open.tx).await?;
                let intent = open.intend(Kind::CredentialRevoke, credential, Some(mailbox), false).await?;
                sqlx::query("UPDATE hosted_credential SET revoked_revision=$3 WHERE organization=$1 AND id=$2").bind(open.checked.organization()).bind(credential).bind(intent.revision)
                    .execute(&mut *open.tx).await?;
                self.reached(Step::IntentCommit)?;
                self.committed(proof, open.tx, &intent, &access).await?;
                self.reached(Step::AfterIntent)?;
                intent
            }
            Some(revision) => {
                let row: IntentRow = sqlx::query_as(&format!("SELECT {INTENT} FROM hosting_intent WHERE organization=$1 AND revision=$2"))
                    .bind(open.checked.organization()).bind(revision).fetch_one(&mut *open.tx).await?;
                open.tx.rollback().await?;
                intent_of(row)?
            }
        };
        // Owed at the engine already, before the turn is waited for, and asked before every change that waits.
        let settled = self.withdrawing(proof, &intent, &access).await?;
        unanswered.0 = false;
        Ok(Revoked { confirmed: settled == Settled::Active, revision: number(intent.revision) })
    }

    /// The credentials of a mailbox, without their hashes. Mail's own tables answer; no engine is asked.
    pub async fn credentials(&self, who: &Admitted, mailbox: Uuid) -> Result<Vec<HostedCredential>, Refused> {
        self.engine()?;
        let rows: Vec<(Uuid, bool, bool)> = sqlx::query_as("SELECT id, revoked_at IS NOT NULL, confirmed_at IS NOT NULL FROM hosted_credential
            WHERE organization=$1 AND mailbox_id=$2 ORDER BY issued_at, id").bind(who.proof.organization()).bind(mailbox).fetch_all(self.db).await?;
        Ok(rows.into_iter().map(|(id, revoked, confirmed)| HostedCredential { id: CredentialId(id), revoked: revoked.then_some(confirmed) }).collect())
    }

    // Configuration revisions.

    /// The organization's revisions. Mail's own tables answer; no engine is asked.
    pub async fn revisions(&self, who: &Admitted) -> Result<Revisions, Refused> {
        self.engine()?;
        Ok(revisions(self.db, who.proof.organization()).await?)
    }

    /// Replays the organization's intents that are not settled, then asks the engine's status and records as active
    /// each pending revision that the generation in force proves (`proven`), and as pending again each one the engine
    /// has gone back behind. A target revision is never confirmed by a status: only the answer to its own intent can.
    pub async fn revisions_confirm(&self, who: &'a Admitted) -> Result<Revisions, Refused> {
        let engine = self.engine()?;
        // On demand, for this organization: an intent that is not settled is replayed first.
        let _ = self.replay(who.proof.organization()).await;
        let mut open = self.open(who, false).await?;
        let status = engine.status(Reach::Organization(open.checked)).await?;
        settle_pending(&mut open.tx, open.checked.organization(), generation(&status).as_ref()).await?;
        let now = revisions(&mut *open.tx, open.checked.organization()).await?;
        let settled = now.active == now.target;
        audit(&mut *open.tx, open.checked, "hosting.revision.confirm", None, if settled { "active" } else { "pending" },
            now.active.as_ref().map(|active| stored(active.revision)).transpose()?).await?;
        open.tx.commit().await?;
        Ok(now)
    }

    // Status and diagnosis.

    /// The engine's status as this organization may see it.
    pub async fn status(&self, who: &Admitted) -> Result<Status, Refused> {
        let status = self.engine()?.status(Reach::Organization(&who.proof)).await?;
        audit(self.db, &who.proof, "hosting.status.read", None, "success", None).await?;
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
        let found: Option<(String, Uuid)> = sqlx::query_as("SELECT organization, mailbox_id FROM hosted_delivery WHERE organization=$1 AND id=$2")
            .bind(who.proof.organization()).bind(delivery).fetch_optional(self.db).await?;
        let (organization, mailbox) = found.ok_or(Refusal::NotFound)?;
        who.proof.admits(Scope::Organization(&organization))?;
        let diagnosis = engine.diagnose(&who.proof, DeliveryId(delivery)).await?;
        if diagnosis.mailbox != MailboxId(mailbox) || diagnosis.delivery != DeliveryId(delivery) { return Err(Refusal::Unavailable.into()) }
        audit(self.db, &who.proof, "hosting.delivery.diagnose", Some(mailbox), "success", None).await?;
        Ok(diagnosis)
    }
}

// What an engine's adapter reads from this layer. Engine A renders its whole configuration from Mail's tables.

/// The hashes of the credentials being issued right now, for an engine that renders the hash Mail keeps: the one in
/// the row that `credential_issue` committed before it asked.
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

/// What an engine that is configured from Mail's tables starts from: the server's values and every organization's.
///
/// A change whose intent is not settled is in Mail's tables already (the tables say what is wanted), and no engine
/// answered for it. Whether it is part of this reading:
/// - A change the engine was never asked for (the service died after the commit) is left out: the domain or mailbox it
///   added is not read, the value it replaced is read from what the change kept (`hosting_intent_before`), and so on,
///   each kind by its own rule below. So one organization's change that can not be rendered (a list that is valid and
///   too large) is never rendered together with another's, and is never answered to another's intent. The reconciler
///   asks for each such change by itself, and a refusal is that change's own.
/// - A change the engine was asked for (`outstanding`) may be in force there. With `asked` it is part of the reading
///   and named in `resumed`, so that an engine that runs it makes no revision and answers the reconciler's question as
///   the same operation. Without `asked` it is left out like the others: the reading an adapter falls back to when
///   the first does not render (the engine was asked, refused, and Mail died before it recorded the refusal).
/// - A change that takes access away (`Kind::withdraws`; a revocation is in the mailbox's `revoking`) is always part
///   of it, from the moment it is committed, and named in `resumed`: no revision may give that access back, and such a
///   change only ever takes something out.
/// `fence` is the number of `hosting_fence` at this reading: a configuration made from it carries it.
pub struct HeldAll { pub fence: u64, pub sensitivity: Sensitivity, pub blocked: Vec<String>, pub resumed: Vec<Intended>, pub organizations: Vec<Held> }
/// `blocked` is the organization's own list, in its order.
pub struct Held { pub organization: String, pub domains: Vec<HeldDomain>, pub mailboxes: Vec<HeldMailbox>, pub blocked: Vec<String>, pub resumed: Vec<Resumed> }
/// A change that this reading includes and whose intent is not settled: Mail will ask the engine for it, by this name.
/// `users` are the addresses whose sessions the change ends, for a change that takes access away.
pub struct Resumed { pub intended: Intended, pub users: Vec<String> }
/// `key` names the operator secret with the domain's DKIM key, and only one that is granted to this domain. `closed`:
/// the installation has the domain and does not serve it, because it is moved or because it is a copy that is kept.
pub struct HeldDomain { pub name: String, pub verified: bool, pub disabled: bool, pub closed: bool, pub key: Option<String> }
/// `credential` is the one in use, with its hash. `revoking` are credentials whose revocation is recorded and that the
/// engine has not confirmed yet.
/// `blocked` is the list of the mailbox's member, in its order.
pub struct HeldMailbox { pub id: Uuid, pub address: String, pub account: Uuid, pub disabled: bool, pub credential: Option<(Uuid, String)>, pub revoking: Vec<Uuid>, pub blocked: Vec<String> }

/// The number that every hold, switch and back-out of a move raises (`hosting_fence`).
pub async fn fence_number(db: &PgPool) -> Result<u64, sqlx::Error> {
    sqlx::query_scalar::<_, i64>("SELECT fence FROM hosting_fence").fetch_one(db).await.map(|fence| u64::try_from(fence).unwrap_or(0))
}

/// The reading `HeldAll` describes, as one consistent reading.
/// `installation`: only the domains it has a place in (`hosting_place`), with their mailboxes. A domain without a place
/// belongs to `engine::PRIMARY`.
/// No member asks for this: the adapter of the selected engine does, once, when it starts to configure the engine.
pub async fn held(db: &PgPool, asked: bool, installation: &str) -> Result<HeldAll, sqlx::Error> {
    let mut tx = db.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY").execute(&mut *tx).await?;
    // A revocation is not among them: the mailbox's `revoking` says it, and it is asked for as often as needed.
    let unsettled: Vec<IntentRow> = sqlx::query_as(&format!("SELECT {INTENT} FROM hosting_intent WHERE state='pending' AND operation<>$1 ORDER BY 1,3"))
        .bind(Kind::CredentialRevoke.action()).fetch_all(&mut *tx).await?;
    // A domain whose removal is not settled is still the engine's, unless the removal is part of this reading (below).
    let domains: Vec<(String, Uuid, String, String, bool, Option<String>)> = sqlx::query_as("SELECT organization,id,name,verification,disabled,dkim_key FROM hosted_domain
        WHERE removed_at IS NULL OR id IN (SELECT target FROM hosting_intent WHERE state='pending' AND operation=$1) ORDER BY organization,name")
        .bind(Kind::DomainRemove.action()).fetch_all(&mut *tx).await?;
    let places: Vec<(Uuid, String, bool)> = sqlx::query_as("SELECT domain_id,installation,open FROM hosting_place").fetch_all(&mut *tx).await?;
    let fence: i64 = sqlx::query_scalar("SELECT fence FROM hosting_fence").fetch_one(&mut *tx).await?;
    // Whether the installation has the domain, and then whether the domain is closed there.
    let closed_here = |domain: Uuid| match places.iter().find(|(id, at, _)| *id == domain && at == installation) {
        Some((_, _, open)) => Some(!open),
        None => (installation == crate::engine::PRIMARY && !places.iter().any(|(id, ..)| *id == domain)).then_some(false),
    };
    let grants: Vec<(Uuid, String)> = sqlx::query_as("SELECT domain_id,key FROM hosting_dkim_grant").fetch_all(&mut *tx).await?;
    let sensitivity: Option<String> = sqlx::query_scalar("SELECT sensitivity FROM hosting_server").fetch_optional(&mut *tx).await?;
    let server: Vec<String> = sqlx::query_scalar("SELECT entry FROM hosting_server_blocked ORDER BY position").fetch_all(&mut *tx).await?;
    let shared: Vec<(String, String)> = sqlx::query_as("SELECT organization,entry FROM hosted_blocked_organization ORDER BY organization,position").fetch_all(&mut *tx).await?;
    let personal: Vec<(Uuid, String)> = sqlx::query_as("SELECT mailbox_id,entry FROM hosted_blocked_personal ORDER BY organization,mailbox_id,position").fetch_all(&mut *tx).await?;
    let mailboxes: Vec<(String, Uuid, String, Uuid, bool, Uuid)> = sqlx::query_as("SELECT m.organization, m.id, m.local_part || '@' || d.name, m.account, m.disabled, m.domain_id FROM hosted_mailbox m
        JOIN hosted_domain d ON d.organization=m.organization AND d.id=m.domain_id WHERE m.removed_at IS NULL ORDER BY 1,3").fetch_all(&mut *tx).await?;
    let credentials: Vec<(Uuid, Uuid, String, bool)> = sqlx::query_as("SELECT mailbox_id, id, hash, revoked_at IS NOT NULL FROM hosted_credential WHERE confirmed_at IS NULL ORDER BY issued_at, id")
        .fetch_all(&mut *tx).await?;
    // What each unsettled change of a list or a key name replaced, and what the server's unsettled changes replaced.
    let kept: Vec<(Uuid, String)> = sqlx::query_as("SELECT b.id, b.value FROM hosting_intent_before b JOIN hosting_intent i ON i.organization=b.organization AND i.id=b.id
        WHERE i.state='pending' ORDER BY b.id, b.position").fetch_all(&mut *tx).await?;
    let unsettled_server: Vec<ServerIntentRow> = sqlx::query_as(&format!("SELECT {SERVER_INTENT} FROM hosting_server_intent i WHERE i.state='pending' ORDER BY i.revision")).fetch_all(&mut *tx).await?;
    // The unsettled changes the engine was asked for: it may have them.
    let outstanding: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM hosting_intent WHERE state='pending' AND outstanding UNION ALL SELECT id FROM hosting_server_intent WHERE state='pending' AND outstanding")
        .fetch_all(&mut *tx).await?;
    let kept_server: Vec<(Uuid, String)> = sqlx::query_as("SELECT b.id, b.value FROM hosting_server_intent_before b JOIN hosting_server_intent i ON i.id=b.id
        WHERE i.state='pending' ORDER BY b.id, b.position").fetch_all(&mut *tx).await?;
    let mut ended: Vec<(Uuid, Vec<String>)> = Vec::new();
    for (_, id, _, operation, target, ..) in &unsettled {
        if Kind::named(operation).is_some_and(Kind::withdraws) { ended.push((*id, sessions_ended(&mut tx, operation, *target).await?)); }
    }
    tx.commit().await?;

    let intents: Vec<Intent> = unsettled.into_iter().filter_map(|row| intent_of(row).ok()).collect();
    // Whether an unsettled change is not part of this reading.
    let left_out = |intent: &Intent| !intent.kind.withdraws() && !(asked && outstanding.contains(&intent.id));
    // The unsettled change of this kind for this target that is left out, if there is one: its identifier.
    let unsettled_of = |kind: Kind, organization: &str, target: Uuid| intents.iter().find(|intent| left_out(intent) && intent.kind == kind && intent.organization == organization && intent.target == target).map(|intent| intent.id);
    let before = |intent: Uuid| kept.iter().filter(|(id, _)| *id == intent).map(|(_, value)| value.clone()).collect::<Vec<String>>();
    let mut held: Vec<Held> = Vec::new();
    let of = |held: &mut Vec<Held>, organization: &str| -> usize {
        held.iter().position(|found| found.organization == organization).unwrap_or_else(|| { held.push(Held { organization: organization.to_owned(), domains: Vec::new(), mailboxes: Vec::new(), blocked: Vec::new(), resumed: Vec::new() }); held.len() - 1 })
    };
    for (organization, id, name, verification, disabled, key) in domains {
        let Some(closed) = closed_here(id) else { continue };
        // Added and not told: the engine has no such domain.
        if unsettled_of(Kind::DomainAdd, &organization, id).is_some() { continue }
        // The removal the engine was asked for is resumed below, as one it has: the domain is not here then. With both,
        // the removal would be answered as done and the domain would stay.
        if intents.iter().any(|intent| !left_out(intent) && intent.kind == Kind::DomainRemove && intent.organization == organization && intent.target == id) { continue }
        let verified = verification == "verified" && unsettled_of(Kind::DomainVerify, &organization, id).is_none();
        // The name before an unsettled change of the key, and never a name that is not granted to this domain.
        let key = match unsettled_of(Kind::DkimSet, &organization, id) { Some(intent) => before(intent).into_iter().next(), None => key };
        let key = key.filter(|key| grants.iter().any(|(domain, granted)| *domain == id && granted == key));
        let at = of(&mut held, &organization);
        held[at].domains.push(HeldDomain { name, verified, disabled, closed, key });
    }
    for (organization, entry) in shared {
        if unsettled_of(Kind::BlockedOrganizationSet, &organization, Uuid::nil()).is_some() { continue }
        let at = of(&mut held, &organization);
        held[at].blocked.push(entry);
    }
    for (organization, id, address, account, disabled, domain) in mailboxes {
        if closed_here(domain).is_none() { continue }
        if unsettled_of(Kind::MailboxCreate, &organization, id).is_some() { continue }
        let at = of(&mut held, &organization);
        // A credential whose issuing is left out: the engine did not take it while Mail held its secret, and it is
        // never offered again (`withdraw`).
        let credential = credentials.iter().find(|(mailbox, credential, _, revoked)| *mailbox == id && !revoked && unsettled_of(Kind::CredentialIssue, &organization, *credential).is_none())
            .map(|(_, credential, hash, _)| (*credential, hash.clone()));
        let revoking = credentials.iter().filter(|(mailbox, _, _, revoked)| *mailbox == id && *revoked).map(|(_, credential, _, _)| *credential).collect();
        let blocked = match unsettled_of(Kind::BlockedPersonalSet, &organization, id) {
            Some(intent) => before(intent),
            None => personal.iter().filter(|(mailbox, _)| *mailbox == id).map(|(_, entry)| entry.clone()).collect(),
        };
        // A mailbox whose restoring is not settled is still disabled.
        let disabled = disabled || unsettled_of(Kind::MailboxRestore, &organization, id).is_some();
        held[at].mailboxes.push(HeldMailbox { id, address, account, disabled, credential, revoking, blocked });
    }
    for intent in &intents {
        let at = of(&mut held, &intent.organization);
        if left_out(intent) {
            if intent.kind == Kind::BlockedOrganizationSet { held[at].blocked = before(intent.id); }
            continue
        }
        let users = ended.iter().find(|(id, _)| *id == intent.id).map(|(_, users)| users.clone()).unwrap_or_default();
        held[at].resumed.push(Resumed { intended: intent.intended(), users });
    }
    // The server's values, by the same rule: before each unsettled change that is left out, and with the others resumed.
    let of_server: Vec<ServerIntent> = unsettled_server.into_iter().filter_map(|row| server_intent_of(row).ok()).collect();
    let (resumed, left): (Vec<&ServerIntent>, Vec<&ServerIntent>) = of_server.iter().partition(|intent| asked && outstanding.contains(&intent.id));
    let before_server = |kind: ServerKind| left.iter().find(|intent| intent.kind == kind)
        .map(|intent| kept_server.iter().filter(|(id, _)| *id == intent.id).map(|(_, value)| value.clone()).collect::<Vec<String>>());
    let sensitivity = match before_server(ServerKind::SensitivitySet) { Some(before) => before.first().cloned(), None => sensitivity };
    let server = before_server(ServerKind::BlockedSet).unwrap_or(server);
    Ok(HeldAll { fence: u64::try_from(fence).unwrap_or(0), sensitivity: sensitivity.as_deref().and_then(sensitivity_named).unwrap_or(Sensitivity::Medium), blocked: server, resumed: resumed.into_iter().map(ServerIntent::intended).collect(), organizations: held })
}

/// A withdrawal of access that Mail's tables hold as committed and not confirmed, for an engine that is configured
/// from them: whose it is, what it withdraws and the addresses whose sessions it ends.
pub struct Owed { pub organization: String, pub access: Access, pub users: Vec<String> }

/// Every withdrawal of access with an intent that is not settled: the revocations, and the domains and mailboxes that
/// were disabled or removed. Mail asks the engine for each of them again until the engine confirms it (`recovering`).
/// Only those of the domains that `installation` writes: no other is asked to confirm them.
/// No member asks for this: the adapter of the selected engine does, when it starts, before it lets anything run.
pub async fn owed(db: &PgPool, installation: &str) -> Result<Vec<Owed>, sqlx::Error> {
    let mut tx = db.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY").execute(&mut *tx).await?;
    let rows: Vec<(String, String, Uuid)> = sqlx::query_as("SELECT organization, operation, target FROM hosting_intent WHERE state='pending' AND (operation=$1 OR operation=ANY($2)) ORDER BY organization, revision")
        .bind(Kind::CredentialRevoke.action()).bind(Kind::withdrawals()).fetch_all(&mut *tx).await?;
    let mut owed = Vec::new();
    for (organization, operation, target) in rows {
        let Some(access) = access(&mut tx, &organization, &operation, target).await? else { continue };
        if !moves::is_written_here(&mut tx, &organization, installation, target).await? { continue }
        let users = match &access {
            Access::Credential(mailbox, _) => sqlx::query_scalar("SELECT m.local_part || '@' || d.name FROM hosted_mailbox m
                JOIN hosted_domain d ON d.organization=m.organization AND d.id=m.domain_id WHERE m.organization=$1 AND m.id=$2").bind(&organization).bind(mailbox).fetch_all(&mut *tx).await?,
            _ => sessions_ended(&mut tx, &operation, target).await?,
        };
        owed.push(Owed { organization, access, users });
    }
    tx.commit().await?;
    Ok(owed)
}

/// The addresses whose sessions a change that takes access away ends: the mailbox's, or those of the domain's mailboxes.
async fn sessions_ended(db: &mut sqlx::PgConnection, operation: &str, target: Uuid) -> Result<Vec<String>, sqlx::Error> {
    match Kind::named(operation) {
        Some(Kind::MailboxDisable | Kind::MailboxRemove) => sqlx::query_scalar("SELECT m.local_part || '@' || d.name FROM hosted_mailbox m
            JOIN hosted_domain d ON d.organization=m.organization AND d.id=m.domain_id WHERE m.id=$1").bind(target).fetch_all(&mut *db).await,
        Some(Kind::DomainDisable) => sqlx::query_scalar("SELECT m.local_part || '@' || d.name FROM hosted_mailbox m
            JOIN hosted_domain d ON d.organization=m.organization AND d.id=m.domain_id WHERE d.id=$1 AND m.removed_at IS NULL ORDER BY 1").bind(target).fetch_all(&mut *db).await,
        _ => Ok(Vec::new()),
    }
}

/// Whether the proof's operation is one Mail's own tables hold as applied by the engine and ask for again: an intent
/// of the proof's organization with the proof's identifier and content, acknowledged, whose revision is pending
/// (`again`). `Some`: it is, with the addresses whose sessions it ends. An engine that forgot the operation (its
/// ledger is bounded, and an adapter that starts seeds only unsettled intents) may take it as a repetition on this
/// answer and on nothing the caller says. Not for a credential: Mail never asks for one again.
/// No member asks for this: an engine's adapter does, for an operation its ledger does not hold.
pub async fn replayable(db: &PgPool, who: &Checked) -> Result<Option<Vec<String>>, sqlx::Error> {
    let Some(intended) = who.intended() else { return Ok(None) };
    let mut tx = db.begin().await?;
    let row: Option<IntentRow> = sqlx::query_as(&format!("SELECT {INTENT} FROM hosting_intent
        JOIN hosting_revision r ON r.organization=hosting_intent.organization AND r.revision=hosting_intent.revision
        WHERE hosting_intent.organization=$1 AND hosting_intent.id=$2 AND hosting_intent.state='acknowledged' AND r.state='pending' AND hosting_intent.operation NOT IN ($3,$4)"))
        .bind(who.organization()).bind(intended.id).bind(Kind::CredentialIssue.action()).bind(Kind::CredentialRevoke.action()).fetch_optional(&mut *tx).await?;
    let Some(Ok(intent)) = row.map(intent_of) else { return Ok(None) };
    if intent.intended() != intended { return Ok(None) }
    let users = sessions_ended(&mut tx, intent.kind.action(), intent.target).await?;
    tx.commit().await?;
    Ok(Some(users))
}

/// Of the operations named, those Mail will not ask an engine for again: the intent is settled, and its revision is
/// in force or was refused. An intent that is acknowledged while its revision is pending is asked for again
/// (`again`), and an identifier these tables do not hold says nothing: neither is among them. A credential's
/// operation is among them as soon as its intent is settled, whatever its revision: Mail never asks for a credential
/// again (`again`, `replayable`), so nothing the engine keeps of that operation is used. Its revision stays as it is
/// recorded, pending until a generation proves it.
/// No member asks for this: an engine's adapter does, for its ledger, when the ledger has no room (`engine::Ledger`).
/// An operation of the server is resolved by the same rule, read in the server's intents and the server's revisions.
pub async fn resolved(db: &PgPool, operations: &[Uuid]) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar("SELECT i.id FROM hosting_intent i JOIN hosting_revision r ON r.organization=i.organization AND r.revision=i.revision
        WHERE i.id=ANY($1) AND i.state<>'pending' AND (r.state IN ('active','refused') OR i.operation IN ($2,$3))
        UNION ALL SELECT i.id FROM hosting_server_intent i JOIN hosting_server_revision s ON s.revision=i.revision
        WHERE i.id=ANY($1) AND i.state<>'pending' AND s.state IN ('active','refused')").bind(operations).bind(Kind::CredentialIssue.action()).bind(Kind::CredentialRevoke.action())
        .fetch_all(db).await
}

/// `replayable` for the server: whether the server's proof's operation is one Mail's tables hold as applied by the
/// engine and ask for again (`again_server`): an intent of the server with the proof's identifier and content,
/// acknowledged, whose revision is pending. No member asks for this: an engine's adapter does.
pub async fn replayable_server(db: &PgPool, who: &ServerChecked) -> Result<bool, sqlx::Error> {
    let Some(intended) = who.intended() else { return Ok(false) };
    let row: Option<ServerIntentRow> = sqlx::query_as(&format!("SELECT {SERVER_INTENT} FROM hosting_server_intent i JOIN hosting_server_revision s ON s.revision=i.revision
        WHERE i.id=$1 AND i.state='acknowledged' AND s.state='pending'")).bind(intended.id).fetch_optional(db).await?;
    Ok(row.map(server_intent_of).is_some_and(|intent| intent.is_ok_and(|intent| intent.intended() == intended)))
}

/// The revisions of an organization as `Revisions` defines them.
async fn revisions(db: impl sqlx::PgExecutor<'_>, organization: &str) -> Result<Revisions, sqlx::Error> {
    let rows: Vec<(i64, String, Vec<u8>)> = sqlx::query_as("SELECT revision, state, content_hash FROM hosting_revision WHERE organization=$1 AND state<>'refused' ORDER BY revision")
        .bind(organization).fetch_all(db).await?;
    let of = |(revision, _, hash): &(i64, String, Vec<u8>)| Revision { revision: number(*revision), hash: hex(hash) };
    let confirmed = rows.iter().take_while(|(_, state, _)| state == "active").count();
    Ok(Revisions {
        target: rows.last().map(of),
        pending: rows[confirmed..].iter().rev().find(|(_, state, _)| state == "pending").map(of),
        active: confirmed.checked_sub(1).map(|last| of(&rows[last])),
    })
}
