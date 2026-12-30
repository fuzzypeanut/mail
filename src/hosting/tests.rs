//! Tests of the hosting state (PRD 0093) against the test double. Those marked ignored need the PostgreSQL of
//! tests/run.sh, migrated by Mail itself, and connect to it as Mail does: over TLS, as the runtime role. tests/run.sh
//! runs them in the service suite; `docker build --target test .` runs the others.

use std::{borrow::Cow, fs, path::PathBuf, sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering}, time::Duration};
use sqlx::{migrate::Migrator, postgres::{PgConnectOptions, PgPoolOptions, PgSslMode}};
use super::*;
use crate::engine::{Accepted, Address, Asked, Blocked, Change, Description, Entry, Inbound, KeyReference, Operation, Outbound, PartStatus, Quota, Receipt, Revocation, Sensitivity,
    double::{Double, Fault}};

const NO_ENGINE: Refused = Refused::NoEngine;
fn because(refusal: Refusal) -> Refused { Refused::Because(refusal) }
pub(super) fn sealer() -> Sealer { Sealer::new(&[7; 32]).expect("a key") }
pub(super) fn tag() -> String { Uuid::new_v4().simple().to_string()[..12].to_owned() }

#[path = "recovery_tests.rs"]
mod recovery;
#[path = "moves_tests.rs"]
mod moves;

/// The Mail database of tests/run.sh, as the runtime role.
pub(super) async fn database() -> PgPool {
    PgPoolOptions::new().max_connections(4).connect_with(runtime_role()).await.expect("the Mail database")
}
fn runtime_role() -> PgConnectOptions {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let bundle = PathBuf::from(std::env::var("FP_MAIL_TEST_BUNDLE").expect("FP_MAIL_TEST_BUNDLE names the workload bundle of tests/run.sh"));
    let config: serde_json::Value = serde_json::from_slice(&fs::read(bundle.join("application.json")).expect("application.json")).expect("a configuration");
    config["databaseUrl"].as_str().expect("databaseUrl").parse::<PgConnectOptions>().expect("a database URL")
        .ssl_mode(PgSslMode::VerifyFull).ssl_root_cert(bundle.join("gateway-ca.crt"))
}

/// Mail's own pool, here with one connection, so that each user gets what the one before left.
#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn a_connection_that_was_given_up_serves_the_next_user() {
    let db = crate::pool::pool(1).acquire_timeout(Duration::from_secs(20)).connect_with(crate::pool::limited(runtime_role())).await.expect("the Mail database");
    let sound = async |after: &str| {
        // Within a transaction that somebody left open both times would be the same.
        let time = async || sqlx::query_scalar::<_, chrono::DateTime<chrono::Utc>>("SELECT transaction_timestamp()").fetch_one(&db).await
            .unwrap_or_else(|error| panic!("a statement after {after}: {error}"));
        assert_ne!(time().await, time().await, "a transaction is still open after {after}");
    };
    sound("the start").await;
    sqlx::query("BEGIN").execute(&db).await.expect("a transaction nobody ends");
    sound("an open transaction").await;
    let _ = tokio::time::timeout(Duration::from_millis(200), sqlx::query("SELECT pg_sleep(1), 1 / (extract(epoch FROM clock_timestamp() - now()) < 0)::int").execute(&db)).await;
    sound("a statement that failed after it was given up").await;
    let mut transaction = db.begin().await.expect("a transaction");
    let _ = tokio::time::timeout(Duration::from_millis(200), sqlx::query("SELECT pg_sleep(1), 1 / (extract(epoch FROM clock_timestamp() - now()) < 0)::int").execute(&mut *transaction)).await;
    drop(transaction);
    sound("a transaction whose statement failed after it was given up").await;
}

/// A synthetic organization with an administrator, one member Mail knows as authorized, and a domain name of its own.
struct Organization { who: Admitted, name: String, domain: String, member: Uuid, _among: Option<Among> }

/// The tests run beside each other in one process and share what one Mail service has once: the turn at the engine and
/// the tables. A test that holds the turn for longer than another test's change waits for it, or that puts a constraint
/// on a table, runs `alone`: the other test would be deferred, or lose a lease, as it should with one service, and say
/// nothing about its own case. Every other test is `among` the others for as long as it has an organization.
static RUNNING: std::sync::Mutex<(usize, bool)> = std::sync::Mutex::new((0, false));
struct Among;
struct Alone;
impl Drop for Among { fn drop(&mut self) { RUNNING.lock().unwrap().0 -= 1 } }
impl Drop for Alone { fn drop(&mut self) { RUNNING.lock().unwrap().1 = false } }
async fn among() -> Among {
    loop {
        { let mut running = RUNNING.lock().unwrap(); if !running.1 { running.0 += 1; return Among } }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
async fn alone() -> Alone {
    loop {
        { let mut running = RUNNING.lock().unwrap(); if *running == (0, false) { running.1 = true; return Alone } }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
pub(super) async fn member(db: &PgPool, organization: &str) -> Uuid {
    let member = Uuid::new_v4();
    sqlx::query("INSERT INTO actor_access (organization,actor,authorized_at) VALUES ($1,$2,clock_timestamp())").bind(organization).bind(member)
        .execute(db).await.expect("a member");
    member
}
async fn organization(db: &PgPool, under: &str) -> Organization {
    let among = among().await;
    Organization { _among: Some(among), ..organization_of(db, under).await }
}
/// An organization of a test that runs `alone`.
async fn organization_alone(db: &PgPool, under: &str, _: &Alone) -> Organization { organization_of(db, under).await }
async fn organization_of(db: &PgPool, under: &str) -> Organization {
    let tag = tag();
    let name = format!("org-hosting-{tag}");
    Organization { who: Admitted::synthetic(&name, Uuid::new_v4()), member: member(db, &name).await, domain: format!("h{tag}.{under}"), name, _among: None }
}

/// Everything Mail holds for an organization's hosting, with its audit records, as one digest.
async fn snapshot(db: &PgPool, organization: &str) -> String {
    sqlx::query_scalar("SELECT coalesce(md5(string_agg(x, '|' ORDER BY x)), 'nothing') FROM (
        SELECT 'organization' || to_jsonb(t)::text x FROM hosting_organization t WHERE organization=$1
        UNION ALL SELECT 'domain' || to_jsonb(t)::text FROM hosted_domain t WHERE organization=$1
        UNION ALL SELECT 'mailbox' || to_jsonb(t)::text FROM hosted_mailbox t WHERE organization=$1
        UNION ALL SELECT 'credential' || to_jsonb(t)::text FROM hosted_credential t WHERE organization=$1
        UNION ALL SELECT 'revision' || to_jsonb(t)::text FROM hosting_revision t WHERE organization=$1
        UNION ALL SELECT 'intent' || to_jsonb(t)::text FROM hosting_intent t WHERE organization=$1
        UNION ALL SELECT 'before' || to_jsonb(t)::text FROM hosting_intent_before t WHERE organization=$1
        UNION ALL SELECT 'delivery' || to_jsonb(t)::text FROM hosted_delivery t WHERE organization=$1
        UNION ALL SELECT 'blocked' || to_jsonb(t)::text FROM hosted_blocked_organization t WHERE organization=$1
        UNION ALL SELECT 'personal' || to_jsonb(t)::text FROM hosted_blocked_personal t WHERE organization=$1
        UNION ALL SELECT 'grant' || to_jsonb(t)::text FROM hosting_dkim_grant t WHERE organization=$1
        UNION ALL SELECT 'audit' || to_jsonb(t)::text FROM mail_audit t WHERE organization=$1) s").bind(organization).fetch_one(db).await.expect("a snapshot")
}
/// Every row Mail holds for the organization's hosting, and every audit record, as text.
async fn rows(db: &PgPool, organization: &str, audit_only: bool) -> Vec<String> {
    sqlx::query_scalar("SELECT x FROM (
        SELECT to_jsonb(t)::text x, false audit FROM hosted_domain t WHERE organization=$1
        UNION ALL SELECT to_jsonb(t)::text, false FROM hosted_mailbox t WHERE organization=$1
        UNION ALL SELECT to_jsonb(t)::text, false FROM hosted_credential t WHERE organization=$1
        UNION ALL SELECT to_jsonb(t)::text, false FROM hosting_revision t WHERE organization=$1
        UNION ALL SELECT to_jsonb(t)::text, false FROM hosting_intent t WHERE organization=$1
        UNION ALL SELECT to_jsonb(t)::text, false FROM hosted_delivery t WHERE organization=$1
        UNION ALL SELECT to_jsonb(t)::text, true FROM mail_audit t WHERE organization=$1) s WHERE audit OR NOT $2")
        .bind(organization).bind(audit_only).fetch_all(db).await.expect("rows")
}
type Record = (Uuid, String, Option<Uuid>, String, Option<i64>);
async fn audits(db: &PgPool, organization: &str) -> Vec<Record> {
    sqlx::query_as("SELECT actor,action,target,outcome,revision FROM mail_audit WHERE organization=$1 ORDER BY id").bind(organization).fetch_all(db).await.expect("audit records")
}

/// The organization's intents in the order of their revisions: the revision, the operation, the state, whether an
/// answer of the engine is outstanding, and how often the engine was asked.
type IntentState = (i64, String, String, bool, i32);
async fn intents(db: &PgPool, organization: &str) -> Vec<IntentState> {
    sqlx::query_as("SELECT revision, operation, state, outstanding, attempts FROM hosting_intent WHERE organization=$1 ORDER BY revision").bind(organization).fetch_all(db).await.expect("intents")
}
fn numbers(revisions: Revisions) -> (Option<u64>, Option<u64>, Option<u64>) {
    (revisions.target.map(|r| r.revision), revisions.pending.map(|r| r.revision), revisions.active.map(|r| r.revision))
}

/// The server's own values are one row for the whole database, and these tests share one database: the tests that
/// change them run one at a time.
static SERVER: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
/// Takes the server's turn, and starts from a server with no values, revisions or intents of its own: each test has
/// an engine of its own, and what an earlier test's engine acknowledged (its numbers and hashes) is nothing that this
/// test's engine runs. The audit records stay; each test's administrator is in an organization of its own.
pub(super) async fn server_turn(db: &PgPool) -> tokio::sync::MutexGuard<'static, ()> {
    let turn = SERVER.lock().await;
    for table in ["hosting_server_intent_before", "hosting_server_intent", "hosting_server_revision", "hosting_server_blocked", "hosting_server"] {
        sqlx::query(&format!("DELETE FROM {table}")).execute(db).await.expect("the server's rows of an earlier test removed");
    }
    turn
}
/// The intents of the server that one administrator's organization made, like `intents`.
async fn server_intents(db: &PgPool, administrator: &str) -> Vec<IntentState> {
    sqlx::query_as("SELECT revision, operation, state, outstanding, attempts FROM hosting_server_intent WHERE administrator=$1 ORDER BY revision").bind(administrator).fetch_all(db).await.expect("the server's intents")
}
/// One revision of the server: its state and the engine's number acknowledged for it.
async fn server_recorded(db: &PgPool, revision: u64) -> (String, Option<i64>) {
    sqlx::query_as("SELECT state, engine_revision FROM hosting_server_revision WHERE revision=$1").bind(number_signed(revision)).fetch_one(db).await.expect("a revision of the server")
}
/// Everything Mail holds of the server's own values, with one administrator's audit records, as one digest.
async fn server_snapshot(db: &PgPool, administrator: &str) -> String {
    sqlx::query_scalar("SELECT coalesce(md5(string_agg(x, '|' ORDER BY x)), 'nothing') FROM (
        SELECT 'server' || to_jsonb(t)::text x FROM hosting_server t
        UNION ALL SELECT 'blocked' || to_jsonb(t)::text FROM hosting_server_blocked t
        UNION ALL SELECT 'revision' || to_jsonb(t)::text FROM hosting_server_revision t
        UNION ALL SELECT 'intent' || to_jsonb(t)::text FROM hosting_server_intent t
        UNION ALL SELECT 'before' || to_jsonb(t)::text FROM hosting_server_intent_before t
        UNION ALL SELECT 'audit' || to_jsonb(t)::text FROM mail_audit t WHERE organization=$1) s").bind(administrator).fetch_one(db).await.expect("a snapshot of the server")
}
/// Two sensitivities that are not this one, and not each other.
fn others(sensitivity: Sensitivity) -> [Sensitivity; 2] {
    match sensitivity { Sensitivity::Low => [Sensitivity::Medium, Sensitivity::High], Sensitivity::Medium => [Sensitivity::High, Sensitivity::Low], Sensitivity::High => [Sensitivity::Low, Sensitivity::Medium] }
}

/// A verified domain with a mailbox for the member and its credential.
async fn hosted(hosting: &Hosting<'_>, organization: &Organization, local: &str) -> (Uuid, MailboxId, Issued) {
    let (domain, _) = hosting.domain_add(&organization.who, &organization.domain).await.expect("a domain");
    hosting.domain_verify(&organization.who, &DnsProof::synthetic(&organization.domain)).await.expect("a verified domain");
    let (mailbox, _) = hosting.mailbox_create(&organization.who, &format!("{local}@{}", organization.domain), organization.member).await.expect("a mailbox");
    (domain, mailbox, hosting.credential_issue(&organization.who, mailbox.0).await.expect("a credential"))
}

/// Synthetic mail from a peer, through the engine as its own listener would take it. The deliveries it accepted.
async fn delivered(engine: &dyn Engine, recipients: &[String], subject: &str, body: &str) -> Vec<DeliveryId> {
    let mail = Inbound { sender: Some("peer@peer.test".into()), recipients: recipients.to_vec(),
        message: format!("From: peer@peer.test\r\nTo: undisclosed-recipients:;\r\nSubject: {subject}\r\n\r\n{body}\r\n").into_bytes() };
    engine.receive(&mail).await.expect("a receipt").recipients.into_iter().map(|recipient| {
        assert_eq!(recipient.outcome, Accepted::Accepted, "{}", recipient.recipient);
        recipient.deliveries[0]
    }).collect()
}

/// An engine that is the test double, with what a test needs to go wrong: its changes stay pending until released
/// (`pending`), it stops answering revocations (`deaf`) or everything (`down`, and then it does nothing), it does what
/// it is asked and its answer is lost (`lose`), it reports a generation a test names instead of its own (`says`: the
/// number and the content hash of every part), and another organization's change overtakes one change before Mail asks
/// for the status (`overtaken`). It counts what it was asked (`asked`), and with a `witness` it reads, on a
/// connection of its own, what Mail had committed at the moment it was asked (`seen`). While it has open `sessions` of a
/// user, a change that takes access away is in its configuration and not finished: it answers pending, and a
/// revocation reports the sessions. When it is `sized` it refuses a list of blocked senders that Engine A's renderer refuses
/// as too large for a script, with that engine's refusal.
struct Lagging { inner: Double, sized: AtomicBool, sessions: AtomicU32, pending: AtomicBool, held: AtomicU64, deaf: AtomicBool, down: AtomicBool, lose: AtomicBool, asked: AtomicU64,
    says: std::sync::Mutex<Option<(u64, String)>>, overtaken: std::sync::Mutex<Option<(Checked, Domain)>>, witness: Option<PgPool>, seen: std::sync::Mutex<Vec<(i64, i64, i64)>>,
    /// The operation each change of the server's own values was asked under, as the server's proof named it.
    named: std::sync::Mutex<Vec<Option<crate::engine::Intended>>>,
    /// Mail's tables, for an engine that reads in them, as Engine A's adapter does, whether an operation it does not
    /// hold is one it applied and is asked for again (`replayable`). Without them the double knows only its ledger.
    tables: Option<PgPool>,
    /// The engine answers every change with this refusal and changes nothing, as an engine does that will not have
    /// the change (`Invalid`) or can not say (`Unavailable`, `Deferred`).
    refuse: std::sync::Mutex<Option<Refusal>>,
    /// The engine does not read in Mail's tables by itself which operations are settled (`relieve` does nothing): a
    /// test that tells it at its own moments what the tables resolve sets this.
    untold: AtomicBool }
/// Whether Engine A's renderer refuses these blocked senders because the script made from them is larger than the store
/// takes (`render::SCRIPT_BYTES`): the one case its adapter answers as too large. They are rendered as the server's
/// list; an organization's list is written by the same code.
fn beyond_the_script_limit(entries: &[Entry]) -> bool {
    use crate::engine::a::{self, render};
    let deployment = render::Deployment { hostname: Domain::parse("mail.example.test").unwrap(), transport: render::Host::parse("postfix").unwrap(), store: render::Host::parse("dovecot").unwrap(),
        filter: render::Host::parse("rspamd").unwrap(), resolver: "192.0.2.53".parse().unwrap(), mail: None };
    let settings = render::Settings { deployment, limits: render::Limits::new(a::LIMITS).unwrap(), sensitivity: Sensitivity::Medium, blocked: entries.to_vec(), organizations: Vec::new() };
    matches!(render::render(&settings), Err(render::RenderError::TooLarge("script")))
}
/// `count` blocked domains in another alphabet, as PRD 0067 stores them: each a name of its own, as long as a domain can
/// be. Synthetic names under the reserved `test`.
fn longest_names(count: usize) -> Vec<String> {
    let letter = |code: u32| char::from_u32(code).expect("a letter");
    let label = |start: &str, letter: char, room: usize| {
        let mut label = start.to_owned();
        loop {
            let longer = format!("{label}{letter}");
            if idna::domain_to_ascii(&longer).is_ok_and(|ascii| ascii.len() <= room) { label = longer } else { return label }
        }
    };
    let rest = format!("{}.{}.{}.test", label("", letter(0x436), 63), label("", letter(0x434), 63), label("", letter(0x43b), 63));
    let room = (248 - idna::domain_to_ascii(&rest).expect("a name").len()).min(63);
    (0..count).map(|index| crate::blocking::entry(&format!("{}.{rest}", label(&format!("{index:05}"), letter(0x436), room))).expect("an entry PRD 0067 stores")).collect()
}
/// The content hash the test double reports for a revision of its own.
fn content(revision: u64) -> String { crate::engine::double::hash_of(revision) }
impl Lagging {
    fn new() -> Lagging {
        Lagging { inner: Double::new(), sized: AtomicBool::new(false), sessions: AtomicU32::new(0), pending: AtomicBool::new(false), held: AtomicU64::new(0), deaf: AtomicBool::new(false), down: AtomicBool::new(false),
            lose: AtomicBool::new(false), asked: AtomicU64::new(0), says: Default::default(), overtaken: Default::default(), witness: None, seen: Default::default(), named: Default::default(), tables: None, refuse: Default::default(), untold: AtomicBool::new(false) }
    }
    fn say(&self, generation: Option<(u64, String)>) { *self.says.lock().unwrap() = generation }
    fn is(&self, flag: &AtomicBool) -> bool { flag.load(Ordering::SeqCst) }
    /// What another connection can read of the organization when the engine is asked: its revisions, its credentials
    /// recorded as revoked, and its intents that are not settled.
    async fn look(&self, who: &Checked) {
        let Some(db) = &self.witness else { return };
        let seen = sqlx::query_as("SELECT (SELECT count(*) FROM hosting_revision WHERE organization=$1), (SELECT count(*) FROM hosted_credential WHERE organization=$1 AND revoked_at IS NOT NULL),
            (SELECT count(*) FROM hosting_intent WHERE organization=$1 AND state='pending')").bind(who.organization()).fetch_one(db).await.expect("the witness reads");
        self.seen.lock().unwrap().push(seen);
    }
    /// What an engine that reads Mail's tables does for its ledger (Engine A: `EngineA::relieve`): the operations
    /// the tables hold as settled for good are resolved. The adapter asks when it has no room or is over its bound;
    /// here it is asked before every call.
    async fn relieve(&self) {
        if self.is(&self.untold) { return }
        if let Some(db) = &self.tables { self.inner.resolve(&resolved(db, &self.inner.unresolved()).await.expect("Mail's tables are read")) }
    }
    fn lag<'a>(&'a self, who: Option<&'a Checked>, ask: impl FnOnce() -> Asked<'a, Change> + Send + 'a) -> Asked<'a, Change> { self.lagging(who, None, ask) }
    /// A change of the server's own values, under the server's proof.
    fn lag_server<'a>(&'a self, who: &'a crate::engine::ServerChecked, ask: impl FnOnce() -> Asked<'a, Change> + Send + 'a) -> Asked<'a, Change> {
        self.lagging(None, Some(who), move || { self.named.lock().unwrap().push(who.intended()); ask() })
    }
    fn lagging<'a>(&'a self, who: Option<&'a Checked>, server: Option<&'a crate::engine::ServerChecked>, ask: impl FnOnce() -> Asked<'a, Change> + Send + 'a) -> Asked<'a, Change> {
        Box::pin(async move {
            if self.is(&self.down) { return Err(Refusal::Unavailable) }
            if let Some(who) = who { self.look(who).await }
            self.asked.fetch_add(1, Ordering::SeqCst);
            self.relieve().await;
            if let Some(refusal) = *self.refuse.lock().unwrap() { return Err(refusal) }
            if let (Some(db), Some(who)) = (&self.tables, who) {
                if replayable(db, who).await.expect("Mail's tables are read").is_some() { self.inner.readmit(who)?; }
            }
            if let (Some(db), Some(who)) = (&self.tables, server) {
                if replayable_server(db, who).await.expect("Mail's tables are read") { self.inner.readmit_server(who)?; }
            }
            let change = ask().await?;
            let overtaking = self.overtaken.lock().unwrap().take();
            if let Some((who, domain)) = overtaking { self.inner.domain_add(&who, &domain).await.expect("the change that overtakes"); }
            if self.is(&self.lose) { return Err(Refusal::Unavailable) }
            if self.pending.load(Ordering::SeqCst) { return Ok(Change { state: RevisionState::Pending, ..change }) }
            self.held.store(change.revision, Ordering::SeqCst);
            Ok(change)
        })
    }
}
impl Lagging {
    /// A change that takes access away: finished only when no session of the user is left.
    fn ends<'a>(&'a self, change: Asked<'a, Change>) -> Asked<'a, Change> {
        Box::pin(async move {
            let change = change.await?;
            Ok(if self.sessions.load(Ordering::SeqCst) > 0 { Change { state: RevisionState::Pending, ..change } } else { change })
        })
    }
}
impl Engine for Lagging {
    fn describe(&self) -> Description { self.inner.describe() }
    fn unsupported(&self) -> Vec<Operation> { self.inner.unsupported() }
    fn domain_add<'a>(&'a self, who: &'a Checked, domain: &'a Domain) -> Asked<'a, Change> { self.lag(Some(who), move || self.inner.domain_add(who, domain)) }
    fn domain_verify<'a>(&'a self, who: &'a Checked, domain: &'a Domain) -> Asked<'a, Change> { self.lag(Some(who), move || self.inner.domain_verify(who, domain)) }
    fn domain_disable<'a>(&'a self, who: &'a Checked, domain: &'a Domain) -> Asked<'a, Change> { self.ends(self.lag(Some(who), move || self.inner.domain_disable(who, domain))) }
    fn domain_remove<'a>(&'a self, who: &'a Checked, domain: &'a Domain) -> Asked<'a, Change> { self.lag(Some(who), move || self.inner.domain_remove(who, domain)) }
    fn mailbox_create<'a>(&'a self, who: &'a Checked, mailbox: &'a Mailbox) -> Asked<'a, Change> { self.lag(Some(who), move || self.inner.mailbox_create(who, mailbox)) }
    fn mailbox_disable<'a>(&'a self, who: &'a Checked, mailbox: MailboxId) -> Asked<'a, Change> { self.ends(self.lag(Some(who), move || self.inner.mailbox_disable(who, mailbox))) }
    fn mailbox_restore<'a>(&'a self, who: &'a Checked, mailbox: MailboxId) -> Asked<'a, Change> { self.lag(Some(who), move || self.inner.mailbox_restore(who, mailbox)) }
    fn mailbox_remove<'a>(&'a self, who: &'a Checked, mailbox: MailboxId) -> Asked<'a, Change> { self.ends(self.lag(Some(who), move || self.inner.mailbox_remove(who, mailbox))) }
    fn alias_set<'a>(&'a self, who: &'a Checked, address: &'a Address, mailboxes: &'a [MailboxId]) -> Asked<'a, Change> { self.lag(Some(who), move || self.inner.alias_set(who, address, mailboxes)) }
    fn alias_remove<'a>(&'a self, who: &'a Checked, address: &'a Address) -> Asked<'a, Change> { self.lag(Some(who), move || self.inner.alias_remove(who, address)) }
    fn credential_issue<'a>(&'a self, who: &'a Checked, mailbox: MailboxId, credential: CredentialId, secret: &'a Credential) -> Asked<'a, Change> {
        self.lag(Some(who), move || self.inner.credential_issue(who, mailbox, credential, secret))
    }
    fn credential_check<'a>(&'a self, who: &'a Checked, mailbox: MailboxId, secret: &'a Credential) -> Asked<'a, SignIn> {
        if self.is(&self.down) { return Box::pin(std::future::ready(Err(Refusal::Unavailable))) }
        self.inner.credential_check(who, mailbox, secret)
    }
    fn credential_revoke<'a>(&'a self, who: &'a Checked, mailbox: MailboxId, credential: CredentialId) -> Asked<'a, Revocation> {
        Box::pin(async move {
            if self.is(&self.deaf) || self.is(&self.down) { return Err(Refusal::Unavailable) }
            self.look(who).await;
            self.asked.fetch_add(1, Ordering::SeqCst);
            self.relieve().await;
            let answer = self.inner.credential_revoke(who, mailbox, credential).await;
            if self.is(&self.lose) { return Err(Refusal::Unavailable) }
            answer.map(|answer| Revocation { open_sessions: self.sessions.load(Ordering::SeqCst), ..answer })
        })
    }
    fn quota_set<'a>(&'a self, who: &'a Checked, mailbox: MailboxId, limit_bytes: u64) -> Asked<'a, Change> { self.lag(Some(who), move || self.inner.quota_set(who, mailbox, limit_bytes)) }
    fn quota_read<'a>(&'a self, who: &'a Checked, mailbox: MailboxId) -> Asked<'a, Quota> { self.inner.quota_read(who, mailbox) }
    fn receive<'a>(&'a self, mail: &'a Inbound) -> Asked<'a, Receipt> { self.inner.receive(mail) }
    fn submit<'a>(&'a self, who: &'a Checked, mail: &'a Outbound) -> Asked<'a, Receipt> { self.inner.submit(who, mail) }
    fn imap_access<'a>(&'a self, who: &'a Checked, mailbox: MailboxId) -> Asked<'a, crate::engine::Access> { self.inner.imap_access(who, mailbox) }
    fn spam_sensitivity_set<'a>(&'a self, who: &'a crate::engine::ServerChecked, sensitivity: Sensitivity) -> Asked<'a, Change> {
        self.lag_server(who, move || self.inner.spam_sensitivity_set(who, sensitivity))
    }
    fn blocked_senders_set<'a>(&'a self, list: Blocked<'a>, entries: &'a [Entry]) -> Asked<'a, Change> {
        let ask = move || -> Asked<'a, Change> { if self.is(&self.sized) && beyond_the_script_limit(entries) { Box::pin(async { Err(Refusal::TooLarge) }) } else { self.inner.blocked_senders_set(list, entries) } };
        match list { Blocked::Server(who) => self.lag_server(who, ask), _ => self.lag(None, ask) }
    }
    fn dkim_set<'a>(&'a self, who: &'a Checked, domain: &'a Domain, key: Option<&'a KeyReference>) -> Asked<'a, Change> { self.lag(Some(who), move || self.inner.dkim_set(who, domain, key)) }
    fn status<'a>(&'a self, reach: Reach<'a>) -> Asked<'a, Status> {
        Box::pin(async move {
            if self.is(&self.down) { return Err(Refusal::Unavailable) }
            let mut status = self.inner.status(reach).await?;
            if self.pending.load(Ordering::SeqCst) {
                let held = self.held.load(Ordering::SeqCst);
                status.pending_revision = Some(status.active_revision);
                status.active_revision = held;
                status.parts = status.parts.into_iter().map(|part| PartStatus { revision: held, hash: content(held), ..part }).collect();
            }
            if let Some((number, hash)) = self.says.lock().unwrap().clone() {
                status.active_revision = number;
                status.pending_revision = None;
                status.parts = status.parts.into_iter().map(|part| PartStatus { revision: number, hash: hash.clone(), ..part }).collect();
            }
            Ok(status)
        })
    }
    fn diagnose<'a>(&'a self, who: &'a Checked, delivery: DeliveryId) -> Asked<'a, Diagnosis> { self.inner.diagnose(who, delivery) }
}

#[test]
fn a_credential_is_random_and_only_its_salted_hash_is_kept() {
    let (first, first_salt) = generated().unwrap();
    let (second, second_salt) = generated().unwrap();
    assert_ne!(first.expose(), second.expose());
    assert_ne!(first_salt, second_salt);
    // 256 random bits as 43 characters, none of which needs quoting anywhere.
    assert!(first.expose().len() == 43 && first.expose().bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'));
    // Argon2id as the pinned Dovecot writes it: version 19, 64 MiB, three passes, one lane, a 16-byte salt and a
    // 32-byte hash in base64 without padding.
    let hash = hashed(&first, &first_salt).unwrap();
    let parts: Vec<&str> = hash.split('$').collect();
    assert_eq!(parts[..4], ["", "argon2id", "v=19", "m=65536,t=3,p=1"], "{hash}");
    assert_eq!((parts.len(), parts[4].len(), parts[5].len()), (6, 22, 43));
    assert!(parts[4..].iter().all(|part| part.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'/')));
    assert_eq!(parts[4], base64::engine::general_purpose::STANDARD_NO_PAD.encode(first_salt));
    assert_eq!(hash, hashed(&first, &first_salt).unwrap(), "the same secret and salt give the same hash");
    assert_ne!(hash, hashed(&first, &second_salt).unwrap());
    assert_ne!(hash, hashed(&second, &first_salt).unwrap());
    assert!(!hash.contains(first.expose()));
    // Mail's own check: the secret, and nothing else.
    assert!(verified(&first, &hash));
    assert!(!verified(&second, &hash));
    assert!(!verified(&Credential::from(""), &hash));
    let mut other = hash.clone();
    other.pop();
    other.push(if hash.ends_with('A') { 'B' } else { 'A' });
    assert!(!verified(&first, &other), "another hash");
    // Not another algorithm or version, not text that is no hash, and not costs that would exhaust Mail.
    for refused in [hash.replace("$argon2id$", "$argon2i$"), hash.replace("v=19", "v=16"), hash.replace("m=65536", "m=4194304"), hash.replace("t=3", "t=64"),
        format!("{{ARGON2ID}}{hash}"), first.expose().to_owned(), String::new(), "{PLAIN}secret".to_owned()] {
        assert!(!verified(&first, &refused), "{refused}");
    }
}

/// The pinned Dovecot (parity/baseline.json), run by tests/run.sh with no network between these two tests, checks a
/// hash this layer made, and this layer checks a hash that Dovecot made. The directory holds synthetic secrets only.
fn dovecot_exchange() -> PathBuf {
    PathBuf::from(std::env::var("FP_MAIL_TEST_DOVECOT_EXCHANGE").expect("FP_MAIL_TEST_DOVECOT_EXCHANGE names the directory shared with the pinned Dovecot"))
}

#[test]
#[ignore = "needs the pinned Dovecot of tests/run.sh"]
fn pinned_dovecot_is_given_a_hash_of_this_layer() {
    let (secret, salt) = generated().unwrap();
    fs::write(dovecot_exchange().join("mail.txt"), format!("{}\n{}\n", secret.expose(), hashed(&secret, &salt).unwrap())).expect("the exchange file");
}

#[test]
#[ignore = "needs the pinned Dovecot of tests/run.sh"]
fn pinned_dovecot_wrote_a_hash_that_this_layer_accepts() {
    let written = fs::read_to_string(dovecot_exchange().join("dovecot.txt")).expect("what Dovecot wrote");
    let (secret, hash) = written.trim_end().split_once('\n').expect("a secret and a hash");
    let hash = hash.strip_prefix("{ARGON2ID}").expect("the scheme Engine A renders");
    // Dovecot's own choice of costs is the one this layer uses.
    assert!(hash.starts_with(&format!("$argon2id$v=19$m={},t={},p={}$", COSTS.0, COSTS.1, COSTS.2)), "{hash}");
    assert!(verified(&Credential::from(secret), hash));
    assert!(!verified(&Credential::from(format!("{secret}x").as_str()), hash));
}

#[test]
fn a_queue_identifier_is_letters_and_digits_and_never_a_log_line() {
    for queue in ["4bG7Yz1q2Rz", "A1B2C3D4E5", "0"] { assert_eq!(queue_identifier(queue), Ok(queue)) }
    for queue in ["", "A1B2 C3", "A1B2\n", "../queue", "4bG7Yz1q2Rz: to=<olivia@example.test>", "A1;B2", &"A".repeat(65)] {
        assert_eq!(queue_identifier(queue), Err(because(Refusal::Invalid)), "{queue:?}");
    }
}

#[test]
fn a_revision_is_in_force_only_when_every_part_runs_it() {
    let status = |active: u64, pending: Option<u64>, parts: [u64; 3], healthy: bool| Status {
        interface: crate::engine::VERSION.into(), engine: Description { name: "test-double".into(), version: "1".into() }, healthy, active_revision: active,
        pending_revision: pending, queue: 0,
        parts: [crate::engine::Part::Transport, crate::engine::Part::Store, crate::engine::Part::Filter].into_iter().zip(parts)
            .map(|(part, revision)| PartStatus { part, healthy: true, revision, hash: String::new() }).collect(),
    };
    assert!(in_force(&status(4, None, [4, 4, 4], true), 4));
    assert!(in_force(&status(4, Some(5), [4, 4, 4], true), 4));
    assert!(!in_force(&status(5, None, [5, 5, 5], true), 4), "a higher number is another revision");
    assert!(!in_force(&status(3, None, [3, 3, 3], true), 4), "an older revision is active");
    assert!(!in_force(&status(3, Some(4), [3, 3, 3], true), 4), "pending is not in force");
    assert!(!in_force(&status(4, None, [4, 3, 4], true), 4), "one part runs another revision");
    assert!(!in_force(&status(4, None, [4, 4, 4], false), 4), "the engine is not healthy");
}

#[test]
fn a_generation_is_one_number_and_one_content_hash_on_every_part() {
    let status = |active: u64, parts: [(u64, &str); 3]| Status {
        interface: crate::engine::VERSION.into(), engine: Description { name: "test-double".into(), version: "1".into() }, healthy: true, active_revision: active,
        pending_revision: None, queue: 0,
        parts: [crate::engine::Part::Transport, crate::engine::Part::Store, crate::engine::Part::Filter].into_iter().zip(parts)
            .map(|(part, (revision, hash))| PartStatus { part, healthy: true, revision, hash: hash.to_owned() }).collect(),
    };
    let (first, second) = ("ab".repeat(32), "cd".repeat(32));
    assert_eq!(generation(&status(4, [(4, &first), (4, &first), (4, &first)])), Some((4, [0xab; 32])));
    assert_eq!(generation(&status(4, [(4, &first), (4, &second), (4, &first)])), None, "one part runs other content under the same number");
    assert_eq!(generation(&status(4, [(4, &first), (3, &first), (4, &first)])), None, "one part runs another revision");
    for hash in ["", "ab", &"zz".repeat(32), &"ab".repeat(33), &"AB".repeat(31)] {
        assert_eq!(generation(&status(4, [(4, hash), (4, hash), (4, hash)])), None, "{hash:?} is not a content hash");
    }
    let mut unhealthy = status(4, [(4, &first), (4, &first), (4, &first)]);
    unhealthy.healthy = false;
    assert_eq!(generation(&unhealthy), None);
}

/// Every operation of the layer, asked with input that would be refused for other reasons too.
async fn all_refused_alike(hosting: &Hosting<'_>, who: &Admitted) {
    let (unknown, sealed) = (Uuid::new_v4(), [0u8; 40]);
    for domain in ["example.test", "Not A Domain\nmydestination = *"] {
        assert_eq!(hosting.domain_add(who, domain).await, Err(NO_ENGINE));
        assert_eq!(hosting.domain_disable(who, domain).await, Err(NO_ENGINE));
        assert_eq!(hosting.domain_remove(who, domain).await, Err(NO_ENGINE));
        assert!(matches!(hosting.mailbox_create(who, &format!("olivia@{domain}"), unknown).await, Err(NO_ENGINE)));
    }
    assert_eq!(hosting.domain_verify(who, &DnsProof::synthetic("example.test")).await, Err(NO_ENGINE));
    assert_eq!(hosting.domains(who).await, Err(NO_ENGINE));
    assert_eq!(hosting.mailbox_disable(who, unknown).await, Err(NO_ENGINE));
    assert_eq!(hosting.mailbox_restore(who, unknown).await, Err(NO_ENGINE));
    assert_eq!(hosting.mailbox_remove(who, unknown).await, Err(NO_ENGINE));
    assert_eq!(hosting.mailboxes(who).await, Err(NO_ENGINE));
    assert!(matches!(hosting.credential_issue(who, unknown).await, Err(NO_ENGINE)));
    assert!(matches!(hosting.credential_check(who, unknown, unknown, &sealed).await, Err(NO_ENGINE)));
    assert_eq!(hosting.credential_revoke(who, unknown, unknown).await, Err(NO_ENGINE));
    assert_eq!(hosting.credentials(who, unknown).await, Err(NO_ENGINE));
    assert_eq!(hosting.revisions(who).await, Err(NO_ENGINE));
    assert_eq!(hosting.revisions_confirm(who).await, Err(NO_ENGINE));
    assert!(matches!(hosting.status(who).await, Err(NO_ENGINE)));
    assert_eq!(hosting.delivery_record(MailboxId(unknown), DeliveryId(unknown), Some("not a queue id")).await, Err(NO_ENGINE));
    assert!(matches!(hosting.diagnose(who, unknown).await, Err(NO_ENGINE)));
}

#[tokio::test]
async fn without_an_engine_every_operation_is_refused_alike_and_the_database_is_not_reached() {
    // A database that does not exist: an operation that reached for it would answer unavailable, or wait.
    let nowhere = PgPoolOptions::new().acquire_timeout(Duration::from_millis(500)).connect_lazy_with(PgConnectOptions::new().host("database.invalid").port(1));
    let sealer = sealer();
    let who = Admitted::synthetic("org-first", Uuid::new_v4());
    all_refused_alike(&Hosting::new(&nowhere, None, &sealer), &who).await;
    assert_eq!(nowhere.size(), 0, "no connection was opened");
    // The same database with an engine is reached for, so the check above can fail.
    let double = Double::new();
    assert_eq!(Hosting::new(&nowhere, Some(&double), &sealer).domain_add(&who, "example.test").await, Err(because(Refusal::Unavailable)));
    // And the engine was not asked for anything either: Mail's database comes first.
    assert_eq!(double.status(Reach::Organization(who.proof())).await.unwrap().active_revision, 0);
}

const DATABASE: &str = "needs the PostgreSQL of tests/run.sh";

#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn without_an_engine_nothing_is_written() {
    let (db, sealer) = (database().await, sealer());
    let first = organization(&db, "example.test").await;
    all_refused_alike(&Hosting::new(&db, None, &sealer), &first.who).await;
    assert_eq!(snapshot(&db, &first.name).await, "nothing", "{DATABASE}");
}

#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn two_organizations_can_not_see_or_change_each_others_hosting() {
    let (db, sealer) = (database().await, sealer());
    // Once with an honest engine, and once with one that would answer one organization about another's mailboxes and
    // deliveries: Mail's own tables keep them apart either way.
    for fault in [None, Some(Fault::CrossesOrganizations)] {
        let double = Double::with(&[], fault);
        let hosting = Hosting::new(&db, Some(&double), &sealer);
        let (first, second) = (organization(&db, "example.test").await, organization(&db, "second.test").await);
        let (first_domain, first_mailbox, first_issued) = hosted(&hosting, &first, "olivia").await;
        let (_, second_mailbox, second_issued) = hosted(&hosting, &second, "sam").await;
        // One SMTP session with a recipient in each organization.
        let deliveries = delivered(&double, &[format!("olivia@{}", first.domain), format!("sam@{}", second.domain)], "For both", "Synthetic.").await;
        hosting.delivery_record(first_mailbox, deliveries[0], Some("4bG7Yz1q2Rz")).await.unwrap();
        // Two engines may use one queue identifier for two deliveries: it never identifies one.
        hosting.delivery_record(second_mailbox, deliveries[1], Some("4bG7Yz1q2Rz")).await.unwrap();

        // Each sees its own, and its own numbering: four changes each, whatever the other did.
        let names = |domains: Vec<HostedDomain>| domains.into_iter().map(|domain| domain.name).collect::<Vec<_>>();
        assert_eq!(names(hosting.domains(&first.who).await.unwrap()), [first.domain.clone()]);
        assert_eq!(names(hosting.domains(&second.who).await.unwrap()), [second.domain.clone()]);
        assert_eq!(hosting.mailboxes(&second.who).await.unwrap(), [HostedMailbox { id: second_mailbox, address: format!("sam@{}", second.domain), account: second.member, disabled: false }]);
        assert_eq!(hosting.credentials(&second.who, first_mailbox.0).await.unwrap(), []);
        assert_eq!(hosting.credentials(&second.who, second_mailbox.0).await.unwrap(), [HostedCredential { id: second_issued.credential, revoked: None }]);
        for organization in [&first, &second] {
            let revisions = hosting.revisions(&organization.who).await.unwrap();
            assert_eq!((revisions.target.as_ref().map(|target| target.revision), revisions.pending.clone()), (Some(4), None));
            assert_eq!(revisions.active, revisions.target);
        }
        assert_ne!(hosting.revisions(&first.who).await.unwrap().active, hosting.revisions(&second.who).await.unwrap().active, "the content differs");
        assert_eq!(hosting.diagnose(&first.who, deliveries[0].0).await.unwrap().mailbox, first_mailbox);
        assert_eq!(hosting.diagnose(&second.who, deliveries[1].0).await.unwrap().mailbox, second_mailbox);

        // The second organization tries everything on the first's domain, mailbox, credential and delivery.
        let before = (snapshot(&db, &first.name).await, snapshot(&db, &second.name).await);
        let missing = Err(because(Refusal::NotFound));
        assert_eq!(hosting.domain_verify(&second.who, &DnsProof::synthetic(&first.domain)).await, missing);
        assert_eq!(hosting.domain_disable(&second.who, &first.domain).await, missing);
        assert_eq!(hosting.domain_remove(&second.who, &first.domain).await, missing);
        assert!(matches!(hosting.mailbox_create(&second.who, &format!("sam@{}", first.domain), second.member).await, Err(Refused::Because(Refusal::NotFound))));
        assert_eq!(hosting.mailbox_disable(&second.who, first_mailbox.0).await, missing);
        assert_eq!(hosting.mailbox_restore(&second.who, first_mailbox.0).await, missing);
        assert_eq!(hosting.mailbox_remove(&second.who, first_mailbox.0).await, missing);
        assert!(matches!(hosting.credential_issue(&second.who, first_mailbox.0).await, Err(Refused::Because(Refusal::NotFound))));
        assert!(matches!(hosting.credential_check(&second.who, first_mailbox.0, first_issued.credential.0, &first_issued.sealed).await, Err(Refused::Because(Refusal::NotFound))));
        // Its own mailbox with the other's credential, and the other's sealed secret, are no better.
        assert!(matches!(hosting.credential_check(&second.who, second_mailbox.0, first_issued.credential.0, &first_issued.sealed).await, Err(Refused::Because(Refusal::NotFound))));
        assert!(matches!(hosting.credential_check(&second.who, second_mailbox.0, second_issued.credential.0, &first_issued.sealed).await, Err(Refused::Because(Refusal::Invalid))));
        assert_eq!(hosting.credential_revoke(&second.who, first_mailbox.0, first_issued.credential.0).await, Err(because(Refusal::NotFound)));
        assert_eq!(hosting.credential_revoke(&second.who, second_mailbox.0, first_issued.credential.0).await, Err(because(Refusal::NotFound)));
        assert!(matches!(hosting.diagnose(&second.who, deliveries[0].0).await, Err(Refused::Because(Refusal::NotFound))));
        // A member of the first organization gets no mailbox in the second.
        assert!(matches!(hosting.mailbox_create(&second.who, &format!("guest@{}", second.domain), first.member).await, Err(Refused::Because(Refusal::NotFound))));
        // The same name, a name below it and the name above it can not be claimed.
        for claimed in [first.domain.clone(), format!("mail.{}", first.domain), "example.test".to_owned()] {
            assert!(matches!(hosting.domain_add(&second.who, &claimed).await, Err(Refused::Because(Refusal::Conflict))), "{claimed}");
        }
        // A delivery can not be recorded twice, nor for a mailbox that does not exist.
        assert_eq!(hosting.delivery_record(second_mailbox, deliveries[0], None).await, Err(because(Refusal::Conflict)));
        assert_eq!(hosting.delivery_record(MailboxId(Uuid::new_v4()), DeliveryId(Uuid::new_v4()), None).await, Err(because(Refusal::NotFound)));
        assert_eq!((snapshot(&db, &first.name).await, snapshot(&db, &second.name).await), before, "a refused attempt wrote something");

        // The schema itself: a row of one organization can not point at a row of another.
        for (what, statement) in [
            ("a mailbox in another organization's domain", "INSERT INTO hosted_mailbox (organization,id,domain_id,local_part,account) VALUES ($1,gen_random_uuid(),$2,'intruder',gen_random_uuid())"),
            // Revoked, so that the index of credentials in use is not what refuses it.
            ("a credential of another organization's mailbox", "INSERT INTO hosted_credential (organization,id,mailbox_id,scheme,hash,issued_by,revoked_at,revoked_by,revoked_revision)
                VALUES ($1,gen_random_uuid(),$3,'argon2id','$argon2id$v=19$m=65536,t=3,p=1$' || repeat('A',22) || '$' || repeat('A',43),gen_random_uuid(),clock_timestamp(),gen_random_uuid(),1)"),
            ("a delivery into another organization's mailbox", "INSERT INTO hosted_delivery (organization,id,mailbox_id,engine) VALUES ($1,gen_random_uuid(),$3,'test-double')"),
            ("a mailbox moved to another organization", "UPDATE hosted_mailbox SET organization=$1 WHERE id=$3"),
            ("a domain moved to another organization", "UPDATE hosted_domain SET organization=$1 WHERE id=$2"),
        ] {
            let mut statement = sqlx::query(statement).bind(&second.name);
            if what.contains("domain") { statement = statement.bind(first_domain) }
            if !what.contains("domain's") && !what.starts_with("a domain") { statement = statement.bind(first_domain).bind(first_mailbox.0) }
            let refused = statement.execute(&db).await.expect_err(what);
            assert!(refused.as_database_error().is_some_and(|error| error.is_foreign_key_violation()), "{what}: {refused}");
        }
        assert_eq!((snapshot(&db, &first.name).await, snapshot(&db, &second.name).await), before);
        // And the schema keeps only a hash in the one form: not a secret, another scheme, or a line of a user file.
        for hash in ["synthetic-secret", "{PLAIN}synthetic-secret", "$argon2i$v=19$m=65536,t=3,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "$argon2id$v=19$m=65536,t=3,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nother:{PLAIN}x", "$argon2id$v=19$m=65536,t=3,p=1$short$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"] {
            let refused = sqlx::query("INSERT INTO hosted_credential (organization,id,mailbox_id,scheme,hash,issued_by,revoked_at,revoked_by,revoked_revision)
                VALUES ($1,gen_random_uuid(),$2,'argon2id',$3,gen_random_uuid(),clock_timestamp(),gen_random_uuid(),1)").bind(&first.name).bind(first_mailbox.0).bind(hash)
                .execute(&db).await.expect_err(hash);
            assert!(refused.as_database_error().is_some_and(|error| error.is_check_violation()), "{hash}: {refused}");
        }
    }
}

#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn a_refused_operation_writes_nothing_and_changes_no_revision() {
    let (db, sealer, double) = (database().await, sealer(), Double::new());
    let hosting = Hosting::new(&db, Some(&double), &sealer);
    let first = organization(&db, "example.test").await;

    // The first thing an organization ever asks for is refused: not even its own row stays.
    for invalid in ["Example.test", "example.test\nmydestination = *", "{{domain}}.test", "example.test, other.test", "*.example.test", "test", ""] {
        assert!(matches!(hosting.domain_add(&first.who, invalid).await, Err(Refused::Because(Refusal::Invalid))), "{invalid:?}");
    }
    assert_eq!(hosting.domain_disable(&first.who, &first.domain).await, Err(because(Refusal::NotFound)));
    assert_eq!(snapshot(&db, &first.name).await, "nothing");

    let (_, mailbox, issued) = hosted(&hosting, &first, "olivia").await;
    let other = member(&db, &first.name).await;
    let before = (snapshot(&db, &first.name).await, hosting.revisions(&first.who).await.unwrap());
    let unknown = Uuid::new_v4();
    let address = |local: &str| format!("{local}@{}", first.domain);

    // Values that are not of their type.
    for invalid in [address("\"olivia@elsewhere.test\""), address("olivia%elsewhere.test"), format!("{}\nother@example.test", address("olivia")), address("Olivia"),
        address("|program"), "olivia".to_owned()] {
        assert!(matches!(hosting.mailbox_create(&first.who, &invalid, other).await, Err(Refused::Because(Refusal::Invalid))), "{invalid:?}");
    }
    assert_eq!(hosting.delivery_record(mailbox, DeliveryId(Uuid::new_v4()), Some("4bG7: to=<olivia@example.test>")).await, Err(because(Refusal::Invalid)));
    assert!(matches!(hosting.credential_check(&first.who, mailbox.0, issued.credential.0, b"not sealed").await, Err(Refused::Because(Refusal::Invalid))));
    // Things that do not exist.
    let missing = Err(because(Refusal::NotFound));
    assert_eq!(hosting.domain_remove(&first.who, "unknown.example.test").await, missing);
    assert_eq!(hosting.domain_verify(&first.who, &DnsProof::synthetic("unknown.example.test")).await, missing);
    assert!(matches!(hosting.mailbox_create(&first.who, "olivia@unknown.example.test", other).await, Err(Refused::Because(Refusal::NotFound))));
    assert!(matches!(hosting.mailbox_create(&first.who, &address("stranger"), unknown).await, Err(Refused::Because(Refusal::NotFound))), "not a member");
    assert_eq!(hosting.mailbox_disable(&first.who, unknown).await, missing);
    assert_eq!(hosting.mailbox_remove(&first.who, unknown).await, missing);
    assert!(matches!(hosting.credential_issue(&first.who, unknown).await, Err(Refused::Because(Refusal::NotFound))));
    assert_eq!(hosting.credential_revoke(&first.who, mailbox.0, unknown).await, Err(because(Refusal::NotFound)));
    assert!(matches!(hosting.diagnose(&first.who, unknown).await, Err(Refused::Because(Refusal::NotFound))));
    // Things that are taken, or not in a state the change applies to.
    let conflict = Err(because(Refusal::Conflict));
    assert!(matches!(hosting.domain_add(&first.who, &first.domain).await, Err(Refused::Because(Refusal::Conflict))));
    assert_eq!(hosting.domain_verify(&first.who, &DnsProof::synthetic(&first.domain)).await, conflict);
    assert_eq!(hosting.domain_remove(&first.who, &first.domain).await, conflict, "a domain with a mailbox");
    assert!(matches!(hosting.mailbox_create(&first.who, &address("olivia"), other).await, Err(Refused::Because(Refusal::Conflict))), "the address is taken");
    assert!(matches!(hosting.mailbox_create(&first.who, &address("second"), first.member).await, Err(Refused::Because(Refusal::Conflict))), "the member has a mailbox here");
    assert_eq!(hosting.mailbox_restore(&first.who, mailbox.0).await, conflict, "a mailbox that is not disabled");
    assert_eq!(hosting.mailbox_remove(&first.who, mailbox.0).await, conflict, "a mailbox whose credential is in use");
    assert!(matches!(hosting.credential_issue(&first.who, mailbox.0).await, Err(Refused::Because(Refusal::Conflict))), "a second credential");
    assert_eq!((snapshot(&db, &first.name).await, hosting.revisions(&first.who).await.unwrap()), before, "Mail refused and wrote something");

    // The engine refuses what Mail's own tables allow: an engine that does not hold this organization's state. Mail
    // had committed the change before it asked, and takes it back: everything is as it was, and the revision that was
    // never in force is recorded as refused, with the intent and two audit records.
    let state = || async { (hosting.domains(&first.who).await.unwrap(), hosting.mailboxes(&first.who).await.unwrap(), hosting.credentials(&first.who, mailbox.0).await.unwrap(),
        hosting.revisions(&first.who).await.unwrap()) };
    let (held, recorded) = (state().await, audits(&db, &first.name).await.len());
    assert_eq!(held.3, before.1);
    let empty = Double::new();
    let estranged = Hosting::new(&db, Some(&empty), &sealer);
    assert_eq!(estranged.mailbox_disable(&first.who, mailbox.0).await, missing);
    assert_eq!(estranged.domain_disable(&first.who, &first.domain).await, missing);
    assert!(matches!(estranged.mailbox_create(&first.who, &address("other"), other).await, Err(Refused::Because(Refusal::NotFound))));
    // An engine without an operation: the change is refused as unsupported, never accepted and dropped.
    let partial = Double::without(&[Operation::Mailboxes, Operation::Credentials]);
    let limited = Hosting::new(&db, Some(&partial), &sealer);
    assert!(matches!(limited.mailbox_create(&first.who, &address("other"), other).await, Err(Refused::Because(Refusal::Unsupported))));
    assert_eq!(limited.mailbox_disable(&first.who, mailbox.0).await, Err(because(Refusal::Unsupported)));
    assert!(matches!(limited.credential_check(&first.who, mailbox.0, issued.credential.0, &issued.sealed).await, Err(Refused::Because(Refusal::Unsupported))));
    assert_eq!(state().await, held, "the engine refused and Mail kept the change");
    let refused: Vec<(i64, String, Option<i64>)> = sqlx::query_as("SELECT revision, operation, engine_revision FROM hosting_revision WHERE organization=$1 AND state='refused' ORDER BY revision")
        .bind(&first.name).fetch_all(&db).await.unwrap();
    let expected = ["hosting.mailbox.disable", "hosting.domain.disable", "hosting.mailbox.create", "hosting.mailbox.create", "hosting.mailbox.disable"];
    assert_eq!(refused, expected.iter().zip(5..).map(|(operation, revision)| (revision, (*operation).to_owned(), None)).collect::<Vec<_>>());
    assert_eq!(intents(&db, &first.name).await[4..], expected.iter().zip(5..).map(|(operation, revision)| (revision, (*operation).to_owned(), "refused".to_owned(), false, 1)).collect::<Vec<_>>()[..]);
    assert_eq!(audits(&db, &first.name).await[recorded..].iter().map(|record| (record.1.as_str(), record.3.as_str(), record.4)).collect::<Vec<_>>(),
        expected.iter().zip(5..).flat_map(|(operation, revision)| [(*operation, "intent", Some(revision)), (*operation, "refused", Some(revision))]).collect::<Vec<_>>());
    // The engine itself was not changed by any of it, and the next change is the organization's next revision.
    assert!(hosting.credential_check(&first.who, mailbox.0, issued.credential.0, &issued.sealed).await.unwrap().accepted);
    assert_eq!(hosting.mailbox_disable(&first.who, mailbox.0).await, Ok(Changed { revision: 10, state: RevisionState::Active }));
    assert_eq!(numbers(hosting.revisions(&first.who).await.unwrap()), (Some(10), None, Some(10)));
}

#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn every_accepted_operation_writes_its_audit_records_without_content() {
    let (db, sealer, double) = (database().await, sealer(), Double::new());
    let hosting = Hosting::new(&db, Some(&double), &sealer);
    let first = organization(&db, "example.test").await;
    let admin = first.who.actor();
    let mut expected: Vec<Record> = Vec::new();
    macro_rules! audited {
        ($action:expr, $target:expr, $outcome:expr, $revision:expr) => {
            expected.push((admin, $action.to_owned(), $target, $outcome.to_owned(), $revision));
            assert_eq!(audits(&db, &first.name).await, expected, "after {}", $action);
        };
    }
    // A change has two records: one with its intent, committed with what Mail wants, and one with the engine's answer.
    macro_rules! changed {
        ($action:expr, $target:expr, $outcome:expr, $revision:expr) => {
            expected.push((admin, $action.to_owned(), $target, "intent".to_owned(), $revision));
            audited!($action, $target, $outcome, $revision);
        };
    }
    let address = format!("planted-local-part@{}", first.domain);
    let (domain, change) = hosting.domain_add(&first.who, &first.domain).await.unwrap();
    assert_eq!(change, Changed { revision: 1, state: RevisionState::Active });
    changed!("hosting.domain.add", Some(domain), "active", Some(1));
    hosting.domain_verify(&first.who, &DnsProof::synthetic(&first.domain)).await.unwrap();
    changed!("hosting.domain.verify", Some(domain), "active", Some(2));
    let (mailbox, _) = hosting.mailbox_create(&first.who, &address, first.member).await.unwrap();
    changed!("hosting.mailbox.create", Some(mailbox.0), "active", Some(3));
    let issued = hosting.credential_issue(&first.who, mailbox.0).await.unwrap();
    changed!("hosting.credential.issue", Some(mailbox.0), "active", Some(4));
    assert!(hosting.credential_check(&first.who, mailbox.0, issued.credential.0, &issued.sealed).await.unwrap().accepted);
    audited!("hosting.credential.check", Some(mailbox.0), "accepted", None);
    assert_eq!(hosting.status(&first.who).await.unwrap().engine.name, "test-double");
    audited!("hosting.status.read", None, "success", None);
    // Mail arrives, with a subject and a body that must appear nowhere in what Mail keeps.
    let delivery = delivered(&double, std::slice::from_ref(&address), "PLANTED-SUBJECT-7c1e", "PLANTED-BODY-93ab").await[0];
    hosting.delivery_record(mailbox, delivery, Some("4bG7Yz1q2Rz")).await.unwrap();
    assert_eq!(audits(&db, &first.name).await, expected, "recording a delivery is not an operation anyone asked for");
    assert_eq!(hosting.diagnose(&first.who, delivery.0).await.unwrap().delivery, delivery);
    audited!("hosting.delivery.diagnose", Some(mailbox.0), "success", None);
    hosting.mailbox_disable(&first.who, mailbox.0).await.unwrap();
    changed!("hosting.mailbox.disable", Some(mailbox.0), "active", Some(5));
    hosting.mailbox_restore(&first.who, mailbox.0).await.unwrap();
    changed!("hosting.mailbox.restore", Some(mailbox.0), "active", Some(6));
    assert_eq!(hosting.credential_revoke(&first.who, mailbox.0, issued.credential.0).await, Ok(Revoked { confirmed: true, revision: 7 }));
    changed!("hosting.credential.revoke", Some(mailbox.0), "confirmed", Some(7));
    assert!(!hosting.credential_check(&first.who, mailbox.0, issued.credential.0, &issued.sealed).await.unwrap().accepted);
    audited!("hosting.credential.check", Some(mailbox.0), "refused", None);
    assert_eq!(hosting.revisions_confirm(&first.who).await.unwrap().active.map(|active| active.revision), Some(7));
    audited!("hosting.revision.confirm", None, "active", Some(7));
    hosting.mailbox_remove(&first.who, mailbox.0).await.unwrap();
    changed!("hosting.mailbox.remove", Some(mailbox.0), "active", Some(8));
    hosting.domain_disable(&first.who, &first.domain).await.unwrap();
    changed!("hosting.domain.disable", Some(domain), "active", Some(9));
    hosting.domain_remove(&first.who, &first.domain).await.unwrap();
    changed!("hosting.domain.remove", Some(domain), "active", Some(10));
    // Reading Mail's own tables asks no engine and writes no record.
    hosting.domains(&first.who).await.unwrap();
    hosting.mailboxes(&first.who).await.unwrap();
    hosting.credentials(&first.who, mailbox.0).await.unwrap();
    hosting.revisions(&first.who).await.unwrap();
    assert_eq!(audits(&db, &first.name).await, expected);
    assert_eq!(expected.len(), 25);
    // Every change has its intent, acknowledged, and an intent holds identifiers only.
    assert_eq!(intents(&db, &first.name).await.into_iter().map(|intent| (intent.0, intent.2, intent.3)).collect::<Vec<_>>(), (1..=10).map(|revision| (revision, "acknowledged".to_owned(), false)).collect::<Vec<_>>());
    let intended: Vec<String> = sqlx::query_scalar("SELECT to_jsonb(t)::text FROM hosting_intent t WHERE organization=$1").bind(&first.name).fetch_all(&db).await.unwrap();
    assert_eq!(intended.len(), 10);

    // No audit record holds an address, a domain name, a credential, a hash, message content or the engine's name.
    let secret = sealer.open(&issued.sealed, &first.name, first.member, mailbox.0).expect("the sealed credential");
    let (scheme, hash): (String, String) = sqlx::query_as("SELECT scheme,hash FROM hosted_credential WHERE id=$1").bind(issued.credential.0).fetch_one(&db).await.unwrap();
    assert_eq!(scheme, SCHEME);
    assert!(hash.starts_with("$argon2id$v=19$m=65536,t=3,p=1$") && verified(&secret, &hash), "the stored hash is the salted hash of the secret");
    let (salt, digest) = hash.rsplit_once('$').map(|(rest, digest)| (rest.rsplit_once('$').unwrap().1.to_owned(), digest.to_owned())).unwrap();
    let secrets = [secret.expose().to_owned(), hex(secret.expose().as_bytes()), URL_SAFE_NO_PAD.encode(secret.expose())];
    let content = ["PLANTED-SUBJECT-7c1e", "PLANTED-BODY-93ab", "peer@peer.test"];
    for record in rows(&db, &first.name, true).await.into_iter().chain(intended) {
        for planted in secrets.iter().map(String::as_str).chain(content).chain(["planted-local-part", first.domain.as_str(), "@", &hash, &digest, &salt, "argon2", "test-double", "4bG7Yz1q2Rz"]) {
            assert!(!record.contains(planted), "an audit record or an intent holds {planted}: {record}");
        }
    }
    // Nothing Mail keeps for hosting holds the secret or message content. The sealed value is not kept at all.
    let kept = rows(&db, &first.name, false).await;
    assert!(kept.len() > expected.len());
    for row in &kept {
        for planted in secrets.iter().map(String::as_str).chain(content).chain([hex(&issued.sealed).as_str()]) {
            assert!(!row.contains(planted), "a row holds {planted}: {row}");
        }
    }
}

#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn a_revocation_is_recorded_and_takes_effect_through_the_engine() {
    let (db, sealer, engine) = (database().await, sealer(), Lagging::new());
    let hosting = Hosting::new(&db, Some(&engine), &sealer);
    let first = organization(&db, "example.test").await;
    let (_, mailbox, issued) = hosted(&hosting, &first, "olivia").await;
    let checked = first.who.proof();
    let secret = sealer.open(&issued.sealed, &first.name, first.member, mailbox.0).expect("the sealed credential");
    // What the engine itself says, asked directly with the secret: Mail's own refusal is not the evidence here.
    let engine_accepts = || async { engine.credential_check(checked, mailbox, &secret).await.unwrap().accepted };
    let recorded = || async {
        sqlx::query_as::<_, (bool, Option<Uuid>, bool, Option<i64>)>("SELECT revoked_at IS NOT NULL, revoked_by, confirmed_at IS NOT NULL, revoked_revision FROM hosted_credential WHERE id=$1")
            .bind(issued.credential.0).fetch_one(&db).await.unwrap()
    };
    assert!(engine_accepts().await && hosting.credential_check(&first.who, mailbox.0, issued.credential.0, &issued.sealed).await.unwrap().accepted);
    assert_eq!(recorded().await, (false, None, false, None));

    // The engine does not answer. The revocation is recorded all the same and Mail refuses the credential itself,
    // but it is not confirmed, its revision is a target only and the revision in force does not move.
    engine.deaf.store(true, Ordering::SeqCst);
    assert_eq!(hosting.credential_revoke(&first.who, mailbox.0, issued.credential.0).await, Ok(Revoked { confirmed: false, revision: 5 }));
    assert_eq!(recorded().await, (true, Some(first.who.actor()), false, Some(5)));
    assert!(!hosting.credential_check(&first.who, mailbox.0, issued.credential.0, &issued.sealed).await.unwrap().accepted, "Mail acts first");
    assert!(engine_accepts().await, "the engine was not reached, which is why this is not confirmed");
    assert_eq!(hosting.credentials(&first.who, mailbox.0).await.unwrap(), [HostedCredential { id: issued.credential, revoked: Some(false) }]);
    let revisions = hosting.revisions(&first.who).await.unwrap();
    assert_eq!((revisions.target.map(|r| r.revision), revisions.pending, revisions.active.map(|r| r.revision)), (Some(5), None, Some(4)));
    // Neither a later change nor the engine's status makes the unconfirmed revocation count.
    assert_eq!(hosting.mailbox_remove(&first.who, mailbox.0).await, Err(because(Refusal::Conflict)), "a mailbox with an unconfirmed revocation");
    assert_eq!(hosting.mailbox_disable(&first.who, mailbox.0).await, Ok(Changed { revision: 6, state: RevisionState::Active }));
    assert!(!engine_accepts().await, "disabling the mailbox ends sign-in at the engine");
    hosting.mailbox_restore(&first.who, mailbox.0).await.unwrap();
    assert!(engine_accepts().await, "the credential was never withdrawn at the engine");
    let revisions = hosting.revisions_confirm(&first.who).await.unwrap();
    assert_eq!((revisions.target.map(|r| r.revision), revisions.active.map(|r| r.revision)), (Some(7), Some(4)));

    // Asked again with the engine answering: confirmed, the same revision, now in force with those after it.
    engine.deaf.store(false, Ordering::SeqCst);
    let audits_before = audits(&db, &first.name).await.len();
    assert_eq!(hosting.credential_revoke(&first.who, mailbox.0, issued.credential.0).await, Ok(Revoked { confirmed: true, revision: 5 }));
    assert_eq!(recorded().await, (true, Some(first.who.actor()), true, Some(5)));
    assert!(!engine_accepts().await, "the revocation took effect at the engine");
    assert_eq!(hosting.credentials(&first.who, mailbox.0).await.unwrap(), [HostedCredential { id: issued.credential, revoked: Some(true) }]);
    let revisions = hosting.revisions(&first.who).await.unwrap();
    assert_eq!((revisions.target.as_ref().map(|r| r.revision), revisions.pending.clone(), revisions.active.as_ref().map(|r| r.revision)), (Some(7), None, Some(7)));
    let records = audits(&db, &first.name).await;
    assert_eq!(records.len(), audits_before + 1);
    assert_eq!(records.iter().filter(|record| record.1 == "hosting.credential.revoke").map(|record| (record.3.as_str(), record.4)).collect::<Vec<_>>(),
        [("intent", Some(5)), ("unconfirmed", Some(5)), ("confirmed", Some(5))]);
    // A confirmed revocation can not be repeated, and it writes nothing.
    let before = snapshot(&db, &first.name).await;
    assert_eq!(hosting.credential_revoke(&first.who, mailbox.0, issued.credential.0).await, Err(because(Refusal::Conflict)));
    assert_eq!(snapshot(&db, &first.name).await, before);
    // A new credential is another secret; the revoked one stays refused. Then the mailbox can be removed.
    let renewed = hosting.credential_issue(&first.who, mailbox.0).await.unwrap();
    assert!(hosting.credential_check(&first.who, mailbox.0, renewed.credential.0, &renewed.sealed).await.unwrap().accepted);
    // The revoked secret is not the new credential's, though it is sealed for the same mailbox: Mail's own check of the hash says so.
    assert!(matches!(hosting.credential_check(&first.who, mailbox.0, renewed.credential.0, &issued.sealed).await, Err(Refused::Because(Refusal::Invalid))));
    assert!(!engine_accepts().await);
    assert_eq!(hosting.credential_revoke(&first.who, mailbox.0, renewed.credential.0).await, Ok(Revoked { confirmed: true, revision: 9 }));
    assert_eq!(hosting.mailbox_remove(&first.who, mailbox.0).await, Ok(Changed { revision: 10, state: RevisionState::Active }));
    assert_eq!(hosting.mailboxes(&first.who).await.unwrap(), []);
}

#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn a_pending_revision_is_never_recorded_as_active() {
    let (db, sealer, engine) = (database().await, sealer(), Lagging::new());
    let hosting = Hosting::new(&db, Some(&engine), &sealer);
    let first = organization(&db, "example.test").await;
    assert_eq!(hosting.revisions(&first.who).await.unwrap(), Revisions::default());
    let (_, change) = hosting.domain_add(&first.who, &first.domain).await.unwrap();
    assert_eq!(change, Changed { revision: 1, state: RevisionState::Active });
    // The engine takes the next two changes and does not put them in force.
    engine.pending.store(true, Ordering::SeqCst);
    assert_eq!(hosting.domain_verify(&first.who, &DnsProof::synthetic(&first.domain)).await, Ok(Changed { revision: 2, state: RevisionState::Pending }));
    let (_, change) = hosting.mailbox_create(&first.who, &format!("olivia@{}", first.domain), first.member).await.unwrap();
    assert_eq!(change, Changed { revision: 3, state: RevisionState::Pending });
    assert_eq!(numbers(hosting.revisions(&first.who).await.unwrap()), (Some(3), Some(3), Some(1)));
    // Asking does not make it so.
    assert_eq!(numbers(hosting.revisions_confirm(&first.who).await.unwrap()), (Some(3), Some(3), Some(1)));
    let states = || async { sqlx::query_scalar::<_, String>("SELECT state FROM hosting_revision WHERE organization=$1 ORDER BY revision").bind(&first.name).fetch_all(&db).await.unwrap() };
    assert_eq!(states().await, ["active", "pending", "pending"]);
    // The engine confirms: both are in force, and the audit says which revision each confirmation found.
    engine.pending.store(false, Ordering::SeqCst);
    let confirmed = hosting.revisions_confirm(&first.who).await.unwrap();
    assert_eq!(numbers(confirmed.clone()), (Some(3), None, Some(3)));
    assert_eq!(confirmed.active.as_ref().map(|active| active.hash.len()), Some(64));
    assert_eq!(states().await, ["active", "active", "active"]);
    assert_eq!(audits(&db, &first.name).await.into_iter().map(|record| (record.1, record.3, record.4)).collect::<Vec<_>>(), [
        ("hosting.domain.add".to_owned(), "intent".to_owned(), Some(1)), ("hosting.domain.add".to_owned(), "active".to_owned(), Some(1)),
        ("hosting.domain.verify".to_owned(), "intent".to_owned(), Some(2)), ("hosting.domain.verify".to_owned(), "pending".to_owned(), Some(2)),
        ("hosting.mailbox.create".to_owned(), "intent".to_owned(), Some(3)), ("hosting.mailbox.create".to_owned(), "pending".to_owned(), Some(3)),
        ("hosting.revision.confirm".to_owned(), "pending".to_owned(), Some(1)),
        ("hosting.revision.confirm".to_owned(), "active".to_owned(), Some(3))]);

    // An engine that calls a change active while its status does not show it in force is not believed.
    let lying = Double::with(&[], Some(Fault::ReportsPendingAsActive));
    let second = organization(&db, "second.test").await;
    let (_, change) = Hosting::new(&db, Some(&lying), &sealer).domain_add(&second.who, &second.domain).await.unwrap();
    assert_eq!(change, Changed { revision: 1, state: RevisionState::Pending });
    assert_eq!(numbers(hosting.revisions(&second.who).await.unwrap()), (Some(1), Some(1), None));
}

/// The spam sensitivity, the blocked senders at the three levels and the DKIM key names are Mail's own rows: set
/// through this layer they are audited without their content, a refusal writes nothing, one organization can not
/// read or change another's, and what Engine A's adapter reads at its start renders to the same revision, byte for
/// byte, as the values that were set (a restart of Mail loses nothing).
#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn sensitivity_blocked_senders_and_dkim_keys_are_kept_apart_audited_and_render_the_same_after_a_restart() {
    use crate::engine::a::{self, render};
    let (db, sealer, double) = (database().await, sealer(), Double::new());
    let _turn = server_turn(&db).await;
    let hosting = Hosting::new(&db, Some(&double), &sealer);
    let (first, second) = (organization(&db, "example.test").await, organization(&db, "second.test").await);
    // The server's administrator, in an organization of its own so that its audit records can be told apart.
    let server = AdmittedServer::synthetic(&format!("org-hosting-server-{}", tag()), Uuid::new_v4());
    let (first_domain, first_mailbox, _) = hosted(&hosting, &first, "olivia").await;
    let (_, second_mailbox, _) = hosted(&hosting, &second, "sam").await;
    // The names of the keys, each granted to the one domain that names it below, by an administrator of the server
    // whose audit records are not the ones counted here (piece 8c-21: a name alone is no right to a key).
    let (key_first, key_second, key_other) = { let tag = tag(); (format!("example-test-{tag}"), format!("second-test-{tag}"), format!("another-key-{tag}")) };
    let operator = AdmittedServer::synthetic(&format!("org-hosting-operator-{}", tag()), Uuid::new_v4());
    for (organization, key) in [(&first, &key_first), (&first, &key_other), (&second, &key_second)] { hosting.dkim_grant(&operator, &organization.name, &organization.domain, key).await.expect("the key is granted"); }
    let list = |entries: &[&str]| entries.iter().map(|entry| (*entry).to_owned()).collect::<Vec<String>>();
    let (server_list, shared, personal, other) = (list(&["planted-server@blocked-server.test", "blocked-server.test"]), list(&["planted-shared@blocked-organization.test"]),
        list(&["planted-personal@personal.test", "personal.test"]), list(&["planted-second@blocked-second.test"]));
    let hash = |revisions: Revisions| revisions.target.expect("a revision").hash;

    // A refusal by Mail writes nothing: values that are not of their type, things that do not exist, another organization's
    // and no engine.
    let before = (snapshot(&db, &first.name).await, snapshot(&db, &second.name).await, snapshot(&db, &server.organization()).await);
    for invalid in [list(&["Planted@Example.test"]), list(&["a b@example.test"]), list(&["x@example.test\nrequire \"vnd.dovecot.execute\";"]), list(&["twice@example.test", "twice@example.test"]), list(&[""]),
        (0..=SHARED_ENTRIES_MOST).map(|n| format!("s{n}@many.test")).collect()] {
        assert_eq!(hosting.blocked_organization_set(&first.who, &invalid).await, Err(because(Refusal::Invalid)), "{:?}", invalid.first());
        assert_eq!(hosting.blocked_server_set(&server, &invalid).await, Err(because(Refusal::Invalid)), "{:?}", invalid.first());
        assert_eq!(hosting.blocked_personal_set(&first.who, first_mailbox.0, &invalid).await, Err(because(Refusal::Invalid)), "{:?}", invalid.first());
    }
    assert_eq!(hosting.blocked_personal_set(&first.who, first_mailbox.0, &(0..=PERSONAL_ENTRIES_MOST).map(|n| format!("p{n}@many.test")).collect::<Vec<_>>()).await, Err(because(Refusal::Invalid)));
    for invalid in ["-key", "Key", "key.pem", "../key", "key\n", ""] { assert_eq!(hosting.dkim_set(&first.who, &first.domain, Some(invalid)).await, Err(because(Refusal::Invalid)), "{invalid:?}"); }
    assert_eq!(hosting.dkim_set(&first.who, "unknown.example.test", Some(key_first.as_str())).await, Err(because(Refusal::NotFound)));
    assert_eq!(hosting.blocked_personal_set(&first.who, Uuid::new_v4(), &personal).await, Err(because(Refusal::NotFound)));
    // One organization can not read or change another's lists or key names.
    assert_eq!(hosting.blocked_personal_set(&second.who, first_mailbox.0, &other).await, Err(because(Refusal::NotFound)));
    assert_eq!(hosting.blocked_personal(&second.who, first_mailbox.0).await, Err(because(Refusal::NotFound)));
    assert_eq!(hosting.dkim_set(&second.who, &first.domain, Some(key_second.as_str())).await, Err(because(Refusal::NotFound)));
    assert_eq!(hosting.dkim(&second.who, &first.domain).await, Err(because(Refusal::NotFound)));
    let unable = Double::without(&[Operation::Spam, Operation::BlockedSenders, Operation::Dkim]);
    let refusing = Hosting::new(&db, Some(&unable), &sealer);
    assert_eq!(Hosting::new(&db, None, &sealer).sensitivity_set(&server, Sensitivity::High).await, Err(NO_ENGINE));
    assert_eq!(Hosting::new(&db, None, &sealer).blocked_organization(&first.who).await, Err(NO_ENGINE));
    assert_eq!((snapshot(&db, &first.name).await, snapshot(&db, &second.name).await, snapshot(&db, &server.organization()).await), before, "a refused change wrote something");
    assert_eq!(snapshot(&db, &server.organization()).await, "nothing");
    // For the server's values an engine that can not: Mail had committed each change before it asked, like an
    // organization's, and takes it back. The values are as before, and each change has its two audit records.
    let held = (hosting.sensitivity(&server).await, hosting.blocked_server(&server).await);
    assert_eq!(refusing.sensitivity_set(&server, Sensitivity::High).await, Err(because(Refusal::Unsupported)));
    assert_eq!(refusing.blocked_server_set(&server, &server_list).await, Err(because(Refusal::Unsupported)));
    assert_eq!((hosting.sensitivity(&server).await, hosting.blocked_server(&server).await), held, "a change of the server that the engine refused was not taken back");
    let taken_back = audits(&db, &server.organization()).await;
    assert_eq!(taken_back.iter().map(|record| (record.1.as_str(), record.3.as_str())).collect::<Vec<_>>(), [("hosting.sensitivity.set", "intent"), ("hosting.sensitivity.set", "refused"),
        ("hosting.blocked.server.set", "intent"), ("hosting.blocked.server.set", "refused")]);

    // Each accepted change: its rows, a new content hash, and one audit record that holds no value.
    let mut hashes = vec![hash(hosting.revisions(&first.who).await.unwrap())];
    let high = hosting.sensitivity_set(&server, Sensitivity::High).await.expect("the sensitivity is set");
    let listed = hosting.blocked_server_set(&server, &server_list).await.expect("the server's list is set");
    assert_eq!((high.state, listed.state, listed.revision), (RevisionState::Active, RevisionState::Active, high.revision + 1));
    let server_hashes: Vec<Vec<u8>> = sqlx::query_scalar("SELECT content_hash FROM hosting_server_revision WHERE revision IN ($1,$2) ORDER BY revision")
        .bind(high.revision as i64).bind(listed.revision as i64).fetch_all(&db).await.unwrap();
    assert!(server_hashes.len() == 2 && server_hashes[0] != server_hashes[1], "the server's content hash does not cover its blocked senders");
    for step in 0..3 {
        let change = match step {
            0 => hosting.blocked_organization_set(&first.who, &shared).await.expect("the organization's list is set"),
            1 => hosting.blocked_personal_set(&first.who, first_mailbox.0, &personal).await.expect("the member's list is set"),
            _ => hosting.dkim_set(&first.who, &first.domain, Some(key_first.as_str())).await.expect("the key is named"),
        };
        assert_eq!(change.state, RevisionState::Active);
        let revisions = hosting.revisions(&first.who).await.unwrap();
        assert_eq!(revisions.target.as_ref().map(|target| target.revision), Some(change.revision));
        hashes.push(hash(revisions));
    }
    assert!(hashes.iter().enumerate().all(|(at, hash)| !hashes[..at].contains(hash)), "a change of a list or a key name left the content hash as it was: {hashes:?}");
    hosting.blocked_organization_set(&second.who, &other).await.expect("the second organization's list is set");
    assert_eq!(hash(hosting.revisions(&first.who).await.unwrap()), hashes[3], "another organization's change is in this organization's hash");
    assert_eq!(hosting.sensitivity(&server).await, Ok(Sensitivity::High));
    assert_eq!(hosting.blocked_server(&server).await.as_ref(), Ok(&server_list));
    assert_eq!(hosting.blocked_organization(&first.who).await.as_ref(), Ok(&shared));
    assert_eq!(hosting.blocked_organization(&second.who).await.as_ref(), Ok(&other));
    assert_eq!(hosting.blocked_personal(&first.who, first_mailbox.0).await.as_ref(), Ok(&personal));
    assert_eq!(hosting.blocked_personal(&second.who, second_mailbox.0).await, Ok(Vec::new()));
    assert_eq!(hosting.dkim(&first.who, &first.domain).await, Ok(Some(key_first.clone())));
    assert_eq!(hosting.dkim(&second.who, &second.domain).await, Ok(None));
    let admin = first.who.actor();
    let first_audits = audits(&db, &first.name).await;
    // An organization's value is a change like any other: its intent is recorded before the engine is asked, then the answer.
    let own: Vec<Record> = first_audits.into_iter().filter(|record| record.1.starts_with("hosting.blocked.") || record.1 == "hosting.dkim.set").collect();
    let record = |action: &str, target: Option<Uuid>, outcome: &str, revision: i64| (admin, action.to_owned(), target, outcome.to_owned(), Some(revision));
    assert_eq!(own, [record("hosting.blocked.organization.set", None, "intent", 5), record("hosting.blocked.organization.set", None, "active", 5),
        record("hosting.blocked.personal.set", Some(first_mailbox.0), "intent", 6), record("hosting.blocked.personal.set", Some(first_mailbox.0), "active", 6),
        record("hosting.dkim.set", Some(first_domain), "intent", 7), record("hosting.dkim.set", Some(first_domain), "active", 7)]);
    assert_eq!(intents(&db, &first.name).await[4..], [(5, "hosting.blocked.organization.set".to_owned(), "acknowledged".to_owned(), false, 1),
        (6, "hosting.blocked.personal.set".to_owned(), "acknowledged".to_owned(), false, 1), (7, "hosting.dkim.set".to_owned(), "acknowledged".to_owned(), false, 1)]);
    // The server's values the same way since they have an intent of the server: the intent, then the answer.
    let of_server = |action: &str, outcome: &str, revision: u64| (server.actor(), action.to_owned(), None, outcome.to_owned(), Some(revision as i64));
    assert_eq!(audits(&db, &server.organization()).await[taken_back.len()..], [of_server("hosting.sensitivity.set", "intent", high.revision), of_server("hosting.sensitivity.set", "active", high.revision),
        of_server("hosting.blocked.server.set", "intent", listed.revision), of_server("hosting.blocked.server.set", "active", listed.revision)]);
    assert_eq!(server_intents(&db, server.organization()).await[2..], [(high.revision as i64, "hosting.sensitivity.set".to_owned(), "acknowledged".to_owned(), false, 1),
        (listed.revision as i64, "hosting.blocked.server.set".to_owned(), "acknowledged".to_owned(), false, 1)]);
    for organization in [first.name.as_str(), second.name.as_str(), server.organization()] {
        for record in rows(&db, organization, true).await {
            for planted in ["planted-", "blocked-server.test", "personal.test", key_first.as_str(), "high"] { assert!(!record.contains(planted), "an audit record holds a value: {record}"); }
        }
    }
    // The schema itself keeps a member's list in the mailbox's own organization.
    let crossed = sqlx::query("INSERT INTO hosted_blocked_personal (organization,mailbox_id,position,entry) VALUES ($1,$2,0,'x@example.test')").bind(&second.name).bind(first_mailbox.0).execute(&db).await;
    assert!(crossed.is_err(), "a list of one organization names a mailbox of another");

    // An engine that refuses an organization's value after Mail committed it: Mail takes it back. The value before it is
    // there again, the refused revision is none of the organization's, and nothing is kept of the value that was replaced.
    let kept = || async { sqlx::query_scalar::<_, i64>("SELECT count(*) FROM hosting_intent_before WHERE organization=$1 OR organization=$2").bind(&first.name).bind(&second.name).fetch_one(&db).await.unwrap() };
    assert_eq!(kept().await, 0, "a settled change left the value it replaced");
    assert_eq!(refusing.blocked_organization_set(&first.who, &other).await, Err(because(Refusal::Unsupported)));
    assert_eq!(refusing.blocked_personal_set(&first.who, first_mailbox.0, &other).await, Err(because(Refusal::Unsupported)));
    assert_eq!(refusing.dkim_set(&first.who, &first.domain, None).await, Err(because(Refusal::Unsupported)));
    assert_eq!(refusing.dkim_set(&first.who, &first.domain, Some(key_other.as_str())).await, Err(because(Refusal::Unsupported)));
    assert_eq!(hosting.blocked_organization(&first.who).await.as_ref(), Ok(&shared));
    assert_eq!(hosting.blocked_personal(&first.who, first_mailbox.0).await.as_ref(), Ok(&personal));
    assert_eq!(hosting.dkim(&first.who, &first.domain).await, Ok(Some(key_first.clone())));
    let after = hosting.revisions(&first.who).await.unwrap();
    assert_eq!((after.target.as_ref().map(|target| target.revision), after.active.as_ref().map(|active| active.revision)), (Some(7), Some(7)));
    assert_eq!(hash(after), hashes[3], "a refused change is in the content hash");
    assert_eq!(intents(&db, &first.name).await[7..].iter().map(|intent| (intent.0, intent.2.as_str())).collect::<Vec<_>>(), [(8, "refused"), (9, "refused"), (10, "refused"), (11, "refused")]);
    assert_eq!(kept().await, 0, "a refused change left the value it replaced");
    for record in rows(&db, &first.name, true).await { assert!(!record.contains(key_other.as_str()) && !record.contains("planted-"), "an audit record holds a value: {record}"); }

    // The service dies after it committed the name of a key and before the engine hears of it: the intent is replayed,
    // and the engine is asked for it once.
    hosting.breaking(Some(Step::AfterIntent));
    assert_eq!(hosting.dkim_set(&second.who, &second.domain, Some(key_second.as_str())).await, Err(because(Refusal::Unavailable)));
    hosting.breaking(None);
    assert_eq!(intents(&db, &second.name).await.last(), Some(&(6, "hosting.dkim.set".to_owned(), "pending".to_owned(), false, 0)));
    assert_eq!(kept().await, 0, "no key was named before, so nothing is kept");
    assert_eq!(numbers(hosting.revisions(&second.who).await.unwrap()), (Some(6), None, Some(5)), "a change the engine has not heard of is in force");
    // The organization's next change tells the engine the one it has not heard of first, so the engine hears them in order.
    assert_eq!(hosting.blocked_organization_set(&second.who, &other).await.map(|change| (change.revision, change.state)), Ok((7, RevisionState::Active)));
    let told = intents(&db, &second.name).await;
    assert_eq!(told[told.len() - 2..], [(6, "hosting.dkim.set".to_owned(), "acknowledged".to_owned(), false, 1), (7, "hosting.blocked.organization.set".to_owned(), "acknowledged".to_owned(), false, 1)]);
    assert_eq!(hosting.reconcile_of(&second.name).await.map(|reconciled| reconciled.remaining), Ok(0));
    assert_eq!(intents(&db, &second.name).await, told, "the reconciler asked again for a settled change");
    assert_eq!(numbers(hosting.revisions(&second.who).await.unwrap()), (Some(7), None, Some(7)));
    assert_eq!(hosting.dkim(&second.who, &second.domain).await, Ok(Some(key_second.clone())));
    assert_eq!(hosting.dkim_set(&second.who, &second.domain, None).await.map(|change| (change.revision, change.state)), Ok((8, RevisionState::Active)));
    assert_eq!(kept().await, 0);

    // A restart of Mail: what the adapter of Engine A reads from these tables renders to the revision of the values that were set.
    let deployment = render::Deployment { hostname: Domain::parse("mail.example.test").unwrap(), transport: render::Host::parse("postfix").unwrap(), store: render::Host::parse("dovecot").unwrap(),
        filter: render::Host::parse("rspamd").unwrap(), resolver: "192.0.2.53".parse().unwrap(), mail: None };
    let limits = render::Limits::new(a::LIMITS).unwrap();
    let entries = |list: &[String]| list.iter().map(|entry| Entry::parse(entry).unwrap()).collect::<Vec<_>>();
    let mut organizations = Vec::new();
    for (organization, mailbox, local, key, blocked, own) in [(&first, first_mailbox, "olivia", Some(key_first.as_str()), &shared, &personal), (&second, second_mailbox, "sam", None, &other, &Vec::new())] {
        let credential: String = sqlx::query_scalar("SELECT hash FROM hosted_credential WHERE organization=$1 AND mailbox_id=$2").bind(&organization.name).bind(mailbox.0).fetch_one(&db).await.unwrap();
        organizations.push(render::Organization { id: render::OrganizationId::parse(&organization.name).unwrap(), blocked: entries(blocked),
            domains: vec![render::HostedDomain { domain: Domain::parse(&organization.domain).unwrap(), state: render::DomainState::Active, dkim: key.map(|key| KeyReference::parse(key).unwrap()) }],
            mailboxes: vec![render::HostedMailbox { id: mailbox, address: Address::parse(&format!("{local}@{}", organization.domain)).unwrap(), enabled: true,
                credential: Some(render::CredentialHash::parse(&format!("{{ARGON2ID}}{credential}")).unwrap()), blocked: entries(own) }] });
    }
    organizations.sort_by(|a, b| a.id.as_str().cmp(b.id.as_str()));
    let set = render::render(&render::Settings { deployment: deployment.clone(), limits, sensitivity: Sensitivity::High, blocked: entries(&server_list), organizations }).expect("the values that were set render");
    let own = [first.name.as_str(), second.name.as_str()];
    let read = a::rendered_from(&db, &deployment, limits, &own).await.expect("Mail's tables render");
    assert_eq!(read.hash(), set.hash(), "what the adapter reads at its start is not the revision of the values that were set");
    assert_eq!(read.files(), set.files());
    let again = a::rendered_from(&db, &deployment, limits, &own).await.expect("Mail's tables render again");
    assert_eq!((again.hash(), again.files()), (read.hash(), read.files()));
    let text = |path: &str| String::from_utf8_lossy(&read.files()[path]).into_owned();
    assert!(read.files().iter().any(|(path, bytes)| path.starts_with("dovecot/sieve/") && String::from_utf8_lossy(bytes).contains("planted-personal@personal.test")), "the member's list is not rendered");
    assert!(text("dovecot/sieve/server.sieve").contains("planted-server@blocked-server.test") && text("rspamd/rspamd.conf").contains(key_first.as_str()));
    // Without those rows the revision is another one: this is what a restart lost before the rows existed.
    let bare = render::render(&render::Settings { deployment: deployment.clone(), limits, sensitivity: Sensitivity::Medium, blocked: Vec::new(), organizations: Vec::new() }).unwrap();
    assert_ne!(read.files().get("rspamd/rspamd.conf"), bare.files().get("rspamd/rspamd.conf"));
}

/// PRD 0067 B-13 allows 10,000 entries in a shared list. Each can be a valid international name, and Engine A's renderer
/// then refuses the script made from them as too large (`Refusal::TooLarge`, interface 1.1.0). Through the hosting
/// layer: the caller gets that refusal, whose message names the limit and what to shorten and holds no entry. Of the
/// server's list no entry is written (it is an intent since piece 8c-4: the intent and its refusal are recorded, in two
/// audit records). Of the organization's list, which is an intent: the list, every other row and the
/// revisions are as before; the intent and its revision are recorded as refused, with two audit records that hold no
/// entry; nothing is kept of the value that was replaced; and the next change is taken.
#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn a_list_too_large_for_the_engine_is_refused_with_the_limit_and_everything_stays_as_before_hosting() {
    let (db, sealer, mut engine) = (database().await, sealer(), Lagging::new());
    let _turn = server_turn(&db).await;
    engine.witness = Some(db.clone());
    engine.sized.store(true, Ordering::SeqCst);
    let hosting = Hosting::new(&db, Some(&engine), &sealer);
    let first = organization(&db, "example.test").await;
    let server = AdmittedServer::synthetic(&format!("org-hosting-server-{}", tag()), Uuid::new_v4());
    let (_, mailbox, _) = hosted(&hosting, &first, "olivia").await;
    let working = vec!["planted-shared@blocked-organization.test".to_owned(), "blocked-organization.test".to_owned()];
    let personal = vec!["planted-personal@personal.test".to_owned()];
    let set = hosting.blocked_organization_set(&first.who, &working).await.expect("the working list is set");
    hosting.blocked_personal_set(&first.who, mailbox.0, &personal).await.expect("the member's list is set");

    let longest = longest_names(SHARED_ENTRIES_MOST);
    assert!(longest.iter().all(|entry| entry.len() >= 240 && entry.starts_with("xn--")) && beyond_the_script_limit(&entries(&longest, SHARED_ENTRIES_MOST).expect("valid entries")));
    assert!(!beyond_the_script_limit(&entries(&working, SHARED_ENTRIES_MOST).unwrap()));
    // Everything Mail holds for the organization except its audit records, its intents and revisions that are refused
    // ones, and the counter of its revision numbers (a refused revision keeps its number).
    let held = || async {
        sqlx::query_scalar::<_, String>("SELECT coalesce(md5(string_agg(x, '|' ORDER BY x)), 'nothing') FROM (
            SELECT 'domain' || to_jsonb(t)::text x FROM hosted_domain t WHERE organization=$1
            UNION ALL SELECT 'mailbox' || to_jsonb(t)::text FROM hosted_mailbox t WHERE organization=$1
            UNION ALL SELECT 'credential' || to_jsonb(t)::text FROM hosted_credential t WHERE organization=$1
            UNION ALL SELECT 'revision' || to_jsonb(t)::text FROM hosting_revision t WHERE organization=$1 AND state<>'refused'
            UNION ALL SELECT 'intent' || to_jsonb(t)::text FROM hosting_intent t WHERE organization=$1 AND state<>'refused'
            UNION ALL SELECT 'before' || to_jsonb(t)::text FROM hosting_intent_before t WHERE organization=$1
            UNION ALL SELECT 'delivery' || to_jsonb(t)::text FROM hosted_delivery t WHERE organization=$1
            UNION ALL SELECT 'blocked' || to_jsonb(t)::text FROM hosted_blocked_organization t WHERE organization=$1
            UNION ALL SELECT 'personal' || to_jsonb(t)::text FROM hosted_blocked_personal t WHERE organization=$1) s").bind(&first.name).fetch_one(&db).await.expect("what is held")
    };
    let stored = |table: &'static str| { let (db, longest) = (&db, &longest); async move {
        sqlx::query_scalar::<_, i64>(&format!("SELECT count(*) FROM {table} WHERE entry = ANY($1)")).bind(longest).fetch_one(db).await.expect("a count")
    } };
    let before = (held().await, snapshot(&db, &first.name).await, hosting.revisions(&first.who).await.unwrap(), intents(&db, &first.name).await, audits(&db, &first.name).await);
    assert_eq!(numbers(before.2.clone()), (Some(set.revision + 1), None, Some(set.revision + 1)));
    let asked = engine.asked.load(Ordering::SeqCst);

    // What the caller gets: the refusal, whose text is bounded, names the limit and what to do, and holds no entry.
    let refusal = hosting.blocked_organization_set(&first.who, &longest).await.expect_err("the organization's list was taken");
    assert_eq!(refusal, because(Refusal::TooLarge));
    assert_eq!(hosting.blocked_server_set(&server, &longest).await, Err(because(Refusal::TooLarge)), "the server's list");
    let Refused::Because(reason) = refusal else { panic!("no reason") };
    let message = reason.message();
    assert!(message.len() <= 240 && message.contains("8 MiB") && message.contains("Remove entries or shorten the longest ones"), "{message}");
    assert!(message.is_ascii() && !message.contains('@') && !message.contains("xn--") && !message.contains(".test") && longest.iter().all(|entry| !message.contains(entry.as_str())), "{message}");
    assert_eq!(engine.asked.load(Ordering::SeqCst), asked + 2, "the engine is asked once for each list");

    // The server's list, which is an intent since piece 8c-4: no entry was written, and what is recorded is the intent
    // and its refusal, two audit records without an entry.
    assert_eq!(stored("hosting_server_blocked").await, 0);
    let of_the_server = audits(&db, server.organization()).await;
    assert_eq!(of_the_server.iter().map(|record| (record.1.as_str(), record.3.as_str())).collect::<Vec<_>>(), [("hosting.blocked.server.set", "intent"), ("hosting.blocked.server.set", "refused")]);
    // The organization's list: the lists, every other row and the revisions are as before.
    assert_eq!(held().await, before.0, "a refused list changed a row");
    assert_eq!((hosting.blocked_organization(&first.who).await.as_ref(), hosting.blocked_personal(&first.who, mailbox.0).await.as_ref()), (Ok(&working), Ok(&personal)));
    assert_eq!((stored("hosted_blocked_organization").await, stored("hosted_blocked_personal").await), (0, 0));
    assert_eq!(hosting.revisions(&first.who).await.unwrap(), before.2, "a refused list changed a revision or its content hash");
    // What is added: the intent, recorded as refused after the engine was asked once, its revision as refused, and the
    // two audit records of that intent. None holds an entry, and nothing is kept of the value that was replaced.
    let refused = number_signed(set.revision + 2);
    let now = intents(&db, &first.name).await;
    assert_eq!((&now[..now.len() - 1], now.last()), (&before.3[..], Some(&(refused, "hosting.blocked.organization.set".to_owned(), "refused".to_owned(), false, 1))));
    assert_eq!(sqlx::query_as::<_, (i64, String)>("SELECT revision, state FROM hosting_revision WHERE organization=$1 AND state='refused'").bind(&first.name).fetch_all(&db).await.unwrap(), [(refused, "refused".to_owned())]);
    let records = audits(&db, &first.name).await;
    let record = |outcome: &str| (first.who.actor(), "hosting.blocked.organization.set".to_owned(), None, outcome.to_owned(), Some(refused));
    assert_eq!((&records[..records.len() - 2], &records[records.len() - 2..]), (&before.4[..], &[record("intent"), record("refused")][..]));
    assert_eq!(sqlx::query_scalar::<_, i64>("SELECT count(*) FROM hosting_intent_before WHERE organization=$1").bind(&first.name).fetch_one(&db).await.unwrap(), 0);
    for row in rows(&db, &first.name, false).await { assert!(!row.contains("xn--") && longest.iter().take(3).all(|entry| !row.contains(entry.as_str())), "a row holds an entry of the refused list: {}", &row[..row.len().min(200)]); }
    assert_ne!(snapshot(&db, &first.name).await, before.1, "the refusal is recorded");

    // The engine itself is where it was, and the next change is taken: a list that fits.
    let next = hosting.blocked_organization_set(&first.who, &working[..1]).await.expect("a list that fits");
    assert_eq!((next.revision, next.state), (set.revision + 3, RevisionState::Active));
    assert_eq!(hosting.blocked_organization(&first.who).await.as_deref(), Ok(&working[..1]));
    assert_eq!(numbers(hosting.revisions(&first.who).await.unwrap()), (Some(set.revision + 3), None, Some(set.revision + 3)));
}

/// The way to the Mail database as its owner, the migration role.
fn migration_role() -> PgConnectOptions {
    let file = std::env::var("FP_MAIL_TEST_MIGRATION_URL_FILE").expect("FP_MAIL_TEST_MIGRATION_URL_FILE names the migration role's URL file of tests/run.sh");
    fs::read_to_string(file).expect("the URL file").trim().parse::<PgConnectOptions>().expect("a database URL").ssl_mode(PgSslMode::VerifyFull)
}

#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn migration_0016_applies_over_the_schema_before_it_and_leaves_its_rows_unchanged() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    // As the migration role, in a schema of its own that is dropped afterwards: the real tables are not touched.
    let options = migration_role();
    let schema = format!("hosting_upgrade_{}", tag());
    let owner = PgPoolOptions::new().max_connections(1).connect_with(options.clone()).await.expect("the Mail database as its owner");
    sqlx::query(&format!("CREATE SCHEMA {schema}")).execute(&owner).await.expect("a schema");
    let db = PgPoolOptions::new().max_connections(1).connect_with(options.options([("search_path", schema.as_str())])).await.expect("the schema");

    static ALL: Migrator = sqlx::migrate!();
    let versions = ALL.iter().map(|migration| migration.version).collect::<Vec<_>>();
    assert_eq!(versions, (1..=24).collect::<Vec<_>>(), "every migration, 0015 of PRD 0067 and 0021 of PRD 0098 included");
    let earlier = Migrator { migrations: Cow::Owned(ALL.iter().filter(|migration| migration.version < 16).cloned().collect()), ..Migrator::DEFAULT };
    earlier.run(&db).await.expect("migrations 0001 to 0015");

    // Synthetic rows of the existing service.
    let (account, actor) = (Uuid::new_v4(), Uuid::new_v4());
    sqlx::query("INSERT INTO account (organization,actor,id,display_name,email,provider,imap_host,imap_port,imap_security,smtp_host,smtp_port,smtp_security,username,sealed_credential)
        VALUES ('org-first',$1,$2,'Olivia Example','olivia@example.test','fixture','mail',3993,'tls','mail',3465,'tls','olivia',decode('01020304','hex'))")
        .bind(actor).bind(account).execute(&db).await.expect("an account");
    sqlx::query("INSERT INTO mail_audit (organization,actor,action,target,outcome) VALUES ('org-first',$1,'account.create',$2,'success'), ('org-first',$1,'folder.create',$2,'success'),
        ('org-second',$1,'settings.personal.update',NULL,'success')").bind(actor).bind(account).execute(&db).await.expect("audit records");
    sqlx::query("INSERT INTO actor_access (organization,actor,authorized_at) VALUES ('org-first',$1,clock_timestamp())").bind(actor).execute(&db).await.expect("an authorization");
    sqlx::query("INSERT INTO level_setting (level,organization,revision,blocked_senders_set) VALUES ('organization','org-first',3,true)").execute(&db).await.expect("a level");
    sqlx::query("INSERT INTO level_entry (level,organization,list,position,entry) VALUES ('organization','org-first','blocked',0,'pest@blocked.test')").execute(&db).await.expect("an entry");

    // Every table and column that exists before the migration, with a digest of its rows.
    let tables: Vec<(String, String)> = sqlx::query_as("SELECT table_name::text, string_agg(quote_ident(column_name), ',' ORDER BY ordinal_position)
        FROM information_schema.columns WHERE table_schema=$1 AND table_name<>'_sqlx_migrations' GROUP BY table_name ORDER BY table_name").bind(&schema).fetch_all(&db).await.unwrap();
    assert!(tables.len() >= 15 && tables.iter().any(|(table, _)| table == "mail_audit") && !tables.iter().any(|(table, _)| table.starts_with("host")), "{tables:?}");
    let digests = || async {
        let mut digests = Vec::new();
        for (table, columns) in &tables {
            let digest: (i64, String) = sqlx::query_as(&format!("SELECT count(*), coalesce(md5(string_agg(r, '|' ORDER BY r)), '') FROM (SELECT ROW({columns})::text r FROM {table}) s"))
                .fetch_one(&db).await.unwrap_or_else(|error| panic!("{table}: {error}"));
            digests.push((table.clone(), digest));
        }
        digests
    };
    let before = digests().await;
    // What the migrator recorded of the earlier migrations.
    let recorded = || async { sqlx::query_as::<_, (i64, Vec<u8>, bool)>("SELECT version, checksum, success FROM _sqlx_migrations WHERE version < 16 ORDER BY version").fetch_all(&db).await.unwrap() };
    let earlier_records = recorded().await;
    assert_eq!(earlier_records.len(), 15);
    assert_eq!(before.iter().find(|(table, _)| table == "mail_audit").map(|(_, (count, _))| *count), Some(3));
    assert_eq!(before.iter().find(|(table, _)| table == "level_setting").map(|(_, (count, _))| *count), Some(2));

    ALL.run(&db).await.expect("migrations 0016 to 0024 over the earlier schema");
    assert_eq!(digests().await, before, "an existing row changed");
    assert_eq!(recorded().await, earlier_records, "the record of an earlier migration changed");
    let applied: Vec<i64> = sqlx::query_scalar("SELECT version FROM _sqlx_migrations WHERE success ORDER BY version").fetch_all(&db).await.unwrap();
    assert_eq!(applied, versions);
    let added: Vec<String> = sqlx::query_scalar("SELECT table_name::text FROM information_schema.tables WHERE table_schema=$1 AND table_name<>'_sqlx_migrations'
        AND table_name NOT IN (SELECT unnest($2::text[])) ORDER BY 1")
        .bind(&schema).bind(tables.iter().map(|(table, _)| table.clone()).collect::<Vec<_>>()).fetch_all(&db).await.unwrap();
    assert_eq!(added, ["application_attachment", "application_message", "hosted_blocked_organization", "hosted_blocked_personal", "hosted_credential", "hosted_delivery", "hosted_domain", "hosted_mailbox", "hosting_dkim_grant", "hosting_fence", "hosting_intent", "hosting_intent_before", "hosting_move", "hosting_move_recipient", "hosting_operator_audit", "hosting_organization",
        "hosting_place", "hosting_revision", "hosting_server", "hosting_server_blocked", "hosting_server_intent", "hosting_server_intent_before", "hosting_server_revision",
        "mail_route", "route_delivery", "routed_message"]);
    let filled: i64 = sqlx::query_scalar("SELECT (SELECT count(*) FROM hosting_organization) + (SELECT count(*) FROM hosted_domain) + (SELECT count(*) FROM hosted_mailbox)
        + (SELECT count(*) FROM hosted_credential) + (SELECT count(*) FROM hosting_revision) + (SELECT count(*) FROM hosted_delivery)
        + (SELECT count(*) FROM hosting_server) + (SELECT count(*) FROM hosting_server_blocked) + (SELECT count(*) FROM hosting_server_revision)
        + (SELECT count(*) FROM hosting_server_intent) + (SELECT count(*) FROM hosting_server_intent_before)
        + (SELECT count(*) FROM hosting_place) + (SELECT count(*) FROM hosting_move) + (SELECT count(*) FROM hosting_move_recipient) + (SELECT fence FROM hosting_fence)
        + (SELECT count(*) FROM hosting_dkim_grant) + (SELECT count(*) FROM hosting_intent) + (SELECT count(*) FROM hosting_intent_before) + (SELECT count(*) FROM hosted_blocked_organization) + (SELECT count(*) FROM hosted_blocked_personal)").fetch_one(&db).await.unwrap();
    assert_eq!(filled, 0, "the migration creates no hosting state");
    // The one change to an existing table: audit records gain a revision, and the earlier ones have none.
    assert_eq!(sqlx::query_scalar::<_, i64>("SELECT count(*) FROM mail_audit WHERE revision IS NULL").fetch_one(&db).await.unwrap(), 3);
    // Migration 0017 changed the server's revisions in two ways and nothing else of migration 0016's tables: a refused
    // state, and the hash of the acknowledged generation.
    sqlx::query("INSERT INTO hosting_server_revision (revision,state,content_hash,operation,engine_revision,engine_hash) VALUES (1,'refused',$1,'hosting.sensitivity.set',NULL,NULL), (2,'pending',$1,'hosting.sensitivity.set',3,$1)")
        .bind(vec![7u8; 32]).execute(&db).await.expect("a refused revision of the server, and one with an acknowledged generation");
    assert!(sqlx::query("UPDATE hosting_server_revision SET engine_hash=$1 WHERE revision=2").bind(vec![7u8; 31]).execute(&db).await.is_err(), "a hash of another length was taken");
    // An intent of the server names one of the server's two operations and a revision of the server, once.
    let intent = "INSERT INTO hosting_server_intent (id,revision,operation,actor,administrator) VALUES ($1,$2,$3,$4,'org-first')";
    assert!(sqlx::query(intent).bind(Uuid::new_v4()).bind(2i64).bind("hosting.domain.add").bind(actor).execute(&db).await.is_err(), "an organization's operation as the server's intent");
    assert!(sqlx::query(intent).bind(Uuid::new_v4()).bind(9i64).bind("hosting.sensitivity.set").bind(actor).execute(&db).await.is_err(), "an intent for no revision");
    sqlx::query(intent).bind(Uuid::new_v4()).bind(2i64).bind("hosting.sensitivity.set").bind(actor).execute(&db).await.expect("an intent of the server");
    assert!(sqlx::query(intent).bind(Uuid::new_v4()).bind(2i64).bind("hosting.blocked.server.set").bind(actor).execute(&db).await.is_err(), "two intents for one revision");
    assert!(sqlx::query("INSERT INTO hosting_server_intent_before (id,position,value) VALUES ($1,0,'medium')").bind(Uuid::new_v4()).execute(&db).await.is_err(), "a kept value without its intent");
    // Migration 0018: a key is granted to one domain, of the organization that has the domain.
    let (domain, other, mailbox) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    sqlx::query("INSERT INTO hosting_organization (organization) VALUES ('org-first'), ('org-second')").execute(&db).await.expect("organizations");
    sqlx::query("INSERT INTO hosted_domain (organization,id,name) VALUES ('org-first',$1,'example.test'), ('org-second',$2,'second.test')").bind(domain).bind(other).execute(&db).await.expect("domains");
    sqlx::query("INSERT INTO hosted_mailbox (organization,id,domain_id,local_part,account) VALUES ('org-first',$1,$2,'olivia',$3)").bind(mailbox).bind(domain).bind(actor).execute(&db).await.expect("a mailbox");
    let grant = "INSERT INTO hosting_dkim_grant (organization,domain_id,key,granted_by) VALUES ($1,$2,$3,$4)";
    sqlx::query(grant).bind("org-first").bind(domain).bind("example-test-2026").bind(actor).execute(&db).await.expect("a grant");
    assert!(sqlx::query(grant).bind("org-second").bind(other).bind("example-test-2026").bind(actor).execute(&db).await.is_err(), "one key was granted to two domains");
    assert!(sqlx::query(grant).bind("org-second").bind(domain).bind("second-test-2026").bind(actor).execute(&db).await.is_err(), "a grant names a domain of another organization");
    assert!(sqlx::query(grant).bind("org-first").bind(domain).bind("../key").bind(actor).execute(&db).await.is_err(), "a grant holds something that is no key name");
    // Migration 0020: one writer for a domain, only the writer is open, and one move of an organization at a time.
    let place = "INSERT INTO hosting_place (organization,domain_id,installation,writer,open,fence) VALUES ($1,$2,$3,$4,$5,1)";
    sqlx::query(place).bind("org-first").bind(domain).bind("primary").bind(true).bind(true).execute(&db).await.expect("the writer");
    assert!(sqlx::query(place).bind("org-first").bind(domain).bind("second").bind(true).bind(false).execute(&db).await.is_err(), "two writers for one domain");
    assert!(sqlx::query(place).bind("org-first").bind(domain).bind("second").bind(false).bind(true).execute(&db).await.is_err(), "open and not the writer");
    assert!(sqlx::query(place).bind("org-second").bind(domain).bind("second").bind(false).bind(false).execute(&db).await.is_err(), "a place names a domain of another organization");
    sqlx::query(place).bind("org-first").bind(domain).bind("second").bind(false).bind(false).execute(&db).await.expect("the other installation");
    let step = "INSERT INTO hosting_move (organization,id,domain_id,source,target,step,fence) VALUES ('org-first',$1,$2,'primary',$3,$4,1)";
    assert!(sqlx::query(step).bind(Uuid::new_v4()).bind(domain).bind("primary").bind("copying").execute(&db).await.is_err(), "a move to where the domain is");
    assert!(sqlx::query(step).bind(Uuid::new_v4()).bind(domain).bind("second").bind("opening").execute(&db).await.is_err(), "a step after the switch without a switch");
    assert!(sqlx::query(step).bind(Uuid::new_v4()).bind(domain).bind("second").bind("done").execute(&db).await.is_err(), "an end without its time");
    sqlx::query(step).bind(Uuid::new_v4()).bind(domain).bind("second").bind("copying").execute(&db).await.expect("a move");
    assert!(sqlx::query(step).bind(Uuid::new_v4()).bind(domain).bind("second").bind("copying").execute(&db).await.is_err(), "two moves at once");
    for table in ["hosting_move", "hosting_place", "hosting_dkim_grant", "hosted_mailbox", "hosted_domain", "hosting_organization"] { sqlx::query(&format!("DELETE FROM {table}")).execute(&db).await.expect("the synthetic rows removed"); }
    sqlx::query("DELETE FROM hosting_server_intent").execute(&db).await.expect("the synthetic intent removed");
    sqlx::query("DELETE FROM hosting_server_revision").execute(&db).await.expect("the synthetic revisions removed");
    // Running it again changes nothing.
    ALL.run(&db).await.expect("a second run");
    assert_eq!(digests().await, before);
    db.close().await;
    sqlx::query(&format!("DROP SCHEMA {schema} CASCADE")).execute(&owner).await.expect("the schema dropped");
}

#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn a_change_is_in_force_only_by_the_generation_acknowledged_for_it_hosting() {
    let (db, sealer, engine) = (database().await, sealer(), Lagging::new());
    let hosting = Hosting::new(&db, Some(&engine), &sealer);
    let first = organization(&db, "example.test").await;
    let recorded = || async {
        sqlx::query_as::<_, (String, Option<i64>, Option<String>)>("SELECT state, engine_revision, encode(engine_hash, 'hex') FROM hosting_revision WHERE organization=$1 ORDER BY revision")
            .bind(&first.name).fetch_all(&db).await.unwrap()
    };
    let (_, change) = hosting.domain_add(&first.who, &first.domain).await.unwrap();
    assert_eq!(change, Changed { revision: 1, state: RevisionState::Active });
    // What is recorded is the generation: the engine's number for the change and the content hash every part reported.
    assert_eq!(recorded().await, [("active".to_owned(), Some(1), Some(content(1)))]);

    // Two changes that the engine takes and does not put in force: its revisions 2 and 3.
    engine.pending.store(true, Ordering::SeqCst);
    assert_eq!(hosting.domain_verify(&first.who, &DnsProof::synthetic(&first.domain)).await, Ok(Changed { revision: 2, state: RevisionState::Pending }));
    let (_, change) = hosting.mailbox_create(&first.who, &format!("olivia@{}", first.domain), first.member).await.unwrap();
    assert_eq!(change, Changed { revision: 3, state: RevisionState::Pending });
    engine.pending.store(false, Ordering::SeqCst);
    let unproven = [("active".to_owned(), Some(1), Some(content(1))), ("pending".to_owned(), Some(2), Some(content(2))), ("pending".to_owned(), Some(3), Some(content(3)))];

    // The engine reports a higher number with content Mail never had acknowledged. That is no proof of either change.
    engine.say(Some((9, "ab".repeat(32))));
    assert_eq!(numbers(hosting.revisions_confirm(&first.who).await.unwrap()), (Some(3), Some(3), Some(1)));
    assert_eq!(recorded().await, unproven);
    // The number of the later change with other content is no proof either, and neither is a hash that is no hash.
    for other in ["cd".repeat(32), String::new(), content(2)] {
        engine.say(Some((3, other)));
        assert_eq!(numbers(hosting.revisions_confirm(&first.who).await.unwrap()), (Some(3), Some(3), Some(1)));
    }
    assert_eq!(recorded().await, unproven);

    // The engine acknowledges one of the two competing changes, the earlier one. Only that one is in force.
    engine.say(Some((2, content(2))));
    assert_eq!(numbers(hosting.revisions_confirm(&first.who).await.unwrap()), (Some(3), Some(3), Some(2)));
    let states = || async { recorded().await.into_iter().map(|(state, _, _)| state).collect::<Vec<_>>() };
    assert_eq!(states().await, ["active", "active", "pending"]);
    // A higher number with other content says nothing about what was acknowledged, either way.
    engine.say(Some((3, "cd".repeat(32))));
    assert_eq!(numbers(hosting.revisions_confirm(&first.who).await.unwrap()), (Some(3), Some(3), Some(2)));
    // The acknowledged number with other content: the engine does not run what it acknowledged. Not in force any more.
    engine.say(Some((2, "cd".repeat(32))));
    assert_eq!(numbers(hosting.revisions_confirm(&first.who).await.unwrap()), (Some(3), Some(3), Some(1)));
    engine.say(Some((2, content(2))));
    assert_eq!(numbers(hosting.revisions_confirm(&first.who).await.unwrap()), (Some(3), Some(3), Some(2)));

    // The engine goes backwards, to the generation before: the change it had acknowledged is no longer in force.
    engine.say(Some((1, content(1))));
    assert_eq!(numbers(hosting.revisions_confirm(&first.who).await.unwrap()), (Some(3), Some(3), Some(1)));
    assert_eq!(states().await, ["active", "pending", "pending"]);
    // The later generation in force, as acknowledged, proves the later change, and the earlier one with it: Mail's own
    // record holds that generation for a later revision of this organization.
    engine.say(Some((3, content(3))));
    assert_eq!(numbers(hosting.revisions_confirm(&first.who).await.unwrap()), (Some(3), None, Some(3)));
    assert_eq!(states().await, ["active", "active", "active"]);
    // Backwards behind all of it, and forwards again one generation: each time exactly what is proven, no more.
    engine.say(Some((1, content(1))));
    assert_eq!(numbers(hosting.revisions_confirm(&first.who).await.unwrap()), (Some(3), Some(3), Some(1)));
    engine.say(Some((2, content(2))));
    assert_eq!(numbers(hosting.revisions_confirm(&first.who).await.unwrap()), (Some(3), Some(3), Some(2)));
    // No generation at all (the parts disagree) changes nothing.
    engine.say(Some((3, String::new())));
    assert_eq!(numbers(hosting.revisions_confirm(&first.who).await.unwrap()), (Some(3), Some(3), Some(2)));
    engine.say(None);
    assert_eq!(numbers(hosting.revisions_confirm(&first.who).await.unwrap()), (Some(3), None, Some(3)));
    assert_eq!(recorded().await, [("active".to_owned(), Some(1), Some(content(1))), ("active".to_owned(), Some(2), Some(content(2))), ("active".to_owned(), Some(3), Some(content(3)))]);

    // An engine that lost its revisions (a restore) numbers from the beginning again: what it acknowledged before has
    // higher numbers than anything it makes now. The generation in force alone proves none of it.
    sqlx::query("UPDATE hosting_revision SET engine_revision=engine_revision+40 WHERE organization=$1").bind(&first.name).execute(&db).await.unwrap();
    assert_eq!(numbers(hosting.revisions_confirm(&first.who).await.unwrap()), (Some(3), Some(3), None));
    // The organization's next change is acknowledged at a low number, which Mail records for the latest revision. In
    // force, it proves the changes before it; in force with other content, or gone back behind it, it proves nothing.
    assert_eq!(hosting.blocked_organization_set(&first.who, &["pest@blocked.test".to_owned()]).await, Ok(Changed { revision: 4, state: RevisionState::Active }));
    for other in [(4, "cd".repeat(32)), (3, content(3))] {
        engine.say(Some(other));
        assert_eq!(numbers(hosting.revisions_confirm(&first.who).await.unwrap()), (Some(4), Some(4), None));
    }
    engine.say(None);
    assert_eq!(numbers(hosting.revisions_confirm(&first.who).await.unwrap()), (Some(4), None, Some(4)));
}

#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn a_change_overtaken_by_another_is_not_in_force_by_the_others_revision_hosting() {
    let (db, sealer, engine) = (database().await, sealer(), Lagging::new());
    let hosting = Hosting::new(&db, Some(&engine), &sealer);
    let (first, second) = (organization(&db, "example.test").await, organization(&db, "second.test").await);
    // Two changes race: the engine answers the first organization's change with its revision 1, and before Mail asks
    // for the status another change has made revision 2. The engine acknowledges the other one's revision.
    *engine.overtaken.lock().unwrap() = Some((Checked::synthetic(&second.name, Uuid::new_v4()), Domain::parse(&second.domain).unwrap()));
    let (_, change) = hosting.domain_add(&first.who, &first.domain).await.unwrap();
    assert_eq!(change, Changed { revision: 1, state: RevisionState::Pending }, "a higher revision in force was taken for this change");
    assert_eq!(engine.status(Reach::Organization(first.who.proof())).await.unwrap().active_revision, 2);
    // Asking again does not make it so: revision 2 is not one Mail had acknowledged for this organization.
    assert_eq!(numbers(hosting.revisions_confirm(&first.who).await.unwrap()), (Some(1), Some(1), None));
    // The organization's next change is acknowledged at its own generation, which Mail records, and which the engine
    // made from the one before: that proves the overtaken change too.
    assert_eq!(hosting.domain_verify(&first.who, &DnsProof::synthetic(&first.domain)).await, Ok(Changed { revision: 2, state: RevisionState::Active }));
    assert_eq!(numbers(hosting.revisions(&first.who).await.unwrap()), (Some(2), Some(1), None), "a change is confirmed only when Mail asks");
    assert_eq!(numbers(hosting.revisions_confirm(&first.who).await.unwrap()), (Some(2), None, Some(2)));
    let recorded = || async {
        sqlx::query_as::<_, (String, Option<i64>, Option<String>)>("SELECT state, engine_revision, encode(engine_hash, 'hex') FROM hosting_revision WHERE organization=$1 ORDER BY revision")
            .bind(&first.name).fetch_all(&db).await.unwrap()
    };
    assert_eq!(recorded().await, [("active".to_owned(), Some(1), Some(content(1))), ("active".to_owned(), Some(3), Some(content(3)))], "each keeps the generation acknowledged for it");

    // Overtaken again, with no later change of its own to prove it. The reconciler asks the engine for the change once
    // more, as the same operation: the engine answers that it applied it, with the generation it runs, and that is recorded.
    *engine.overtaken.lock().unwrap() = Some((Checked::synthetic(&second.name, Uuid::new_v4()), Domain::parse(&format!("other.{}", second.domain)).unwrap()));
    assert_eq!(hosting.domain_add(&first.who, &format!("more.{}", first.domain)).await.map(|added| added.1), Ok(Changed { revision: 3, state: RevisionState::Pending }));
    assert_eq!(numbers(hosting.revisions_confirm(&first.who).await.unwrap()), (Some(3), Some(3), Some(2)));
    assert_eq!(hosting.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 1, remaining: 0 }));
    assert_eq!(numbers(hosting.revisions(&first.who).await.unwrap()), (Some(3), None, Some(3)));
    assert_eq!(recorded().await[2], ("active".to_owned(), Some(5), Some(content(5))), "the generation the engine runs, and no new one for the repetition");
    // Nothing is left to do, and doing it again changes nothing.
    let settled = snapshot(&db, &first.name).await;
    assert_eq!(hosting.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 0, remaining: 0 }));
    assert_eq!(snapshot(&db, &first.name).await, settled);
}

#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn the_engine_is_asked_only_after_mail_committed_its_intent_hosting() {
    let (db, sealer) = (database().await, sealer());
    let engine = Lagging { witness: Some(db.clone()), ..Lagging::new() };
    let hosting = Hosting::new(&db, Some(&engine), &sealer);
    let first = organization(&db, "example.test").await;
    let (_, mailbox, issued) = hosted(&hosting, &first, "olivia").await;
    assert_eq!(hosting.credential_revoke(&first.who, mailbox.0, issued.credential.0).await, Ok(Revoked { confirmed: true, revision: 5 }));
    // Each time the engine was asked, another connection could already read the revision the change made and its
    // one unsettled intent; and, for the revocation, the credential recorded as revoked.
    assert_eq!(*engine.seen.lock().unwrap(), [(1, 0, 1), (2, 0, 1), (3, 0, 1), (4, 0, 1), (5, 1, 1)], "the engine was asked before Mail's own record was committed");
    assert_eq!(engine.asked.load(Ordering::SeqCst), 5);
    assert_eq!(intents(&db, &first.name).await.into_iter().map(|intent| (intent.0, intent.2)).collect::<Vec<_>>(), (1..=5).map(|revision| (revision, "acknowledged".to_owned())).collect::<Vec<_>>());
}

#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn a_crash_or_a_failed_commit_leaves_nothing_or_an_intent_that_is_replayed_hosting() {
    let (db, sealer, engine) = (database().await, sealer(), Lagging::new());
    let hosting = Hosting::new(&db, Some(&engine), &sealer);
    let first = organization(&db, "example.test").await;
    let (_, mailbox, issued) = hosted(&hosting, &first, "olivia").await;
    let secret = sealer.open(&issued.sealed, &first.name, first.member, mailbox.0).expect("the sealed credential");
    // What the engine itself does, asked directly: a disabled mailbox takes no sign-in.
    let engine_accepts = || async { engine.inner.credential_check(first.who.proof(), mailbox, &secret).await.unwrap().accepted };
    let asked = || engine.asked.load(Ordering::SeqCst);
    let disabled = || async { hosting.mailboxes(&first.who).await.unwrap()[0].disabled };
    let last = || async { intents(&db, &first.name).await.pop().unwrap() };
    let unavailable = Err(because(Refusal::Unavailable));
    assert!(engine_accepts().await);

    // 1. The commit of the intent fails. In the design before, the engine had been asked by then. Now it was not,
    // and nothing is written: Mail and the engine agree that nothing happened.
    let before = (snapshot(&db, &first.name).await, asked());
    hosting.breaking(Some(Step::IntentCommit));
    assert_eq!(hosting.mailbox_disable(&first.who, mailbox.0).await, unavailable);
    assert_eq!(hosting.domain_disable(&first.who, &first.domain).await, unavailable);
    assert_eq!(hosting.credential_revoke(&first.who, mailbox.0, issued.credential.0).await, Err(because(Refusal::Unavailable)));
    assert!(matches!(hosting.mailbox_create(&first.who, &format!("sam@{}", first.domain), member(&db, &first.name).await).await, Err(Refused::Because(Refusal::Unavailable))));
    hosting.breaking(None);
    assert_eq!((snapshot(&db, &first.name).await, asked()), before, "a failed commit left something, or the engine was asked");
    assert!(engine_accepts().await && hosting.credential_check(&first.who, mailbox.0, issued.credential.0, &issued.sealed).await.unwrap().accepted);

    // 2. The service dies between the commit of the intent and the question to the engine. Mail holds what it wants,
    // not in force, and the engine was not asked.
    hosting.breaking(Some(Step::AfterIntent));
    assert_eq!(hosting.mailbox_disable(&first.who, mailbox.0).await, unavailable);
    hosting.breaking(None);
    assert_eq!((asked(), engine_accepts().await, disabled().await), (before.1, true, true));
    assert_eq!(numbers(hosting.revisions(&first.who).await.unwrap()), (Some(5), None, Some(4)), "a target is not in force");
    assert_eq!(last().await, (5, "hosting.mailbox.disable".to_owned(), "pending".to_owned(), false, 0));
    // While the engine can not be reached the intent stays, and the organization's next change waits for it. (Until
    // piece 8c-20 the change asked here was the disabling of the domain. A withdrawal of access no longer waits for
    // another change of its organization: it is committed and owed at once, which
    // `recovery::every_withdrawal_of_access_is_owed_at_once_and_asked_before_the_older_change_of_its_organization`
    // shows. What waits is every other change.)
    engine.down.store(true, Ordering::SeqCst);
    assert_eq!(hosting.dkim_set(&first.who, &first.domain, Some("example-test-2026")).await, Err(because(Refusal::Deferred)));
    assert_eq!(hosting.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 1, remaining: 1 }));
    assert_eq!(numbers(hosting.revisions(&first.who).await.unwrap()), (Some(5), None, Some(4)));
    assert!(!hosting.domains(&first.who).await.unwrap()[0].disabled, "the change that waited wrote nothing");
    // Mail tried twice (the next change, the reconciler) and the engine could not be reached: no question was put to
    // it, and none is counted. The engine may still have the change for all Mail knows (`outstanding`).
    assert_eq!(last().await, (5, "hosting.mailbox.disable".to_owned(), "pending".to_owned(), true, 0));
    engine.down.store(false, Ordering::SeqCst);
    // The service starts again: the reconciler tells the engine, and Mail and the engine agree.
    let restarted = Hosting::new(&db, Some(&engine), &sealer);
    assert_eq!(restarted.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 1, remaining: 0 }));
    assert_eq!((asked(), engine_accepts().await, disabled().await), (before.1 + 1, false, true));
    assert_eq!(numbers(hosting.revisions(&first.who).await.unwrap()), (Some(5), None, Some(5)));
    assert_eq!(last().await, (5, "hosting.mailbox.disable".to_owned(), "acknowledged".to_owned(), false, 1), "one question was put to the engine");
    // The reconciler runs twice, and a third time: nothing more happens and the engine is not asked again.
    let settled = snapshot(&db, &first.name).await;
    for _ in 0..2 { assert_eq!(restarted.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 0, remaining: 0 })) }
    assert_eq!((snapshot(&db, &first.name).await, asked()), (settled, before.1 + 1));

    // 3. The service dies between the engine's answer and its record. The engine has the change; Mail does not know.
    hosting.breaking(Some(Step::AfterEngine));
    assert_eq!(hosting.mailbox_restore(&first.who, mailbox.0).await, unavailable);
    hosting.breaking(None);
    assert_eq!((asked(), engine_accepts().await, disabled().await), (before.1 + 2, true, false));
    assert_eq!(numbers(hosting.revisions(&first.who).await.unwrap()), (Some(6), None, Some(5)), "not in force until the engine's answer is recorded");
    assert_eq!(last().await, (6, "hosting.mailbox.restore".to_owned(), "pending".to_owned(), true, 1));
    // The replay asks again. The engine answers that the mailbox is not disabled: it has the change. Mail records
    // the generation in force for it, once.
    assert_eq!(restarted.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 1, remaining: 0 }));
    assert_eq!((asked(), engine_accepts().await, disabled().await), (before.1 + 3, true, false));
    assert_eq!(numbers(hosting.revisions(&first.who).await.unwrap()), (Some(6), None, Some(6)));
    assert_eq!(last().await, (6, "hosting.mailbox.restore".to_owned(), "acknowledged".to_owned(), false, 2));
    let settled = snapshot(&db, &first.name).await;
    assert_eq!(restarted.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 0, remaining: 0 }));
    assert_eq!((snapshot(&db, &first.name).await, asked()), (settled, before.1 + 3), "a duplicate replay did something");

    // 4. The commit of the engine's answer fails. The same: an intent that is replayed, here for a change the engine
    // takes twice, with a generation of its own each time.
    hosting.breaking(Some(Step::AcknowledgementCommit));
    assert_eq!(hosting.domain_disable(&first.who, &first.domain).await, unavailable);
    hosting.breaking(None);
    assert_eq!(numbers(hosting.revisions(&first.who).await.unwrap()), (Some(7), None, Some(6)));
    assert_eq!(restarted.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 1, remaining: 0 }));
    assert_eq!(numbers(hosting.revisions(&first.who).await.unwrap()), (Some(7), None, Some(7)));

    // 5. The engine does the change and its answer is lost on the way. Mail says pending, never active.
    engine.lose.store(true, Ordering::SeqCst);
    assert_eq!(hosting.mailbox_disable(&first.who, mailbox.0).await, Ok(Changed { revision: 8, state: RevisionState::Pending }));
    engine.lose.store(false, Ordering::SeqCst);
    assert!(!engine_accepts().await, "the engine did it");
    assert_eq!(numbers(hosting.revisions(&first.who).await.unwrap()), (Some(8), None, Some(7)));
    // 6. The engine is unavailable for the next change. That one is not even accepted while the one before waits...
    engine.down.store(true, Ordering::SeqCst);
    assert_eq!(hosting.mailbox_restore(&first.who, mailbox.0).await, Err(because(Refusal::Deferred)));
    engine.down.store(false, Ordering::SeqCst);
    // ...and with the engine back, the next change first replays the one that waited, without the reconciler.
    assert_eq!(hosting.mailbox_restore(&first.who, mailbox.0).await, Ok(Changed { revision: 9, state: RevisionState::Active }));
    assert_eq!(numbers(hosting.revisions(&first.who).await.unwrap()), (Some(9), None, Some(9)));
    // An engine that is unavailable when it is first asked: recorded, pending, and told by the reconciler.
    engine.down.store(true, Ordering::SeqCst);
    assert_eq!(hosting.mailbox_disable(&first.who, mailbox.0).await, Ok(Changed { revision: 10, state: RevisionState::Pending }));
    assert_eq!(last().await, (10, "hosting.mailbox.disable".to_owned(), "pending".to_owned(), true, 0));
    assert!(engine_accepts_while_down(&engine, first.who.proof(), mailbox, &secret).await, "the engine was not reached");
    engine.down.store(false, Ordering::SeqCst);
    assert_eq!(restarted.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 1, remaining: 0 }));

    // What Mail wants and what the engine has are the same at the end, and every intent is settled.
    assert_eq!((disabled().await, engine_accepts().await), (true, false));
    assert_eq!(numbers(hosting.revisions(&first.who).await.unwrap()), (Some(10), None, Some(10)));
    assert!(intents(&db, &first.name).await.iter().all(|intent| intent.2 == "acknowledged" && !intent.3), "{:?}", intents(&db, &first.name).await);
    let generation = generation(&engine.status(Reach::Organization(first.who.proof())).await.unwrap()).expect("a generation in force");
    let newest: (i64, Vec<u8>) = sqlx::query_as("SELECT engine_revision, engine_hash FROM hosting_revision WHERE organization=$1 AND revision=10").bind(&first.name).fetch_one(&db).await.unwrap();
    assert_eq!((number(newest.0), newest.1), (generation.0, generation.1.to_vec()), "the newest revision is the generation the engine runs");
    // Neither an intent nor an audit record holds a secret, a hash, a name, an address or the engine's name.
    let (hash,): (String,) = sqlx::query_as("SELECT hash FROM hosted_credential WHERE id=$1").bind(issued.credential.0).fetch_one(&db).await.unwrap();
    let kept: Vec<String> = sqlx::query_scalar("SELECT to_jsonb(t)::text FROM hosting_intent t WHERE organization=$1 UNION ALL SELECT to_jsonb(t)::text FROM mail_audit t WHERE organization=$1")
        .bind(&first.name).fetch_all(&db).await.unwrap();
    assert!(kept.len() >= 30);
    for row in &kept {
        for planted in [secret.expose(), hash.as_str(), hash.rsplit('$').next().unwrap(), "olivia", first.domain.as_str(), "@", "argon2", "test-double", hex(&issued.sealed).as_str()] {
            assert!(!row.contains(planted), "an intent or an audit record holds {planted}: {row}");
        }
    }
}
/// The inner double asked directly, past the switch that makes the engine unreachable.
async fn engine_accepts_while_down(engine: &Lagging, who: &Checked, mailbox: MailboxId, secret: &Credential) -> bool {
    engine.inner.credential_check(who, mailbox, secret).await.unwrap().accepted
}

#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn a_revocation_fails_closed_at_every_step_hosting() {
    let (db, sealer, engine) = (database().await, sealer(), Lagging::new());
    let hosting = Hosting::new(&db, Some(&engine), &sealer);
    let first = organization(&db, "example.test").await;
    let (_, mailbox, mut issued) = hosted(&hosting, &first, "olivia").await;
    let unavailable = Err(because(Refusal::Unavailable));
    // Where it goes wrong, what the caller is told, and whether the engine had withdrawn the credential by then.
    for (case, step, down, lose, told, withdrawn) in [
        ("the service dies after the intent is committed", Some(Step::AfterIntent), false, false, None, false),
        ("the engine can not be reached", None, true, false, Some(false), false),
        ("the service dies after the engine withdrew it", Some(Step::AfterEngine), false, false, None, true),
        ("the commit of the confirmation fails", Some(Step::AcknowledgementCommit), false, false, None, true),
        ("the engine withdrew it and its answer is lost", None, false, true, Some(false), true),
    ] {
        let secret = sealer.open(&issued.sealed, &first.name, first.member, mailbox.0).expect("the sealed credential");
        let engine_accepts = || async { engine.inner.credential_check(first.who.proof(), mailbox, &secret).await.unwrap().accepted };
        let mail_accepts = || async { hosting.credential_check(&first.who, mailbox.0, issued.credential.0, &issued.sealed).await.map(|answer| answer.accepted) };
        assert_eq!((engine_accepts().await, mail_accepts().await), (true, Ok(true)), "{case}");
        let before = hosting.revisions(&first.who).await.unwrap();

        hosting.breaking(step);
        engine.down.store(down, Ordering::SeqCst);
        engine.lose.store(lose, Ordering::SeqCst);
        let answer = hosting.credential_revoke(&first.who, mailbox.0, issued.credential.0).await;
        match told { None => assert_eq!(answer, unavailable, "{case}"), Some(confirmed) => assert_eq!(answer.map(|revoked| revoked.confirmed), Ok(confirmed), "{case}") }
        // From the commit of the intent on, Mail refuses the credential, with the engine still unreachable or the
        // layer still broken, and without asking the engine. Nothing counts as revoked until the engine confirms.
        assert_eq!(mail_accepts().await, Ok(false), "{case}: Mail took a credential whose revocation is committed");
        hosting.breaking(None);
        assert_eq!(engine_accepts().await, !withdrawn, "{case}");
        assert_eq!(hosting.credentials(&first.who, mailbox.0).await.unwrap().pop(), Some(HostedCredential { id: issued.credential, revoked: Some(false) }), "{case}");
        let now = hosting.revisions(&first.who).await.unwrap();
        assert_eq!((now.active.clone(), now.target.as_ref().map(|target| target.revision)), (before.active.clone(), before.target.as_ref().map(|target| target.revision + 1)), "{case}");
        // While the engine can not confirm, the mailbox can not be removed, and Mail goes on refusing.
        engine.lose.store(false, Ordering::SeqCst);
        engine.down.store(true, Ordering::SeqCst);
        assert_eq!(hosting.mailbox_remove(&first.who, mailbox.0).await, Err(because(Refusal::Conflict)), "{case}: removed with an unconfirmed revocation");
        assert_eq!(mail_accepts().await, Ok(false), "{case}");
        engine.down.store(false, Ordering::SeqCst);

        // The reconciler asks the engine again. It confirms, or it answers that it has no such credential after a
        // question whose answer Mail never recorded: both mean it is withdrawn.
        assert_eq!(hosting.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 1, remaining: 0 }), "{case}");
        assert_eq!((engine_accepts().await, mail_accepts().await), (false, Ok(false)), "{case}");
        assert_eq!(hosting.credentials(&first.who, mailbox.0).await.unwrap().pop(), Some(HostedCredential { id: issued.credential, revoked: Some(true) }), "{case}");
        let now = hosting.revisions(&first.who).await.unwrap();
        assert_eq!(now.active, now.target, "{case}");
        let settled = snapshot(&db, &first.name).await;
        assert_eq!(hosting.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 0, remaining: 0 }), "{case}");
        assert_eq!(snapshot(&db, &first.name).await, settled, "{case}: a duplicate replay did something");
        assert_eq!(hosting.credential_revoke(&first.who, mailbox.0, issued.credential.0).await, Err(because(Refusal::Conflict)), "{case}");
        issued = hosting.credential_issue(&first.who, mailbox.0).await.expect("the next credential");
    }

    // An engine that never held the credential says so when it is first asked. That is not a confirmation, however
    // often it is repeated: nothing suggests that it withdrew anything.
    let (empty, secret) = (Double::new(), sealer.open(&issued.sealed, &first.name, first.member, mailbox.0).expect("the sealed credential"));
    let estranged = Hosting::new(&db, Some(&empty), &sealer);
    assert_eq!(estranged.credential_revoke(&first.who, mailbox.0, issued.credential.0).await.map(|revoked| revoked.confirmed), Ok(false));
    assert_eq!(estranged.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 1, remaining: 1 }));
    assert_eq!(estranged.credential_revoke(&first.who, mailbox.0, issued.credential.0).await.map(|revoked| revoked.confirmed), Ok(false));
    assert!(engine.inner.credential_check(first.who.proof(), mailbox, &secret).await.unwrap().accepted, "the real engine still has it");
    assert_eq!(hosting.credential_check(&first.who, mailbox.0, issued.credential.0, &issued.sealed).await.map(|answer| answer.accepted), Ok(false), "and Mail refuses it all the same");
    assert_eq!(hosting.credential_revoke(&first.who, mailbox.0, issued.credential.0).await.map(|revoked| revoked.confirmed), Ok(true));
    assert!(!engine.inner.credential_check(first.who.proof(), mailbox, &secret).await.unwrap().accepted);
    assert_eq!(intents(&db, &first.name).await.iter().filter(|intent| intent.2 != "acknowledged").count(), 0);
}

#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn a_credential_the_engine_did_not_take_is_withdrawn_and_never_replayed_hosting() {
    let (db, sealer, engine) = (database().await, sealer(), Lagging::new());
    let hosting = Hosting::new(&db, Some(&engine), &sealer);
    let first = organization(&db, "example.test").await;
    let (domain, _) = hosting.domain_add(&first.who, &first.domain).await.unwrap();
    hosting.domain_verify(&first.who, &DnsProof::synthetic(&first.domain)).await.unwrap();
    let (mailbox, _) = hosting.mailbox_create(&first.who, &format!("olivia@{}", first.domain), first.member).await.unwrap();
    let _ = domain;
    let credentials = || async { hosting.credentials(&first.who, mailbox.0).await.unwrap().into_iter().map(|credential| credential.revoked).collect::<Vec<_>>() };
    let held = || async { sqlx::query_scalar::<_, i64>("SELECT count(*) FROM hosted_credential WHERE organization=$1").bind(&first.name).fetch_one(&db).await.unwrap() };

    // The engine can not be reached when the credential is made. The caller gets no secret; the credential is
    // recorded as revoked at once, and confirmed when the engine answers that it has no such credential.
    engine.down.store(true, Ordering::SeqCst);
    assert!(matches!(hosting.credential_issue(&first.who, mailbox.0).await, Err(Refused::Because(Refusal::Unavailable))));
    engine.down.store(false, Ordering::SeqCst);
    assert_eq!(credentials().await, [Some(false)]);
    assert_eq!(hosting.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 1, remaining: 0 }));
    assert_eq!(credentials().await, [Some(true)]);

    // The engine took the credential and its answer was lost. Nobody holds the secret, so the credential is withdrawn
    // at the engine too rather than offered again.
    engine.lose.store(true, Ordering::SeqCst);
    assert!(matches!(hosting.credential_issue(&first.who, mailbox.0).await, Err(Refused::Because(Refusal::Unavailable))));
    engine.lose.store(false, Ordering::SeqCst);
    assert_eq!(credentials().await, [Some(true), Some(false)]);
    assert_eq!(hosting.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 1, remaining: 0 }));
    assert_eq!(credentials().await, [Some(true), Some(true)]);

    // The service dies after the commit, before the engine is asked. The replay has no secret to give: it withdraws.
    hosting.breaking(Some(Step::AfterIntent));
    assert!(matches!(hosting.credential_issue(&first.who, mailbox.0).await, Err(Refused::Because(Refusal::Unavailable))));
    hosting.breaking(None);
    assert_eq!(credentials().await, [Some(true), Some(true), None], "committed, and not yet known to be unusable");
    let asked = engine.asked.load(Ordering::SeqCst);
    assert_eq!(hosting.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 1, remaining: 0 }));
    assert_eq!(credentials().await, [Some(true), Some(true), Some(true)]);
    assert_eq!(engine.asked.load(Ordering::SeqCst), asked + 1, "the engine was asked to withdraw it, and never to take it");

    // No secret was ever written: the intents and the audit records hold identifiers, and the table the salted hash.
    let rows = rows(&db, &first.name, false).await;
    assert!(rows.iter().all(|row| !row.contains("sealed") && !row.contains("secret")), "{rows:?}");
    // The revisions of the three attempts were never in force and are not the organization's; the withdrawals are.
    let states: Vec<(String, String)> = sqlx::query_as("SELECT operation, state FROM hosting_revision WHERE organization=$1 AND revision>3 ORDER BY revision").bind(&first.name).fetch_all(&db).await.unwrap();
    assert_eq!(states, [("hosting.credential.issue", "refused"), ("hosting.credential.revoke", "active")].repeat(3).into_iter().map(|(operation, state)| (operation.to_owned(), state.to_owned())).collect::<Vec<_>>());
    // And then a credential that the engine takes is an ordinary one.
    let issued = hosting.credential_issue(&first.who, mailbox.0).await.expect("a credential");
    assert_eq!(issued.change.state, RevisionState::Active);
    assert!(hosting.credential_check(&first.who, mailbox.0, issued.credential.0, &issued.sealed).await.unwrap().accepted);
    assert_eq!(held().await, 4);
    let revisions = hosting.revisions(&first.who).await.unwrap();
    assert_eq!(revisions.active, revisions.target);
}

/// The state of each revision of an organization, with the engine's number recorded for it.
async fn recorded(db: &PgPool, organization: &str) -> Vec<(i64, String, Option<i64>)> {
    sqlx::query_as("SELECT revision, state, engine_revision FROM hosting_revision WHERE organization=$1 ORDER BY revision").bind(organization).fetch_all(db).await.expect("revisions")
}

#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn an_engines_conflict_is_a_refusal_and_never_an_acknowledgement_hosting() {
    let (db, sealer, engine) = (database().await, sealer(), Lagging::new());
    let hosting = Hosting::new(&db, Some(&engine), &sealer);
    let (first, second) = (organization(&db, "example.test").await, organization(&db, "second.test").await);
    let last = || async { (intents(&db, &first.name).await.pop().unwrap(), recorded(&db, &first.name).await.pop().unwrap(), audits(&db, &first.name).await.pop().unwrap().3) };
    let refused = |revision: i64, operation: &str| ((revision, operation.to_owned(), "refused".to_owned(), false, 1), (revision, "refused".to_owned(), None), "refused".to_owned());

    // The engine holds the name for another organization; Mail's tables do not. The first question is answered with a
    // conflict. That is a refusal: the name is not this organization's, at the engine or in Mail.
    let name = Domain::parse(&first.domain).unwrap();
    engine.inner.domain_add(second.who.proof(), &name).await.expect("the other organization's domain at the engine");
    assert_eq!(hosting.domain_add(&first.who, &first.domain).await.map(|_| ()), Err(because(Refusal::Conflict)), "another organization's domain was taken as this change");
    assert!(hosting.domains(&first.who).await.unwrap().is_empty());
    assert_eq!(last().await, refused(1, "hosting.domain.add"));
    assert_eq!(numbers(hosting.revisions(&first.who).await.unwrap()), (None, None, None));
    // Nothing is left to replay, and the reconciler does not turn the refusal into anything else.
    let settled = snapshot(&db, &first.name).await;
    assert_eq!(hosting.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 0, remaining: 0 }));
    assert_eq!(snapshot(&db, &first.name).await, settled);
    assert_eq!(engine.inner.domain_verify(first.who.proof(), &name).await.err(), Some(Refusal::NotFound), "the engine holds it for the first organization");
    engine.inner.domain_remove(second.who.proof(), &name).await.expect("the name is free again");
    assert_eq!(hosting.domain_add(&first.who, &first.domain).await.map(|added| added.1), Ok(Changed { revision: 2, state: RevisionState::Active }));
    assert_eq!(hosting.domain_verify(&first.who, &DnsProof::synthetic(&first.domain)).await, Ok(Changed { revision: 3, state: RevisionState::Active }));

    // The engine holds the address under another identifier: a mailbox that is not the one Mail creates.
    let address = format!("olivia@{}", first.domain);
    let stale = MailboxId(Uuid::new_v4());
    engine.inner.mailbox_create(first.who.proof(), &Mailbox { id: stale, address: Address::parse(&address).unwrap(), account: first.member }).await.expect("a stale mailbox at the engine");
    assert_eq!(hosting.mailbox_create(&first.who, &address, first.member).await.map(|_| ()), Err(because(Refusal::Conflict)), "a mailbox of another identity was taken as this change");
    assert!(hosting.mailboxes(&first.who).await.unwrap().is_empty());
    assert_eq!(last().await, refused(4, "hosting.mailbox.create"));
    engine.inner.mailbox_remove(first.who.proof(), stale).await.expect("the stale mailbox removed");
    let (mailbox, created) = hosting.mailbox_create(&first.who, &address, first.member).await.expect("the mailbox");
    assert_eq!(created, Changed { revision: 5, state: RevisionState::Active });

    // The engine is in the state asked for, and not by this change: it was never asked for it.
    engine.inner.mailbox_disable(first.who.proof(), mailbox).await.expect("disabled at the engine only");
    assert_eq!(hosting.mailbox_disable(&first.who, mailbox.0).await, Err(because(Refusal::Conflict)), "a state the engine was in already was taken as this change");
    assert!(!hosting.mailboxes(&first.who).await.unwrap()[0].disabled, "Mail took the change back");
    assert_eq!(last().await, refused(6, "hosting.mailbox.disable"));
    engine.inner.mailbox_restore(first.who.proof(), mailbox).await.expect("restored at the engine");
    assert_eq!(hosting.mailbox_disable(&first.who, mailbox.0).await, Ok(Changed { revision: 7, state: RevisionState::Active }));

    // The engine does not hold what Mail removes.
    engine.inner.mailbox_remove(first.who.proof(), mailbox).await.expect("removed at the engine only");
    assert_eq!(hosting.mailbox_remove(&first.who, mailbox.0).await, Err(because(Refusal::NotFound)), "a mailbox the engine never removed for Mail was taken as removed");
    assert_eq!(hosting.mailboxes(&first.who).await.unwrap().len(), 1);
    assert_eq!(last().await, refused(8, "hosting.mailbox.remove"));

    // Of eight changes four were refused, each on the first question, and none of those was ever acknowledged or in force.
    assert_eq!(recorded(&db, &first.name).await.into_iter().map(|revision| revision.1).collect::<Vec<_>>(), ["refused", "active", "active", "refused", "active", "refused", "active", "refused"]);
    assert_eq!(intents(&db, &first.name).await.into_iter().map(|intent| (intent.2, intent.4)).collect::<Vec<_>>(),
        ["refused", "acknowledged", "acknowledged", "refused", "acknowledged", "refused", "acknowledged", "refused"].map(|state| (state.to_owned(), 1)));
    assert_eq!(numbers(hosting.revisions(&first.who).await.unwrap()), (Some(7), None, Some(7)));
}

#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn a_replay_after_a_lost_answer_is_acknowledged_and_asked_for_once_hosting() {
    let (db, sealer, engine) = (database().await, sealer(), Lagging::new());
    let hosting = Hosting::new(&db, Some(&engine), &sealer);
    let first = organization(&db, "example.test").await;
    let (_, mailbox, _) = hosted(&hosting, &first, "olivia").await;
    // The engine does each change and its answer is lost. Asked again for the same operation, it answers that it
    // has done it, with the revision it runs. That, and nothing else, is recorded as the change.
    for (revision, restore) in [(5, false), (6, true), (7, false)] {
        engine.lose.store(true, Ordering::SeqCst);
        let answer = if restore { hosting.mailbox_restore(&first.who, mailbox.0).await } else { hosting.mailbox_disable(&first.who, mailbox.0).await };
        assert_eq!(answer, Ok(Changed { revision, state: RevisionState::Pending }));
        engine.lose.store(false, Ordering::SeqCst);
        let engine_revision = engine.inner.status(Reach::Organization(first.who.proof())).await.unwrap().active_revision;
        assert_eq!(recorded(&db, &first.name).await.pop(), Some((number_signed(revision), "target".to_owned(), None)));
        assert_eq!(hosting.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 1, remaining: 0 }));
        assert_eq!(recorded(&db, &first.name).await.pop(), Some((number_signed(revision), "active".to_owned(), Some(number_signed(engine_revision)))), "the engine made no second revision for the replay");
        // One question is counted: the one that was answered. Mail can not tell an answer that was lost on the way
        // from an engine it did not reach, and counts neither (`outstanding` covers both).
        assert_eq!(intents(&db, &first.name).await.pop().map(|intent| (intent.2, intent.4)), Some(("acknowledged".to_owned(), 1)));
        assert_eq!(engine.inner.status(Reach::Organization(first.who.proof())).await.unwrap().active_revision, engine_revision);
    }
    assert_eq!(numbers(hosting.revisions(&first.who).await.unwrap()), (Some(7), None, Some(7)));
    assert!(hosting.mailboxes(&first.who).await.unwrap()[0].disabled);
}
fn number_signed(value: u64) -> i64 { i64::try_from(value).unwrap() }

#[test]
fn the_reconciler_reports_what_is_left_and_what_an_engine_refused_in_fixed_words() {
    assert_eq!(report(&Ok(Reconciled { organizations: 3, remaining: 0 })), None);
    assert_eq!(report(&Err(NO_ENGINE)), None, "no engine is the default, and nothing to report");
    assert_eq!(report(&Ok(Reconciled { organizations: 3, remaining: 2 })).as_deref(),
        Some("mail hosting reconciler: 2 changes are not settled with the engine; each is asked for again with its organization's next change"));
    assert_eq!(report(&Err(because(Refusal::Unavailable))).as_deref(), Some("mail hosting reconciler: stopped before it was done (Mail hosting is temporarily unavailable.)"));
    // Every refusal an engine can give, as a change it denies: one line, of fixed words.
    for refusal in [Refusal::Unsupported, Refusal::Invalid, Refusal::NotFound, Refusal::Conflict, Refusal::Disabled, Refusal::UnknownRecipient, Refusal::SenderNotOwned, Refusal::Deferred, Refusal::Unavailable] {
        let line = report(&Err(Refused::Denied(refusal))).expect("a line");
        assert_eq!(line, format!("mail hosting reconciler: the engine refused a change it had acknowledged ({}); the revision of that change stays pending", refusal.message()));
        assert!(!line.contains('@') && !line.contains('\n') && !line.contains("org-") && !line.chars().any(|c| c.is_ascii_digit()), "{line}");
    }
}

// The bound of what the ledger keeps beyond its bound. Changes that take access away are never refused for room;
// an administrator can make any number of them. Each is settled in Mail's tables with the engine's answer, and an
// engine that reads those tables forgets it when the next one is recorded.
#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn changes_that_take_access_away_do_not_grow_a_full_ledger_hosting() {
    let (db, sealer) = (database().await, sealer());
    let engine = Lagging { inner: Double::keeping(4), tables: Some(db.clone()), ..Lagging::new() };
    let hosting = Hosting::new(&db, Some(&engine), &sealer);
    let own = organization(&db, "example.test").await;
    let (_, olivia, first) = hosted(&hosting, &own, "olivia").await;
    let (sam, _) = hosting.mailbox_create(&own.who, &format!("sam@{}", own.domain), member(&db, &own.name).await).await.expect("a second mailbox");
    let second = hosting.credential_issue(&own.who, sam.0).await.expect("a second credential");
    // Four operations of four other organizations whose answers are lost: the ledger is full of unsettled ones.
    let mut lost = Vec::new();
    engine.lose.store(true, Ordering::SeqCst);
    for _ in 0..4 {
        let other = organization(&db, "second.test").await;
        assert_eq!(hosting.domain_add(&other.who, &other.domain).await.map(|(_, change)| change.state), Ok(RevisionState::Pending));
        lost.push(operations(&db, &other.name).await[0]);
    }
    engine.lose.store(false, Ordering::SeqCst);
    assert_eq!((engine.inner.kept(), engine.inner.unresolved()), (lost.clone(), lost.clone()));
    // A change that adds something finds no room.
    let late = organization(&db, "second.test").await;
    assert_eq!(hosting.domain_add(&late.who, &late.domain).await.map(|(_, change)| change.state), Ok(RevisionState::Pending));
    assert_eq!(engine.inner.kept(), lost, "a deferred change was recorded");
    // Four changes that take access away, none refused or delayed, and the ledger is one over its bound each time:
    // the one before was settled by Mail with the engine's answer.
    assert_eq!(hosting.credential_revoke(&own.who, olivia.0, first.credential.0).await.map(|revoked| revoked.confirmed), Ok(true));
    assert_eq!((engine.inner.over(), &engine.inner.kept()[..4]), (1, &lost[..]));
    assert_eq!(hosting.credential_revoke(&own.who, sam.0, second.credential.0).await.map(|revoked| revoked.confirmed), Ok(true));
    assert_eq!((engine.inner.over(), &engine.inner.kept()[..4]), (1, &lost[..]));
    for mailbox in [olivia, sam] {
        assert_eq!(hosting.mailbox_disable(&own.who, mailbox.0).await.map(|change| change.state), Ok(RevisionState::Active));
        assert_eq!((engine.inner.over(), &engine.inner.kept()[..4]), (1, &lost[..]));
    }
    let taken = operations(&db, &own.name).await;
    assert_eq!(engine.inner.kept(), [lost.clone(), vec![taken[taken.len() - 1]]].concat(), "only the last change that took access away is still kept");
    // And that one goes when the engine next reads the tables. The four unsettled operations never went.
    engine.relieve().await;
    assert_eq!((engine.inner.over(), engine.inner.kept(), engine.inner.unresolved()), (0, lost.clone(), lost));
    assert_eq!(hosting.mailboxes(&own.who).await.unwrap().iter().filter(|mailbox| mailbox.disabled).count(), 2);
}

/// The identifiers of the organization's intents, in the order of their revisions: what an engine's ledger keeps.
async fn operations(db: &PgPool, organization: &str) -> Vec<Uuid> {
    sqlx::query_scalar("SELECT id FROM hosting_intent WHERE organization=$1 ORDER BY revision").bind(organization).fetch_all(db).await.expect("intents")
}
async fn settled_for_good(db: &PgPool, operations: &[Uuid]) -> Vec<Uuid> {
    let resolved = resolved(db, operations).await.expect("the resolved operations");
    operations.iter().filter(|id| resolved.contains(id)).copied().collect()
}

// The review of pull request 50: a ledger that is full never forgets an operation Mail may still ask for. The engine
// keeps four operations here. Which of them are resolved is read from Mail's tables, as Engine A's adapter reads it.
#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn an_engine_without_room_defers_a_change_and_forgets_no_operation_that_is_not_settled_hosting() {
    let (db, sealer) = (database().await, sealer());
    let engine = Lagging { inner: Double::keeping(4), ..Lagging::new() };
    let hosting = Hosting::new(&db, Some(&engine), &sealer);
    let first = organization(&db, "example.test").await;
    let (_, mailbox, _) = hosted(&hosting, &first, "olivia").await;
    let engine_revision = || async { engine.inner.status(Reach::Organization(first.who.proof())).await.unwrap().active_revision };
    let four = operations(&db, &first.name).await;
    assert_eq!((four.len(), engine.inner.unresolved()), (4, four.clone()), "the engine keeps the four operations, and nobody told it that they are settled");
    assert_eq!(settled_for_good(&db, &[Uuid::new_v4()]).await, Vec::<Uuid>::new(), "an identifier Mail's tables do not hold is not resolved");

    // No room. A change that adds something (a blocked sender of the organization) is committed in Mail, the engine
    // defers it and changes nothing, and the intent stays. Asked again by the reconciler, the same.
    let before = engine_revision().await;
    let list = vec!["pest@blocked.test".to_owned()];
    assert_eq!(hosting.blocked_organization_set(&first.who, &list).await, Ok(Changed { revision: 5, state: RevisionState::Pending }));
    assert_eq!(hosting.blocked_organization(&first.who).await, Ok(list.clone()));
    assert_eq!(audits(&db, &first.name).await.pop().map(|record| record.3), Some("deferred".to_owned()));
    assert_eq!(hosting.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 1, remaining: 1 }));
    assert_eq!(intents(&db, &first.name).await.pop().map(|intent| (intent.2, intent.4)), Some(("pending".to_owned(), 2)));
    assert_eq!((engine_revision().await, engine.inner.unresolved()), (before, four.clone()), "the engine changed something, or forgot an operation");
    let blocked = operations(&db, &first.name).await[4];
    assert_eq!(settled_for_good(&db, &[four.clone(), vec![blocked]].concat()).await, four, "the four are settled and in force; the new change is not");

    // The engine learns that Mail will not ask for the four again. The change is taken, in the place of the oldest.
    engine.inner.resolve(&four);
    assert_eq!(hosting.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 1, remaining: 0 }));
    assert_eq!(recorded(&db, &first.name).await.pop(), Some((5, "active".to_owned(), Some(number_signed(before + 1)))));
    assert_eq!((engine.inner.unresolved(), engine.inner.kept()), (vec![blocked], [&four[1..], &[blocked]].concat()));

    // A lost answer: the engine disabled the mailbox and Mail does not know. That operation is not resolved by
    // Mail's tables, however many others are.
    engine.lose.store(true, Ordering::SeqCst);
    assert_eq!(hosting.mailbox_disable(&first.who, mailbox.0).await, Ok(Changed { revision: 6, state: RevisionState::Pending }));
    engine.lose.store(false, Ordering::SeqCst);
    let restore = operations(&db, &first.name).await[5];
    assert_eq!(engine.inner.unresolved(), [blocked, restore]);
    assert_eq!(settled_for_good(&db, &engine.inner.unresolved()).await, [blocked]);

    // A restart of an adapter that rebuilds its ledger from Mail's tables (Engine A): the unsettled operation is
    // seeded and answered as applied, it is the only one of this organization, and a ledger it fills admits no other.
    let all = held(&db, true, crate::engine::PRIMARY).await.expect("what Mail holds");
    let resumed: Vec<Uuid> = all.organizations.iter().filter(|held| held.organization == first.name).flat_map(|held| &held.resumed).map(|resumed| resumed.intended.id).collect();
    assert_eq!(resumed, [restore]);
    let mut ledger = crate::engine::Ledger::keeping(1);
    for held in all.organizations.iter().filter(|held| held.organization == first.name) { for resumed in &held.resumed { ledger.seed(&held.organization, resumed.intended, resumed.users.clone()) } }
    let row: IntentRow = sqlx::query_as(&format!("SELECT {INTENT} FROM hosting_intent WHERE organization=$1 AND id=$2")).bind(&first.name).bind(restore).fetch_one(&db).await.expect("the intent");
    let replayed = Checked::replayed(&intent_of(row).expect("an intent"));
    assert_eq!((ledger.admit(&replayed), ledger.seen(&replayed)), (Ok(()), Ok(Some(&vec![format!("olivia@{}", first.domain)]))), "with the user whose sessions it ends");
    assert_eq!(ledger.admit(&Checked::operating(&first.name, first.who.actor(), Intended { id: Uuid::new_v4(), content: [1; 32] })), Err(Refusal::Deferred));
    assert_eq!(settled_for_good(&db, &ledger.unresolved()).await, Vec::<Uuid>::new());

    // The replay: acknowledged, on the one question whose answer Mail got, and no second revision of the engine. Only now is it resolved.
    let before = engine_revision().await;
    assert_eq!(hosting.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 1, remaining: 0 }));
    assert_eq!(intents(&db, &first.name).await.pop().map(|intent| (intent.2, intent.4)), Some(("acknowledged".to_owned(), 1)));
    assert_eq!(recorded(&db, &first.name).await.pop(), Some((6, "active".to_owned(), Some(number_signed(before)))));
    assert_eq!(engine_revision().await, before);
    assert_eq!(settled_for_good(&db, &[blocked, restore]).await, [blocked, restore]);
    assert!(hosting.mailboxes(&first.who).await.unwrap()[0].disabled);
}

/// Up to an operation the engine forgot and Mail asks for again: a mailbox of a new organization is disabled, in
/// force and resolved; an operation of a second organization lost its answer and stays unresolved; three changes of a
/// third pass through an engine that keeps four, and the disable is forgotten. Then the engine reports the
/// generation it ran three changes in, and Mail records the later revisions as pending again.
async fn forgotten(db: &PgPool, hosting: &Hosting<'_>, engine: &Lagging) -> (Organization, Uuid, Uuid) {
    let (first, second, third) = (organization(db, "example.test").await, organization(db, "second.test").await, organization(db, "example.test").await);
    let (_, mailbox, _) = hosted(hosting, &first, "olivia").await;
    assert_eq!(hosting.mailbox_disable(&first.who, mailbox.0).await, Ok(Changed { revision: 5, state: RevisionState::Active }));
    let own = operations(db, &first.name).await;
    assert_eq!(settled_for_good(db, &own).await, own);
    engine.inner.resolve(&own);
    engine.lose.store(true, Ordering::SeqCst);
    assert_eq!(hosting.domain_add(&second.who, &second.domain).await.map(|(_, change)| change), Ok(Changed { revision: 1, state: RevisionState::Pending }));
    engine.lose.store(false, Ordering::SeqCst);
    let lost = operations(db, &second.name).await[0];
    for part in ["a", "b", "c"] {
        assert_eq!(hosting.domain_add(&third.who, &format!("{part}.{}", third.domain)).await.map(|(_, change)| change.state), Ok(RevisionState::Active));
        engine.inner.resolve(&settled_for_good(db, &operations(db, &third.name).await).await);
    }
    assert_eq!((engine.inner.kept(), engine.inner.unresolved()), ([vec![lost], operations(db, &third.name).await].concat(), vec![lost]), "the disable was not forgotten, or the lost operation was");
    engine.say(Some((3, content(3))));
    assert_eq!(numbers(hosting.revisions_confirm(&first.who).await.unwrap()), (Some(5), Some(5), Some(3)));
    // The credential's operation is resolved though its revision is pending again: Mail never asks for a credential again.
    assert_eq!(settled_for_good(db, &own).await, own[..4], "an operation whose revision is pending again is not resolved");
    (first, own[4], lost)
}

// The defect the review of pull request 50 left open. The engine went behind a revision that was in force; Mail asks
// again for the change that took access away; the engine had forgotten it, rightly, because it was resolved.
#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn a_change_the_engine_forgot_is_taken_again_on_the_word_of_mails_tables_only_and_a_refusal_is_reported_hosting() {
    let (db, sealer) = (database().await, sealer());
    // An engine that knows only its ledger answers the forgotten disable with a conflict: the mailbox is disabled
    // already. The reconciler reports that, as often as it runs, and the revision is never in force again.
    let engine = Lagging { inner: Double::keeping(4), ..Lagging::new() };
    let hosting = Hosting::new(&db, Some(&engine), &sealer);
    let (first, _, lost) = forgotten(&db, &hosting, &engine).await;
    for back in [false, true] {
        if back { engine.say(None) }
        let reconciled = hosting.reconcile_of(&first.name).await;
        assert_eq!(reconciled, Err(Refused::Denied(Refusal::Conflict)), "the engine is back: {back}");
        // What the running service writes of it: the fixed words of the refusal, and nothing of the organization.
        assert_eq!(report(&reconciled).as_deref(), Some("mail hosting reconciler: the engine refused a change it had acknowledged (This request conflicts with the current state.); the revision of that change stays pending"));
        assert_eq!(recorded(&db, &first.name).await.pop().map(|revision| (revision.0, revision.1)), Some((5, "pending".to_owned())));
    }
    assert_eq!(engine.inner.unresolved(), [lost]);
    assert_eq!(numbers(hosting.revisions(&first.who).await.unwrap()), (Some(5), Some(5), Some(3)));

    // An engine that reads Mail's tables, as Engine A's adapter does.
    let engine = Lagging { inner: Double::keeping(4), tables: Some(db.clone()), ..Lagging::new() };
    let hosting = Hosting::new(&db, Some(&engine), &sealer);
    let (first, disable, lost) = forgotten(&db, &hosting, &engine).await;
    let mailbox = hosting.mailboxes(&first.who).await.unwrap()[0].id;
    // The tables decide, not the caller: the identifier with other content, or under another organization's name,
    // is a new operation, and is refused as one.
    let actor = first.who.actor();
    assert_eq!(engine.mailbox_disable(&Checked::operating(&first.name, actor, Intended { id: disable, content: [9; 32] }), mailbox).await.err(), Some(Refusal::Conflict));
    assert_eq!(engine.mailbox_disable(&Checked::operating("org-hosting-elsewhere", actor, Intended { id: disable, content: [9; 32] }), mailbox).await.err(), Some(Refusal::NotFound));
    assert!(!engine.inner.kept().contains(&disable));
    // Asked by the reconciler while the engine is behind: the engine takes the operation again and answers with the
    // generation it runs, which is not the one it reports. Recorded, and not in force.
    let runs = number_signed(engine.inner.status(Reach::Organization(first.who.proof())).await.unwrap().active_revision);
    assert_eq!(hosting.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 1, remaining: 0 }));
    assert_eq!(recorded(&db, &first.name).await.pop(), Some((5, "pending".to_owned(), Some(runs))));
    assert_eq!(engine.inner.unresolved(), [lost, disable], "kept again, unresolved, and the lost operation with it");
    // The engine is back. The disable is in force again by the engine's answer to that operation, and the change
    // before it by the generation Mail now holds for the disable.
    engine.say(None);
    assert_eq!(hosting.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 1, remaining: 0 }));
    assert_eq!(recorded(&db, &first.name).await.into_iter().map(|revision| revision.1).collect::<Vec<_>>(), ["active"; 5]);
    assert_eq!(numbers(hosting.revisions(&first.who).await.unwrap()), (Some(5), None, Some(5)));
    assert_eq!(engine.inner.status(Reach::Organization(first.who.proof())).await.unwrap().active_revision, u64::try_from(runs).unwrap(), "the engine made a revision for the repetition");
    assert_eq!(audits(&db, &first.name).await.pop().map(|record| (record.1, record.3)), Some(("hosting.mailbox.disable".to_owned(), "active".to_owned())));
    assert_eq!(engine.inner.unresolved(), [lost, disable]);
    assert_eq!(hosting.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 0, remaining: 0 }));
}

#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn access_is_taken_away_only_when_the_engine_says_that_sessions_ended_hosting() {
    let (db, sealer, engine) = (database().await, sealer(), Lagging::new());
    let hosting = Hosting::new(&db, Some(&engine), &sealer);
    let first = organization(&db, "example.test").await;
    let (_, mailbox, issued) = hosted(&hosting, &first, "olivia").await;
    let active = || async { hosting.revisions(&first.who).await.unwrap().active.map(|revision| revision.revision) };
    let state = || async { (intents(&db, &first.name).await.pop().unwrap().2, recorded(&db, &first.name).await.pop().unwrap().1) };
    let generation = || async { generation(&engine.status(Reach::Organization(first.who.proof())).await.unwrap()).expect("a generation in force").0 };
    let pending = || ("pending".to_owned(), "target".to_owned());

    // 1. The engine has the configuration without the mailbox's access in force, and a session of the user is open.
    engine.sessions.store(1, Ordering::SeqCst);
    assert_eq!(hosting.mailbox_disable(&first.who, mailbox.0).await, Ok(Changed { revision: 5, state: RevisionState::Pending }));
    let disabled = generation().await;
    assert!(!engine.inner.credential_check(first.who.proof(), mailbox, &sealer.open(&issued.sealed, &first.name, first.member, mailbox.0).unwrap()).await.unwrap().accepted, "the configuration is in force");
    // The generation in force is the one of the change. That proves the configuration, and nothing about the session:
    // asking for confirmation, the reconciler and another look at the status leave it pending.
    for _ in 0..2 {
        assert_eq!(numbers(hosting.revisions_confirm(&first.who).await.unwrap()).2, Some(4), "a matching generation was taken as proof that sessions ended");
        assert_eq!(hosting.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 1, remaining: 1 }));
        assert_eq!((active().await, state().await, generation().await), (Some(4), pending(), disabled));
    }
    // Mail's own record is closed all the while, and the organization's next change waits.
    assert!(hosting.mailboxes(&first.who).await.unwrap()[0].disabled);
    assert_eq!(hosting.mailbox_restore(&first.who, mailbox.0).await, Err(because(Refusal::Deferred)));
    // The session ends. The engine, asked again, says so, and only then is the change in force.
    engine.sessions.store(0, Ordering::SeqCst);
    assert_eq!(hosting.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 1, remaining: 0 }));
    assert_eq!((active().await, state().await, generation().await), (Some(5), ("acknowledged".to_owned(), "active".to_owned()), disabled));

    // The engine goes back behind the change (the access is open again) and then runs its generation once more, now
    // with a session that was opened meanwhile. The generation is the acknowledged one, and that is not enough: the
    // engine is asked for the operation again, and says that it is finished only when the session is gone.
    engine.say(Some((disabled - 1, content(disabled - 1))));
    assert_eq!(numbers(hosting.revisions_confirm(&first.who).await.unwrap()).2, Some(4));
    engine.sessions.store(1, Ordering::SeqCst);
    engine.say(None);
    for _ in 0..2 {
        assert_eq!(numbers(hosting.revisions_confirm(&first.who).await.unwrap()).2, Some(4), "the acknowledged generation, back in force, was taken as proof that sessions ended");
        assert_eq!(hosting.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 1, remaining: 0 }));
        assert_eq!(active().await, Some(4));
    }
    engine.sessions.store(0, Ordering::SeqCst);
    assert_eq!(hosting.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 1, remaining: 0 }));
    assert_eq!(active().await, Some(5));

    // 2. The engine disabled the mailbox and its answer was lost, with a session open. Asked again it is in that
    // state already. That is not the end of the session either.
    assert_eq!(hosting.mailbox_restore(&first.who, mailbox.0).await, Ok(Changed { revision: 6, state: RevisionState::Active }));
    engine.sessions.store(2, Ordering::SeqCst);
    engine.lose.store(true, Ordering::SeqCst);
    assert_eq!(hosting.mailbox_disable(&first.who, mailbox.0).await, Ok(Changed { revision: 7, state: RevisionState::Pending }));
    engine.lose.store(false, Ordering::SeqCst);
    for _ in 0..2 {
        assert_eq!(hosting.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 1, remaining: 1 }));
        assert_eq!(numbers(hosting.revisions_confirm(&first.who).await.unwrap()).2, Some(6), "an engine that was already in that state was taken as proof that sessions ended");
        assert_eq!((active().await, state().await), (Some(6), pending()));
    }
    // 3. An answer that says nothing either way: the engine can not be reached, and then answers and is not heard.
    engine.down.store(true, Ordering::SeqCst);
    assert_eq!(hosting.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 1, remaining: 1 }));
    engine.down.store(false, Ordering::SeqCst);
    engine.sessions.store(0, Ordering::SeqCst);
    engine.lose.store(true, Ordering::SeqCst);
    assert_eq!(hosting.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 1, remaining: 1 }));
    assert_eq!((active().await, state().await), (Some(6), pending()));
    engine.lose.store(false, Ordering::SeqCst);
    assert_eq!(hosting.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 1, remaining: 0 }));
    assert_eq!((active().await, state().await), (Some(7), ("acknowledged".to_owned(), "active".to_owned())));

    // 4. The same for a domain and for a revocation: neither is in force while the engine reports a session.
    assert_eq!(hosting.mailbox_restore(&first.who, mailbox.0).await, Ok(Changed { revision: 8, state: RevisionState::Active }));
    engine.sessions.store(1, Ordering::SeqCst);
    assert_eq!(hosting.credential_revoke(&first.who, mailbox.0, issued.credential.0).await, Ok(Revoked { confirmed: false, revision: 9 }));
    assert_eq!(hosting.credential_check(&first.who, mailbox.0, issued.credential.0, &issued.sealed).await.map(|answer| answer.accepted), Ok(false), "Mail refuses it meanwhile");
    assert_eq!(hosting.domain_disable(&first.who, &first.domain).await, Ok(Changed { revision: 10, state: RevisionState::Pending }));
    assert_eq!(hosting.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 1, remaining: 2 }));
    assert_eq!(numbers(hosting.revisions_confirm(&first.who).await.unwrap()).2, Some(8));
    assert_eq!(hosting.credentials(&first.who, mailbox.0).await.unwrap().pop().map(|credential| credential.revoked), Some(Some(false)));
    engine.sessions.store(0, Ordering::SeqCst);
    assert_eq!(hosting.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 1, remaining: 0 }));
    assert_eq!(active().await, Some(10));
    assert_eq!(hosting.credentials(&first.who, mailbox.0).await.unwrap().pop().map(|credential| credential.revoked), Some(Some(true)));
    // Nothing more to do, and a second run does nothing.
    let settled = snapshot(&db, &first.name).await;
    assert_eq!(hosting.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 0, remaining: 0 }));
    assert_eq!(snapshot(&db, &first.name).await, settled);
}

/// The server's own values (the spam sensitivity, the server's blocked senders) change through an intent of the
/// server: committed before the engine is asked, asked again under the server's proof for the same operation, and
/// settled once. Each failure below leaves either nothing, or an intent that the reconciler replays.
#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn a_change_of_the_server_is_committed_before_the_engine_is_asked_and_replayed_after_a_crash_hosting() {
    let (db, sealer, engine) = (database().await, sealer(), Lagging::new());
    let _turn = server_turn(&db).await;
    let hosting = Hosting::new(&db, Some(&engine), &sealer);
    let server = AdmittedServer::synthetic(&format!("org-hosting-server-{}", tag()), Uuid::new_v4());
    let administrator = server.organization().to_owned();
    let list = |entries: &[&str]| entries.iter().map(|entry| (*entry).to_owned()).collect::<Vec<String>>();
    let (first_list, second_list) = (list(&["planted-first@blocked-server.test", "blocked-server.test"]), list(&["planted-second@blocked-server.test"]));
    let asked = || engine.asked.load(Ordering::SeqCst);
    let engine_revision = || async { engine.inner.status(Reach::Server(server.proof())).await.unwrap().active_revision };
    let mail = || async { (hosting.sensitivity(&server).await.unwrap(), hosting.blocked_server(&server).await.unwrap()) };
    let last = || async { server_intents(&db, &administrator).await.pop().unwrap() };
    let intent = |revision: u64, operation: &str, state: &str, outstanding: bool, attempts: i32| (number_signed(revision), operation.to_owned(), state.to_owned(), outstanding, attempts);
    let unavailable = Err(because(Refusal::Unavailable));
    let start = mail().await;
    let [one, two] = others(start.0);
    let base: i64 = sqlx::query_scalar("SELECT coalesce((SELECT revision FROM hosting_server), 0)").fetch_one(&db).await.unwrap();
    let base = number(base);

    // 1. The commit of the intent fails. Nothing is written, and the engine was not asked.
    let before = (server_snapshot(&db, &administrator).await, asked());
    hosting.breaking(Some(Step::IntentCommit));
    assert_eq!(hosting.sensitivity_set(&server, one).await, unavailable);
    assert_eq!(hosting.blocked_server_set(&server, &first_list).await, unavailable);
    hosting.breaking(None);
    assert_eq!((server_snapshot(&db, &administrator).await, asked()), before, "a failed commit left something, or the engine was asked");
    assert_eq!((mail().await, engine.inner.server_values()), (start.clone(), (None, Vec::new())));

    // 2. The service dies between the commit of the intent and the question to the engine. Mail holds what it wants,
    // as a target that is not in force, and the engine was not asked.
    hosting.breaking(Some(Step::AfterIntent));
    assert_eq!(hosting.sensitivity_set(&server, one).await, unavailable);
    hosting.breaking(None);
    assert_eq!((asked(), mail().await.0, engine.inner.server_values().0), (before.1, one, None));
    assert_eq!(last().await, intent(base + 1, "hosting.sensitivity.set", "pending", false, 0));
    assert_eq!(server_recorded(&db, base + 1).await, ("target".to_owned(), None), "a target is not in force");
    // While the engine can not be reached the intent stays, and the server's next change waits for it and writes nothing.
    engine.down.store(true, Ordering::SeqCst);
    assert_eq!(hosting.blocked_server_set(&server, &first_list).await, Err(because(Refusal::Deferred)));
    assert_eq!(hosting.sensitivity_set(&server, two).await, Err(because(Refusal::Deferred)));
    assert_eq!(hosting.reconcile_server().await, Ok(1));
    assert_eq!((mail().await, server_recorded(&db, base + 1).await.0), ((one, start.1.clone()), "target".to_owned()));
    // Mail tried three times (two changes that waited, the reconciler) and the engine could not be reached: no
    // question was put to it, and none is counted. The engine may still have the change for all Mail knows.
    assert_eq!(last().await, intent(base + 1, "hosting.sensitivity.set", "pending", true, 0));
    // An organization's reconciler does not touch the server's intent, and the server's intent holds no organization's change back.
    let beside = organization(&db, "example.test").await;
    assert_eq!(hosting.reconcile_of(&beside.name).await, Ok(Reconciled { organizations: 0, remaining: 0 }));
    engine.down.store(false, Ordering::SeqCst);
    hosting.domain_add(&beside.who, &beside.domain).await.expect("an organization's change while the server's intent waits");
    assert_eq!((last().await.2, engine.inner.server_values().0), ("pending".to_owned(), None));
    // The service starts again: the reconciler tells the engine, under the server's proof for exactly that intent.
    let restarted = Hosting::new(&db, Some(&engine), &sealer);
    let told = asked();
    assert_eq!(restarted.reconcile_server().await, Ok(0));
    assert_eq!((asked(), engine.inner.server_values().0), (told + 1, Some(one)));
    // One question was put to the engine: the one it took the change on.
    assert_eq!(last().await, intent(base + 1, "hosting.sensitivity.set", "acknowledged", false, 1));
    assert_eq!(server_recorded(&db, base + 1).await, ("active".to_owned(), Some(number_signed(engine_revision().await))));
    let committed: Uuid = sqlx::query_scalar("SELECT id FROM hosting_server_intent WHERE revision=$1").bind(number_signed(base + 1)).fetch_one(&db).await.unwrap();
    assert_eq!(engine.named.lock().unwrap().last().copied().flatten().map(|named| named.id), Some(committed), "the engine was not asked under the proof of the committed intent");
    // The reconciler runs twice more: nothing more happens and the engine is not asked again.
    let settled = server_snapshot(&db, &administrator).await;
    for _ in 0..2 { assert_eq!(restarted.reconcile_server().await, Ok(0)) }
    assert_eq!((server_snapshot(&db, &administrator).await, asked()), (settled, told + 1));

    // 3. The service dies between the engine's answer and its record. The engine has the change; Mail does not know.
    let told = asked();
    hosting.breaking(Some(Step::AfterEngine));
    assert_eq!(hosting.blocked_server_set(&server, &first_list).await, unavailable);
    hosting.breaking(None);
    let had = engine_revision().await;
    assert_eq!((asked(), engine.inner.server_values().1, mail().await.1), (told + 1, first_list.clone(), first_list.clone()));
    assert_eq!(last().await, intent(base + 2, "hosting.blocked.server.set", "pending", true, 1));
    assert_eq!(server_recorded(&db, base + 2).await, ("target".to_owned(), None), "not in force until the engine's answer is recorded");
    // The replay asks again for the same operation. The engine answers that it applied it, with the revision it runs,
    // and makes no second revision. Mail records that generation, once.
    assert_eq!(restarted.reconcile_server().await, Ok(0));
    assert_eq!((asked(), engine_revision().await), (told + 2, had), "the engine made a second revision for the replay");
    assert_eq!(last().await, intent(base + 2, "hosting.blocked.server.set", "acknowledged", false, 2));
    assert_eq!(server_recorded(&db, base + 2).await, ("active".to_owned(), Some(number_signed(had))));
    { let named = engine.named.lock().unwrap(); assert!(named.len() >= 2 && named[named.len() - 1].is_some() && named[named.len() - 1] == named[named.len() - 2], "the replay named another operation than the first question"); }
    let settled = server_snapshot(&db, &administrator).await;
    assert_eq!(restarted.reconcile_server().await, Ok(0));
    assert_eq!((server_snapshot(&db, &administrator).await, asked()), (settled, told + 2), "a duplicate replay did something");

    // 4. The commit of the engine's answer fails. The same: an intent that is replayed, and one engine revision.
    hosting.breaking(Some(Step::AcknowledgementCommit));
    assert_eq!(hosting.sensitivity_set(&server, two).await, unavailable);
    hosting.breaking(None);
    let had = engine_revision().await;
    assert_eq!((server_recorded(&db, base + 3).await, last().await), (("target".to_owned(), None), intent(base + 3, "hosting.sensitivity.set", "pending", true, 1)));
    assert_eq!(restarted.reconcile_server().await, Ok(0));
    assert_eq!((server_recorded(&db, base + 3).await, engine_revision().await), (("active".to_owned(), Some(number_signed(had))), had));

    // 5. The engine does the change and its answer is lost on the way. Mail says pending, never active.
    engine.lose.store(true, Ordering::SeqCst);
    assert_eq!(hosting.blocked_server_set(&server, &[]).await, Ok(Changed { revision: base + 4, state: RevisionState::Pending }));
    engine.lose.store(false, Ordering::SeqCst);
    let had = engine_revision().await;
    assert_eq!((engine.inner.server_values().1, server_recorded(&db, base + 4).await), (Vec::new(), ("target".to_owned(), None)), "the engine did it, and Mail does not count it");
    // An answer lost on the way reads as an engine that was not reached, and is not counted either.
    assert_eq!(last().await, intent(base + 4, "hosting.blocked.server.set", "pending", true, 0));
    // The next change of the server is not accepted while that one waits and the engine can not be reached...
    engine.down.store(true, Ordering::SeqCst);
    assert_eq!(hosting.sensitivity_set(&server, one).await, Err(because(Refusal::Deferred)));
    engine.down.store(false, Ordering::SeqCst);
    // ...and with the engine back, the next change first replays the one that waited, without the reconciler.
    assert_eq!(hosting.sensitivity_set(&server, one).await, Ok(Changed { revision: base + 5, state: RevisionState::Active }));
    assert_eq!(server_recorded(&db, base + 4).await, ("active".to_owned(), Some(number_signed(had))), "the lost answer's replay made another engine revision");
    assert_eq!(server_intents(&db, &administrator).await[3], intent(base + 4, "hosting.blocked.server.set", "acknowledged", false, 1));
    assert_eq!(engine_revision().await, had + 1);

    // 6. An engine that is unavailable when it is first asked: recorded, pending, and told by the reconciler.
    engine.down.store(true, Ordering::SeqCst);
    assert_eq!(hosting.blocked_server_set(&server, &second_list).await, Ok(Changed { revision: base + 6, state: RevisionState::Pending }));
    assert_eq!(last().await, intent(base + 6, "hosting.blocked.server.set", "pending", true, 0));
    assert_eq!(engine.inner.server_values().1, Vec::<String>::new(), "the engine was not reached");
    engine.down.store(false, Ordering::SeqCst);
    assert_eq!(restarted.reconcile_server().await, Ok(0));
    assert_eq!((engine.inner.server_values(), server_recorded(&db, base + 6).await.0), ((Some(one), second_list.clone()), "active".to_owned()));

    // 7. The engine takes a change of the server and does not put it in force; then an organization's change moves the
    // engine on. The engine's higher number proves nothing about the server's change: it stays pending until the
    // engine, asked again for the same operation, says which generation it runs. It makes no revision for that.
    engine.pending.store(true, Ordering::SeqCst);
    assert_eq!(hosting.sensitivity_set(&server, two).await, Ok(Changed { revision: base + 7, state: RevisionState::Pending }));
    let acknowledged = engine_revision().await;
    assert_eq!((last().await, server_recorded(&db, base + 7).await), (intent(base + 7, "hosting.sensitivity.set", "acknowledged", false, 1), ("pending".to_owned(), Some(number_signed(acknowledged)))));
    hosting.domain_verify(&beside.who, &DnsProof::synthetic(&beside.domain)).await.expect("an organization's change overtakes");
    engine.pending.store(false, Ordering::SeqCst);
    let (moved, told) = (engine_revision().await, asked());
    assert_eq!(moved, acknowledged + 1);
    assert_eq!(restarted.reconcile_server().await, Ok(0));
    assert_eq!((server_recorded(&db, base + 7).await, engine_revision().await, asked()), (("active".to_owned(), Some(number_signed(moved))), moved, told + 1));
    let settled = server_snapshot(&db, &administrator).await;
    assert_eq!(restarted.reconcile_server().await, Ok(0));
    assert_eq!((server_snapshot(&db, &administrator).await, asked()), (settled, told + 1));

    // What Mail wants and what the engine has are the same at the end, and every intent of the server is settled.
    assert_eq!((mail().await, engine.inner.server_values()), ((two, second_list.clone()), (Some(two), second_list.clone())));
    let all = server_intents(&db, &administrator).await;
    assert!(all.len() == 7 && all.iter().all(|intent| intent.2 == "acknowledged" && !intent.3), "{all:?}");
    // Every question to the engine named the operation of a committed intent of the server, and nothing is kept of
    // the values the changes replaced.
    let ids: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM hosting_server_intent WHERE administrator=$1").bind(&administrator).fetch_all(&db).await.unwrap();
    assert!(engine.named.lock().unwrap().iter().all(|named| named.is_some_and(|named| ids.contains(&named.id))), "the engine was asked without the proof of a committed intent");
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM hosting_server_intent_before b JOIN hosting_server_intent i ON i.id=b.id WHERE i.administrator=$1").bind(&administrator).fetch_one(&db).await.unwrap();
    assert_eq!(kept, 0);
    // Neither an intent nor an audit record holds a value: no entry of a list and no sensitivity.
    let rows: Vec<String> = sqlx::query_scalar("SELECT to_jsonb(t)::text FROM hosting_server_intent t WHERE administrator=$1 UNION ALL SELECT to_jsonb(t)::text FROM mail_audit t WHERE organization=$1")
        .bind(&administrator).fetch_all(&db).await.unwrap();
    assert!(rows.len() >= 7 + 14, "{}", rows.len());
    for row in &rows { for planted in ["planted-", "blocked-server.test", "\"low\"", "\"medium\"", "\"high\"", "test-double"] { assert!(!row.contains(planted), "an intent or an audit record of the server holds {planted}: {row}"); } }
    let audited = audits(&db, &administrator).await;
    assert!(audited.iter().all(|record| record.0 == server.actor() && record.2.is_none() && record.4.is_some()), "{audited:?}");
}

// The joining with the ledger of the review of pull request 50: a change of the server fits the engine's ledger by the
// rule of an organization's change. Which operations are resolved is read from the server's intents; an engine
// without room defers a change of the server before it changes anything; what Mail's tables hold unsettled is what
// a restart seeds; and an operation the engine forgot is taken again only on the word of Mail's tables.
#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn a_change_of_the_server_is_resolved_deferred_and_taken_again_by_the_ledgers_rule_hosting() {
    let (db, sealer) = (database().await, sealer());
    let _turn = server_turn(&db).await;
    // The engine is told what Mail's tables resolve at the moments this test chooses, not before every call.
    let engine = Lagging { inner: Double::keeping(2), tables: Some(db.clone()), untold: AtomicBool::new(true), ..Lagging::new() };
    let hosting = Hosting::new(&db, Some(&engine), &sealer);
    let server = AdmittedServer::synthetic(&format!("org-hosting-server-{}", tag()), Uuid::new_v4());
    let administrator = server.organization().to_owned();
    let ids = || async { sqlx::query_scalar::<_, Uuid>("SELECT id FROM hosting_server_intent WHERE administrator=$1 ORDER BY revision").bind(&administrator).fetch_all(&db).await.expect("the server's intents") };
    let replayed = |id: Uuid| { let db = db.clone(); async move {
        let row: ServerIntentRow = sqlx::query_as(&format!("SELECT {SERVER_INTENT} FROM hosting_server_intent i WHERE i.id=$1")).bind(id).fetch_one(&db).await.expect("the server's intent");
        ServerChecked::replayed(&server_intent_of(row).expect("an intent of the server"))
    } };
    let engine_revision = || async { engine.inner.status(Reach::Server(server.proof())).await.unwrap().active_revision };
    let [one, two] = others(hosting.sensitivity(&server).await.unwrap());
    let (first_list, second_list) = (vec!["planted-first@blocked-server.test".to_owned()], vec!["planted-second@blocked-server.test".to_owned()]);

    // Two changes of the server fill the ledger. Nobody told the engine that they are settled; Mail's tables say so.
    let set = hosting.sensitivity_set(&server, one).await.expect("the sensitivity");
    assert_eq!(hosting.blocked_server_set(&server, &first_list).await.map(|changed| changed.state), Ok(RevisionState::Active));
    let two_first = ids().await;
    assert_eq!((two_first.len(), engine.inner.unresolved()), (2, two_first.clone()));
    assert_eq!(settled_for_good(&db, &two_first).await, two_first, "an acknowledged intent of the server whose revision is in force is resolved");

    // No room: the third change is committed in Mail, the engine defers it before it changes anything, and the
    // intent stays. It is not resolved, and it is what a restart of an adapter that reads Mail's tables seeds.
    let before = engine_revision().await;
    assert_eq!(hosting.sensitivity_set(&server, two).await, Ok(Changed { revision: set.revision + 2, state: RevisionState::Pending }));
    let third = ids().await[2];
    assert_eq!(server_intents(&db, &administrator).await.pop(), Some((number_signed(set.revision + 2), "hosting.sensitivity.set".to_owned(), "pending".to_owned(), true, 1)), "the engine was asked once and said not now");
    assert_eq!((engine_revision().await, engine.inner.server_values(), engine.inner.kept()), (before, (Some(one), first_list.clone()), two_first.clone()), "a deferred change of the server changed the engine");
    assert_eq!(hosting.reconcile_server().await, Ok(1));
    assert_eq!(settled_for_good(&db, &[third]).await, Vec::<Uuid>::new(), "an intent of the server that is not settled is not resolved");
    let resumed = held(&db, true, crate::engine::PRIMARY).await.expect("what Mail holds").resumed;
    assert_eq!(resumed.iter().map(|intended| intended.id).collect::<Vec<_>>(), [third]);
    let mut ledger = crate::engine::Ledger::keeping(1);
    ledger.seed_server(resumed[0], ());
    let again = replayed(third).await;
    assert_eq!((ledger.admit_server(&again), ledger.seen_server(&again)), (Ok(()), Ok(Some(&()))));
    assert_eq!(ledger.admit_server(&ServerChecked::operating(server.actor(), Intended { id: Uuid::new_v4(), content: [1; 32] })), Err(Refusal::Deferred));
    assert_eq!(settled_for_good(&db, &ledger.unresolved()).await, Vec::<Uuid>::new());

    // The engine learns what Mail's tables resolve, as Engine A's adapter reads it: the change is taken in the
    // place of the oldest, and is resolved in its turn once it is in force.
    engine.inner.resolve(&settled_for_good(&db, &engine.inner.unresolved()).await);
    assert_eq!(hosting.reconcile_server().await, Ok(0));
    assert_eq!((engine.inner.server_values().0, engine.inner.kept(), engine.inner.unresolved()), (Some(two), vec![two_first[1], third], vec![third]));
    assert_eq!(settled_for_good(&db, &[third]).await, [third]);

    // The engine takes a fourth change and does not put it in force. Mail holds it as acknowledged and pending, so it
    // is not resolved and Mail will ask for it again.
    engine.pending.store(true, Ordering::SeqCst);
    assert_eq!(hosting.blocked_server_set(&server, &second_list).await, Ok(Changed { revision: set.revision + 3, state: RevisionState::Pending }));
    engine.pending.store(false, Ordering::SeqCst);
    let fourth = ids().await[3];
    let asked_again = replayed(fourth).await;
    assert_eq!((settled_for_good(&db, &[third, fourth]).await, engine.inner.kept()), (vec![third], vec![third, fourth]));
    assert_eq!(replayable_server(&db, &asked_again).await.ok(), Some(true));
    // The tables decide, not the caller: other content under that identifier, an intent in force, or an unknown one, is not taken again.
    assert_eq!(replayable_server(&db, &ServerChecked::operating(server.actor(), Intended { content: [9; 32], ..asked_again.intended().unwrap() })).await.ok(), Some(false));
    assert_eq!(replayable_server(&db, &replayed(third).await).await.ok(), Some(false));
    assert_eq!(replayable_server(&db, &ServerChecked::operating(server.actor(), Intended { id: Uuid::new_v4(), content: [9; 32] })).await.ok(), Some(false));
    assert_eq!(replayable_server(&db, server.proof()).await.ok(), Some(false), "a proof that names no operation");

    // The engine forgets the fourth (as an adapter that starts does: it seeds only unsettled intents), and two changes
    // of an organization fill its ledger and move it on.
    engine.inner.resolve(&[third, fourth]);
    let beside = organization(&db, "example.test").await;
    hosting.domain_add(&beside.who, &beside.domain).await.expect("an organization's change");
    hosting.domain_verify(&beside.who, &DnsProof::synthetic(&beside.domain)).await.expect("another");
    let others_kept = operations(&db, &beside.name).await;
    assert_eq!((engine.inner.kept(), engine.inner.unresolved()), (others_kept.clone(), others_kept.clone()), "the engine still keeps the server's operation");
    // By its ledger alone the engine would take the repetition for a new change, and has no room for one.
    let entries = [Entry::parse(&second_list[0]).unwrap()];
    assert_eq!(engine.inner.blocked_senders_set(Blocked::Server(&asked_again), &entries).await.err(), Some(Refusal::Deferred));
    // The reconciler asks again. The engine reads in Mail's tables that it applied this operation: it is kept again,
    // beyond the bound, answered as applied with the revision the engine runs, and no revision is made for it.
    let moved = engine_revision().await;
    assert_eq!(hosting.reconcile_server().await, Ok(0));
    assert_eq!((server_recorded(&db, set.revision + 3).await, engine_revision().await), (("active".to_owned(), Some(number_signed(moved))), moved));
    assert_eq!((engine.inner.kept(), engine.inner.server_values()), ([others_kept, vec![fourth]].concat(), (Some(two), second_list.clone())));
    assert_eq!(settled_for_good(&db, &[fourth]).await, [fourth], "in force, it is resolved");
    assert_eq!((hosting.sensitivity(&server).await.unwrap(), hosting.blocked_server(&server).await.unwrap()), (two, second_list));
}

/// What the engine refuses of the server's own values is taken back: the value as it was before the change, the
/// server's revision refused and never in force, the intent closed and an audit record. On the first question and on
/// a replay alike.
#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn a_change_of_the_server_that_the_engine_refuses_is_taken_back_hosting() {
    let (db, sealer, double) = (database().await, sealer(), Double::new());
    let _turn = server_turn(&db).await;
    let hosting = Hosting::new(&db, Some(&double), &sealer);
    let server = AdmittedServer::synthetic(&format!("org-hosting-server-{}", tag()), Uuid::new_v4());
    let administrator = server.organization().to_owned();
    let list = |entries: &[&str]| entries.iter().map(|entry| (*entry).to_owned()).collect::<Vec<String>>();
    let (kept_list, other_list) = (list(&["planted-kept@blocked-server.test", "kept.test"]), list(&["planted-other@blocked-server.test"]));
    let mail = || async { (hosting.sensitivity(&server).await.unwrap(), hosting.blocked_server(&server).await.unwrap()) };
    let content = || async { sqlx::query_scalar::<_, Vec<u8>>("SELECT content_hash FROM hosting_server_revision ORDER BY revision DESC LIMIT 1").fetch_one(&db).await.unwrap() };
    let [kept, other] = others(hosting.sensitivity(&server).await.unwrap());
    // Values that the engine holds and Mail's tables hold.
    let listed = hosting.blocked_server_set(&server, &kept_list).await.expect("the server's list");
    let set = hosting.sensitivity_set(&server, kept).await.expect("the sensitivity");
    assert_eq!((listed.state, set.state, set.revision), (RevisionState::Active, RevisionState::Active, listed.revision + 1));
    let (held, hash, engine_held) = (mail().await, content().await, double.server_values());
    assert_eq!((held.clone(), engine_held.clone()), ((kept, kept_list.clone()), (Some(kept), kept_list.clone())));

    // An engine that can not do either: Mail had committed each change before it asked, and takes it back.
    // It reports the generation the first engine runs. With another one it would be an engine gone back behind what
    // Mail recorded as in force, and the reconciler would ask it again for those changes.
    let unable = Lagging { inner: Double::without(&[Operation::Spam, Operation::BlockedSenders]), ..Lagging::new() };
    let runs = double.status(Reach::Server(server.proof())).await.unwrap().active_revision;
    unable.say(Some((runs, crate::engine::double::hash_of(runs))));
    let refusing = Hosting::new(&db, Some(&unable), &sealer);
    assert_eq!(refusing.sensitivity_set(&server, other).await, Err(because(Refusal::Unsupported)));
    assert_eq!(refusing.blocked_server_set(&server, &other_list).await, Err(because(Refusal::Unsupported)));
    assert_eq!(refusing.blocked_server_set(&server, &[]).await, Err(because(Refusal::Unsupported)), "an empty list in place of one that holds entries");
    assert_eq!(mail().await, held, "a change of the server that the engine refused was not taken back");
    let r = set.revision;
    let intent = |revision: u64, operation: &str, state: &str, attempts: i32| (number_signed(revision), operation.to_owned(), state.to_owned(), false, attempts);
    assert_eq!(server_intents(&db, &administrator).await[2..], [intent(r + 1, "hosting.sensitivity.set", "refused", 1), intent(r + 2, "hosting.blocked.server.set", "refused", 1),
        intent(r + 3, "hosting.blocked.server.set", "refused", 1)]);
    for revision in r + 1..=r + 3 { assert_eq!(server_recorded(&db, revision).await, ("refused".to_owned(), None), "revision {revision}"); }
    let record = |action: &str, outcome: &str, revision: u64| (server.actor(), action.to_owned(), None, outcome.to_owned(), Some(number_signed(revision)));
    assert_eq!(audits(&db, &administrator).await[4..], [record("hosting.sensitivity.set", "intent", r + 1), record("hosting.sensitivity.set", "refused", r + 1),
        record("hosting.blocked.server.set", "intent", r + 2), record("hosting.blocked.server.set", "refused", r + 2),
        record("hosting.blocked.server.set", "intent", r + 3), record("hosting.blocked.server.set", "refused", r + 3)]);
    let before_rows = || async { sqlx::query_scalar::<_, i64>("SELECT count(*) FROM hosting_server_intent_before").fetch_one(&db).await.unwrap() };
    assert_eq!(before_rows().await, 0, "the value before a refused change is still kept");
    assert_eq!(double.server_values(), engine_held);

    // The same on a replay: the service dies after it committed the change, and the engine refuses it when the
    // reconciler asks. Until then Mail holds the new value as a target; then the value before is there again.
    refusing.breaking(Some(Step::AfterIntent));
    assert_eq!(refusing.sensitivity_set(&server, other).await, Err(because(Refusal::Unavailable)));
    refusing.breaking(None);
    assert_eq!((mail().await.0, server_recorded(&db, r + 4).await.0, before_rows().await), (other, "target".to_owned(), 1));
    assert_eq!(refusing.reconcile_server().await, Ok(0));
    assert_eq!((mail().await, server_recorded(&db, r + 4).await, before_rows().await), (held.clone(), ("refused".to_owned(), None), 0));
    assert_eq!(server_intents(&db, &administrator).await.pop(), Some(intent(r + 4, "hosting.sensitivity.set", "refused", 1)));
    let settled = server_snapshot(&db, &administrator).await;
    assert_eq!(refusing.reconcile_server().await, Ok(0));
    assert_eq!(server_snapshot(&db, &administrator).await, settled, "a second run did something");
    // And a list, refused on the replay after the answer of the first question was never recorded.
    refusing.breaking(Some(Step::AfterEngine));
    assert_eq!(refusing.blocked_server_set(&server, &other_list).await, Err(because(Refusal::Unavailable)));
    refusing.breaking(None);
    assert_eq!((mail().await.1, server_intents(&db, &administrator).await.pop()), (other_list.clone(), Some((number_signed(r + 5), "hosting.blocked.server.set".to_owned(), "pending".to_owned(), true, 1))));
    assert_eq!(refusing.reconcile_server().await, Ok(0));
    assert_eq!((mail().await, server_recorded(&db, r + 5).await, before_rows().await), (held.clone(), ("refused".to_owned(), None), 0));

    // No refused revision was ever in force, the engine that can was never asked for any of them, and the next
    // change of the server is the server's next revision, in force, from the values that were put back.
    let in_force: i64 = sqlx::query_scalar("SELECT count(*) FROM hosting_server_revision WHERE revision>$1 AND (activated_at IS NOT NULL OR engine_revision IS NOT NULL)").bind(number_signed(r)).fetch_one(&db).await.unwrap();
    assert_eq!((in_force, double.server_values()), (0, engine_held));
    assert_eq!(hosting.blocked_server_set(&server, &kept_list).await, Ok(Changed { revision: r + 6, state: RevisionState::Active }));
    assert_eq!((mail().await, content().await), (held, hash), "the values put back are not the values before the refused changes");
    for row in sqlx::query_scalar::<_, String>("SELECT to_jsonb(t)::text FROM mail_audit t WHERE organization=$1").bind(&administrator).fetch_all(&db).await.unwrap() {
        for planted in ["planted-", "kept.test", "\"low\"", "\"medium\"", "\"high\""] { assert!(!row.contains(planted), "an audit record of the server holds {planted}: {row}"); }
    }
}

// An engine's definite refusal and an ambiguous one, for the server and for an organization (PRD 0093, piece 8c-6).
// Engine A answers "invalid" for a revision that a program's checker refused before anything was switched, and
// "unavailable" when it can not say. The first is taken back and holds nothing back; the second keeps the intent, and
// the next change waits, until the engine gives a definite answer.
#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn a_definite_refusal_is_taken_back_and_an_ambiguous_one_keeps_the_intent_hosting() {
    let (db, sealer, engine) = (database().await, sealer(), Lagging::new());
    let _turn = server_turn(&db).await;
    let hosting = Hosting::new(&db, Some(&engine), &sealer);
    let answers = |refusal: Option<Refusal>| *engine.refuse.lock().unwrap() = refusal;
    let outcomes = |name: String, from: usize| { let db = db.clone(); async move { audits(&db, &name).await[from..].iter().map(|record| record.3.clone()).collect::<Vec<_>>() } };

    // The server.
    let server = AdmittedServer::synthetic(&format!("org-hosting-server-{}", tag()), Uuid::new_v4());
    let administrator = server.organization().to_owned();
    let mail = || async { (hosting.sensitivity(&server).await.unwrap(), hosting.blocked_server(&server).await.unwrap()) };
    let last = || async { server_intents(&db, &administrator).await.pop().map(|intent| (intent.2, intent.3, intent.4)).unwrap() };
    let start = mail().await;
    let [one, two] = others(start.0);
    let list = vec!["planted-definite@blocked-server.test".to_owned()];
    // Definite, on the first question: refused to the administrator, the value before in Mail's tables, the intent
    // closed with one question counted, the revision refused, two audit records.
    answers(Some(Refusal::Invalid));
    assert_eq!(hosting.sensitivity_set(&server, one).await, Err(because(Refusal::Invalid)));
    let refused: i64 = sqlx::query_scalar("SELECT coalesce((SELECT max(revision) FROM hosting_server_revision), 0)").fetch_one(&db).await.unwrap();
    assert_eq!((mail().await, last().await, server_recorded(&db, number(refused)).await), (start.clone(), ("refused".to_owned(), false, 1), ("refused".to_owned(), None)));
    assert_eq!(outcomes(administrator.clone(), 0).await, ["intent", "refused"]);
    // It holds nothing back: the next change of the server is asked for at once, and is in force.
    answers(None);
    assert_eq!(hosting.blocked_server_set(&server, &list).await.map(|changed| changed.state), Ok(RevisionState::Active));
    // Ambiguous ("unavailable", then "not now"): the administrator is told pending, Mail holds the value as a target
    // and the intent, the next change waits and writes nothing, and the reconciler leaves it so.
    answers(Some(Refusal::Unavailable));
    let pending = hosting.sensitivity_set(&server, two).await.expect("committed, and not told");
    assert_eq!((pending.state, mail().await, last().await), (RevisionState::Pending, (two, list.clone()), ("pending".to_owned(), true, 0)));
    assert_eq!(hosting.blocked_server_set(&server, &[]).await, Err(because(Refusal::Deferred)));
    answers(Some(Refusal::Deferred));
    assert_eq!(hosting.reconcile_server().await, Ok(1));
    assert_eq!((mail().await, last().await, server_recorded(&db, pending.revision).await), ((two, list.clone()), ("pending".to_owned(), true, 1), ("target".to_owned(), None)));
    assert_eq!(outcomes(administrator.clone(), 4).await, ["intent", "deferred"]);
    // The engine's definite answer comes on a later question: taken back then, and the next change goes through.
    answers(Some(Refusal::Invalid));
    assert_eq!(hosting.reconcile_server().await, Ok(0));
    assert_eq!((mail().await, last().await, server_recorded(&db, pending.revision).await), ((start.0, list.clone()), ("refused".to_owned(), false, 2), ("refused".to_owned(), None)));
    assert_eq!(outcomes(administrator.clone(), 4).await, ["intent", "deferred", "refused"]);
    answers(None);
    assert_eq!(hosting.sensitivity_set(&server, two).await.map(|changed| changed.state), Ok(RevisionState::Active));
    assert_eq!((mail().await, engine.inner.server_values()), ((two, list.clone()), (Some(two), list.clone())), "the engine holds something of a refused change, or not what Mail holds");

    // An organization.
    let first = organization(&db, "example.test").await;
    hosted(&hosting, &first, "olivia").await;
    let held = || async { hosting.blocked_organization(&first.who).await.unwrap() };
    let last = || async { intents(&db, &first.name).await.pop().map(|intent| (intent.2, intent.3, intent.4)).unwrap() };
    let state = || async { recorded(&db, &first.name).await.pop().map(|revision| revision.1).unwrap() };
    let before = audits(&db, &first.name).await.len();
    let (kept, other) = (vec!["planted-kept@blocked.test".to_owned()], vec!["planted-other@blocked.test".to_owned()]);
    answers(Some(Refusal::Invalid));
    assert_eq!(hosting.blocked_organization_set(&first.who, &kept).await, Err(because(Refusal::Invalid)));
    assert_eq!((held().await, last().await, state().await), (Vec::<String>::new(), ("refused".to_owned(), false, 1), "refused".to_owned()));
    assert_eq!(outcomes(first.name.clone(), before).await, ["intent", "refused"]);
    answers(None);
    assert_eq!(hosting.blocked_organization_set(&first.who, &kept).await.map(|changed| changed.state), Ok(RevisionState::Active));
    answers(Some(Refusal::Unavailable));
    assert_eq!(hosting.blocked_organization_set(&first.who, &other).await.map(|changed| changed.state), Ok(RevisionState::Pending));
    assert_eq!((held().await, last().await, state().await), (other.clone(), ("pending".to_owned(), true, 0), "target".to_owned()));
    assert_eq!(hosting.blocked_organization_set(&first.who, &[]).await, Err(because(Refusal::Deferred)));
    answers(Some(Refusal::Deferred));
    assert_eq!(hosting.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 1, remaining: 1 }));
    assert_eq!((held().await, last().await, state().await), (other.clone(), ("pending".to_owned(), true, 1), "target".to_owned()));
    answers(Some(Refusal::Invalid));
    assert_eq!(hosting.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 1, remaining: 0 }));
    assert_eq!((held().await, last().await, state().await), (kept.clone(), ("refused".to_owned(), false, 2), "refused".to_owned()));
    answers(None);
    assert_eq!(hosting.blocked_organization_set(&first.who, &other).await.map(|changed| changed.state), Ok(RevisionState::Active));
    assert_eq!(held().await, other);
}

// The review of pull request 52: a credential is never asked for again, so the engine's ledger need not keep its
// operation once Mail recorded the engine's answer, whether or not the generation acknowledged for it was ever proven.
// The engine keeps one operation here, and reads in Mail's tables which are resolved, as Engine A's adapter does.
#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn a_credential_whose_generation_was_never_proven_does_not_keep_the_ledgers_room_hosting() {
    let (db, sealer) = (database().await, sealer());
    let engine = Lagging { inner: Double::keeping(1), tables: Some(db.clone()), ..Lagging::new() };
    let hosting = Hosting::new(&db, Some(&engine), &sealer);
    let (own, other) = (organization(&db, "example.test").await, organization(&db, "second.test").await);
    let (_, theirs, _) = hosted(&hosting, &other, "sam").await;
    hosting.domain_add(&own.who, &own.domain).await.expect("a domain");
    hosting.domain_verify(&own.who, &DnsProof::synthetic(&own.domain)).await.expect("a verified domain");
    let (mailbox, _) = hosting.mailbox_create(&own.who, &format!("olivia@{}", own.domain), own.member).await.expect("a mailbox");
    // The engine takes the credential, and the status read right after it fails: the parts report no hash.
    engine.say(Some((0, String::new())));
    hosting.credential_issue(&own.who, mailbox.0).await.expect("a credential");
    engine.say(None);
    let issue = operations(&db, &own.name).await[3];
    let acknowledged = recorded(&db, &own.name).await.pop().expect("the credential's revision");
    assert_eq!((acknowledged.0, acknowledged.1.as_str()), (4, "pending"));
    assert_eq!(intents(&db, &own.name).await.pop().map(|intent| (intent.1, intent.2)), Some(("hosting.credential.issue".to_owned(), "acknowledged".to_owned())));
    // Another organization moves the engine on with a change that takes access away, which a full ledger lets pass.
    assert_eq!(hosting.mailbox_disable(&other.who, theirs.0).await.map(|change| change.state), Ok(RevisionState::Active));
    // The generation acknowledged for the credential can not be proven any more, by the reconciler or by a status:
    // the engine runs a later one that this organization's record does not hold, and a credential is not asked again.
    assert_eq!(hosting.reconcile_of(&own.name).await, Ok(Reconciled { organizations: 1, remaining: 0 }));
    assert_eq!(numbers(hosting.revisions_confirm(&own.who).await.unwrap()), (Some(4), Some(4), Some(3)));
    assert_eq!(recorded(&db, &own.name).await.pop(), Some(acknowledged.clone()), "the revision is pending as it was");
    // Mail will not ask for the credential again, and says so. The revision stays pending.
    assert_eq!(settled_for_good(&db, &[issue]).await, [issue]);
    engine.relieve().await;
    assert_eq!(engine.inner.unresolved(), Vec::<Uuid>::new(), "the credential's operation holds the ledger's room");
    assert_eq!(recorded(&db, &own.name).await.pop(), Some(acknowledged));
    // An ordinary change of any organization is taken, not deferred.
    assert_eq!(hosting.blocked_organization_set(&own.who, &["pest@blocked.test".to_owned()]).await, Ok(Changed { revision: 5, state: RevisionState::Active }));
    assert_eq!(hosting.mailbox_restore(&other.who, theirs.0).await.map(|change| change.state), Ok(RevisionState::Active));
}

// The review of pull request 54: the reconciler does not pass over a database error. The commit of the engine's
// answer fails while the reconciler replays an intent: the run ends with that failure, not with a count, and the next
// run settles the change with the one revision the engine made for it.
#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn a_failed_commit_while_reconciling_is_the_result_and_the_next_run_settles_the_change_hosting() {
    let (db, sealer, engine) = (database().await, sealer(), Lagging::new());
    let _turn = server_turn(&db).await;
    let hosting = Hosting::new(&db, Some(&engine), &sealer);
    let server = AdmittedServer::synthetic(&format!("org-hosting-server-{}", tag()), Uuid::new_v4());
    let administrator = server.organization().to_owned();
    let engine_revision = || async { engine.inner.status(Reach::Server(server.proof())).await.unwrap().active_revision };
    let [one, _] = others(hosting.sensitivity(&server).await.unwrap());
    // The server: a change the engine was not told, then the reconciler, whose commit of the answer fails.
    engine.down.store(true, Ordering::SeqCst);
    assert_eq!(hosting.sensitivity_set(&server, one).await, Ok(Changed { revision: 1, state: RevisionState::Pending }));
    engine.down.store(false, Ordering::SeqCst);
    hosting.breaking(Some(Step::AcknowledgementCommit));
    assert_eq!(hosting.reconcile_server().await, Err(because(Refusal::Unavailable)), "the reconciler passed over a failed commit");
    hosting.breaking(None);
    let had = engine_revision().await;
    assert_eq!((engine.inner.server_values().0, server_recorded(&db, 1).await), (Some(one), ("target".to_owned(), None)), "the engine has the change and Mail has no answer");
    assert_eq!(server_intents(&db, &administrator).await.pop().map(|intent| (intent.2, intent.3, intent.4)), Some(("pending".to_owned(), true, 1)));
    assert_eq!(report(&hosting.reconcile_server().await.map(|remaining| Reconciled { organizations: 0, remaining })), None, "the next run settles it");
    assert_eq!((server_recorded(&db, 1).await, engine_revision().await), (("active".to_owned(), Some(number_signed(had))), had));
    assert_eq!(server_intents(&db, &administrator).await.pop().map(|intent| (intent.2, intent.3, intent.4)), Some(("acknowledged".to_owned(), false, 2)));

    // An organization, the same way.
    let first = organization(&db, "example.test").await;
    let (_, mailbox, _) = hosted(&hosting, &first, "olivia").await;
    let _ = mailbox;
    engine.down.store(true, Ordering::SeqCst);
    assert_eq!(hosting.blocked_organization_set(&first.who, &["pest@blocked.test".to_owned()]).await, Ok(Changed { revision: 5, state: RevisionState::Pending }));
    engine.down.store(false, Ordering::SeqCst);
    hosting.breaking(Some(Step::AcknowledgementCommit));
    assert_eq!(hosting.reconcile_of(&first.name).await, Err(because(Refusal::Unavailable)), "the reconciler passed over a failed commit");
    hosting.breaking(None);
    assert_eq!(intents(&db, &first.name).await.pop().map(|intent| (intent.2, intent.3, intent.4)), Some(("pending".to_owned(), true, 1)));
    let had = engine.inner.status(Reach::Organization(first.who.proof())).await.unwrap().active_revision;
    assert_eq!(hosting.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 1, remaining: 0 }));
    assert_eq!(recorded(&db, &first.name).await.pop(), Some((5, "active".to_owned(), Some(number_signed(had)))));
    assert_eq!(engine.inner.status(Reach::Organization(first.who.proof())).await.unwrap().active_revision, had, "the replay made a second revision");
}

// The review of pull request 56: an engine that goes back behind what Mail recorded as in force, with nothing of the
// organization or of the server waiting. The engine runs an older generation, or the recorded number with other
// content. The reconciler finds it with no change made in between: the revisions the engine does not run are pending
// again, their operations are asked for again and are not resolved for the engine's ledger, and a status says pending.
#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn an_engine_gone_back_behind_settled_changes_is_found_by_the_reconciler_hosting() {
    let (db, sealer) = (database().await, sealer());
    let _turn = server_turn(&db).await;
    let engine = Lagging { inner: Double::keeping(16), tables: Some(db.clone()), ..Lagging::new() };
    let hosting = Hosting::new(&db, Some(&engine), &sealer);
    let asked = || engine.asked.load(Ordering::SeqCst);
    let first = organization(&db, "example.test").await;
    hosted(&hosting, &first, "olivia").await;
    assert_eq!(hosting.blocked_organization_set(&first.who, &["pest@blocked.test".to_owned()]).await, Ok(Changed { revision: 5, state: RevisionState::Active }));
    let states = || async { recorded(&db, &first.name).await.into_iter().map(|(_, state, engine)| (state, engine)).collect::<Vec<_>>() };
    let state = |state: &str, engine: i64| (state.to_owned(), Some(engine));
    let own = operations(&db, &first.name).await;
    let settled = [state("active", 1), state("active", 2), state("active", 3), state("active", 4), state("active", 5)];
    assert_eq!((states().await, settled_for_good(&db, &own).await), (settled.to_vec(), own.clone()));
    assert_eq!(hosting.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 0, remaining: 0 }), "nothing waits");

    // The engine starts again on its generation 3. Nothing is written in Mail in between.
    let told = asked();
    engine.say(Some((3, content(3))));
    assert_eq!(hosting.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 1, remaining: 0 }), "the reconciler did not look at an organization with nothing waiting");
    assert_eq!(states().await, [state("active", 1), state("active", 2), state("active", 3), state("pending", 4), state("pending", 5)]);
    // The change is asked for again, once in each run; the credential is not, and nobody holds its secret.
    assert_eq!(asked(), told + 1);
    assert_eq!(numbers(hosting.revisions(&first.who).await.unwrap()), (Some(5), Some(5), Some(3)), "a status says in force what the engine does not run");
    // The engine's ledger keeps the operation Mail asks for again, however often it reads Mail's tables.
    assert_eq!(settled_for_good(&db, &own).await, own[..4]);
    engine.relieve().await;
    assert_eq!(engine.inner.unresolved(), [own[4]]);
    assert_eq!(hosting.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 1, remaining: 0 }));
    assert_eq!((asked(), states().await[4].clone()), (told + 2, state("pending", 5)));
    // The engine runs what it acknowledged again: in force, by the reconciler, and nothing more is asked.
    engine.say(None);
    assert_eq!(hosting.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 1, remaining: 0 }));
    assert_eq!((states().await, settled_for_good(&db, &own).await, asked()), (settled.to_vec(), own.clone(), told + 2));
    assert_eq!(hosting.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 0, remaining: 0 }));

    // The number Mail recorded, with other content: the engine does not run what it acknowledged.
    engine.say(Some((5, "cd".repeat(32))));
    assert_eq!(hosting.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 1, remaining: 0 }));
    assert_eq!((states().await[3..].to_vec(), asked()), (vec![state("active", 4), state("pending", 5)], told + 3));
    assert_eq!(numbers(hosting.revisions(&first.who).await.unwrap()), (Some(5), Some(5), Some(4)));
    assert_eq!(settled_for_good(&db, &own).await, own[..4]);
    engine.say(None);
    assert_eq!(hosting.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 1, remaining: 0 }));
    assert_eq!((states().await, settled_for_good(&db, &own).await), (settled.to_vec(), own.clone()));
    // The engine as it is, and a later generation of another organization's change: nothing is taken back.
    let other = organization(&db, "second.test").await;
    hosting.domain_add(&other.who, &other.domain).await.expect("another organization's change");
    let told = asked();
    assert_eq!(hosting.reconcile_of(&first.name).await, Ok(Reconciled { organizations: 0, remaining: 0 }));
    assert_eq!((states().await, asked()), (settled.to_vec(), told));

    // The server's own values, the same way.
    let server = AdmittedServer::synthetic(&format!("org-hosting-server-{}", tag()), Uuid::new_v4());
    let administrator = server.organization().to_owned();
    let [one, _] = others(hosting.sensitivity(&server).await.unwrap());
    assert_eq!(hosting.sensitivity_set(&server, one).await, Ok(Changed { revision: 1, state: RevisionState::Active }));
    assert_eq!(hosting.blocked_server_set(&server, &["planted-first@blocked-server.test".to_owned()]).await, Ok(Changed { revision: 2, state: RevisionState::Active }));
    let ids: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM hosting_server_intent WHERE administrator=$1 ORDER BY revision").bind(&administrator).fetch_all(&db).await.unwrap();
    let (older, newer) = (number(server_recorded(&db, 1).await.1.unwrap()), number(server_recorded(&db, 2).await.1.unwrap()));
    let server_states = || async { (server_recorded(&db, 1).await.0, server_recorded(&db, 2).await.0) };
    let both = ("active".to_owned(), "active".to_owned());
    let behind = ("active".to_owned(), "pending".to_owned());
    assert_eq!((server_states().await, settled_for_good(&db, &ids).await, hosting.reconcile_server().await), (both.clone(), ids.clone(), Ok(0)));
    for generation in [(older, content(older)), (newer, "cd".repeat(32))] {
        let told = asked();
        engine.say(Some(generation));
        assert_eq!(hosting.reconcile_server().await, Ok(0));
        assert_eq!((server_states().await, asked()), (behind.clone(), told + 1), "the reconciler did not look at a server with nothing waiting");
        assert_eq!(settled_for_good(&db, &ids).await, ids[..1]);
        engine.relieve().await;
        assert_eq!(engine.inner.unresolved(), [ids[1]]);
        assert_eq!(hosting.reconcile_server().await, Ok(0));
        assert_eq!((server_states().await, asked()), (behind.clone(), told + 2));
        engine.say(None);
        assert_eq!(hosting.reconcile_server().await, Ok(0));
        assert_eq!((server_states().await, settled_for_good(&db, &ids).await, asked()), (both.clone(), ids.clone(), told + 2));
    }
    let (settled, told) = (server_snapshot(&db, &administrator).await, asked());
    assert_eq!(hosting.reconcile_server().await, Ok(0));
    assert_eq!((server_snapshot(&db, &administrator).await, asked()), (settled, told));
}

/// Review of pull request 56, first finding (piece 8c-21). A message an engine accepted and could not deliver yet
/// belongs to the mailbox that held the address then, by the mailbox's identifier. The mailbox is removed and its
/// address is given to a new mailbox at once, of the same organization or of the one that has the domain afterwards:
/// Mail does not wait for the engine's queue, because nothing in it is kept under an address. The old message reaches
/// nobody, and the new holder can not ask about it. (Engine A does this in its rendered configuration, shown with the
/// pinned programs by `tests/engine-render.sh`; here the engine is the double, which keeps what waits the same way.)
#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn mail_queued_for_a_removed_mailbox_never_reaches_a_new_holder_of_its_address_hosting() {
    let (db, sealer, engine) = (database().await, sealer(), Lagging::new());
    let hosting = Hosting::new(&db, Some(&engine), &sealer);
    let first = organization(&db, "example.test").await;
    let (_, mailbox, issued) = hosted(&hosting, &first, "olivia").await;
    let address = format!("olivia@{}", first.domain);

    // Accepted while the store is away: the message waits in the engine, for the mailbox.
    engine.inner.stall(true);
    let old = delivered(&engine, &[address.clone()], "for the first holder", "what only the first holder may read").await;
    assert_eq!(engine.inner.stored(mailbox, old[0]), None, "the message did not wait");
    hosting.delivery_record(mailbox, old[0], None).await.expect("the delivery is recorded for the mailbox that holds the address now");
    // The mailbox is retired: its credential revoked with the engine's confirmation, then removed, with the engine's word.
    assert!(hosting.credential_revoke(&first.who, mailbox.0, issued.credential.0).await.expect("revoked").confirmed);
    assert_eq!(hosting.mailbox_remove(&first.who, mailbox.0).await.map(|change| change.state), Ok(RevisionState::Active));

    // The same organization, for another member, while the old message still waits: the address is free.
    let another = member(&db, &first.name).await;
    let (same, change) = hosting.mailbox_create(&first.who, &address, another).await.expect("the address of a removed mailbox");
    assert_eq!(change.state, RevisionState::Active);
    assert_ne!(same, mailbox);
    // A second message waits, accepted for this second holder; then that mailbox goes too and the domain changes hands.
    let middle = delivered(&engine, &[address.clone()], "for the second holder", "what only the second holder may read").await;
    hosting.delivery_record(same, middle[0], None).await.expect("recorded");
    assert_eq!(hosting.mailbox_remove(&first.who, same.0).await.map(|change| change.state), Ok(RevisionState::Active));
    hosting.domain_remove(&first.who, &first.domain).await.expect("the domain is removed");
    let mut second = organization(&db, "second.test").await;
    second.domain = first.domain.clone();
    hosting.domain_add(&second.who, &second.domain).await.expect("the domain, for the second organization");
    hosting.domain_verify(&second.who, &DnsProof::synthetic(&second.domain)).await.expect("verified");
    // The organization that has the domain now takes the address, with both messages still waiting.
    let (new, change) = hosting.mailbox_create(&second.who, &address, second.member).await.expect("the address, for the organization that has the domain now");
    assert_eq!(change.state, RevisionState::Active);
    assert!(new != mailbox && new != same);

    // The store is back. Each old message finds its mailbox gone and is returned; nothing is filed anywhere.
    engine.inner.stall(false);
    assert!(engine.inner.holds(new).is_empty(), "mail accepted for an earlier holder is in the new holder's mailbox");
    for delivery in [old[0], middle[0]] {
        for holder in [mailbox, same, new] { assert_eq!(engine.inner.stored(holder, delivery), None) }
        // The new holder can not ask about it, and the first organization learns nothing of the new mailbox through it.
        assert_eq!(hosting.diagnose(&second.who, delivery.0).await.map(|_| ()), Err(because(Refusal::NotFound)));
        assert_eq!(hosting.diagnose(&first.who, delivery.0).await.map(|_| ()), Err(because(Refusal::NotFound)));
    }
    assert_eq!(sqlx::query_as::<_, (String, Uuid)>("SELECT organization, mailbox_id FROM hosted_delivery WHERE id=$1").bind(old[0].0).fetch_all(&db).await.unwrap(), [(first.name.clone(), mailbox.0)],
        "the delivery is no longer recorded for the mailbox that held the address when it was accepted");
    // Mail that is accepted from here on is the new holder's, and waits for the new holder when the store is away.
    let fresh = delivered(&engine, &[address.clone()], "for the new holder", "new content").await;
    assert_eq!(engine.inner.stored(new, fresh[0]), Some(crate::engine::Folder::Inbox));
    engine.inner.stall(true);
    let waiting = delivered(&engine, &[address.clone()], "for the new holder, later", "more new content").await;
    engine.inner.stall(false);
    assert_eq!(engine.inner.holds(new).len(), 2);
    assert_eq!(engine.inner.stored(new, waiting[0]), Some(crate::engine::Folder::Inbox));
}

/// Review of pull request 56, second finding (piece 8c-21). Mail commits what is wanted before the engine is asked, so
/// after a crash its tables hold changes no engine answered for. Engine A's adapter rendered all of them together at
/// its start: one organization's list that is valid and too large to render made the start fail with that list's
/// refusal, which went to whichever intent was replayed first and took that change back. Now what the adapter starts
/// from is the state before every unsettled change; each is then asked for by itself, and a refusal is its own.
#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn an_unsettled_change_is_not_what_the_engine_starts_from_and_its_refusal_is_its_own_organizations_hosting() {
    use crate::engine::a::{self, render};
    let (db, sealer, mut engine) = (database().await, sealer(), Lagging::new());
    let _turn = server_turn(&db).await;
    engine.sized.store(true, Ordering::SeqCst);
    engine.tables = Some(db.clone());
    let hosting = Hosting::new(&db, Some(&engine), &sealer);
    let (first, second) = (organization(&db, "example.test").await, organization(&db, "second.test").await);
    let server = AdmittedServer::synthetic(&format!("org-hosting-server-{}", tag()), Uuid::new_v4());
    hosted(&hosting, &first, "olivia").await;
    let (second_domain, second_mailbox, _) = hosted(&hosting, &second, "sam").await;
    let working = vec!["planted-shared@blocked-organization.test".to_owned()];
    hosting.blocked_organization_set(&first.who, &working).await.expect("a list that fits");
    let key = format!("second-test-{}", tag());
    hosting.dkim_grant(&server, &second.name, &second.domain, &key).await.expect("granted");
    let server_list = hosting.blocked_server(&server).await.expect("the server's list");
    let deployment = render::Deployment { hostname: Domain::parse("mail.example.test").unwrap(), transport: render::Host::parse("postfix").unwrap(), store: render::Host::parse("dovecot").unwrap(),
        filter: render::Host::parse("rspamd").unwrap(), resolver: "192.0.2.53".parse().unwrap(), mail: None };
    let limits = render::Limits::new(a::LIMITS).unwrap();
    let own = [first.name.as_str(), second.name.as_str()];
    let good = a::rendered_from(&db, &deployment, limits, &own).await.expect("what the engine acknowledged renders");

    // The service dies after it committed each change and before the engine heard of it: the first organization's
    // list that is valid and too large, the server's list likewise, and four changes of the second organization
    // that are fine (one at a time: an organization's next change waits for the one before).
    let longest = longest_names(SHARED_ENTRIES_MOST);
    assert!(beyond_the_script_limit(&entries(&longest, SHARED_ENTRIES_MOST).expect("valid entries")));
    hosting.breaking(Some(Step::AfterIntent));
    assert_eq!(hosting.blocked_organization_set(&first.who, &longest).await, Err(because(Refusal::Unavailable)));
    assert_eq!(hosting.blocked_server_set(&server, &longest).await, Err(because(Refusal::Unavailable)));
    let riley = member(&db, &second.name).await;
    let stopped = hosting.mailbox_create(&second.who, &format!("riley@{}", second.domain), riley).await;
    hosting.breaking(None);
    assert_eq!(stopped.map(|_| ()), Err(because(Refusal::Unavailable)));
    assert_eq!(intents(&db, &first.name).await.last().map(|intent| (intent.1.as_str(), intent.2.as_str(), intent.4)), Some(("hosting.blocked.organization.set", "pending", 0)));
    assert_eq!(intents(&db, &second.name).await.last().map(|intent| (intent.1.as_str(), intent.2.as_str(), intent.4)), Some(("hosting.mailbox.create", "pending", 0)));

    // Mail starts again. What the adapter reads renders, and to the revision the engine ran: none of the three
    // unsettled changes is in it. (Before: the start itself failed, as "too large".)
    let started = a::rendered_from(&db, &deployment, limits, &own).await;
    assert_eq!(started.as_ref().map(|revision| revision.hash()), Ok(good.hash()), "what the adapter starts from is not the state the engine acknowledged");
    assert!(!started.unwrap().files().keys().any(|path| path.contains("riley@")));
    // And had it not rendered, no call would have been answered with a refusal of its own change.
    assert_eq!(a::start_refusal(&entries(&longest, SHARED_ENTRIES_MOST).unwrap(), &deployment, limits), Some(Refusal::Unavailable));
    assert_eq!(a::start_refusal(&entries(&working, SHARED_ENTRIES_MOST).unwrap(), &deployment, limits), None);

    // Each unsettled change is asked for by itself. The second organization's is taken, whatever the others are.
    let asked = engine.asked.load(Ordering::SeqCst);
    assert_eq!(hosting.reconcile_of(&second.name).await.map(|reconciled| reconciled.remaining), Ok(0));
    assert_eq!(engine.asked.load(Ordering::SeqCst), asked + 1);
    assert_eq!(intents(&db, &second.name).await.last().map(|intent| (intent.1.as_str(), intent.2.as_str(), intent.4)), Some(("hosting.mailbox.create", "acknowledged", 1)));
    assert_eq!(hosting.mailboxes(&second.who).await.unwrap().len(), 2);
    assert!(audits(&db, &second.name).await.iter().all(|record| record.3 != "refused"), "another organization's refusal is in this organization's audit records");
    // The first organization's list is refused, to the first organization: taken back, with its own audit record.
    assert_eq!(hosting.reconcile_of(&first.name).await.map(|reconciled| reconciled.remaining), Ok(0));
    assert_eq!(intents(&db, &first.name).await.last().map(|intent| (intent.1.as_str(), intent.2.as_str(), intent.4)), Some(("hosting.blocked.organization.set", "refused", 1)));
    assert_eq!(hosting.blocked_organization(&first.who).await.as_ref(), Ok(&working));
    assert_eq!(audits(&db, &first.name).await.last().map(|record| (record.1.as_str(), record.3.as_str())), Some(("hosting.blocked.organization.set", "refused")));
    // The server's, to the server.
    assert_eq!(hosting.reconcile_server().await, Ok(0));
    assert_eq!(hosting.blocked_server(&server).await, Ok(server_list));
    assert_eq!(audits(&db, server.organization()).await.last().map(|record| (record.1.as_str(), record.3.as_str())), Some(("hosting.blocked.server.set", "refused")));

    // The engine was asked, refused, and Mail died before it recorded the refusal: the engine may have the change, for
    // all Mail knows, so it is read with the tables, and they do not render. The adapter then starts from the tables
    // without it, and the refusal is again the first organization's own. A change the engine was asked for and took
    // is part of the start: an engine that runs it makes no revision for it.
    hosting.breaking(Some(Step::AfterEngine));
    assert_eq!(hosting.blocked_organization_set(&first.who, &longest).await, Err(because(Refusal::Unavailable)));
    hosting.breaking(None);
    assert_eq!(intents(&db, &first.name).await.last().map(|intent| (intent.1.as_str(), intent.2.as_str(), intent.3, intent.4)), Some(("hosting.blocked.organization.set", "pending", true, 1)));
    let fallen_back = a::rendered_from(&db, &deployment, limits, &own).await.expect("the tables without the change the engine refused render");
    assert!(fallen_back.files().keys().any(|path| path.contains("riley@")) && !String::from_utf8_lossy(&fallen_back.files()[&format!("dovecot/sieve/domain/{}.sieve", first.domain)]).contains("xn--"));
    assert_eq!(hosting.reconcile_of(&first.name).await.map(|reconciled| reconciled.remaining), Ok(0));
    assert_eq!(intents(&db, &first.name).await.last().map(|intent| (intent.1.as_str(), intent.2.as_str())), Some(("hosting.blocked.organization.set", "refused")));
    assert_eq!(a::rendered_from(&db, &deployment, limits, &own).await.map(|revision| revision.hash()), Ok(fallen_back.hash()));
    hosting.breaking(Some(Step::AfterEngine));
    assert_eq!(hosting.blocked_organization_set(&second.who, &working).await, Err(because(Refusal::Unavailable)));
    hosting.breaking(None);
    let applied = a::rendered_from(&db, &deployment, limits, &own).await.expect("renders");
    assert!(String::from_utf8_lossy(&applied.files()[&format!("dovecot/sieve/domain/{}.sieve", second.domain)]).contains("planted-shared@"), "a change the engine was asked for and took is not in what it starts from");
    assert_eq!(hosting.reconcile_of(&second.name).await.map(|reconciled| reconciled.remaining), Ok(0));
    assert_eq!(a::rendered_from(&db, &deployment, limits, &own).await.map(|revision| revision.hash()), Ok(applied.hash()));

    // Every other kind of change that is committed and not told is left out of the start the same way: a key name, a
    // member's list, a domain, a verification. Each is in Mail's tables, and none in what the adapter reads.
    let settled = a::rendered_from(&db, &deployment, limits, &own).await.expect("the settled state renders");
    assert!(settled.files().keys().any(|path| path.contains("riley@")), "the change that was taken is not rendered");
    let personal = vec!["planted-personal@personal.test".to_owned()];
    let third = organization(&db, "third.test").await;
    hosting.breaking(Some(Step::AfterIntent));
    assert_eq!(hosting.dkim_set(&second.who, &second.domain, Some(&key)).await, Err(because(Refusal::Unavailable)));
    assert_eq!(hosting.blocked_personal_set(&first.who, hosting.mailboxes(&first.who).await.unwrap()[0].id.0, &personal).await, Err(because(Refusal::Unavailable)));
    assert_eq!(hosting.domain_add(&third.who, &third.domain).await.map(|_| ()), Err(because(Refusal::Unavailable)));
    hosting.breaking(None);
    assert_eq!(hosting.dkim(&second.who, &second.domain).await, Ok(Some(key.clone())));
    let all = [first.name.as_str(), second.name.as_str(), third.name.as_str()];
    let unsettled = a::rendered_from(&db, &deployment, limits, &all).await.expect("the state before the unsettled changes renders");
    assert_eq!(unsettled.hash(), settled.hash(), "a change the engine never answered for is part of what it starts from");
    // A withdrawal of access is the exception: it is part of the start from the moment it is committed.
    for organization in [&first, &second, &third] { assert_eq!(hosting.reconcile_of(&organization.name).await.map(|reconciled| reconciled.remaining), Ok(0)); }
    let told = a::rendered_from(&db, &deployment, limits, &all).await.expect("renders");
    assert!(String::from_utf8_lossy(&told.files()["rspamd/rspamd.conf"]).contains(&key) && told.hash() != settled.hash());
    hosting.breaking(Some(Step::AfterIntent));
    assert_eq!(hosting.mailbox_disable(&second.who, second_mailbox.0).await, Err(because(Refusal::Unavailable)));
    hosting.breaking(None);
    let withdrawn = a::rendered_from(&db, &deployment, limits, &all).await.expect("renders");
    assert_ne!(withdrawn.hash(), told.hash(), "a withdrawal of access that is committed is not in what the engine starts from");
    assert!(String::from_utf8_lossy(&withdrawn.files()["postfix/held_recipients"]).contains(&format!("sam@{}", second.domain)));
    let _ = second_domain;
}

/// Review of pull request 56, third finding (piece 8c-21). The name of a DKIM key names an operator secret, and every
/// organization's names are read from one directory. A domain signs only with a key that the server's administrator
/// granted to that domain, and the answer for any other name is the same whether the key is another organization's,
/// another domain's or nobody's: nothing is written, no engine is asked, and nothing says which keys exist.
#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn a_dkim_key_is_named_only_by_the_domain_it_was_granted_to_and_no_answer_says_which_keys_exist_hosting() {
    use crate::engine::a::{self, render};
    let (db, sealer, engine) = (database().await, sealer(), Lagging::new());
    let hosting = Hosting::new(&db, Some(&engine), &sealer);
    let (first, second) = (organization(&db, "example.test").await, organization(&db, "second.test").await);
    let server = AdmittedServer::synthetic(&format!("org-hosting-server-{}", tag()), Uuid::new_v4());
    let (first_domain, _, _) = hosted(&hosting, &first, "olivia").await;
    hosted(&hosting, &second, "sam").await;
    let tag = tag();
    let (granted, nobodys) = (format!("first-key-{tag}"), format!("no-such-key-{tag}"));

    // Without an engine nothing is granted, and a grant is of a domain the organization has, by a name that is one.
    assert_eq!(Hosting::new(&db, None, &sealer).dkim_grant(&server, &first.name, &first.domain, &granted).await, Err(NO_ENGINE));
    assert_eq!(hosting.dkim_grant(&server, &first.name, &second.domain, &granted).await, Err(because(Refusal::NotFound)));
    assert_eq!(hosting.dkim_grant(&server, &first.name, &first.domain, "../key").await, Err(because(Refusal::Invalid)));
    hosting.dkim_grant(&server, &first.name, &first.domain, &granted).await.expect("the key is granted to the first organization's domain");
    hosting.dkim_grant(&server, &first.name, &first.domain, &granted).await.expect("granting again changes nothing");
    assert_eq!(hosting.dkim_grant(&server, &second.name, &second.domain, &granted).await, Err(because(Refusal::Conflict)), "one key for two domains");
    let records = audits(&db, server.organization()).await;
    assert_eq!(records.iter().map(|record| (record.1.as_str(), record.2, record.3.as_str())).collect::<Vec<_>>(), [("hosting.dkim.grant", Some(first_domain), "granted")]);
    for record in rows(&db, server.organization(), true).await { assert!(!record.contains(&granted) && !record.contains(&first.domain), "an audit record holds a value: {record}"); }

    // The second organization names the first's key, and a key that does not exist, for its own domain: one answer,
    // nothing written, no engine asked. The same for the first organization's key that is not granted.
    let before = (snapshot(&db, &first.name).await, snapshot(&db, &second.name).await, engine.asked.load(Ordering::SeqCst));
    let another = hosting.dkim_set(&second.who, &second.domain, Some(&granted)).await;
    let none = hosting.dkim_set(&second.who, &second.domain, Some(&nobodys)).await;
    assert_eq!(another, Err(because(Refusal::NotFound)), "a domain named a key that was granted to another organization's domain");
    assert_eq!(none, another, "the answer says whether the key exists");
    assert_eq!(hosting.dkim_set(&first.who, &first.domain, Some(&nobodys)).await, another);
    assert_eq!((snapshot(&db, &first.name).await, snapshot(&db, &second.name).await, engine.asked.load(Ordering::SeqCst)), before, "a refused key name wrote something or reached the engine");
    assert_eq!(hosting.dkim(&second.who, &second.domain).await, Ok(None));

    // The domain it was granted to names it, and signs with it.
    assert_eq!(hosting.dkim_set(&first.who, &first.domain, Some(&granted)).await.map(|change| change.state), Ok(RevisionState::Active));
    assert_eq!(hosting.dkim(&first.who, &first.domain).await, Ok(Some(granted.clone())));
    let deployment = render::Deployment { hostname: Domain::parse("mail.example.test").unwrap(), transport: render::Host::parse("postfix").unwrap(), store: render::Host::parse("dovecot").unwrap(),
        filter: render::Host::parse("rspamd").unwrap(), resolver: "192.0.2.53".parse().unwrap(), mail: None };
    let limits = render::Limits::new(a::LIMITS).unwrap();
    let signs = || async { String::from_utf8_lossy(&a::rendered_from(&db, &deployment, limits, &[first.name.as_str(), second.name.as_str()]).await.expect("renders").files()["rspamd/rspamd.conf"]).contains(&granted) };
    assert!(signs().await);
    // A grant is not taken back while the domain signs with the key; once signing is off it is, and the name is
    // nobody's again.
    assert_eq!(hosting.dkim_grant_withdraw(&server, &first.name, &first.domain, &granted).await, Err(because(Refusal::Conflict)));
    assert_eq!(hosting.dkim_grant_withdraw(&server, &second.name, &second.domain, &granted).await, Err(because(Refusal::NotFound)));
    // A name that is in Mail's tables without a grant (a row from before the grants) is not what the engine is given.
    sqlx::query("DELETE FROM hosting_dkim_grant WHERE organization=$1 AND key=$2").bind(&first.name).bind(&granted).execute(&db).await.expect("the grant is gone behind the layer's back");
    assert!(!signs().await, "a key that is not granted is rendered");
    hosting.dkim_grant(&server, &first.name, &first.domain, &granted).await.expect("granted again");
    hosting.dkim_set(&first.who, &first.domain, None).await.expect("signing is off");
    hosting.dkim_grant_withdraw(&server, &first.name, &first.domain, &granted).await.expect("the grant is taken back");
    assert_eq!(hosting.dkim_set(&first.who, &first.domain, Some(&granted)).await, Err(because(Refusal::NotFound)));
    assert_eq!(hosting.dkim_grant_withdraw(&server, &first.name, &first.domain, &granted).await, Err(because(Refusal::NotFound)));
}

/// PRD 0093 E-11, piece 8c-15: Mail's own client on a hosted mailbox, through the hosting layer.
pub(super) fn approved(port: u16) -> crate::net::Policy {
    crate::net::Policy::load(serde_json::json!({"providers": [{"id": "hosted-double", "name": "Hosted here",
        "imap": {"host": "engine-double.test", "port": port, "security": "tls"}, "smtp": {"host": "engine-double.test", "port": 587, "security": "starttls"}}]}).to_string().as_bytes()).expect("a policy")
}
type AccountState = (String, Option<String>, bool, bool);
async fn account_state(db: &PgPool, id: Uuid) -> Option<AccountState> {
    sqlx::query_as("SELECT status, status_code, sync_requested, sync_claim IS NOT NULL FROM account WHERE id=$1").bind(id).fetch_optional(db).await.expect("the account")
}
fn stopped(code: &str) -> Option<AccountState> { Some(("disabled".to_owned(), Some(code.to_owned()), false, false)) }
fn running() -> Option<AccountState> { Some(("connected".to_owned(), None, true, false)) }

#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn mails_own_client_is_connected_to_a_hosted_mailbox_by_the_layer_and_stops_when_its_access_ends_hosting() {
    use client::{Connected, NotConnected, CHANGE_PENDING, CREDENTIAL_REVOKED, MAILBOX_DISABLED, MAILBOX_REMOVED};
    let (db, sealer, engine) = (database().await, sealer(), Lagging::new());
    let hosting = Hosting::new(&db, Some(&engine), &sealer);
    let (first, second) = (organization(&db, "example.test").await, organization(&db, "second.test").await);
    let refused = |refusal| Err::<Connected, _>(NotConnected::Refused(because(refusal)));
    hosting.domain_add(&first.who, &first.domain).await.unwrap();
    hosting.domain_verify(&first.who, &DnsProof::synthetic(&first.domain)).await.unwrap();
    let (mailbox, _) = hosting.mailbox_create(&first.who, &format!("olivia@{}", first.domain), first.member).await.unwrap();
    hosting.domain_add(&second.who, &second.domain).await.unwrap();
    hosting.domain_verify(&second.who, &DnsProof::synthetic(&second.domain)).await.unwrap();
    let (other, _) = hosting.mailbox_create(&second.who, &format!("olivia@{}", second.domain), second.member).await.unwrap();
    // An account the member connected to a provider of their own, and one that is disabled for a reason of its own:
    // neither is a hosted mailbox's, and nothing below touches them.
    let (external, paused) = (Uuid::new_v4(), Uuid::new_v4());
    for (id, address, status) in [(external, "olivia@provider.test", "connected"), (paused, "paused@provider.test", "disabled")] {
        sqlx::query("INSERT INTO account (organization,actor,id,display_name,email,provider,imap_host,imap_port,imap_security,smtp_host,smtp_port,smtp_security,username,status,sync_requested)
            VALUES ($1,$2,$3,$4,$4,'custom','imap.provider.test',993,'tls','smtp.provider.test',465,'tls',$4,$5,false)").bind(&first.name).bind(first.member).bind(id).bind(address).bind(status)
            .execute(&db).await.unwrap();
    }
    let untouched = || async {
        assert_eq!(account_state(&db, external).await, Some(("connected".to_owned(), None, false, false)));
        assert_eq!(account_state(&db, paused).await, Some(("disabled".to_owned(), None, false, false)));
    };
    let accounts = |organization: String| { let db = db.clone(); async move { sqlx::query_scalar::<_, i64>("SELECT count(*) FROM account WHERE organization=$1").bind(organization).fetch_one(&db).await.unwrap() } };

    // What is refused writes nothing: no engine, a destination the operator did not approve (none, and the same host
    // at another port), another organization's mailbox, which is the same as one that does not exist, and the server.
    let before = (snapshot(&db, &first.name).await, snapshot(&db, &second.name).await);
    let none = crate::net::Policy::load(br#"{"providers":[]}"#).unwrap();
    assert_eq!(Hosting::new(&db, None, &sealer).account_connect(&first.who, mailbox.0, &approved(993)).await, Err(NotConnected::Refused(NO_ENGINE)));
    assert_eq!(hosting.account_connect(&first.who, mailbox.0, &none).await, Err(NotConnected::NotApproved));
    assert_eq!(hosting.account_connect(&first.who, mailbox.0, &approved(143)).await, Err(NotConnected::NotApproved));
    assert_eq!(hosting.account_connect(&second.who, mailbox.0, &approved(993)).await, refused(Refusal::NotFound));
    assert_eq!(hosting.account_connect(&first.who, other.0, &approved(993)).await, refused(Refusal::NotFound));
    assert_eq!(hosting.account_connect(&first.who, Uuid::new_v4(), &approved(993)).await, refused(Refusal::NotFound));
    assert_eq!((snapshot(&db, &first.name).await, snapshot(&db, &second.name).await), before);
    assert_eq!((accounts(first.name.clone()).await, accounts(second.name.clone()).await), (2, 0));

    // Connected: the account is the member's, under the mailbox's identifier, at the operator's provider, and its
    // sealed secret opens as that account's credential and is the one the engine accepts. Nobody was shown it.
    let connected = hosting.account_connect(&first.who, mailbox.0, &approved(993)).await.expect("connected");
    assert_eq!((connected.account, connected.member, connected.change.state), (mailbox.0, first.member, RevisionState::Active));
    type Row = (String, Uuid, String, String, String, i32, String, String, i32, String, String, String, Vec<u8>, i64);
    let row = || async { sqlx::query_as::<_, Row>("SELECT organization,actor,email,provider,imap_host,imap_port,imap_security,smtp_host,smtp_port,smtp_security,username,sent_copy,sealed_credential,revision
        FROM account WHERE id=$1").bind(mailbox.0).fetch_one(&db).await.unwrap() };
    let made = row().await;
    assert_eq!((made.0.as_str(), made.1, made.2.clone(), made.3.as_str()), (first.name.as_str(), first.member, format!("olivia@{}", first.domain), "hosted-double"));
    assert_eq!((made.4.as_str(), made.5, made.6.as_str(), made.7.as_str(), made.8, made.9.as_str()), ("engine-double.test", 993, "tls", "engine-double.test", 587, "starttls"));
    assert_eq!((made.10.clone(), made.11.as_str()), (mailbox.0.to_string(), "append"));
    assert_eq!(account_state(&db, mailbox.0).await, running());
    let secret = sealer.open(&made.12, &first.name, first.member, mailbox.0).expect("the account's sealed credential");
    assert!(sealer.open(&made.12, &first.name, first.member, external).is_none() && sealer.open(&made.12, &second.name, first.member, mailbox.0).is_none());
    assert!(engine.credential_check(first.who.proof(), mailbox, &secret).await.unwrap().accepted);
    assert!(hosting.credential_check(&first.who, mailbox.0, connected.credential.0, &made.12).await.unwrap().accepted);
    assert!(client::hosted(&db, &first.name, first.member, mailbox.0).await.unwrap() && !client::hosted(&db, &first.name, first.member, external).await.unwrap());
    let records = audits(&db, &first.name).await;
    assert_eq!(records.iter().filter(|record| record.1 == "hosting.account.connect").map(|record| (record.0, record.2, record.3.as_str())).collect::<Vec<_>>(),
        [(first.who.actor(), Some(mailbox.0), "success")]);
    assert!(rows(&db, &first.name, false).await.iter().all(|row| !row.contains(secret.expose())), "the secret is in an intent or an audit record");
    // A mailbox with a credential in use is not connected again, and the account stays as it is.
    assert_eq!(hosting.account_connect(&first.who, mailbox.0, &approved(993)).await, refused(Refusal::Conflict));
    let kept = row().await;
    assert_eq!((kept.12, kept.13), (made.12.clone(), made.13));
    // The other organization connects its own, which nothing below changes.
    hosting.account_connect(&second.who, other.0, &approved(993)).await.expect("the second organization's own");

    // Disabled: the account stops with the reason, in the change's own commit, and gives up a synchronization it held.
    sqlx::query("UPDATE account SET status='syncing', sync_requested=false, sync_claim=gen_random_uuid(), sync_lease_until=clock_timestamp()+interval '1 minute' WHERE id=$1").bind(mailbox.0).execute(&db).await.unwrap();
    hosting.mailbox_disable(&first.who, mailbox.0).await.unwrap();
    assert_eq!(account_state(&db, mailbox.0).await, stopped(MAILBOX_DISABLED));
    assert_eq!(hosting.account_connect(&first.who, mailbox.0, &approved(993)).await, refused(Refusal::Disabled));
    // Restored, but the engine has not put the revision in force: the account does not go on. (A client that went on
    // at Mail's commit met the transport of the revision before, which refused its message for good: hosted run of
    // 3cdbe74.) It goes on when the revision is in force.
    engine.pending.store(true, Ordering::SeqCst);
    assert_eq!(hosting.mailbox_restore(&first.who, mailbox.0).await.unwrap().state, RevisionState::Pending);
    assert_eq!(account_state(&db, mailbox.0).await, stopped(MAILBOX_DISABLED), "the account of a mailbox whose restoring is not in force");
    engine.pending.store(false, Ordering::SeqCst);
    hosting.revisions_confirm(&first.who).await.unwrap();
    hosting.reconcile_of(&first.name).await.unwrap();
    assert_eq!(account_state(&db, mailbox.0).await, running());

    // Revoked: stopped from the commit of the revocation, while the engine has not confirmed it, and after.
    engine.deaf.store(true, Ordering::SeqCst);
    assert!(!hosting.credential_revoke(&first.who, mailbox.0, connected.credential.0).await.unwrap().confirmed);
    assert_eq!(account_state(&db, mailbox.0).await, stopped(CREDENTIAL_REVOKED));
    engine.deaf.store(false, Ordering::SeqCst);
    assert!(hosting.credential_revoke(&first.who, mailbox.0, connected.credential.0).await.unwrap().confirmed);
    assert_eq!(account_state(&db, mailbox.0).await, stopped(CREDENTIAL_REVOKED));
    // Connected again: the same account with another secret. A credential the engine does not take leaves it stopped.
    engine.down.store(true, Ordering::SeqCst);
    assert!(hosting.account_connect(&first.who, mailbox.0, &approved(993)).await.is_err());
    engine.down.store(false, Ordering::SeqCst);
    hosting.reconcile_of(&first.name).await.unwrap();
    assert_eq!(account_state(&db, mailbox.0).await, stopped(CREDENTIAL_REVOKED));
    let again = hosting.account_connect(&first.who, mailbox.0, &approved(993)).await.expect("connected again");
    let renewed = row().await;
    assert_eq!(account_state(&db, mailbox.0).await, running());
    assert!(again.credential != connected.credential && renewed.12 != made.12 && renewed.13 > made.13, "the account was not renewed");
    let fresh = sealer.open(&renewed.12, &first.name, first.member, mailbox.0).expect("the new sealed credential");
    assert!(engine.credential_check(first.who.proof(), mailbox, &fresh).await.unwrap().accepted && !engine.credential_check(first.who.proof(), mailbox, &secret).await.unwrap().accepted);

    // A second member's mailbox. A credential the engine does not take leaves no account behind.
    let ada = member(&db, &first.name).await;
    let (second_box, _) = hosting.mailbox_create(&first.who, &format!("ada@{}", first.domain), ada).await.unwrap();
    engine.down.store(true, Ordering::SeqCst);
    assert_eq!(hosting.account_connect(&first.who, second_box.0, &approved(993)).await, refused(Refusal::Unavailable));
    engine.down.store(false, Ordering::SeqCst);
    assert_eq!(account_state(&db, second_box.0).await, None, "a definite refusal left the account this request made");
    hosting.reconcile_of(&first.name).await.unwrap();
    // An error that is not a refusal: the intent is committed and Mail does not know the outcome, because the
    // service died before the engine was asked, after the engine took the secret, or while the acknowledgement was
    // committed. The account is not deleted on a guess: it stays as committed, with the secret, until the durable
    // result is there. After a restart the reconciler withdraws the credential (it has no secret to offer again),
    // at the engine too, and the account stops with the reason; connecting again renews that account.
    for step in [Step::AfterIntent, Step::AfterEngine, Step::AcknowledgementCommit] {
        hosting.breaking(Some(step));
        assert_eq!(hosting.account_connect(&first.who, second_box.0, &approved(993)).await, refused(Refusal::Unavailable), "{step:?}");
        hosting.breaking(None);
        assert_eq!(account_state(&db, second_box.0).await, stopped(CHANGE_PENDING), "{step:?}: the account of an intent whose outcome is not known waits");
        let kept: Vec<u8> = sqlx::query_scalar("SELECT sealed_credential FROM account WHERE id=$1").bind(second_box.0).fetch_one(&db).await.unwrap();
        let held = sealer.open(&kept, &first.name, ada, second_box.0).expect("the secret the account keeps");
        let taken = engine.credential_check(first.who.proof(), second_box, &held).await.is_ok_and(|sign_in| sign_in.accepted);
        assert_eq!(taken, step != Step::AfterIntent, "{step:?}: whether the engine has the secret");
        assert_eq!(hosting.credentials(&first.who, second_box.0).await.unwrap().last().map(|credential| credential.revoked), Some(None), "{step:?}: not withdrawn on a guess");
        // The restart: another instance of the layer over the same tables and the same engine.
        let restarted = Hosting::new(&db, Some(&engine), &sealer);
        assert_eq!(restarted.reconcile_of(&first.name).await.map(|reconciled| reconciled.remaining), Ok(0), "{step:?}");
        assert_eq!(hosting.credentials(&first.who, second_box.0).await.unwrap().last().map(|credential| credential.revoked), Some(Some(true)), "{step:?}: withdrawn, and confirmed");
        assert!(!engine.credential_check(first.who.proof(), second_box, &held).await.is_ok_and(|sign_in| sign_in.accepted), "{step:?}: the engine still takes a secret Mail withdrew");
        assert_eq!(account_state(&db, second_box.0).await, stopped(CREDENTIAL_REVOKED), "{step:?}: the account after the durable result");
    }
    let hers = hosting.account_connect(&first.who, second_box.0, &approved(993)).await.expect("the second member's");
    assert_eq!((hers.member, account_state(&db, second_box.0).await), (ada, running()));
    // Removed, after its credential is revoked: the account says so and never runs again.
    assert!(hosting.credential_revoke(&first.who, second_box.0, hers.credential.0).await.unwrap().confirmed);
    hosting.mailbox_remove(&first.who, second_box.0).await.unwrap();
    assert_eq!(account_state(&db, second_box.0).await, stopped(MAILBOX_REMOVED));
    // The domain disabled: every account of its mailboxes stops.
    hosting.domain_disable(&first.who, &first.domain).await.unwrap();
    assert_eq!(account_state(&db, mailbox.0).await, stopped(MAILBOX_DISABLED));
    assert_eq!(account_state(&db, second_box.0).await, stopped(MAILBOX_REMOVED));

    // Nothing of this reached an account that is not a hosted mailbox's, or the other organization's.
    untouched().await;
    assert_eq!(account_state(&db, other.0).await, running());

    // E-16, the part that is Mail's: how old the evidence that a member may use Mail can be for Mail's background
    // work. The workers' own condition is asked (`BACKGROUND_AUTHORIZED`: synchronization, snoozed messages, sending,
    // Sent copies). It is 30 days, for the account of a hosted mailbox as for one at a provider. A
    // denial ends both at once, and a new allowed request starts both again.
    let may = |account: Uuid| { let db = db.clone(); async move {
        sqlx::query_scalar::<_, bool>(&format!("SELECT {} FROM account WHERE id=$1", crate::BACKGROUND_AUTHORIZED)).bind(account).fetch_one(&db).await.expect("the workers' condition")
    } };
    let evidence = |minutes: i32, denied: bool| { let (db, first, second, here, there) = (db.clone(), first.name.clone(), second.name.clone(), first.member, second.member); async move {
        sqlx::query("UPDATE actor_access SET authorized_at=clock_timestamp() - make_interval(mins => $1), denied_at=CASE WHEN $2 THEN clock_timestamp() END
            WHERE (organization,actor) IN (($3,$4),($5,$6))").bind(minutes).bind(denied).bind(first).bind(here).bind(second).bind(there).execute(&db).await.expect("the evidence");
    } };
    for (minutes, denied, hosted, at_a_provider) in [(0, false, true, true), (14, false, true, true), (16, false, true, true), (29 * 24 * 60, false, true, true),
        (31 * 24 * 60, false, false, false), (0, true, false, false), (0, false, true, true)] {
        evidence(minutes, denied).await;
        assert_eq!((may(other.0).await, may(external).await), (hosted, at_a_provider), "evidence {minutes} minutes old, denied: {denied} (the hosted mailbox's account, the account at a provider)");
    }
}

/// PRD 0093 E-11, piece 8c-19: the hosting routes over HTTP with an engine selected. Mail's own router on a loopback
/// listener of this test, with the test double as the engine (a deployment can never select it) and everything else
/// as the service has it in the suite: the suite's PostgreSQL, and its Authorization service, which decides every
/// request. tests/run.sh runs this after the settings policy of the suite is installed: Olivia administers org-first
/// and Alice org-second.
const OLIVIA: &str = "46de3c9a-04d8-41ce-a54e-dde67e4dcbac";
const ALICE: &str = "bffffa2f-48e8-4113-9d7c-d0c24c34b64e";
/// A route delegation as a Gateway's, signed by the suite's issuer, for one request (tests/mail.py, `token`).
fn delegation(bundle: &std::path::Path, gateway: &str, organization: &str, member: &str) -> String {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use rustls::pki_types::{PrivateKeyDer, pem::PemObject};
    let key = PrivateKeyDer::from_pem_file(bundle.join("issuer.pem")).expect("the issuer's key of the suite");
    let key = ring::signature::Ed25519KeyPair::from_pkcs8_maybe_unchecked(key.secret_der()).expect("an Ed25519 key");
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("a clock").as_secs();
    let claims = serde_json::json!({"iss": "fixture-issuer", "delegated_by": gateway, "aud": "fp.authorization", "sub": member, "scope": "authorization:check",
        "iat": now, "nbf": now, "exp": now + 5, "jti": Uuid::new_v4().to_string(), "organization_id": organization, "action": "org.fuzzypeanut.mail.mailbox",
        "resource_owner": "org.fuzzypeanut.mail", "resource_type": "platform.route", "resource_id": "mailbox", "capability_version": "1.0.0"});
    let payload = format!("{}.{}", URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","typ":"JWT"}"#), URL_SAFE_NO_PAD.encode(claims.to_string()));
    format!("{payload}.{}", URL_SAFE_NO_PAD.encode(key.sign(payload.as_bytes())))
}
/// Every answer `asked` got, head and body.
static ANSWERED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
/// One request to the listener, as plain HTTP/1.1: the status and the JSON of the answer.
async fn asked(at: std::net::SocketAddr, method: &str, path: &str, token: Option<&str>, revision: Option<i64>, body: Option<serde_json::Value>) -> (u16, serde_json::Value) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let body = body.map(|body| body.to_string()).unwrap_or_default();
    let mut request = format!("{method} {}{path} HTTP/1.1\r\nHost: mail.test\r\nConnection: close\r\nContent-Length: {}\r\n", crate::PREFIX, body.len());
    if !body.is_empty() { request.push_str("Content-Type: application/json\r\n") }
    if let Some(token) = token { request.push_str(&format!("Authorization: Bearer {token}\r\n")) }
    if let Some(revision) = revision { request.push_str(&format!("If-Match: \"{revision}\"\r\n")) }
    let mut stream = tokio::net::TcpStream::connect(at).await.expect("the listener of this test");
    stream.write_all(format!("{request}\r\n{body}").as_bytes()).await.expect("the request");
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).await.expect("the answer");
    let answer = String::from_utf8_lossy(&answer).into_owned();
    ANSWERED.lock().expect("the answers").push(answer.clone());
    let status = answer.split(' ').nth(1).and_then(|status| status.parse().ok()).unwrap_or_else(|| panic!("no status in {answer:?}"));
    let (head, text) = answer.split_once("\r\n\r\n").unwrap_or((answer.as_str(), ""));
    assert!(!head.to_ascii_lowercase().contains("transfer-encoding"), "an answer this test can not read: {head}");
    (status, serde_json::from_str(text).unwrap_or(serde_json::Value::Null))
}

#[tokio::test]
#[ignore = "needs the PostgreSQL and the Authorization service of tests/run.sh, with the settings policy installed"]
async fn the_hosting_routes_answer_over_http_with_an_engine_selected() {
    use serde_json::{Value, json};
    let db = database().await;
    let bundle = PathBuf::from(std::env::var("FP_MAIL_TEST_BUNDLE").expect("FP_MAIL_TEST_BUNDLE"));
    let config: Value = serde_json::from_slice(&fs::read(bundle.join("application.json")).expect("application.json")).expect("a configuration");
    let double = std::sync::Arc::new(Double::new());
    let app = std::sync::Arc::new(crate::App {
        db: db.clone(),
        authorization: fuzzypeanut_sdk::Client::new(config["authorizationOrigin"].as_str().expect("authorizationOrigin"), &fs::read(bundle.join("gateway-ca.crt")).expect("the authority")).expect("the Authorization client"),
        principal: config["workloadIdentity"].as_str().expect("workloadIdentity").to_owned(),
        readiness: std::sync::Arc::new(ring::signature::Ed25519KeyPair::from_pkcs8_maybe_unchecked(&fs::read(bundle.join("readiness.pk8")).expect("the readiness key")).expect("a key")),
        access: crate::background::Platform::AllowsEveryone,
        paused: Default::default(),
        returning: Default::default(),
        policy: approved(993),
        sealer: sealer(),
        syncing: Default::default(),
        wake: tokio::sync::Notify::new(),
        sending: crate::send::Limits::from_env(),
        engine: Some(double.clone() as std::sync::Arc<dyn Engine>),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("a loopback listener");
    let at = listener.local_addr().expect("its address");
    tokio::spawn(async move { axum::serve(listener, crate::router(app)).await.expect("the router serves") });
    let (olivia, alice): (Uuid, Uuid) = (OLIVIA.parse().unwrap(), ALICE.parse().unwrap());
    // The permission that decides these routes counts only on a delegation of the administrative Gateway (platform PRD
    // 0066; FP_SETTINGS_GATEWAY_ISSUER in tests/run.sh).
    let as_olivia = || delegation(&bundle, "fixture-admin-gateway", "org-first", OLIVIA);
    let through_the_workspace = || delegation(&bundle, "fixture-gateway", "org-first", OLIVIA);
    let elsewhere = || delegation(&bundle, "fixture-admin-gateway", "org-second", ALICE);
    let _ = alice;
    let sealer = sealer();

    // The mailbox, by the layer: no route creates a domain or a mailbox yet. The administrator is the one the
    // requests below are admitted for, and the member is herself: Mail knows her from the suite's requests.
    let who = Admitted::synthetic("org-first", olivia);
    let hosting = Hosting::new(&db, Some(&*double), &sealer);
    let domain = format!("h{}.example.test", tag());
    let address = format!("olivia@{domain}");
    let route = |path: &'static str, token: Option<String>, mailbox: Uuid| async move { asked(at, "POST", path, token.as_deref(), None, Some(json!({"mailbox": mailbox}))).await };
    let code = |answer: &(u16, Value)| (answer.0, answer.1["code"].as_str().unwrap_or_default().to_owned());
    let refused = |status: u16, code: &str| (status, code.to_owned());
    const ROUTES: [&str; 4] = ["/accounts/hosted", "/accounts/hosted/disable", "/accounts/hosted/restore", "/accounts/hosted/revoke"];

    // Without a delegation nothing is asked of anyone, and a mailbox nobody has is not found.
    for path in ROUTES {
        assert_eq!(code(&route(path, None, Uuid::new_v4()).await), refused(401, "AUTHENTICATION_REQUIRED"), "{path} without a delegation");
        assert_eq!(code(&route(path, Some(through_the_workspace()), Uuid::new_v4()).await), refused(403, "ACCESS_DENIED"), "{path} for the administrator through the workspace Gateway");
        assert_eq!(code(&route(path, Some(as_olivia()), Uuid::new_v4()).await), refused(404, "NOT_FOUND"), "{path} for no mailbox");
        assert_eq!(code(&asked(at, "POST", path, Some(&as_olivia()), None, Some(json!({"mailbox": "none"}))).await), refused(400, "INVALID_REQUEST"), "{path} with no identifier");
    }
    hosting.domain_add(&who, &domain).await.expect("a domain");
    hosting.domain_verify(&who, &DnsProof::synthetic(&domain)).await.expect("a verified domain");
    let mailbox = hosting.mailbox_create(&who, &address, olivia).await.expect("a mailbox").0.0;

    // Another organization's administrator: not found, on every route, and nothing changes.
    let before = snapshot(&db, "org-first").await;
    for path in ROUTES { assert_eq!(code(&route(path, Some(elsewhere()), mailbox).await), refused(404, "NOT_FOUND"), "{path} from another organization") }
    assert_eq!(snapshot(&db, "org-first").await, before);

    // E-5: a request is one identifier. Configuration text, a file, a script or a command is refused, as another
    // field or as the identifier's value, on every route and also for the administrator, and nothing is written.
    let hostile = ["mynetworks = 0.0.0.0/0", "olivia\nrelayhost = [attacker.test]", "olivia\r\nRCPT TO:<x@attacker.test>", "${env:FP_SECRET}", "{{ secret }}", "$(id)", "require \"vnd.dovecot.execute\";",
        "file:///etc/passwd", "../../secrets/tls/key.pem", "\u{0}", ""];
    for path in ROUTES {
        let mut bodies = vec![json!([mailbox]), json!(mailbox), json!({"mailbox": [mailbox]}), json!({"mailbox": null}), json!({"mailbox": 7}), json!({"mailbox": "x".repeat(200_000)})];
        for text in hostile {
            bodies.push(json!({"mailbox": text}));
            bodies.push(json!({"mailbox": format!("{mailbox}{text} ")}));
            for field in ["configuration", "file", "script", "command", "username", "password", "host", "organization"] { bodies.push(json!({"mailbox": mailbox, field: text})) }
        }
        for body in bodies {
            let answer = asked(at, "POST", path, Some(&as_olivia()), None, Some(body.clone())).await;
            assert_eq!(code(&answer), refused(400, "INVALID_REQUEST"), "{path} took {}", body.to_string().chars().take(200).collect::<String>());
        }
    }
    assert_eq!(snapshot(&db, "org-first").await, before, "a refused request wrote something");

    // Connected: the answer names the account and its member and holds no secret; the member sees the account.
    let connected = route(ROUTES[0], Some(as_olivia()), mailbox).await;
    assert_eq!((connected.0, &connected.1["account"], &connected.1["member"], &connected.1["state"]), (201, &json!(mailbox), &json!(olivia), &json!("active")), "{connected:?}");
    assert_eq!(connected.1.as_object().map(|answer| answer.len()), Some(4), "{connected:?}");
    assert_eq!(code(&route(ROUTES[0], Some(as_olivia()), mailbox).await), refused(409, "CONFLICT"), "connected twice");
    let listed = || async {
        let (status, list) = asked(at, "GET", "/accounts", Some(&as_olivia()), None, None).await;
        assert_eq!(status, 200, "{list}");
        list["items"].as_array().and_then(|items| items.iter().find(|item| item["id"] == json!(mailbox)).cloned()).unwrap_or(Value::Null)
    };
    let seen = listed().await;
    assert_eq!((&seen["email"], &seen["provider"], &seen["status"], &seen["statusCode"], &seen["hasCredential"]), (&json!(address), &json!("hosted-double"), &json!("connected"), &Value::Null, &json!(true)), "{seen}");

    // The member changes the name, and nothing of the connection: not the secret, not the user name.
    let clear = || async {
        let sealed: Vec<u8> = sqlx::query_scalar("SELECT sealed_credential FROM account WHERE id=$1").bind(mailbox).fetch_one(&db).await.expect("the account's sealed credential");
        sealer.open(&sealed, "org-first", olivia, mailbox).expect("the credential opens").expose().to_owned()
    };
    let first_secret = clear().await;
    let settings = |name: &str, more: Value| { let mut body = json!({"displayName": name, "email": address, "provider": "hosted-double", "username": seen["username"]}); body.as_object_mut().unwrap().extend(more.as_object().unwrap().clone()); body };
    let revision = seen["revision"].as_i64().expect("a revision");
    let put = |body: Value, revision: i64| async move { asked(at, "PUT", &format!("/accounts?id={mailbox}"), Some(&as_olivia()), Some(revision), Some(body)).await };
    assert_eq!(code(&put(settings("Olivia", json!({"password": "a secret somebody typed"})), revision).await), refused(409, "HOSTED_ACCOUNT"));
    assert_eq!(code(&put(settings("Olivia", json!({"username": "somebody-else"})), revision).await), refused(409, "HOSTED_ACCOUNT"));
    assert_eq!(listed().await, seen, "a refused change changed the account");
    let renamed = put(settings("Olivia at work", json!({})), revision).await;
    assert_eq!((renamed.0, &renamed.1["displayName"], &renamed.1["status"]), (200, &json!("Olivia at work"), &json!("connected")), "{renamed:?}");

    // Disabled and restored.
    let state = || async { let seen = listed().await; (seen["status"].as_str().unwrap_or_default().to_owned(), seen["statusCode"].as_str().map(str::to_owned)) };
    let disabled = route(ROUTES[1], Some(as_olivia()), mailbox).await;
    assert_eq!((disabled.0, &disabled.1["mailbox"], &disabled.1["state"]), (200, &json!(mailbox), &json!("active")), "{disabled:?}");
    assert_eq!(state().await, ("disabled".to_owned(), Some(client::MAILBOX_DISABLED.to_owned())));
    assert_eq!(code(&route(ROUTES[1], Some(as_olivia()), mailbox).await), refused(409, "CONFLICT"), "disabled twice");
    assert_eq!(code(&route(ROUTES[0], Some(as_olivia()), mailbox).await), refused(409, "HOSTED_MAILBOX_DISABLED"), "connected while disabled");
    assert_eq!(route(ROUTES[2], Some(as_olivia()), mailbox).await.0, 200);
    assert_eq!(code(&route(ROUTES[2], Some(as_olivia()), mailbox).await), refused(409, "CONFLICT"), "restored twice");
    assert_eq!(state().await, ("connected".to_owned(), None));

    // Revoked, and connected again.
    let revoked = route(ROUTES[3], Some(as_olivia()), mailbox).await;
    assert_eq!((revoked.0, &revoked.1["confirmed"]), (200, &json!(true)), "{revoked:?}");
    assert_eq!(state().await, ("disabled".to_owned(), Some(client::CREDENTIAL_REVOKED.to_owned())));
    assert_eq!(code(&route(ROUTES[3], Some(as_olivia()), mailbox).await), refused(409, "CONFLICT"), "revoked twice");
    assert_eq!(route(ROUTES[0], Some(as_olivia()), mailbox).await.0, 201, "connected again");
    assert_eq!(state().await, ("connected".to_owned(), None));

    // An older change of the mailbox (a restoration) is committed and the engine is away: the mailbox is not disabled
    // again, nothing is written, and the answer names the way out. That way is open: the access is revoked at once.
    assert_eq!(route(ROUTES[1], Some(as_olivia()), mailbox).await.0, 200);
    hosting.breaking(Some(Step::AfterIntent));
    assert_eq!(hosting.mailbox_restore(&who, mailbox).await, Err(because(Refusal::Unavailable)));
    hosting.breaking(None);
    double.arrange(crate::engine::double::Condition::Unreachable, true);
    let waits = route(ROUTES[0], Some(as_olivia()), mailbox).await;
    assert_eq!(code(&waits), refused(503, "HOSTING_CHANGE_WAITS"), "connected while the restoration waits");
    assert!(waits.1["message"].as_str().is_some_and(|message| message.contains("was not connected") && message.contains("engine can be reached")), "{waits:?}");
    // The first request that finds the restoration marks it as one the engine may have heard of (`asking`). That is a mark
    // on the older change; the disabling itself writes nothing, which a request after it shows whole.
    let before = snapshot(&db, "org-first").await;
    let waits = route(ROUTES[1], Some(as_olivia()), mailbox).await;
    assert_eq!(code(&waits), refused(503, "HOSTING_CHANGE_WAITS"));
    assert!(waits.1["message"].as_str().is_some_and(|message| message.contains("was not disabled") && message.contains("revoke its credential")), "{waits:?}");
    assert_eq!(snapshot(&db, "org-first").await, before, "a disabling that waits wrote something");
    assert!(!hosting.mailboxes(&who).await.unwrap().iter().find(|held| held.id.0 == mailbox).expect("the mailbox").disabled);
    let revoked = route(ROUTES[3], Some(as_olivia()), mailbox).await;
    assert_eq!((revoked.0, &revoked.1["confirmed"]), (200, &json!(false)), "{revoked:?}");
    assert_eq!(state().await, ("disabled".to_owned(), Some(client::CREDENTIAL_REVOKED.to_owned())));
    double.arrange(crate::engine::double::Condition::Unreachable, false);
    let revoked = route(ROUTES[3], Some(as_olivia()), mailbox).await;
    assert_eq!((revoked.0, &revoked.1["confirmed"]), (200, &json!(true)), "asked again: {revoked:?}");
    assert_eq!(route(ROUTES[0], Some(as_olivia()), mailbox).await.0, 201, "connected again after the way out");
    assert_eq!(state().await, ("connected".to_owned(), None));

    // Each change is in the audit under the administrator Authorization admitted, with the mailbox and no content.
    let records: Vec<(Uuid, String)> = sqlx::query_as("SELECT actor, action FROM mail_audit WHERE organization='org-first' AND target=$1 ORDER BY id").bind(mailbox).fetch_all(&db).await.unwrap();
    assert!(records.iter().all(|record| record.0 == olivia), "{records:?}");
    for (action, least) in [("hosting.account.connect", 2), ("hosting.mailbox.disable", 2), ("hosting.mailbox.restore", 2), ("hosting.credential.revoke", 2), ("hosting.credential.issue", 4), ("account.update", 1)] {
        assert!(records.iter().filter(|record| record.1 == action).count() >= least, "{action}: {records:?}");
    }

    // E-6: neither secret the mailbox had, nor a hash of one, is in an answer of this test or in what the tables hold
    // of the organization's audit, intents and revisions. The search finds what it looks for: the member's address.
    let second_secret = clear().await;
    assert_ne!(first_secret, second_secret, "connected again with the credential that was revoked");
    let kept: String = sqlx::query_scalar("SELECT coalesce(string_agg(x, E'\\n'), '') FROM (SELECT to_jsonb(t)::text x FROM mail_audit t WHERE organization='org-first'
        UNION ALL SELECT to_jsonb(t)::text FROM hosting_intent t WHERE organization='org-first' UNION ALL SELECT to_jsonb(t)::text FROM hosting_intent_before t WHERE organization='org-first'
        UNION ALL SELECT to_jsonb(t)::text FROM hosting_revision t WHERE organization='org-first') s").fetch_one(&db).await.expect("what the tables hold");
    let answered = ANSWERED.lock().expect("the answers").join("\n");
    assert!(answered.contains(&address) && kept.contains(&mailbox.to_string()), "the search reads the wrong text");
    for (what, text) in [("an answer", &answered), ("the audit, an intent or a revision", &kept)] {
        for secret in [first_secret.as_str(), second_secret.as_str(), "$argon2", "PRIVATE KEY"] { assert!(!text.contains(secret), "{what} holds a credential, its hash or a key") }
    }

    // The suite goes on after this test: the member removes the account, and the administrator ends the mailbox.
    let last = listed().await["revision"].as_i64().expect("a revision");
    assert_eq!(asked(at, "DELETE", &format!("/accounts?id={mailbox}"), Some(&as_olivia()), Some(last), None).await.0, 200);
    assert_eq!(listed().await, Value::Null);
    assert_eq!(route(ROUTES[3], Some(as_olivia()), mailbox).await.0, 200, "the credential nobody holds is revoked");
}
