//! Tests of the hosting state (PRD 0093) against the test double. Those marked ignored need the PostgreSQL of
//! tests/run.sh, migrated by Mail itself, and connect to it as Mail does: over TLS, as the runtime role. tests/run.sh
//! runs them in the service suite; `docker build --target test .` runs the others.

use std::{borrow::Cow, fs, path::PathBuf, sync::atomic::{AtomicBool, AtomicU64, Ordering}, time::Duration};
use sqlx::{migrate::Migrator, postgres::{PgConnectOptions, PgPoolOptions, PgSslMode}};
use super::*;
use crate::engine::{Accepted, Address, Asked, Blocked, Description, Entry, Inbound, KeyReference, Operation, Outbound, PartStatus, Quota, Receipt, Revocation, Sensitivity,
    double::{Double, Fault}};

const NO_ENGINE: Refused = Refused::NoEngine;
fn because(refusal: Refusal) -> Refused { Refused::Because(refusal) }
fn sealer() -> Sealer { Sealer::new(&[7; 32]).expect("a key") }
fn tag() -> String { Uuid::new_v4().simple().to_string()[..12].to_owned() }

/// The Mail database of tests/run.sh, as the runtime role.
async fn database() -> PgPool {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let bundle = PathBuf::from(std::env::var("FP_MAIL_TEST_BUNDLE").expect("FP_MAIL_TEST_BUNDLE names the workload bundle of tests/run.sh"));
    let config: serde_json::Value = serde_json::from_slice(&fs::read(bundle.join("application.json")).expect("application.json")).expect("a configuration");
    let options = config["databaseUrl"].as_str().expect("databaseUrl").parse::<PgConnectOptions>().expect("a database URL")
        .ssl_mode(PgSslMode::VerifyFull).ssl_root_cert(bundle.join("gateway-ca.crt"));
    PgPoolOptions::new().max_connections(4).connect_with(options).await.expect("the Mail database")
}

/// A synthetic organization with an administrator, one member Mail knows as authorized, and a domain name of its own.
struct Organization { who: Admitted, name: String, domain: String, member: Uuid }
async fn member(db: &PgPool, organization: &str) -> Uuid {
    let member = Uuid::new_v4();
    sqlx::query("INSERT INTO actor_access (organization,actor,authorized_at) VALUES ($1,$2,clock_timestamp())").bind(organization).bind(member)
        .execute(db).await.expect("a member");
    member
}
async fn organization(db: &PgPool, under: &str) -> Organization {
    let tag = tag();
    let name = format!("org-hosting-{tag}");
    Organization { who: Admitted::synthetic(&name, Uuid::new_v4()), member: member(db, &name).await, domain: format!("h{tag}.{under}"), name }
}

/// Everything Mail holds for an organization's hosting, with its audit records, as one digest.
async fn snapshot(db: &PgPool, organization: &str) -> String {
    sqlx::query_scalar("SELECT coalesce(md5(string_agg(x, '|' ORDER BY x)), 'nothing') FROM (
        SELECT 'organization' || to_jsonb(t)::text x FROM hosting_organization t WHERE organization=$1
        UNION ALL SELECT 'domain' || to_jsonb(t)::text FROM hosted_domain t WHERE organization=$1
        UNION ALL SELECT 'mailbox' || to_jsonb(t)::text FROM hosted_mailbox t WHERE organization=$1
        UNION ALL SELECT 'credential' || to_jsonb(t)::text FROM hosted_credential t WHERE organization=$1
        UNION ALL SELECT 'revision' || to_jsonb(t)::text FROM hosting_revision t WHERE organization=$1
        UNION ALL SELECT 'delivery' || to_jsonb(t)::text FROM hosted_delivery t WHERE organization=$1
        UNION ALL SELECT 'blocked' || to_jsonb(t)::text FROM hosted_blocked_organization t WHERE organization=$1
        UNION ALL SELECT 'personal' || to_jsonb(t)::text FROM hosted_blocked_personal t WHERE organization=$1
        UNION ALL SELECT 'audit' || to_jsonb(t)::text FROM mail_audit t WHERE organization=$1) s").bind(organization).fetch_one(db).await.expect("a snapshot")
}
/// Every row Mail holds for the organization's hosting, and every audit record, as text.
async fn rows(db: &PgPool, organization: &str, audit_only: bool) -> Vec<String> {
    sqlx::query_scalar("SELECT x FROM (
        SELECT to_jsonb(t)::text x, false audit FROM hosted_domain t WHERE organization=$1
        UNION ALL SELECT to_jsonb(t)::text, false FROM hosted_mailbox t WHERE organization=$1
        UNION ALL SELECT to_jsonb(t)::text, false FROM hosted_credential t WHERE organization=$1
        UNION ALL SELECT to_jsonb(t)::text, false FROM hosting_revision t WHERE organization=$1
        UNION ALL SELECT to_jsonb(t)::text, false FROM hosted_delivery t WHERE organization=$1
        UNION ALL SELECT to_jsonb(t)::text, true FROM mail_audit t WHERE organization=$1) s WHERE audit OR NOT $2")
        .bind(organization).bind(audit_only).fetch_all(db).await.expect("rows")
}
type Record = (Uuid, String, Option<Uuid>, String, Option<i64>);
async fn audits(db: &PgPool, organization: &str) -> Vec<Record> {
    sqlx::query_as("SELECT actor,action,target,outcome,revision FROM mail_audit WHERE organization=$1 ORDER BY id").bind(organization).fetch_all(db).await.expect("audit records")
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

/// An engine that is the test double, slowed down on request: its changes stay pending until released, and it can
/// stop answering revocations.
struct Lagging { inner: Double, pending: AtomicBool, held: AtomicU64, deaf: AtomicBool }
impl Lagging {
    fn new() -> Lagging { Lagging { inner: Double::new(), pending: AtomicBool::new(false), held: AtomicU64::new(0), deaf: AtomicBool::new(false) } }
    fn lag<'a>(&'a self, asked: Asked<'a, Change>) -> Asked<'a, Change> {
        Box::pin(async move {
            let change = asked.await?;
            if self.pending.load(Ordering::SeqCst) { return Ok(Change { state: RevisionState::Pending, ..change }) }
            self.held.store(change.revision, Ordering::SeqCst);
            Ok(change)
        })
    }
}
impl Engine for Lagging {
    fn describe(&self) -> Description { self.inner.describe() }
    fn unsupported(&self) -> Vec<Operation> { self.inner.unsupported() }
    fn domain_add<'a>(&'a self, who: &'a Checked, domain: &'a Domain) -> Asked<'a, Change> { self.lag(self.inner.domain_add(who, domain)) }
    fn domain_verify<'a>(&'a self, who: &'a Checked, domain: &'a Domain) -> Asked<'a, Change> { self.lag(self.inner.domain_verify(who, domain)) }
    fn domain_disable<'a>(&'a self, who: &'a Checked, domain: &'a Domain) -> Asked<'a, Change> { self.lag(self.inner.domain_disable(who, domain)) }
    fn domain_remove<'a>(&'a self, who: &'a Checked, domain: &'a Domain) -> Asked<'a, Change> { self.lag(self.inner.domain_remove(who, domain)) }
    fn mailbox_create<'a>(&'a self, who: &'a Checked, mailbox: &'a Mailbox) -> Asked<'a, Change> { self.lag(self.inner.mailbox_create(who, mailbox)) }
    fn mailbox_disable<'a>(&'a self, who: &'a Checked, mailbox: MailboxId) -> Asked<'a, Change> { self.lag(self.inner.mailbox_disable(who, mailbox)) }
    fn mailbox_restore<'a>(&'a self, who: &'a Checked, mailbox: MailboxId) -> Asked<'a, Change> { self.lag(self.inner.mailbox_restore(who, mailbox)) }
    fn mailbox_remove<'a>(&'a self, who: &'a Checked, mailbox: MailboxId) -> Asked<'a, Change> { self.lag(self.inner.mailbox_remove(who, mailbox)) }
    fn alias_set<'a>(&'a self, who: &'a Checked, address: &'a Address, mailboxes: &'a [MailboxId]) -> Asked<'a, Change> { self.lag(self.inner.alias_set(who, address, mailboxes)) }
    fn alias_remove<'a>(&'a self, who: &'a Checked, address: &'a Address) -> Asked<'a, Change> { self.lag(self.inner.alias_remove(who, address)) }
    fn credential_issue<'a>(&'a self, who: &'a Checked, mailbox: MailboxId, credential: CredentialId, secret: &'a Credential) -> Asked<'a, Change> {
        self.lag(self.inner.credential_issue(who, mailbox, credential, secret))
    }
    fn credential_check<'a>(&'a self, who: &'a Checked, mailbox: MailboxId, secret: &'a Credential) -> Asked<'a, SignIn> { self.inner.credential_check(who, mailbox, secret) }
    fn credential_revoke<'a>(&'a self, who: &'a Checked, mailbox: MailboxId, credential: CredentialId) -> Asked<'a, Revocation> {
        if self.deaf.load(Ordering::SeqCst) { return Box::pin(std::future::ready(Err(Refusal::Unavailable))) }
        self.inner.credential_revoke(who, mailbox, credential)
    }
    fn quota_set<'a>(&'a self, who: &'a Checked, mailbox: MailboxId, limit_bytes: u64) -> Asked<'a, Change> { self.lag(self.inner.quota_set(who, mailbox, limit_bytes)) }
    fn quota_read<'a>(&'a self, who: &'a Checked, mailbox: MailboxId) -> Asked<'a, Quota> { self.inner.quota_read(who, mailbox) }
    fn receive<'a>(&'a self, mail: &'a Inbound) -> Asked<'a, Receipt> { self.inner.receive(mail) }
    fn submit<'a>(&'a self, who: &'a Checked, mail: &'a Outbound) -> Asked<'a, Receipt> { self.inner.submit(who, mail) }
    fn imap_access<'a>(&'a self, who: &'a Checked, mailbox: MailboxId) -> Asked<'a, crate::engine::Access> { self.inner.imap_access(who, mailbox) }
    fn spam_sensitivity_set<'a>(&'a self, who: &'a crate::engine::ServerChecked, sensitivity: Sensitivity) -> Asked<'a, Change> { self.lag(self.inner.spam_sensitivity_set(who, sensitivity)) }
    fn blocked_senders_set<'a>(&'a self, list: Blocked<'a>, entries: &'a [Entry]) -> Asked<'a, Change> { self.lag(self.inner.blocked_senders_set(list, entries)) }
    fn dkim_set<'a>(&'a self, who: &'a Checked, domain: &'a Domain, key: Option<&'a KeyReference>) -> Asked<'a, Change> { self.lag(self.inner.dkim_set(who, domain, key)) }
    fn status<'a>(&'a self, reach: Reach<'a>) -> Asked<'a, Status> {
        Box::pin(async move {
            let mut status = self.inner.status(reach).await?;
            if self.pending.load(Ordering::SeqCst) {
                let held = self.held.load(Ordering::SeqCst);
                status.pending_revision = Some(status.active_revision);
                status.active_revision = held;
                status.parts = status.parts.into_iter().map(|part| PartStatus { revision: held, ..part }).collect();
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
    assert!(in_force(&status(5, None, [5, 5, 5], true), 4));
    assert!(in_force(&status(4, Some(5), [4, 4, 4], true), 4));
    assert!(!in_force(&status(3, None, [3, 3, 3], true), 4), "an older revision is active");
    assert!(!in_force(&status(3, Some(4), [3, 3, 3], true), 4), "pending is not in force");
    assert!(!in_force(&status(4, None, [4, 3, 4], true), 4), "one part runs another revision");
    assert!(!in_force(&status(4, None, [4, 4, 4], false), 4), "the engine is not healthy");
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
    assert_eq!(double.status(Reach::Organization(&Checked::after(who.actor()))).await.unwrap().active_revision, 0);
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

    // The engine refuses what Mail's own tables allow: an engine that does not hold this organization's state.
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
    assert_eq!((snapshot(&db, &first.name).await, hosting.revisions(&first.who).await.unwrap()), before, "the engine refused and Mail wrote something");
    // The engine itself was not changed by any of it.
    assert!(hosting.credential_check(&first.who, mailbox.0, issued.credential.0, &issued.sealed).await.unwrap().accepted);
}

#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn every_accepted_operation_writes_one_audit_record_without_content() {
    let (db, sealer, double) = (database().await, sealer(), Double::new());
    let hosting = Hosting::new(&db, Some(&double), &sealer);
    let first = organization(&db, "example.test").await;
    let admin = first.who.actor().id;
    let mut expected: Vec<Record> = Vec::new();
    macro_rules! audited {
        ($action:expr, $target:expr, $outcome:expr, $revision:expr) => {
            expected.push((admin, $action.to_owned(), $target, $outcome.to_owned(), $revision));
            assert_eq!(audits(&db, &first.name).await, expected, "after {}", $action);
        };
    }
    let address = format!("planted-local-part@{}", first.domain);
    let (domain, change) = hosting.domain_add(&first.who, &first.domain).await.unwrap();
    assert_eq!(change, Changed { revision: 1, state: RevisionState::Active });
    audited!("hosting.domain.add", Some(domain), "active", Some(1));
    hosting.domain_verify(&first.who, &DnsProof::synthetic(&first.domain)).await.unwrap();
    audited!("hosting.domain.verify", Some(domain), "active", Some(2));
    let (mailbox, _) = hosting.mailbox_create(&first.who, &address, first.member).await.unwrap();
    audited!("hosting.mailbox.create", Some(mailbox.0), "active", Some(3));
    let issued = hosting.credential_issue(&first.who, mailbox.0).await.unwrap();
    audited!("hosting.credential.issue", Some(mailbox.0), "active", Some(4));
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
    audited!("hosting.mailbox.disable", Some(mailbox.0), "active", Some(5));
    hosting.mailbox_restore(&first.who, mailbox.0).await.unwrap();
    audited!("hosting.mailbox.restore", Some(mailbox.0), "active", Some(6));
    assert_eq!(hosting.credential_revoke(&first.who, mailbox.0, issued.credential.0).await, Ok(Revoked { confirmed: true, revision: 7 }));
    audited!("hosting.credential.revoke", Some(mailbox.0), "confirmed", Some(7));
    assert!(!hosting.credential_check(&first.who, mailbox.0, issued.credential.0, &issued.sealed).await.unwrap().accepted);
    audited!("hosting.credential.check", Some(mailbox.0), "refused", None);
    assert_eq!(hosting.revisions_confirm(&first.who).await.unwrap().active.map(|active| active.revision), Some(7));
    audited!("hosting.revision.confirm", None, "active", Some(7));
    hosting.mailbox_remove(&first.who, mailbox.0).await.unwrap();
    audited!("hosting.mailbox.remove", Some(mailbox.0), "active", Some(8));
    hosting.domain_disable(&first.who, &first.domain).await.unwrap();
    audited!("hosting.domain.disable", Some(domain), "active", Some(9));
    hosting.domain_remove(&first.who, &first.domain).await.unwrap();
    audited!("hosting.domain.remove", Some(domain), "active", Some(10));
    // Reading Mail's own tables asks no engine and writes no record.
    hosting.domains(&first.who).await.unwrap();
    hosting.mailboxes(&first.who).await.unwrap();
    hosting.credentials(&first.who, mailbox.0).await.unwrap();
    hosting.revisions(&first.who).await.unwrap();
    assert_eq!(audits(&db, &first.name).await, expected);
    assert_eq!(expected.len(), 15);

    // No audit record holds an address, a domain name, a credential, a hash, message content or the engine's name.
    let secret = sealer.open(&issued.sealed, &first.name, first.member, mailbox.0).expect("the sealed credential");
    let (scheme, hash): (String, String) = sqlx::query_as("SELECT scheme,hash FROM hosted_credential WHERE id=$1").bind(issued.credential.0).fetch_one(&db).await.unwrap();
    assert_eq!(scheme, SCHEME);
    assert!(hash.starts_with("$argon2id$v=19$m=65536,t=3,p=1$") && verified(&secret, &hash), "the stored hash is the salted hash of the secret");
    let (salt, digest) = hash.rsplit_once('$').map(|(rest, digest)| (rest.rsplit_once('$').unwrap().1.to_owned(), digest.to_owned())).unwrap();
    let secrets = [secret.expose().to_owned(), hex(secret.expose().as_bytes()), URL_SAFE_NO_PAD.encode(secret.expose())];
    let content = ["PLANTED-SUBJECT-7c1e", "PLANTED-BODY-93ab", "peer@peer.test"];
    for record in rows(&db, &first.name, true).await {
        for planted in secrets.iter().map(String::as_str).chain(content).chain(["planted-local-part", first.domain.as_str(), "@", &hash, &digest, &salt, "argon2", "test-double", "4bG7Yz1q2Rz"]) {
            assert!(!record.contains(planted), "an audit record holds {planted}: {record}");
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
    let checked = Checked::after(first.who.actor());
    let secret = sealer.open(&issued.sealed, &first.name, first.member, mailbox.0).expect("the sealed credential");
    // What the engine itself says, asked directly with the secret: Mail's own refusal is not the evidence here.
    let engine_accepts = || async { engine.credential_check(&checked, mailbox, &secret).await.unwrap().accepted };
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
    assert_eq!(recorded().await, (true, Some(first.who.actor().id), false, Some(5)));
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
    assert_eq!(recorded().await, (true, Some(first.who.actor().id), true, Some(5)));
    assert!(!engine_accepts().await, "the revocation took effect at the engine");
    assert_eq!(hosting.credentials(&first.who, mailbox.0).await.unwrap(), [HostedCredential { id: issued.credential, revoked: Some(true) }]);
    let revisions = hosting.revisions(&first.who).await.unwrap();
    assert_eq!((revisions.target.as_ref().map(|r| r.revision), revisions.pending.clone(), revisions.active.as_ref().map(|r| r.revision)), (Some(7), None, Some(7)));
    let records = audits(&db, &first.name).await;
    assert_eq!(records.len(), audits_before + 1);
    assert_eq!(records.iter().filter(|record| record.1 == "hosting.credential.revoke").map(|record| (record.3.as_str(), record.4)).collect::<Vec<_>>(),
        [("unconfirmed", Some(5)), ("confirmed", Some(5))]);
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
    let numbers = |revisions: Revisions| (revisions.target.map(|r| r.revision), revisions.pending.map(|r| r.revision), revisions.active.map(|r| r.revision));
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
        ("hosting.domain.add".to_owned(), "active".to_owned(), Some(1)), ("hosting.domain.verify".to_owned(), "pending".to_owned(), Some(2)),
        ("hosting.mailbox.create".to_owned(), "pending".to_owned(), Some(3)), ("hosting.revision.confirm".to_owned(), "pending".to_owned(), Some(1)),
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
    let hosting = Hosting::new(&db, Some(&double), &sealer);
    let (first, second) = (organization(&db, "example.test").await, organization(&db, "second.test").await);
    // The server's administrator, in an organization of its own so that its audit records can be told apart.
    let server = AdmittedServer::synthetic(&format!("org-hosting-server-{}", tag()), Uuid::new_v4());
    let (first_domain, first_mailbox, _) = hosted(&hosting, &first, "olivia").await;
    let (_, second_mailbox, _) = hosted(&hosting, &second, "sam").await;
    let list = |entries: &[&str]| entries.iter().map(|entry| (*entry).to_owned()).collect::<Vec<String>>();
    let (server_list, shared, personal, other) = (list(&["planted-server@blocked-server.test", "blocked-server.test"]), list(&["planted-shared@blocked-organization.test"]),
        list(&["planted-personal@personal.test", "personal.test"]), list(&["planted-second@blocked-second.test"]));
    let hash = |revisions: Revisions| revisions.target.expect("a revision").hash;

    // A refusal writes nothing: values that are not of their type, things that do not exist, another organization's, and an engine that can not.
    let before = (snapshot(&db, &first.name).await, snapshot(&db, &second.name).await, snapshot(&db, &server.actor().organization).await);
    for invalid in [list(&["Planted@Example.test"]), list(&["a b@example.test"]), list(&["x@example.test\nrequire \"vnd.dovecot.execute\";"]), list(&["twice@example.test", "twice@example.test"]), list(&[""]),
        (0..=SHARED_ENTRIES_MOST).map(|n| format!("s{n}@many.test")).collect()] {
        assert_eq!(hosting.blocked_organization_set(&first.who, &invalid).await, Err(because(Refusal::Invalid)), "{:?}", invalid.first());
        assert_eq!(hosting.blocked_server_set(&server, &invalid).await, Err(because(Refusal::Invalid)), "{:?}", invalid.first());
        assert_eq!(hosting.blocked_personal_set(&first.who, first_mailbox.0, &invalid).await, Err(because(Refusal::Invalid)), "{:?}", invalid.first());
    }
    assert_eq!(hosting.blocked_personal_set(&first.who, first_mailbox.0, &(0..=PERSONAL_ENTRIES_MOST).map(|n| format!("p{n}@many.test")).collect::<Vec<_>>()).await, Err(because(Refusal::Invalid)));
    for invalid in ["-key", "Key", "key.pem", "../key", "key\n", ""] { assert_eq!(hosting.dkim_set(&first.who, &first.domain, Some(invalid)).await, Err(because(Refusal::Invalid)), "{invalid:?}"); }
    assert_eq!(hosting.dkim_set(&first.who, "unknown.example.test", Some("example-test-2026")).await, Err(because(Refusal::NotFound)));
    assert_eq!(hosting.blocked_personal_set(&first.who, Uuid::new_v4(), &personal).await, Err(because(Refusal::NotFound)));
    // One organization can not read or change another's lists or key names.
    assert_eq!(hosting.blocked_personal_set(&second.who, first_mailbox.0, &other).await, Err(because(Refusal::NotFound)));
    assert_eq!(hosting.blocked_personal(&second.who, first_mailbox.0).await, Err(because(Refusal::NotFound)));
    assert_eq!(hosting.dkim_set(&second.who, &first.domain, Some("second-test-2026")).await, Err(because(Refusal::NotFound)));
    assert_eq!(hosting.dkim(&second.who, &first.domain).await, Err(because(Refusal::NotFound)));
    let unable = Double::without(&[Operation::Spam, Operation::BlockedSenders, Operation::Dkim]);
    let refusing = Hosting::new(&db, Some(&unable), &sealer);
    assert_eq!(refusing.sensitivity_set(&server, Sensitivity::High).await, Err(because(Refusal::Unsupported)));
    assert_eq!(refusing.blocked_server_set(&server, &server_list).await, Err(because(Refusal::Unsupported)));
    assert_eq!(refusing.blocked_organization_set(&first.who, &shared).await, Err(because(Refusal::Unsupported)));
    assert_eq!(Hosting::new(&db, None, &sealer).sensitivity_set(&server, Sensitivity::High).await, Err(NO_ENGINE));
    assert_eq!(Hosting::new(&db, None, &sealer).blocked_organization(&first.who).await, Err(NO_ENGINE));
    assert_eq!((snapshot(&db, &first.name).await, snapshot(&db, &second.name).await, snapshot(&db, &server.actor().organization).await), before, "a refused change wrote something");
    assert_eq!(snapshot(&db, &server.actor().organization).await, "nothing");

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
            _ => hosting.dkim_set(&first.who, &first.domain, Some("example-test-2026")).await.expect("the key is named"),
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
    assert_eq!(hosting.dkim(&first.who, &first.domain).await, Ok(Some("example-test-2026".to_owned())));
    assert_eq!(hosting.dkim(&second.who, &second.domain).await, Ok(None));
    let admin = first.who.actor().id;
    let first_audits = audits(&db, &first.name).await;
    assert_eq!(first_audits[4..], [(admin, "hosting.blocked.organization.set".to_owned(), None, "active".to_owned(), Some(5)),
        (admin, "hosting.blocked.personal.set".to_owned(), Some(first_mailbox.0), "active".to_owned(), Some(6)), (admin, "hosting.dkim.set".to_owned(), Some(first_domain), "active".to_owned(), Some(7))]);
    assert_eq!(audits(&db, &server.actor().organization).await, [(server.actor().id, "hosting.sensitivity.set".to_owned(), None, "active".to_owned(), Some(high.revision as i64)),
        (server.actor().id, "hosting.blocked.server.set".to_owned(), None, "active".to_owned(), Some(listed.revision as i64))]);
    for organization in [&first.name, &second.name, &server.actor().organization] {
        for record in rows(&db, organization, true).await {
            for planted in ["planted-", "blocked-server.test", "personal.test", "example-test-2026", "high"] { assert!(!record.contains(planted), "an audit record holds a value: {record}"); }
        }
    }
    // The schema itself keeps a member's list in the mailbox's own organization.
    let crossed = sqlx::query("INSERT INTO hosted_blocked_personal (organization,mailbox_id,position,entry) VALUES ($1,$2,0,'x@example.test')").bind(&second.name).bind(first_mailbox.0).execute(&db).await;
    assert!(crossed.is_err(), "a list of one organization names a mailbox of another");

    // A restart of Mail: what the adapter of Engine A reads from these tables renders to the revision of the values that were set.
    let deployment = render::Deployment { hostname: Domain::parse("mail.example.test").unwrap(), transport: render::Host::parse("postfix").unwrap(), store: render::Host::parse("dovecot").unwrap(),
        filter: render::Host::parse("rspamd").unwrap(), resolver: "192.0.2.53".parse().unwrap() };
    let limits = render::Limits::new(a::LIMITS).unwrap();
    let entries = |list: &[String]| list.iter().map(|entry| Entry::parse(entry).unwrap()).collect::<Vec<_>>();
    let mut organizations = Vec::new();
    for (organization, mailbox, local, key, blocked, own) in [(&first, first_mailbox, "olivia", Some("example-test-2026"), &shared, &personal), (&second, second_mailbox, "sam", None, &other, &Vec::new())] {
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
    assert!(text("dovecot/sieve/server.sieve").contains("planted-server@blocked-server.test") && text("rspamd/rspamd.conf").contains("example-test-2026"));
    // Without those rows the revision is another one: this is what a restart lost before the rows existed.
    let bare = render::render(&render::Settings { deployment: deployment.clone(), limits, sensitivity: Sensitivity::Medium, blocked: Vec::new(), organizations: Vec::new() }).unwrap();
    assert_ne!(read.files().get("rspamd/rspamd.conf"), bare.files().get("rspamd/rspamd.conf"));
}

#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn migration_0016_applies_over_the_schema_before_it_and_leaves_its_rows_unchanged() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    // As the migration role, in a schema of its own that is dropped afterwards: the real tables are not touched.
    let file = std::env::var("FP_MAIL_TEST_MIGRATION_URL_FILE").expect("FP_MAIL_TEST_MIGRATION_URL_FILE names the migration role's URL file of tests/run.sh");
    let options = fs::read_to_string(file).expect("the URL file").trim().parse::<PgConnectOptions>().expect("a database URL").ssl_mode(PgSslMode::VerifyFull);
    let schema = format!("hosting_upgrade_{}", tag());
    let owner = PgPoolOptions::new().max_connections(1).connect_with(options.clone()).await.expect("the Mail database as its owner");
    sqlx::query(&format!("CREATE SCHEMA {schema}")).execute(&owner).await.expect("a schema");
    let db = PgPoolOptions::new().max_connections(1).connect_with(options.options([("search_path", schema.as_str())])).await.expect("the schema");

    static ALL: Migrator = sqlx::migrate!();
    let versions = ALL.iter().map(|migration| migration.version).collect::<Vec<_>>();
    assert_eq!(versions, (1..=14).chain([16]).collect::<Vec<_>>(), "0015 belongs to PRD 0067 and is not in this branch");
    let earlier = Migrator { migrations: Cow::Owned(ALL.iter().filter(|migration| migration.version < 16).cloned().collect()), ..Migrator::DEFAULT };
    earlier.run(&db).await.expect("migrations 0001 to 0014");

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
    assert_eq!(earlier_records.len(), 14);
    assert_eq!(before.iter().find(|(table, _)| table == "mail_audit").map(|(_, (count, _))| *count), Some(3));
    assert_eq!(before.iter().find(|(table, _)| table == "level_setting").map(|(_, (count, _))| *count), Some(2));

    ALL.run(&db).await.expect("migration 0016 over the earlier schema");
    assert_eq!(digests().await, before, "an existing row changed");
    assert_eq!(recorded().await, earlier_records, "the record of an earlier migration changed");
    let applied: Vec<i64> = sqlx::query_scalar("SELECT version FROM _sqlx_migrations WHERE success ORDER BY version").fetch_all(&db).await.unwrap();
    assert_eq!(applied, versions);
    let added: Vec<String> = sqlx::query_scalar("SELECT table_name::text FROM information_schema.tables WHERE table_schema=$1 AND table_name<>'_sqlx_migrations'
        AND table_name NOT IN (SELECT unnest($2::text[])) ORDER BY 1")
        .bind(&schema).bind(tables.iter().map(|(table, _)| table.clone()).collect::<Vec<_>>()).fetch_all(&db).await.unwrap();
    assert_eq!(added, ["hosted_blocked_organization", "hosted_blocked_personal", "hosted_credential", "hosted_delivery", "hosted_domain", "hosted_mailbox", "hosting_organization",
        "hosting_revision", "hosting_server", "hosting_server_blocked", "hosting_server_revision"]);
    let filled: i64 = sqlx::query_scalar("SELECT (SELECT count(*) FROM hosting_organization) + (SELECT count(*) FROM hosted_domain) + (SELECT count(*) FROM hosted_mailbox)
        + (SELECT count(*) FROM hosted_credential) + (SELECT count(*) FROM hosting_revision) + (SELECT count(*) FROM hosted_delivery)
        + (SELECT count(*) FROM hosting_server) + (SELECT count(*) FROM hosting_server_blocked) + (SELECT count(*) FROM hosting_server_revision)
        + (SELECT count(*) FROM hosted_blocked_organization) + (SELECT count(*) FROM hosted_blocked_personal)").fetch_one(&db).await.unwrap();
    assert_eq!(filled, 0, "the migration creates no hosting state");
    // The one change to an existing table: audit records gain a revision, and the earlier ones have none.
    assert_eq!(sqlx::query_scalar::<_, i64>("SELECT count(*) FROM mail_audit WHERE revision IS NULL").fetch_one(&db).await.unwrap(), 3);
    // Running it again changes nothing.
    ALL.run(&db).await.expect("a second run");
    assert_eq!(digests().await, before);
    db.close().await;
    sqlx::query(&format!("DROP SCHEMA {schema} CASCADE")).execute(&owner).await.expect("the schema dropped");
}
