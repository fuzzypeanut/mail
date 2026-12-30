//! Tests of the routes against the PostgreSQL and the mail server of tests/run.sh, as Mail reaches them. They run one after the
//! other (--test-threads=1): each lets Mail claim whatever is due. The receiver and the platform's grants are given here,
//! because their contracts (PRD 0100) are not published yet: these tests prove nothing about a call to an application.

use std::{collections::HashSet, fs, path::PathBuf, sync::Arc, time::{Duration, Instant}};
use sqlx::{PgPool, postgres::{PgConnectOptions, PgPoolOptions, PgSslMode}};
use uuid::Uuid;
use crate::{Actor, App, accounts::{self, Account, COLUMNS}, imap, sync};
use super::{NOBODY, authority::{self, Answer, GIVEN, Refused}, intake, state::{self, Job, Outcome, Route, Wanted}};

fn bundle() -> PathBuf { PathBuf::from(std::env::var("FP_MAIL_TEST_BUNDLE").expect("FP_MAIL_TEST_BUNDLE names the workload bundle of tests/run.sh")) }

async fn app() -> Arc<App> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let bundle = bundle();
    let config: serde_json::Value = serde_json::from_slice(&fs::read(bundle.join("application.json")).unwrap()).unwrap();
    let options = config["databaseUrl"].as_str().unwrap().parse::<PgConnectOptions>().unwrap().ssl_mode(PgSslMode::VerifyFull).ssl_root_cert(bundle.join("gateway-ca.crt"));
    Arc::new(App {
        db: PgPoolOptions::new().max_connections(8).connect_with(options).await.expect("the Mail database"),
        authorization: fuzzypeanut_sdk::Client::new(config["authorizationOrigin"].as_str().unwrap(), &fs::read(bundle.join("gateway-ca.crt")).unwrap()).unwrap(),
        principal: config["workloadIdentity"].as_str().unwrap().to_owned(),
        readiness: Arc::new(ring::signature::Ed25519KeyPair::from_pkcs8_maybe_unchecked(&fs::read(bundle.join("readiness.pk8")).unwrap()).unwrap()),
        access: crate::background::Platform::AllowsEveryone, paused: Default::default(), returning: Default::default(),
        policy: crate::net::Policy::load(&fs::read(bundle.join("mail-destinations.json")).unwrap()).unwrap(),
        sealer: crate::secret::Sealer::new(&[7; 32]).unwrap(), syncing: Default::default(), wake: tokio::sync::Notify::new(),
        sending: crate::send::Limits::from_env(), engine: None,
    })
}

/// An organization of one test, with a mailbox at the test server. What the platform says about its grant ends with it.
struct Office { app: Arc<App>, who: Actor, account: Uuid, route: Uuid }

impl Drop for Office {
    fn drop(&mut self) { GIVEN.lock().unwrap().retain(|(organization, _), _| *organization != self.who.organization); }
}

fn says(office: &Office, grant: &str, answer: Answer) { GIVEN.lock().unwrap().insert((office.who.organization.clone(), grant.to_owned()), answer); }

fn wanted(destination: &str) -> Wanted {
    Wanted { provider: "test.fuzzypeanut.receiver".into(), interface_major: 1, destination: destination.into(), mailbox_copy: false, attachments: true }
}

impl Office {
    /// `user`: one of route0 to route5 of the test server, for this test alone.
    async fn new(user: &str) -> Office {
        let app = app().await;
        let who = Actor { organization: format!("org-routing-{}", &Uuid::new_v4().simple().to_string()[..12]), id: Uuid::new_v4(), groups: Vec::new() };
        let (account, route) = (Uuid::new_v4(), Uuid::new_v4());
        let sealed = app.sealer.seal("perf-secret", &who.organization, NOBODY, account).unwrap();
        sqlx::query("INSERT INTO account (organization,actor,owner,id,display_name,email,provider,imap_host,imap_port,imap_security,smtp_host,smtp_port,smtp_security,username,sealed_credential,status)
            VALUES ($1,$2,'organization',$3,'Support',$4,'fixture','mail',3993,'tls','mail',3465,'tls',$4,$5,'connected')")
            .bind(&who.organization).bind(NOBODY).bind(account).bind(format!("{user}@example.test")).bind(sealed).execute(&app.db).await.expect("a mailbox of the organization");
        let first = wanted("queue-a");
        sqlx::query("INSERT INTO mail_route (organization,id,account_id,provider,interface_major,destination,mailbox_copy) VALUES ($1,$2,$3,$4,$5,$6,false)")
            .bind(&who.organization).bind(route).bind(account).bind(&first.provider).bind(first.interface_major).bind(&first.destination).execute(&app.db).await.expect("a route");
        Office { app, who, account, route }
    }
    fn db(&self) -> &PgPool { &self.app.db }
    async fn account(&self) -> Account { sqlx::query_as(&format!("SELECT {COLUMNS} FROM account WHERE id=$1")).bind(self.account).fetch_one(self.db()).await.unwrap() }
    async fn route(&self) -> Route { sqlx::query_as(&format!("SELECT {} FROM mail_route WHERE id=$1", state::ROUTE)).bind(self.route).fetch_one(self.db()).await.unwrap() }
    async fn connection(&self) -> imap::Connection { accounts::connect_imap(&self.app, &self.account().await).await.expect("the test server") }
    async fn arrives(&self, raw: &str) { imap::append(&mut self.connection().await, "INBOX", "(\\Seen)", raw.as_bytes()).await.expect("a message in the Inbox") }

    async fn activate(&self, grant: &str) -> Route {
        let beginning = intake::beginning(&mut self.connection().await).await.expect("the state of the Inbox");
        state::activate(self.db(), &self.who, self.route, self.route().await.revision, grant, beginning).await.expect("an active route")
    }
    /// Let Mail do what is due, until one synchronization of the mailbox has ended or it has had time for one.
    async fn synchronize(&self) -> bool {
        sqlx::query("UPDATE account SET sync_requested=true WHERE id=$1").bind(self.account).execute(self.db()).await.unwrap();
        let before: Option<chrono::DateTime<chrono::Utc>> = self.account().await.last_sync_at;
        let until = Instant::now() + Duration::from_secs(20);
        let mut claimed = false;
        while Instant::now() < until {
            sync::claim(&self.app).await.expect("a claim");
            let (at, held, requested): (Option<chrono::DateTime<chrono::Utc>>, bool, bool) = sqlx::query_as("SELECT last_sync_at, sync_claim IS NOT NULL, sync_requested OR sync_continues FROM account WHERE id=$1")
                .bind(self.account).fetch_one(self.db()).await.unwrap();
            claimed |= held;
            if at != before && !held && !requested { return true }
            // Nobody took it up although it is due: it is not admitted.
            if !claimed && until - Instant::now() < Duration::from_secs(17) { return false }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("a synchronization that began did not end: {:?}", self.account().await.status_code);
    }
    /// Status, reason and content of all deliveries, oldest message first.
    async fn deliveries(&self) -> Vec<(Uuid, String, Option<String>, Option<Vec<u8>>)> {
        sqlx::query_as("SELECT d.id, d.status, coalesce(d.hold_code, d.error_code), m.raw FROM route_delivery d JOIN routed_message m ON m.id=d.message WHERE d.organization=$1 ORDER BY d.created_at, d.id")
            .bind(&self.who.organization).fetch_all(self.db()).await.unwrap()
    }
    async fn states(&self) -> Vec<(String, Option<String>)> { self.deliveries().await.into_iter().map(|d| (d.1, d.2)).collect() }
    /// A delivery of a message that no server has.
    async fn delivery(&self) -> Uuid {
        let (mut tx, message) = (self.db().begin().await.unwrap(), Uuid::new_v4());
        sqlx::query("INSERT INTO routed_message (organization,id,route_id,raw_digest,size,raw) VALUES ($1,$2,$3,sha256('text'),4,'text')").bind(&self.who.organization).bind(message).bind(self.route)
            .execute(&mut *tx).await.unwrap();
        let id = state::add(&mut tx, &self.route().await, message, None).await.unwrap();
        tx.commit().await.unwrap();
        id
    }
    async fn state(&self, id: Uuid) -> (String, Option<String>, i32) {
        sqlx::query_as("SELECT status, coalesce(hold_code, error_code), attempts FROM route_delivery WHERE id=$1").bind(id).fetch_one(self.db()).await.unwrap()
    }
    async fn claim(&self) -> Vec<Job> {
        state::claim(self.db(), 100, Duration::from_secs(60)).await.unwrap().into_iter().filter(|job| job.organization == self.who.organization).collect()
    }
    async fn due(&self, id: Uuid) { sqlx::query("UPDATE route_delivery SET not_before=clock_timestamp() WHERE id=$1").bind(id).execute(self.db()).await.unwrap(); }
    async fn content(&self, id: Uuid) -> bool {
        sqlx::query_scalar("SELECT m.raw IS NOT NULL FROM route_delivery d JOIN routed_message m ON m.id=d.message WHERE d.id=$1").bind(id).fetch_one(self.db()).await.unwrap()
    }
}

fn message(id: &str, from: &str, text: &str) -> String {
    format!("From: {from}\r\nTo: support@example.test\r\nSubject: {id}\r\nMessage-ID: <{id}@example.test>\r\nDate: Tue, 01 Dec 2026 10:00:00 +0000\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{text}\r\n")
}
fn queued() -> (String, Option<String>) { ("queued".into(), None) }
fn held(code: &str) -> (String, Option<String>) { ("held".into(), Some(code.into())) }
fn code<T: std::fmt::Debug>(result: Result<T, crate::Fault>) -> &'static str { result.expect_err("a refusal").1 }

#[tokio::test]
#[ignore = "needs the PostgreSQL and the mail server of tests/run.sh"]
async fn new_mail_is_taken_once_and_old_or_blocked_mail_never() {
    let office = Office::new("route0").await;
    office.arrives(&message("old", "a@sender.test", "before the activation")).await;
    // Without a route that is active, or without an answer about its grant, nobody signs in to the mailbox.
    assert!(!office.synchronize().await, "a mailbox without an active route was synchronized");
    office.activate("grant-1").await;
    assert!(!office.synchronize().await, "a mailbox was synchronized without an answer of the platform");
    assert_eq!(office.route().await.blocked_code, None, "no answer is no refusal");
    says(&office, "grant-1", Answer::Valid);

    // After the activation, before the first synchronization. The organization blocks one sender.
    for (list, entry) in [("domain", "example.test"), ("blocked", "pest.test")] {
        sqlx::query("INSERT INTO level_setting (level,organization,revision,domains_set,blocked_senders_set) VALUES ('organization',$1,1,true,true) ON CONFLICT DO NOTHING").bind(&office.who.organization).execute(office.db()).await.unwrap();
        sqlx::query("INSERT INTO level_entry (level,organization,list,position,entry) VALUES ('organization',$1,$2,1,$3)").bind(&office.who.organization).bind(list).bind(entry).execute(office.db()).await.unwrap();
    }
    let large = message("large", "b@sender.test", &"A line of a large message.\r\n".repeat(200_000));
    assert!(large.len() > sync::BODY_CACHE_LIMIT as usize);
    office.arrives(&message("first", "a@sender.test", "after the activation")).await;
    office.arrives(&message("junk", "x@pest.test", "blocked")).await;
    office.arrives(&large).await;
    assert!(office.synchronize().await);
    let taken = office.deliveries().await;
    assert_eq!(taken.iter().map(|d| (d.1.as_str(), d.2.as_deref())).collect::<Vec<_>>(), [("queued", None), ("queued", None)]);
    let text = |raw: &Option<Vec<u8>>| String::from_utf8(raw.clone().expect("the content")).unwrap();
    assert!(text(&taken[0].3).contains("after the activation"));
    assert_eq!(text(&taken[1].3).trim_end(), large.trim_end(), "a large message is kept whole");
    let digests: Vec<(Vec<u8>, bool)> = sqlx::query_as("SELECT d.content_digest, m.raw_digest = sha256(m.raw) FROM route_delivery d JOIN routed_message m ON m.id=d.message WHERE d.organization=$1")
        .bind(&office.who.organization).fetch_all(office.db()).await.unwrap();
    assert!(digests.len() == 2 && digests[0].0 != digests[1].0 && digests.iter().all(|d| d.1 && d.0.len() == 32));

    // Again, and again after Mail has lost its list of the messages: nothing is taken twice.
    let route = office.route().await;
    assert!(route.checked_at.is_some() && route.intake_code.is_none());
    assert!(office.synchronize().await);
    sqlx::query("DELETE FROM folder WHERE account_id=$1").bind(office.account).execute(office.db()).await.unwrap();
    assert!(office.synchronize().await);
    assert_eq!(office.states().await, [queued(), queued()]);

    // The same message once more is held, another one with its Message-ID is not.
    office.arrives(&message("first", "a@sender.test", "after the activation")).await;
    office.arrives(&message("first", "a@sender.test", "something else")).await;
    assert!(office.synchronize().await);
    assert_eq!(office.states().await, [queued(), queued(), held("POSSIBLE_DUPLICATE"), queued()]);
    for table in ["level_entry", "level_setting"] { sqlx::query(&format!("DELETE FROM {table} WHERE organization=$1")).bind(&office.who.organization).execute(office.db()).await.unwrap(); }
    // The application only: no other folder is listed, and no content is in the cache.
    let (folders, bodies): (i64, i64) = sqlx::query_as("SELECT (SELECT count(DISTINCT folder_id) FROM message WHERE account_id=$1), (SELECT count(*) FROM message_body b JOIN message m ON m.id=b.message_id WHERE m.account_id=$1)")
        .bind(office.account).fetch_one(office.db()).await.unwrap();
    assert_eq!((folders, bodies), (1, 0));
    // Audit records without a member, and without anything of a message.
    let audited: Vec<(Option<Uuid>, String)> = sqlx::query_as("SELECT actor, outcome FROM mail_audit WHERE organization=$1 AND action='route.taken' ORDER BY outcome").bind(&office.who.organization).fetch_all(office.db()).await.unwrap();
    assert_eq!(audited, [(None, "held".into()), (None, "queued".into()), (None, "queued".into()), (None, "queued".into())]);
}

#[tokio::test]
#[ignore = "needs the PostgreSQL and the mail server of tests/run.sh"]
async fn mail_under_a_new_numbering_is_held_and_new_mail_is_not() {
    let office = Office::new("route1").await;
    office.arrives(&message("before", "a@sender.test", "old")).await;
    office.activate("grant-1").await;
    says(&office, "grant-1", Answer::Valid);
    office.arrives(&message("one", "a@sender.test", "one")).await;
    assert!(office.synchronize().await);
    assert_eq!(office.states().await, [queued()]);
    // As if the server had numbered the Inbox anew since: everything known is from another numbering.
    let old = office.route().await.from_uidvalidity.unwrap();
    for statement in ["UPDATE mail_route SET from_uidvalidity=from_uidvalidity-1 WHERE account_id=$1", "UPDATE routed_message SET uidvalidity=uidvalidity-1 WHERE account_id=$1",
        "UPDATE message SET uidvalidity=uidvalidity-1 WHERE account_id=$1", "UPDATE folder SET uidvalidity=uidvalidity-1, old_uidvalidity=NULL, old_uid=NULL WHERE account_id=$1"] {
        sqlx::query(statement).bind(office.account).execute(office.db()).await.unwrap();
    }
    assert!(office.synchronize().await);
    // Both messages arrived on the server within the last day, so nobody can tell which was taken.
    assert_eq!(office.states().await, [queued(), held("SOURCE_RENUMBERED"), held("SOURCE_RENUMBERED")]);
    assert_eq!(office.route().await.from_uidvalidity, Some(old), "the route follows the new numbering");
    office.arrives(&message("two", "a@sender.test", "two")).await;
    assert!(office.synchronize().await);
    assert_eq!(office.states().await[3], queued());
    // A person decides: with a confirmation only.
    let doubtful = office.deliveries().await[1].0;
    assert_eq!(code(state::repeat(office.db(), &office.who, doubtful, false).await), "DUPLICATE_RISK_UNCONFIRMED");
    state::repeat(office.db(), &office.who, doubtful, true).await.unwrap();
    assert_eq!(office.states().await[1], queued());
}

#[tokio::test]
#[ignore = "needs the PostgreSQL and the mail server of tests/run.sh"]
async fn nothing_goes_on_without_authority() {
    let office = Office::new("route2").await;
    office.activate("grant-1").await;
    says(&office, "grant-1", Answer::Valid);
    office.arrives(&message("one", "a@sender.test", "one")).await;
    assert!(office.synchronize().await);
    // Long work ends within five seconds of a withdrawal.
    let account = office.account().await;
    let (begun, withdraw) = (Instant::now(), async { tokio::time::sleep(Duration::from_millis(300)).await; says(&office, "grant-1", Answer::No(Refused::Withdrawn)); });
    let (ended, ()) = tokio::join!(authority::during(&office.app, &account, std::future::pending::<Result<(), crate::net::Failure>>()), withdraw);
    assert_eq!(ended, Err(crate::net::Failure::Access));
    assert!(begun.elapsed() < Duration::from_secs(5), "{:?}", begun.elapsed());
    assert_eq!(office.route().await.blocked_code.as_deref(), Some("GRANT_WITHDRAWN"));
    office.arrives(&message("two", "a@sender.test", "two")).await;
    assert!(!office.synchronize().await, "a mailbox was synchronized after the withdrawal");
    assert_eq!(office.states().await, [queued()]);

    // The worker learns it too: the delivery is held, and the attempt does not count.
    let job = office.claim().await.pop().expect("the delivery");
    assert!(state::settle(office.db(), &job, &Outcome::Refused(Refused::Withdrawn)).await.unwrap());
    assert_eq!(office.state(job.id).await, ("held".into(), Some("GRANT_WITHDRAWN".into()), 0));
    // A new grant takes up what waited, in the queue and in the mailbox.
    office.activate("grant-2").await;
    says(&office, "grant-2", Answer::Valid);
    assert!(office.synchronize().await);
    assert_eq!(office.states().await, [queued(), queued()]);
    let grants: HashSet<String> = sqlx::query_scalar("SELECT grant_id FROM route_delivery WHERE organization=$1").bind(&office.who.organization).fetch_all(office.db()).await.unwrap().into_iter().collect();
    assert_eq!(grants, HashSet::from(["grant-2".to_owned()]));
    // An application that is only switched off comes back by itself.
    let job = office.claim().await.remove(0);
    state::settle(office.db(), &job, &Outcome::Refused(Refused::ReceiverInactive)).await.unwrap();
    says(&office, "grant-2", Answer::No(Refused::ReceiverInactive));
    assert!(!authority::source(&office.app, &office.account().await).await);
    assert_eq!(office.state(job.id).await.0, "held");
    says(&office, "grant-2", Answer::Valid);
    assert!(authority::source(&office.app, &office.account().await).await);
    assert_eq!(office.state(job.id).await.0, "queued");
    assert_eq!(office.route().await.blocked_code, None);
}

#[tokio::test]
#[ignore = "needs the PostgreSQL and the mail server of tests/run.sh"]
async fn a_full_route_takes_nothing_and_loses_nothing() {
    let office = Office::new("route3").await;
    office.activate("grant-1").await;
    says(&office, "grant-1", Answer::Valid);
    office.arrives(&message("waits", "a@sender.test", "waits")).await;
    let fill = "WITH m AS (INSERT INTO routed_message (organization,id,route_id,size) SELECT $1, gen_random_uuid(), $2, 0 FROM generate_series(1, $3) RETURNING id)
        INSERT INTO route_delivery (organization,id,route_id,route_revision,message,provider,interface_major,destination,grant_id,attachments,status,error_code)
        SELECT $1, gen_random_uuid(), $2, 1, id, 'test.fuzzypeanut.receiver', 1, 'queue-a', 'grant-1', true, 'failed', 'FILLER' FROM m";
    sqlx::query(fill).bind(&office.who.organization).bind(office.route).bind(state::WAITING).execute(office.db()).await.unwrap();
    assert!(office.synchronize().await, "the mailbox is synchronized all the same");
    assert_eq!(office.route().await.intake_code.as_deref(), Some("QUEUE_FULL"));
    let waiting = || async { office.states().await.into_iter().filter(|s| *s == queued()).count() };
    assert_eq!(waiting().await, 0);
    sqlx::query("DELETE FROM route_delivery WHERE organization=$1").bind(&office.who.organization).execute(office.db()).await.unwrap();
    // The room for content is the organization's.
    sqlx::query("INSERT INTO routed_message (organization,id,route_id,size,raw) VALUES ($1,gen_random_uuid(),$2,$3,'x')").bind(&office.who.organization).bind(office.route).bind(i32::try_from(state::BYTES - 1).unwrap())
        .execute(office.db()).await.unwrap();
    assert!(office.synchronize().await);
    assert_eq!((office.route().await.intake_code.as_deref(), waiting().await), (Some("STORAGE_FULL"), 0));
    sqlx::query("UPDATE routed_message SET raw=NULL WHERE organization=$1").bind(&office.who.organization).execute(office.db()).await.unwrap();
    assert!(office.synchronize().await);
    assert_eq!((office.route().await.intake_code, waiting().await), (None, 1));
}

#[tokio::test]
#[ignore = "needs the PostgreSQL and the mail server of tests/run.sh"]
async fn a_delivery_changes_its_state_only_as_it_should() {
    let office = Office::new("route4").await;
    office.activate("grant-1").await;
    // Two places for one receiver, across two workers that claim at the same time.
    let ids = [office.delivery().await, office.delivery().await, office.delivery().await];
    let (one, two) = tokio::join!(office.claim(), office.claim());
    let jobs: Vec<Job> = one.into_iter().chain(two).collect();
    assert_eq!(jobs.len(), 2);
    assert_ne!(jobs[0].id, jobs[1].id);
    assert!(office.claim().await.is_empty(), "a third attempt at the same receiver");

    // An unknown outcome is tried again with the same ID, after a pause.
    let first = &jobs[0];
    assert!(state::settle(office.db(), first, &Outcome::Again { code: "OUTCOME_UNKNOWN", after: None }).await.unwrap());
    assert!(!state::settle(office.db(), first, &Outcome::Accepted { reference: None }).await.unwrap(), "a claim that ended");
    assert_eq!(office.state(first.id).await, ("queued".into(), Some("OUTCOME_UNKNOWN".into()), 1));
    // Its place is free for the third one, and it is not tried before its time.
    let third = office.claim().await.pop().expect("the third delivery");
    assert_ne!(third.id, first.id, "an attempt before its time");
    state::settle(office.db(), &third, &Outcome::Accepted { reference: None }).await.unwrap();
    office.due(first.id).await;
    // The worker of the second one died. Its claim expires, and its late answer changes nothing.
    let second = &jobs[1];
    sqlx::query("UPDATE route_delivery SET lease_until=clock_timestamp() - interval '1 second' WHERE id=$1").bind(second.id).execute(office.db()).await.unwrap();
    let mut again = vec![third.id];
    for _ in 0..3 {
        for job in office.claim().await {
            state::settle(office.db(), &job, &Outcome::Accepted { reference: Some("ticket-1".into()) }).await.unwrap();
            again.push(job.id);
        }
    }
    assert!(!state::settle(office.db(), second, &Outcome::Rejected { code: "MESSAGE_REJECTED" }).await.unwrap());
    assert_eq!(again.iter().collect::<HashSet<_>>(), ids.iter().collect());
    assert_eq!(again.len(), 3);
    for id in ids { assert_eq!(office.state(id).await.0, "accepted"); }
    assert!(office.route().await.last_success_at.is_some());

    // Refused for good, and too often without an answer.
    let refused = office.delivery().await;
    let job = office.claim().await.remove(0);
    state::settle(office.db(), &job, &Outcome::Rejected { code: "MESSAGE_REJECTED" }).await.unwrap();
    assert_eq!(office.state(refused).await, ("failed".into(), Some("MESSAGE_REJECTED".into()), 1));
    let lost = office.delivery().await;
    sqlx::query("UPDATE route_delivery SET attempts=$2 WHERE id=$1").bind(lost).bind(state::ATTEMPTS - 1).execute(office.db()).await.unwrap();
    let job = office.claim().await.remove(0);
    state::settle(office.db(), &job, &Outcome::Again { code: "RECEIVER_BUSY", after: Some(5) }).await.unwrap();
    assert_eq!(office.state(lost).await, ("failed".into(), Some("RECEIVER_BUSY".into()), state::ATTEMPTS));
    // An administrator tries again: the same delivery, with all its attempts.
    state::repeat(office.db(), &office.who, lost, false).await.unwrap();
    assert_eq!(office.state(lost).await, ("queued".into(), None, 0));
    assert_eq!(code(state::repeat(office.db(), &office.who, lost, false).await), "DELIVERY_NOT_WAITING");
    // Without an answer of the platform the attempt does not count.
    let job = office.claim().await.remove(0);
    state::settle(office.db(), &job, &Outcome::Unanswered).await.unwrap();
    assert_eq!(office.state(lost).await, ("queued".into(), None, 0));

    // An administrator of another organization finds nothing.
    let stranger = Actor { organization: "org-elsewhere".into(), id: office.who.id, groups: Vec::new() };
    let revision = office.route().await.revision;
    assert_eq!(code(state::pause(office.db(), &stranger, office.route, revision).await), "NOT_FOUND");
    assert_eq!(code(state::repeat(office.db(), &stranger, refused, true).await), "NOT_FOUND");
    assert_eq!(code(state::reassign(office.db(), &stranger, refused, true).await), "NOT_FOUND");
    assert_eq!(code(state::discard(office.db(), &stranger, refused).await), "NOT_FOUND");
    assert_eq!(code(state::remove(office.db(), &stranger, office.route, revision, true).await), "NOT_FOUND");
}

#[tokio::test]
#[ignore = "needs the PostgreSQL and the mail server of tests/run.sh"]
async fn a_change_of_a_route_sends_no_waiting_mail_elsewhere() {
    let office = Office::new("route5").await;
    let route = office.activate("grant-1").await;
    let (db, who) = (office.db(), &office.who);
    let (running, waiting) = (office.delivery().await, office.delivery().await);
    sqlx::query("UPDATE route_delivery SET not_before=clock_timestamp() + interval '1 hour' WHERE id=$1").bind(waiting).execute(db).await.unwrap();
    let job = office.claim().await.remove(0);
    assert_eq!(job.id, running);
    assert_eq!(code(state::pause(db, who, office.route, route.revision + 7).await), "STALE_REVISION");
    let route = state::pause(db, who, office.route, route.revision).await.unwrap();
    assert_eq!(office.state(waiting).await.1.as_deref(), Some("ROUTE_PAUSED"));
    // The attempt that ran is not lost and does not go on either.
    state::settle(db, &job, &Outcome::Again { code: "OUTCOME_UNKNOWN", after: None }).await.unwrap();
    assert_eq!(office.state(running).await.1.as_deref(), Some("ROUTE_PAUSED"));
    let route = state::resume(db, who, office.route, route.revision).await.unwrap();
    assert_eq!((office.state(running).await.0, office.state(waiting).await.0), ("queued".into(), "queued".into()));

    sqlx::query("UPDATE route_delivery SET not_before=clock_timestamp() + interval '1 hour' WHERE id=$1").bind(waiting).execute(db).await.unwrap();

    // Another destination: a draft again, without a grant. What waited stays with the old destination.
    let job = office.claim().await.remove(0);
    let route = state::change(db, who, office.route, route.revision, &wanted("queue-b")).await.unwrap();
    assert_eq!((route.state.as_str(), route.grant_id.as_deref()), ("draft", None));
    let kept = waiting;
    assert_eq!(job.id, running);
    assert_eq!(office.state(kept).await.1.as_deref(), Some("DESTINATION_CHANGED"));
    assert_eq!(code(state::reassign(db, who, job.id, true).await), "DELIVERY_NOT_WAITING");
    state::settle(db, &job, &Outcome::Again { code: "OUTCOME_UNKNOWN", after: None }).await.unwrap();
    assert_eq!(office.state(job.id).await.1.as_deref(), Some("DESTINATION_CHANGED"));
    office.activate("grant-2").await;
    says(&office, "grant-2", Answer::Valid);
    assert!(authority::source(&office.app, &office.account().await).await);
    assert!(office.claim().await.is_empty(), "a message for the old destination was due after the change");
    assert_eq!(code(state::repeat(db, who, job.id, true).await), "DESTINATION_CHANGED");
    // It was tried at the old destination, which may have it. Trying again there does not make that unknown.
    sqlx::query("UPDATE route_delivery SET attempts=0 WHERE id=$1").bind(job.id).execute(db).await.unwrap();
    assert_eq!(code(state::reassign(db, who, job.id, false).await), "DUPLICATE_RISK_UNCONFIRMED");
    let new = state::reassign(db, who, job.id, true).await.unwrap();
    assert_eq!(office.state(job.id).await.0, "discarded");
    let moved = office.claim().await.remove(0);
    assert_eq!((moved.id, moved.message, moved.destination.as_str(), moved.grant_id.as_str()), (new, job.message, "queue-b", "grant-2"));
    let replaces: Option<Uuid> = sqlx::query_scalar("SELECT replaces FROM route_delivery WHERE id=$1").bind(new).fetch_one(db).await.unwrap();
    assert_eq!(replaces, Some(job.id));

    // A route with a delivery that runs, or with mail that waits, is not removed by the way.
    let revision = office.route().await.revision;
    assert_eq!(code(state::remove(db, who, office.route, revision, true).await), "DELIVERY_RUNNING");
    state::settle(db, &moved, &Outcome::Accepted { reference: None }).await.unwrap();
    assert_eq!(code(state::remove(db, who, office.route, revision, false).await), "DELIVERIES_WAITING");
    assert!(office.content(kept).await);
    state::discard(db, who, kept).await.unwrap();
    assert!(!office.content(kept).await, "the content of a discarded message is still here");

    // Mail's copy goes 7 days after the acceptance, the record later.
    let days = |days: i32| async move { sqlx::query("UPDATE route_delivery SET updated_at=clock_timestamp() - make_interval(days => $2) WHERE id=$1").bind(new).bind(days).execute(db).await.unwrap(); state::forget(db).await.unwrap(); };
    days(6).await;
    assert!(office.content(new).await);
    days(8).await;
    assert!(!office.content(new).await);
    assert_eq!(office.state(new).await.0, "accepted");
    state::remove(db, who, office.route, revision, false).await.unwrap();
    assert_eq!(office.route().await.state, "removed");
    sqlx::query("UPDATE route_delivery SET updated_at=clock_timestamp() - interval '181 days' WHERE organization=$1").bind(&who.organization).execute(db).await.unwrap();
    sqlx::query("UPDATE routed_message SET taken_at=clock_timestamp() - interval '181 days' WHERE organization=$1").bind(&who.organization).execute(db).await.unwrap();
    state::forget(db).await.unwrap();
    assert_eq!(office.deliveries().await.len(), 0);
}

#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn no_member_has_a_mailbox_of_the_organization() {
    use crate::access::{self, Level};
    let office = Office::new("route0").await;
    let member = Actor { groups: vec!["mail-team".into()], ..office.who.clone() };
    for who in [&member, &Actor { organization: "org-elsewhere".into(), ..member.clone() }] {
        assert_eq!(access::account(&office.app, who, office.account, Level::Read).await.err().map(|f| f.1), Some("NOT_FOUND"));
        assert_eq!(code(access::require_send(office.db(), who, office.account).await), "SEND_NOT_PERMITTED");
    }
    // Not even somebody with the ID of nobody, or with a grant to use the mailbox, sends from it.
    assert_eq!(code(access::require_send(office.db(), &Actor { id: NOBODY, ..member.clone() }, office.account).await), "SEND_NOT_PERMITTED");
    sqlx::query("INSERT INTO account_grant (account_id,actor,access,label) VALUES ($1,$2,'full','')").bind(office.account).bind(member.id).execute(office.db()).await.unwrap();
    assert_eq!(code(access::require_send(office.db(), &member, office.account).await), "SEND_NOT_PERMITTED");
    // A grant is for one route.
    let other = Uuid::new_v4();
    sqlx::query("WITH a AS (INSERT INTO account (organization,actor,owner,id,display_name,email,provider,imap_host,imap_port,imap_security,smtp_host,smtp_port,smtp_security,username,sealed_credential,status)
            SELECT organization,actor,owner,$2,display_name,'other@example.test',provider,imap_host,imap_port,imap_security,smtp_host,smtp_port,smtp_security,username,sealed_credential,status FROM account WHERE id=$1 RETURNING organization, id)
        INSERT INTO mail_route (organization,id,account_id,provider,interface_major,destination) SELECT organization,$2,id,'test.fuzzypeanut.other',1,'queue-z' FROM a")
        .bind(office.account).bind(other).execute(office.db()).await.unwrap();
    office.activate("grant-1").await;
    assert_eq!(code(state::activate(office.db(), &office.who, other, 1, "grant-1", state::Beginning { uidvalidity: 1, uid: 0 }).await), "GRANT_IN_USE");
    // The database holds the rest: nobody can use Mail, own a mailbox of a member, or share the organization's.
    for statement in ["INSERT INTO actor_access (organization,actor,authorized_at) VALUES ($1,'00000000-0000-0000-0000-000000000000',clock_timestamp())",
        "UPDATE account SET shared='full' WHERE organization=$1", "UPDATE account SET owner='member' WHERE organization=$1", "UPDATE account SET actor=gen_random_uuid() WHERE organization=$1"] {
        assert!(sqlx::query(statement).bind(&office.who.organization).execute(office.db()).await.is_err(), "{statement}");
    }
    let claims = |sub: Uuid| { use base64::Engine; format!("e30.{}.sig", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(serde_json::json!({"sub": sub, "organization_id": "org-first"}).to_string())) };
    assert!(crate::claimed(&claims(Uuid::new_v4())).is_ok());
    assert!(crate::claimed(&claims(NOBODY)).is_err());
}
