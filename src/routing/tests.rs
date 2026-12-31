//! Tests of the routes against the PostgreSQL and the mail server of tests/run.sh, as Mail reaches them. They run one after the
//! other (--test-threads=1): each lets Mail claim whatever is due. The receiver and the platform's grants are given here,
//! because the platform does not carry a call yet (PRD 0100): these tests prove nothing about a call to an application.

use std::{collections::HashSet, fs, path::PathBuf, sync::{Arc, Mutex}, time::{Duration, Instant}};
use sqlx::{PgPool, postgres::{PgConnectOptions, PgPoolOptions, PgSslMode}};
use uuid::Uuid;
use crate::{Actor, App, accounts::{self, Account, COLUMNS}, imap, sync};
use super::{NOBODY, authority::{self, Answer, Refused}, deliver, intake, platform::{self, Failed, Grant, Target, given::{CALLERS, GRANTS, RECEIVERS}}, state::{self, Job, Outcome, Route, Wanted}};

// Grants from Mail to a receiver, and from an application to Mail.
const GRANT_1: &str = "a0000000-0000-4000-8000-000000000001";
const GRANT_2: &str = "a0000000-0000-4000-8000-000000000002";
const GRANT_3: &str = "a0000000-0000-4000-8000-000000000003";
const SEND_1: &str = "b0000000-0000-4000-8000-000000000001";
const SEND_2: &str = "b0000000-0000-4000-8000-000000000002";
const SEND_3: &str = "b0000000-0000-4000-8000-000000000003";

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
    fn drop(&mut self) {
        GRANTS.lock().unwrap().retain(|(organization, _), _| *organization != self.who.organization);
        RECEIVERS.lock().unwrap().remove(&self.who.organization);
    }
}

/// What the platform says from now on about a grant for this destination.
fn says_for(office: &Office, grant: &str, destination: &str, refused: Option<Refused>) {
    let target = Target { consumer: crate::PLUGIN.into(), provider: "test.fuzzypeanut.receiver".into(), interface: platform::RECEIVER.into(), major: 1, destination: destination.into(),
        directions: vec!["call".into(), "return".into()] };
    GRANTS.lock().unwrap().insert((office.who.organization.clone(), grant.to_owned()), Grant { refused, target: Some(target) });
}
fn says(office: &Office, grant: &str, answer: Answer) {
    match answer { Answer::Valid => says_for(office, grant, "queue-a", None), Answer::No(why) => says_for(office, grant, "queue-a", Some(why)), Answer::Unanswered => unreachable!() }
}

enum Reply { Stores, Loses, Says(u16, serde_json::Value), Fails(Failed) }

fn wanted(destination: &str) -> Wanted {
    Wanted { provider: "test.fuzzypeanut.receiver".into(), interface_major: 1, destination: destination.into(), mailbox_copy: false, attachments: true }
}

impl Office {
    /// `user`: one of route0 to route5 of the test server. route1 is for one test alone: it counts what arrived in the last minutes.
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
        state::activate(self.db(), &self.who, self.route, self.route().await.revision, grant, beginning, None).await.expect("an active route")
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
    /// Give what is due to the receiver, once.
    async fn deliver(&self) {
        let mut running = tokio::task::JoinSet::new();
        deliver::pass(&self.app, 100, &mut running).await.expect("a pass of the worker");
        while let Some(ended) = running.join_next().await { ended.expect("a delivery") }
    }
    /// A receiver that keeps one record for each delivery ID and answers as `answers` says, after or without storing it.
    fn receiver(&self, answers: impl Fn(u32) -> Reply + Send + Sync + 'static) -> Arc<Mutex<Vec<(serde_json::Value, u32)>>> {
        let records: Arc<Mutex<Vec<(serde_json::Value, u32)>>> = Default::default();
        let (kept, calls) = (records.clone(), std::sync::atomic::AtomicU32::new(0));
        RECEIVERS.lock().unwrap().insert(self.who.organization.clone(), Arc::new(move |operation, body| {
            assert_eq!(operation, "POST /deliveries");
            let reply = answers(calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst));
            let answer = |status: u16, body: serde_json::Value| Ok(platform::Answer { status, body: serde_json::to_vec(&body).unwrap() });
            let id = &body["deliveryId"];
            if let Reply::Says(status, body) = reply { return answer(status, body) }
            if let Reply::Fails(failed) = reply { return Err(failed) }
            let mut kept = kept.lock().unwrap();
            let disposition = match kept.iter_mut().find(|(known, _)| known["deliveryId"] == *id) {
                Some((known, seen)) => {
                    *seen += 1;
                    if ["contentDigest", "messageId", "routeId", "test"].iter().any(|field| known[*field] != body[*field]) { return answer(409, serde_json::json!({"code": "DELIVERY_CONFLICT"})) }
                    "already-accepted"
                }
                None => { kept.push((body.clone(), 1)); "accepted" }
            };
            if let Reply::Loses = reply { return Err(Failed::Unknown) }
            answer(200, serde_json::json!({"deliveryId": id, "disposition": disposition, "reference": format!("T-{}", kept.len())}))
        }));
        records
    }
    async fn deliveries(&self) -> Vec<(Uuid, String, Option<String>, Option<Vec<u8>>)> {
        sqlx::query_as("SELECT d.id, d.status, coalesce(d.hold_code, d.error_code), m.raw FROM route_delivery d JOIN routed_message m ON m.id=d.message WHERE d.organization=$1 ORDER BY d.created_at, d.id")
            .bind(&self.who.organization).fetch_all(self.db()).await.unwrap()
    }
    async fn states(&self) -> Vec<(String, Option<String>)> { self.deliveries().await.into_iter().map(|d| (d.1, d.2)).collect() }
    /// A delivery of a message that no server has.
    async fn delivery(&self) -> Uuid {
        let (mut tx, message) = (self.db().begin().await.unwrap(), Uuid::new_v4());
        sqlx::query("INSERT INTO routed_message (organization,id,route_id,raw_digest,size,raw) VALUES ($1,$2,$3,sha256($4),length($4),$4)").bind(&self.who.organization).bind(message).bind(self.route)
            .bind(self::message("here", "a@sender.test", "A text.").into_bytes())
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
    office.activate(GRANT_1).await;
    assert!(!office.synchronize().await, "a mailbox was synchronized without an answer of the platform");
    assert_eq!(office.route().await.blocked_code, None, "no answer is no refusal");
    says(&office, GRANT_1, Answer::Valid);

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

    // Old records go, but not the knowledge that these messages were taken: also when the cache is made anew just then.
    sqlx::query("UPDATE route_delivery SET status='accepted', updated_at=clock_timestamp() - interval '181 days' WHERE organization=$1").bind(&office.who.organization).execute(office.db()).await.unwrap();
    sqlx::query("UPDATE routed_message SET taken_at=clock_timestamp() - interval '181 days' WHERE organization=$1").bind(&office.who.organization).execute(office.db()).await.unwrap();
    sqlx::query("DELETE FROM folder WHERE account_id=$1").bind(office.account).execute(office.db()).await.unwrap();
    state::forget(office.db()).await.unwrap();
    state::forget(office.db()).await.unwrap();
    assert!(office.synchronize().await);
    assert_eq!(office.states().await.len(), 0, "a message was taken again after its record");
    for text in ["first", "second"] { office.arrives(&message(text, "a@sender.test", "after the activation")).await }
    assert!(office.synchronize().await);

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
    assert_eq!(audited.iter().map(|(actor, outcome)| (*actor, outcome.as_str())).collect::<Vec<_>>(), [vec![(None, "held")], vec![(None, "queued"); 5]].concat());
}

#[tokio::test]
#[ignore = "needs the PostgreSQL and the mail server of tests/run.sh"]
async fn mail_under_a_new_numbering_is_held_and_new_mail_is_not() {
    let office = Office::new("route1").await;
    office.arrives(&message("before", "a@sender.test", "old")).await;
    office.activate(GRANT_1).await;
    says(&office, GRANT_1, Answer::Valid);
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
    // Once more, as if the route had been activated only after all of these messages arrived: none of them is copied.
    for statement in ["UPDATE mail_route SET from_uidvalidity=from_uidvalidity-1, from_at=clock_timestamp() + interval '1 hour' WHERE account_id=$1", "DELETE FROM folder WHERE account_id=$1"] {
        sqlx::query(statement).bind(office.account).execute(office.db()).await.unwrap();
    }
    sqlx::query("UPDATE routed_message SET uidvalidity=uidvalidity-5 WHERE account_id=$1 AND uidvalidity=$2").bind(office.account).bind(old).execute(office.db()).await.unwrap();
    assert!(office.synchronize().await);
    assert_eq!(office.states().await.len(), 4, "a message from before the activation was copied");
    // One of a doubtful message that could not be read stays: it would not be taken again.
    let lost = office.deliveries().await[2].0;
    sqlx::query("UPDATE route_delivery SET hold_code='MESSAGE_UNREADABLE' WHERE id=$1").bind(lost).execute(office.db()).await.unwrap();
    sqlx::query("UPDATE routed_message SET raw=NULL WHERE id=(SELECT message FROM route_delivery WHERE id=$1)").bind(lost).execute(office.db()).await.unwrap();
    assert_eq!(code(state::repeat(office.db(), &office.who, lost, true).await), "CONTENT_UNAVAILABLE");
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
    office.activate(GRANT_1).await;
    says(&office, GRANT_1, Answer::Valid);
    office.arrives(&message("one", "a@sender.test", "one")).await;
    assert!(office.synchronize().await);
    // Long work ends within five seconds of a withdrawal.
    let account = office.account().await;
    let (begun, withdraw) = (Instant::now(), async { tokio::time::sleep(Duration::from_millis(300)).await; says(&office, GRANT_1, Answer::No(Refused::Withdrawn)); });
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
    office.activate(GRANT_2).await;
    says(&office, GRANT_2, Answer::Valid);
    assert!(office.synchronize().await);
    assert_eq!(office.states().await, [queued(), queued()]);
    let grants: HashSet<String> = sqlx::query_scalar("SELECT grant_id FROM route_delivery WHERE organization=$1").bind(&office.who.organization).fetch_all(office.db()).await.unwrap().into_iter().collect();
    assert_eq!(grants, HashSet::from([GRANT_2.to_owned()]));
    // An application that is only switched off comes back by itself.
    let job = office.claim().await.remove(0);
    state::settle(office.db(), &job, &Outcome::Refused(Refused::ReceiverInactive)).await.unwrap();
    says(&office, GRANT_2, Answer::No(Refused::ReceiverInactive));
    assert!(!authority::source(&office.app, &office.account().await).await);
    assert_eq!(office.state(job.id).await.0, "held");
    says(&office, GRANT_2, Answer::Valid);
    assert!(authority::source(&office.app, &office.account().await).await);
    assert_eq!(office.state(job.id).await.0, "queued");
    assert_eq!(office.route().await.blocked_code, None);
}

#[tokio::test]
#[ignore = "needs the PostgreSQL and the mail server of tests/run.sh"]
async fn a_full_route_takes_nothing_and_loses_nothing() {
    let office = Office::new("route3").await;
    office.activate(GRANT_1).await;
    says(&office, GRANT_1, Answer::Valid);
    office.arrives(&message("waits", "a@sender.test", "waits")).await;
    let fill = "WITH m AS (INSERT INTO routed_message (organization,id,route_id,size) SELECT $1, gen_random_uuid(), $2, 0 FROM generate_series(1, $3) RETURNING id)
        INSERT INTO route_delivery (organization,id,route_id,route_revision,message,provider,interface_major,destination,grant_id,attachments,status,error_code)
        SELECT $1, gen_random_uuid(), $2, 1, id, 'test.fuzzypeanut.receiver', 1, 'queue-a', 'a0000000-0000-4000-8000-000000000001', true, 'failed', 'FILLER' FROM m";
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
    office.activate(GRANT_1).await;
    // Two places for one receiver, across two workers that claim at the same time.
    let ids = [office.delivery().await, office.delivery().await, office.delivery().await];
    let (one, two) = tokio::join!(office.claim(), office.claim());
    let jobs: Vec<Job> = one.into_iter().chain(two).collect();
    assert_eq!(jobs.len(), 2);
    assert_ne!(jobs[0].id, jobs[1].id);
    assert!(office.claim().await.is_empty(), "a third attempt at the same receiver");

    // An unknown outcome is tried again with the same ID, after a pause.
    let first = &jobs[0];
    assert!(state::settle(office.db(), first, &Outcome::Again { code: "OUTCOME_UNKNOWN", after: None, reached: true }).await.unwrap());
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
    for round in 0..3 {
        // The one whose claim expired waits like any other.
        if round == 1 { assert!(!again.contains(&second.id)); assert_eq!(office.state(second.id).await, ("queued".into(), Some("OUTCOME_UNKNOWN".into()), 1)); office.due(second.id).await; }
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
    state::settle(office.db(), &job, &Outcome::Again { code: "RECEIVER_BUSY", after: Some(5), reached: false }).await.unwrap();
    assert_eq!(office.state(lost).await, ("failed".into(), Some("RECEIVER_BUSY".into()), state::ATTEMPTS));
    // An administrator tries again: the same delivery, with all its attempts.
    state::repeat(office.db(), &office.who, lost, false).await.unwrap();
    assert_eq!(office.state(lost).await, ("queued".into(), None, 0));
    assert_eq!(code(state::repeat(office.db(), &office.who, lost, false).await), "DELIVERY_NOT_WAITING");
    // Without an answer of the platform the attempt does not count.
    let job = office.claim().await.remove(0);
    state::settle(office.db(), &job, &Outcome::Unanswered { after: None }).await.unwrap();
    assert_eq!(office.state(lost).await, ("queued".into(), None, 0));

    // A worker that dies every time: not for ever.
    let deadly = office.delivery().await;
    sqlx::query("UPDATE route_delivery SET attempts=$2 WHERE id=$1").bind(deadly).bind(state::ATTEMPTS - 1).execute(office.db()).await.unwrap();
    office.due(lost).await;
    state::discard(office.db(), &office.who, lost).await.unwrap();
    assert_eq!(office.claim().await.len(), 1);
    sqlx::query("UPDATE route_delivery SET lease_until=clock_timestamp() - interval '1 second' WHERE id=$1").bind(deadly).execute(office.db()).await.unwrap();
    assert!(office.claim().await.is_empty());
    assert_eq!(office.state(deadly).await, ("failed".into(), Some("OUTCOME_UNKNOWN".into()), state::ATTEMPTS));

    // A new grant while an attempt with the old one runs: its refusal holds nothing.
    for outcome in [Outcome::Refused(Refused::Withdrawn), Outcome::Unanswered { after: None }] {
        let running = office.delivery().await;
        let job = office.claim().await.remove(0);
        sqlx::query("UPDATE mail_route SET blocked_code='GRANT_WITHDRAWN', blocked_since=clock_timestamp() WHERE id=$1").bind(office.route).execute(office.db()).await.unwrap();
        let grant = Uuid::new_v4().to_string();
        office.activate(&grant).await;
        state::settle(office.db(), &job, &outcome).await.unwrap();
        assert_eq!(office.state(running).await, ("queued".into(), None, 0));
        office.due(running).await;
        let job = office.claim().await.remove(0);
        assert_eq!((job.id, &job.grant_id), (running, &grant));
        state::settle(office.db(), &job, &Outcome::Accepted { reference: None }).await.unwrap();
    }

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
    let route = office.activate(GRANT_1).await;
    let (db, who) = (office.db(), &office.who);
    let (running, waiting) = (office.delivery().await, office.delivery().await);
    sqlx::query("UPDATE route_delivery SET not_before=clock_timestamp() + interval '1 hour' WHERE id=$1").bind(waiting).execute(db).await.unwrap();
    let job = office.claim().await.remove(0);
    assert_eq!(job.id, running);
    assert_eq!(code(state::pause(db, who, office.route, route.revision + 7).await), "STALE_REVISION");
    let route = state::pause(db, who, office.route, route.revision).await.unwrap();
    assert_eq!(office.state(waiting).await.1.as_deref(), Some("ROUTE_PAUSED"));
    // The attempt that ran is not lost and does not go on either.
    state::settle(db, &job, &Outcome::Again { code: "OUTCOME_UNKNOWN", after: None, reached: true }).await.unwrap();
    assert_eq!(office.state(running).await.1.as_deref(), Some("ROUTE_PAUSED"));
    let route = state::resume(db, who, office.route, route.revision).await.unwrap();
    assert_eq!((office.state(running).await.0, office.state(waiting).await.0), ("queued".into(), "queued".into()));

    sqlx::query("UPDATE route_delivery SET not_before=clock_timestamp() + interval '1 hour' WHERE id=$1").bind(waiting).execute(db).await.unwrap();

    // Whether attachments go along counts for what was never sent, and not for what the receiver may have.
    let choices = || async { sqlx::query_as::<_, (bool, Vec<u8>)>("SELECT attachments, content_digest FROM route_delivery WHERE id=ANY($1) ORDER BY id=$2").bind(vec![running, waiting]).bind(waiting).fetch_all(db).await.unwrap() };
    let before = choices().await;
    let route = state::change(db, who, office.route, route.revision, &Wanted { attachments: false, ..wanted("queue-a") }).await.unwrap();
    let after = choices().await;
    assert_eq!((before[0].clone(), before[1].0, after[1].0), (after[0].clone(), true, false));
    assert_ne!(before[1].1, after[1].1);

    // Another destination: a draft again, without a grant. What waited stays with the old destination.
    let job = office.claim().await.remove(0);
    let route = state::change(db, who, office.route, route.revision, &wanted("queue-b")).await.unwrap();
    assert_eq!((route.state.as_str(), route.grant_id.as_deref()), ("draft", None));
    let kept = waiting;
    assert_eq!(job.id, running);
    assert_eq!(office.state(kept).await.1.as_deref(), Some("DESTINATION_CHANGED"));
    assert_eq!(code(state::reassign(db, who, job.id, true).await), "DELIVERY_NOT_WAITING");
    state::settle(db, &job, &Outcome::Again { code: "OUTCOME_UNKNOWN", after: None, reached: true }).await.unwrap();
    assert_eq!(office.state(job.id).await.1.as_deref(), Some("DESTINATION_CHANGED"));
    office.activate(GRANT_2).await;
    // Another server for sending or another name of the provider is the same Inbox, so nothing that waits there is forgotten.
    let account = office.account().await;
    let same = || accounts::Checked { display_name: "Help".into(), email: account.email.clone(), provider: "other".into(), imap: crate::net::Endpoint { security: crate::net::Security::Starttls, ..account.imap() },
        smtp: crate::net::Endpoint { host: "smtp.other.test".into(), ..account.smtp() }, username: account.username.clone(), sent_copy: "none".into(), retention_days: None };
    assert!(!super::mailbox::other_inbox(&account, &same()));
    assert!(super::mailbox::other_inbox(&account, &accounts::Checked { username: "other".into(), ..same() }));
    assert!(super::mailbox::other_inbox(&account, &accounts::Checked { imap: crate::net::Endpoint { host: "imap.other.test".into(), ..account.imap() }, ..same() }));
    // A grant for another destination than the route's is none.
    says_for(&office, GRANT_2, "queue-a", None);
    assert!(!authority::source(&office.app, &office.account().await).await);
    assert_eq!(office.route().await.blocked_code.as_deref(), Some("GRANT_MISMATCH"));
    says_for(&office, GRANT_2, "queue-b", None);
    assert!(authority::source(&office.app, &office.account().await).await);
    assert!(office.claim().await.is_empty(), "a message for the old destination was due after the change");
    assert_eq!(code(state::repeat(db, who, job.id, true).await), "DESTINATION_CHANGED");
    // It was tried at the old destination, which may have it. Trying again there does not make that unknown.
    sqlx::query("UPDATE route_delivery SET attempts=0 WHERE id=$1").bind(job.id).execute(db).await.unwrap();
    assert_eq!(code(state::reassign(db, who, job.id, false).await), "DUPLICATE_RISK_UNCONFIRMED");
    let new = state::reassign(db, who, job.id, true).await.unwrap();
    assert_eq!(office.state(job.id).await.0, "discarded");
    let moved = office.claim().await.remove(0);
    assert_eq!((moved.id, moved.message, moved.destination.as_str(), moved.grant_id.as_str()), (new, job.message, "queue-b", GRANT_2));
    let replaces: Option<Uuid> = sqlx::query_scalar("SELECT replaces FROM route_delivery WHERE id=$1").bind(new).fetch_one(db).await.unwrap();
    assert_eq!(replaces, Some(job.id));

    // Back to the first destination, or on to a third one: the first may still have it.
    state::settle(db, &moved, &Outcome::Refused(Refused::ReceiverInactive)).await.unwrap();
    let revision = office.route().await.revision;
    state::change(db, who, office.route, revision, &wanted("queue-a")).await.unwrap();
    office.activate(GRANT_3).await;
    assert_eq!(code(state::reassign(db, who, new, false).await), "DUPLICATE_RISK_UNCONFIRMED");
    let new = state::reassign(db, who, new, true).await.unwrap();
    let moved = office.claim().await.remove(0);
    assert_eq!((moved.id, moved.destination.as_str()), (new, "queue-a"));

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
#[ignore = "needs the PostgreSQL and the mail server of tests/run.sh"]
async fn a_pass_that_began_before_a_change_gives_nothing_to_the_new_destination() {
    let office = Office::new("route4").await;
    let (db, who) = (office.db(), &office.who);
    office.activate(GRANT_1).await;
    says(&office, GRANT_1, Answer::Valid);
    office.arrives(&message("listed", "a@sender.test", "for the first destination")).await;
    assert!(office.synchronize().await);
    // As if the pass had listed the message and not taken it yet.
    for table in ["route_delivery", "routed_message"] { sqlx::query(&format!("DELETE FROM {table} WHERE organization=$1")).bind(&who.organization).execute(db).await.unwrap(); }
    let begun = office.route().await;
    let held = sync::Held::alone(&office.app, office.account().await).await;
    let mut connection = office.connection().await;
    imap::select(&mut connection, "INBOX").await.unwrap();
    // Meanwhile the route gets another destination, whose grant is valid at once.
    state::change(db, who, office.route, begun.revision, &wanted("queue-b")).await.unwrap();
    says_for(&office, GRANT_2, "queue-b", None);
    office.activate(GRANT_2).await;
    let (id, name, uidvalidity): (Uuid, String, i64) = sqlx::query_as("SELECT id, name, uidvalidity FROM folder WHERE account_id=$1 AND role='inbox'").bind(office.account).fetch_one(db).await.unwrap();
    let inbox = intake::Inbox { id, name: &name, uidvalidity, old: 0, listed: true };
    let (_, taken) = intake::take(&office.app, &held, &mut connection, &begun, &inbox, tokio::time::Instant::now() + Duration::from_secs(20)).await.unwrap();
    assert_eq!((taken, office.states().await), (1, vec![self::held("WAITED_FOR_EARLIER_DESTINATION")]));
    // The pass did not end what it did not know of, so everything else that waited is held too.
    assert!(office.route().await.waited_uid.is_some());
}

#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn mail_that_waited_for_an_earlier_destination_needs_a_decision() {
    let office = Office::new("route4").await;
    let (db, who) = (office.db(), &office.who);
    let route = office.activate(GRANT_1).await;
    says(&office, GRANT_1, Answer::Valid);
    let route = state::pause(db, who, office.route, route.revision).await.unwrap();
    office.arrives(&message("meanwhile", "a@sender.test", "while the route was paused")).await;
    state::change(db, who, office.route, route.revision, &wanted("queue-b")).await.unwrap();
    office.activate(GRANT_2).await;
    says_for(&office, GRANT_2, "queue-b", None);
    office.arrives(&message("later", "a@sender.test", "for the new destination")).await;
    assert!(office.synchronize().await);
    assert_eq!(office.states().await, [held("WAITED_FOR_EARLIER_DESTINATION"), queued()]);
    // Everything is taken, so the next message is an ordinary one.
    assert_eq!(office.route().await.waited_uid, None);
    office.arrives(&message("last", "a@sender.test", "also new")).await;
    assert!(office.synchronize().await);
    assert_eq!(office.states().await[2], queued());
    let waited = office.deliveries().await[0].0;
    state::repeat(db, who, waited, false).await.unwrap();
    assert_eq!(office.states().await[0], queued());
    // A pause alone changes nothing for what arrives meanwhile.
    let route = office.route().await;
    let route = state::pause(db, who, office.route, route.revision).await.unwrap();
    office.arrives(&message("paused", "a@sender.test", "same destination")).await;
    state::resume(db, who, office.route, route.revision).await.unwrap();
    assert!(office.synchronize().await);
    assert_eq!(office.states().await[3], queued());
}

#[tokio::test]
#[ignore = "needs the PostgreSQL and the mail server of tests/run.sh"]
async fn a_message_has_one_effect_at_its_receiver() {
    let office = Office::new("route3").await;
    office.activate(GRANT_1).await;
    says(&office, GRANT_1, Answer::Valid);
    // Take what earlier tests left in this mailbox out of the way.
    office.synchronize().await;
    let first = office.delivery().await;
    // The receiver stores it and the answer is lost, twice.
    let records = office.receiver(|call| if call < 2 { Reply::Loses } else { Reply::Stores });
    for attempt in 1..=2 {
        office.deliver().await;
        assert_eq!(office.state(first).await, ("queued".into(), Some("OUTCOME_UNKNOWN".into()), attempt));
        office.deliver().await;
        assert_eq!(records.lock().unwrap()[0].1, attempt as u32, "an attempt before its time");
        office.due(first).await;
    }
    office.deliver().await;
    assert_eq!(office.state(first).await.0, "accepted");
    {
        let records = records.lock().unwrap();
        assert_eq!((records.len(), records[0].1), (1, 3));
        let body = &records[0].0;
        assert_eq!((body["envelope"]["routedAddress"].as_str(), body["test"].as_bool(), body["routeId"].as_str()), (Some("route3@example.test"), Some(false), Some(office.route.to_string().as_str())));
    }
    let reference: Option<String> = sqlx::query_scalar("SELECT reference FROM route_delivery WHERE id=$1").bind(first).fetch_one(office.db()).await.unwrap();
    assert_eq!(reference.as_deref(), Some("T-1"));

    // Every other answer, and what becomes of the delivery and of the number of its attempts.
    let says_code = |status, code: &str| Reply::Says(status, serde_json::json!({"code": code, "retryAfterSeconds": 7200}));
    type Case = (fn() -> Reply, (&'static str, Option<&'static str>, i32), bool);
    let cases: [Case; 8] = [
        (|| Reply::Says(422, serde_json::json!({"code": "ATTACHMENTS_REJECTED"})), ("failed", Some("ATTACHMENTS_REJECTED"), 1), true),
        (|| Reply::Says(409, serde_json::json!({"code": "DELIVERY_CONFLICT"})), ("failed", Some("DELIVERY_CONFLICT"), 1), true),
        (|| Reply::Says(404, serde_json::json!({"code": "DESTINATION_GONE"})), ("held", Some("DESTINATION_GONE"), 1), false),
        (|| Reply::Says(500, serde_json::json!({})), ("queued", Some("OUTCOME_UNKNOWN"), 1), true),
        (|| Reply::Fails(Failed::Retry { after: None }), ("queued", None, 0), false),
        (|| Reply::Fails(Failed::Unavailable { code: "PROVIDER_UNAVAILABLE".into() }), ("queued", Some("PROVIDER_UNAVAILABLE"), 1), false),
        (|| Reply::Fails(Failed::Unavailable { code: "PROVIDER_INACTIVE".into() }), ("held", Some("PROVIDER_INACTIVE"), 0), false),
        (|| Reply::Fails(Failed::Refused { code: "INVALID_REQUEST".into() }), ("held", Some("CALL_REFUSED"), 1), false),
    ];
    for (reply, (status, why, attempts), tried) in cases {
        let id = office.delivery().await;
        office.receiver(move |_| reply());
        office.deliver().await;
        assert_eq!(office.state(id).await, (status.to_owned(), why.map(str::to_owned), attempts));
        let now: bool = sqlx::query_scalar("SELECT tried FROM route_delivery WHERE id=$1").bind(id).fetch_one(office.db()).await.unwrap();
        assert_eq!(now, tried, "{why:?}");
        state::discard(office.db(), &office.who, id).await.unwrap();
    }
    let busy = office.delivery().await;
    office.receiver(move |_| says_code(503, "RECEIVER_BUSY"));
    office.deliver().await;
    let wait: f64 = sqlx::query_scalar("SELECT extract(epoch FROM not_before - clock_timestamp())::float8 FROM route_delivery WHERE id=$1").bind(busy).fetch_one(office.db()).await.unwrap();
    assert!((7000.0..=7200.0).contains(&wait), "{wait}");
    state::discard(office.db(), &office.who, busy).await.unwrap();

    // Without a valid grant for exactly this destination nobody is called, and it goes on when the grant is valid.
    let waits = office.delivery().await;
    let records = office.receiver(|_| Reply::Stores);
    for (refused, destination, code) in [(Some(Refused::Unconfirmed), "queue-a", "NOT_CONFIRMED"), (None, "queue-z", "GRANT_MISMATCH"), (Some(Refused::ReceiverInactive), "queue-a", "PROVIDER_INACTIVE")] {
        says_for(&office, GRANT_1, destination, refused);
        office.deliver().await;
        assert_eq!(office.state(waits).await, ("held".into(), Some(code.into()), 0));
        assert!(records.lock().unwrap().is_empty());
        says(&office, GRANT_1, Answer::Valid);
        authority::revive(&office.app).await.unwrap();
        assert_eq!(office.state(waits).await.0, "queued");
    }
    // Two workers at once, and one effect.
    tokio::join!(office.deliver(), office.deliver());
    assert_eq!(office.state(waits).await.0, "accepted");
    assert_eq!(records.lock().unwrap().iter().map(|(_, seen)| *seen).collect::<Vec<_>>(), [1]);

    // The test of an administrator says that it is one. There is one at a time.
    office.receiver(|_| Reply::Fails(Failed::Retry { after: None }));
    let test = state::test(office.db(), &office.who, office.route, super::envelope::synthetic).await.unwrap();
    assert_eq!(code(state::test(office.db(), &office.who, office.route, super::envelope::synthetic).await), "TEST_RUNNING");
    office.deliver().await;
    office.due(test).await;
    let records = office.receiver(|_| Reply::Stores);
    office.deliver().await;
    assert_eq!(office.state(test).await.0, "accepted");
    assert_eq!(records.lock().unwrap()[0].0["test"], true);
}

#[tokio::test]
#[ignore = "needs the PostgreSQL and the mail server of tests/run.sh"]
async fn a_receiver_reads_only_what_it_was_sent() {
    use axum::{extract::{OriginalUri, Path, State}, http::{HeaderMap, StatusCode}};
    let office = Office::new("route2").await;
    office.activate(GRANT_1).await;
    says(&office, GRANT_1, Answer::Valid);
    office.synchronize().await;
    let text = "0123456789".repeat(150_000);
    office.arrives(&format!("{}\r\n", message("parts", "a@sender.test", "").replace("Content-Type: text/plain; charset=utf-8\r\n\r\n", &format!("Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\n{text}\r\n--b\r\nContent-Type: text/csv\r\nContent-Disposition: attachment; filename=x.csv\r\n\r\na,b\r\n--b--")))).await;
    assert!(office.synchronize().await);
    let id = office.deliveries().await.pop().unwrap().0;
    let caller = |organization: &str, grant: &str, direction: &str, destination: &str| platform::Caller { organization: organization.into(), plugin: "test.fuzzypeanut.receiver".into(),
        interface: platform::RECEIVER.into(), major: 1, grant: grant.into(), destination: destination.into(), direction: direction.into(), until: Instant::now() + Duration::from_secs(60) };
    let own = caller(&office.who.organization, GRANT_1, "return", "queue-a");
    let read = |who: Option<platform::Caller>, part: &str, query: &str| {
        let (app, path) = (office.app.clone(), format!("/deliveries/{id}/parts/{part}?{query}"));
        let (token, part) = (Uuid::new_v4().to_string(), part.to_owned());
        if let Some(who) = who { CALLERS.lock().unwrap().insert(token.clone(), ("GET".into(), path.clone(), who)); }
        async move {
            let mut headers = HeaderMap::new();
            headers.insert("x-fp-service-call", token.parse().unwrap());
            let uri = format!("{}{}{path}", crate::PREFIX, super::parts::ROUTE).parse().unwrap();
            let answer = super::parts::read(State(app), headers, OriginalUri(uri), Path((id.to_string(), part))).await;
            let range = answer.headers().get("content-range").map(|v| v.to_str().unwrap().to_owned());
            (answer.status(), range, axum::body::to_bytes(answer.into_body(), 4 << 20).await.unwrap())
        }
    };
    let all = "offset=0&length=2097152";
    // Nothing before the first attempt.
    assert_eq!(read(Some(own.clone()), "text", all).await.0, StatusCode::NOT_FOUND);
    let records = office.receiver(|_| Reply::Stores);
    office.deliver().await;
    let body = records.lock().unwrap()[0].0.clone();
    assert_eq!((body["text"]["truncated"].as_bool(), body["attachments"][0]["filename"].as_str()), (Some(true), Some("x.csv")));
    let (status, range, first) = read(Some(own.clone()), "text", "offset=0&length=1000000").await;
    let total = body["text"]["bytes"].as_u64().unwrap();
    assert_eq!((status, range), (StatusCode::OK, Some(format!("bytes 0-999999/{total}"))));
    let (_, _, rest) = read(Some(own.clone()), "text", "offset=1000000&length=2097152").await;
    assert_eq!((first.len() + rest.len()) as u64, total);
    assert!(String::from_utf8([first, rest].concat()).unwrap().starts_with(&text));
    assert_eq!(&read(Some(own.clone()), "a0", all).await.2[..], b"a,b");
    for (part, query, status) in [("a1", all, StatusCode::NOT_FOUND), ("html", all, StatusCode::NOT_FOUND), ("a0", "offset=3&length=1", StatusCode::RANGE_NOT_SATISFIABLE), ("a0", "offset=0", StatusCode::RANGE_NOT_SATISFIABLE)] {
        assert_eq!(read(Some(own.clone()), part, query).await.0, status, "{part} {query}");
    }
    // If the answer about the caller is too old by then, the grant is asked for again.
    let old = platform::Caller { until: Instant::now(), ..own.clone() };
    assert_eq!(read(Some(old.clone()), "a0", all).await.0, StatusCode::OK);
    says(&office, GRANT_1, Answer::No(Refused::Withdrawn));
    assert_eq!(read(Some(old), "a0", all).await.0, StatusCode::SERVICE_UNAVAILABLE);
    says(&office, GRANT_1, Answer::Valid);
    // Another organization, grant, direction, destination, interface or application, and a caller that the platform does not know.
    let organization = &office.who.organization;
    for who in [caller("org-elsewhere", GRANT_1, "return", "queue-a"), caller(organization, GRANT_2, "return", "queue-a"), caller(organization, GRANT_1, "return", "queue-b"),
        platform::Caller { plugin: "test.fuzzypeanut.other".into(), ..own.clone() }] {
        assert_eq!(read(Some(who), "a0", all).await.0, StatusCode::NOT_FOUND);
    }
    for who in [Some(caller(organization, GRANT_1, "call", "queue-a")), Some(platform::Caller { interface: "org.fuzzypeanut.mail.submission".into(), ..own.clone() }), None] {
        assert_eq!(read(who, "a0", all).await.0, StatusCode::FORBIDDEN);
    }
    // Mail's copy is gone after its time.
    sqlx::query("UPDATE route_delivery SET updated_at=clock_timestamp() - interval '8 days' WHERE id=$1").bind(id).execute(office.db()).await.unwrap();
    state::forget(office.db()).await.unwrap();
    assert_eq!(read(Some(own), "a0", all).await.0, StatusCode::GONE);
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
    office.activate(GRANT_1).await;
    assert_eq!(code(state::activate(office.db(), &office.who, other, 1, GRANT_1, state::Beginning { uidvalidity: 1, uid: 0 }, None).await), "GRANT_IN_USE");
    assert_eq!(access::account(&office.app, &member, office.account, Level::Read).await.err().map(|f| f.1), Some("NOT_FOUND"));
    // The database holds the rest: nobody can use Mail, own a mailbox of a member, or share the organization's.
    for statement in ["INSERT INTO actor_access (organization,actor,authorized_at) VALUES ($1,'00000000-0000-0000-0000-000000000000',clock_timestamp())",
        "UPDATE account SET shared='full' WHERE organization=$1", "UPDATE account SET owner='member' WHERE organization=$1", "UPDATE account SET actor=gen_random_uuid() WHERE organization=$1",
        "UPDATE mail_route SET grant_id='grant-1' WHERE organization=$1 AND state='active'"] {
        assert!(sqlx::query(statement).bind(&office.who.organization).execute(office.db()).await.is_err(), "{statement}");
    }
    let claims = |sub: Uuid| { use base64::Engine; format!("e30.{}.sig", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(serde_json::json!({"sub": sub, "organization_id": "org-first"}).to_string())) };
    assert!(crate::claimed(&claims(Uuid::new_v4())).is_ok());
    assert!(crate::claimed(&claims(NOBODY)).is_err());
}

const APPLICATION: &str = "test.fuzzypeanut.receiver";

/// What the platform says about a grant for sending from the mailbox of the office.
fn sends(office: &Office, grant: &str, refused: Option<Refused>) {
    let target = Target { consumer: APPLICATION.into(), provider: crate::PLUGIN.into(), interface: super::outbound::INTERFACE.into(), major: 1, destination: office.account.to_string(), directions: vec!["call".into()] };
    GRANTS.lock().unwrap().insert((office.who.organization.clone(), grant.to_owned()), Grant { refused, target: Some(target) });
}

impl Office {
    async fn open(&self, open: bool) { sqlx::query("UPDATE account SET applications=$2 WHERE id=$1").bind(self.account).bind(open).execute(self.db()).await.unwrap(); }

    fn caller(&self, grant: &str) -> platform::Caller {
        platform::Caller { organization: self.who.organization.clone(), plugin: APPLICATION.into(), interface: super::outbound::INTERFACE.into(), major: 1, grant: grant.into(),
            destination: self.account.to_string(), direction: "call".into(), until: Instant::now() + Duration::from_secs(60) }
    }

    /// One call of the application, through Mail's own routes.
    async fn calls(&self, who: Option<platform::Caller>, method: &str, operation: &str, body: Vec<u8>) -> (u16, serde_json::Value) {
        let token = Uuid::new_v4().to_string();
        if let Some(who) = who { CALLERS.lock().unwrap().insert(token.clone(), (method.into(), operation.into(), who)); }
        let request = axum::http::Request::builder().method(method).uri(format!("{}{}{operation}", crate::PREFIX, super::outbound::ROUTE)).header("x-fp-service-call", token)
            .header("content-type", if method == "PUT" { "application/octet-stream" } else { "application/json" }).header("content-length", body.len()).body(axum::body::Body::from(body)).unwrap();
        let answer = hyper::service::Service::call(&hyper_util::service::TowerToHyperService::new(crate::router(self.app.clone())), request).await.unwrap();
        let status = answer.status().as_u16();
        let body = axum::body::to_bytes(answer.into_body(), 1 << 20).await.unwrap();
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }
    async fn submits(&self, grant: &str, message: &serde_json::Value) -> (u16, serde_json::Value) { self.calls(Some(self.caller(grant)), "POST", "/messages", serde_json::to_vec(message).unwrap()).await }
    async fn sent(&self, grant: &str, message: &serde_json::Value) -> serde_json::Value {
        let (status, body) = self.calls(Some(self.caller(grant)), "GET", &format!("/messages/{}", message["operationId"].as_str().unwrap()), vec![]).await;
        assert_eq!(status, 200, "{body}");
        body
    }
    /// The messages with this subject in the Inbox of a user of the test server, once `expected` of them are there or a minute
    /// has passed: a transport with a queue delivers after it has accepted.
    async fn received(&self, user: &str, subject: &str, expected: usize) -> Vec<String> {
        let until = Instant::now() + Duration::from_secs(60);
        loop {
            let found = self.inbox(user, subject).await;
            if found.len() >= expected || Instant::now() > until { return found }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
    async fn inbox(&self, user: &str, subject: &str) -> Vec<String> {
        let mut account = self.account().await;
        account.username = format!("{user}@example.test");
        let mut connection = accounts::connect_imap(&self.app, &account).await.expect("the recipient's mailbox");
        imap::select(&mut connection, "INBOX").await.unwrap();
        let mut found = Vec::new();
        for uid in imap::uid_search(&mut connection, &format!("HEADER Subject \"{subject}\"")).await.unwrap() {
            found.push(String::from_utf8(crate::messages::whole(&mut connection, uid, 1 << 20, false).await.unwrap().unwrap()).unwrap());
        }
        found
    }
}

fn outgoing(subject: &str) -> serde_json::Value {
    serde_json::json!({"operationId": Uuid::new_v4(), "to": [{"address": "route0@example.test", "name": "A customer"}], "subject": subject, "text": "An answer <b>\nfrom the desk", "automatic": false})
}

#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn the_backlog_of_applications_leaves_room_for_members() {
    // Four mailboxes of organizations at one SMTP server, two at another and one at a third, each with messages that are long due.
    let hosts = [0, 0, 0, 0, 1, 1, 2].map(|n| (n, format!("smtp{n}-{}.test", Uuid::new_v4().simple())));
    let hosts = hosts.clone().map(|(n, _)| hosts.iter().find(|(m, _)| *m == n).unwrap().1.clone());
    let mut offices = Vec::new();
    for host in &hosts {
        let office = Office::new("route5").await;
        sends(&office, SEND_1, None);
        office.open(true).await;
        for _ in 0..2 { assert_eq!(office.submits(SEND_1, &outgoing("backlog")).await.0, 200); }
        sqlx::query("UPDATE account SET smtp_host=$2 WHERE id=$1").bind(office.account).bind(host).execute(office.db()).await.unwrap();
        sqlx::query("UPDATE submission SET not_before=clock_timestamp() - interval '1 hour' WHERE account_id=$1").bind(office.account).execute(office.db()).await.unwrap();
        offices.push(office);
    }
    // A member at the first server sends now.
    let (db, member, account, own) = (offices[0].db(), Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    sqlx::query("INSERT INTO actor_access (organization,actor,authorized_at) VALUES ($1,$2,clock_timestamp())").bind(&offices[0].who.organization).bind(member).execute(db).await.unwrap();
    sqlx::query("INSERT INTO account (organization,actor,id,display_name,email,provider,imap_host,imap_port,imap_security,smtp_host,smtp_port,smtp_security,username,sealed_credential,status)
        SELECT organization,$2,$3,'A member','member@example.test',provider,imap_host,imap_port,imap_security,smtp_host,smtp_port,smtp_security,'member',sealed_credential,'connected' FROM account WHERE id=$1")
        .bind(offices[0].account).bind(member).bind(account).execute(db).await.unwrap();
    sqlx::query("INSERT INTO submission (organization,actor,id,account_id,message_id,subject,envelope_from,envelope_to,raw,status) VALUES ($1,$2,$3,$4,'member','Now','member@example.test',ARRAY['a@example.test'],'x','queued')")
        .bind(&offices[0].who.organization).bind(member).bind(own).bind(account).execute(db).await.unwrap();
    let claimed = crate::send::claimed(&offices[0].app).await;
    let mut at = Vec::new();
    for host in [&hosts[0], &hosts[4], &hosts[6]] {
        at.push(sqlx::query_scalar::<_, i64>("SELECT count(*) FROM submission s JOIN account a ON a.id=s.account_id WHERE s.id=ANY($1) AND a.smtp_host=$2 AND s.application IS NOT NULL").bind(&claimed).bind(host).fetch_one(db).await.unwrap());
    }
    // Two at a server and four in all.
    assert!(claimed.contains(&own) && at[0] <= 2 && at[1] <= 2 && at.iter().sum::<i64>() == 4, "{at:?}");
    // Nothing more for applications as long as these are on their way.
    assert!(crate::send::claimed(&offices[0].app).await.is_empty());
    for office in &offices { sqlx::query("DELETE FROM submission WHERE organization=$1").bind(&office.who.organization).execute(db).await.unwrap(); }
    sqlx::query("DELETE FROM account WHERE id=$1").bind(account).execute(db).await.unwrap();
}

#[tokio::test]
#[ignore = "needs the PostgreSQL and the mail server of tests/run.sh"]
async fn an_application_sends_once_and_only_from_its_address() {
    let office = Office::new("route5").await;
    sends(&office, SEND_1, None);
    let subject = Uuid::new_v4().simple().to_string();
    let mut message = outgoing(&subject);
    let bytes = |message: &serde_json::Value| serde_json::to_vec(message).unwrap();
    let refused = |code: &str| serde_json::json!({"code": code});

    // Not open to applications, or another grant than one for this.
    assert_eq!(office.submits(SEND_1, &message).await, (404, refused("DESTINATION_GONE")));
    office.open(true).await;
    let own = office.caller(SEND_1);
    for who in [None, Some(platform::Caller { interface: platform::RECEIVER.into(), ..own.clone() }), Some(platform::Caller { direction: "return".into(), ..own.clone() }), Some(platform::Caller { major: 2, ..own.clone() })] {
        assert_eq!(office.calls(who, "POST", "/messages", bytes(&message)).await, (403, refused("CALL_DENIED")));
    }
    for who in [platform::Caller { organization: "org-elsewhere".into(), ..own.clone() }, platform::Caller { destination: Uuid::new_v4().to_string(), ..own.clone() }] {
        assert_eq!(office.calls(Some(who), "POST", "/messages", bytes(&message)).await, (404, refused("DESTINATION_GONE")));
    }
    let (status, state) = office.calls(Some(own.clone()), "GET", "/destination", vec![]).await;
    assert_eq!((status, &state["address"], &state["availability"], &state["maxRecipients"]), (200, &"route5@example.test".into(), &"available".into(), &300.into()));

    // What is wrong with a message, and nothing of it is kept.
    let with = |field: &str, value: serde_json::Value| { let mut other = outgoing(&subject); other[field] = value; other };
    for (wrong, code) in [(with("to", serde_json::json!([])), "RECIPIENT_INVALID"), (with("to", serde_json::json!([{"address": "a@b.test\r\nBcc: c@d.test"}])), "RECIPIENT_INVALID"),
        (with("subject", "x\r\nBcc: c@d.test".into()), "MESSAGE_INVALID"), (with("html", "<p>both</p>".into()), "MESSAGE_INVALID"), (with("text", "x".repeat(1024 * 1024 + 1).into()), "MESSAGE_TOO_LARGE"),
        (with("attachments", serde_json::json!([{"attachmentId": Uuid::new_v4(), "filename": "a", "mediaType": "text/plain"}])), "ATTACHMENT_UNKNOWN"),
        (with("replyTo", serde_json::json!({"deliveryId": Uuid::new_v4()})), "REPLY_UNKNOWN"), (with("sendAt", "2999-01-01T00:00:00Z".into()), "MESSAGE_INVALID")] {
        assert_eq!(office.submits(SEND_1, &wrong).await, (422, refused(code)), "{code}");
    }
    let mut loops = with("automatic", true.into());
    loops["hops"] = 5.into();
    assert_eq!(office.submits(SEND_1, &loops).await, (422, refused("LOOP_DETECTED")));
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM submission WHERE organization=$1").bind(&office.who.organization).fetch_one(office.db()).await.unwrap();
    assert_eq!(kept, 0);

    // An attachment in two parts, one of them twice.
    let attachment = Uuid::new_v4();
    let part = |offset: usize, size: usize, bytes: &'static [u8]| office.calls(Some(own.clone()), "PUT", Box::leak(format!("/attachments/{attachment}?offset={offset}&size={size}").into_boxed_str()), bytes.to_vec());
    assert_eq!(part(3, 6, b"def").await, (409, refused("OFFSET_MISMATCH")));
    assert_eq!(part(0, 6, b"abc").await, (200, serde_json::json!({"received": 3, "size": 6})));
    message["attachments"] = serde_json::json!([{"attachmentId": attachment, "filename": "../a.txt", "mediaType": "text/plain"}]);
    assert_eq!(office.submits(SEND_1, &message).await, (422, refused("ATTACHMENT_UNKNOWN")));
    assert_eq!(part(0, 7, b"abc").await, (409, refused("SIZE_MISMATCH")));
    for _ in 0..2 { assert_eq!(part(3, 6, b"def").await, (200, serde_json::json!({"received": 6, "size": 6}))); }
    assert_eq!(part(3, 6, b"defg").await, (422, refused("PART_INVALID")));

    // The same message at the same time and again is one, and another one under its ID is none.
    message["from"] = "someone@else.test".into();
    message["automatic"] = true.into();
    let (one, two) = tokio::join!(office.submits(SEND_1, &message), office.submits(SEND_1, &message));
    assert_eq!((one.0, two.0, &one.1["status"], &one.1["conversationId"]), (200, 200, &"queued".into(), &two.1["conversationId"]));
    let mut other = message.clone();
    other["subject"] = "Another".into();
    assert_eq!(office.submits(SEND_1, &other).await, (409, refused("OPERATION_CONFLICT")));
    crate::send::once(&office.app).await;
    assert_eq!(office.sent(SEND_1, &message).await["status"], "relayed");
    crate::send::once(&office.app).await;
    assert_eq!(office.submits(SEND_1, &message).await.1["status"], "relayed");
    let received = office.received("route0", &subject, 1).await;
    assert_eq!(received.len(), 1);
    let text = &received[0];
    assert!(text.contains("route5@example.test") && !text.contains("someone@else.test") && text.contains("Auto-Submitted: auto-generated") && text.contains("&lt;b&gt;"), "{text}");
    assert!(text.contains("filename=\"a.txt\"") && text.contains("\r\nabcdef\r\n"), "{text}");
    // Another application, or the same one at another address, does not find it.
    let elsewhere = platform::Caller { plugin: "test.fuzzypeanut.other".into(), ..own.clone() };
    assert_eq!(office.calls(Some(elsewhere), "GET", &format!("/messages/{}", message["operationId"].as_str().unwrap()), vec![]).await, (404, refused("OPERATION_UNKNOWN")));

    // The customer answers: the delivery names the conversation, and an answer to it stays in it.
    office.activate(GRANT_1).await;
    says(&office, GRANT_1, Answer::Valid);
    let (id, conversation): (String, Uuid) = sqlx::query_as("SELECT message_id, id FROM submission WHERE organization=$1").bind(&office.who.organization).fetch_one(office.db()).await.unwrap();
    assert_eq!(one.1["conversationId"], conversation.to_string());
    office.arrives(&format!("In-Reply-To: <{id}>\r\nAuto-Submitted: auto-replied\r\n{}", self::message("the-answer", "route0@example.test", "Thank you."))).await;
    assert!(office.synchronize().await);
    let records = office.receiver(|_| Reply::Stores);
    office.deliver().await;
    let delivery = records.lock().unwrap()[0].0.clone();
    assert_eq!((&delivery["correlation"], &delivery["hops"]), (&conversation.to_string().into(), &1.into()));
    let mut reply = outgoing(&format!("Re {subject}"));
    reply["replyTo"] = serde_json::json!({"deliveryId": delivery["deliveryId"]});
    let (status, state) = office.submits(SEND_1, &reply).await;
    assert_eq!((status, &state["conversationId"]), (200, &conversation.to_string().into()), "{state}");
    crate::send::once(&office.app).await;
    let received = office.received("route0", &format!("Re {subject}"), 1).await;
    assert!(received.len() == 1 && received[0].contains(&id) && received[0].contains(delivery["headers"]["messageId"].as_str().unwrap()) && !received[0].contains("Auto-Submitted"), "{received:?}");
    // The route gives no right to send, and an automatic answer in a loop ends even if the application counts wrongly.
    sqlx::query("UPDATE routed_message SET hops=5 WHERE organization=$1").bind(&office.who.organization).execute(office.db()).await.unwrap();
    let mut answer = outgoing("loop");
    answer["automatic"] = true.into();
    answer["replyTo"] = reply["replyTo"].clone();
    assert_eq!(office.submits(SEND_1, &answer).await, (422, refused("LOOP_DETECTED")));
}

#[tokio::test]
#[ignore = "needs the PostgreSQL and the mail server of tests/run.sh"]
async fn a_message_of_an_application_waits_for_its_grant_for_a_day() {
    let office = Office::new("route5").await;
    office.open(true).await;
    let subject = Uuid::new_v4().simple().to_string();
    let count = async |expected| office.received("route0", &subject, expected).await.len();
    // The grant is withdrawn between the request and the worker, or is for something else.
    sends(&office, SEND_1, Some(Refused::Withdrawn));
    let message = outgoing(&subject);
    assert_eq!(office.submits(SEND_1, &message).await.0, 200);
    crate::send::once(&office.app).await;
    let state = office.sent(SEND_1, &message).await;
    assert_eq!((&state["status"], &state["code"], &state["attempts"]), (&"queued".into(), &"GRANT_WITHDRAWN".into(), &0.into()));
    let route = Grant { refused: None, target: Some(Target { consumer: APPLICATION.into(), provider: crate::PLUGIN.into(), interface: super::outbound::INTERFACE.into(), major: 1, destination: Uuid::new_v4().to_string(), directions: vec!["call".into()] }) };
    GRANTS.lock().unwrap().insert((office.who.organization.clone(), SEND_1.into()), route);
    crate::send::once(&office.app).await;
    assert_eq!(office.sent(SEND_1, &message).await["code"], "GRANT_MISMATCH");
    // A new one for the same address, with which the application has made one call.
    sends(&office, SEND_2, None);
    crate::send::once(&office.app).await;
    let tried: (String, i32) = sqlx::query_as("SELECT status, attempts FROM submission WHERE organization=$1").bind(&office.who.organization).fetch_one(office.db()).await.unwrap();
    assert_eq!((tried, count(0).await), (("queued".into(), 0), 0));
    office.calls(Some(office.caller(SEND_2)), "GET", "/destination", vec![]).await;
    crate::send::once(&office.app).await;
    let state = office.sent(SEND_2, &message).await;
    assert_eq!((&state["status"], state.get("code")), (&"relayed".into(), None));
    assert_eq!(count(1).await, 1);

    // After a day it fails, also when the grant is valid again then; a person can send it again.
    sends(&office, SEND_2, Some(Refused::MailInactive));
    let late = outgoing(&subject);
    office.submits(SEND_2, &late).await;
    crate::send::once(&office.app).await;
    assert_eq!(office.sent(SEND_2, &late).await["code"], "CONSUMER_INACTIVE");
    sqlx::query("UPDATE submission SET ungranted_since=clock_timestamp() - interval '25 hours' WHERE organization=$1 AND status='queued'").bind(&office.who.organization).execute(office.db()).await.unwrap();
    sends(&office, SEND_2, None);
    crate::send::once(&office.app).await;
    let state = office.sent(SEND_2, &late).await;
    assert_eq!((&state["status"], &state["code"]), (&"failed".into(), &"GRANT_WITHDRAWN".into()));
    let path = |message: &serde_json::Value, what: &str| format!("/messages/{}/{what}", message["operationId"].as_str().unwrap());
    let own = || Some(office.caller(SEND_2));
    let empty = || b"{}".to_vec();
    assert_eq!(office.calls(own(), "POST", &path(&late, "resubmit"), empty()).await.1["status"], "queued");
    crate::send::once(&office.app).await;
    assert_eq!(count(2).await, 2);

    // Nobody knows whether it was sent: only a person's confirmation sends it again.
    sqlx::query("UPDATE submission SET status='unknown', raw='x' WHERE organization=$1 AND ungranted_since IS NULL AND id=(SELECT submission_id FROM application_message WHERE operation_id=$2)")
        .bind(&office.who.organization).bind(Uuid::parse_str(late["operationId"].as_str().unwrap()).unwrap()).execute(office.db()).await.unwrap();
    crate::send::once(&office.app).await;
    assert_eq!(office.sent(SEND_2, &late).await["status"], "unknown");
    assert_eq!(office.calls(own(), "POST", &path(&late, "resubmit"), empty()).await.1["code"], "DUPLICATE_RISK_UNCONFIRMED");

    // Cancelled before its time, and a closed address sends nothing more.
    let (mut later, closed) = (outgoing(&subject), outgoing(&subject));
    later["sendAt"] = serde_json::json!(chrono::Utc::now() + chrono::Duration::hours(1));
    assert_eq!(office.submits(SEND_2, &later).await.1["status"], "scheduled");
    for _ in 0..2 { assert_eq!(office.calls(own(), "POST", &path(&later, "cancel"), vec![]).await.1["status"], "cancelled"); }
    assert_eq!(office.submits(SEND_2, &later).await.1["status"], "cancelled");
    assert_eq!(office.submits(SEND_2, &closed).await.0, 200);
    office.open(false).await;
    crate::send::once(&office.app).await;
    assert_eq!(office.submits(SEND_2, &closed).await.0, 404);
    office.open(true).await;
    assert_eq!(office.sent(SEND_2, &closed).await["code"], "SEND_NOT_PERMITTED");
    assert_eq!(count(2).await, 2);

    // An answer about the caller that is too old by the time something is stored is asked for again.
    let old = |grant: &str| platform::Caller { until: Instant::now(), ..office.caller(grant) };
    let (late_yes, late_no) = (outgoing(&subject), outgoing(&subject));
    sends(&office, SEND_3, Some(Refused::Withdrawn));
    assert_eq!(office.calls(Some(old(SEND_2)), "POST", "/messages", serde_json::to_vec(&late_yes).unwrap()).await.0, 200);
    assert_eq!(office.calls(Some(old(SEND_3)), "POST", "/messages", serde_json::to_vec(&late_no).unwrap()).await.0, 503);
    assert_eq!(office.calls(own(), "GET", path(&late_no, "").trim_end_matches('/'), vec![]).await.1["code"], "OPERATION_UNKNOWN");
    assert_eq!(office.calls(own(), "POST", &path(&late_yes, "cancel"), vec![]).await.0, 200);

    // Each application has its own share of the space. One that failed is given up by the application or by an administrator.
    let (mut kept, mut failed) = (outgoing(&subject), outgoing(&subject));
    for message in [&mut kept, &mut failed] { message["sendAt"] = serde_json::json!(chrono::Utc::now() + chrono::Duration::hours(1)); assert_eq!(office.submits(SEND_2, message).await.0, 200); }
    let of = "(SELECT submission_id FROM application_message WHERE operation_id=$1)";
    let fill = format!("INSERT INTO submission SELECT (jsonb_populate_record(s, jsonb_build_object('id', gen_random_uuid(), 'message_id', gen_random_uuid(), 'status', 'failed'))).* FROM submission s, generate_series(1, $2) WHERE s.id={of}");
    let stored = || async { sqlx::query_scalar::<_, i64>("SELECT count(*) FROM submission WHERE organization=$1 AND raw IS NOT NULL").bind(&office.who.organization).fetch_one(office.db()).await.unwrap() };
    let id = |message: &serde_json::Value| Uuid::parse_str(message["operationId"].as_str().unwrap()).unwrap();
    sqlx::query(&fill).bind(id(&failed)).bind((crate::storage::APPLICATION_MESSAGES - stored().await) as i32).execute(office.db()).await.unwrap();
    let another = outgoing(&subject);
    assert_eq!(office.submits(SEND_2, &another).await, (503, serde_json::json!({"code": "STORAGE_FULL", "retryAfterSeconds": 600})));
    let mut tx = office.db().begin().await.unwrap();
    assert!(crate::storage::application(&mut tx, &office.who.organization, "test.fuzzypeanut.other", 1000).await.unwrap(), "another application still has room");
    assert!(!crate::storage::application(&mut tx, &office.who.organization, "test.fuzzypeanut.other", crate::storage::APPLICATION_BYTES + 1).await.unwrap());
    drop(tx);
    sqlx::query(&format!("UPDATE submission SET status='failed' WHERE id={of}")).bind(id(&failed)).execute(office.db()).await.unwrap();
    for _ in 0..2 { assert_eq!(office.calls(own(), "POST", &path(&failed, "cancel"), vec![]).await.1["status"], "cancelled"); }
    assert_eq!(office.calls(own(), "POST", &path(&failed, "resubmit"), empty()).await.1["code"], "RESUBMIT_NOT_ALLOWED");
    assert_eq!(office.submits(SEND_2, &another).await.0, 200);
    assert_eq!(super::outbound::remove(office.db(), &office.who, "test.fuzzypeanut.other").await.unwrap(), 0);
    assert!(super::outbound::remove(office.db(), &office.who, APPLICATION).await.unwrap() > 400);
    // What waits is not touched.
    assert_eq!((office.sent(SEND_2, &kept).await["status"].clone(), office.sent(SEND_2, &another).await["status"].clone()), ("scheduled".into(), "queued".into()));
    assert!(stored().await < 5);

    // A member never has a message of an application, and the database lets none be mixed.
    for wrong in ["UPDATE submission SET actor=gen_random_uuid() WHERE organization=$1", "UPDATE submission SET application=NULL, grant_id=NULL WHERE organization=$1",
        "UPDATE submission SET grant_id='send-1' WHERE organization=$1"] {
        assert!(sqlx::query(wrong).bind(&office.who.organization).execute(office.db()).await.is_err(), "{wrong}");
    }
}
