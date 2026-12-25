//! Engine A against the real programs (PRD 0093, order step 8, "8c"). Every test here is ignored by default and is
//! run by tests/engine-a.sh inside its test network, where the three workloads run with their agents:
//!
//!   FP_ENGINE_A_BINDING        the operator's binding directory (`revision::Binding::load`), with run-time test keys
//!   FP_ENGINE_A_DATABASE_URL   a PostgreSQL of the run, for the tests that go through the hosting layer
//!   FP_ENGINE_A_PEER           the directory in which the synthetic peer keeps what it received
//!   FP_ENGINE_A_OUT            where each test leaves its result as JSON
//!
//! Synthetic names under .test only. Nothing here runs in `docker build --target test .`.

use std::{collections::BTreeMap, path::{Path, PathBuf}, sync::{Arc, Mutex, atomic::{AtomicBool, Ordering}}, time::{Duration, Instant}};
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::{PgConnectOptions, PgPoolOptions, PgSslMode}};
use crate::{engine::contract::{self, Witness}, hosting::{Admitted, AdmittedServer, DnsProof, Hosting}, secret::Sealer};
use super::{*, render::{Deployment, Revision, Settings}, wire::Why};

/// The synthetic peer, whose name and address the test resolver publishes: mail the cases hand over comes in its name.
const PEER: &str = "mx.peer.test";
fn variable(name: &str) -> String { std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set: tests/engine-a.sh runs these tests")) }
fn binding() -> Binding { Binding::load(Path::new(&variable("FP_ENGINE_A_BINDING"))).expect("the binding of the run") }
/// Limits that a burst from one test client stays below.
fn generous() -> Limits {
    Limits::new(LimitValues { message_bytes: 26_214_400, connections_per_minute: 10_000, messages_per_minute: 10_000, recipients_per_minute: 100_000, sign_ins_per_minute: 10_000,
        recipients_per_message: 100, connections_per_mailbox: 50, sign_in_delay_seconds: 1 }).expect("limits")
}
fn result(name: &str, value: &Value) {
    println!("RESULT {name} {value}");
    std::fs::write(PathBuf::from(variable("FP_ENGINE_A_OUT")).join(format!("{name}.json")), serde_json::to_vec_pretty(value).expect("JSON")).expect("the result is written");
}
async fn database() -> PgPool {
    let _ = rustls::crypto::ring::default_provider().install_default();
    // The run's own PostgreSQL on the internal test network: synthetic data, no TLS, gone with the run.
    let options = variable("FP_ENGINE_A_DATABASE_URL").parse::<PgConnectOptions>().expect("a database URL").ssl_mode(PgSslMode::Disable);
    let db = PgPoolOptions::new().max_connections(4).connect_with(options).await.expect("the run's database");
    sqlx::migrate!().run(&db).await.expect("Mail's migrations");
    db
}
fn checked(organization: &str) -> Checked { Checked { organization: organization.to_owned(), actor: Uuid::new_v4() } }
fn message(from: &str, subject: &str) -> Vec<u8> {
    format!("From: {from}\r\nTo: undisclosed-recipients:;\r\nSubject: {subject}\r\nMessage-ID: <{}@live.test>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nA synthetic message.\r\n", Uuid::new_v4()).into_bytes()
}
async fn signed_in(engine: &EngineA, user: &str, secret: &Credential) -> Option<mailer::Imap> {
    match engine.sign_in(user, secret).await { Ok(imap) => Some(imap), Err(Refusal::Disabled) => None, Err(refusal) => panic!("the store could not be asked: {refusal:?}") }
}
/// Every token in the two folders a delivery can be filed in, with its folder.
async fn tokens(imap: &mut mailer::Imap) -> Vec<(Folder, String)> {
    let mut found = Vec::new();
    for (folder, name) in [(Folder::Inbox, "INBOX"), (Folder::Junk, "Junk")] { for token in imap.tokens(name).await.expect("the folder is read") { found.push((folder, token)) } }
    found
}
/// The folder that holds a delivery, read over IMAP as the member, waiting for the store to file it.
async fn filed(engine: &EngineA, address: &str, secret: &Credential, wanted: DeliveryId, wait: Duration) -> Option<Folder> {
    let end = Instant::now() + wait;
    let mut imap = signed_in(engine, address, secret).await?;
    loop {
        if let Some((folder, _)) = tokens(&mut imap).await.into_iter().find(|(_, token)| token.parse().is_ok_and(|token: Uuid| delivery(&token, address) == wanted)) { return Some(folder) }
        if Instant::now() >= end { return None }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}
async fn member(db: &PgPool, organization: &str) -> Uuid {
    let member = Uuid::new_v4();
    sqlx::query("INSERT INTO actor_access (organization,actor,authorized_at) VALUES ($1,$2,clock_timestamp())").bind(organization).bind(member).execute(db).await.expect("a member");
    member
}
fn in_force(status: &Status, revision: u64) -> bool {
    status.healthy && status.pending_revision.is_none() && status.active_revision == revision
        && status.parts.iter().all(|part| part.healthy && part.revision == revision && part.hash == status.parts[0].hash && part.hash != NOTHING)
}

#[test]
fn the_agent_and_the_renderer_stage_with_the_same_modes_and_hash() {
    assert_eq!(wire::DIRECTORY_MODE, render::staging::DIRECTORY_MODE);
    for program in Program::ALL { assert_eq!(wire::file_mode(program.directory()), render::staging::file_mode(program)) }
    assert_eq!(wire::PROGRAMS, Program::ALL.map(Program::directory));
    // The agent hashes what it staged the way the renderer hashed what it rendered.
    let deployment = Deployment { hostname: Domain::parse("mail.example.test").expect("a name"), transport: render::Host::parse("postfix").expect("a host"),
        store: render::Host::parse("dovecot").expect("a host"), filter: render::Host::parse("rspamd").expect("a host"), resolver: "192.0.2.53".parse().expect("an address") };
    let rendered = render::render(&Settings { deployment, limits: generous(), sensitivity: Sensitivity::Medium, blocked: Vec::new(), organizations: Vec::new() }).expect("renders");
    assert_eq!(wire::digest(rendered.files().iter().map(|(path, bytes)| (path.as_str(), bytes.as_slice()))), rendered.hash());
    for program in Program::ALL {
        assert_eq!(wire::digest(rendered.of(program)), rendered.hash_of(program));
        assert!(rendered.of(program).all(|(path, _)| wire::is_path(path)), "{program:?}");
    }
    let token = Uuid::from_u128(7);
    assert_eq!(delivery(&token, "olivia@example.test"), delivery(&token, "olivia@example.test"));
    assert_ne!(delivery(&token, "olivia@example.test"), delivery(&token, "sam@second.test"));
    assert_ne!(delivery(&token, "olivia@example.test"), delivery(&Uuid::from_u128(8), "olivia@example.test"));
}

#[test]
fn a_binding_is_read_whole_or_not_at_all() {
    let nowhere = Binding::load(Path::new("/nonexistent/engine-a")).err().expect("no binding").to_string();
    assert!(nowhere.contains("mail engine binding"), "{nowhere}");
}

/// 4b. Mail's own code path: an administrator's calls go through the hosting layer and the adapter with a real
/// PostgreSQL; the revision is rendered, staged and switched by the agents; then mail is received and read with the
/// credential that was issued.
#[tokio::test]
#[ignore = "needs the Engine A harness (tests/engine-a.sh)"]
async fn mail_enables_a_domain_and_the_mailbox_receives_and_is_read() {
    let db = database().await;
    let engine = Arc::new(EngineA::new(binding(), generous(), None, 1000).introduced_as(PEER));
    engine.attach(&db);
    let sealer = Sealer::new(&[7; 32]).expect("a key");
    let hosting = Hosting::new(&db, Some(&*engine), &sealer);
    let organization = "org-live";
    let who = Admitted::synthetic(organization, Uuid::new_v4());
    let account = member(&db, organization).await;

    let before = engine.status(Reach::Organization(&checked(organization))).await.expect("status before");
    let (_, added) = hosting.domain_add(&who, "live.test").await.expect("the domain is added");
    let verified = hosting.domain_verify(&who, &DnsProof::synthetic("live.test")).await.expect("the domain is verified");
    let (mailbox, created) = hosting.mailbox_create(&who, "olivia@live.test", account).await.expect("the mailbox is created");
    let issued = hosting.credential_issue(&who, mailbox.0).await.expect("the credential is issued");
    for (what, change) in [("domain.add", added), ("domain.verify", verified), ("mailbox.create", created), ("credential.issue", issued.change)] {
        assert_eq!(change.state, RevisionState::Active, "{what} was recorded as {change:?}");
    }
    // What else the engine is configured from goes through the hosting layer into Mail's tables too: the sensitivity,
    // blocked senders at the three levels and the name of a DKIM key (the key of the settings fixture, an operator secret).
    let server = AdmittedServer::synthetic(organization, Uuid::new_v4());
    let list = |entries: &[&str]| entries.iter().map(|entry| (*entry).to_owned()).collect::<Vec<String>>();
    for (what, change) in [("sensitivity", hosting.sensitivity_set(&server, Sensitivity::High).await), ("the server's list", hosting.blocked_server_set(&server, &list(&["blocked-server.test"])).await),
        ("the organization's list", hosting.blocked_organization_set(&who, &list(&["pest@blocked-organization.test"])).await),
        ("the member's list", hosting.blocked_personal_set(&who, mailbox.0, &list(&["pest@blocked.test", "elsewhere.test"])).await),
        ("the key name", hosting.dkim_set(&who, "live.test", Some("example-test-2026")).await)] {
        assert_eq!(change.unwrap_or_else(|refused| panic!("{what}: {refused:?}")).state, RevisionState::Active, "{what}");
    }
    let revisions = hosting.revisions(&who).await.expect("revisions");
    assert_eq!(revisions.active, revisions.target, "Mail's tables hold a revision that is not in force");
    let status = hosting.status(&who).await.expect("status");
    assert!(status.active_revision > before.active_revision && in_force(&status, status.active_revision), "{status:?}");
    assert_eq!(status.engine.name, NAME);

    // The hash in the store's sign-in file is the one in Mail's table: the store takes the secret Mail sealed.
    let secret = sealer.open(&issued.sealed, organization, account, mailbox.0).expect("the sealed credential opens");
    assert!(hosting.credential_check(&who, mailbox.0, issued.credential.0, &issued.sealed).await.expect("the store is asked").accepted);
    assert!(signed_in(&engine, "olivia@live.test", &Credential::from("synthetic-wrong-guess")).await.is_none(), "the store took another secret");
    let held: String = sqlx::query_scalar("SELECT hash FROM hosted_credential WHERE id=$1").bind(issued.credential.0).fetch_one(&db).await.expect("the hash");
    assert!(held.starts_with("$argon2id$v=19$") && !held.contains(secret.expose()));

    let receipt = engine.receive(&Inbound { sender: Some("peer@peer.test".into()), recipients: vec!["olivia@live.test".into(), "nobody@live.test".into()], message: message("peer@peer.test", "Hello Olivia") })
        .await.expect("the transport is reached");
    assert_eq!((receipt.recipients[0].outcome, receipt.recipients[1].outcome, receipt.recipients[1].reason), (Accepted::Accepted, Accepted::Refused, Some(Refusal::UnknownRecipient)), "{receipt:?}");
    let folder = filed(&engine, "olivia@live.test", &secret, receipt.recipients[0].deliveries[0], Duration::from_secs(60)).await.expect("the message is in the mailbox");
    hosting.delivery_record(mailbox, receipt.recipients[0].deliveries[0], None).await.expect("the delivery is recorded");

    // A second start of Mail finds the engine running what the tables say, and changes nothing.
    let again = EngineA::new(binding(), generous(), None, 1000).introduced_as(PEER);
    again.attach(&db);
    let access = again.imap_access(&checked(organization), mailbox).await.expect("where the mailbox is served");
    let unchanged = again.status(Reach::Organization(&checked(organization))).await.expect("status");
    // The restart lost nothing: the sensitivity, the lists and the key name came back from Mail's tables, so the second
    // adapter rendered the revision that is in force, byte for byte, and put no other in its place.
    assert_eq!((unchanged.active_revision, unchanged.pending_revision), (status.active_revision, None), "a restart of Mail rendered another revision");
    assert_eq!(unchanged.parts.iter().map(|part| &part.hash).collect::<Vec<_>>(), status.parts.iter().map(|part| &part.hash).collect::<Vec<_>>());
    let rendered = again.inner.lock().await.model.settings(&again.binding.deployment, again.limits).map(|settings| render::render(&settings).expect("renders").hash()).expect("settings");
    assert_eq!(rendered, status.parts[0].hash, "the restarted adapter's view does not render to the revision in force");
    assert_eq!(again.inner.lock().await.model.sensitivity, Sensitivity::High);
    result("mail-path", &json!({"activeRevision": status.active_revision, "hash": status.parts[0].hash, "parts": status.parts, "folder": folder, "imap": access,
        "revisions": {"active": revisions.active.map(|r| r.revision), "target": revisions.target.map(|r| r.revision)}}));
}

fn base(binding: &Binding) -> Revision {
    render::render(&Settings { deployment: Deployment { ..binding.deployment.clone() }, limits: generous(), sensitivity: Sensitivity::Medium, blocked: Vec::new(), organizations: Vec::new() }).expect("an empty installation renders")
}
async fn next(binding: &Binding) -> u64 {
    binding.reports().await.iter().flatten().flat_map(|state| state.loaded.iter().chain(&state.current).chain(&state.staged)).map(|named| named.revision).max().unwrap_or(0) + 1
}

/// 4c. A revision that a program's own checker refuses is staged nowhere and switched nowhere: all three programs
/// keep running the revision before, and say so.
#[tokio::test]
#[ignore = "needs the Engine A harness (tests/engine-a.sh)"]
async fn a_revision_the_checker_refuses_is_not_switched() {
    let binding = binding();
    let good = base(&binding);
    let first = next(&binding).await;
    assert_eq!(binding.apply(first, &good).await, Applied::Active, "a rendered revision is put in force");
    let before = binding.reports().await.map(|state| state.expect("an agent answers"));
    assert!(before.iter().all(|state| revision::runs(state, first, &good.hash())), "{before:?}");
    let mut refused = Vec::new();
    for (program, path, bytes) in [
        (Program::Dovecot, "dovecot/dovecot.conf", [good.files()["dovecot/dovecot.conf"].as_slice(), b"no_such_setting_of_the_store = yes\n"].concat()),
        (Program::Postfix, "postfix/main.cf", [good.files()["postfix/main.cf"].as_slice(), b"no_such_parameter_of_the_transport = yes\n"].concat()),
        (Program::Rspamd, "rspamd/rspamd.conf", [good.files()["rspamd/rspamd.conf"].as_slice(), b"no_such_section {\n"].concat()),
    ] {
        let bad = good.clone().with(path, &bytes);
        let number = next(&binding).await;
        // The program's agent alone, to see its reason; then the whole protocol.
        let files = bad.of(program).map(|(path, bytes)| wire::File { path: path.to_owned(), content: base64::Engine::encode(&base64::engine::general_purpose::STANDARD, bytes) }).collect();
        let answer = binding.ask(program, &Request::Stage { revision: number, hash: bad.hash(), part: bad.hash_of(program), files }, Duration::from_secs(120)).await.expect("the agent answers");
        assert_eq!(answer.refused, Some(Why::CheckRefused), "{program:?}");
        assert_eq!(binding.apply(number, &bad).await, Applied::Refused, "{program:?}");
        let after = binding.reports().await.map(|state| state.expect("an agent answers"));
        assert_eq!(after, before, "a refused revision changed what an agent reports");
        assert!(after.iter().all(|state| state.staged.iter().all(|staged| staged.revision != number)), "the refused revision is still staged: {after:?}");
        refused.push(json!({"program": program.directory(), "revision": number, "reason": answer.refused}));
    }
    // E-4: a revision every program would take, with a setting outside the rendering allow-list (the transport would
    // relay through another host). Mail itself does not stage it: no agent is asked, and nothing of it is on a volume.
    let unlisted = good.clone().with("postfix/main.cf", &[good.files()["postfix/main.cf"].as_slice(), b"relayhost = peer.test\n"].concat());
    let number = next(&binding).await;
    assert_eq!(binding.apply(number, &unlisted).await, Applied::Refused, "a revision that sets an identifier outside the allow-list was applied");
    let after = binding.reports().await.map(|state| state.expect("an agent answers"));
    assert_eq!(after, before, "a revision outside the allow-list changed what an agent reports");
    result("unlisted", &json!({"revision": number, "setting": "relayhost", "departures": allowed::outside(&unlisted).len(), "stagedAnywhere": false}));
    // What is not a revision at all is refused before any checker runs.
    let number = next(&binding).await;
    let file = |path: &str, bytes: &[u8]| wire::File { path: path.to_owned(), content: base64::Engine::encode(&base64::engine::general_purpose::STANDARD, bytes) };
    let stage = |files: Vec<wire::File>, part: String| Request::Stage { revision: number, hash: good.hash(), part, files };
    let own: Vec<wire::File> = good.of(Program::Dovecot).map(|(path, bytes)| file(path, bytes)).collect();
    for (request, why) in [
        (stage(own.clone(), good.hash_of(Program::Postfix)), Why::HashMismatch),
        (stage(vec![file("../../srv/vmail/x", b"x")], wire::digest([("../../srv/vmail/x", b"x".as_slice())].into_iter())), Why::Unsafe),
        (stage(vec![file("dovecot.conf", b"-----BEGIN PRIVATE KEY-----\n")], wire::digest([("dovecot.conf", b"-----BEGIN PRIVATE KEY-----\n".as_slice())].into_iter())), Why::Unsafe),
        (Request::Switch { revision: number, hash: good.hash() }, Why::NotStaged),
        (Request::Discard { revision: first, hash: good.hash() }, Why::InForce),
        (Request::Queue {}, Why::NotThisProgram),
        (Request::EndSessions { user: "*".into() }, Why::Malformed),
    ] {
        let answer = binding.ask(Program::Dovecot, &request, Duration::from_secs(60)).await.expect("the agent answers");
        assert_eq!(answer.refused, Some(why));
    }
    assert_eq!(binding.ask(Program::Postfix, &Request::Sessions { user: "olivia@example.test".into() }, Duration::from_secs(20)).await.expect("the agent answers").refused, Some(Why::NotThisProgram));
    assert_eq!(binding.reports().await.map(|state| state.expect("an agent answers")), before);
    // And the engine still takes a good revision afterwards.
    let last = next(&binding).await;
    assert_eq!(binding.apply(last, &good).await, Applied::Active);
    result("refused-revision", &json!({"inForceBefore": first, "refused": refused, "inForceAfter": last, "hash": good.hash()}));
}

/// 4d. Revoking a credential ends an open IMAP session and refuses a new sign-in within the 5 seconds of E-16, and
/// what the hosting layer records as confirmed is what the store answered. Disabling a mailbox does the same.
#[tokio::test]
#[ignore = "needs the Engine A harness (tests/engine-a.sh)"]
async fn revocation_ends_an_open_session_within_the_bound() {
    let db = database().await;
    let engine = Arc::new(EngineA::new(binding(), generous(), None, 1000).introduced_as(PEER));
    engine.attach(&db);
    let sealer = Sealer::new(&[7; 32]).expect("a key");
    let hosting = Hosting::new(&db, Some(&*engine), &sealer);
    let organization = "org-revoke";
    let who = Admitted::synthetic(organization, Uuid::new_v4());
    let _ = hosting.domain_add(&who, "revoke.test").await.expect("the domain is added");
    let _ = hosting.domain_verify(&who, &DnsProof::synthetic("revoke.test")).await.expect("the domain is verified");
    let mut measured = Vec::new();
    for (case, address) in [("revoke", "olivia@revoke.test"), ("disable", "sam@revoke.test")] {
        let account = member(&db, organization).await;
        let (mailbox, _) = hosting.mailbox_create(&who, address, account).await.expect("the mailbox is created");
        let issued = hosting.credential_issue(&who, mailbox.0).await.expect("the credential is issued");
        let secret = sealer.open(&issued.sealed, organization, account, mailbox.0).expect("the sealed credential opens");
        // Two open sessions: one waiting in IDLE, one that only signed in and selected a folder.
        let mut idle = signed_in(&engine, address, &secret).await.expect("the credential signs in");
        assert!(idle.command("SELECT INBOX").await.expect("a folder").0);
        idle.idle().await.expect("the session waits");
        let mut quiet = signed_in(&engine, address, &secret).await.expect("the credential signs in twice");
        assert!(quiet.command("SELECT INBOX").await.expect("a folder").0);
        let sessions = engine.binding.ask(Program::Dovecot, &Request::Sessions { user: address.into() }, Duration::from_secs(20)).await.expect("the store's agent answers");
        assert_eq!((sessions.sessions, sessions.sign_in), (Some(2), Some(true)), "{sessions:?}");

        let start = Instant::now();
        let bound = Duration::from_secs(5);
        if case == "revoke" {
            let revoked = hosting.credential_revoke(&who, mailbox.0, issued.credential.0).await.expect("the revocation is recorded");
            assert!(revoked.confirmed, "the engine did not confirm the revocation");
        } else {
            assert_eq!(hosting.mailbox_disable(&who, mailbox.0).await.expect("the mailbox is disabled").state, RevisionState::Active);
        }
        let confirmed = start.elapsed();
        assert!(idle.ended(bound.saturating_sub(start.elapsed())).await, "{case}: the idle session was still open after 5 seconds");
        assert!(quiet.ended(bound.saturating_sub(start.elapsed())).await, "{case}: the second session was still open after 5 seconds");
        let ended = start.elapsed();
        assert!(signed_in(&engine, address, &secret).await.is_none(), "{case}: a new sign-in was taken");
        let refused = start.elapsed();
        assert!(confirmed <= bound && ended <= bound && refused <= bound, "{case}: confirmed after {confirmed:?}, sessions ended after {ended:?}, sign-in refused after {refused:?}");
        let after = engine.binding.ask(Program::Dovecot, &Request::Sessions { user: address.into() }, Duration::from_secs(20)).await.expect("the store's agent answers");
        assert_eq!((after.sessions, after.sign_in), (Some(0), Some(false)), "{after:?}");
        if case == "revoke" {
            let (revoked, confirmed_at): (bool, bool) = sqlx::query_as("SELECT revoked_at IS NOT NULL, confirmed_at IS NOT NULL FROM hosted_credential WHERE id=$1").bind(issued.credential.0)
                .fetch_one(&db).await.expect("the credential's row");
            assert!(revoked && confirmed_at, "Mail's table does not hold the engine's confirmation");
            // Without the engine's confirmation nothing is recorded as confirmed: asked again, there is nothing left to revoke.
            assert!(hosting.credential_revoke(&who, mailbox.0, issued.credential.0).await.is_err());
        }
        measured.push(json!({"case": case, "confirmedMs": confirmed.as_millis() as u64, "sessionsEndedMs": ended.as_millis() as u64, "signInRefusedMs": refused.as_millis() as u64, "boundMs": 5000}));
    }
    result("revocation", &json!(measured));
}

/// Finding C of the review of PR 46. A receive and a submit of the adapter whose sessions with the transport stall
/// (here: a listener that accepts and never answers) hold nothing a revocation needs: with both stalled, revoking the
/// credential still ends the open session and refuses a new sign-in within the 5 seconds of E-16.
#[tokio::test]
#[ignore = "needs the Engine A harness (tests/engine-a.sh)"]
async fn a_stalled_receive_and_submit_do_not_delay_a_revocation() {
    let db = database().await;
    let stalled = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("a listener");
    let port = stalled.local_addr().expect("an address").port();
    let (held, accepted) = (Arc::new(Mutex::new(Vec::new())), Arc::new(std::sync::atomic::AtomicUsize::new(0)));
    let listener = { let (held, accepted) = (held.clone(), accepted.clone()); tokio::spawn(async move {
        // Every session is taken and never answered.
        while let Ok((session, _)) = stalled.accept().await { held.lock().expect("sessions").push(session); accepted.fetch_add(1, Ordering::SeqCst); }
    }) };
    let keys = Arc::new(FixtureKeys { secrets: Mutex::new(BTreeMap::new()) });
    let engine = Arc::new(EngineA::new(binding(), generous(), Some(keys.clone()), 1000).introduced_as(PEER).handing_over_at("127.0.0.1", port));
    engine.attach(&db);
    let sealer = Sealer::new(&[7; 32]).expect("a key");
    let hosting = Hosting::new(&db, Some(&*engine), &sealer);
    let organization = "org-stall";
    let who = Admitted::synthetic(organization, Uuid::new_v4());
    let _ = hosting.domain_add(&who, "stall.test").await.expect("the domain is added");
    let _ = hosting.domain_verify(&who, &DnsProof::synthetic("stall.test")).await.expect("the domain is verified");
    let account = member(&db, organization).await;
    let (mailbox, _) = hosting.mailbox_create(&who, "olivia@stall.test", account).await.expect("the mailbox is created");
    let issued = hosting.credential_issue(&who, mailbox.0).await.expect("the credential is issued");
    let secret = sealer.open(&issued.sealed, organization, account, mailbox.0).expect("the sealed credential opens");
    keys.secrets.lock().expect("secrets").insert(mailbox, secret.expose().to_owned());
    let mut open = signed_in(&engine, "olivia@stall.test", &secret).await.expect("the credential signs in");
    assert!(open.command("SELECT INBOX").await.expect("a folder").0);

    // One receive and one submit, each now waiting for a transport that says nothing.
    let receiving = { let engine = engine.clone(); tokio::spawn(async move {
        engine.receive(&Inbound { sender: Some("peer@peer.test".into()), recipients: vec!["olivia@stall.test".into()], message: message("peer@peer.test", "Stalled") }).await
    }) };
    let submitting = { let engine = engine.clone(); tokio::spawn(async move {
        let mail = Outbound { mailbox, sender: Address::parse("olivia@stall.test").expect("an address"), recipients: vec![Address::parse("peer@peer.test").expect("an address")], message: message("olivia@stall.test", "Stalled") };
        engine.submit(&checked("org-stall"), &mail).await
    }) };
    let waited = Instant::now();
    while accepted.load(Ordering::SeqCst) < 2 {
        assert!(waited.elapsed() < Duration::from_secs(90), "the adapter opened {} of 2 sessions with the stalled transport", accepted.load(Ordering::SeqCst));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let asked = Instant::now();
    let revoked = hosting.credential_revoke(&who, mailbox.0, issued.credential.0).await.expect("the revocation is recorded");
    let confirmed = asked.elapsed();
    assert!(open.ended(Duration::from_secs(30)).await, "the open session was not ended");
    let ended = asked.elapsed();
    let refused = loop {
        if signed_in(&engine, "olivia@stall.test", &secret).await.is_none() { break asked.elapsed() }
        assert!(asked.elapsed() < Duration::from_secs(30), "a new sign-in was still taken");
    };
    assert!(!receiving.is_finished() && !submitting.is_finished(), "the stalled sessions ended before the revocation was measured");
    result("stalled", &json!({"stalledSessions": accepted.load(Ordering::SeqCst), "confirmed": revoked.confirmed, "confirmedMs": confirmed.as_millis() as u64, "sessionEndedMs": ended.as_millis() as u64,
        "signInRefusedMs": refused.as_millis() as u64, "boundMs": 5000}));
    assert!(revoked.confirmed, "the revocation was not confirmed by the engine while two sessions with the transport were stalled");
    for (what, took) in [("confirmed", confirmed), ("the open session ended", ended), ("a new sign-in refused", refused)] {
        assert!(took <= Duration::from_secs(5), "{what} after {took:?}, with a receive and a submit stalled");
    }
    receiving.abort(); submitting.abort(); listener.abort();
}

/// The secrets the contract fixtures issue, and the ones the witness had to issue to read a mailbox the fixtures give
/// no credential. Mail's account model would hold these sealed; here they are the fixtures' own synthetic values.
struct FixtureKeys { secrets: Mutex<BTreeMap<MailboxId, String>> }
impl Keys for FixtureKeys {
    fn secret<'a>(&'a self, _organization: &'a str, mailbox: MailboxId) -> Pin<Box<dyn Future<Output = Option<Credential>> + Send + 'a>> {
        Box::pin(std::future::ready(self.secrets.lock().expect("secrets").get(&mailbox).map(|secret| Credential::from(secret.as_str()))))
    }
}
/// What the fixtures observe at Engine A without asking the adapter: the mailbox over IMAP, and the synthetic peer.
struct LiveWitness { engine: Arc<EngineA>, keys: Arc<FixtureKeys>, mailboxes: BTreeMap<MailboxId, (String, String)>, peer: PathBuf }
impl Witness for LiveWitness {
    fn filed<'a>(&'a self, mailbox: MailboxId, wanted: DeliveryId) -> Pin<Box<dyn Future<Output = Option<Folder>> + Send + 'a>> {
        Box::pin(async move {
            let (organization, address) = self.mailboxes.get(&mailbox)?;
            let known = self.keys.secrets.lock().expect("secrets").get(&mailbox).cloned();
            let secret = match known {
                Some(secret) => secret,
                None => {
                    // The fixtures give this mailbox no credential. The witness issues one, as an administrator would, to read it.
                    let secret = format!("synthetic-witness-{}", Uuid::new_v4().simple());
                    self.engine.credential_issue(&checked(organization), mailbox, CredentialId(Uuid::new_v4()), &Credential::from(secret.as_str())).await.ok()?;
                    self.keys.secrets.lock().expect("secrets").insert(mailbox, secret.clone());
                    secret
                }
            };
            filed(&self.engine, address, &Credential::from(secret.as_str()), wanted, Duration::from_secs(60)).await
        })
    }
    fn left<'a>(&'a self, wanted: DeliveryId) -> Pin<Box<dyn Future<Output = Option<(String, Option<String>)>> + Send + 'a>> {
        Box::pin(async move {
            for _ in 0..240 {
                for entry in std::fs::read_dir(self.peer.join("received")).ok()?.flatten() {
                    let path = entry.path();
                    if path.extension().is_none_or(|extension| extension != "json") { continue }
                    let (Ok(record), Ok(text)) = (std::fs::read(&path), std::fs::read(path.with_extension("eml"))) else { continue };
                    let Ok(record) = serde_json::from_slice::<Value>(&record) else { continue };
                    let token = String::from_utf8_lossy(&text).lines().take_while(|line| !line.is_empty()).find_map(|line| line.strip_prefix(&format!("{}: ", mailer::TOKEN)).and_then(|token| token.trim().parse::<Uuid>().ok()));
                    let Some(token) = token else { continue };
                    for recipient in record["recipients"].as_array().into_iter().flatten().filter_map(Value::as_str) {
                        if delivery(&token, recipient) == wanted {
                            let signed = (record["dkim"]["result"] == "pass").then(|| record["dkim"]["domain"].as_str().map(str::to_owned)).flatten();
                            return Some((recipient.to_owned(), signed))
                        }
                    }
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            None
        })
    }
}

/// 4a. The contract fixtures (E-2), unchanged, against Engine A: every scenario to its end, with what passed, what
/// was refused as unsupported and what failed.
#[tokio::test]
#[ignore = "needs the Engine A harness (tests/engine-a.sh)"]
async fn the_contract_fixtures_run_against_engine_a() {
    let fixtures: Value = serde_json::from_str(contract::FIXTURES).expect("fixtures.json");
    let (mut secrets, mut mailboxes) = (BTreeMap::new(), BTreeMap::new());
    for step in fixtures["scenarios"].as_array().expect("scenarios").iter().flat_map(|scenario| scenario["steps"].as_array().expect("steps")) {
        if step.get("refuses").is_some() { continue }
        let Some(mailbox) = step["with"]["mailbox"].as_str().and_then(|id| id.parse().ok()).map(MailboxId) else { continue };
        match step["call"].as_str() {
            Some("credential.issue") => { secrets.insert(mailbox, step["with"]["secret"].as_str().expect("a secret").to_owned()); }
            Some("mailbox.create") => {
                let organization = fixtures["actors"][step["as"].as_str().expect("an actor")]["organization"].as_str().expect("an organization").to_owned();
                mailboxes.insert(mailbox, (organization, step["with"]["address"].as_str().expect("an address").to_owned()));
            }
            _ => {}
        }
    }
    let keys = Arc::new(FixtureKeys { secrets: Mutex::new(secrets) });
    let engine = Arc::new(EngineA::new(binding(), generous(), Some(keys.clone()), 1000).introduced_as(PEER));
    assert_eq!(engine.unsupported(), [Operation::Aliases, Operation::Quotas]);
    let witness = LiveWitness { engine: engine.clone(), keys, mailboxes, peer: PathBuf::from(variable("FP_ENGINE_A_PEER")) };
    let report = contract::run_all(&*engine, &witness).await.expect("the fixtures start");
    result("contract", &json!({"engine": engine.describe(), "interface": crate::engine::VERSION, "steps": report.steps, "passed": report.passed, "refusedAsUnsupported": report.refused,
        "failed": report.failed.iter().map(|(name, error)| json!({"scenario": name, "error": error})).collect::<Vec<_>>()}));
    assert_eq!(report.passed.len() + report.refused.len() + report.failed.len(), 12, "{report:?}");
    assert_eq!(report.refused, ["An alias delivers to mailboxes of its own organization until it is removed", "A storage limit is set and read with the usage"]);
    let expected: Vec<String> = std::env::var("FP_ENGINE_A_CONTRACT_FAILS").unwrap_or_default().split('|').filter(|name| !name.is_empty()).map(str::to_owned).collect();
    assert_eq!(report.failed.iter().map(|(name, _)| name.clone()).collect::<Vec<_>>(), expected, "{:#?}", report.failed);
}

/// How often each agent started its program or made it read its configuration again: transport, store, filter.
async fn reads(binding: &Binding) -> [u64; 3] { binding.reports().await.map(|state| state.expect("an agent answers").reads) }

/// 4f. A switch makes a program read its configuration again only when that program's own part of the revision
/// changed: a revision with the same bytes reloads nothing, and a change to the filter's part alone reloads neither
/// the store nor the transport. All three still report the new revision's number and hash.
#[tokio::test]
#[ignore = "needs the Engine A harness (tests/engine-a.sh)"]
async fn a_switch_reloads_only_the_program_whose_part_changed() {
    let binding = binding();
    let settings = |sensitivity| Settings { deployment: Deployment { ..binding.deployment.clone() }, limits: generous(), sensitivity, blocked: Vec::new(), organizations: Vec::new() };
    let first = render::render(&settings(Sensitivity::Medium)).expect("renders");
    let mut number = next(&binding).await;
    assert_eq!(binding.apply(number, &first).await, Applied::Active);
    let mut steps = Vec::new();
    let mut before = reads(&binding).await;
    // The same revision under a new number, then one that differs in the filter's part only, then the first again.
    for (what, revision) in [("the same bytes", first.clone()), ("another sensitivity", render::render(&settings(Sensitivity::High)).expect("renders")), ("the first again", first.clone())] {
        let reports = binding.reports().await.map(|state| state.expect("an agent answers"));
        let expected = [Program::Postfix, Program::Dovecot, Program::Rspamd].map(|program| revision::reloads(&reports[Program::ALL.iter().position(|p| *p == program).expect("a program")], &revision, program));
        if what != "the same bytes" { assert_eq!(expected, [false, false, true], "{what}: the sensitivity is rendered into the filter's part only") } else { assert_eq!(expected, [false; 3]) }
        number += 1;
        assert_eq!(binding.apply(number, &revision).await, Applied::Active, "{what}");
        let after = reads(&binding).await;
        let read: Vec<u64> = after.iter().zip(before).map(|(after, before)| after - before).collect();
        assert_eq!(read, expected.map(u64::from), "{what}: transport, store, filter were made to read their configuration {read:?} times");
        let reports = binding.reports().await.map(|state| state.expect("an agent answers"));
        assert!(reports.iter().all(|state| revision::runs(state, number, &revision.hash())), "{what}: {reports:?}");
        steps.push(json!({"change": what, "revision": number, "reloaded": {"transport": read[0], "store": read[1], "filter": read[2]}}));
        before = after;
    }
    result("reloads", &json!(steps));
}

/// E-7. An agent is killed (SIGKILL, with its whole workload) between the steps of putting a revision in force:
/// after the stage, after the first program switched, and after all switched; each of the three agents in turn. When
/// it is back, every program runs one whole revision, the one before or the new one, and says which; and Mail gets
/// the new one in force everywhere by pushing it again. The harness does the killing: this case asks for it with a
/// file and waits until the file is gone and the agent answers. (An agent stopped inside a step, between the link and
/// the reload or while it writes, is the agent's own unit test: no moment between two requests reaches it.)
#[tokio::test]
#[ignore = "needs the Engine A harness (tests/engine-a.sh)"]
async fn an_agent_killed_between_the_steps_of_a_switch_leaves_whole_revisions_and_mail_converges() {
    let binding = binding();
    let out = PathBuf::from(variable("FP_ENGINE_A_OUT"));
    // Every revision here differs from the one before in all three programs' parts, so each switch is a real reload.
    let revision = |step: u32| {
        let limits = Limits::new(LimitValues { message_bytes: 26_214_400 - u64::from(step), connections_per_minute: 9_000 - step, messages_per_minute: 10_000, recipients_per_minute: 100_000,
            sign_ins_per_minute: 10_000, recipients_per_message: 100, connections_per_mailbox: 50, sign_in_delay_seconds: 2 + step % 20 }).expect("limits");
        render::render(&Settings { deployment: Deployment { ..binding.deployment.clone() }, limits, sensitivity: Sensitivity::Medium, blocked: Vec::new(), organizations: Vec::new() }).expect("renders")
    };
    let reports = || async { binding.reports().await.map(|state| state.expect("an agent answers")) };
    let whole = |state: &State| state.running && state.intact && state.loaded.is_some() && state.loaded == state.current;
    let mut number = next(&binding).await;
    let mut before = revision(0);
    assert_eq!(binding.apply(number, &before).await, Applied::Active);
    let (mut step, mut steps) = (0, Vec::new());
    for (part, program) in [("transport", Program::Postfix), ("store", Program::Dovecot), ("filter", Program::Rspamd)] {
        let slot = Program::ALL.iter().position(|p| *p == program).expect("a program");
        for point in ["staged", "first-switched", "all-switched"] {
            step += 1;
            let (old, new) = (number, revision(step));
            number += 1;
            let hash = new.hash();
            assert!([Program::Postfix, Program::Dovecot, Program::Rspamd].into_iter().all(|program| new.hash_of(program) != before.hash_of(program)), "a part did not change");
            for staged in Program::ALL { assert!(binding.stage(staged, number, &hash, &new).await, "{part} {point}: {staged:?} did not stage"); }
            if point != "staged" { assert!(binding.ask(Program::Dovecot, &Request::Switch { revision: number, hash: hash.clone() }, Duration::from_secs(90)).await.is_some_and(|answer| answer.refused.is_none())); }
            if point == "all-switched" { assert_eq!(binding.switch(number, &hash, false).await, Applied::Active); }
            // The kill, and the wait for the agent's return. No bound is stated for a restart; the wait only ends a case that hangs.
            let asked = out.join(format!("kill-{part}"));
            std::fs::write(&asked, b"").expect("the kill is asked for");
            let waited = Instant::now();
            while asked.exists() || binding.ask(program, &Request::Report {}, Duration::from_secs(5)).await.is_none() {
                assert!(waited.elapsed() < Duration::from_secs(300), "{part} {point}: the agent did not come back");
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            let found = reports().await;
            // One whole revision in each workload, and the killed one runs what its link named when it was killed.
            for (index, state) in found.iter().enumerate() {
                assert!(whole(state), "{part} {point}: {:?} does not run one whole revision: {state:?}", Program::ALL[index]);
                let runs = state.loaded.as_ref().expect("loaded");
                assert!((runs.revision == old && runs.hash == before.hash()) || (runs.revision == number && runs.hash == hash), "{part} {point}: {state:?}");
            }
            let expected = match point { "staged" => old, "first-switched" if program != Program::Dovecot => old, _ => number };
            assert_eq!(found[slot].loaded.as_ref().map(|named| named.revision), Some(expected), "{part} {point}");
            assert_eq!(found[slot].reads, 1, "{part} {point}: the agent that came back is a new one, and started its program once");
            let ran: Vec<u64> = found.iter().map(|state| state.loaded.as_ref().map_or(0, |named| named.revision)).collect();
            // Mail pushes the revision again: staged where it is missing, switched where it is not in force.
            assert_eq!(binding.resume(number, &new).await, Applied::Active, "{part} {point}: Mail did not converge");
            let after = reports().await;
            assert!(after.iter().all(|state| revision::runs(state, number, &hash)), "{part} {point}: {after:?}");
            steps.push(json!({"killed": part, "after": point, "revision": number, "ranAfterTheKill": {"transport": ran[0], "store": ran[1], "filter": ran[2]}, "before": old, "converged": true}));
            before = new;
        }
    }
    result("killed", &json!(steps));
}

struct Burst { acknowledged: Vec<Uuid>, deferred: u32, failed: u32 }
/// Three senders that keep handing mail for one address to the transport until `done`, and at least forty messages each.
fn senders(engine: &EngineA, address: &'static str, done: &Arc<AtomicBool>) -> Vec<tokio::task::JoinHandle<Burst>> {
    let host = engine.binding.host(Program::Postfix).to_owned();
    (0..3).map(|sender| {
        let (done, host) = (done.clone(), host.clone());
        tokio::spawn(async move {
            let mut burst = Burst { acknowledged: Vec::new(), deferred: 0, failed: 0 };
            let mut sent = 0;
            while !done.load(Ordering::SeqCst) || sent < 40 {
                sent += 1;
                let token = Uuid::new_v4();
                let mut text = format!("{}: {token}\r\n", mailer::TOKEN).into_bytes();
                // The token is the Message-ID too, so that a message can be followed in the programs' own logs.
                text.extend_from_slice(format!("From: peer@peer.test\r\nTo: undisclosed-recipients:;\r\nSubject: Burst {sender}/{sent}\r\nMessage-ID: <{token}@burst.test>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nA synthetic message.\r\n").as_bytes());
                match tokio::time::timeout(Duration::from_secs(60), mailer::send(&host, ports::INBOUND, None, PEER, Some("peer@peer.test"), &[address], &text)).await {
                    Ok(Ok(outcome)) if outcome.data.as_ref().is_some_and(mailer::Reply::positive) => burst.acknowledged.push(token),
                    Ok(Ok(_)) => burst.deferred += 1,
                    _ => burst.failed += 1,
                }
            }
            burst
        })
    }).collect()
}
/// The end of a burst: what was acknowledged, and how many of those messages the mailbox holds not at all and twice.
async fn counted(engine: &EngineA, address: &str, secret: &Credential, senders: Vec<tokio::task::JoinHandle<Burst>>) -> Value {
    let (mut acknowledged, mut deferred, mut failed) = (Vec::new(), 0, 0);
    for sender in senders { let burst = sender.await.expect("a sender"); acknowledged.extend(burst.acknowledged); deferred += burst.deferred; failed += burst.failed; }
    assert!(acknowledged.len() >= 60, "only {} messages were acknowledged", acknowledged.len());
    // The transport retries what the store or the filter did not take during a reload; the harness flushes its queue meanwhile.
    let mut imap = signed_in(engine, address, secret).await.expect("the credential signs in");
    let end = Instant::now() + Duration::from_secs(300);
    let counts = loop {
        let mut counts: BTreeMap<String, u32> = BTreeMap::new();
        for (_, token) in tokens(&mut imap).await { *counts.entry(token).or_default() += 1; }
        if acknowledged.iter().all(|token| counts.contains_key(&token.to_string())) || Instant::now() >= end { break counts }
        tokio::time::sleep(Duration::from_millis(500)).await;
    };
    let missing = acknowledged.iter().filter(|token| !counts.contains_key(&token.to_string())).count();
    let twice = acknowledged.iter().map(Uuid::to_string).filter(|token| counts.get(token).is_some_and(|count| *count > 1)).count();
    json!({"acknowledged": acknowledged.len(), "notAcknowledged": deferred, "sessionsBroken": failed, "inTheMailbox": acknowledged.len() - missing, "missing": missing, "deliveredTwice": twice})
}
async fn burst_mailbox(engine: &EngineA, who: &Checked, address: &str, secret: &Credential) {
    let (domain, mailbox) = (Domain::parse("burst.test").expect("a domain"), MailboxId(Uuid::new_v4()));
    for change in [engine.domain_add(who, &domain).await, engine.domain_verify(who, &domain).await,
        engine.mailbox_create(who, &Mailbox { id: mailbox, address: Address::parse(address).expect("an address"), account: Uuid::new_v4() }).await,
        engine.credential_issue(who, mailbox, CredentialId(Uuid::new_v4()), secret).await] {
        assert_eq!(change.expect("the change is made").state, RevisionState::Active);
    }
}

/// 4e. Revisions that change the filter's part only are switched while mail keeps arriving. The store is not made
/// to read its configuration again, so it interrupts no delivery: every message the transport acknowledged is in
/// the mailbox exactly once afterwards.
#[tokio::test]
#[ignore = "needs the Engine A harness (tests/engine-a.sh)"]
async fn a_switch_during_a_delivery_burst_loses_no_acknowledged_mail() {
    let engine = Arc::new(EngineA::new(binding(), generous(), None, 1000).introduced_as(PEER));
    let (who, server) = (checked("org-burst"), ServerChecked { actor: Uuid::new_v4() });
    let (address, secret) = ("olivia@burst.test", Credential::from("synthetic-burst-credential"));
    burst_mailbox(&engine, &who, address, &secret).await;
    let before = reads(&engine.binding).await;
    let done = Arc::new(AtomicBool::new(false));
    let senders = senders(&engine, address, &done);
    let mut switched = Vec::new();
    for sensitivity in [Sensitivity::Low, Sensitivity::High, Sensitivity::Medium, Sensitivity::Low, Sensitivity::High, Sensitivity::Medium] {
        let change = engine.spam_sensitivity_set(&server, sensitivity).await.expect("the revision is switched");
        assert_eq!(change.state, RevisionState::Active);
        switched.push(change.revision);
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    done.store(true, Ordering::SeqCst);
    let after = reads(&engine.binding).await;
    let mut found = counted(&engine, address, &secret, senders).await;
    found["revisionsSwitched"] = json!(switched);
    found["reloads"] = json!({"transport": after[0] - before[0], "store": after[1] - before[1], "filter": after[2] - before[2]});
    result("burst", &found);
    assert_eq!((after[0] - before[0], after[1] - before[1], after[2] - before[2]), (0, 0, 6), "a change to the filter's part reloaded another program");
    assert_eq!(found["missing"], 0, "{found}");
    // The store was not interrupted, so nothing it stored was answered with a temporary error and delivered again.
    assert_eq!(found["deliveredTwice"], 0, "{found}");
}

/// 4g. The store's own part changes during a burst (mailboxes are added), so the store must read its configuration
/// again. Nothing acknowledged may be lost. A second copy is counted and reported, not refused: a store that reloads
/// can answer the transport with a temporary error for a message it has already stored, and the transport, as SMTP
/// requires, delivers it again; the pinned programs do the same after any interrupted delivery (PRD 0094's oracle
/// finding), and nothing in Engine A removes that copy. PRD 0093 records the measured rate (order step 8).
#[tokio::test]
#[ignore = "needs the Engine A harness (tests/engine-a.sh)"]
async fn a_mailbox_added_during_a_delivery_burst_loses_no_acknowledged_mail() {
    let engine = Arc::new(EngineA::new(binding(), generous(), None, 1000).introduced_as(PEER));
    let who = checked("org-burst");
    let (address, secret) = ("olivia@burst.test", Credential::from("synthetic-burst-credential"));
    burst_mailbox(&engine, &who, address, &secret).await;
    let before = reads(&engine.binding).await;
    let done = Arc::new(AtomicBool::new(false));
    let senders = senders(&engine, address, &done);
    let mut switched = Vec::new();
    for added in 0..6 {
        let mailbox = Mailbox { id: MailboxId(Uuid::new_v4()), address: Address::parse(&format!("added{added}@burst.test")).expect("an address"), account: Uuid::new_v4() };
        let change = engine.mailbox_create(&who, &mailbox).await.expect("the revision is switched");
        assert_eq!(change.state, RevisionState::Active);
        switched.push(change.revision);
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    done.store(true, Ordering::SeqCst);
    let after = reads(&engine.binding).await;
    let mut found = counted(&engine, address, &secret, senders).await;
    found["revisionsSwitched"] = json!(switched);
    found["reloads"] = json!({"transport": after[0] - before[0], "store": after[1] - before[1], "filter": after[2] - before[2]});
    result("burst-store", &found);
    assert_eq!(after[1] - before[1], 6, "a new mailbox is in the store's part: the store reads it");
    assert_eq!(after[2] - before[2], 0, "a new mailbox reloaded the filter");
    assert_eq!(found["missing"], 0, "{found}");
}
