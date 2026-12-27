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
fn checked(organization: &str) -> Checked { Checked::synthetic(organization, Uuid::new_v4()) }
fn message(from: &str, subject: &str) -> Vec<u8> {
    format!("From: {from}\r\nTo: undisclosed-recipients:;\r\nSubject: {subject}\r\nMessage-ID: <{}@live.test>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nA synthetic message.\r\n", Uuid::new_v4()).into_bytes()
}
async fn signed_in(engine: &EngineA, user: &str, secret: &Credential) -> Option<mailer::Imap> {
    match engine.sign_in(user, secret).await { Ok(imap) => Some(imap), Err(Refusal::Disabled) => None, Err(refusal) => panic!("the store could not be asked: {refusal:?}") }
}
/// E-16, watched beside the request and from the moment it is asked, not after its answer: each open session, until
/// the store ends it, and a new sign-in with the credential every 200 ms, with the moment each attempt began.
struct Watching { stop: Arc<AtomicBool>, later: Arc<std::sync::atomic::AtomicU32>, sessions: Vec<tokio::task::JoinHandle<Option<Duration>>>, probe: tokio::task::JoinHandle<[Vec<Duration>; 3]> }
fn watching(engine: &Arc<EngineA>, user: &str, secret: &Credential, open: Vec<mailer::Imap>, asked: Instant) -> Watching {
    let (stop, tried_later) = (Arc::new(AtomicBool::new(false)), Arc::new(std::sync::atomic::AtomicU32::new(0)));
    let sessions = open.into_iter().map(|mut session| tokio::spawn(async move { session.ended(Duration::from_secs(30)).await.then(|| asked.elapsed()) })).collect();
    // A copy of the test's own synthetic credential, scrubbed like the first when the probe ends.
    let (engine, user, secret, stopped) = (engine.clone(), user.to_owned(), Credential::from(secret.expose()), stop.clone());
    let later = tried_later.clone();
    let probe = tokio::spawn(async move {
        // Taken; refused by a store that runs; no store answered.
        let mut seen: [Vec<Duration>; 3] = Default::default();
        while !stopped.load(Ordering::SeqCst) {
            let began = asked.elapsed();
            // An attempt that a store on its way out leaves without an answer is given up after 2 seconds: not taken.
            let got = match tokio::time::timeout(Duration::from_secs(2), engine.sign_in(&user, &secret)).await { Ok(Ok(_)) => 0, Ok(Err(Refusal::Disabled)) => 1, _ => 2 };
            seen[got].push(began);
            if began > Duration::from_secs(5) { later.fetch_add(1, Ordering::SeqCst); }
            tokio::time::sleep(Duration::from_millis(200).saturating_sub(asked.elapsed().saturating_sub(began))).await;
        }
        seen
    });
    Watching { stop, later: tried_later, sessions, probe }
}
impl Watching {
    /// What E-16 asks, 5 seconds from the request: every open session is over and no sign-in that began later is
    /// taken. Mail's confirmation may come later than that; what the store did between the 5 seconds and the
    /// confirmation is counted and reported (`storeAnsweredBetweenTheBoundAndTheConfirmation`: a store that ran, with
    /// the revision that has the access no longer, before Mail had confirmed it).
    async fn held(self, case: &str, asked: Instant, confirmed: Duration) -> serde_json::Value {
        let bound = Duration::from_secs(5);
        // Until after the bound and the confirmation, and until two attempts that began after the bound have their answer.
        while asked.elapsed() < bound.max(confirmed) + Duration::from_millis(600) || (self.later.load(Ordering::SeqCst) < 2 && asked.elapsed() < Duration::from_secs(30)) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        self.stop.store(true, Ordering::SeqCst);
        let [taken, refused, unanswered] = self.probe.await.expect("the probe");
        let mut ended = Vec::new();
        for session in self.sessions { ended.push(session.await.expect("a session is watched")) }
        for end in &ended { assert!(end.is_some_and(|end| end <= bound), "{case}: an open session was over after {end:?}, not within 5 seconds of the request") }
        let last = taken.iter().max().copied();
        assert!(last.is_none_or(|last| last <= bound), "{case}: a sign-in that began {last:?} after the request was taken");
        let later = refused.iter().chain(&unanswered).filter(|began| **began > bound).count();
        assert!(later > 0, "{case}: no sign-in was tried later than 5 seconds after the request, so nothing shows it stays refused");
        let between = refused.iter().filter(|began| **began > bound && **began < confirmed).count();
        let ms = |time: Duration| time.as_millis() as u64;
        json!({"case": case, "boundMs": 5000, "confirmedMs": ms(confirmed), "sessionsEndedMs": ended.iter().flatten().map(|end| ms(*end)).collect::<Vec<_>>(),
            "lastSignInTakenBeganMs": last.map(ms), "signInsTried": taken.len() + refused.len() + unanswered.len(), "signInsTaken": taken.len(),
            "refusedByTheStore": refused.len(), "noStoreAnswered": unanswered.len(), "triedAfterTheBound": later, "storeAnsweredBetweenTheBoundAndTheConfirmation": between})
    }
}
/// What a withdrawal of access may not cost, on any machine (PRD 0093, piece 8c-6): the bound on Mail's confirmation
/// is the lease, not a number of seconds. Nothing is renewed from the request to the confirmation, so a withdrawal
/// that is confirmed later than the lease that ran at the request stops programs, and the whole server takes no work
/// until they are started again. Taken just before the request: how often each program was stopped for its lease so
/// far, and when the oldest of the three leases is over at the earliest (the last renewal Mail sent that the agent
/// took, plus the lease; the agent counts from the connection, which is not earlier).
struct Leased { lapses: [u64; 3], ends: Instant }
async fn leased(engine: &EngineA) -> Leased {
    let lapses = lapses(&engine.binding).await;
    let renewed = engine.binding.lease.renewed().map(|sent| sent.expect("Mail renewed every program's lease before the withdrawal was asked"));
    Leased { lapses, ends: renewed.into_iter().min().expect("three programs") + Duration::from_millis(wire::LEASE_MS) }
}
impl Leased {
    /// Right after the confirmation: no program was stopped for its lease since the request, and the confirmation
    /// came before the lease that ran at the request was over. Both are added to what the case reports.
    async fn kept(&self, engine: &EngineA, case: &str, asked: Instant, confirmed: Duration, seen: &mut Value) {
        let after = lapses(&engine.binding).await;
        let during: Vec<u64> = after.iter().zip(self.lapses).map(|(after, before)| after.saturating_sub(before)).collect();
        let left = self.ends.saturating_duration_since(asked);
        seen["lapsesFromTheRequestToTheConfirmation"] = json!({"transport": during[0], "store": during[1], "filter": during[2]});
        seen["leaseLeftAtTheRequestMs"] = json!(left.as_millis() as u64);
        assert_eq!(during, [0, 0, 0], "{case}: a program was stopped because its lease was over while the withdrawal was put in force (transport, store, filter): {seen}");
        assert!(confirmed < left, "{case}: Mail had the confirmation after {confirmed:?}, and the lease that ran at the request had {left:?} left: {seen}");
    }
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
/// The time of day in seconds, as the harness and the probe write it down beside what they did and saw.
fn wall() -> f64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("a clock").as_secs_f64() }
/// Asks the harness for something only it can do (cut a container off the test network, join it again, kill a
/// workload) by leaving a file, and waits until it is done. The moment the harness had done it.
async fn asked(what: &str) -> f64 {
    let out = PathBuf::from(variable("FP_ENGINE_A_OUT"));
    let (request, done) = (out.join(what), out.join(format!("done-{what}")));
    let _ = std::fs::remove_file(&done);
    std::fs::write(&request, b"").expect("the request is left");
    let waited = Instant::now();
    loop {
        if !request.exists() { if let Some(moment) = std::fs::read_to_string(&done).ok().and_then(|text| text.trim().parse().ok()) { return moment } }
        assert!(waited.elapsed() < Duration::from_secs(300), "the harness did not do {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}
/// What the probe beside the engine saw (tests/engine-a/probe.py): the moment, what was asked, what came of it.
fn probed(name: &str) -> Vec<(f64, String, String)> {
    let text = std::fs::read_to_string(PathBuf::from(variable("FP_ENGINE_A_OUT")).join(format!("probe-{name}.jsonl"))).unwrap_or_default();
    text.lines().filter_map(|line| serde_json::from_str::<Value>(line).ok()).filter_map(|entry| Some((entry["t"].as_f64()?, entry["what"].as_str()?.to_owned(), entry["got"].as_str()?.to_owned()))).collect()
}
/// Gives the probe the member whose sign-in it tries, and waits until it saw the engine take all three kinds of work.
async fn probing(name: &str, address: &str, secret: &Credential) {
    std::fs::write(PathBuf::from(variable("FP_ENGINE_A_OUT")).join(format!("probe-account-{name}.json")), json!({"address": address, "secret": secret.expose()}).to_string()).expect("the probe's account");
    let waited = Instant::now();
    while !TAKEN.iter().all(|(what, got)| probed(name).iter().any(|(_, asked, came)| asked == what && came == got)) {
        assert!(waited.elapsed() < Duration::from_secs(120), "the probe did not see the engine take work: {:?}", probed(name).iter().rev().take(6).collect::<Vec<_>>());
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}
/// What the probe writes when the engine took the work.
const TAKEN: [(&str, &str); 3] = [("smtp", "greeted"), ("sign-in", "taken"), ("session", "open")];
/// The last time the probe saw this kind of work taken in a span, and how often it asked in the span without it.
fn taken(seen: &[(f64, String, String)], what: &str, from: f64, to: f64) -> (Option<f64>, usize) {
    let got = TAKEN.iter().find(|(kind, _)| *kind == what).expect("a kind of work").1;
    let within = seen.iter().filter(|(moment, asked, _)| asked == what && *moment > from && *moment < to);
    (within.clone().filter(|(_, _, came)| came == got).map(|(moment, _, _)| *moment).reduce(f64::max), within.filter(|(_, _, came)| came != got).count())
}
async fn lapses(binding: &Binding) -> [u64; 3] { binding.reports().await.map(|state| state.expect("an agent answers").lapses) }
/// The reports of all three agents, waited for: transport, store, filter.
async fn answering(binding: &Binding) -> [State; 3] {
    let waited = Instant::now();
    loop {
        let reports = binding.reports().await;
        if reports.iter().all(Option::is_some) { return reports.map(|state| state.expect("a report")) }
        assert!(waited.elapsed() < Duration::from_secs(120), "an agent does not answer");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}
/// The 5 seconds of E-8, E-16, E-28 and E-29.
const BOUND: f64 = 5.0;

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

        let leases = leased(&engine).await;
        let start = Instant::now();
        let watched = watching(&engine, address, &secret, vec![idle, quiet], start);
        if case == "revoke" {
            let revoked = hosting.credential_revoke(&who, mailbox.0, issued.credential.0).await.expect("the revocation is recorded");
            assert!(revoked.confirmed, "the engine did not confirm the revocation");
        } else {
            assert_eq!(hosting.mailbox_disable(&who, mailbox.0).await.expect("the mailbox is disabled").state, RevisionState::Active);
        }
        let confirmed = start.elapsed();
        let mut kept = json!({});
        leases.kept(&engine, case, start, confirmed, &mut kept).await;
        let mut seen = watched.held(case, start, confirmed).await;
        for (name, value) in kept.as_object().expect("an object") { seen[name.as_str()] = value.clone(); }
        assert!(signed_in(&engine, address, &secret).await.is_none(), "{case}: a new sign-in was taken");
        let after = engine.binding.ask(Program::Dovecot, &Request::Sessions { user: address.into() }, Duration::from_secs(20)).await.expect("the store's agent answers");
        assert_eq!((after.sessions, after.sign_in), (Some(0), Some(false)), "{after:?}");
        if case == "revoke" {
            let (revoked, confirmed_at): (bool, bool) = sqlx::query_as("SELECT revoked_at IS NOT NULL, confirmed_at IS NOT NULL FROM hosted_credential WHERE id=$1").bind(issued.credential.0)
                .fetch_one(&db).await.expect("the credential's row");
            assert!(revoked && confirmed_at, "Mail's table does not hold the engine's confirmation");
            // Without the engine's confirmation nothing is recorded as confirmed: asked again, there is nothing left to revoke.
            assert!(hosting.credential_revoke(&who, mailbox.0, issued.credential.0).await.is_err());
        }
        measured.push(seen);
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
    let leases = leased(&engine).await;
    let asked = Instant::now();
    let watched = watching(&engine, "olivia@stall.test", &secret, vec![open], asked);
    let revoked = hosting.credential_revoke(&who, mailbox.0, issued.credential.0).await.expect("the revocation is recorded");
    let confirmed = asked.elapsed();
    let mut kept = json!({});
    leases.kept(&engine, "a receive and a submit stalled", asked, confirmed, &mut kept).await;
    assert!(!receiving.is_finished() && !submitting.is_finished(), "the stalled sessions ended before the revocation was measured");
    let mut seen = watched.held("a receive and a submit stalled", asked, confirmed).await;
    for (name, value) in kept.as_object().expect("an object") { seen[name.as_str()] = value.clone(); }
    seen["stalledSessions"] = json!(accepted.load(Ordering::SeqCst));
    seen["confirmed"] = json!(revoked.confirmed);
    result("stalled", &seen);
    assert!(revoked.confirmed, "the revocation was not confirmed by the engine while two sessions with the transport were stalled");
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
    // A workload that was killed comes back with its agent and no lease: its program runs again once the revision its
    // link names is renewed. Running or not, the volume names one whole revision, and a program that runs, runs that one.
    let whole = |state: &State| state.intact && state.current.is_some() && (!state.running || state.loaded == state.current);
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
                let runs = state.current.as_ref().expect("a revision in force");
                assert!((runs.revision == old && runs.hash == before.hash()) || (runs.revision == number && runs.hash == hash), "{part} {point}: {state:?}");
            }
            let expected = match point { "staged" => old, "first-switched" if program != Program::Dovecot => old, _ => number };
            assert_eq!(found[slot].current.as_ref().map(|named| named.revision), Some(expected), "{part} {point}");
            assert!(found[slot].reads <= 1 && found[slot].lapses == 0, "{part} {point}: the agent that came back is a new one, and started its program once at most: {:?}", found[slot]);
            let ran: Vec<u64> = found.iter().map(|state| state.current.as_ref().map_or(0, |named| named.revision)).collect();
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
    let (who, server) = (checked("org-burst"), ServerChecked::synthetic(Uuid::new_v4()));
    let (address, secret) = ("olivia@burst.test", Credential::from("synthetic-burst-credential"));
    burst_mailbox(&engine, &who, address, &secret).await;
    let before = reads(&engine.binding).await;
    let stopped = lapses(&engine.binding).await;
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
    // E-29: six switches under load, each of which ends the renewals of the revision before, stopped no program.
    let lapsed: Vec<u64> = lapses(&engine.binding).await.iter().zip(stopped).map(|(after, before)| after - before).collect();
    found["lapses"] = json!(lapsed);
    result("burst", &found);
    assert_eq!(lapsed, [0, 0, 0], "a program was stopped for its lease during a burst although Mail renewed: transport, store, filter");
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
    let stopped = lapses(&engine.binding).await;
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
    let lapsed: Vec<u64> = lapses(&engine.binding).await.iter().zip(stopped).map(|(after, before)| after - before).collect();
    found["lapses"] = json!(lapsed);
    result("burst-store", &found);
    assert_eq!(lapsed, [0, 0, 0], "a program was stopped for its lease during a burst although Mail renewed: transport, store, filter");
    // A new mailbox changes only files the store reads at each use: the store is not made to read its configuration
    // again (review of pull request 50, item 3), so it interrupts no delivery and nothing is delivered twice.
    assert_eq!(after[1] - before[1], 0, "a new mailbox made the store read its configuration again");
    assert_eq!(found["deliveredTwice"], 0, "{found}");
    assert_eq!(after[2] - before[2], 0, "a new mailbox reloaded the filter");
    assert_eq!(found["missing"], 0, "{found}");
}

/// The settings of the stress case below: the burst's mailbox with its credential, `extra` more mailboxes beside it,
/// one blocked sender of the organization, and the number of connections a member may hold, which is written into
/// the store's own configuration file and nowhere else.
fn stress_settings(binding: &Binding, credential: &render::CredentialHash, extra: u32, blocked: u32, connections: u32, delay: u32) -> Settings {
    let limits = Limits::new(LimitValues { message_bytes: 26_214_400, connections_per_minute: 10_000, messages_per_minute: 10_000, recipients_per_minute: 100_000, sign_ins_per_minute: 10_000,
        recipients_per_message: 100, connections_per_mailbox: connections, sign_in_delay_seconds: delay }).expect("limits");
    let mailbox = |id: u128, local: &str, credential: Option<render::CredentialHash>| render::HostedMailbox { id: MailboxId(Uuid::from_u128(id)), address: Address::parse(&format!("{local}@burst.test")).expect("an address"),
        enabled: true, credential, blocked: Vec::new() };
    let mut mailboxes = vec![mailbox(0x5700_0000, "olivia", Some(credential.clone()))];
    mailboxes.extend((0..extra).map(|added| mailbox(0x5700_0001 + u128::from(added), &format!("stress{added:03}"), None)));
    Settings { deployment: Deployment { ..binding.deployment.clone() }, limits, sensitivity: Sensitivity::Medium, blocked: Vec::new(), organizations: vec![render::Organization {
        id: render::OrganizationId::parse("org-stress").expect("an organization"), blocked: vec![Entry::parse(&format!("stress{blocked:03}@elsewhere.test")).expect("an entry")],
        domains: vec![render::HostedDomain { domain: Domain::parse("burst.test").expect("a domain"), state: render::DomainState::Active, dkim: None }], mailboxes }] }
}

/// One burst of the stress case: three senders keep handing mail to the transport while the revisions are put in
/// force one after the other, 300 ms apart. `kills`: the positions at which the harness is asked to kill the store's
/// workload (its agent and its program, SIGKILL) as the revision is being put in force; Mail then pushes the revision
/// again until it is in force. What comes back is the count of the burst, with how often each program was made to
/// read its configuration and was stopped for its lease.
async fn stressed(engine: &Arc<EngineA>, address: &'static str, secret: &Credential, number: &mut u64, revisions: &[Revision], kills: &[usize]) -> Value {
    let binding = &engine.binding;
    let out = PathBuf::from(variable("FP_ENGINE_A_OUT"));
    let (before, stopped) = (reads(binding).await, lapses(binding).await);
    let done = Arc::new(AtomicBool::new(false));
    let senders = senders(engine, address, &done);
    let (mut switched, mut pushed_again) = (Vec::new(), 0);
    for (position, revision) in revisions.iter().enumerate() {
        *number += 1;
        let asked = out.join("kill-store");
        if kills.contains(&position) { std::fs::write(&asked, b"").expect("the kill is asked for"); }
        let mut applied = binding.apply(*number, revision).await;
        let waited = Instant::now();
        while applied != Applied::Active || asked.exists() {
            assert!(kills.contains(&position), "revision {number} is not in force although nothing was killed: {applied:?}");
            assert!(waited.elapsed() < Duration::from_secs(300), "revision {number} did not get in force after the kill");
            tokio::time::sleep(Duration::from_millis(200)).await;
            if asked.exists() || binding.ask(Program::Dovecot, &Request::Report {}, Duration::from_secs(5)).await.is_none() { continue }
            pushed_again += 1;
            applied = binding.resume(*number, revision).await;
        }
        let reports = binding.reports().await.map(|state| state.expect("an agent answers"));
        assert!(reports.iter().all(|state| revision::runs(state, *number, &revision.hash())), "revision {number}: {reports:?}");
        switched.push(*number);
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    done.store(true, Ordering::SeqCst);
    let after = reads(binding).await;
    let mut found = counted(engine, address, secret, senders).await;
    found["revisions"] = json!(switched.len());
    found["kills"] = json!(kills.len());
    found["pushedAgain"] = json!(pushed_again);
    found["reloads"] = json!({"transport": after[0] - before[0], "store": after[1] - before[1], "filter": after[2] - before[2]});
    // An agent that was killed counts from nothing again: the counts of a burst with a kill say nothing.
    if kills.is_empty() { found["lapses"] = json!(lapses(binding).await.iter().zip(stopped).map(|(after, before)| after - before).collect::<Vec<u64>>()); } else { found["reloads"] = Value::Null; }
    found
}

/// 4h. Review of pull request 50, item 3: revisions that really change the store's part, switched while mail keeps
/// arriving, and the store's workload killed while one is put in force. Five bursts, each counted on its own:
///
///   files          the store's files that it reads at each use change (a mailbox is added, which also changes the
///                  transport's tables; then the organization's blocked senders, which changes the store's part alone)
///   configuration  the store's own configuration file changes, in a number the store hands to each process at its
///                  start (the sessions a member may hold): the agent ends the store's process that holds the
///                  settings, and no running process is told to stop
///   reload         the store's own configuration file changes in something its long-running processes hold (the
///                  delay after a failed sign-in), so the store must be made to read it again
///   kill           as "configuration", and the store's workload is killed with SIGKILL while a revision is put in force
///   withdrawals    each revision takes a mailbox away again: a file the store reads at each use loses a line, so the
///                  agent ends the store's process that answers sign-ins and lookups instead of waiting for the clock
///
/// No acknowledged message may be missing in any of them. In "files", "configuration" and "withdrawals" none may be
/// in the mailbox twice. In "files" and "withdrawals" the store may not be made to read its configuration again: the
/// agent puts such a revision in force by the link. ("files" has both kinds: a mailbox that is added only adds lines, a blocked sender that changes takes one away.)
/// In "reload" and "kill" the copies are counted and reported and NOT refused, because they are there: the
/// pinned store, made to read its configuration, ends its delivery processes at once, and one that has stored its
/// message answers the transport with a temporary error ("Server shutting down (unfinished DATA command)"); a store
/// that is killed after it wrote a message and before the transport had its answer does the same without a word. The
/// transport delivers such a message again, and nothing in Engine A removes that copy. PRD 0093, order step 8,
/// "duplicates", has the measured counts and the owner question. This case holds the numbers; it is not a pass for them.
#[tokio::test]
#[ignore = "needs the Engine A harness (tests/engine-a.sh)"]
async fn store_revisions_switched_under_load_lose_nothing_and_deliver_nothing_twice() {
    let engine = Arc::new(EngineA::new(binding(), generous(), None, 1000).introduced_as(PEER));
    let (address, secret) = ("olivia@burst.test", Credential::from("synthetic-stress-credential"));
    let hash = hosting::credential_hash(CredentialId(Uuid::new_v4()), &secret).await.expect("a hash");
    let credential = render::CredentialHash::parse(&format!("{{{}}}{hash}", render::CredentialHash::SCHEME)).expect("a credential hash");
    let changes: u32 = std::env::var("FP_ENGINE_A_STRESS_CHANGES").ok().and_then(|value| value.parse().ok()).unwrap_or(12);
    let render = |extra: u32, blocked: u32, connections: u32, delay: u32| render::render(&stress_settings(&engine.binding, &credential, extra, blocked, connections, delay)).expect("renders");
    let mut number = next(&engine.binding).await;
    let first = render(0, 0, 50, 1);
    assert_eq!(engine.binding.apply(number, &first).await, Applied::Active);
    // Each revision differs from the one before in the store's part.
    let files: Vec<Revision> = (1..=changes).map(|step| render(step.div_ceil(2), step / 2, 50, 1)).collect();
    let configuration: Vec<Revision> = (1..=changes).map(|step| render(changes.div_ceil(2), changes / 2, 50 - step % 2, 1)).collect();
    // The delay after a failed sign-in: a setting the store's long-running processes hold, so the store must read it.
    let reload: Vec<Revision> = (1..=changes).map(|step| render(changes.div_ceil(2), changes / 2, 50 - changes % 2, 1 + step % 2)).collect();
    let delay = 1 + changes % 2;
    let killed: Vec<Revision> = (1..=4).map(|step| render(changes.div_ceil(2), changes / 2, 40 - step, delay)).collect();
    // Each takes a mailbox away again, and nothing else: the agent ends the store's process that answers lookups.
    let withdrawals: Vec<Revision> = (1..=changes.div_ceil(2)).map(|step| render(changes.div_ceil(2) - step, changes / 2, 36, delay)).collect();
    for (name, revisions) in [("files", &files), ("configuration", &configuration), ("reload", &reload), ("kill", &killed), ("withdrawals", &withdrawals)] {
        let mut before = match name { "files" => &first, "configuration" => files.last().expect("a revision"), "reload" => configuration.last().expect("a revision"), "kill" => reload.last().expect("a revision"), _ => killed.last().expect("a revision") };
        for revision in revisions {
            assert_ne!(revision.hash_of(Program::Dovecot), before.hash_of(Program::Dovecot), "{name}: a revision does not change the store's part");
            if name != "files" && name != "withdrawals" { assert!(revision.hash_of(Program::Postfix) == before.hash_of(Program::Postfix) && revision.hash_of(Program::Rspamd) == before.hash_of(Program::Rspamd), "{name}: another part changes") }
            before = revision;
        }
    }
    let mut found = json!({});
    found["files"] = stressed(&engine, address, &secret, &mut number, &files, &[]).await;
    found["configuration"] = stressed(&engine, address, &secret, &mut number, &configuration, &[]).await;
    found["reload"] = stressed(&engine, address, &secret, &mut number, &reload, &[]).await;
    found["kill"] = stressed(&engine, address, &secret, &mut number, &killed, &[1, 3]).await;
    found["withdrawals"] = stressed(&engine, address, &secret, &mut number, &withdrawals, &[]).await;
    // The limit that "configuration" changes is in force at once although the store was not made to read its
    // configuration: of three sessions of one member from one address, as many are taken as the revision allows.
    let mut taken = Vec::new();
    for allowed in [2usize, 1, 3] {
        number += 1;
        assert_eq!(engine.binding.apply(number, &render(0, changes / 2, allowed as u32, delay)).await, Applied::Active);
        let mut open = Vec::new();
        for _ in 0..3 { if let Some(session) = signed_in(&engine, address, &secret).await { open.push(session) } }
        taken.push(open.len());
        assert_eq!(open.len(), allowed, "with {allowed} sessions allowed to a member, {} of three were taken", open.len());
        for mut session in open { let _ = session.command("LOGOUT").await; }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    found["sessionsTakenOfThreeWithTwoOneAndThreeAllowed"] = json!(taken);
    result("store-stress", &found);
    for burst in ["files", "configuration", "reload", "kill", "withdrawals"] { assert_eq!(found[burst]["missing"], 0, "{burst}: an acknowledged message is missing: {found}"); }
    for burst in ["files", "configuration", "reload", "withdrawals"] { assert_eq!(found[burst]["lapses"], json!([0, 0, 0]), "{burst}: a program was stopped for its lease although Mail renewed: {found}"); }
    assert_eq!(found["files"]["deliveredTwice"], 0, "files: a message is in the mailbox twice: {found}");
    assert_eq!(found["files"]["reloads"]["store"], 0, "a change to files the store reads at each use made it read its configuration again");
    assert_eq!(found["configuration"]["deliveredTwice"], 0, "configuration: a message is in the mailbox twice: {found}");
    assert_eq!(found["configuration"]["reloads"]["store"], changes, "the store's own configuration changed: it must be made to read it");
    assert_eq!(found["reload"]["reloads"]["store"], changes, "the store's own configuration changed: it must be made to read it");
    assert_eq!(found["withdrawals"]["deliveredTwice"], 0, "withdrawals: a message is in the mailbox twice: {found}");
    assert_eq!(found["withdrawals"]["reloads"]["store"], 0, "a mailbox that was taken away made the store read its configuration again: {found}");
}

/// Finding C of the review of PR 46, the rest of it. A revocation that arrives while another change holds the
/// adapter (here: one that is being staged, for longer than the 5 seconds of E-16) is not answered "not confirmed"
/// because of that: the change gives way, the revocation is confirmed by the engine within the bound, and the change
/// is deferred, to be asked again.
#[tokio::test]
#[ignore = "needs the Engine A harness (tests/engine-a.sh)"]
async fn a_revocation_takes_its_turn_from_a_change_that_is_being_staged() {
    let db = database().await;
    let engine = Arc::new(EngineA::new(binding(), generous(), None, 1000).introduced_as(PEER));
    engine.attach(&db);
    let sealer = Sealer::new(&[7; 32]).expect("a key");
    let hosting = Hosting::new(&db, Some(&*engine), &sealer);
    let organization = "org-turn";
    let who = Admitted::synthetic(organization, Uuid::new_v4());
    let _ = hosting.domain_add(&who, "turn.test").await.expect("the domain is added");
    let _ = hosting.domain_verify(&who, &DnsProof::synthetic("turn.test")).await.expect("the domain is verified");
    let account = member(&db, organization).await;
    let (mailbox, _) = hosting.mailbox_create(&who, "olivia@turn.test", account).await.expect("the mailbox is created");
    let issued = hosting.credential_issue(&who, mailbox.0).await.expect("the credential is issued");
    let secret = sealer.open(&issued.sealed, organization, account, mailbox.0).expect("the sealed credential opens");
    let mut open = signed_in(&engine, "olivia@turn.test", &secret).await.expect("the credential signs in");
    assert!(open.command("SELECT INBOX").await.expect("a folder").0);

    // A change of the server's sensitivity that takes 12 seconds before it is even staged, holding the adapter.
    engine.stall(Duration::from_secs(12));
    let server = ServerChecked::synthetic(Uuid::new_v4());
    let changing = { let engine = engine.clone(); tokio::spawn(async move { engine.spam_sensitivity_set(&server, Sensitivity::Low).await }) };
    let waited = Instant::now();
    while engine.inner.try_lock().is_ok() { assert!(waited.elapsed() < Duration::from_secs(60), "the change did not start"); tokio::time::sleep(Duration::from_millis(20)).await; }
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(engine.inner.try_lock().is_err() && !changing.is_finished(), "the change does not hold the adapter");

    let leases = leased(&engine).await;
    let asked = Instant::now();
    let watched = watching(&engine, "olivia@turn.test", &secret, vec![open], asked);
    let revoked = hosting.credential_revoke(&who, mailbox.0, issued.credential.0).await.expect("the revocation is recorded");
    let confirmed = asked.elapsed();
    let mut kept = json!({});
    leases.kept(&engine, "another change being staged", asked, confirmed, &mut kept).await;
    let mut seen = watched.held("another change being staged", asked, confirmed).await;
    let gave_way = changing.await.expect("the change ends");
    engine.stall(Duration::ZERO);
    let again = engine.spam_sensitivity_set(&ServerChecked::synthetic(Uuid::new_v4()), Sensitivity::Low).await;
    for (name, value) in kept.as_object().expect("an object") { seen[name.as_str()] = value.clone(); }
    seen["confirmed"] = json!(revoked.confirmed);
    seen["theChangeWasAnswered"] = json!(format!("{:?}", gave_way.as_ref().map(|change| change.state)));
    seen["askedAgain"] = json!(format!("{:?}", again.as_ref().map(|change| change.state)));
    seen["leases"] = json!(engine.leases());
    result("turn", &seen);
    assert!(revoked.confirmed, "the revocation was not confirmed while another change held the adapter");
    assert_eq!(gave_way.map(|change| change.state), Err(Refusal::Deferred), "the change that gave way was not deferred");
    assert_eq!(again.expect("the change is made when it is asked again").state, RevisionState::Active);
    assert_eq!(engine.leases().withdrawals_owed, 0);
}

/// E-29 and E-16 with Mail out of reach. The harness cuts Mail's container off the test network (no agent hears Mail,
/// and Mail hears none), and a probe beside the engine keeps asking for work. Within 5 seconds of the cut the store
/// takes no sign-in, the session that was open is over and the transport greets nobody. A credential revoked during
/// the cut reaches no agent; when the network is back Mail renews nothing, because the revocation is owed, and no
/// program runs, until the revocation is asked again and the revision without the credential is put in force. From 5
/// seconds after the cut to the end, no sign-in with the revoked credential is taken.
#[tokio::test]
#[ignore = "needs the Engine A harness (tests/engine-a.sh)"]
async fn an_engine_that_can_not_hear_mail_takes_no_work_and_comes_back_with_the_revision_in_force() {
    let engine = Arc::new(EngineA::new(binding(), generous(), None, 1000).introduced_as(PEER));
    let who = checked("org-lease");
    let domain = Domain::parse("lease.test").expect("a domain");
    for change in [engine.domain_add(&who, &domain).await, engine.domain_verify(&who, &domain).await] { assert_eq!(change.expect("the change is made").state, RevisionState::Active); }
    let mut members = Vec::new();
    for name in ["olivia", "sam"] {
        let (mailbox, credential, address, secret) = (MailboxId(Uuid::new_v4()), CredentialId(Uuid::new_v4()), format!("{name}@lease.test"), Credential::from(format!("synthetic-lease-{name}").as_str()));
        for change in [engine.mailbox_create(&who, &Mailbox { id: mailbox, address: Address::parse(&address).expect("an address"), account: Uuid::new_v4() }).await,
            engine.credential_issue(&who, mailbox, credential, &secret).await] { assert_eq!(change.expect("the change is made").state, RevisionState::Active); }
        members.push((mailbox, credential, address, secret));
    }
    let (mailbox, credential, address, secret) = &members[0];
    let (_, _, other, kept) = &members[1];
    probing("partition", address, secret).await;
    let before = lapses(&engine.binding).await;
    let with_credential = engine.status(Reach::Organization(&who)).await.expect("status").active_revision;

    let cut = asked("partition-mail").await;
    // Mail revokes the credential while no agent hears it. The revocation is not confirmed, and is owed.
    let unheard = engine.credential_revoke(&who, *mailbox, *credential).await;
    assert!(matches!(unheard, Err(Refusal::Unavailable)), "a revocation that reached no agent was answered {unheard:?}");
    assert_eq!(engine.leases().withdrawals_owed, 1);
    while wall() < cut + BOUND + 1.5 { tokio::time::sleep(Duration::from_millis(100)).await; }
    let healed = asked("heal-mail").await;

    // The agents answer Mail again. Every program was stopped once and none runs; Mail renews nothing while the
    // revocation is owed, so none starts, for longer than a lease.
    let found = answering(&engine.binding).await;
    for (index, state) in found.iter().enumerate() {
        assert!(!state.running && !state.leased && state.lapses == before[index] + 1, "{:?} after the cut: {state:?}", Program::ALL[index]);
        assert_eq!(state.current.as_ref().map(|named| named.revision), Some(with_credential), "an agent has another revision in force than before the cut");
    }
    tokio::time::sleep(Duration::from_millis(wire::LEASE_MS + 1500)).await;
    let waiting = answering(&engine.binding).await;
    assert!(waiting.iter().all(|state| !state.running && !state.leased), "a program runs although the revocation is owed: {waiting:?}");
    let leases = engine.leases();
    assert_eq!((leases.transport, leases.store, leases.filter), (lease::Held::Withheld, lease::Held::Withheld, lease::Held::Withheld), "{leases:?}");
    // A renewal that names another revision than the one in force starts nothing, at any agent.
    for program in Program::ALL {
        let answer = engine.binding.ask(program, &Request::Renew { revision: with_credential + 1000, hash: NOTHING.into() }, Duration::from_secs(20)).await.expect("the agent answers");
        assert_eq!((answer.refused, answer.state.running), (Some(Why::NotInForce), false), "{program:?}");
    }
    // Work is deferred for everybody meanwhile, not only for the member whose credential is revoked.
    assert!(matches!(engine.sign_in(other, kept).await, Err(Refusal::Unavailable)), "the store took a sign-in without a lease");
    let deferred = engine.receive(&Inbound { sender: Some("peer@peer.test".into()), recipients: vec![other.clone()], message: message("peer@peer.test", "Deferred") }).await;
    assert!(matches!(deferred, Err(Refusal::Deferred)), "mail was not deferred while the revocation is owed: {deferred:?}");

    // The revocation is asked again, as the hosting layer does for one that was not confirmed.
    let resuming = wall();
    let revoked = engine.credential_revoke(&who, *mailbox, *credential).await.expect("the engine is reached");
    let resumed = wall();
    // The transport is the last program of the rollout and was down: it was started a moment ago, and its agent
    // answered for it when its port took a connection, which is before the transport greets on it (measured on the
    // pinned image: 13 to 86 ms before). A hand-over begun in that moment waits for the greeting and is taken.
    let handing = Instant::now();
    let first = engine.receive(&Inbound { sender: Some("peer@peer.test".into()), recipients: vec![other.clone()], message: message("peer@peer.test", "First") }).await;
    let handed = handing.elapsed();
    assert!(matches!(&first, Ok(receipt) if receipt.recipients[0].outcome == Accepted::Accepted), "a hand-over begun when the transport had just been started was not taken: {first:?}");
    assert!(revoked.sign_in_refused && revoked.open_sessions == 0, "{revoked:?}");
    let status = engine.status(Reach::Organization(&who)).await.expect("status");
    assert!(status.active_revision > with_credential && in_force(&status, status.active_revision), "{status:?}");
    assert!(signed_in(&engine, address, secret).await.is_none(), "the revoked credential signs in after the engine came back");
    assert!(signed_in(&engine, other, kept).await.is_some(), "the other member can not sign in after the engine came back");
    let receipt = engine.receive(&Inbound { sender: Some("peer@peer.test".into()), recipients: vec![other.clone()], message: message("peer@peer.test", "Delivered") }).await.expect("the transport is reached");
    assert_eq!(receipt.recipients[0].outcome, Accepted::Accepted, "{receipt:?}");
    assert!(filed(&engine, other, kept, receipt.recipients[0].deliveries[0], Duration::from_secs(60)).await.is_some(), "mail is not delivered after the engine came back");
    // The probe goes on for longer than a lease, to see that the engine stays up under Mail's renewals.
    tokio::time::sleep(Duration::from_millis(wire::LEASE_MS + 1500)).await;
    let end = wall();
    let after = answering(&engine.binding).await;
    assert!(after.iter().enumerate().all(|(index, state)| state.running && state.leased && state.lapses == before[index] + 1), "the engine did not stay up: {after:?}");

    let seen = probed("partition");
    let mut measured = serde_json::Map::new();
    for (what, _) in TAKEN {
        assert!(taken(&seen, what, 0.0, cut).0.is_some(), "{what}: the probe saw nothing taken before the cut");
        // From the bound to the moment Mail put the new revision in force: nothing is taken, and the probe did ask.
        let (late, asked) = taken(&seen, what, cut + BOUND, resuming);
        assert!(late.is_none() && asked > 0, "{what}: taken {:.2} s after the cut ({asked} attempts were not)", late.unwrap_or(cut) - cut);
        let last = taken(&seen, what, cut, cut + BOUND).0.map_or(0.0, |moment| moment - cut);
        measured.insert(what.into(), json!({"lastTakenAfterTheCutMs": (last * 1000.0) as u64, "attemptsNotTakenUntilTheRevocationWasInForce": asked}));
    }
    // The revoked credential: never again, to the end. The store's own refusal is seen once the store runs again.
    let (late, _) = taken(&seen, "sign-in", cut + BOUND, end);
    assert!(late.is_none(), "a sign-in with the revoked credential was taken {:.2} s after the cut", late.unwrap_or(cut) - cut);
    assert!(taken(&seen, "session", cut + BOUND, end).0.is_none(), "a session of the revoked credential was open after the bound");
    // The store delays its answer to a failed sign-in, longer each time for one address, and the probe gives an
    // attempt up after 4 seconds: how many refusals it lived to see is reported, and what is held is that it went on
    // asking and that Mail's own sign-in with the credential was refused by the store (above).
    let refusals = seen.iter().filter(|(moment, what, got)| what == "sign-in" && got == "refused" && *moment > resumed).count();
    let asked_afterwards = seen.iter().filter(|(moment, what, _)| what == "sign-in" && *moment > resumed).count();
    assert!(asked_afterwards > 0, "the probe tried no sign-in with the revoked credential after the engine came back");
    assert!(taken(&seen, "smtp", resumed, end).0.is_some(), "the transport did not greet again after the engine came back");
    result("partition", &json!({"boundMs": 5000, "cutForMs": ((healed - cut) * 1000.0) as u64, "probe": measured, "lapsesOfEachProgram": 1, "revocationDuringTheCut": "unavailable, owed",
        "programsRunningAfterTheNetworkCameBack": 0, "revisionWithTheCredential": with_credential, "revisionInForceAfterwards": status.active_revision,
        "signInsWithTheRevokedCredentialRefusedByTheStoreAfterwards": refusals, "signInsWithTheRevokedCredentialTriedAfterwards": asked_afterwards, "putInForceMs": ((resumed - resuming) * 1000.0) as u64,
        "firstHandOverBegunWhenTheRevisionWasInForceTakenInMs": handed.as_millis() as u64}));
}

/// E-28 (and the deferral of E-8), the restrictive reading: a rollout that reaches only one or two programs defers
/// the work of the whole server. The harness cuts one workload off the test network after the switch began and before
/// the first program is asked: the filter (the rollout stops after the first program) and then the transport (after
/// the second). Within 5 seconds of the first program's switch no program takes work, Mail reports the revision as
/// pending and defers what it is handed; when the workload is back Mail puts the revision in force everywhere by
/// itself, and the mail that was deferred is delivered: as many messages as were deferred.
#[tokio::test]
#[ignore = "needs the Engine A harness (tests/engine-a.sh)"]
async fn a_rollout_that_reaches_only_some_programs_defers_the_whole_server_until_it_is_complete() {
    let engine = Arc::new(EngineA::new(binding(), generous(), None, 1000).introduced_as(PEER));
    let keeping = tokio::spawn(EngineA::keeping(Arc::downgrade(&engine)));
    let (who, server) = (checked("org-partial"), ServerChecked::synthetic(Uuid::new_v4()));
    let domain = Domain::parse("partial.test").expect("a domain");
    let (mailbox, address, secret) = (MailboxId(Uuid::new_v4()), "olivia@partial.test", Credential::from("synthetic-partial-credential"));
    for change in [engine.domain_add(&who, &domain).await, engine.domain_verify(&who, &domain).await,
        engine.mailbox_create(&who, &Mailbox { id: mailbox, address: Address::parse(address).expect("an address"), account: Uuid::new_v4() }).await,
        engine.credential_issue(&who, mailbox, CredentialId(Uuid::new_v4()), &secret).await, engine.spam_sensitivity_set(&server, Sensitivity::Medium).await] {
        assert_eq!(change.expect("the change is made").state, RevisionState::Active);
    }
    probing("partial", address, &secret).await;
    let mut steps = Vec::new();
    for (part, reached, sensitivity) in [("filter", 1, Sensitivity::High), ("transport", 2, Sensitivity::Low)] {
        let before = lapses(&engine.binding).await;
        let active = engine.status(Reach::Server(&server)).await.expect("status").active_revision;
        // The switch begins (the revision before is renewed no more) and waits; the harness cuts the workload off; the switch goes on.
        *engine.binding.pause.lock().expect("the pause") = Duration::from_secs(120);
        let changing = { let engine = engine.clone(); tokio::spawn(async move { engine.spam_sensitivity_set(&ServerChecked::synthetic(Uuid::new_v4()), sensitivity).await }) };
        let waited = Instant::now();
        while engine.binding.lease.granted().is_some() { assert!(waited.elapsed() < Duration::from_secs(120), "{part}: the switch did not begin"); tokio::time::sleep(Duration::from_millis(20)).await; }
        asked(&format!("partition-{part}")).await;
        let began = wall();
        *engine.binding.pause.lock().expect("the pause") = Duration::ZERO;
        let change = changing.await.expect("the change ends").expect("the change is answered");
        assert_eq!(change.state, RevisionState::Pending, "{part}: a rollout that did not reach every program was answered {change:?}");
        // Reported: the revision is pending, the engine is not healthy, and Mail renews nothing.
        let status = engine.status(Reach::Server(&server)).await.expect("status");
        assert!(!status.healthy && status.pending_revision == Some(change.revision), "{part}: {status:?}");
        assert_eq!(engine.leases().revision, None, "{part}: Mail renews a revision that is not in force everywhere");
        // Deferred: what Mail is handed meanwhile.
        let mut deferred = Vec::new();
        for number in 0..5 {
            let mail = Inbound { sender: Some("peer@peer.test".into()), recipients: vec![address.into()], message: message("peer@peer.test", &format!("Deferred {part} {number}")) };
            let answer = engine.receive(&mail).await;
            assert!(matches!(answer, Err(Refusal::Deferred)), "{part}: mail handed over during a partial rollout was answered {answer:?}");
            deferred.push(mail);
        }
        while wall() < began + BOUND + 1.5 { tokio::time::sleep(Duration::from_millis(100)).await; }
        // The two programs Mail still reaches: stopped, each once.
        let reports = engine.binding.reports().await;
        let cut_off = Program::ALL.iter().position(|program| program.directory() == match part { "filter" => "rspamd", _ => "postfix" }).expect("a program");
        for (index, state) in reports.iter().enumerate() {
            if index == cut_off { continue }
            let state = state.as_ref().unwrap_or_else(|| panic!("{part}: {:?} does not answer", Program::ALL[index]));
            assert!(!state.running && !state.leased && state.lapses == before[index] + 1, "{part}: {:?} still takes work after a partial rollout: {state:?}", Program::ALL[index]);
        }
        let healed = asked(&format!("heal-{part}")).await;
        // Later applied, by Mail itself: nobody asks for it here.
        let waited = Instant::now();
        let applied = loop {
            let status = engine.status(Reach::Server(&server)).await.expect("status");
            if in_force(&status, change.revision) { break status }
            assert!(waited.elapsed() < Duration::from_secs(180), "{part}: the pending revision was not put in force after the workload came back: {status:?}");
            tokio::time::sleep(Duration::from_millis(500)).await;
        };
        let complete = wall();
        let after = lapses(&engine.binding).await;
        assert_eq!(after.iter().zip(before).map(|(after, before)| after - before).collect::<Vec<_>>(), [1, 1, 1], "{part}: every program was to stop once, the one that was cut off too");
        // The deferred mail is handed over again and delivered: as many as were deferred.
        let mut delivered = 0;
        for mail in &deferred {
            let receipt = engine.receive(mail).await.expect("the transport is reached");
            assert_eq!(receipt.recipients[0].outcome, Accepted::Accepted, "{part}: {receipt:?}");
            if filed(&engine, address, &secret, receipt.recipients[0].deliveries[0], Duration::from_secs(120)).await.is_some() { delivered += 1 }
        }
        assert_eq!(delivered, deferred.len(), "{part}: deferred mail was lost");
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let seen = probed("partial");
        let mut measured = serde_json::Map::new();
        for (what, _) in TAKEN {
            // With the transport cut off the probe can not reach it either: what counts there is the store.
            let (late, asked) = taken(&seen, what, began + BOUND, healed);
            assert!(late.is_none() && asked > 0, "{part}: {what} taken {:.2} s after the rollout stopped ({asked} attempts were not)", late.unwrap_or(began) - began);
            assert!(taken(&seen, what, complete, wall()).0.is_some(), "{part}: {what} not taken again after the revision was in force everywhere");
            measured.insert(what.into(), json!({"lastTakenAfterTheFirstSwitchMs": (taken(&seen, what, began, began + BOUND).0.map_or(0.0, |moment| moment - began) * 1000.0) as u64, "attemptsNotTaken": asked}));
        }
        steps.push(json!({"cutOff": part, "programsReached": reached, "revisionBefore": active, "pendingRevision": change.revision, "reportedPending": true, "probe": measured,
            "deferred": deferred.len(), "deliveredAfterwards": delivered, "inForceEverywhereAfterMs": ((complete - healed) * 1000.0) as u64, "activeRevision": applied.active_revision}));
    }
    keeping.abort();
    result("partial", &json!(steps));
}
