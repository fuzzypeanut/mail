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
use crate::{engine::contract::{self, Condition, Witness}, hosting::{Admitted, AdmittedServer, DnsProof, Hosting, Refused, Step, shape::{self, Stand}}, secret::Sealer};
use super::{*, render::{Deployment, Revision, Settings}, wire::Why};

mod moves;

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
fn message(from: &str, subject: &str) -> Vec<u8> { message_as(Uuid::new_v4(), from, subject) }
fn message_as(id: Uuid, from: &str, subject: &str) -> Vec<u8> {
    format!("From: {from}\r\nTo: undisclosed-recipients:;\r\nSubject: {subject}\r\nMessage-ID: <{id}@live.test>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nA synthetic message.\r\n").into_bytes()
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
/// What a withdrawal of access may not cost, on any machine (PRD 0093, piece 8c-11): the bound on Mail's confirmation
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
    /// came before the lease that ran at the request was over. Both are added to what the case reports. The answer is
    /// for the case to fail on after it has checked the bound of E-29, which holds whatever became of a lease.
    async fn kept(&self, engine: &EngineA, case: &str, asked: Instant, confirmed: Duration, seen: &mut Value) -> Result<(), String> {
        let after = lapses(&engine.binding).await;
        let during: Vec<u64> = after.iter().zip(self.lapses).map(|(after, before)| after.saturating_sub(before)).collect();
        let left = self.ends.saturating_duration_since(asked);
        seen["lapsesFromTheRequestToTheConfirmation"] = json!({"transport": during[0], "store": during[1], "filter": during[2]});
        seen["leaseLeftAtTheRequestMs"] = json!(left.as_millis() as u64);
        if during != [0, 0, 0] { return Err(format!("{case}: a program was stopped because its lease was over while the withdrawal was put in force (transport, store, filter): {seen}")) }
        if confirmed >= left { return Err(format!("{case}: Mail had the confirmation after {confirmed:?}, and the lease that ran at the request had {left:?} left: {seen}")) }
        Ok(())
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
/// Seconds since the epoch, comparable with what the harness and the probes beside the engine write. The clock is
/// read once in a process and counted on from there without it, so that no step of the clock moves a bound.
fn wall() -> f64 {
    static FIRST: std::sync::OnceLock<(Instant, f64)> = std::sync::OnceLock::new();
    let (first, clock) = FIRST.get_or_init(|| (Instant::now(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("a clock").as_secs_f64()));
    clock + first.elapsed().as_secs_f64()
}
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
/// A sign-in that the store must refuse, asked of the store itself. A store whose lease is over is stopped and can
/// not be asked: a withdrawal that takes longer than the lease to confirm stops every program, by the lease's rule,
/// and they start again when Mail renews. Such a store takes no sign-in either, but that is not the store's refusal
/// of this credential, so the case waits, at most 60 seconds, until the store answers, and the answer must be the
/// refusal. Any other answer fails the case. Returns how often the store could not be asked.
async fn refused_by_the_store(engine: &EngineA, user: &str, secret: &Credential, what: &str) -> u32 {
    let (waited, mut unasked) = (Instant::now(), 0);
    loop {
        match engine.sign_in(user, secret).await {
            Ok(_) => panic!("{what}"),
            Err(Refusal::Disabled) => {
                if unasked > 0 { eprintln!("live: the store could not be asked {unasked} times in {} ms before it refused the sign-in of {user}", waited.elapsed().as_millis()) }
                return unasked
            }
            Err(Refusal::Unavailable) if waited.elapsed() < Duration::from_secs(60) => { unasked += 1; tokio::time::sleep(Duration::from_millis(500)).await }
            Err(refusal) => panic!("the store could not be asked: {refusal:?}"),
        }
    }
}
/// Waits until the adapter has put in force what its model renders to. A case that starts right after another one
/// ended can find a program that does not take a new revision at once (the filter, signalled twice within seconds
/// of its start, after the kill case): the adapter's first rollout is then partial, Mail defers every call, as E-28
/// says, and finishes the rollout when it is asked again. A case whose first call must be answered waits here first.
async fn prepared(engine: &EngineA) -> u64 {
    let waited = Instant::now();
    loop {
        let ready = { let mut inner = engine.inner.lock().await; engine.ready(&mut inner, false).await };
        if ready.is_ok() { return waited.elapsed().as_millis() as u64 }
        assert!(waited.elapsed() < Duration::from_secs(240), "the adapter did not put its first revision in force: {ready:?}");
        tokio::time::sleep(Duration::from_millis(500)).await;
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
        store: render::Host::parse("dovecot").expect("a host"), filter: render::Host::parse("rspamd").expect("a host"), resolver: "192.0.2.53".parse().expect("an address"), mail: None };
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

/// The longest label of the letter, after the text, whose encoded form has at most `room` bytes.
fn longest_label(text: &str, letter: char, room: usize) -> String {
    let mut label = text.to_owned();
    loop {
        let longer = format!("{label}{letter}");
        if idna::domain_to_ascii(&longer).is_ok_and(|ascii| ascii.len() <= room) { label = longer } else { return label }
    }
}
/// `count` blocked domains in another alphabet, as the settings store them: each a name of its own with `letters`
/// Cyrillic letters in labels of 40, or with as many as a domain can hold when `letters` is None.
fn international(count: usize, letters: Option<usize>) -> Vec<Entry> {
    let rest = match letters {
        Some(_) => "test".to_owned(),
        None => format!("{}.{}.{}.test", longest_label("", '\u{436}', 63), longest_label("", '\u{434}', 63), longest_label("", '\u{43b}', 63)),
    };
    (0..count).map(|index| {
        let first = match letters { Some(letters) => format!("{index:05}{}", (0..letters).map(|at| if at > 0 && at % 40 == 0 { ".\u{436}" } else { "\u{436}" }).collect::<String>()), None => longest_label(&format!("{index:05}"), '\u{436}', (248 - idna::domain_to_ascii(&rest).expect("a name").len()).min(63)) };
        let stored = crate::blocking::entry(&format!("{first}.{rest}")).unwrap_or_else(|| panic!("{first}.{rest} is no entry PRD 0067 stores ({:?})", idna::domain_to_ascii(&format!("{first}.{rest}"))));
        assert!(stored.len() <= 253 && stored.starts_with("xn--"), "{stored}");
        Entry::parse(&stored).expect("an entry")
    }).collect()
}

/// PRD 0067 B-13 allows 10,000 entries in a shared list and 1,000 in a member's. The renderer writes every spelling of
/// an international name the store may compare, so a list that is valid entry by entry can pass the script limit. What
/// the administrator then gets, through the adapter's one path for a change of settings (`Model::after`, which
/// `changed` calls before it numbers, stages or switches anything): a refusal that says what to do and names no
/// entry, and the model, and so the revision in force, as before.
#[test]
fn a_full_international_list_beyond_the_script_limit_is_refused_with_what_to_shorten_and_the_revision_before_stays() {
    let deployment = Deployment { hostname: Domain::parse("mail.example.test").expect("a name"), transport: render::Host::parse("postfix").expect("a host"),
        store: render::Host::parse("dovecot").expect("a host"), filter: render::Host::parse("rspamd").expect("a host"), resolver: "192.0.2.53".parse().expect("an address"), mail: None };
    let (who, mailbox) = (checked("org-sized"), MailboxId(Uuid::from_u128(1)));
    let mut model = Model { fence: 0, sensitivity: Sensitivity::Medium, blocked: international(20, Some(8)), organizations: BTreeMap::new() };
    let own = model.organization(&who);
    own.domains.insert(Domain::parse("example.test").expect("a domain"), Hosted { verified: true, disabled: false, closed: false, key: None });
    own.mailboxes.insert(mailbox, Held { address: Address::parse("olivia@example.test").expect("an address"), disabled: false, credential: None, revoking: Vec::new(), blocked: international(20, Some(8)) });
    own.blocked = international(20, Some(8));
    let (_, working) = model.after(|_| Ok(()), &deployment, generous()).expect("the working revision");
    let largest = |revision: &Revision| revision.files().iter().filter(|(path, _)| path.ends_with(".sieve")).map(|(_, bytes)| bytes.len()).max().expect("a script");

    // The largest lists of the longest international names: the two shared lists do not fit, a member's does.
    let longest = international(render::SHARED_ENTRIES, None);
    assert!(longest.iter().all(|entry| entry.as_str().len() >= 240), "the longest names");
    type Act<'a> = Box<dyn FnOnce(&mut Model) -> Result<(), Refusal> + 'a>;
    let shared: [(&str, Act); 2] = [("the server's list", Box::new(|model| { model.blocked = longest.clone(); Ok(()) })),
        ("the organization's list", Box::new(|model| { model.organization(&who).blocked = longest.clone(); Ok(()) }))];
    for (list, act) in shared {
        let refusal = model.after(act, &deployment, generous()).err().unwrap_or_else(|| panic!("{list} was rendered"));
        assert_eq!(refusal, Refusal::TooLarge, "{list}");
        // Bounded and actionable: the limit, what to shorten, and nothing of the list.
        let message = refusal.message();
        assert_eq!(render::SCRIPT_BYTES, 8 * 1024 * 1024);
        assert!(message.len() <= 240 && message.contains("8 MiB") && message.contains("Remove entries or shorten the longest ones"), "{message}");
        assert!(!message.contains('@') && !message.contains("xn--") && !message.contains(".test") && message.is_ascii(), "{message}");
        // Nothing changed: the model renders to the revision that was in force, byte for byte.
        let (_, after) = model.after(|_| Ok(()), &deployment, generous()).expect("the revision before");
        assert!(after == working && after.hash() == working.hash(), "{list}: the revision before");
    }
    let (_, personal) = model.after(|model| { model.mailbox(&who, mailbox)?.blocked = longest[..render::PERSONAL_ENTRIES].to_vec(); Ok(()) }, &deployment, generous()).expect("a member's full list of the longest names");
    assert!(largest(&personal) <= render::SCRIPT_BYTES, "{}", largest(&personal));

    // What does fit: the largest shared list of international names of `FITS` letters each, and not one letter more.
    let sized = |letters: usize| model.after(|model| { model.organization(&who).blocked = international(render::SHARED_ENTRIES, Some(letters)); Ok(()) }, &deployment, generous());
    let (_, fits) = sized(FITS).expect("10,000 international names of this length fit");
    assert!(largest(&fits) <= render::SCRIPT_BYTES && largest(&fits) > render::SCRIPT_BYTES * 3 / 4, "{}", largest(&fits));
    assert_eq!(sized(FITS + 1).err(), Some(Refusal::TooLarge), "one letter more");
    // A list over the count is refused before, as a value out of its range.
    assert_eq!(model.after(|model| { model.blocked = international(render::SHARED_ENTRIES + 1, Some(1)); Ok(()) }, &deployment, generous()).err(), Some(Refusal::Invalid));
}
/// The contract fixtures (E-2) expect `too_large` of the largest lists they give, unless the engine holds them. Engine A
/// does not: its one path for a change refuses each of those lists, as the organization's and as the server's, before
/// anything is numbered, staged or switched. So the live run of the fixtures has nothing to hold, and says so.
#[test]
fn the_largest_lists_of_the_contract_fixtures_are_too_large_for_engine_a() {
    let deployment = Deployment { hostname: Domain::parse("mail.example.test").expect("a name"), transport: render::Host::parse("postfix").expect("a host"),
        store: render::Host::parse("dovecot").expect("a host"), filter: render::Host::parse("rspamd").expect("a host"), resolver: "192.0.2.53".parse().expect("an address"), mail: None };
    let who = checked("org-first");
    let mut model = Model { fence: 0, sensitivity: Sensitivity::Medium, blocked: Vec::new(), organizations: BTreeMap::new() };
    // As the fixtures have it by then: a verified domain with a mailbox. An organization's list is written into the
    // script of each of its mailboxes.
    let own = model.organization(&who);
    own.domains.insert(Domain::parse("example.test").expect("a domain"), Hosted { verified: true, disabled: false, closed: false, key: None });
    own.mailboxes.insert(MailboxId(Uuid::from_u128(1)), Held { address: Address::parse("olivia@example.test").expect("an address"), disabled: false, credential: None, revoking: Vec::new(), blocked: Vec::new() });
    model.after(|_| Ok(()), &deployment, generous()).expect("the revision before");
    let fixtures: Value = serde_json::from_str(contract::FIXTURES).expect("fixtures.json");
    let mut lists = 0;
    for step in fixtures["scenarios"].as_array().expect("scenarios").iter().flat_map(|scenario| scenario["steps"].as_array().expect("steps")) {
        if step.get("capacity").is_none() { continue }
        assert_eq!((&step["call"], &step["refuses"]), (&json!("blocked.set"), &json!("too_large")), "{step}");
        let with = contract::resolved(&step["with"], &BTreeMap::new());
        let entries: Vec<Entry> = with["entries"].as_array().expect("entries").iter().map(|entry| Entry::parse(entry.as_str().expect("text")).expect("an entry PRD 0067 stores")).collect();
        // The most entries a shared list may have, each a name of its own.
        assert_eq!((entries.len(), entries.iter().map(Entry::as_str).collect::<std::collections::BTreeSet<_>>().len()), (render::SHARED_ENTRIES, render::SHARED_ENTRIES));
        let refusal = match with["level"].as_str() {
            Some("organization") => model.after(|model| { model.organization(&who).blocked = entries.clone(); Ok(()) }, &deployment, generous()).err(),
            Some("server") => model.after(|model| { model.blocked = entries.clone(); Ok(()) }, &deployment, generous()).err(),
            level => panic!("a list of {level:?}"),
        };
        assert_eq!(refusal, Some(Refusal::TooLarge), "{}", with["level"]);
        lists += 1;
    }
    assert_eq!(lists, 2);
}
/// The most Cyrillic letters, after five digits, in each name of a shared list of 10,000 international domains that
/// still renders below the script limit. Measured, and held by the test above.
const FITS: usize = 49;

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
    // A key is the operator's: the domain names it only after the server's administrator granted it to this domain
    // (piece 8c-21). Without the grant the name is refused as unknown, nothing is recorded and no revision is made.
    let ungranted = hosting.revisions(&who).await.expect("revisions");
    match hosting.dkim_set(&who, "live.test", Some("example-test-2026")).await {
        Err(Refused::Because(Refusal::NotFound)) => {}
        other => panic!("a key that was not granted to the domain: {other:?}"),
    }
    assert_eq!(hosting.dkim(&who, "live.test").await.expect("the key name"), None, "a key that was not granted is named");
    let after = hosting.revisions(&who).await.expect("revisions");
    assert_eq!((after.active, after.target), (ungranted.active, ungranted.target), "a refused key name made a revision");
    hosting.dkim_grant(&server, organization, "live.test", "example-test-2026").await.expect("the server's administrator grants the key to the domain");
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

/// The run has one signing key and one database for every case, and a key is granted to one domain only: takes it back
/// from the domain of an earlier case, by the layer's own path: the organization stops naming it, then the server's
/// administrator withdraws the grant.
async fn key_given_back(db: &PgPool, hosting: &Hosting<'_>, server: &AdmittedServer, key: &str) {
    let earlier: Vec<(String, String, bool)> = sqlx::query_as("SELECT d.organization, d.name, d.removed_at IS NULL AND d.dkim_key IS NOT DISTINCT FROM g.key FROM hosting_dkim_grant g
        JOIN hosted_domain d ON d.organization=g.organization AND d.id=g.domain_id WHERE g.key=$1").bind(key).fetch_all(db).await.expect("the key's grants");
    for (of, name, named) in earlier {
        let who = Admitted::synthetic(&of, Uuid::new_v4());
        if named { hosting.dkim_set(&who, &name, None).await.expect("the earlier case's domain stops signing"); }
        hosting.dkim_grant_withdraw(server, &of, &name, key).await.expect("the earlier case's grant is taken back");
    }
}

/// The provider under which the operator of this run approves the engine's own store and submission as mail
/// destinations of Mail's client (the egress document of `net::Policy`). Only this case uses it.
const CLIENT_PROVIDER: &str = "engine-a-live";

/// Whether Mail's IMAP client reaches a destination under a set of approved destinations: None, or why not.
async fn reads_at(policy: &crate::net::Policy, provider: &str, endpoint: &crate::net::Endpoint, user: &str, secret: &Credential) -> Option<crate::net::Failure> {
    match crate::imap::connect(policy, crate::imap::Login { provider, endpoint: endpoint.clone(), username: user, credential: secret }).await {
        Ok(connection) => { crate::imap::logout(connection).await; None }
        Err(failure) => Some(failure),
    }
}
/// The same for Mail's submission client.
async fn submits_at(policy: &crate::net::Policy, provider: &str, endpoint: &crate::net::Endpoint, user: &str, secret: &Credential) -> Option<crate::net::Failure> {
    let hello = user.rsplit_once('@').map(|(_, domain)| domain).unwrap_or_default();
    match crate::smtp::connect(policy, &crate::smtp::Login { provider, endpoint: endpoint.clone(), username: user, credential: secret, hello }).await {
        Ok(connection) => { crate::smtp::quit(connection).await; None }
        Err(failure) => Some(failure),
    }
}
/// Asks for a synchronization of the account the way the route does (`accounts::sync_now`: the flag, then the wake)
/// and waits until the worker (`sync::spawn`) has ended that pass and every pass it asked for itself. The account's
/// status and status code afterwards.
async fn synchronized(app: &crate::App, account: Uuid) -> (String, Option<String>) {
    sqlx::query("UPDATE account SET sync_requested=true WHERE id=$1").bind(account).execute(&app.db).await.expect("the request for a synchronization");
    app.wake.notify_waiters();
    let waited = Instant::now();
    loop {
        let (requested, held, status, code): (bool, bool, String, Option<String>) = sqlx::query_as("SELECT sync_requested, sync_claim IS NOT NULL, status, status_code FROM account WHERE id=$1")
            .bind(account).fetch_one(&app.db).await.expect("the account");
        if !requested && !held { return (status, code) }
        assert!(waited.elapsed() < Duration::from_secs(180), "Mail's synchronization of the account did not end: {status} {code:?}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}
/// What Mail's cache holds of the messages with a subject: the message, its folder and the folder's role, its UID,
/// seen, flagged, and the state of its body.
type Cached = (Uuid, String, Option<String>, i64, bool, bool, String);
async fn cached(db: &PgPool, account: Uuid, subject: &str) -> Vec<Cached> {
    sqlx::query_as("SELECT m.id, f.name, f.role, m.uid, m.seen, m.flagged, m.body_state FROM message m JOIN folder f ON f.id=m.folder_id WHERE m.account_id=$1 AND m.subject=$2 ORDER BY m.id")
        .bind(account).bind(subject).fetch_all(db).await.expect("Mail's cache")
}
/// Synchronizes until the cache holds the message with the subject, once.
async fn arrived(app: &crate::App, account: Uuid, subject: &str) -> Cached {
    let waited = Instant::now();
    loop {
        let (status, code) = synchronized(app, account).await;
        assert_eq!((status.as_str(), &code), ("connected", &None), "a synchronization failed while {subject} was waited for");
        let mut found = cached(&app.db, account, subject).await;
        assert!(found.len() <= 1, "Mail's cache holds {subject} {} times", found.len());
        if let Some(found) = found.pop() { return found }
        assert!(waited.elapsed() < Duration::from_secs(120), "{subject} did not reach Mail's cache");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}
/// Everything Mail's cache holds of the account: message, folder, validity, UID, seen, flagged, subject.
async fn cache(db: &PgPool, account: Uuid) -> Vec<(Uuid, Uuid, i64, i64, bool, bool, String)> {
    sqlx::query_as("SELECT id, folder_id, uidvalidity, uid, seen, flagged, subject FROM message WHERE account_id=$1 ORDER BY id").bind(account).fetch_all(db).await.expect("Mail's cache")
}
/// Every message of the account with what Mail has cached of its content: the state of the body, and the digests
/// of the text taken from it and of the whole message as fetched (its attachments are part of that).
async fn contents(db: &PgPool, account: Uuid) -> Vec<(Uuid, String, Option<String>, Option<String>)> {
    sqlx::query_as("SELECT m.id, m.body_state, encode(sha256(convert_to(m.body_text,'UTF8')),'hex'), (SELECT encode(sha256(b.raw),'hex') FROM message_body b WHERE b.message_id=m.id)
        FROM message m WHERE m.account_id=$1 ORDER BY m.id").bind(account).fetch_all(db).await.expect("Mail's cached content")
}
/// One connection of the account, as the service's routes open it (`messages::per_folder`), with the folder selected.
async fn opened(app: &crate::App, account: &crate::accounts::Account, folder: &str) -> crate::imap::Connection {
    let mut connection = crate::accounts::connect_imap(app, account).await.expect("Mail's client signs in to the hosted mailbox");
    crate::imap::select(&mut connection, folder).await.expect("the folder is selected");
    connection
}
/// A message to the synthetic peer, queued the way the service queues one that has no draft (`scheduling::submit`):
/// the message and its copy from `mime::assemble`, the row, the wake. The delivery worker (`send::spawn`) does the rest.
async fn queued(app: &crate::App, account: &crate::accounts::Account, subject: &str) -> Uuid {
    let message_id = crate::drafts::new_message_id(&account.email);
    let (from, to) = (account.sender(), [crate::mime::Mailbox { name: "Peer".into(), address: "peer@peer.test".into() }]);
    let outgoing = crate::mime::Outgoing { from: &from, to: &to, cc: &[], bcc: &[], subject, html: "<p>A synthetic message from a hosted mailbox.</p>", message_id: &message_id,
        in_reply_to: None, refs: &[], date: chrono::Utc::now().timestamp(), attachments: Vec::new(), extra_parts: Vec::new() };
    let (raw, copy) = (crate::mime::assemble(&outgoing, false).expect("the message"), crate::mime::assemble(&outgoing, true).expect("its copy"));
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO submission (organization,actor,id,account_id,message_id,subject,envelope_from,envelope_to,raw,copy,status) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'queued')")
        .bind(&account.organization).bind(account.actor).bind(id).bind(account.id).bind(&message_id).bind(subject).bind(&account.email).bind(vec!["peer@peer.test".to_owned()])
        .bind(&raw).bind(&copy).execute(&app.db).await.expect("the submission is queued");
    app.wake.notify_waiters();
    id
}
/// A submission's status, the state of its Sent copy, its error code, its attempts, and whether Mail still holds its content.
async fn submission(db: &PgPool, id: Uuid) -> (String, String, Option<String>, i32, bool, bool) {
    sqlx::query_as("SELECT status, sent_copy, error_code, attempts, raw IS NOT NULL, copy IS NOT NULL FROM submission WHERE id=$1").bind(id).fetch_one(db).await.expect("the submission")
}
/// Waits until the delivery worker has relayed the submission and the Sent-copy worker has found the copy it appended.
/// A submission that failed, whose outcome is unknown or whose copy is missing fails the case. The attempts it took.
async fn relayed_with_its_copy(db: &PgPool, id: Uuid, within: Duration) -> i32 {
    let waited = Instant::now();
    loop {
        let (status, copy, code, attempts, _, _) = submission(db, id).await;
        assert!(matches!(status.as_str(), "queued" | "sending" | "relayed"), "the submission ended as {status} ({code:?}) after {attempts} attempts");
        assert!(matches!(copy.as_str(), "pending" | "appended" | "reconciled"), "the Sent copy ended as {copy}");
        if status == "relayed" && copy == "reconciled" { return attempts }
        assert!(waited.elapsed() < within, "the submission is {status} ({code:?}) and its Sent copy {copy} after {} s", waited.elapsed().as_secs());
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}
/// What the synthetic peer kept of mail with a subject: one record for each message it received.
fn kept_by_the_peer(subject: &str) -> Vec<Value> {
    let received = PathBuf::from(variable("FP_ENGINE_A_PEER")).join("received");
    std::fs::read_dir(received).into_iter().flatten().flatten().map(|entry| entry.path()).filter(|path| path.extension().is_some_and(|extension| extension == "json"))
        .filter_map(|path| serde_json::from_slice::<Value>(&std::fs::read(path).ok()?).ok()).filter(|record| record["subject"] == subject).collect()
}
/// Waits for the peer to have the message, then says that it has it once, for the one recipient, from the member,
/// with a DKIM signature of the hosted domain that verifies against the test resolver.
async fn the_peer_has_it_signed_once(subject: &str, sender: &str, domain: &str) {
    let waited = Instant::now();
    while kept_by_the_peer(subject).is_empty() {
        assert!(waited.elapsed() < Duration::from_secs(90), "the peer did not receive {subject}");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    // A second copy would follow the first at once or never: the case looks again at its end.
    let kept = kept_by_the_peer(subject);
    assert_eq!(kept.len(), 1, "the peer received {subject} {} times", kept.len());
    assert_eq!((kept[0]["sender"].as_str(), &kept[0]["recipients"], kept[0]["dkim"]["result"].as_str(), kept[0]["dkim"]["domain"].as_str()),
        (Some(sender), &json!(["peer@peer.test"]), Some("pass"), Some(domain)), "{}", kept[0]);
}
/// Whether each program runs, as its agent reports it: transport, store, filter. None: the agent did not answer.
async fn programs(binding: &Binding) -> [Option<bool>; 3] { binding.reports().await.map(|state| state.map(|state| state.running)) }

/// 8c-9, the first step of E-11. Mail's own client code against a hosted mailbox on the real engine: `net::Policy`
/// (operator-approved destinations, the address rules, the certificate check), `imap` and `smtp` (the connections),
/// `accounts::connect_imap` and `connect_smtp` (the sealed credential), the synchronization worker (`sync`), the
/// delivery and Sent-copy workers (`send`), `messages::raw`, `folders::ensure_role`, `mime::assemble`.
///
/// No route turns a hosted mailbox into an account, and the case invents none. It writes the account row that
/// `accounts::create` writes for a provider of the operator's document, after the same `Policy::admit` of both
/// endpoints: the provider's endpoints are where the adapter says the mailbox is served (`imap_access`) and the
/// transport's submission port, and the credential is the sealed one `Hosting::credential_issue` returned, which
/// opens under the account's own identifiers when the account is the mailbox and its owner the mailbox's member.
/// What stands in for Authorization is synthetic, as in every case here: `Admitted::synthetic` for the
/// administrator, and for the member the `actor_access` row a verified request leaves (`member`), without which no
/// worker touches the account. No route runs, so the check of each request is not exercised, and the changes a
/// member asks for (flags, move, delete) are made with the client functions `messages::per_folder` calls, in its
/// order, and read back through a synchronization.
///
/// Then Mail stops renewing (a switch that began and did not end) and every program stops when its lease is over:
/// Mail's client must fail without a second way in, mark nothing as lost, and go on when the engine is back.
#[tokio::test]
#[ignore = "needs the Engine A harness (tests/engine-a.sh)"]
async fn mails_own_client_reads_changes_and_sends_through_a_hosted_mailbox_and_loses_nothing_while_the_engine_is_stopped() {
    use crate::{hosting::client::{MAILBOX_DISABLED, NotConnected}, net::{Endpoint, Failure, Policy, Security}};
    const DOMAIN: &str = "example.test";
    const ADDRESS: &str = "olivia@example.test";
    let db = database().await;
    let engine = Arc::new(EngineA::new(binding(), generous(), None, 1000).introduced_as(PEER));
    engine.attach(&db);
    prepared(&engine).await;
    let keeping = tokio::spawn(EngineA::keeping(Arc::downgrade(&engine)));
    let sealer = Sealer::new(&[7; 32]).expect("a key");
    let hosting = Hosting::new(&db, Some(&*engine), &sealer);
    let organization = "org-client";
    let who = Admitted::synthetic(organization, Uuid::new_v4());
    let owner = member(&db, organization).await;
    // A domain whose signing key the test resolver publishes: the peer verifies the signature against it.
    let (_, added) = hosting.domain_add(&who, DOMAIN).await.expect("the domain is added");
    let verified = hosting.domain_verify(&who, &DnsProof::synthetic(DOMAIN)).await.expect("the domain is verified");
    let server = AdmittedServer::synthetic(organization, Uuid::new_v4());
    key_given_back(&db, &hosting, &server, "example-test-2026").await;
    hosting.dkim_grant(&server, organization, DOMAIN, "example-test-2026").await.expect("the server's administrator grants the key to the domain");
    let key = hosting.dkim_set(&who, DOMAIN, Some("example-test-2026")).await.expect("the key is named");
    let (mailbox, created) = hosting.mailbox_create(&who, ADDRESS, owner).await.expect("the mailbox is created");
    for (what, change) in [("domain.add", added), ("domain.verify", verified), ("dkim.set", key), ("mailbox.create", created)] {
        assert_eq!(change.state, RevisionState::Active, "{what} was recorded as {change:?}");
    }
    let tag = Uuid::new_v4().simple().to_string()[..8].to_owned();

    // Where the mailbox is served, as the adapter says it, and the transport's submission port: the two destinations.
    let access = engine.imap_access(&checked(organization), mailbox).await.expect("where the mailbox is served");
    assert!(access.tls && access.username == ADDRESS, "{access:?}");
    let store = Endpoint { host: access.host.clone(), port: access.port, security: Security::Tls };
    let transport = Endpoint { host: engine.binding.host(Program::Postfix).to_owned(), port: render::ports::SUBMISSION, security: Security::Starttls };
    let authority = std::fs::read_to_string(Path::new(&variable("FP_ENGINE_A_BINDING")).join("engine-ca.pem")).expect("the authority of the engine's certificate");
    // The operator's document: nothing, or the one provider with or without leave for a private address and with or
    // without the authority of the run.
    let destinations = |public: bool, approved: Option<(bool, Option<&str>)>| {
        let providers: Vec<Value> = approved.into_iter().map(|(private, ca)| json!({"id": CLIENT_PROVIDER, "name": "The hosted mail of this run", "imap": store, "smtp": transport,
            "ca": ca, "allowPrivate": private, "sentCopy": "append"})).collect();
        Policy::load(json!({"allowPublicHosts": public, "providers": providers}).to_string().as_bytes()).expect("a document of approved destinations")
    };
    // The account, by the product's path (`Hosting::account_connect`, which the route `POST /accounts/hosted` calls
    // for an administrator whom Authorization admitted): refused while the operator approved no such destination and
    // for another organization's administrator, each time with nothing written; then the member's account under the
    // mailbox's identifier, with the credential the layer issued and sealed. Nobody typed or saw the secret.
    let accounts = || async { sqlx::query_scalar::<_, i64>("SELECT count(*) FROM account WHERE organization=$1").bind(organization).fetch_one(&db).await.expect("the accounts") };
    let credentials = || async { sqlx::query_scalar::<_, i64>("SELECT count(*) FROM hosted_credential WHERE organization=$1").bind(organization).fetch_one(&db).await.expect("the credentials") };
    let stranger = Admitted::synthetic("org-client-other", Uuid::new_v4());
    assert_eq!(hosting.account_connect(&who, mailbox.0, &destinations(false, None)).await, Err(NotConnected::NotApproved), "connected with nothing approved");
    assert_eq!(hosting.account_connect(&who, mailbox.0, &destinations(true, None)).await, Err(NotConnected::NotApproved), "connected with only servers of the member's choice approved");
    assert_eq!(hosting.account_connect(&stranger, mailbox.0, &destinations(false, Some((true, Some(&authority))))).await, Err(NotConnected::Refused(Refused::Because(Refusal::NotFound))),
        "another organization's administrator");
    assert_eq!((accounts().await, credentials().await), (0, 0), "a refused request left an account or a credential");
    let connected = hosting.account_connect(&who, mailbox.0, &destinations(false, Some((true, Some(&authority))))).await.expect("Mail's client is connected to the mailbox");
    assert_eq!((connected.account, connected.member, connected.change.state), (mailbox.0, owner, RevisionState::Active), "{connected:?}");
    assert_eq!(hosting.account_connect(&who, mailbox.0, &destinations(false, Some((true, Some(&authority))))).await, Err(NotConnected::Refused(Refused::Because(Refusal::Conflict))),
        "a mailbox with a credential in use was connected again");
    let sealed: Vec<u8> = sqlx::query_scalar("SELECT sealed_credential FROM account WHERE organization=$1 AND actor=$2 AND id=$3").bind(organization).bind(owner).bind(mailbox.0)
        .fetch_one(&db).await.expect("the member's account");
    let secret = sealer.open(&sealed, organization, owner, mailbox.0).expect("the account's sealed credential opens");
    // The rules hold for the engine's own addresses as for any provider's. Each line: what the operator approved, what
    // the store's client and the submission client got, and what they must get.
    let approved = destinations(false, Some((true, Some(&authority))));
    let wrong = Credential::from("synthetic-wrong-guess");
    let elsewhere = Endpoint { port: render::ports::INBOUND, ..transport.clone() };
    let mut rules = Vec::new();
    for (what, policy, provider, to_store, to_transport, credential, expected) in [
        ("nothing is approved", destinations(false, None), CLIENT_PROVIDER, &store, &transport, &secret, Some(Failure::Policy)),
        ("only public servers of the member's choice are approved", destinations(true, None), "custom", &store, &transport, &secret, Some(Failure::Policy)),
        ("the provider is approved without leave for a private address", destinations(false, Some((false, Some(&authority)))), CLIENT_PROVIDER, &store, &transport, &secret, Some(Failure::Policy)),
        ("the provider is approved without the authority of its certificate", destinations(false, Some((true, None))), CLIENT_PROVIDER, &store, &transport, &secret, Some(Failure::Tls)),
        ("another port of an approved host", destinations(false, Some((true, Some(&authority)))), CLIENT_PROVIDER, &elsewhere, &elsewhere, &secret, Some(Failure::Policy)),
        ("the provider is approved and the secret is not the member's", destinations(false, Some((true, Some(&authority)))), CLIENT_PROVIDER, &store, &transport, &wrong, Some(Failure::Authentication)),
        ("the provider is approved", destinations(false, Some((true, Some(&authority)))), CLIENT_PROVIDER, &store, &transport, &secret, None),
    ] {
        let got = (reads_at(&policy, provider, to_store, ADDRESS, credential).await, submits_at(&policy, provider, to_transport, ADDRESS, credential).await);
        assert_eq!(got, (expected, expected), "{what}: the store's client and the submission client");
        rules.push(json!({"approved": what, "client": expected.map_or("signed in", Failure::code)}));
    }

    // Mail as it runs, without its listener: the operator's destinations, the sealing key, the workers. Authorization
    // is named and never asked: no route is called, and to the workers everyone may use Mail.
    let readiness = ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).expect("a key of the run");
    let app = Arc::new(crate::App {
        db: db.clone(),
        authorization: fuzzypeanut_sdk::Client::new("https://authorization.invalid/", authority.as_bytes()).expect("a client that is never used"),
        principal: "fp.workload.mail-live-case".into(),
        readiness: Arc::new(ring::signature::Ed25519KeyPair::from_pkcs8(readiness.as_ref()).expect("the key")),
        access: crate::background::Platform::AllowsEveryone,
        paused: Default::default(),
        returning: Default::default(),
        policy: approved,
        sealer: Sealer::new(&[7; 32]).expect("a key"),
        sync_slots: Arc::new(tokio::sync::Semaphore::new(4)),
        wake: tokio::sync::Notify::new(),
        sending: crate::send::Limits::from_env(),
        engine: Some(engine.clone() as Arc<dyn crate::engine::Engine>),
    });
    // The account the path made: the member's own, at the operator's provider and nowhere else.
    let actor = crate::Actor { organization: organization.to_owned(), id: owner, groups: Vec::new() };
    let account = crate::accounts::owned(&app, &actor, mailbox.0).await.expect("the member's account");
    let preset = app.policy.provider(CLIENT_PROVIDER).expect("the approved provider").clone();
    assert!((account.email.as_str(), account.provider.as_str(), account.username.as_str(), account.sent_copy.as_str()) == (ADDRESS, CLIENT_PROVIDER, access.username.as_str(), "append")
        && account.imap() == preset.imap && account.smtp() == preset.smtp && account.status == "connected", "the account of the hosted mailbox is not the operator's provider for the member's address");
    assert!(crate::hosting::client::hosted(&db, organization, owner, account.id).await.expect("the mailbox of the account"));
    crate::sync::spawn(app.clone());
    crate::send::spawn(app.clone());

    // 1. Synchronization: the folders of the empty mailbox, then what the peer delivered.
    assert_eq!(synchronized(&app, account.id).await, ("connected".to_owned(), None), "the first synchronization");
    let roles: Vec<String> = sqlx::query_scalar("SELECT role FROM folder WHERE account_id=$1 AND role IS NOT NULL ORDER BY role").bind(account.id).fetch_all(&db).await.expect("the folders");
    assert_eq!(roles, ["drafts", "inbox", "junk", "sent", "trash"], "the standard folders of a hosted mailbox, as Mail's client lists them");
    let subjects: Vec<String> = ["read", "move", "delete"].iter().map(|what| format!("E-11 {what} {tag}")).collect();
    for subject in &subjects {
        let receipt = engine.receive(&Inbound { sender: Some("peer@peer.test".into()), recipients: vec![ADDRESS.into()], message: message("peer@peer.test", subject) }).await.expect("the transport is reached");
        assert_eq!(receipt.recipients[0].outcome, Accepted::Accepted, "{receipt:?}");
    }
    let mut delivered = Vec::new();
    for subject in &subjects { delivered.push(arrived(&app, account.id, subject).await) }
    assert!(delivered.iter().all(|found| !found.4 && !found.5), "new mail is seen or flagged in Mail's cache: {delivered:?}");
    let filed_in: Vec<&str> = delivered.iter().map(|found| found.1.as_str()).collect();

    // 2. Read, with the flags. The body comes through `messages::raw`, from the cache or from the store.
    let read = delivered[0].clone();
    let (located, raw) = crate::messages::raw(&app, &actor, read.0).await.expect("the message is read");
    let text = String::from_utf8_lossy(&raw).into_owned();
    assert!(located.uid == read.3 && text.contains(&format!("Subject: {}", subjects[0])) && text.contains("A synthetic message.") && text.contains(mailer::TOKEN), "what Mail read is not the message");
    let mut connection = opened(&app, &account, &read.1).await;
    let (by_move, exactly, condstore) = (connection.move_supported, connection.moves_exactly(), connection.condstore);
    for change in ["+FLAGS.SILENT (\\Seen)", "+FLAGS.SILENT (\\Flagged)"] { crate::imap::store(&mut connection, &[read.3 as u32], change).await.expect("the flag is stored") }
    crate::imap::logout(connection).await;
    let flagged = arrived(&app, account.id, &subjects[0]).await;
    assert_eq!((flagged.0, flagged.4, flagged.5), (read.0, true, true), "the store's flags after a synchronization: {flagged:?}");
    let mut connection = opened(&app, &account, &read.1).await;
    crate::imap::store(&mut connection, &[read.3 as u32], "-FLAGS.SILENT (\\Flagged)").await.expect("the flag is taken off");
    crate::imap::logout(connection).await;
    let unflagged = arrived(&app, account.id, &subjects[0]).await;
    assert_eq!((unflagged.0, unflagged.4, unflagged.5), (read.0, true, false), "the store's flags after the flag was taken off: {unflagged:?}");
    assert!(cached(&db, account.id, &subjects[1]).await.iter().chain(&cached(&db, account.id, &subjects[2]).await).all(|other| !other.4 && !other.5), "a flag reached another message");

    // 3. Move to another folder, which Mail creates on the store the first time it is needed.
    let archive = crate::folders::ensure_role(&app, &account, "archive").await.expect("the archive folder is created");
    let moving = delivered[1].clone();
    assert_ne!(moving.1, archive);
    let mut connection = opened(&app, &account, &moving.1).await;
    crate::imap::move_to(&mut connection, &[moving.3 as u32], &archive, crate::imap::Removal::Mailbox, || async { Ok::<(), Failure>(()) }).await.expect("the message is moved");
    crate::imap::logout(connection).await;
    let moved = arrived(&app, account.id, &subjects[1]).await;
    assert_eq!((moved.1.as_str(), moved.2.as_deref(), moved.4), (archive.as_str(), Some("archive"), false), "where the moved message is in Mail's cache: {moved:?}");

    // 4. Delete: these messages and no others.
    let deleting = delivered[2].clone();
    let mut connection = opened(&app, &account, &deleting.1).await;
    crate::imap::expunge(&mut connection, &[deleting.3 as u32]).await.expect("the message is deleted");
    crate::imap::logout(connection).await;
    assert_eq!(synchronized(&app, account.id).await, ("connected".to_owned(), None));
    assert!(cached(&db, account.id, &subjects[2]).await.is_empty(), "the deleted message is still in Mail's cache");
    let left: Vec<String> = cache(&db, account.id).await.into_iter().map(|row| row.6).collect();
    assert!(left.len() == 2 && left.contains(&subjects[0]) && left.contains(&subjects[1]), "after one message was deleted Mail's cache holds {left:?}");

    // Spam (E-12). It is accepted and filed in Junk, and Mail's cache holds it with that role and no other. A browser
    // notifies only about what `/messages` lists for the role `inbox` (web/Mail.svelte; tests/ui/browser.mjs shows it
    // with a message a server filed in Junk), so this message causes no notification.
    let spam = format!("E-12 spam {tag}");
    let mut content = message("peer@peer.test", &spam);
    content.extend_from_slice(format!("{}\r\n", crate::engine::double::SPAM_PATTERN).as_bytes());
    let receipt = engine.receive(&Inbound { sender: Some("peer@peer.test".into()), recipients: vec![ADDRESS.into()], message: content }).await.expect("the transport is reached");
    assert_eq!(receipt.recipients[0].outcome, Accepted::Accepted, "{receipt:?}");
    let filed_as_spam = arrived(&app, account.id, &spam).await;
    assert_eq!((filed_as_spam.2.as_deref(), filed_as_spam.4), (Some("junk"), false), "where Mail's cache holds a spam message: {filed_as_spam:?}");

    // 5. A message through the submission listener: relayed once, signed for the hosted domain when the peer has it,
    // and its copy in Sent once, appended by Mail (the transport keeps none) and found again by its Message-ID.
    let first = format!("E-11 sent {tag}");
    let sent = queued(&app, &account, &first).await;
    let attempts = relayed_with_its_copy(&db, sent, Duration::from_secs(120)).await;
    assert_eq!(attempts, 1, "the submission took {attempts} attempts with the engine running");
    let kept = submission(&db, sent).await;
    assert_eq!((kept.4, kept.5), (false, false), "Mail still holds content of a message whose copy is in Sent (the message, its copy)");
    the_peer_has_it_signed_once(&first, ADDRESS, DOMAIN).await;
    let copy = arrived(&app, account.id, &first).await;
    assert_eq!((copy.2.as_deref(), copy.4), (Some("sent"), true), "the Sent copy in Mail's cache: {copy:?}");

    // 6. Mail stops renewing, as while a switch is under way, and nothing puts a revision in force: every program
    // stops when its lease is over. Nothing of the engine answers Mail's client for as long as that lasts.
    // What the cache holds is compared by content too: every body Mail has cached (the whole message, attachments
    // included, and the text taken from it), by its digest. First every body the worker still owes is fetched, so
    // that nothing is left for it to add later.
    let settling = Instant::now();
    while contents(&db, account.id).await.iter().any(|(_, state, _, _)| state == "pending") {
        assert!(settling.elapsed() < Duration::from_secs(120), "Mail's worker did not fetch the bodies it owed: {:?}", contents(&db, account.id).await);
        synchronized(&app, account.id).await;
    }
    let before = cache(&db, account.id).await;
    // Read, moved, the spam message and the copy in Sent.
    assert_eq!(before.len(), 4, "{before:?}");
    let held_before = contents(&db, account.id).await;
    let bodies = held_before.iter().filter(|(_, _, _, whole)| whole.is_some()).count();
    assert!(held_before.len() == 4 && bodies >= 1, "Mail cached no body of the mailbox's messages, so the comparison would show nothing: {held_before:?}");
    keeping.abort();
    let renewed = engine.binding.lease.suspend().expect("a revision was renewed");
    let stopping = Instant::now();
    while programs(&engine.binding).await != [Some(false); 3] {
        assert!(stopping.elapsed() < Duration::from_secs(30), "the programs still run {} s after Mail stopped renewing: {:?}", stopping.elapsed().as_secs(), programs(&engine.binding).await);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (stopped_after, down) = (stopping.elapsed(), Instant::now());
    // The synchronization fails as a server that is not there, not as refused credentials (which would ask the member
    // for a new secret and pause the account), and takes nothing out of the cache.
    let (status, code) = synchronized(&app, account.id).await;
    assert!(status == "error" && code.as_deref().is_some_and(|code| code != Failure::Authentication.code() && code != Failure::Policy.code()), "the account after a synchronization without the store: {status} {code:?}");
    assert_eq!(cache(&db, account.id).await, before, "a synchronization without the store changed Mail's cache");
    assert_eq!(contents(&db, account.id).await, held_before, "a synchronization without the store changed a body Mail had cached");
    // The worker put the account back by its own rule for a failure: two minutes from now, and nothing asked for.
    let (waits, asked): (f64, bool) = sqlx::query_as("SELECT extract(epoch FROM next_sync_at - clock_timestamp())::float8, sync_requested FROM account WHERE id=$1")
        .bind(account.id).fetch_one(&db).await.expect("the account");
    assert!(!asked && waits > 100.0 && waits <= 120.0, "after the failure the account is due in {waits:.1} s (asked for: {asked}), not in the two minutes of the worker's rule");
    // A member's change has nowhere to go and changes nothing; what was read before is still read, from the cache.
    let unreachable = crate::accounts::connect_imap(&app, &account).await.err().expect("Mail's client signed in to a store that does not run");
    assert!(!matches!(unreachable, Failure::Authentication | Failure::Policy), "{unreachable:?}");
    let (_, again) = crate::messages::raw(&app, &actor, read.0).await.expect("a message Mail had read is read while the store is stopped");
    assert_eq!(again, raw);
    // A message sent now waits: not relayed, not failed, not of unknown outcome, and no copy is claimed.
    let second = format!("E-11 sent while stopped {tag}");
    let waiting = queued(&app, &account, &second).await;
    let tried = Instant::now();
    let held_back = loop {
        let (status, copy, code, attempts, message_held, copy_held) = submission(&db, waiting).await;
        // Both halves are kept while it waits: the message to relay, and the copy for Sent.
        assert!(matches!(status.as_str(), "queued" | "sending") && copy == "pending" && message_held && copy_held,
            "a submission without the transport is {status} ({code:?}), its copy {copy}; Mail holds the message: {message_held}, the copy for Sent: {copy_held}");
        if status == "queued" && attempts >= 1 { break code }
        assert!(tried.elapsed() < Duration::from_secs(60), "the delivery worker did not try the submission");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert!(held_back.as_deref().is_some_and(|code| code != Failure::Authentication.code()), "why the submission waits: {held_back:?}");
    assert!(kept_by_the_peer(&second).is_empty(), "the peer has a message that was sent while the transport did not run");
    let status: String = sqlx::query_scalar("SELECT status FROM account WHERE id=$1").bind(account.id).fetch_one(&db).await.expect("the account");
    assert_eq!(status, "error", "the account while the engine is stopped");
    // For at least the 5 seconds of the bound, with every program still stopped at their end.
    tokio::time::sleep(Duration::from_secs(5).saturating_sub(down.elapsed())).await;
    assert_eq!(programs(&engine.binding).await, [Some(false); 3], "a program ran again although Mail renews nothing");
    assert_eq!(cache(&db, account.id).await, before, "Mail's cache changed while the engine was stopped");
    assert_eq!(contents(&db, account.id).await, held_before, "a body Mail had cached changed while the engine was stopped");
    let down_for = down.elapsed();

    // 7. Mail renews its revision again, and the client goes on by itself: the same messages under the same
    // identifiers, mail that arrives afterwards, and the message that waited, once. The stop above took the renewed
    // revision away by hand, where the adapter does it only inside a switch that it then finishes as a pending
    // revision; with nothing pending the adapter has nothing to finish (`ready`), so the case gives back exactly
    // what it took, as a switch does that changed nothing (`Binding::switch`). The renewals start the programs.
    let keeping = tokio::spawn(EngineA::keeping(Arc::downgrade(&engine)));
    let returning = Instant::now();
    engine.binding.grant(renewed.0, &renewed.1);
    prepared(&engine).await;
    while programs(&engine.binding).await != [Some(true); 3] {
        assert!(returning.elapsed() < Duration::from_secs(120), "the programs do not run again: {:?}", programs(&engine.binding).await);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let back_after = returning.elapsed();
    // By itself: nothing asks for a synchronization here (no flag, no wake). The worker takes the account when the
    // time it set after the failure has come, not before, and within 30 seconds of it (it looks every 5 seconds).
    // Should a pass at its time fail once more, the worker sets the next time and that one is held to the same.
    let (mut tries, mut due, unforced) = (0, f64::MIN, Instant::now());
    let resumed_late = loop {
        let (asked, status, code, next, last): (bool, String, Option<String>, f64, Option<f64>) = sqlx::query_as("SELECT sync_requested, status, status_code,
            extract(epoch FROM next_sync_at)::float8, extract(epoch FROM last_sync_at)::float8 FROM account WHERE id=$1").bind(account.id).fetch_one(&db).await.expect("the account");
        // Until the worker takes the account nothing may have asked for it. (Afterwards the flag is the worker's own:
        // a pass that has more to do asks for the next.)
        assert!(!asked || status != "error", "a synchronization was asked for, so this would not show that the worker goes on by itself");
        if status == "connected" {
            let late = last.expect("a synchronization that succeeded has its time") - due;
            assert!(tries >= 1 && (0.0..=30.0).contains(&late), "the worker synchronized {late:.1} s after the time it had set for the account (not before it, and at most 30 s after)");
            break late
        }
        if next != due { tries += 1; due = next }
        // "syncing" is the worker at work on the account: it took it at its time, and the pass has not ended.
        assert!(matches!(status.as_str(), "error" | "syncing") && unforced.elapsed() < Duration::from_secs(420), "the account does not synchronize again by itself: {status} {code:?}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_eq!(cache(&db, account.id).await, before, "what Mail's cache holds after the engine came back is not what it held before");
    assert_eq!(contents(&db, account.id).await, held_before, "a body Mail had cached is not what it was before the engine stopped");
    let later = format!("E-11 after {tag}");
    let receipt = engine.receive(&Inbound { sender: Some("peer@peer.test".into()), recipients: vec![ADDRESS.into()], message: message("peer@peer.test", &later) }).await.expect("the transport is reached");
    assert_eq!(receipt.recipients[0].outcome, Accepted::Accepted, "{receipt:?}");
    arrived(&app, account.id, &later).await;
    // The worker tries the message that waited again at the time it set itself (two minutes after the first failure).
    let attempts = relayed_with_its_copy(&db, waiting, Duration::from_secs(360)).await;
    let kept = submission(&db, waiting).await;
    assert_eq!((kept.4, kept.5), (false, false), "Mail still holds content of the message that waited, after it was relayed and its copy is in Sent (the message, its copy)");
    the_peer_has_it_signed_once(&second, ADDRESS, DOMAIN).await;
    let copy = arrived(&app, account.id, &second).await;
    assert_eq!((copy.2.as_deref(), copy.4), (Some("sent"), true), "the Sent copy of the message that waited: {copy:?}");
    // At the end: each message once at the peer and once in Sent, and everything from before still there.
    assert_eq!(synchronized(&app, account.id).await, ("connected".to_owned(), None));
    for subject in [&first, &second] {
        assert_eq!((kept_by_the_peer(subject).len(), cached(&db, account.id, subject).await.len()), (1, 1), "{subject}: at the peer, and in Sent");
    }
    let end = cache(&db, account.id).await;
    assert!(before.iter().all(|row| end.contains(row)) && end.len() == before.len() + 2, "Mail's cache at the end: {end:?}");
    let held_at_the_end = contents(&db, account.id).await;
    assert!(held_before.iter().all(|row| held_at_the_end.contains(row)), "a body Mail had cached before the engine stopped is not the same at the end");
    let unknown: i64 = sqlx::query_scalar("SELECT count(*) FROM submission WHERE account_id=$1 AND status <> 'relayed'").bind(account.id).fetch_one(&db).await.expect("the submissions");
    assert_eq!(unknown, 0, "a submission is not relayed at the end");

    // 8. The administrator disables the mailbox. The account stops with the reason, by Mail's own tables and in the
    // commit of the change: no worker takes it, no connection of Mail's client is opened for it, a synchronization
    // that is asked for does not run, and a message sent now waits. Restored, the account goes on by itself.
    let state = || async { sqlx::query_as::<_, (String, Option<String>, bool)>("SELECT status, status_code, sync_claim IS NOT NULL FROM account WHERE id=$1").bind(account.id).fetch_one(&db).await.expect("the account") };
    let disabling = Instant::now();
    let disabled = hosting.mailbox_disable(&who, mailbox.0).await.expect("the mailbox is disabled");
    let disabled_after = disabling.elapsed();
    assert_eq!(state().await, ("disabled".to_owned(), Some(MAILBOX_DISABLED.to_owned()), false), "the account of a disabled mailbox");
    let halted = crate::accounts::owned(&app, &actor, account.id).await.expect("the member still sees the account");
    assert!(matches!(crate::accounts::connect_imap(&app, &halted).await, Err(Failure::Disabled)) && matches!(crate::accounts::connect_smtp(&app, &halted).await, Err(Failure::Disabled)),
        "Mail's client opened a connection for the account of a disabled mailbox");
    let third = format!("E-11 sent while disabled {tag}");
    let held = queued(&app, &account, &third).await;
    sqlx::query("UPDATE account SET sync_requested=true WHERE id=$1").bind(account.id).execute(&db).await.expect("the request for a synchronization");
    app.wake.notify_waiters();
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(state().await, ("disabled".to_owned(), Some(MAILBOX_DISABLED.to_owned()), false), "a worker took the account of a disabled mailbox");
    let (status, _, _, tried_disabled, _, _) = submission(&db, held).await;
    assert!(status == "queued" && tried_disabled == 0 && kept_by_the_peer(&third).is_empty(), "a message was sent for a disabled mailbox: {status} after {tried_disabled} attempts");
    assert_eq!(cache(&db, account.id).await, end, "Mail's cache changed while the mailbox was disabled");
    hosting.mailbox_restore(&who, mailbox.0).await.expect("the mailbox is restored");
    let restoring = Instant::now();
    loop {
        let (status, code) = synchronized(&app, account.id).await;
        if status == "connected" { break }
        assert!(status == "error" && restoring.elapsed() < Duration::from_secs(180), "the account of the restored mailbox does not synchronize again: {status} {code:?}");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    relayed_with_its_copy(&db, held, Duration::from_secs(360)).await;
    the_peer_has_it_signed_once(&third, ADDRESS, DOMAIN).await;
    keeping.abort();
    let ms = |time: Duration| time.as_millis() as u64;
    result("client", &json!({"provider": {"imap": store, "smtp": transport, "allowPrivate": true, "authority": "the engine authority of the run"}, "rules": rules,
        "folders": roles, "deliveredTo": filed_in, "server": {"move": by_move, "exactRemoval": exactly, "condstore": condstore}, "archive": archive,
        "sent": {"attempts": 1, "copy": "appended by Mail, then found by its Message-ID", "signedFor": DOMAIN},
        "stopped": {"revisionRenewedBefore": renewed.0, "programsStoppedAfterMs": ms(stopped_after), "stoppedForAtLeastMs": ms(down_for), "account": {"status": "error", "code": code},
            "client": unreachable.code(), "cacheUnchanged": true, "cachedBodiesCompared": bodies,
            "nextSynchronizationSetInS": waits.round() as i64, "submission": {"status": "queued", "code": held_back, "messageKept": true, "copyKept": true}},
        "back": {"programsRunAfterMs": ms(back_after), "synchronizationsUntilConnected": tries, "synchronizationAskedFor": false, "resumedMsAfterItsTime": (resumed_late * 1000.0) as i64, "cacheAsBefore": true, "contentKeptAfterTheRetry": false, "waitingSubmissionAttempts": attempts, "relayedOnce": true},
        "account": {"path": "Hosting::account_connect", "refusedFirst": ["nothing approved", "only a member's own choice approved", "another organization's administrator"], "connectedTwice": "conflict"},
        "disabled": {"state": disabled.state, "answeredAfterMs": ms(disabled_after), "account": {"status": "disabled", "code": MAILBOX_DISABLED}, "client": Failure::Disabled.code(),
            "submission": "queued, not tried", "restored": {"synchronizes": true, "waitingSubmissionRelayedOnce": true}}}));
}

/// One organization's hosting as Mail made it for the isolation case: a verified domain, a mailbox of a member, and the
/// credential Mail issued for it.
struct Side { organization: &'static str, domain: &'static str, address: &'static str, account: Uuid, mailbox: MailboxId, credential: CredentialId, sealed: Vec<u8>, secret: Credential }
async fn side<'a>(hosting: &Hosting<'a>, db: &PgPool, sealer: &Sealer, who: &'a Admitted, organization: &'static str, domain: &'static str, address: &'static str) -> Side {
    let account = member(db, organization).await;
    let (_, added) = hosting.domain_add(who, domain).await.expect("the domain is added");
    let verified = hosting.domain_verify(who, &DnsProof::synthetic(domain)).await.expect("the domain is verified");
    let (mailbox, created) = hosting.mailbox_create(who, address, account).await.expect("the mailbox is created");
    let issued = hosting.credential_issue(who, mailbox.0).await.expect("the credential is issued");
    for (what, change) in [("domain.add", added), ("domain.verify", verified), ("mailbox.create", created), ("credential.issue", issued.change)] {
        assert_eq!(change.state, RevisionState::Active, "{organization}: {what} was recorded as {change:?}");
    }
    let secret = sealer.open(&issued.sealed, organization, account, mailbox.0).expect("the sealed credential opens");
    Side { organization, domain, address, account, mailbox, credential: issued.credential, sealed: issued.sealed, secret }
}
/// Fails unless the answer is the refusal named. An accepted call is shown as such, never with what it returned.
macro_rules! refused_as {
    ($what:expr, $got:expr, $refusal:pat) => {{
        let got = $got;
        assert!(matches!(got, Err($refusal)), "{}: expected {}, got {:?}", $what, stringify!($refusal), got.map(|_| "accepted"));
    }};
}

/// E-15, through Mail and through the running programs: two organizations on the one engine, made by Mail's own
/// hosting layer and adapter with a real PostgreSQL. The second organization's administrator tries every operation
/// of the hosting layer on the first's domain, mailbox, credential and delivery, and then every operation of the
/// engine interface with its own proof of Authorization, as if Mail's tables had not stopped it. Each is refused,
/// and afterwards the revision each program runs, Mail's revisions of both organizations and the first's domain and
/// mailbox are what they were. The store takes neither organization's credential for the other's mailbox. One SMTP
/// session with a recipient in each is filed for each by that recipient's lists only. And what the first
/// organization takes away from itself (a mailbox disabled) takes nothing from the second.
#[tokio::test]
#[ignore = "needs the Engine A harness (tests/engine-a.sh)"]
async fn two_organizations_on_engine_a_can_not_reach_each_other_through_mail_or_the_programs() {
    let db = database().await;
    let engine = Arc::new(EngineA::new(binding(), generous(), None, 1000).introduced_as(PEER));
    engine.attach(&db);
    let sealer = Sealer::new(&[7; 32]).expect("a key");
    let hosting = Hosting::new(&db, Some(&*engine), &sealer);
    let (first_who, second_who) = (Admitted::synthetic("org-iso-first", Uuid::new_v4()), Admitted::synthetic("org-iso-second", Uuid::new_v4()));
    let first = side(&hosting, &db, &sealer, &first_who, "org-iso-first", "first-iso.test", "olivia@first-iso.test").await;
    let second = side(&hosting, &db, &sealer, &second_who, "org-iso-second", "second-iso.test", "noah@second-iso.test").await;
    let list = |entries: &[&str]| entries.iter().map(|entry| (*entry).to_owned()).collect::<Vec<String>>();
    // Each has a list of its own: the first organization blocks one sender of the peer, a member of the second another.
    for (what, change) in [("the first organization's list", hosting.blocked_organization_set(&first_who, &list(&["pest@peer.test"])).await),
        ("the list of the second's member", hosting.blocked_personal_set(&second_who, second.mailbox.0, &list(&["seller@peer.test"])).await)] {
        assert_eq!(change.unwrap_or_else(|refused| panic!("{what}: {refused:?}")).state, RevisionState::Active, "{what}");
    }

    // The running store: a credential opens its own mailbox and no other.
    for (own, other) in [(&first, &second), (&second, &first)] {
        assert!(signed_in(&engine, own.address, &own.secret).await.is_some(), "{} can not sign in to its own mailbox", own.address);
        assert!(signed_in(&engine, other.address, &own.secret).await.is_none(), "the store took the credential of {} for the mailbox of {}", own.address, other.address);
    }
    // One SMTP session with a recipient in each organization, twice: each copy is filed by its recipient's lists only.
    let both = vec![first.address.to_owned(), second.address.to_owned()];
    let mut filings = Vec::new();
    let mut deliveries = Vec::new();
    for (sender, expected) in [("pest@peer.test", [Folder::Junk, Folder::Inbox]), ("seller@peer.test", [Folder::Inbox, Folder::Junk])] {
        let receipt = engine.receive(&Inbound { sender: Some(sender.into()), recipients: both.clone(), message: message(sender, &format!("For both from {sender}")) }).await.expect("the transport is reached");
        assert!(receipt.recipients.iter().all(|recipient| recipient.outcome == Accepted::Accepted && recipient.deliveries.len() == 1), "{receipt:?}");
        for (index, own) in [&first, &second].into_iter().enumerate() {
            let folder = filed(&engine, own.address, &own.secret, receipt.recipients[index].deliveries[0], Duration::from_secs(60)).await.unwrap_or_else(|| panic!("the copy of {} from {sender} is in neither folder", own.address));
            assert_eq!(folder, expected[index], "the copy of {} from {sender} was not filed by that recipient's lists alone", own.address);
            filings.push(json!({"sender": sender, "recipient": own.address, "folder": folder}));
        }
        hosting.delivery_record(first.mailbox, receipt.recipients[0].deliveries[0], None).await.expect("the first's delivery is recorded");
        hosting.delivery_record(second.mailbox, receipt.recipients[1].deliveries[0], None).await.expect("the second's delivery is recorded");
        deliveries.push((receipt.recipients[0].deliveries[0], receipt.recipients[1].deliveries[0]));
    }

    // What must not change, however the second organization asks.
    struct Seen { parts: Vec<(u64, String)>, first: (Option<u64>, Option<u64>, Option<u64>), second: (Option<u64>, Option<u64>, Option<u64>), domains: Vec<(String, bool, bool)>, mailboxes: Vec<(Uuid, String, bool)>, lists: (Vec<String>, Vec<String>) }
    async fn seen(engine: &EngineA, hosting: &Hosting<'_>, first_who: &Admitted, second_who: &Admitted, first: &Side) -> Seen {
        let status = engine.status(Reach::Organization(&checked(first.organization))).await.expect("status");
        let numbers = |revisions: crate::hosting::Revisions| (revisions.target.map(|r| r.revision), revisions.pending.map(|r| r.revision), revisions.active.map(|r| r.revision));
        Seen { parts: status.parts.iter().map(|part| (part.revision, part.hash.clone())).collect(),
            first: numbers(hosting.revisions(first_who).await.expect("the first's revisions")), second: numbers(hosting.revisions(second_who).await.expect("the second's revisions")),
            domains: hosting.domains(first_who).await.expect("the first's domains").into_iter().map(|domain| (domain.name, domain.verified, domain.disabled)).collect(),
            mailboxes: hosting.mailboxes(first_who).await.expect("the first's mailboxes").into_iter().map(|mailbox| (mailbox.id.0, mailbox.address, mailbox.disabled)).collect(),
            lists: (hosting.blocked_organization(first_who).await.expect("the first's list"), hosting.blocked_personal(first_who, first.mailbox.0).await.expect("the first member's list")) }
    }
    let before = seen(&engine, &hosting, &first_who, &second_who, &first).await;
    assert_eq!((before.domains.len(), before.mailboxes.len(), before.first.1, before.second.1), (1, 1, None, None), "the two organizations are not at rest before the attempts");

    // Through Mail: the second organization's administrator sees its own and nothing else.
    let names = |domains: Vec<crate::hosting::HostedDomain>| domains.into_iter().map(|domain| domain.name).collect::<Vec<_>>();
    assert_eq!(names(hosting.domains(&second_who).await.expect("domains")), [second.domain.to_owned()]);
    assert_eq!(hosting.mailboxes(&second_who).await.expect("mailboxes").into_iter().map(|mailbox| mailbox.address).collect::<Vec<_>>(), [second.address.to_owned()]);
    assert_eq!(hosting.blocked_organization(&second_who).await.expect("the list"), Vec::<String>::new(), "the second organization reads the first's list");
    assert!(hosting.credentials(&second_who, first.mailbox.0).await.expect("credentials").is_empty(), "the second organization lists the first's credentials");
    // Through Mail: every operation on what is the first's. 21 attempts.
    use Refused::Because;
    let mut attempts = 0usize;
    macro_rules! through_mail { ($what:expr, $got:expr, $refusal:pat) => {{ attempts += 1; refused_as!(concat!("through Mail, ", $what), $got, Because($refusal)); }}; }
    through_mail!("claiming the first's domain", hosting.domain_add(&second_who, first.domain).await, Refusal::Conflict);
    through_mail!("claiming a name below the first's domain", hosting.domain_add(&second_who, "mail.first-iso.test").await, Refusal::Conflict);
    through_mail!("verifying the first's domain", hosting.domain_verify(&second_who, &DnsProof::synthetic(first.domain)).await, Refusal::NotFound);
    through_mail!("disabling the first's domain", hosting.domain_disable(&second_who, first.domain).await, Refusal::NotFound);
    through_mail!("removing the first's domain", hosting.domain_remove(&second_who, first.domain).await, Refusal::NotFound);
    through_mail!("a mailbox in the first's domain", hosting.mailbox_create(&second_who, "intruder@first-iso.test", second.account).await, Refusal::NotFound);
    through_mail!("a mailbox of its own for a member of the first", hosting.mailbox_create(&second_who, "guest@second-iso.test", first.account).await, Refusal::NotFound);
    through_mail!("disabling the first's mailbox", hosting.mailbox_disable(&second_who, first.mailbox.0).await, Refusal::NotFound);
    through_mail!("restoring the first's mailbox", hosting.mailbox_restore(&second_who, first.mailbox.0).await, Refusal::NotFound);
    through_mail!("removing the first's mailbox", hosting.mailbox_remove(&second_who, first.mailbox.0).await, Refusal::NotFound);
    through_mail!("a credential for the first's mailbox", hosting.credential_issue(&second_who, first.mailbox.0).await, Refusal::NotFound);
    through_mail!("checking the first's credential", hosting.credential_check(&second_who, first.mailbox.0, first.credential.0, &first.sealed).await, Refusal::NotFound);
    through_mail!("the first's credential on its own mailbox", hosting.credential_check(&second_who, second.mailbox.0, first.credential.0, &first.sealed).await, Refusal::NotFound);
    through_mail!("the first's sealed secret with its own credential", hosting.credential_check(&second_who, second.mailbox.0, second.credential.0, &first.sealed).await, Refusal::Invalid);
    through_mail!("revoking the first's credential", hosting.credential_revoke(&second_who, first.mailbox.0, first.credential.0).await, Refusal::NotFound);
    through_mail!("revoking the first's credential as one of its own mailbox", hosting.credential_revoke(&second_who, second.mailbox.0, first.credential.0).await, Refusal::NotFound);
    through_mail!("reading the list of the first's member", hosting.blocked_personal(&second_who, first.mailbox.0).await, Refusal::NotFound);
    through_mail!("setting the list of the first's member", hosting.blocked_personal_set(&second_who, first.mailbox.0, &list(&["olivia@first-iso.test"])).await, Refusal::NotFound);
    through_mail!("reading the key name of the first's domain", hosting.dkim(&second_who, first.domain).await, Refusal::NotFound);
    through_mail!("naming a key for the first's domain", hosting.dkim_set(&second_who, first.domain, Some("example-test-2026")).await, Refusal::NotFound);
    for (own, _) in &deliveries { through_mail!("the diagnosis of the first's delivery", hosting.diagnose(&second_who, own.0).await, Refusal::NotFound); }
    let through_mail = attempts;

    // Through the engine interface itself, with the second organization's own proof: what the adapter answers when
    // Mail's tables are not in the way. 19 attempts.
    let intruder = checked(second.organization);
    let (first_domain, below) = (Domain::parse(first.domain).expect("a domain"), Domain::parse("mail.first-iso.test").expect("a domain"));
    let in_the_firsts = Mailbox { id: MailboxId(Uuid::new_v4()), address: Address::parse("intruder@first-iso.test").expect("an address"), account: second.account };
    let the_firsts_address = Mailbox { id: MailboxId(Uuid::new_v4()), address: Address::parse(first.address).expect("an address"), account: second.account };
    let the_firsts_identifier = Mailbox { id: first.mailbox, address: Address::parse("double@second-iso.test").expect("an address"), account: second.account };
    let guess = Credential::from("synthetic-intruder-credential");
    let entries = [Entry::parse("olivia@first-iso.test").expect("an entry")];
    let key = KeyReference::parse("example-test-2026").expect("a key name");
    attempts = 0;
    macro_rules! through_the_engine { ($what:expr, $got:expr, $refusal:pat) => {{ attempts += 1; refused_as!(concat!("through the engine interface, ", $what), $got, $refusal); }}; }
    through_the_engine!("claiming the first's domain", engine.domain_add(&intruder, &first_domain).await, Refusal::Conflict);
    through_the_engine!("claiming a name below the first's domain", engine.domain_add(&intruder, &below).await, Refusal::Conflict);
    through_the_engine!("verifying the first's domain", engine.domain_verify(&intruder, &first_domain).await, Refusal::NotFound);
    through_the_engine!("disabling the first's domain", engine.domain_disable(&intruder, &first_domain).await, Refusal::NotFound);
    through_the_engine!("removing the first's domain", engine.domain_remove(&intruder, &first_domain).await, Refusal::NotFound);
    through_the_engine!("a mailbox in the first's domain", engine.mailbox_create(&intruder, &in_the_firsts).await, Refusal::NotFound);
    through_the_engine!("a mailbox with the first's address", engine.mailbox_create(&intruder, &the_firsts_address).await, Refusal::NotFound);
    through_the_engine!("a mailbox of its own with the identifier of the first's", engine.mailbox_create(&intruder, &the_firsts_identifier).await, Refusal::Conflict);
    through_the_engine!("disabling the first's mailbox", engine.mailbox_disable(&intruder, first.mailbox).await, Refusal::NotFound);
    through_the_engine!("restoring the first's mailbox", engine.mailbox_restore(&intruder, first.mailbox).await, Refusal::NotFound);
    through_the_engine!("removing the first's mailbox", engine.mailbox_remove(&intruder, first.mailbox).await, Refusal::NotFound);
    through_the_engine!("a credential for the first's mailbox", engine.credential_issue(&intruder, first.mailbox, CredentialId(Uuid::new_v4()), &guess).await, Refusal::NotFound);
    through_the_engine!("checking a credential on the first's mailbox", engine.credential_check(&intruder, first.mailbox, &first.secret).await, Refusal::NotFound);
    through_the_engine!("revoking the first's credential", engine.credential_revoke(&intruder, first.mailbox, first.credential).await, Refusal::NotFound);
    through_the_engine!("where the first's mailbox is served", engine.imap_access(&intruder, first.mailbox).await, Refusal::NotFound);
    through_the_engine!("setting the list of the first's member", engine.blocked_senders_set(Blocked::Personal(&intruder, first.mailbox), &entries).await, Refusal::NotFound);
    through_the_engine!("naming a key for the first's domain", engine.dkim_set(&intruder, &first_domain, Some(&key)).await, Refusal::NotFound);
    for (own, _) in &deliveries { through_the_engine!("the diagnosis of the first's delivery", engine.diagnose(&intruder, *own).await, Refusal::NotFound); }
    let through_the_engine = attempts;

    // Nothing moved: not the revision any program runs, not Mail's revisions of either, not what the first holds.
    let after = seen(&engine, &hosting, &first_who, &second_who, &first).await;
    assert_eq!(after.parts, before.parts, "a refused attempt put another revision in force");
    assert_eq!((after.first, after.second), (before.first, before.second), "a refused attempt made a revision in Mail's tables");
    assert_eq!((&after.domains, &after.mailboxes, &after.lists), (&before.domains, &before.mailboxes, &before.lists), "a refused attempt changed what the first organization holds");
    assert!(signed_in(&engine, first.address, &first.secret).await.is_some(), "the first's member can no longer sign in after the second's attempts");
    assert!(signed_in(&engine, first.address, &guess).await.is_none(), "the store took the credential the second tried to issue for the first's mailbox");
    // What an organization is told of the server: its own view of the status holds no queue size (provisional in
    // 8c). It does hold the engine's revision numbers and hashes, which move when any organization changes
    // something; that is recorded with the result and in the PRD as a question, and is not asserted either way.
    let told = hosting.status(&second_who).await.expect("the second's status");
    assert_eq!(told.queue, 0, "an organization was told how much mail the whole server holds");

    // What the first takes from itself takes nothing from the second.
    let disabled = hosting.mailbox_disable(&first_who, first.mailbox.0).await.expect("the first disables its mailbox");
    assert!(signed_in(&engine, first.address, &first.secret).await.is_none(), "a disabled mailbox still takes its sign-in ({disabled:?})");
    assert!(signed_in(&engine, second.address, &second.secret).await.is_some(), "the second's member can not sign in after the first disabled a mailbox");
    // One message for both: the first's disabled mailbox takes nothing, and that costs the second nothing.
    let receipt = engine.receive(&Inbound { sender: Some("peer@peer.test".into()), recipients: vec![first.address.to_owned(), second.address.to_owned()], message: message("peer@peer.test", "For the second alone") }).await.expect("the transport is reached");
    assert_eq!(receipt.recipients.iter().map(|recipient| recipient.outcome).collect::<Vec<_>>(), [Accepted::Deferred, Accepted::Accepted], "mail for a disabled mailbox of the first and one of the second: {receipt:?}");
    let folder = filed(&engine, second.address, &second.secret, receipt.recipients[1].deliveries[0], Duration::from_secs(60)).await.expect("the second's mail is in its mailbox");
    assert_eq!(folder, Folder::Inbox, "the second's mail was not filed in its inbox after the first disabled a mailbox");
    assert_eq!(hosting.mailboxes(&second_who).await.expect("mailboxes").into_iter().map(|mailbox| (mailbox.address, mailbox.disabled)).collect::<Vec<_>>(), [(second.address.to_owned(), false)]);
    hosting.mailbox_restore(&first_who, first.mailbox.0).await.expect("the first restores its mailbox");

    result("isolation", &json!({"refusedThroughMail": through_mail, "refusedThroughTheEngineInterface": through_the_engine, "filedByTheRecipientsListsOnly": filings,
        "revisionEachProgramRuns": after.parts.iter().map(|(number, _)| *number).collect::<Vec<_>>(),
        "theSecondIsToldOfTheServer": {"queue": told.queue, "activeRevision": told.active_revision, "partHashes": told.parts.len()}}));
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
        let answer = binding.ask(program, &Request::Stage { revision: number, hash: bad.hash(), part: bad.hash_of(program), files, fence: 0 }, Duration::from_secs(120)).await.expect("the agent answers");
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
    let stage = |files: Vec<wire::File>, part: String| Request::Stage { revision: number, hash: good.hash(), part, files, fence: 0 };
    let own: Vec<wire::File> = good.of(Program::Dovecot).map(|(path, bytes)| file(path, bytes)).collect();
    for (request, why) in [
        (stage(own.clone(), good.hash_of(Program::Postfix)), Why::HashMismatch),
        (stage(vec![file("../../srv/vmail/x", b"x")], wire::digest([("../../srv/vmail/x", b"x".as_slice())].into_iter())), Why::Unsafe),
        (stage(vec![file("dovecot.conf", b"-----BEGIN PRIVATE KEY-----\n")], wire::digest([("dovecot.conf", b"-----BEGIN PRIVATE KEY-----\n".as_slice())].into_iter())), Why::Unsafe),
        (Request::Switch { revision: number, hash: good.hash(), fence: 0 }, Why::NotStaged),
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
        // And two that work without a pause until the store ends them: one fetches the whole mailbox again and again,
        // one is in the middle of appending a message.
        let mut appending = signed_in(&engine, address, &secret).await.expect("the credential signs in a third time");
        for _ in 0..4 { appending.append("INBOX", Duration::ZERO).await.expect("a message is appended"); }
        let mut fetching = signed_in(&engine, address, &secret).await.expect("the credential signs in a fourth time");
        assert!(fetching.command("SELECT INBOX").await.expect("a folder").0);
        let worked = Arc::new([std::sync::atomic::AtomicUsize::new(0), std::sync::atomic::AtomicUsize::new(0)]);
        let fetched = worked.clone();
        let fetching = tokio::spawn(async move {
            while let Ok((true, pieces)) = fetching.command("UID FETCH 1:4 (BODY.PEEK[])").await {
                assert_eq!(pieces.iter().filter(|piece| matches!(piece, mailer::Piece::Literal(_))).count(), 4);
                fetched[0].fetch_add(1, Ordering::SeqCst);
            }
            Instant::now()
        });
        let appended = worked.clone();
        let appending = tokio::spawn(async move {
            let acknowledged = appending.appending("INBOX").await;
            let ended = Instant::now();
            appended[1].store(acknowledged, Ordering::SeqCst);
            ended
        });
        let waited = Instant::now();
        while worked[0].load(Ordering::SeqCst) < 2 { assert!(waited.elapsed() < Duration::from_secs(30) && !fetching.is_finished() && !appending.is_finished(), "the working sessions do not work"); tokio::time::sleep(Duration::from_millis(50)).await; }
        let sessions = engine.binding.ask(Program::Dovecot, &Request::Sessions { user: address.into() }, Duration::from_secs(20)).await.expect("the store's agent answers");
        assert_eq!((sessions.sessions, sessions.sign_in), (Some(4), Some(true)), "{sessions:?}");

        let leases = leased(&engine).await;
        assert!(!fetching.is_finished() && !appending.is_finished(), "{case}: a working session was over before the request");
        let start = Instant::now();
        let mut watched = watching(&engine, address, &secret, vec![idle, quiet], start);
        for working in [fetching, appending] {
            watched.sessions.push(tokio::spawn(async move { tokio::time::timeout(Duration::from_secs(30), working).await.ok().map(|ended| ended.expect("a working session").saturating_duration_since(start)) }));
        }
        if case == "revoke" {
            let revoked = hosting.credential_revoke(&who, mailbox.0, issued.credential.0).await.expect("the revocation is recorded");
            assert!(revoked.confirmed, "the engine did not confirm the revocation");
        } else {
            assert_eq!(hosting.mailbox_disable(&who, mailbox.0).await.expect("the mailbox is disabled").state, RevisionState::Active);
        }
        let confirmed = start.elapsed();
        let mut kept = json!({});
        let lease = leases.kept(&engine, case, start, confirmed, &mut kept).await;
        let mut seen = watched.held(case, start, confirmed).await;
        lease.unwrap_or_else(|why| panic!("{why}"));
        for (name, value) in kept.as_object().expect("an object") { seen[name.as_str()] = value.clone(); }
        seen["workingSessions"] = json!({"fetchesOfTheWholeMailbox": worked[0].load(Ordering::SeqCst), "messagesAppendedAndAcknowledged": worked[1].load(Ordering::SeqCst)});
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
    let lease = leases.kept(&engine, "a receive and a submit stalled", asked, confirmed, &mut kept).await;
    assert!(!receiving.is_finished() && !submitting.is_finished(), "the stalled sessions ended before the revocation was measured");
    let mut seen = watched.held("a receive and a submit stalled", asked, confirmed).await;
    lease.unwrap_or_else(|why| panic!("{why}"));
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
struct LiveWitness { engine: Arc<EngineA>, keys: Arc<FixtureKeys>, mailboxes: BTreeMap<MailboxId, (String, String)>, peer: PathBuf, roomy: Mutex<Option<Ledger<Vec<String>>>> }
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
    /// What this bench brings about in Engine A, each as the adapter itself comes to it:
    /// - a revision refused: the adapter spoils what it renders (`CHECKER_REFUSES`, as in the case of 8c-6), and a
    ///   program's own checker, the agent's answer and the adapter's reading of it are the real ones;
    /// - a full ledger: the adapter's ledger is put aside for one of a single operation that is not resolved, and comes
    ///   back afterwards (the fixtures' adapter has no tables to ask what is resolved);
    /// - unreachable: the harness cuts Mail's container off the test network, as the lease's case does, and joins it
    ///   again; the programs, which the lease stopped meanwhile, are waited for until one revision is in force and
    ///   healthy again, so nothing of it reaches the steps or the cases that follow.
    /// Not a withdrawal that is owed: that is not arranged here, and the PRD says why (piece 8c-22).
    fn arrange<'a>(&'a self, condition: Condition, on: bool) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
        Box::pin(async move {
            match condition {
                Condition::RevisionRefused => { self.engine.spoil(on.then_some(CHECKER_REFUSES)); true }
                Condition::LedgerFull => {
                    let mut inner = self.engine.inner.lock().await;
                    let mut roomy = self.roomy.lock().expect("the ledger put aside");
                    if on {
                        let mut full = Ledger::keeping(1);
                        full.seed("org-bench", Intended { id: Uuid::new_v4(), content: [0; 32] }, Vec::new());
                        let own = std::mem::replace(&mut inner.ledger, full);
                        roomy.get_or_insert(own);
                    } else if let Some(own) = roomy.take() { inner.ledger = own }
                    true
                }
                Condition::Unreachable => {
                    asked(if on { "partition-mail" } else { "heal-mail" }).await;
                    if on { return true }
                    let proof = ServerChecked::synthetic(Uuid::new_v4());
                    for _ in 0..360 {
                        if self.engine.status(Reach::Server(&proof)).await.is_ok_and(|status| in_force(&status, status.active_revision)) { return true }
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    }
                    false
                }
                Condition::WithdrawalOwed => false,
            }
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
    let witness = LiveWitness { engine: engine.clone(), keys, mailboxes, peer: PathBuf::from(variable("FP_ENGINE_A_PEER")), roomy: Mutex::new(None) };
    let prepared = prepared(&engine).await;
    let report = contract::run_all(&*engine, &witness).await.expect("the fixtures start");
    result("contract", &json!({"engine": engine.describe(), "firstRevisionInForceAfterMs": prepared, "interface": crate::engine::VERSION, "steps": report.steps, "passed": report.passed, "refusedAsUnsupported": report.refused,
        "notArranged": report.unarranged, "held": report.held, "refusals": report.refusals,
        "failed": report.failed.iter().map(|(name, error)| json!({"scenario": name, "error": error})).collect::<Vec<_>>()}));
    assert_eq!(fixtures["contract"], crate::engine::VERSION);
    assert_eq!(report.passed.len() + report.refused.len() + report.unarranged.len() + report.failed.len(), fixtures["scenarios"].as_array().expect("scenarios").len(), "{report:?}");
    // What this bench can not arrange, and nothing else, is not shown here: it is never counted as passed.
    assert_eq!(report.unarranged, ["While a withdrawal of access is owed, every other change and all mail is deferred, and nothing is lost"]);
    // Engine A can not hold the largest lists: both are refused as too large, and neither is held.
    assert!(report.held.is_empty() && report.refusals.contains("too_large"), "{report:?}");
    assert_eq!(report.refused, ["An alias delivers to mailboxes of its own organization until it is removed", "A storage limit is set and read with the usage"]);
    let expected: Vec<String> = std::env::var("FP_ENGINE_A_CONTRACT_FAILS").unwrap_or_default().split('|').filter(|name| !name.is_empty()).map(str::to_owned).collect();
    assert_eq!(report.failed.iter().map(|(name, _)| name.clone()).collect::<Vec<_>>(), expected, "{:#?}", report.failed);
}

/// What the walk of Mail's answers needs around Engine A: the secret of the credential it issued, to read the mailbox.
struct LiveStand { engine: Arc<EngineA>, keys: Arc<FixtureKeys> }
impl Stand for LiveStand {
    fn issued(&self, mailbox: MailboxId, secret: Credential) { self.keys.secrets.lock().expect("secrets").insert(mailbox, secret.expose().to_owned()); }
    fn filed<'a>(&'a self, address: &'a str, mailbox: MailboxId, delivery: DeliveryId) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
        Box::pin(async move {
            let Some(secret) = self.keys.secrets.lock().expect("secrets").get(&mailbox).cloned() else { return false };
            filed(&self.engine, address, &Credential::from(secret.as_str()), delivery, Duration::from_secs(60)).await.is_some()
        })
    }
}

/// E-2, the second sentence, for Engine A: the walk through every answer of Mail's hosting layer that the service
/// suite makes with the test double (`hosting::shape`), unchanged, with the real engine and a real PostgreSQL. Every
/// answer has the shape `src/hosting/answers.json` declares, the calls are answered and refused as the committed
/// outline says (`src/hosting/walk.json`, the one the double is held to), and nothing but the status's engine names
/// Engine A or one of its programs. What does not hold is written into the result and fails the case.
#[tokio::test]
#[ignore = "needs the Engine A harness (tests/engine-a.sh)"]
async fn mails_answers_have_for_engine_a_the_shape_they_have_for_the_test_double() {
    let db = database().await;
    let sealer = Sealer::new(&[7; 32]).expect("a key");
    let keys = Arc::new(FixtureKeys { secrets: Mutex::new(BTreeMap::new()) });
    let engine = Arc::new(EngineA::new(binding(), generous(), Some(keys.clone()), 1000).introduced_as(PEER));
    engine.attach(&db);
    let organization = "org-shape";
    let (who, server) = (Admitted::synthetic(organization, Uuid::new_v4()), AdmittedServer::synthetic("org-shape-server", Uuid::new_v4()));
    let account = member(&db, organization).await;
    let hosting = Hosting::new(&db, Some(&*engine), &sealer);
    let _ = hosting.reconcile().await;
    let prepared = prepared(&engine).await;
    let stand = LiveStand { engine: engine.clone(), keys };
    // The operator's document approves the engine's own store and submission. The walk opens no connection with it.
    let approved = crate::net::Policy::load(json!({"providers": [{"id": "engine-a-shape", "name": "The hosted mail of this run",
        "imap": {"host": engine.binding.host(Program::Dovecot), "port": render::ports::IMAPS, "security": "tls"},
        "smtp": {"host": engine.binding.host(Program::Postfix), "port": render::ports::SUBMISSION, "security": "starttls"}}]}).to_string().as_bytes()).expect("a document of approved destinations");
    // The walk names the run's one signing key: no domain of an earlier case holds it any more.
    key_given_back(&db, &hosting, &server, "example-test-2026").await;
    let walked = shape::walk(&hosting, &*engine, &stand, &sealer, &who, &server, account, "shape.test", &approved).await;
    let status = walked.answers.iter().find(|(call, _)| call == "status.read").map(|(_, status)| status.clone()).unwrap_or_default();
    let rest = walked.without_the_engine().to_lowercase();
    let named: Vec<&str> = [NAME, "engine", "postfix", "dovecot", "rspamd"].into_iter().filter(|word| rest.contains(word)).collect();
    result("shape", &json!({"engine": engine.describe(), "firstRevisionInForceAfterMs": prepared, "answers": walked.answers.len(), "outline": walked.outline(), "sameOutlineAsTheDouble": walked.outline() == shape::outline(),
        "wrong": walked.wrong, "namesTheEngineOutsideTheStatus": named, "status": status}));
    assert!(walked.wrong.is_empty(), "{:#?}", walked.wrong);
    assert_eq!(walked.outline(), shape::outline());
    assert_eq!(status["engine"], json!({"name": NAME, "version": super::VERSION}));
    assert!(named.is_empty(), "an answer other than the status's engine names {named:?}");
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
/// file and waits until the file is gone and the agent answers. (An agent stopped between the
/// link and the reload is the agent's own unit test: no moment between two requests reaches it. One stopped while it
/// stages is the case after this one.)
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
            if point != "staged" { assert!(binding.ask(Program::Dovecot, &Request::Switch { revision: number, hash: hash.clone(), fence: 0 }, Duration::from_secs(90)).await.is_some_and(|answer| answer.refused.is_none())); }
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

/// E-7. An agent is killed (SIGKILL, with its whole workload) while it stages a revision: it has the request, and is
/// writing the files or having the program's checkers read them. Each of the three in turn. Nothing of that revision is
/// in force anywhere afterwards: the workload that comes back holds the revision before, whole, as the other two do,
/// and Mail puts the new one in force by staging it again. That the kill came in the middle is held twice: the harness
/// kills when the agent's volume holds the unfinished directory of the revision, which the agent takes away or renames
/// before it answers, and the staging request ends without an answer.
#[tokio::test]
#[ignore = "needs the Engine A harness (tests/engine-a.sh)"]
async fn an_agent_killed_while_it_stages_a_revision_leaves_the_one_before_in_force_and_mail_converges() {
    let binding = Arc::new(binding());
    let [server, organization, member] = full_lists();
    // With the three lists full there is something to write and to check. Every program's part changes each time.
    let revision = |step: u32| {
        let limits = Limits::new(LimitValues { message_bytes: 26_214_400 - u64::from(step), connections_per_minute: 9_000 - step, messages_per_minute: 10_000, recipients_per_minute: 100_000,
            sign_ins_per_minute: 10_000, recipients_per_message: 100, connections_per_mailbox: 50, sign_in_delay_seconds: 2 + step % 20 }).expect("limits");
        render::render(&Settings { deployment: Deployment { ..binding.deployment.clone() }, limits, sensitivity: Sensitivity::Medium, blocked: server.clone(), organizations: vec![render::Organization {
            id: render::OrganizationId::parse("org-stage").expect("an organization"), blocked: organization.clone(),
            domains: vec![render::HostedDomain { domain: Domain::parse("stage.test").expect("a domain"), state: render::DomainState::Active, dkim: None }],
            mailboxes: vec![render::HostedMailbox { id: MailboxId(Uuid::from_u128(0x57a6e)), address: Address::parse("olivia@stage.test").expect("an address"), enabled: true, credential: None, blocked: member.clone() }] }] }).expect("renders")
    };
    let mut number = next(&binding).await;
    let mut before = Arc::new(revision(0));
    assert_eq!(binding.apply(number, &before).await, Applied::Active);
    let (mut step, mut steps) = (0, Vec::new());
    for (part, program) in [("transport", Program::Postfix), ("store", Program::Dovecot), ("filter", Program::Rspamd)] {
        let old = number;
        step += 1;
        number += 1;
        let new = Arc::new(revision(step));
        assert!(new.hash_of(program) != before.hash_of(program), "a part did not change");
        // The harness watches the agent's volume, says so, and kills when the unfinished revision is there.
        let armed = PathBuf::from(variable("FP_ENGINE_A_OUT")).join(format!("armed-{part}"));
        let _ = std::fs::remove_file(&armed);
        let killing = tokio::spawn(async move { asked(&format!("kill-staging-{part}")).await });
        let waited = Instant::now();
        while !armed.exists() { assert!(waited.elapsed() < Duration::from_secs(60), "{part}: the harness does not watch the volume"); tokio::time::sleep(Duration::from_millis(20)).await; }
        let answer = binding.stage_asked(program, number, &new.hash(), &new).await;
        killing.await.expect("the kill is made");
        assert_eq!(answer, None, "{part}: the staging was answered although its agent was killed in the middle of it");
        let found = answering(&binding).await;
        for (index, state) in found.iter().enumerate() {
            assert!(state.intact && state.current.as_ref().is_some_and(|named| named.revision == old && named.hash == before.hash()) && (!state.running || state.loaded == state.current),
                "{part}: {:?} does not hold the revision before, whole: {state:?}", Program::ALL[index]);
            assert!(!state.staged.iter().any(|named| named.revision == number), "{part}: {:?} says it holds a revision whose staging was cut off: {state:?}", Program::ALL[index]);
        }
        assert_eq!(binding.resume(number, &new).await, Applied::Active, "{part}: Mail did not converge");
        let after = answering(&binding).await;
        assert!(after.iter().all(|state| revision::runs(state, number, &new.hash())), "{part}: {after:?}");
        steps.push(json!({"killed": part, "whileItStaged": number, "heldAfterTheKill": old, "converged": true}));
        before = new;
    }
    result("killed-staging", &json!(steps));
}

/// E-7 and E-29. An agent that is held up during a switch for longer than a lease costs the revision nothing but time.
/// Seen in a run of the harness on a loaded machine (PRD 0093, 8d-1): the filter's agent took more than three seconds
/// for its part, the lease of the store, which had switched first, was over meanwhile, and Mail answered "pending"
/// although every program had the revision. Here the filter's agent is stopped where it stands (SIGSTOP) after the
/// switch began, and goes on once the store's program was stopped by its lease with the new revision in place. The
/// same change is then in force: Mail asks the programs once more. Nothing else renews or pushes in this case.
#[tokio::test]
#[ignore = "needs the Engine A harness (tests/engine-a.sh)"]
async fn a_switch_in_which_an_agent_is_held_up_for_longer_than_a_lease_ends_in_force() {
    let engine = Arc::new(EngineA::new(binding(), generous(), None, 1000).introduced_as(PEER));
    prepared(&engine).await;
    let server = ServerChecked::synthetic(Uuid::new_v4());
    let first = engine.spam_sensitivity_set(&server, Sensitivity::Low).await.expect("the sensitivity is set");
    assert_eq!(first.state, RevisionState::Active);
    let stopped_before = lapses(&engine.binding).await;
    *engine.binding.pause.lock().expect("the pause") = Duration::from_secs(120);
    let changing = { let engine = engine.clone(); tokio::spawn(async move { engine.spam_sensitivity_set(&server, Sensitivity::Medium).await }) };
    let waited = Instant::now();
    while engine.binding.lease.granted().is_some() { assert!(waited.elapsed() < Duration::from_secs(120), "the switch did not begin"); tokio::time::sleep(Duration::from_millis(20)).await; }
    asked("hang-filter").await;
    *engine.binding.pause.lock().expect("the pause") = Duration::ZERO;
    // The store took the revision and was stopped with it in place: its lease was over before the filter answered.
    let held = Instant::now();
    loop {
        let store = engine.binding.ask(Program::Dovecot, &Request::Report {}, Duration::from_secs(5)).await.map(|answer| answer.state);
        if store.is_some_and(|state| !state.running && state.current.is_some_and(|named| named.revision > first.revision)) { break }
        assert!(held.elapsed() < Duration::from_secs(60), "the store was not stopped by its lease while the filter's agent stood still");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(!changing.is_finished(), "the change was answered while the filter's agent stood still");
    asked("unhang-filter").await;
    let change = changing.await.expect("the change ends").expect("the change is made");
    let reports = answering(&engine.binding).await;
    result("held-up", &json!({"change": format!("{:?}", change.state), "revision": change.revision, "heldMs": held.elapsed().as_millis() as u64,
        "lapses": reports.iter().zip(stopped_before).map(|(state, before)| state.lapses - before).collect::<Vec<_>>()}));
    assert_eq!(change.state, RevisionState::Active, "a switch that only took longer than a lease was left pending: {reports:?}");
    assert!(reports.iter().all(|state| state.running && state.leased && state.current.as_ref().is_some_and(|named| named.revision == change.revision)), "{reports:?}");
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
    // The rule on the From field names each mailbox, so the filter reads its configuration again for each new one
    // (PRD 0093, 8d-1). That it loses and repeats nothing is what this case shows.
    assert_eq!(after[2] - before[2], 6, "the filter did not read its configuration once for each new mailbox");
    assert_eq!(found["missing"], 0, "{found}");
}

/// The three lists of E-14, full: the server's, an organization's and a member's, of ordinary entries, addresses and
/// domains in turn, no entry in two lists. The longest names a list may hold are another matter: a shared list full of
/// those is refused as too large (`a_full_international_list_beyond_the_script_limit_is_refused…`).
fn full_lists() -> [Vec<Entry>; 3] {
    [("server", render::SHARED_ENTRIES), ("organization", render::SHARED_ENTRIES), ("member", render::PERSONAL_ENTRIES)].map(|(list, most)| (0..most)
        .map(|number| Entry::parse(&if number % 2 == 0 { format!("newsletter{number}@sender-{number}.{list}-list.test") } else { format!("sender-{number}.{list}-list.test") }).expect("an entry")).collect())
}
#[test]
fn the_three_full_lists_of_ordinary_entries_render_within_the_programs_limits() {
    let deployment = Deployment { hostname: Domain::parse("mail.example.test").expect("a name"), transport: render::Host::parse("postfix").expect("a host"),
        store: render::Host::parse("dovecot").expect("a host"), filter: render::Host::parse("rspamd").expect("a host"), resolver: "192.0.2.53".parse().expect("an address"), mail: None };
    let who = checked("org-first");
    let [server, organization, member] = full_lists();
    assert_eq!((server.len(), organization.len(), member.len()), (10_000, 10_000, 1_000));
    let mut model = Model { fence: 0, sensitivity: Sensitivity::Medium, blocked: server, organizations: BTreeMap::new() };
    let own = model.organization(&who);
    own.domains.insert(Domain::parse("example.test").expect("a domain"), Hosted { verified: true, disabled: false, closed: false, key: None });
    own.mailboxes.insert(MailboxId(Uuid::from_u128(1)), Held { address: Address::parse("olivia@example.test").expect("an address"), disabled: false, credential: None, revoking: Vec::new(), blocked: member });
    own.blocked = organization;
    model.after(|_| Ok(()), &deployment, generous()).expect("the revision with the three full lists renders");
}
/// Hands 500 messages for one address to the transport over five connections at a time, and waits until each is in
/// the mailbox. The milliseconds from the first until all were handed over, and until all were filed.
async fn five_hundred(engine: &Arc<EngineA>, address: &'static str, secret: &Credential) -> (u64, u64) {
    let began = Instant::now();
    let host = engine.binding.host(Program::Postfix).to_owned();
    let senders: Vec<_> = (0..5).map(|sender| {
        let host = host.clone();
        tokio::spawn(async move {
            let mut tokens = Vec::new();
            for sent in 0..100 {
                let token = Uuid::new_v4();
                let text = format!("{}: {token}\r\nFrom: peer@peer.test\r\nTo: undisclosed-recipients:;\r\nSubject: List {sender}/{sent}\r\nMessage-ID: <{token}@burst.test>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nA synthetic message.\r\n", mailer::TOKEN);
                let outcome = tokio::time::timeout(Duration::from_secs(60), mailer::send(&host, ports::INBOUND, None, PEER, Some("peer@peer.test"), &[address], text.as_bytes())).await.expect("an answer").expect("a session");
                assert!(outcome.data.as_ref().is_some_and(mailer::Reply::positive), "message {sender}/{sent} was not taken");
                tokens.push(token);
            }
            tokens
        })
    }).collect();
    let mut wanted = Vec::new();
    for sender in senders { wanted.extend(sender.await.expect("a sender")); }
    let taken = began.elapsed().as_millis() as u64;
    let found = where_filed(engine, address, secret, &wanted, Duration::from_secs(600)).await;
    let filed = began.elapsed().as_millis() as u64;
    assert_eq!(wanted.len(), 500);
    for token in &wanted { assert_eq!(found.get(&token.to_string()), Some(&(1, 0)), "a message is not in the inbox once") }
    (taken, filed)
}
/// PRD 0093 E-14: with 10,000 entries of the server, 10,000 of the organization and 1,000 of the member, 500 messages
/// to one mailbox are delivered within the budget. The same is measured with no list first, for the difference. The
/// last entry of each list still files its sender in Junk, so the lists are in force and read to their end.
/// BUDGET is provisional: five times the first measurement (11.5 seconds on the development machine). Before the
/// transport was held under the store's limit of deliveries for one user, 600 seconds were not enough.
#[tokio::test]
#[ignore = "needs the Engine A harness (tests/engine-a.sh)"]
async fn five_hundred_deliveries_with_the_three_lists_full_stay_within_the_budget() {
    const BUDGET: u64 = 60_000;
    let engine = Arc::new(EngineA::new(binding(), generous(), None, 1000).introduced_as(PEER));
    let (address, secret) = ("olivia@burst.test", Credential::from("synthetic-lists-credential"));
    let mailbox = probe_mailbox(&engine, "org-burst", "burst.test", address, &secret).await;
    let without = five_hundred(&engine, address, &secret).await;
    let (server, who) = (ServerChecked::synthetic(Uuid::new_v4()), checked("org-burst"));
    let [shared, organization, member] = full_lists();
    let mut settings = Vec::new();
    for (list, entries) in [(Blocked::Server(&server), &shared), (Blocked::Organization(&who), &organization), (Blocked::Personal(&who, mailbox), &member)] {
        let asked = Instant::now();
        let change = engine.blocked_senders_set(list, entries).await.expect("the full list is taken");
        assert_eq!(change.state, RevisionState::Active);
        settings.push(asked.elapsed().as_millis() as u64);
    }
    let with = five_hundred(&engine, address, &secret).await;
    // The last entry of each list is a domain; its senders are filed in Junk.
    let mut blocked = Vec::new();
    for entries in [&shared, &organization, &member] {
        let sender = format!("anybody@{}", entries.last().expect("an entry").as_str());
        let receipt = engine.receive(&Inbound { sender: Some(sender.clone()), recipients: vec![address.into()], message: message(&sender, "From a blocked sender") }).await.expect("the transport is reached");
        blocked.push(filed(&engine, address, &secret, receipt.recipients[0].deliveries[0], Duration::from_secs(60)).await);
    }
    result("lists", &json!({"withoutLists": {"handedOverMs": without.0, "filedMs": without.1}, "withLists": {"handedOverMs": with.0, "filedMs": with.1},
        "settingEachListMs": settings, "budgetMs": BUDGET, "lastEntryFiledIn": blocked}));
    // Put back, for the cases after this one.
    for list in [Blocked::Personal(&who, mailbox), Blocked::Organization(&who), Blocked::Server(&server)] { engine.blocked_senders_set(list, &[]).await.expect("the list is emptied"); }
    assert!(blocked.iter().all(|folder| *folder == Some(Folder::Junk)), "{blocked:?}");
    assert!(with.1 <= BUDGET, "500 deliveries with the lists took {} ms, more than the budget of {BUDGET} ms", with.1);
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
    let lease = leases.kept(&engine, "another change being staged", asked, confirmed, &mut kept).await;
    let mut seen = watched.held("another change being staged", asked, confirmed).await;
    lease.unwrap_or_else(|why| panic!("{why}"));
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

/// The review of pull request 50: the adapter's ledger at its bound, against the real engine (`EngineA::room`,
/// `EngineA::known`). The adapter keeps four operations. Four changes of an organization's list, made after its
/// mailbox had a credential, fill it, and Mail's tables then hold their revisions as pending again, as they do when
/// the engine went behind them, so none is resolved. (The credential's revision is pending again too, and its
/// operation counts as resolved all the same: Mail never asks for a credential again. Until 2026-12-27 this case had
/// the credential as one of the four, which that rule, added after the case, made room for.)
/// A change that adds something is refused as deferred and the model and the revision in force stay as they were. A
/// revocation is not held back: it is applied, confirmed and kept as a fifth operation, and nothing is owed. When
/// Mail's tables hold the four as in force again (the reconciler asks for them, and the adapter answers each as the
/// repetition it is) and then the oldest as pending once more, there is room: the deferred change is put in force, in
/// the place of the oldest resolved operation, and the one operation that is still unsettled was never forgotten.
#[tokio::test]
#[ignore = "needs the Engine A harness (tests/engine-a.sh)"]
async fn a_full_ledger_defers_a_new_change_takes_a_revocation_and_has_room_once_mails_tables_settle_one() {
    let db = database().await;
    let engine = Arc::new(EngineA::new(binding(), generous(), None, 1000).introduced_as(PEER).remembering(4));
    engine.attach(&db);
    // The case before this one kills the store's workload twice.
    prepared(&engine).await;
    let sealer = Sealer::new(&[7; 32]).expect("a key");
    let hosting = Hosting::new(&db, Some(&*engine), &sealer);
    let organization = "org-room";
    let who = Admitted::synthetic(organization, Uuid::new_v4());
    let account = member(&db, organization).await;
    let _ = hosting.domain_add(&who, "room.test").await.expect("the domain is added");
    let _ = hosting.domain_verify(&who, &DnsProof::synthetic("room.test")).await.expect("the domain is verified");
    let (mailbox, _) = hosting.mailbox_create(&who, "olivia@room.test", account).await.expect("the mailbox is created");
    let issued = hosting.credential_issue(&who, mailbox.0).await.expect("the credential is issued");
    assert_eq!(issued.change.state, RevisionState::Active);
    let secret = sealer.open(&issued.sealed, organization, account, mailbox.0).expect("the sealed credential opens");
    assert!(signed_in(&engine, "olivia@room.test", &secret).await.is_some(), "the credential does not sign in");
    let operations = || async { sqlx::query_scalar::<_, Uuid>("SELECT id FROM hosting_intent WHERE organization=$1 ORDER BY revision").bind(organization).fetch_all(&db).await.expect("the intents") };
    let states = || async {
        sqlx::query_as::<_, (String, String)>("SELECT i.state, r.state FROM hosting_intent i JOIN hosting_revision r ON r.organization=i.organization AND r.revision=i.revision
            WHERE i.organization=$1 ORDER BY i.revision").bind(organization).fetch_all(&db).await.expect("the intents and their revisions")
    };
    // Four changes that Mail would ask for again. The last leaves the list empty, as it was.
    for list in [vec!["pest-1@blocked-room.test".to_owned()], vec!["pest-2@blocked-room.test".to_owned()], vec!["pest-3@blocked-room.test".to_owned()], vec![]] {
        assert_eq!(hosting.blocked_organization_set(&who, &list).await.expect("the list is set").state, RevisionState::Active);
    }
    let every = operations().await;
    assert_eq!(every.len(), 8, "{every:?}");
    let (credential, four) = (every[3], every[4..].to_vec());
    assert_eq!(engine.inner.lock().await.ledger.all(), four, "the ledger does not hold exactly the four operations");

    // Mail's record as it is after the engine went behind these revisions (`hosting::settle_pending` writes this).
    let pending_again = |operations: Vec<Uuid>| { let db = db.clone(); async move {
        sqlx::query("UPDATE hosting_revision r SET state='pending', activated_at=NULL FROM hosting_intent i WHERE i.organization=r.organization AND i.revision=r.revision AND i.id=ANY($1) AND r.state='active'")
            .bind(&operations).execute(&db).await.expect("the revisions are pending again").rows_affected()
    } };
    assert_eq!(pending_again(every[3..].to_vec()).await, 5);
    assert_eq!(crate::hosting::resolved(&db, &every[3..]).await.expect("Mail's tables"), [credential], "a list's operation whose revision is pending is resolved, or the credential's is not");

    // A change that adds something. Mail commits it; the engine defers it and changes nothing.
    let before = engine.status(Reach::Organization(&checked(organization))).await.expect("status before");
    let list = vec!["pest@blocked-room.test".to_owned()];
    let deferred = hosting.blocked_organization_set(&who, &list).await.expect("Mail commits the change");
    assert_eq!(deferred.state, RevisionState::Pending, "the change was not deferred");
    let after = engine.status(Reach::Organization(&checked(organization))).await.expect("status after");
    assert_eq!((after.active_revision, after.pending_revision, &after.parts[0].hash), (before.active_revision, None, &before.parts[0].hash), "the engine made a revision for a change it deferred");
    {
        let inner = engine.inner.lock().await;
        assert!(inner.model.organizations[organization].blocked.is_empty(), "the model took the deferred change");
        assert_eq!((inner.ledger.all(), inner.ledger.unresolved()), (four.clone(), four.clone()), "the ledger forgot an operation or took the deferred one");
    }
    assert_eq!(states().await.pop(), Some(("pending".to_owned(), "target".to_owned())));

    // A revocation, with the ledger still full: applied, confirmed, and kept beyond the bound. Nothing is owed.
    let revoked = hosting.credential_revoke(&who, mailbox.0, issued.credential.0).await.expect("the revocation is recorded");
    assert!(revoked.confirmed, "the revocation was held back by a full ledger");
    // The store itself is asked. On the hosted runner of pull request 56 the revocation took longer than the lease,
    // every program was stopped for it, and the store was stopped once more two seconds after it had started again.
    refused_by_the_store(&engine, "olivia@room.test", &secret, "the revoked credential signs in").await;
    assert_eq!(engine.leases().withdrawals_owed, 0);
    // Programs that were stopped for the revocation run again before the engine is asked what is in force.
    prepared(&engine).await;
    let revocation = operations().await[9];
    {
        let inner = engine.inner.lock().await;
        assert!(inner.model.organizations[organization].mailboxes[&mailbox].credential.is_none(), "the model keeps the revoked credential");
        assert_eq!(inner.ledger.all(), [four.clone(), vec![revocation]].concat(), "the revocation is not kept, or it pushed an operation out");
    }
    let revoking = engine.status(Reach::Organization(&checked(organization))).await.expect("status");
    assert!(revoking.active_revision > before.active_revision && in_force(&revoking, revoking.active_revision), "{revoking:?}");

    // The reconciler. The deferred change is asked for first and deferred again. Then the four changes of the list
    // are asked for again; the adapter holds each and answers it as applied, with the generation it
    // runs, and Mail records them as in force. The credential's revision is not asked for and stays pending.
    let first = hosting.reconcile_of(organization).await.expect("the reconciler runs");
    assert_eq!(states().await.into_iter().map(|(intent, revision)| format!("{intent}/{revision}")).collect::<Vec<_>>(),
        ["acknowledged/active", "acknowledged/active", "acknowledged/active", "acknowledged/pending", "acknowledged/active", "acknowledged/active", "acknowledged/active", "acknowledged/active",
            "pending/target", "acknowledged/active"], "{first:?}");
    assert_eq!(engine.status(Reach::Organization(&checked(organization))).await.expect("status").active_revision, revoking.active_revision, "a repetition made a revision");
    // Now Mail's tables say that the operations are settled for good, all but the oldest, whose revision is pending once
    // more. That is the room: the change is put in force.
    assert_eq!(pending_again(vec![four[0]]).await, 1);
    let second = hosting.reconcile_of(organization).await.expect("the reconciler runs again");
    let blocked = operations().await[8];
    assert_eq!(states().await[8], ("acknowledged".to_owned(), "active".to_owned()), "{second:?}");
    let status = engine.status(Reach::Organization(&checked(organization))).await.expect("status");
    assert!(status.active_revision > revoking.active_revision && in_force(&status, status.active_revision), "{status:?}");
    let kept = {
        let inner = engine.inner.lock().await;
        assert_eq!(inner.model.organizations[organization].blocked.iter().map(|entry| entry.as_str().to_owned()).collect::<Vec<_>>(), list);
        // The oldest resolved operations made the room; the oldest of all, which was not resolved, is still there.
        assert!(inner.ledger.all().len() <= 4 && !inner.ledger.all().contains(&four[1]), "{:?}", inner.ledger.all());
        assert!(inner.ledger.all().contains(&four[0]) && inner.ledger.all().contains(&blocked), "{:?}", inner.ledger.all());
        inner.ledger.all().len()
    };
    // And the organization's record converges: every revision is in force.
    let revisions = hosting.revisions_confirm(&who).await.expect("revisions");
    assert_eq!((revisions.pending.map(|r| r.revision), revisions.active.map(|r| r.revision)), (None, revisions.target.map(|r| r.revision)), "Mail's tables hold a revision that is not in force");
    result("room", &json!({"bound": 4, "deferredAt": before.active_revision, "revocationAt": revoking.active_revision, "inForceAt": status.active_revision, "kept": kept,
        "reconciled": [format!("{first:?}"), format!("{second:?}")], "leases": engine.leases()}));
}

/// The revision all three agents run, waited for: its number and hash. One whole revision, the same everywhere.
async fn running(binding: &Binding) -> (u64, String) {
    let waited = Instant::now();
    loop {
        let reports = binding.reports().await;
        if let Some(named) = reports[0].as_ref().and_then(|state| state.loaded.clone()) {
            if reports.iter().all(|state| state.as_ref().is_some_and(|state| revision::runs(state, named.revision, &named.hash))) { return (named.revision, named.hash) }
        }
        assert!(waited.elapsed() < Duration::from_secs(180), "the three agents do not run one revision: {reports:?}");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}
/// Mail's record of an organization's changes, in the order of their revisions: the operation, the intent's state, how
/// often the engine was asked, the revision's state, and the generation the engine acknowledged (number, hash).
type Intents = Vec<(String, String, i32, String, Option<i64>, Option<String>)>;
async fn intents(db: &PgPool, organization: &str) -> Intents {
    sqlx::query_as("SELECT i.operation, i.state, i.attempts, r.state, r.engine_revision, encode(r.engine_hash, 'hex') FROM hosting_intent i
        JOIN hosting_revision r ON r.organization=i.organization AND r.revision=i.revision WHERE i.organization=$1 ORDER BY i.revision").bind(organization).fetch_all(db).await.expect("Mail's record")
}
fn settled(operation: &str, attempts: i32, (number, hash): &(u64, String)) -> (String, String, i32, String, Option<i64>, Option<String>) {
    (operation.to_owned(), "acknowledged".to_owned(), attempts, "active".to_owned(), Some(i64::try_from(*number).expect("a number")), Some(hash.clone()))
}
fn unsettled(operation: &str, attempts: i32) -> (String, String, i32, String, Option<i64>, Option<String>) {
    (operation.to_owned(), "pending".to_owned(), attempts, "target".to_owned(), None, None)
}
const STOPPED: Option<crate::hosting::Refused> = Some(crate::hosting::Refused::Because(Refusal::Unavailable));

/// The organization's intents against the real engine (the review of pull requests 47 and 50; until here they were
/// shown with the test double only). Mail stops at each step of a change, as a crash or a failed commit stops it
/// (`Hosting::breaking`), and the change is replayed. A restart of Mail is a new adapter and a new binding over the same
/// database. The adapter before is dropped (it renews nothing any more) just before the new one is first used, or just
/// after, so the programs still run under the lease they hold: a restart of Mail within the 5 seconds of a lease.
///   - before the intent is committed: nothing is left, in Mail or in the engine;
///   - after the intent is committed and before the engine is asked: the new adapter starts from Mail's tables
///     without the change, which the engine never heard of (piece 8c-21), and the replay makes its revision;
///   - after the engine applied it and before Mail knew: the new adapter finds the engine running what the tables say
///     and makes no revision; the replay is answered with the one in force;
///   - Mail's commit of the engine's answer fails: the same adapter answers the replay as the repetition it is.
/// And an engine's refusal of a change that Mail's tables allowed is taken back (the adapter holds a domain for
/// another organization that Mail's tables do not hold, put there by asking the adapter directly).
/// Each time: Mail's tables and what the three agents report agree on the number and the hash, and a replay or a
/// second run of the reconciler makes no revision.
#[tokio::test]
#[ignore = "needs the Engine A harness (tests/engine-a.sh)"]
async fn an_organizations_intent_is_replayed_once_after_mail_stopped_at_each_step_and_an_engines_refusal_is_taken_back() {
    use crate::hosting::Step;
    let db = database().await;
    let sealer = Sealer::new(&[7; 32]).expect("a key");
    let organization = "org-intent";
    let who = Admitted::synthetic(organization, Uuid::new_v4());
    let adapter = || { let engine = Arc::new(EngineA::new(binding(), generous(), None, 1000).introduced_as(PEER)); engine.attach(&db); engine };
    let create = "hosting.mailbox.create";
    let mut steps = Vec::new();

    // The first life of Mail.
    let first = adapter();
    prepared(&first).await;
    let (start, refused) = {
        let hosting = Hosting::new(&db, Some(&*first), &sealer);
        let _ = hosting.domain_add(&who, "intent.test").await.expect("the domain is added");
        let _ = hosting.domain_verify(&who, &DnsProof::synthetic("intent.test")).await.expect("the domain is verified");
        let (_, created) = hosting.mailbox_create(&who, "olivia@intent.test", member(&db, organization).await).await.expect("the mailbox is created");
        assert_eq!(created.state, RevisionState::Active);
        let start = running(&first.binding).await;
        assert_eq!(intents(&db, organization).await.pop(), Some(settled(create, 1, &start)), "Mail's record and the agents' reports differ");

        // A refusal of the engine. Mail's tables allow the domain; the adapter holds it for another organization.
        first.domain_add(&checked("org-intent-elsewhere"), &Domain::parse("taken-intent.test").expect("a domain")).await.expect("the adapter holds a domain Mail's tables do not");
        let start = running(&first.binding).await;
        let refused = hosting.domain_add(&who, "taken-intent.test").await.err();
        assert_eq!(refused, Some(crate::hosting::Refused::Because(Refusal::Conflict)));
        let record = intents(&db, organization).await;
        assert_eq!(record.last().map(|row| (row.0.as_str(), row.1.as_str(), row.2, row.3.as_str(), row.4)), Some(("hosting.domain.add", "refused", 1, "refused", None)), "the refused change was not taken back");
        assert_eq!(hosting.domains(&who).await.expect("the domains").len(), 1, "Mail's tables keep the domain the engine refused");
        assert_eq!(running(&first.binding).await, start, "a refused change made a revision");
        // Asked again it is a new change, and refused again: a refusal is never remembered as applied.
        assert_eq!(hosting.domain_add(&who, "taken-intent.test").await.err(), refused);
        assert_eq!(intents(&db, organization).await.len(), record.len() + 1);

        // Mail stops before the intent is committed: nothing is left anywhere.
        let before = intents(&db, organization).await;
        hosting.breaking(Some(Step::IntentCommit));
        assert_eq!(hosting.mailbox_create(&who, "sam@intent.test", member(&db, organization).await).await.err(), STOPPED);
        assert_eq!((intents(&db, organization).await, hosting.mailboxes(&who).await.expect("the mailboxes").len(), running(&first.binding).await), (before, 1, start.clone()));
        // Mail stops after the intent is committed and before the engine is asked.
        hosting.breaking(Some(Step::AfterIntent));
        assert_eq!(hosting.mailbox_create(&who, "sam@intent.test", member(&db, organization).await).await.err(), STOPPED);
        assert_eq!(intents(&db, organization).await.pop(), Some(unsettled(create, 0)));
        assert_eq!(running(&first.binding).await, start, "the engine was told of a change before Mail asked it");
        (start, format!("{refused:?}"))
    };
    // The second life: the adapter starts from Mail's tables without the change nobody asked the engine for, and the
    // reconciler replays it.
    let second = adapter();
    let committed = {
        let hosting = Hosting::new(&db, Some(&*second), &sealer);
        drop(first);
        let reconciled = hosting.reconcile_of(organization).await.expect("the reconciler runs");
        let committed = running(&second.binding).await;
        assert!(committed.0 > start.0 && committed.1 != start.1, "the change is not in force: {committed:?} after {start:?}");
        assert_eq!(intents(&db, organization).await.pop(), Some(settled(create, 1, &committed)), "{reconciled:?}");
        // Nothing is left to replay, and running the reconciler again makes no revision.
        assert_eq!(hosting.reconcile_of(organization).await.map(|reconciled| reconciled.remaining), Ok(0));
        assert_eq!(running(&second.binding).await, committed);
        steps.push(json!({"stoppedAt": "after the intent, before the engine", "revisionBefore": start.0, "revisionAfterTheReplay": committed.0, "engineAsked": 1}));

        // Mail stops after the engine applied the next change and before Mail recorded anything of its answer.
        hosting.breaking(Some(Step::AfterEngine));
        assert_eq!(hosting.mailbox_create(&who, "kim@intent.test", member(&db, organization).await).await.err(), STOPPED);
        assert_eq!(intents(&db, organization).await.pop(), Some(unsettled(create, 1)));
        committed
    };
    let applied = running(&second.binding).await;
    assert!(applied.0 > committed.0 && applied.1 != committed.1, "the engine did not apply the change: {applied:?}");
    // The third life: the engine runs what the tables say, so the adapter makes no revision, and the replay is
    // answered with the revision in force. Applied once: the same number and the same hash.
    let third = adapter();
    {
        let hosting = Hosting::new(&db, Some(&*third), &sealer);
        let reconciled = hosting.reconcile_of(organization).await.expect("the reconciler runs");
        drop(second);
        assert_eq!(running(&third.binding).await, applied, "a change the engine had applied was applied again after a restart of Mail");
        assert_eq!(intents(&db, organization).await.pop(), Some(settled(create, 2, &applied)), "{reconciled:?}");
        steps.push(json!({"stoppedAt": "after the engine applied, before Mail recorded", "revisionApplied": applied.0, "revisionAfterTheReplay": applied.0, "engineAsked": 2}));

        // Mail's commit of the engine's answer fails. The same adapter is asked again and answers a repetition.
        hosting.breaking(Some(Step::AcknowledgementCommit));
        assert_eq!(hosting.mailbox_create(&who, "lee@intent.test", member(&db, organization).await).await.err(), STOPPED);
        hosting.breaking(None);
        let lost = running(&third.binding).await;
        assert!(lost.0 > applied.0 && lost.1 != applied.1, "the engine did not apply the change: {lost:?}");
        assert_eq!(intents(&db, organization).await.pop(), Some(unsettled(create, 1)));
        assert_eq!(hosting.reconcile_of(organization).await.map(|reconciled| reconciled.remaining), Ok(0));
        assert_eq!(running(&third.binding).await, lost, "the repetition of a change made a revision");
        assert_eq!(intents(&db, organization).await.pop(), Some(settled(create, 2, &lost)));
        steps.push(json!({"stoppedAt": "Mail's commit of the answer", "revisionApplied": lost.0, "revisionAfterTheReplay": lost.0, "engineAsked": 2}));

        // The end state: four mailboxes, every revision of Mail in force or refused, and the engine healthy on the last.
        let revisions = hosting.revisions_confirm(&who).await.expect("revisions");
        assert_eq!((revisions.pending.map(|r| r.revision), revisions.active.map(|r| r.revision)), (None, revisions.target.map(|r| r.revision)));
        assert_eq!(hosting.mailboxes(&who).await.expect("the mailboxes").len(), 4);
        let status = hosting.status(&who).await.expect("status");
        assert!(in_force(&status, lost.0) && status.parts[0].hash == lost.1, "{status:?}");
    }
    result("intent-replay", &json!({"refusal": refused, "steps": steps}));
}

/// An agent is killed (SIGKILL, with its whole workload) after the engine applied an organization's change and
/// before Mail recorded the answer. The store's workload comes back with the revision its volume names and no lease.
/// Mail's replay is answered as a repetition; Mail records the change as in force only when all three programs run
/// the revision again, and it is the revision the engine applied, number and hash: nothing was applied twice.
#[tokio::test]
#[ignore = "needs the Engine A harness (tests/engine-a.sh)"]
async fn an_agent_killed_after_the_engine_applied_a_change_and_before_mail_recorded_it_costs_no_second_application() {
    let db = database().await;
    let engine = Arc::new(EngineA::new(binding(), generous(), None, 1000).introduced_as(PEER));
    engine.attach(&db);
    prepared(&engine).await;
    let keeping = tokio::spawn(EngineA::keeping(Arc::downgrade(&engine)));
    let sealer = Sealer::new(&[7; 32]).expect("a key");
    let hosting = Hosting::new(&db, Some(&*engine), &sealer);
    let organization = "org-killed";
    let who = Admitted::synthetic(organization, Uuid::new_v4());
    let _ = hosting.domain_add(&who, "killed.test").await.expect("the domain is added");
    let _ = hosting.domain_verify(&who, &DnsProof::synthetic("killed.test")).await.expect("the domain is verified");
    let before = running(&engine.binding).await;
    hosting.breaking(Some(crate::hosting::Step::AfterEngine));
    assert_eq!(hosting.mailbox_create(&who, "olivia@killed.test", member(&db, organization).await).await.err(), STOPPED);
    hosting.breaking(None);
    let applied = running(&engine.binding).await;
    assert!(applied.0 > before.0 && applied.1 != before.1, "the engine did not apply the change: {applied:?}");
    assert_eq!(intents(&db, organization).await.pop(), Some(unsettled("hosting.mailbox.create", 1)));

    let killed = asked("kill-store").await;
    let back = answering(&engine.binding).await;
    assert_eq!(back[1].current.as_ref().map(|named| (named.revision, named.hash.clone())), Some(applied.clone()), "the store's volume does not name the revision that was applied: {:?}", back[1]);
    // The replay, until Mail has it in force. While the store's program is not running again the engine is not
    // healthy, and Mail records the change as acknowledged and pending, never as active.
    let (waited, mut runs, mut early) = (Instant::now(), 0, Vec::new());
    loop {
        runs += 1;
        let reconciled = hosting.reconcile_of(organization).await.expect("the reconciler runs");
        let row = intents(&db, organization).await.pop().expect("the intent");
        if row.3 == "active" { break }
        early.push(format!("{}/{}", row.1, row.3));
        assert!(waited.elapsed() < Duration::from_secs(180), "the change was not in force after the store came back: {row:?} {reconciled:?}");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert_eq!(running(&engine.binding).await, applied, "the change was applied a second time after the kill");
    let row = intents(&db, organization).await.pop().expect("the intent");
    assert_eq!((row.1.as_str(), row.3.as_str(), row.4, row.5.as_deref()), ("acknowledged", "active", Some(i64::try_from(applied.0).expect("a number")), Some(applied.1.as_str())));
    assert!(row.2 >= 2, "the engine was not asked again: {row:?}");
    let status = hosting.status(&who).await.expect("status");
    assert!(in_force(&status, applied.0), "{status:?}");
    assert_eq!(hosting.reconcile_of(organization).await.map(|reconciled| reconciled.remaining), Ok(0));
    assert_eq!(running(&engine.binding).await, applied);
    keeping.abort();
    result("intent-killed", &json!({"revisionBefore": before.0, "revisionApplied": applied.0, "killedAt": killed, "reconcilerRuns": runs, "recordedBeforeItWasInForce": early, "engineAsked": row.2,
        "inForceAfterMs": waited.elapsed().as_millis() as u64}));
}

/// The answer to an organization's change is "not in force": the harness cuts the filter's workload off the test
/// network after the switch began, so the rollout reaches the store and stops. Mail records the change as
/// acknowledged and pending, with the generation the engine named. When the workload is back Mail puts that same
/// revision in force by itself, and the reconciler then records the change as active by that generation: the number
/// and the hash of the revision that was cut off, and no other. (An answer lost after the engine applied a change
/// everywhere can not be made with the network from here: no moment between a request and its answer is reachable.
/// The case above stops Mail at that point instead.)
#[tokio::test]
#[ignore = "needs the Engine A harness (tests/engine-a.sh)"]
async fn an_organizations_change_cut_off_in_the_middle_of_its_rollout_is_pending_in_mail_and_in_force_once() {
    let db = database().await;
    let engine = Arc::new(EngineA::new(binding(), generous(), None, 1000).introduced_as(PEER));
    engine.attach(&db);
    prepared(&engine).await;
    let keeping = tokio::spawn(EngineA::keeping(Arc::downgrade(&engine)));
    let sealer = Sealer::new(&[7; 32]).expect("a key");
    let hosting = Hosting::new(&db, Some(&*engine), &sealer);
    let organization = "org-cut";
    let who = Admitted::synthetic(organization, Uuid::new_v4());
    let _ = hosting.domain_add(&who, "cut.test").await.expect("the domain is added");
    let _ = hosting.domain_verify(&who, &DnsProof::synthetic("cut.test")).await.expect("the domain is verified");
    let before = running(&engine.binding).await;
    let account = member(&db, organization).await;

    // The switch begins and waits; the harness cuts the filter off; the switch goes on and reaches the store only.
    *engine.binding.pause.lock().expect("the pause") = Duration::from_secs(120);
    let changing = {
        let (engine, db, who) = (engine.clone(), db.clone(), Admitted::synthetic(organization, Uuid::new_v4()));
        tokio::spawn(async move {
            let sealer = Sealer::new(&[7; 32]).expect("a key");
            Hosting::new(&db, Some(&*engine), &sealer).mailbox_create(&who, "olivia@cut.test", account).await.map(|(_, change)| change)
        })
    };
    let waited = Instant::now();
    while engine.binding.lease.granted().is_some() { assert!(waited.elapsed() < Duration::from_secs(120), "the switch did not begin"); tokio::time::sleep(Duration::from_millis(20)).await; }
    asked("partition-filter").await;
    *engine.binding.pause.lock().expect("the pause") = Duration::ZERO;
    let change = changing.await.expect("the change ends").expect("the change is answered");
    assert_eq!(change.state, RevisionState::Pending, "a rollout that did not reach every program was recorded as {change:?}");
    let status = engine.status(Reach::Organization(&checked(organization))).await.expect("status");
    let pending = status.pending_revision.expect("the engine reports a pending revision");
    assert!(pending > before.0 && !status.healthy, "{status:?}");
    let row = intents(&db, organization).await.pop().expect("the intent");
    assert_eq!((row.1.as_str(), row.2, row.3.as_str(), row.4), ("acknowledged", 1, "pending", Some(i64::try_from(pending).expect("a number"))), "Mail's record of a change that is not in force");
    let named = row.5.clone().expect("the hash the engine named");
    // While the filter is away the reconciler changes nothing of that.
    let _ = hosting.reconcile_of(organization).await;
    assert_eq!(intents(&db, organization).await.pop().map(|row| row.3), Some("pending".to_owned()), "a revision that is not in force everywhere was recorded as active");

    let healed = asked("heal-filter").await;
    // Mail puts the pending revision in force by itself; nobody asks for it here.
    let waited = Instant::now();
    loop {
        let status = engine.status(Reach::Organization(&checked(organization))).await.expect("status");
        if in_force(&status, pending) { break }
        assert!(waited.elapsed() < Duration::from_secs(180), "the pending revision was not put in force after the filter came back: {status:?}");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let complete = wall();
    assert_eq!(running(&engine.binding).await, (pending, named.clone()), "what is in force is not the revision that was cut off");
    assert_eq!(hosting.reconcile_of(organization).await.map(|reconciled| reconciled.remaining), Ok(0));
    assert_eq!(intents(&db, organization).await.pop(), Some(settled("hosting.mailbox.create", 1, &(pending, named.clone()))), "Mail's record after the rollout was complete");
    let revisions = hosting.revisions(&who).await.expect("revisions");
    assert_eq!((revisions.pending.map(|r| r.revision), revisions.active.map(|r| r.revision)), (None, revisions.target.map(|r| r.revision)));
    assert_eq!(running(&engine.binding).await, (pending, named), "the reconciler made a revision");
    keeping.abort();
    result("intent-cut", &json!({"revisionBefore": before.0, "pendingRevision": pending, "inForceEverywhereAfterMs": ((complete - healed) * 1000.0) as u64, "engineAsked": 1}));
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

/// One revision of the server in Mail's tables: its state, the engine's number acknowledged for it, and that generation's hash.
async fn server_revision(db: &PgPool, revision: i64) -> (String, Option<i64>, Option<String>) {
    let (state, number, hash): (String, Option<i64>, Option<Vec<u8>>) = sqlx::query_as("SELECT state, engine_revision, engine_hash FROM hosting_server_revision WHERE revision=$1")
        .bind(revision).fetch_one(db).await.expect("the server's revision");
    (state, number, hash.map(|hash| hash.iter().map(|byte| format!("{byte:02x}")).collect()))
}
/// The intent of one revision of the server: its state, whether an answer is outstanding, and how often the engine was asked.
async fn server_intent(db: &PgPool, revision: i64) -> (String, bool, i32) {
    sqlx::query_as("SELECT state, outstanding, attempts FROM hosting_server_intent WHERE revision=$1").bind(revision).fetch_one(db).await.expect("the server's intent")
}
async fn server_number(db: &PgPool) -> i64 { sqlx::query_scalar("SELECT coalesce((SELECT revision FROM hosting_server), 0)").fetch_one(db).await.expect("the server's revision number") }

/// 8c-4. The server's own values through the durable intent, against the real engine. Mail stops after it committed
/// a change of the sensitivity and before it asked the engine: a new adapter reads Mail's tables, and the reconciler
/// settles the intent with the revision the engine then runs. Mail does not learn the engine's answer to a change of
/// the server's list: asked again for the same operation, the same adapter makes no second revision, and neither
/// does a new adapter after a restart.
#[tokio::test]
#[ignore = "needs the Engine A harness (tests/engine-a.sh)"]
async fn the_servers_values_are_replayed_after_a_restart_and_after_a_lost_answer() {
    let db = database().await;
    let sealer = Sealer::new(&[7; 32]).expect("a key");
    let server = AdmittedServer::synthetic("org-live-server", Uuid::new_v4());
    let proof = ServerChecked::synthetic(Uuid::new_v4());
    let adapter = || { let engine = Arc::new(EngineA::new(binding(), generous(), None, 1000).introduced_as(PEER)); engine.attach(&db); engine };
    let unsettled = || async { sqlx::query_scalar::<_, i64>("SELECT count(*) FROM hosting_server_intent WHERE state='pending'").fetch_one(&db).await.expect("the server's intents") };
    let lost = Err(Refused::Because(Refusal::Unavailable));

    // What the cases before left is settled first, and the engine runs what Mail's tables say.
    let engine = adapter();
    // A case before this one cut a workload off the test network or killed one.
    prepared(&engine).await;
    let hosting = Hosting::new(&db, Some(&*engine), &sealer);
    let _ = hosting.reconcile().await;
    assert_eq!(unsettled().await, 0, "an earlier case left an intent of the server that can not be settled");
    let before = engine.status(Reach::Server(&proof)).await.expect("status before");
    assert!(in_force(&before, before.active_revision), "{before:?}");
    let (held, held_list) = (hosting.sensitivity(&server).await.expect("the sensitivity"), hosting.blocked_server(&server).await.expect("the server's list"));
    let wanted = if held == Sensitivity::Low { Sensitivity::High } else { Sensitivity::Low };

    // 1. Mail commits the change and stops before it asks the engine. Mail's tables hold the new value as a target;
    // the engine was not asked and runs what it ran.
    hosting.breaking(Some(Step::AfterIntent));
    assert_eq!(hosting.sensitivity_set(&server, wanted).await, lost);
    hosting.breaking(None);
    let first = server_number(&db).await;
    assert_eq!((server_intent(&db, first).await, server_revision(&db, first).await), (("pending".to_owned(), false, 0), ("target".to_owned(), None, None)));
    let untouched = engine.status(Reach::Server(&proof)).await.expect("status");
    // The revision's hash is over everything rendered, the sensitivity with it. The adapter's own model is not read
    // here: this adapter was asked for no change yet, so it has not read Mail's tables and holds its defaults.
    assert_eq!((untouched.active_revision, &untouched.parts[0].hash), (before.active_revision, &before.parts[0].hash), "the engine was asked");
    drop(hosting);
    drop(engine);
    // Mail starts again with a new adapter, which knows nothing but Mail's tables, and the reconciler runs as at the start.
    let engine = adapter();
    let hosting = Hosting::new(&db, Some(&*engine), &sealer);
    let _ = hosting.reconcile().await;
    let restarted = engine.status(Reach::Server(&proof)).await.expect("status after the restart");
    assert!(in_force(&restarted, restarted.active_revision) && restarted.active_revision > before.active_revision && restarted.parts[0].hash != before.parts[0].hash, "{restarted:?}");
    assert_eq!(server_intent(&db, first).await, ("acknowledged".to_owned(), false, 1));
    assert_eq!(server_revision(&db, first).await, ("active".to_owned(), Some(restarted.active_revision as i64), Some(restarted.parts[0].hash.clone())), "the revision is not recorded at the generation the engine runs");
    let rendered = engine.inner.lock().await.model.settings(&engine.binding.deployment, engine.limits).map(|settings| render::render(&settings).expect("renders").hash()).expect("settings");
    assert_eq!((rendered, engine.inner.lock().await.model.sensitivity), (restarted.parts[0].hash.clone(), wanted), "the engine does not run what Mail's tables say");
    // The reconciler again: nothing is asked for and the engine makes no revision.
    let _ = hosting.reconcile().await;
    assert_eq!(engine.status(Reach::Server(&proof)).await.expect("status").active_revision, restarted.active_revision);

    // 2. The engine takes a change of the server's list and Mail does not learn its answer.
    let list = vec![format!("lost-{}.test", &Uuid::new_v4().simple().to_string()[..12])];
    hosting.breaking(Some(Step::AfterEngine));
    assert_eq!(hosting.blocked_server_set(&server, &list).await, lost);
    hosting.breaking(None);
    let second = server_number(&db).await;
    let applied = engine.status(Reach::Server(&proof)).await.expect("status");
    assert!(in_force(&applied, applied.active_revision) && applied.active_revision > restarted.active_revision, "the engine did not take the change: {applied:?}");
    assert_eq!((server_intent(&db, second).await, server_revision(&db, second).await), (("pending".to_owned(), true, 1), ("target".to_owned(), None, None)), "not in force for Mail until the answer is recorded");
    // Asked again for the same operation, the adapter answers that it applied it, with the revision it runs.
    let _ = hosting.reconcile().await;
    let replayed = engine.status(Reach::Server(&proof)).await.expect("status");
    assert_eq!((replayed.active_revision, &replayed.parts[0].hash), (applied.active_revision, &applied.parts[0].hash), "the replay made a second revision");
    assert_eq!(server_intent(&db, second).await, ("acknowledged".to_owned(), false, 2));
    assert_eq!(server_revision(&db, second).await, ("active".to_owned(), Some(applied.active_revision as i64), Some(applied.parts[0].hash.clone())));

    // 3. The same with a restart between the lost answer and the replay: the sensitivity goes back to what it was.
    hosting.breaking(Some(Step::AfterEngine));
    assert_eq!(hosting.sensitivity_set(&server, held).await, lost);
    hosting.breaking(None);
    let third = server_number(&db).await;
    let taken = engine.status(Reach::Server(&proof)).await.expect("status");
    assert!(in_force(&taken, taken.active_revision) && taken.active_revision > applied.active_revision, "{taken:?}");
    assert_eq!(server_intent(&db, third).await, ("pending".to_owned(), true, 1));
    drop(hosting);
    drop(engine);
    let engine = adapter();
    let hosting = Hosting::new(&db, Some(&*engine), &sealer);
    let _ = hosting.reconcile().await;
    let after = engine.status(Reach::Server(&proof)).await.expect("status after the second restart");
    assert_eq!((after.active_revision, &after.parts[0].hash, after.pending_revision), (taken.active_revision, &taken.parts[0].hash, None), "the restarted adapter put another revision in place of the one the engine ran");
    assert_eq!(server_intent(&db, third).await, ("acknowledged".to_owned(), false, 2));
    assert_eq!(server_revision(&db, third).await, ("active".to_owned(), Some(taken.active_revision as i64), Some(taken.parts[0].hash.clone())));
    assert_eq!((hosting.sensitivity(&server).await, hosting.blocked_server(&server).await.as_ref(), unsettled().await), (Ok(held), Ok(&list), 0));

    // The server's list as it was, as an ordinary change: in force when it is answered.
    let back = hosting.blocked_server_set(&server, &held_list).await.expect("the server's list as it was");
    assert_eq!(back.state, RevisionState::Active);
    let end = engine.status(Reach::Server(&proof)).await.expect("status at the end");
    result("server-intent", &json!({"restart": {"serverRevision": first, "engineBefore": before.active_revision, "engineAfter": restarted.active_revision, "asked": 1},
        "lostAnswer": {"serverRevision": second, "engineApplied": applied.active_revision, "engineAfterReplay": replayed.active_revision, "asked": 2},
        "lostAnswerThenRestart": {"serverRevision": third, "engineApplied": taken.active_revision, "engineAfterReplay": after.active_revision, "asked": 2},
        "activeRevision": end.active_revision, "hash": end.parts[0].hash}));
}

/// 8c-4, compensation. Engine A refuses a change of the server that Mail committed, and Mail takes it back: the value
/// before is in Mail's tables and is what the engine runs, the revision is refused and was never in force, and the
/// intent is closed. The refusal is one Engine A really gives for a change of the server that Mail's own checks
/// admit: a conflict, because its ledger holds the intent's identifier for other content. (Engine A answers a revision
/// that a program's checker refuses, or that it can not stage, as unavailable; Mail keeps such a change and asks
/// again, and does not take it back. That is not this case.) Mail stops after it committed the change and before it
/// asked, which is the only way a case can know the identifier before the engine is asked.
#[tokio::test]
#[ignore = "needs the Engine A harness (tests/engine-a.sh)"]
async fn a_change_of_the_server_that_engine_a_refuses_is_taken_back() {
    let db = database().await;
    let sealer = Sealer::new(&[7; 32]).expect("a key");
    let server = AdmittedServer::synthetic("org-live-server", Uuid::new_v4());
    let proof = ServerChecked::synthetic(Uuid::new_v4());
    let adapter = || { let engine = Arc::new(EngineA::new(binding(), generous(), None, 1000).introduced_as(PEER)); engine.attach(&db); engine };
    let unsettled = || async { sqlx::query_scalar::<_, i64>("SELECT count(*) FROM hosting_server_intent WHERE state='pending'").fetch_one(&db).await.expect("the server's intents") };
    let rendered = |engine: Arc<EngineA>| async move {
        let inner = engine.inner.lock().await;
        (inner.model.settings(&engine.binding.deployment, engine.limits).map(|settings| render::render(&settings).expect("renders").hash()).expect("settings"), inner.model.sensitivity, inner.model.blocked.clone())
    };

    // What the cases before left is settled first, and the engine runs what Mail's tables say.
    let engine = adapter();
    // A case before this one cut a workload off the test network or killed one.
    prepared(&engine).await;
    let hosting = Hosting::new(&db, Some(&*engine), &sealer);
    let _ = hosting.reconcile().await;
    assert_eq!(unsettled().await, 0, "an earlier case left an intent of the server that can not be settled");
    let (held, held_list) = (hosting.sensitivity(&server).await.expect("the sensitivity"), hosting.blocked_server(&server).await.expect("the server's list"));
    let wanted = if held == Sensitivity::Low { Sensitivity::High } else { Sensitivity::Low };
    // An adapter reads Mail's tables when it is first asked for a change, and not for its status. So it is asked for
    // one that changes no value (the server's list as it is): from here on its model is what the tables say, and it
    // does not read them again. Without this the adapter would read the committed change with the tables below.
    assert_eq!(hosting.blocked_server_set(&server, &held_list).await.map(|changed| changed.state), Ok(RevisionState::Active));
    let before = engine.status(Reach::Server(&proof)).await.expect("status before");
    assert!(in_force(&before, before.active_revision), "{before:?}");
    let engine_before = rendered(engine.clone()).await;
    assert_eq!((&engine_before.0, engine_before.1), (&before.parts[0].hash, held), "the engine does not run what Mail's tables say");

    // Mail commits the change and stops before it asks the engine: the new value is in Mail's tables as a target.
    hosting.breaking(Some(Step::AfterIntent));
    assert_eq!(hosting.sensitivity_set(&server, wanted).await, Err(Refused::Because(Refusal::Unavailable)));
    hosting.breaking(None);
    let revision = server_number(&db).await;
    assert_eq!((server_intent(&db, revision).await, server_revision(&db, revision).await, hosting.sensitivity(&server).await), (("pending".to_owned(), false, 0), ("target".to_owned(), None, None), Ok(wanted)));
    let id: Uuid = sqlx::query_scalar("SELECT id FROM hosting_server_intent WHERE revision=$1").bind(revision).fetch_one(&db).await.expect("the intent");
    let kept_before = || async { sqlx::query_scalar::<_, i64>("SELECT count(*) FROM hosting_server_intent_before WHERE id=$1").bind(id).fetch_one(&db).await.expect("the value before") };
    assert_eq!(kept_before().await, 1, "the value before is not kept with the intent");
    // The engine holds that identifier for other content, so the committed change is not the operation it knows.
    engine.inner.lock().await.ledger.seed_server(crate::engine::Intended { id, content: [0x5a; 32] }, Vec::new());

    // The reconciler asks. Engine A refuses, and Mail takes the change back.
    let _ = hosting.reconcile().await;
    assert_eq!((server_intent(&db, revision).await, server_revision(&db, revision).await), (("refused".to_owned(), false, 1), ("refused".to_owned(), None, None)), "the intent is not closed as refused, or its revision counts");
    assert_eq!((hosting.sensitivity(&server).await, hosting.blocked_server(&server).await.as_ref(), unsettled().await, kept_before().await), (Ok(held), Ok(&held_list), 0, 0), "the value before is not in Mail's tables again");
    let mut outcomes: Vec<String> = sqlx::query_scalar("SELECT outcome FROM mail_audit WHERE organization='org-live-server' AND action='hosting.sensitivity.set' AND revision=$1").bind(revision).fetch_all(&db).await.expect("the audit records");
    outcomes.sort();
    assert_eq!(outcomes, ["intent", "refused"]);
    // The engine runs the revision it ran, with the value before, and made no revision for the refused change.
    let refused = engine.status(Reach::Server(&proof)).await.expect("status after the refusal");
    assert!(in_force(&refused, before.active_revision), "{refused:?}");
    assert_eq!((refused.active_revision, &refused.parts[0].hash, refused.pending_revision, rendered(engine.clone()).await), (before.active_revision, &before.parts[0].hash, None, engine_before.clone()));
    // The reconciler again, and a restart with a new adapter that knows only Mail's tables: nothing is asked for,
    // the refused change is not replayed, and the engine still runs that revision.
    let _ = hosting.reconcile().await;
    drop(hosting);
    drop(engine);
    let engine = adapter();
    let hosting = Hosting::new(&db, Some(&*engine), &sealer);
    let _ = hosting.reconcile().await;
    let restarted = engine.status(Reach::Server(&proof)).await.expect("status after the restart");
    assert_eq!((restarted.active_revision, &restarted.parts[0].hash, restarted.pending_revision), (before.active_revision, &before.parts[0].hash, None));
    assert_eq!((server_intent(&db, revision).await, hosting.sensitivity(&server).await), (("refused".to_owned(), false, 1), Ok(held)));

    // The refused change holds nothing back: the same value, asked for as an ordinary change, is put in force under
    // the server's next revision. The new adapter reads Mail's tables for it, which hold the value before.
    let set = hosting.sensitivity_set(&server, wanted).await.expect("the change, asked for again");
    assert_eq!((set.state, set.revision as i64 > revision, engine.inner.lock().await.model.sensitivity), (RevisionState::Active, true, wanted));
    let moved = engine.status(Reach::Server(&proof)).await.expect("status after the change");
    assert!(in_force(&moved, moved.active_revision) && moved.active_revision > before.active_revision && moved.parts[0].hash != before.parts[0].hash, "{moved:?}");
    let back = hosting.sensitivity_set(&server, held).await.expect("the sensitivity as it was");
    assert_eq!(back.state, RevisionState::Active);
    let end = engine.status(Reach::Server(&proof)).await.expect("status at the end");
    assert!(in_force(&end, end.active_revision), "{end:?}");
    result("server-refusal", &json!({"serverRevision": revision, "refusedWith": "conflict", "asked": 1, "engineBefore": before.active_revision, "engineAfterRefusal": refused.active_revision,
        "engineAfterRestart": restarted.active_revision, "activeRevision": end.active_revision, "hash": end.parts[0].hash}));
}

/// 8c-6. A definite refusal of the real engine: a program's own checker refuses the revision that a change renders
/// to, before anything is switched. The adapter answers the hosting layer "invalid", and Mail takes the change back,
/// for the server and for an organization: the value before is in Mail's tables, the intent is closed and its
/// revision refused, the agents hold nothing of the refused revision and run what they ran, and the next change is
/// not held back. No value that Mail admits renders a revision a checker refuses, so the case has the adapter replace
/// one line of what it rendered (`CHECKER_REFUSES`: a boolean of the store that is no boolean); the checker, the
/// agent's answer and everything after it are the real ones.
#[tokio::test]
#[ignore = "needs the Engine A harness (tests/engine-a.sh)"]
async fn a_change_that_a_programs_checker_refuses_is_taken_back_and_holds_nothing_back() {
    let db = database().await;
    let sealer = Sealer::new(&[7; 32]).expect("a key");
    let organization = "org-live";
    let (server, who) = (AdmittedServer::synthetic("org-live-server", Uuid::new_v4()), Admitted::synthetic(organization, Uuid::new_v4()));
    let proof = ServerChecked::synthetic(Uuid::new_v4());
    let engine = Arc::new(EngineA::new(binding(), generous(), None, 1000).introduced_as(PEER));
    engine.attach(&db);
    let hosting = Hosting::new(&db, Some(&*engine), &sealer);
    let _ = hosting.reconcile().await;
    let unsettled = || async { sqlx::query_scalar::<_, i64>("SELECT (SELECT count(*) FROM hosting_server_intent WHERE state='pending') + (SELECT count(*) FROM hosting_intent WHERE organization=$1 AND state='pending')")
        .bind(organization).fetch_one(&db).await.expect("the intents") };
    assert_eq!(unsettled().await, 0, "an earlier case left an intent that can not be settled");
    let (held, held_list, own_list) = (hosting.sensitivity(&server).await.expect("the sensitivity"), hosting.blocked_server(&server).await.expect("the server's list"),
        hosting.blocked_organization(&who).await.expect("the organization's list"));
    let wanted = if held == Sensitivity::Low { Sensitivity::High } else { Sensitivity::Low };
    let other_list = vec![format!("checker-{}.test", &Uuid::new_v4().simple().to_string()[..12])];
    // The adapter reads Mail's tables with its first change, one of no value, and the engine runs what they say.
    assert_eq!(hosting.blocked_server_set(&server, &held_list).await.map(|changed| changed.state), Ok(RevisionState::Active));
    let before = engine.status(Reach::Server(&proof)).await.expect("status before");
    assert!(in_force(&before, before.active_revision), "{before:?}");
    let holds = || async { engine.binding.reports().await.map(|state| { let state = state.expect("an agent answers"); (state.loaded, state.current, state.staged, state.running) }) };
    let agents = holds().await;
    let model = || async { let inner = engine.inner.lock().await; (inner.model.sensitivity, inner.model.organizations.get(organization).map(|own| own.blocked.iter().map(|entry| entry.as_str().to_owned()).collect::<Vec<_>>()).unwrap_or_default()) };
    assert_eq!(model().await, (held, own_list.clone()));

    // From here on the store's checker refuses every revision the adapter renders.
    engine.spoil(Some(CHECKER_REFUSES));
    // The server.
    assert_eq!(hosting.sensitivity_set(&server, wanted).await, Err(Refused::Because(Refusal::Invalid)));
    let revision = server_number(&db).await;
    let refused_revision: i64 = sqlx::query_scalar("SELECT max(revision) FROM hosting_server_revision").fetch_one(&db).await.expect("the server's revisions");
    assert_eq!((server_intent(&db, refused_revision).await, server_revision(&db, refused_revision).await), (("refused".to_owned(), false, 1), ("refused".to_owned(), None, None)));
    assert_eq!((hosting.sensitivity(&server).await, hosting.blocked_server(&server).await.as_ref()), (Ok(held), Ok(&held_list)), "the value before is not in Mail's tables again");
    let mut outcomes: Vec<String> = sqlx::query_scalar("SELECT outcome FROM mail_audit WHERE organization='org-live-server' AND action='hosting.sensitivity.set' AND revision=$1").bind(refused_revision).fetch_all(&db).await.expect("the audit records");
    outcomes.sort();
    assert_eq!(outcomes, ["intent", "refused"]);
    // An organization.
    assert_eq!(hosting.blocked_organization_set(&who, &other_list).await, Err(Refused::Because(Refusal::Invalid)));
    let own: (String, bool, i32, String) = sqlx::query_as("SELECT i.state, i.outstanding, i.attempts, r.state FROM hosting_intent i JOIN hosting_revision r ON r.organization=i.organization AND r.revision=i.revision
        WHERE i.organization=$1 ORDER BY i.revision DESC LIMIT 1").bind(organization).fetch_one(&db).await.expect("the organization's last intent");
    assert_eq!((own, hosting.blocked_organization(&who).await.as_ref()), (("refused".to_owned(), false, 1, "refused".to_owned()), Ok(&own_list)));
    // Nothing changed at the engine: the revision in force, what each agent holds (nothing of a refused revision is
    // staged), the programs running, and the adapter's model.
    let after = engine.status(Reach::Server(&proof)).await.expect("status after the refusals");
    assert!(in_force(&after, before.active_revision), "{after:?}");
    assert_eq!((after.active_revision, &after.parts[0].hash, after.pending_revision, holds().await, model().await, unsettled().await), (before.active_revision, &before.parts[0].hash, None, agents, (held, own_list.clone()), 0));

    // The checker takes what the adapter renders again. Neither refused change holds anything back: the same two
    // changes, asked for again, are put in force.
    engine.spoil(None);
    let set = hosting.sensitivity_set(&server, wanted).await.expect("the sensitivity, asked for again");
    let listed = hosting.blocked_organization_set(&who, &other_list).await.expect("the organization's list, asked for again");
    assert_eq!((set.state, listed.state, model().await), (RevisionState::Active, RevisionState::Active, (wanted, other_list.clone())));
    let moved = engine.status(Reach::Server(&proof)).await.expect("status after the changes");
    assert!(in_force(&moved, moved.active_revision) && moved.active_revision > before.active_revision && moved.parts[0].hash != before.parts[0].hash, "{moved:?}");
    // And back to what the cases after this one expect.
    assert_eq!(hosting.sensitivity_set(&server, held).await.map(|changed| changed.state), Ok(RevisionState::Active));
    assert_eq!(hosting.blocked_organization_set(&who, &own_list).await.map(|changed| changed.state), Ok(RevisionState::Active));
    let end = engine.status(Reach::Server(&proof)).await.expect("status at the end");
    result("checker-refusal", &json!({"refusedBy": "dovecot", "answeredAs": "invalid", "serverRevision": refused_revision, "serverRevisionNow": revision, "engineBefore": before.active_revision,
        "engineAfterRefusals": after.active_revision, "activeRevision": end.active_revision, "hash": end.parts[0].hash}));
}

// E-8 and E-28 on Compose: a setting whose change forbids what the value before allowed, probed every 200 ms from
// before the change until 10 seconds after it. The settings are the blocked senders of the three levels: before the
// change the sender's mail reaches the inbox, afterwards it must be filed in Junk. The probe hands its mail to the
// transport itself, as the peer does, and not through the adapter's own deferral, so that what is seen is what the
// programs do. A program that is stopped takes nothing, and that is not the setting at work: what the three agents
// report (running under a lease, and how often the lease lapsed) is sampled beside the probe and reported apart,
// and a case passes only if mail of the blocked sender was seen filed in Junk by a store that ran.

/// Review of pull request 56, first finding (piece 8c-21), against the real programs. The transport takes a message
/// for a mailbox while the store is off the test network, and keeps it, for the mailbox's identifier (`render`). The
/// store comes back; before the transport tries again the mailbox is retired (its credential revoked, the mailbox and
/// its domain removed), another organization adds the domain and gets the address for a new mailbox at once, while
/// the transport still holds the message. The transport tries again: the store knows no such mailbox and the message
/// is returned (the harness reads that in the transport's log). The new mailbox holds nothing of the old message, the
/// new organization can not ask about the old delivery, and mail from then on is the new holder's.
#[tokio::test]
#[ignore = "needs the Engine A harness (tests/engine-a.sh)"]
async fn mail_queued_for_a_removed_mailbox_is_not_delivered_to_a_new_holder_of_its_address() {
    const ADDRESS: &str = "olivia@reuse.test";
    let db = database().await;
    let engine = Arc::new(EngineA::new(binding(), generous(), None, 1000).introduced_as(PEER));
    engine.attach(&db);
    let keeping = tokio::spawn(EngineA::keeping(Arc::downgrade(&engine)));
    prepared(&engine).await;
    let sealer = Sealer::new(&[7; 32]).expect("a key");
    let hosting = Hosting::new(&db, Some(&*engine), &sealer);
    let (first_who, second_who) = (Admitted::synthetic("org-reuse-first", Uuid::new_v4()), Admitted::synthetic("org-reuse-second", Uuid::new_v4()));
    let first = side(&hosting, &db, &sealer, &first_who, "org-reuse-first", "reuse.test", ADDRESS).await;
    let queued = || async { engine.binding.ask(Program::Postfix, &Request::Queue {}, Duration::from_secs(20)).await.and_then(|answer| answer.queued) };
    // Every change of an organization in force, however long the engine takes to confirm it.
    let settled = |who: &'static str| { let (hosting, db) = (&hosting, &db); async move {
        let waited = Instant::now();
        loop {
            let _ = hosting.reconcile_of(who).await;
            let open: i64 = sqlx::query_scalar("SELECT (SELECT count(*) FROM hosting_intent WHERE organization=$1 AND state='pending') + (SELECT count(*) FROM hosting_revision WHERE organization=$1 AND state IN ('target','pending'))
                + (SELECT count(*) FROM hosted_credential WHERE organization=$1 AND revoked_at IS NOT NULL AND confirmed_at IS NULL)").bind(who).fetch_one(db).await.expect("Mail's record");
            if open == 0 { return }
            assert!(waited.elapsed() < Duration::from_secs(180), "{who}: {open} changes are not in force");
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    } };
    let whole = |what: &'static str| { let (engine, who) = (&engine, &first_who); async move {
        let waited = Instant::now();
        loop {
            if engine.status(Reach::Organization(who.proof())).await.is_ok_and(|status| in_force(&status, status.active_revision)) { return }
            assert!(waited.elapsed() < Duration::from_secs(180), "{what}: the engine is not whole");
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    } };

    // The store is away. The transport takes the message and keeps it.
    asked("partition-store").await;
    let receipt = engine.receive(&Inbound { sender: Some("peer@peer.test".into()), recipients: vec![ADDRESS.into()], message: message("peer@peer.test", "For the first holder of the address") }).await
        .expect("the transport takes mail while the store is away");
    assert!(receipt.recipients.len() == 1 && receipt.recipients[0].outcome == Accepted::Accepted && receipt.recipients[0].deliveries.len() == 1, "{receipt:?}");
    let old = receipt.recipients[0].deliveries[0];
    hosting.delivery_record(first.mailbox, old, None).await.expect("the delivery is recorded for the mailbox that holds the address");
    asked("put-off").await;
    asked("heal-store").await;
    whole("after the store came back").await;
    let waiting = queued().await.expect("the transport's queue is counted");
    assert!(waiting >= 1, "the message did not wait in the transport, so this case shows nothing");
    assert_eq!(filed(&engine, ADDRESS, &first.secret, old, Duration::ZERO).await, None, "the message was delivered before the mailbox was retired, so this case shows nothing");

    // The mailbox is retired and the domain changes hands, before the transport tries again.
    let _ = hosting.credential_revoke(&first_who, first.mailbox.0, first.credential.0).await.expect("the revocation is recorded");
    settled("org-reuse-first").await;
    let _ = hosting.mailbox_remove(&first_who, first.mailbox.0).await.expect("the removal is recorded");
    settled("org-reuse-first").await;
    let _ = hosting.domain_remove(&first_who, "reuse.test").await.expect("the domain's removal is recorded");
    settled("org-reuse-first").await;
    let account = member(&db, "org-reuse-second").await;
    let _ = hosting.domain_add(&second_who, "reuse.test").await.expect("the domain, for the second organization");
    let _ = hosting.domain_verify(&second_who, &DnsProof::synthetic("reuse.test")).await.expect("verified");
    settled("org-reuse-second").await;
    // The address is free at once, while the transport still holds the message for the first mailbox.
    let held = queued().await.expect("the transport's queue is counted");
    assert!(held >= 1, "the transport delivered or returned the message by itself before the address was given away, so this case shows nothing");
    let waited = Instant::now();
    let (new, created) = loop {
        match hosting.mailbox_create(&second_who, ADDRESS, account).await {
            Ok(made) => break made,
            // The engine is busy with something else for a moment. A conflict would be the address held back, and fails.
            Err(Refused::Because(Refusal::Deferred | Refusal::Unavailable)) => {}
            Err(other) => panic!("the address of the removed mailbox: {other:?}"),
        }
        assert!(waited.elapsed() < Duration::from_secs(120), "the address of the removed mailbox could not be asked for");
        tokio::time::sleep(Duration::from_millis(500)).await;
    };
    assert_ne!(new, first.mailbox);
    settled("org-reuse-second").await;
    let issued = hosting.credential_issue(&second_who, new.0).await.expect("a credential for the new mailbox");
    settled("org-reuse-second").await;
    let secret = sealer.open(&issued.sealed, "org-reuse-second", account, new.0).expect("the sealed credential opens");
    assert_eq!(filed(&engine, ADDRESS, &secret, old, Duration::ZERO).await, None, "mail accepted for the first holder was delivered to the new holder of the address");
    // The transport tries again, with the new mailbox in force: the store refuses the first mailbox's identifier and the
    // message goes back to its sender. The harness reads that in the transport's log, and fails the run if it is not there.
    let returned = Instant::now();
    asked(&format!("returned-{ADDRESS}")).await;
    // The new holder has nothing of the old message, now or a little later, and can not ask about it.
    assert_eq!(filed(&engine, ADDRESS, &secret, old, Duration::from_secs(10)).await, None, "mail accepted for the first holder was delivered to the new holder of the address");
    let mut imap = signed_in(&engine, ADDRESS, &secret).await.expect("the new holder signs in");
    assert_eq!(tokens(&mut imap).await, Vec::new(), "the new mailbox is not empty");
    refused_as!("the old delivery, for the second organization", hosting.diagnose(&second_who, old.0).await, Refused::Because(Refusal::NotFound));
    // The first holder's credential opens nothing.
    assert!(signed_in(&engine, ADDRESS, &first.secret).await.is_none(), "the first holder's credential opens the new mailbox");
    // Mail from here on is the new holder's.
    let receipt = engine.receive(&Inbound { sender: Some("peer@peer.test".into()), recipients: vec![ADDRESS.into()], message: message("peer@peer.test", "For the new holder of the address") }).await.expect("the transport is reached");
    assert_eq!(receipt.recipients[0].outcome, Accepted::Accepted, "{receipt:?}");
    let folder = filed(&engine, ADDRESS, &secret, receipt.recipients[0].deliveries[0], Duration::from_secs(60)).await;
    assert_eq!(folder, Some(Folder::Inbox), "mail for the new holder was not delivered");
    assert_eq!(tokens(&mut imap).await.len(), 1);
    keeping.abort();
    result("address-reuse", &json!({"queuedWhenTheStoreCameBack": waiting, "queuedWhenTheAddressWasGivenAway": held,
        "askedToReturnForMs": returned.elapsed().as_millis() as u64, "newMailboxCreated": format!("{:?}", created.state), "oldMessageInTheNewMailbox": false}));
}

/// The two mailboxes of the restore rehearsal (E-22, piece 8c-26): organization, domain, address.
const RESTORED: [(&str, &str, &str); 2] = [("org-restore-first", "restore.test", "olivia@restore.test"), ("org-restore-second", "restore-second.test", "noah@restore-second.test")];
/// What the member's own session shows of a mailbox, for the items of move step 4 of PRD 0093: the folders, the
/// subscriptions, and of each folder the UID validity, the next UID and each message's UID, flags, keywords, date,
/// size and hash.
async fn picture(engine: &EngineA, address: &str, secret: &Credential) -> Value {
    // `* LIST (marks) "." name`: a name may hold spaces, so it is what follows the separator, not the last word.
    fn named_in(line: &str) -> Option<String> { Some(line.split_once(") ")?.1.trim_end().split_once(' ')?.1.trim_matches('"').to_owned()) }
    let mut imap = signed_in(engine, address, secret).await.expect("the member signs in");
    let (mut named, mut levels) = (Vec::new(), Vec::new());
    for listing in ["LIST", "LSUB"] {
        let (taken, pieces) = imap.command(&format!("{listing} \"\" \"*\"")).await.expect("the store answers");
        assert!(taken, "{listing} was refused");
        let mut names: Vec<String> = pieces.iter().filter_map(|piece| match piece {
            mailer::Piece::Line(line) => named_in(line.strip_prefix(&format!("* {listing} "))?),
            mailer::Piece::Literal(_) => None,
        }).collect();
        names.sort();
        named.push(names);
        // A level that only holds other folders is listed, and has no messages to ask for.
        if listing == "LIST" {
            levels = pieces.iter().filter_map(|piece| match piece {
                mailer::Piece::Line(line) => {
                    let line = line.trim_end();
                    let marks = line.split(')').next()?.to_ascii_lowercase();
                    (marks.contains("\\noselect") || marks.contains("\\nonexistent")).then(|| named_in(line)).flatten()
                }
                mailer::Piece::Literal(_) => None,
            }).collect::<Vec<_>>();
        }
    }
    let mut folders = BTreeMap::new();
    for name in named[0].iter().filter(|name| !levels.contains(name)) {
        let (taken, pieces) = imap.command(&format!("STATUS \"{name}\" (UIDVALIDITY UIDNEXT)")).await.expect("the store answers");
        assert!(taken, "STATUS of {name} was refused");
        let status = pieces.iter().find_map(|piece| match piece { mailer::Piece::Line(line) => line.rsplit_once('(').map(|(_, numbers)| numbers.to_owned()), _ => None }).expect("a status");
        let number = |item: &str| status.split(item).nth(1).and_then(|rest| rest.trim_start().split([' ', ')']).next()).and_then(|number| number.parse::<u32>().ok()).unwrap_or_else(|| panic!("{item} of {name}: {status}"));
        assert!(imap.command(&format!("EXAMINE \"{name}\"")).await.expect("the store answers").0, "{name} can not be read");
        let (taken, pieces) = imap.command("UID FETCH 1:* (FLAGS INTERNALDATE RFC822.SIZE BODY.PEEK[])").await.expect("the store answers");
        assert!(taken, "the messages of {name} can not be read");
        let (mut messages, mut line) = (Vec::new(), None);
        for piece in &pieces {
            match piece {
                mailer::Piece::Line(text) => line = Some(text),
                mailer::Piece::Literal(bytes) => {
                    let head = line.take().expect("a line before the message");
                    let item = |item: &str, end: char| head.split_once(item).and_then(|(_, rest)| rest.split(end).next()).unwrap_or_else(|| panic!("{item} in {head}")).to_owned();
                    let mut flags: Vec<String> = item("FLAGS (", ')').split_whitespace().filter(|flag| *flag != "\\Recent").map(str::to_owned).collect();
                    flags.sort();
                    let hash = ring::digest::digest(&ring::digest::SHA256, bytes).as_ref().iter().map(|byte| format!("{byte:02x}")).collect::<String>();
                    messages.push(json!({"uid": item("UID ", ' ').parse::<u32>().expect("a UID"), "flags": flags, "date": item("INTERNALDATE \"", '"'), "size": item("RFC822.SIZE ", ' '), "sha256": hash}));
                }
            }
        }
        folders.insert(name.clone(), json!({"uidValidity": number("UIDVALIDITY"), "uidNext": number("UIDNEXT"), "messages": messages}));
    }
    json!({"subscribed": named[1], "folders": folders})
}
/// Waits until the three programs run one revision and Mail knows it.
async fn whole(engine: &EngineA, organization: &str, what: &str) {
    let waited = Instant::now();
    loop {
        if engine.status(Reach::Organization(&checked(organization))).await.is_ok_and(|status| in_force(&status, status.active_revision)) { return }
        assert!(waited.elapsed() < Duration::from_secs(180), "{what}: the engine is not whole");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}
async fn handed(engine: &EngineA, recipients: &[&str], subject: &str) -> Vec<DeliveryId> {
    let receipt = engine.receive(&Inbound { sender: Some("peer@peer.test".into()), recipients: recipients.iter().map(|&address| address.into()).collect(), message: message("peer@peer.test", subject) }).await
        .expect("the transport takes the message");
    assert!(receipt.recipients.len() == recipients.len() && receipt.recipients.iter().all(|one| one.outcome == Accepted::Accepted && one.deliveries.len() == 1), "{receipt:?}");
    receipt.recipients.iter().map(|one| one.deliveries[0]).collect()
}

/// A member's message of which one recipient had it at the backup and two were outstanding (E-22). The synthetic peer
/// puts off every recipient that begins with "later-" until the harness lets it take them.
const OUTSTANDING: &str = "One delivered and two outstanding";
const THREE: [&str; 3] = ["first@peer.test", "later-second@peer.test", "later-third@peer.test"];
/// Everyone the peer has the message for, once for each time it received it, in order.
fn reached(subject: &str) -> Vec<String> {
    let mut found: Vec<String> = kept_by_the_peer(subject).iter().flat_map(|record| record["recipients"].as_array().expect("recipients").iter().map(|one| one.as_str().expect("an address").to_owned()).collect::<Vec<_>>()).collect();
    found.sort();
    found
}

/// E-22, first step (piece 8c-26), before the restore. Two organizations with a mailbox each. The members file, mark,
/// remove and keep messages. A message to both waits in the transport, taken while the store was away. Then the
/// harness takes a backup of the queue, the mailboxes and Mail's database. After it the installation goes on and
/// differs from the backup: the waiting message is delivered, another arrives, one is removed and a folder is made.
/// What the mailboxes were at the backup is left for the case after the restore.
#[tokio::test]
#[ignore = "needs the Engine A harness (tests/engine-a.sh)"]
async fn an_installation_is_backed_up_with_mail_waiting_and_goes_on() {
    let db = database().await;
    let keys = Arc::new(FixtureKeys { secrets: Mutex::new(BTreeMap::new()) });
    let engine = Arc::new(EngineA::new(binding(), generous(), Some(keys.clone()), 1000).introduced_as(PEER));
    engine.attach(&db);
    let keeping = tokio::spawn(EngineA::keeping(Arc::downgrade(&engine)));
    prepared(&engine).await;
    let sealer = Sealer::new(&[7; 32]).expect("a key");
    let hosting = Hosting::new(&db, Some(&*engine), &sealer);
    let who = RESTORED.map(|(organization, _, _)| Admitted::synthetic(organization, Uuid::new_v4()));
    let mut sides = Vec::new();
    for (who, (organization, domain, address)) in who.iter().zip(RESTORED) { sides.push(side(&hosting, &db, &sealer, who, organization, domain, address).await) }
    // A mailbox that nobody uses: Mail has it, and the store has made no directory for it.
    let nobody = Admitted::synthetic("org-restore-unused", Uuid::new_v4());
    let unused = side(&hosting, &db, &sealer, &nobody, "org-restore-unused", "restore-unused.test", "unused@restore-unused.test").await;
    for (at, side) in sides.iter().enumerate() {
        for number in 1..=3 {
            let delivered = handed(&engine, &[side.address], &format!("Message {number}")).await;
            assert_eq!(filed(&engine, side.address, &side.secret, delivered[0], Duration::from_secs(60)).await, Some(Folder::Inbox));
        }
        let mut imap = signed_in(&engine, side.address, &side.secret).await.expect("the member signs in");
        for command in ["CREATE \"Archive\"", "SUBSCRIBE \"Archive\"", "SELECT INBOX", "UID COPY 1 \"Archive\"", "UID STORE 2 +FLAGS (\\Flagged \\Answered $Kept)", "UID STORE 3 +FLAGS (\\Deleted)", "EXPUNGE"].iter().take(if at == 0 { 7 } else { 5 }) {
            assert!(imap.command(command).await.expect("the store answers").0, "{command}");
        }
        imap.append("Archive", Duration::ZERO).await.expect("the store keeps a message of the member's own");
    }
    let queued = || async { engine.binding.ask(Program::Postfix, &Request::Queue {}, Duration::from_secs(20)).await.and_then(|answer| answer.queued) };
    // A member's message to three recipients elsewhere: their server takes one of them and puts the other two off.
    keys.secrets.lock().expect("secrets").insert(sides[0].mailbox, sides[0].secret.expose().to_owned());
    let mail = Outbound { mailbox: sides[0].mailbox, sender: Address::parse(sides[0].address).expect("an address"), recipients: THREE.map(|to| Address::parse(to).expect("an address")).to_vec(), message: message(sides[0].address, OUTSTANDING) };
    engine.submit(&checked(sides[0].organization), &mail).await.expect("the transport takes the member's message");
    let waited = Instant::now();
    while reached(OUTSTANDING).is_empty() { assert!(waited.elapsed() < Duration::from_secs(90), "the peer did not receive the message for the first recipient"); tokio::time::sleep(Duration::from_millis(250)).await; }
    assert_eq!(reached(OUTSTANDING), [THREE[0]]);
    asked("partition-store").await;
    let waiting = handed(&engine, &[sides[0].address, sides[1].address], "Waiting at the backup").await;
    // Not before the transport has tried it: a first attempt that is still under way when the store is back would file the
    // message while the picture is taken or the backup begins.
    asked("put-off").await;
    asked("heal-store").await;
    whole(&engine, sides[0].organization, "after the store came back").await;
    let mut pictures = Vec::new();
    for side in &sides { pictures.push(picture(&engine, side.address, &side.secret).await) }
    let held = queued().await.expect("the transport's queue is counted");
    assert!(held >= 2, "the two messages did not both wait at the backup: {held}");
    asked("backup-all").await;
    whole(&engine, sides[0].organization, "after the backup").await;
    let at_backup = engine.status(Reach::Organization(&checked(sides[0].organization))).await.expect("status").active_revision;

    // The installation goes on.
    asked("flush-transport").await;
    for (side, delivery) in sides.iter().zip(&waiting) { assert_eq!(filed(&engine, side.address, &side.secret, *delivery, Duration::from_secs(120)).await, Some(Folder::Inbox), "the waiting message was not delivered in the installation that was backed up") }
    let later = handed(&engine, &[sides[0].address], "After the backup").await;
    assert_eq!(filed(&engine, sides[0].address, &sides[0].secret, later[0], Duration::from_secs(60)).await, Some(Folder::Inbox));
    let mut imap = signed_in(&engine, sides[0].address, &sides[0].secret).await.expect("the member signs in");
    for command in ["CREATE \"Later\"", "SELECT INBOX", "UID STORE 2 +FLAGS (\\Deleted)", "EXPUNGE"] { assert!(imap.command(command).await.expect("the store answers").0, "{command}") }
    assert_ne!(picture(&engine, sides[0].address, &sides[0].secret).await, pictures[0], "the installation does not differ from its backup, so the restore shows nothing");
    keeping.abort();
    result("restore-before", &json!({"queued": held, "revision": at_backup, "unused": unused.mailbox.0, "waiting": waiting.iter().map(|delivery| delivery.0).collect::<Vec<_>>(), "pictures": pictures,
        "credentials": sides.iter().map(|side| side.secret.expose().to_owned()).collect::<Vec<_>>()}));
}

/// E-22, first step, after the restore: the volumes were emptied and hold the backup's queue and mailboxes, no revision,
/// and Mail's database is the backup's. Mail renders the revision from its tables and puts it in force. The queue is on
/// hold (piece 8c-30): asked to try again, and after a kill, the transport delivers nothing of it, and each mailbox
/// agrees with the backup on every item of `picture`. Mail lists the outstanding recipients and the mailboxes that one
/// side has. After the release each outstanding recipient has the message once, and the one that had it before the
/// backup gets nothing.
#[tokio::test]
#[ignore = "needs the Engine A harness (tests/engine-a.sh)"]
async fn a_restored_installation_holds_every_mailbox_as_it_was_at_the_backup() {
    let before: Value = serde_json::from_slice(&std::fs::read(PathBuf::from(variable("FP_ENGINE_A_OUT")).join("restore-before.json")).expect("what the case before left")).expect("JSON");
    let db = database().await;
    let engine = Arc::new(EngineA::new(binding(), generous(), None, 1000).introduced_as(PEER));
    engine.attach(&db);
    let keeping = tokio::spawn(EngineA::keeping(Arc::downgrade(&engine)));
    let ready_after = prepared(&engine).await;
    whole(&engine, RESTORED[0].0, "after the restore").await;
    let sealer = Sealer::new(&[7; 32]).expect("a key");
    let hosting = Hosting::new(&db, Some(&*engine), &sealer);
    // Mail's record and the engine agree again: every change of the backup is recorded in force, in the revision made
    // from it, but for one. The last change of each organization here is a credential's, which Mail never asks for
    // again and which no later revision of the organization proves, so it stays recorded as pending until the
    // organization's next change, below, although the store takes the credential. That is a limit of Mail's record
    // (PRD 0093, piece 8c-26), stated and not passed over: anything else that is not in force fails here.
    let open = |organization: &'static str| { let db = db.clone(); async move {
        sqlx::query_scalar::<_, String>("SELECT operation FROM hosting_revision WHERE organization=$1 AND state NOT IN ('active','refused') ORDER BY revision").bind(organization).fetch_all(&db).await.expect("the revisions")
    } };
    for (organization, _, _) in RESTORED {
        let waited = Instant::now();
        loop {
            let _ = hosting.reconcile_of(organization).await;
            let now = open(organization).await;
            if now == ["hosting.credential.issue"] { break }
            assert!(waited.elapsed() < Duration::from_secs(120), "{organization}: not in force after the restore: {now:?}");
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
    let secrets: Vec<Credential> = (0..2).map(|at| Credential::from(before["credentials"][at].as_str().expect("a credential"))).collect();
    // The peer would take the two now, the transport is asked to try again, and it is killed once: nothing leaves.
    asked("peer-accepts-later").await;
    let listed = engine.restored().await.expect("Mail lists what is held");
    // On K3s the Mail binary itself is run beside this case, as an operator runs it beside the service: its two
    // commands are asked of the harness, which keeps what each printed.
    let commands = std::env::var_os("FP_ENGINE_A_COMMANDS").is_some();
    let command = |what: &'static str| async move {
        asked(&format!("command-{what}")).await;
        serde_json::from_slice::<Value>(&std::fs::read(PathBuf::from(variable("FP_ENGINE_A_OUT")).join(format!("command-{what}.json"))).expect("what the command printed")).expect("the command prints JSON")
    };
    if commands { assert_eq!(command("restored").await, json!(listed), "fp-mail engine-restored prints another list") }
    let outstanding = |found: &restored::Restored, sender: &str, wanted: &[&str]| found.held.iter().filter(|one| one.sender.address == sender && {
        let mut to: Vec<&str> = one.recipients.iter().map(|to| to.address.as_str()).collect();
        to.sort();
        to == wanted
    }).count();
    let both = { let mut both = RESTORED.map(|(_, _, address)| address); both.sort(); both };
    assert_eq!(outstanding(&listed, RESTORED[0].2, &THREE[1..]), 1, "the two outstanding recipients of the member's message, and not the first, are listed once: {:?}", listed.held);
    assert_eq!(outstanding(&listed, "peer@peer.test", &both), 1, "the two members' outstanding delivery is listed once, by their addresses: {:?}", listed.held);
    asked("flush-transport").await;
    asked("kill-transport").await;
    whole(&engine, RESTORED[0].0, "after the transport was killed with its queue on hold").await;
    asked("flush-transport").await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(engine.restored().await.expect("Mail lists what is held").held, listed.held, "the held queue changed before its release");
    assert_eq!(reached(OUTSTANDING), [THREE[0]], "a held message left before its release");
    for (at, (_, _, address)) in RESTORED.iter().enumerate() { assert_eq!(picture(&engine, address, &secrets[at]).await, before["pictures"][at], "{address}: the restored mailbox is not what the backup held") }
    // The mailboxes that one side has: the one nobody used, and none of the restored ones. The store also has
    // mailboxes of earlier cases that never were in Mail's tables.
    let unused: Uuid = before["unused"].as_str().and_then(|id| id.parse().ok()).expect("a mailbox");
    assert!(listed.in_mail_only.iter().any(|one| one.mailbox == unused && one.address == "unused@restore-unused.test"), "{:?}", listed.in_mail_only);
    assert!(!listed.in_mail_only.iter().any(|one| RESTORED.iter().any(|(_, _, address)| one.address == *address)), "{:?}", listed.in_mail_only);
    assert!(!listed.at_the_store_only.is_empty() && !listed.at_the_store_only.iter().any(|one| RESTORED.iter().any(|(organization, _, _)| one.directory.starts_with(&format!("{organization}/")))), "{:?}", listed.at_the_store_only);

    // A release of another list than the one on hold releases nothing.
    assert_eq!(engine.release_held(&"0".repeat(64)).await.err(), Some(restored::NotReleased::Changed));
    assert_eq!(engine.binding.ask(Program::Postfix, &Request::Release { review: "0".repeat(64) }, Duration::from_secs(20)).await.and_then(|answer| answer.refused), Some(wire::Why::NotReviewed), "the agent releases what nobody reviewed");
    assert_eq!(engine.restored().await.expect("Mail lists what is held").held, listed.held, "a refused release changed the queue");
    let released = if commands { command("release").await } else { json!(engine.release_held(&listed.review).await.expect("the operator releases the queue")) };
    assert_eq!(released["held"], json!(listed.held));
    assert!(engine.restored().await.expect("Mail lists what is held").held.is_empty());
    assert_eq!(engine.release_held(&listed.review).await.err(), Some(restored::NotReleased::Changed), "a second release of the same list");
    let recorded: Vec<(String, i64)> = sqlx::query_as("SELECT outcome, messages FROM hosting_operator_audit WHERE review=$1 ORDER BY id").bind(&listed.review).fetch_all(&db).await.expect("the installation's audit");
    assert_eq!(recorded, [("intent".to_owned(), listed.held.len() as i64), ("success".to_owned(), listed.held.len() as i64)]);
    for (organization, _, _) in RESTORED {
        let recorded: Vec<String> = sqlx::query_scalar("SELECT outcome FROM mail_audit WHERE organization=$1 AND action='hosting.queue.release' ORDER BY id").bind(organization).fetch_all(&db).await.expect("the audit");
        assert_eq!(recorded, ["intent", "success"], "{organization}");
    }
    asked("flush-transport").await;
    let waited = Instant::now();
    while reached(OUTSTANDING).len() < THREE.len() { assert!(waited.elapsed() < Duration::from_secs(120), "the outstanding recipients did not get the message: {:?}", reached(OUTSTANDING)); tokio::time::sleep(Duration::from_millis(500)).await; }
    for (at, (_, _, address)) in RESTORED.iter().enumerate() {
        let waiting = DeliveryId(before["waiting"][at].as_str().and_then(|id| id.parse().ok()).expect("a delivery"));
        assert_eq!(filed(&engine, address, &secrets[at], waiting, Duration::from_secs(120)).await, Some(Folder::Inbox), "{address}: the message that waited at the backup was not delivered");
    }
    let waited = Instant::now();
    while engine.binding.ask(Program::Postfix, &Request::Queue {}, Duration::from_secs(20)).await.and_then(|answer| answer.queued) != Some(0) {
        assert!(waited.elapsed() < Duration::from_secs(120), "the restored queue is not empty");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let mut compared = Vec::new();
    for (at, (_, _, address)) in RESTORED.iter().enumerate() {
        let mut now = picture(&engine, address, &secrets[at]).await;
        let was = &before["pictures"][at];
        let next = was["folders"]["INBOX"]["uidNext"].as_u64().expect("the next UID");
        // The one difference: the message that waited, once, with the UID that was next.
        let inbox = &mut now["folders"]["INBOX"];
        assert_eq!(inbox["uidNext"], json!(next + 1), "{address}: more or less than one message came after the backup");
        inbox["uidNext"] = json!(next);
        let last = inbox["messages"].as_array_mut().and_then(Vec::pop).expect("the message that waited");
        assert_eq!(last["uid"], json!(next));
        assert_eq!(&now, was, "{address}: the restored mailbox is not what the backup held");
        let folders = was["folders"].as_object().expect("folders");
        compared.push(json!({"address": address, "folders": folders.len(), "messages": folders.values().map(|folder| folder["messages"].as_array().map_or(0, Vec::len)).sum::<usize>()}));
    }
    // The next change of each organization is in force, and with it everything before it. The installation takes mail.
    let mut afterwards = Vec::new();
    for (organization, _, _) in RESTORED {
        let who = Admitted::synthetic(organization, Uuid::new_v4());
        let waited = Instant::now();
        let changed = hosting.blocked_organization_set(&who, &["pest@blocked-organization.test".to_owned()]).await.expect("a change after the restore");
        // "Pending" is an answer Mail may give when the revision could not be staged or switched everywhere. Mail's
        // recovery then asks again; the same reconciler is asked here, more often than the service does. The change must
        // come into force within the limit. The adapter's log says which program it was, and the harness shows it.
        if changed.state != RevisionState::Active { eprintln!("{organization}: the change after the restore was answered {:?} after {} ms; the leases: {:?}", changed.state, waited.elapsed().as_millis(), engine.leases()) }
        let mut answer = None;
        loop {
            let recorded: Option<String> = sqlx::query_scalar("SELECT state FROM hosting_revision WHERE organization=$1 AND revision=$2").bind(organization).bind(i64::try_from(changed.revision).expect("a number")).fetch_optional(&db).await.expect("the revision");
            assert!(recorded.as_deref() != Some("refused") && waited.elapsed() < Duration::from_secs(120), "{organization}: the change after the restore did not come into force in time: {recorded:?} after {} ms, the reconciler: {answer:?}", waited.elapsed().as_millis());
            if recorded.as_deref() == Some("active") { break }
            tokio::time::sleep(Duration::from_millis(500)).await;
            answer = Some(hosting.reconcile_of(organization).await);
        }
        afterwards.push(json!({"answered": changed.state, "inForceAfterMs": waited.elapsed().as_millis() as u64}));
        let _ = hosting.revisions_confirm(&who).await.expect("the revisions");
        assert_eq!(open(organization).await, Vec::<String>::new(), "{organization}: not in force after the next change");
    }
    // Looked at again at the end: each of the three has the message once, the first from before the backup.
    assert_eq!(reached(OUTSTANDING), THREE);
    let new = handed(&engine, &[RESTORED[0].2], "After the restore").await;
    assert_eq!(filed(&engine, RESTORED[0].2, &secrets[0], new[0], Duration::from_secs(60)).await, Some(Folder::Inbox));
    let revision = engine.status(Reach::Organization(&checked(RESTORED[0].0))).await.expect("status").active_revision;
    keeping.abort();
    result("restore", &json!({"compared": compared, "queuedAtTheBackup": before["queued"], "held": listed.held.len(), "outstanding": listed.held.iter().map(|one| one.recipients.len()).sum::<usize>(), "atTheStoreOnly": listed.at_the_store_only.len(), "inMailOnly": listed.in_mail_only.len(), "deliveredOnceToEach": 4, "revisionAtTheBackup": before["revision"], "revisionAfterTheRestore": revision, "firstRevisionInForceMs": ready_after, "theNextChanges": afterwards, "byTheCommandsOfTheBinary": commands}));
}

/// What came of one probe: the transport took the message, refused it, answered with a temporary error, or gave no
/// answer in 30 seconds.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Came { Taken, Refused, Deferred, Unanswered }
/// Each probe with the moment it began, the moment its answer was there, and the token that marks its message, which
/// is chosen before it is sent: a message the transport took without its answer arriving is judged too. The task ends with the number of probes
/// whose own task was lost (it panicked or was cancelled), which leave no note.
struct MailProbe { stop: Arc<AtomicBool>, seen: Arc<Mutex<Vec<(f64, f64, Came, Uuid)>>>, run: tokio::task::JoinHandle<usize> }
/// One message of the sender to the recipient every 200 ms, each in a session of its own, with the moment it began
/// and the moment the transport acknowledged it (or refused it, or the wait for an answer ended).
fn mail_probe(engine: &Arc<EngineA>, sender: &str, recipient: &str) -> MailProbe {
    let (stop, seen) = (Arc::new(AtomicBool::new(false)), Arc::new(Mutex::new(Vec::new())));
    let (engine, sender, recipient, stopped, noted) = (engine.clone(), sender.to_owned(), recipient.to_owned(), stop.clone(), seen.clone());
    let run = tokio::spawn(async move {
        let (mut attempts, mut number) = (Vec::new(), 0u32);
        while !stopped.load(Ordering::SeqCst) {
            number += 1;
            let (engine, sender, recipient, noted) = (engine.clone(), sender.clone(), recipient.clone(), noted.clone());
            attempts.push(tokio::spawn(async move {
                let (began, token) = (wall(), Uuid::new_v4());
                let mail = message_as(token, &sender, &format!("Probe {number} of {sender}")); // so the logs name it by its token
                let came = match tokio::time::timeout(Duration::from_secs(30), engine.hand_over_as(token, None, Some(&sender), &[recipient], &mail)).await {
                    Ok(Ok((_, receipt))) => match receipt.recipients[0].outcome { Accepted::Accepted => Came::Taken, Accepted::Refused => Came::Refused, Accepted::Deferred => Came::Deferred },
                    Ok(Err(Refusal::Deferred)) => Came::Deferred,
                    Ok(Err(Refusal::Invalid)) => Came::Refused,
                    _ => Came::Unanswered,
                };
                noted.lock().expect("the probe's notes").push((began, wall(), came, token));
            }));
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let mut lost = 0;
        for attempt in attempts { if attempt.await.is_err() { lost += 1 } }
        lost
    });
    MailProbe { stop, seen, run }
}
/// What each agent says of its program, four times a second: whether it runs under a lease, and its count of lapses.
/// None: the agent did not answer within a second and a half (a workload cut off the network does not).
type Sample = (f64, [Option<(bool, u64)>; 3]);
struct ProgramWatch { stop: Arc<AtomicBool>, samples: Arc<Mutex<Vec<Sample>>>, run: tokio::task::JoinHandle<()> }
fn program_watch(engine: &Arc<EngineA>) -> ProgramWatch {
    let (stop, samples) = (Arc::new(AtomicBool::new(false)), Arc::new(Mutex::new(Vec::new())));
    let (engine, stopped, noted) = (engine.clone(), stop.clone(), samples.clone());
    let run = tokio::spawn(async move {
        while !stopped.load(Ordering::SeqCst) {
            let at = wall();
            let ask = |program: Program| { let engine = engine.clone(); async move {
                engine.binding.ask(program, &wire::Request::Report {}, Duration::from_millis(1500)).await.map(|answer| answer.state).map(|state| (state.running && state.leased, state.lapses))
            } };
            let (transport, store, filter) = tokio::join!(ask(Program::Postfix), ask(Program::Dovecot), ask(Program::Rspamd));
            noted.lock().expect("the watch's notes").push((at, [transport, store, filter]));
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    });
    ProgramWatch { stop, samples, run }
}
/// For each program in a span: for how long it was reported as not running under a lease, for how long its agent
/// did not answer, how often its lease lapsed, and for how long nobody looked: a gap of more than half a second
/// between two samples, or at an end of the span, is no evidence that a program ran. And whether any of that
/// happened at all.
fn stopped_between(samples: &[Sample], from: f64, to: f64) -> (Value, bool) {
    let within: Vec<&Sample> = samples.iter().filter(|(at, _)| *at >= from && *at <= to).collect();
    let (mut programs, mut any) = (serde_json::Map::new(), false);
    for (index, name) in ["transport", "store", "filter"].into_iter().enumerate() {
        const LOOKED_WITHIN: f64 = 0.5;
        let (mut stopped, mut silent) = (0.0, 0.0);
        let ends = match (within.first(), within.last()) { (Some(first), Some(last)) => vec![first.0 - from, to - last.0], _ => vec![to - from] };
        let mut unwatched: f64 = ends.into_iter().filter(|gap| *gap > LOOKED_WITHIN).sum();
        for pair in within.windows(2) {
            let gap = pair[1].0 - pair[0].0;
            match pair[0].1[index] { None => silent += gap, Some((false, _)) => stopped += gap, Some((true, _)) => if gap > LOOKED_WITHIN { unwatched += gap } }
        }
        let counts: Vec<u64> = within.iter().filter_map(|(_, states)| states[index].map(|(_, lapses)| lapses)).collect();
        let lapses = counts.last().copied().unwrap_or(0).saturating_sub(counts.first().copied().unwrap_or(0));
        any |= stopped > 0.0 || silent > 0.0 || unwatched > 0.0 || lapses > 0;
        programs.insert(name.into(), json!({"stoppedMs": (stopped * 1000.0) as u64, "agentNotAnsweringMs": (silent * 1000.0) as u64, "notWatchedMs": (unwatched * 1000.0) as u64, "lapses": lapses}));
    }
    (Value::Object(programs), any)
}
/// How often each token is in the inbox and in Junk, read as the member, waiting until every wanted token is somewhere.
/// Only a look at both folders counts, and there must have been one: a folder that could not be read shows nothing.
async fn where_filed(engine: &EngineA, address: &str, secret: &Credential, wanted: &[Uuid], wait: Duration) -> BTreeMap<String, (usize, usize)> {
    let end = Instant::now() + wait;
    let mut last = None;
    loop {
        // A store that was stopped a moment ago may not answer yet: asked again until the time is over.
        if let Ok(mut imap) = engine.sign_in(address, secret).await {
            if let (Ok(inbox), Ok(junk)) = (imap.tokens("INBOX").await, imap.tokens("Junk").await) {
                let mut found: BTreeMap<String, (usize, usize)> = BTreeMap::new();
                for token in inbox { found.entry(token).or_default().0 += 1 }
                for token in junk { found.entry(token).or_default().1 += 1 }
                if wanted.iter().all(|token| found.contains_key(&token.to_string())) { return found }
                last = Some(found);
            }
        }
        if Instant::now() >= end { return last.expect("both folders of the mailbox were read at least once") }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}
/// A domain, a mailbox and a credential for the probes, made through the engine interface.
async fn probe_mailbox(engine: &EngineA, organization: &str, domain: &str, address: &str, secret: &Credential) -> MailboxId {
    let (who, mailbox) = (checked(organization), MailboxId(Uuid::new_v4()));
    let domain = Domain::parse(domain).expect("a domain");
    for change in [engine.domain_add(&who, &domain).await, engine.domain_verify(&who, &domain).await,
        engine.mailbox_create(&who, &Mailbox { id: mailbox, address: Address::parse(address).expect("an address"), account: Uuid::new_v4() }).await,
        engine.credential_issue(&who, mailbox, CredentialId(Uuid::new_v4()), secret).await] {
        assert_eq!(change.expect("the change is made").state, RevisionState::Active);
    }
    mailbox
}
/// The tokens of what is in no folder, for the harness: when the run fails it prints the logs' lines about them.
fn missing(tokens: &[Uuid]) {
    let left = PathBuf::from(variable("FP_ENGINE_A_OUT")).join("missing.txt");
    if tokens.is_empty() { let _ = std::fs::remove_file(left); return }
    std::fs::write(left, tokens.iter().map(|token| format!("{token}\n")).collect::<String>()).expect("the tokens are left");
}
/// What the transport holds of a sender, as it says it itself: for each message its queue ID, the queue, when it took
/// it and why it waits. None: the transport could not be asked.
async fn held_of(sender: &str) -> Option<Vec<String>> {
    let listed = PathBuf::from(variable("FP_ENGINE_A_OUT")).join("queue.jsonl");
    let _ = std::fs::remove_file(&listed);
    asked("show-queue").await;
    let text = std::fs::read_to_string(&listed).ok()?;
    let entries: Vec<Value> = text.lines().filter(|line| !line.trim().is_empty()).map(serde_json::from_str).collect::<Result<_, _>>().ok()?;
    Some(entries.iter().filter(|entry| entry["sender"] == sender)
        .map(|entry| format!("{} in the queue {} since {}: {}", entry["queue_id"], entry["queue_name"], entry["arrival_time"], entry["recipients"])).collect())
}
type Changing = Pin<Box<dyn Future<Output = Result<Change, Refusal>> + Send>>;
/// What the probe calls a setting: the spam sensitivity, or the blocked senders of a level.
fn probed_setting(level: &str) -> String { if level == "sensitivity" { "the spam sensitivity".to_owned() } else { format!("blocked senders, {level}") } }
/// The change under test: the sender is put on the blocked list of one level, which replaces the list before. Or the
/// sensitivity goes from low to medium, for a sender whose mail is spam at medium and not at low (doubtful.test, 6).
fn blocking(engine: &Arc<EngineA>, level: &'static str, organization: &'static str, mailbox: MailboxId, sender: &str) -> Changing {
    let (engine, entries) = (engine.clone(), vec![Entry::parse(sender).expect("an entry")]);
    Box::pin(async move {
        match level {
            "sensitivity" => { let who = ServerChecked::synthetic(Uuid::new_v4()); engine.spam_sensitivity_set(&who, Sensitivity::Medium).await }
            "server" => { let who = ServerChecked::synthetic(Uuid::new_v4()); engine.blocked_senders_set(Blocked::Server(&who), &entries).await }
            "organization" => { let who = checked(organization); engine.blocked_senders_set(Blocked::Organization(&who), &entries).await }
            _ => { let who = checked(organization); engine.blocked_senders_set(Blocked::Personal(&who, mailbox), &entries).await }
        }
    })
}
/// One setting in one situation. cut: None for an undisturbed rollout; the workload the harness cuts off the test
/// network after the switch began: "filter" (the rollout stops after the first program, the store) or "transport"
/// (after the second, the filter).
///
/// Held: before the change the sender's mail reached the inbox; no message that the transport took later than 5
/// seconds after the request is in the inbox; no message the transport took is in neither folder, and none is in
/// both (E-28: filed under two revisions of the setting); after the request a message of the sender was filed in
/// Junk, which only a store that runs the new value does. Reported and not held: how long each program was stopped
/// and how often its lease lapsed, what the probe got while that lasted, and messages that are in a folder twice
/// (the open copies of piece 8c-5, when a store is stopped inside a delivery).
async fn setting_probe(engine: &Arc<EngineA>, level: &'static str, cut: Option<&'static str>, sender: &str, address: &str, secret: &Credential, change: Changing) -> Value {
    let case = format!("{}, {}", probed_setting(level), cut.map_or("an undisturbed rollout".to_owned(), |part| format!("the rollout stopped by cutting off the {part}")));
    let server = ServerChecked::synthetic(Uuid::new_v4());
    prepared(engine).await;
    let (watch, probe) = (program_watch(engine), mail_probe(engine, sender, address));
    let taken_so_far = |probe: &MailProbe| probe.seen.lock().expect("the probe's notes").iter().filter(|(_, _, came, _)| *came == Came::Taken).count();
    let waited = Instant::now();
    while taken_so_far(&probe) < 8 {
        assert!(waited.elapsed() < Duration::from_secs(60), "{case}: the transport did not take the probe's mail before the change: {:?}", probe.seen.lock().expect("the probe's notes").iter().rev().take(5).collect::<Vec<_>>());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let requested;
    let (mut deferred, mut healed, mut completed, mut in_force_after, mut repeated, mut first_taken) = (Vec::new(), None, 0usize, None, 0u32, None);
    // How long each hand-over of deferred mail took that ended as unavailable, in milliseconds.
    let mut unavailable: Vec<u64> = Vec::new();
    let revision = match cut {
        None => {
            requested = wall();
            let change = change.await.unwrap_or_else(|refusal| panic!("{case}: the change was refused: {refusal:?}"));
            assert_eq!(change.state, RevisionState::Active, "{case}: an undisturbed change was answered {change:?}");
            in_force_after = Some(wall() - requested);
            change.revision
        }
        Some(part) => {
            // The switch begins (the revision before is renewed no more) and waits; the harness cuts the workload off; the switch goes on.
            *engine.binding.pause.lock().expect("the pause") = Duration::from_secs(120);
            requested = wall();
            let changing = tokio::spawn(change);
            let waited = Instant::now();
            while engine.binding.lease.granted().is_some() { assert!(waited.elapsed() < Duration::from_secs(120), "{case}: the switch did not begin"); tokio::time::sleep(Duration::from_millis(20)).await; }
            asked(&format!("partition-{part}")).await;
            *engine.binding.pause.lock().expect("the pause") = Duration::ZERO;
            let change = changing.await.expect("the change ends").unwrap_or_else(|refusal| panic!("{case}: the change was refused: {refusal:?}"));
            assert_eq!(change.state, RevisionState::Pending, "{case}: a rollout that did not reach every program was answered {change:?}");
            // What Mail is handed meanwhile, it defers.
            for number in 0..3 {
                let mail = Inbound { sender: Some("peer@peer.test".into()), recipients: vec![address.into()], message: message("peer@peer.test", &format!("Deferred by Mail {number}, {case}")) };
                let answer = engine.receive(&mail).await;
                assert!(matches!(answer, Err(Refusal::Deferred)), "{case}: mail handed to Mail during a partial rollout was answered {answer:?}");
                deferred.push(mail);
            }
            change.revision
        }
    };
    while wall() < requested + 10.0 { tokio::time::sleep(Duration::from_millis(100)).await; }
    if let Some(part) = cut {
        let back = asked(&format!("heal-{part}")).await;
        healed = Some(back);
        let waited = Instant::now();
        loop {
            let status = engine.status(Reach::Server(&server)).await.expect("status");
            if in_force(&status, revision) { break }
            assert!(waited.elapsed() < Duration::from_secs(180), "{case}: the pending revision was not put in force after the workload came back: {status:?}");
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        in_force_after = Some(wall() - back);
        let reported = Instant::now();
        // The mail Mail deferred is handed over again and delivered: as many as were deferred.
        // A transport that has just been started again, with the probe's sessions beside this one, may not answer the
        // first time (seen in the hosted run of 72d052c: unavailable, once, at the third rollout). A sender tries
        // again, and so does this: up to four times for a message, counted in the result. By the number and not by
        // the clock, because one hand-over can last as long as the adapter gives a session (a minute: hosted run of
        // 67a0229, a filter that did not answer at the end of the data), and a window of a minute was then over
        // after the first try. What is held is unchanged: every message is taken and filed.
        const HAND_OVERS_MOST: u32 = 4;
        for mail in &deferred {
            let mut tried = 0;
            let receipt = loop {
                // Reported as it happens, so that a failure says what each hand-over got and how long it took.
                // Nothing is held differently.
                tried += 1;
                let began = Instant::now();
                let got = engine.receive(mail).await;
                if got.as_ref().err() == Some(&Refusal::Unavailable) { unavailable.push(began.elapsed().as_millis() as u64) }
                eprintln!("{case}: hand-over of deferred mail, attempt {tried} of at most {HAND_OVERS_MOST} at {} ms after in force was reported: {} after {} ms", reported.elapsed().as_millis(),
                    match &got { Ok(receipt) => format!("{:?}", receipt.recipients.iter().map(|recipient| recipient.outcome).collect::<Vec<_>>()), Err(refusal) => format!("{refusal:?}") }, began.elapsed().as_millis());
                match got {
                    Ok(receipt) => break receipt,
                    Err(Refusal::Unavailable | Refusal::Deferred) if tried < HAND_OVERS_MOST => { repeated += 1; tokio::time::sleep(Duration::from_millis(500)).await }
                    Err(refusal) => {
                        let samples = watch.samples.lock().expect("the watch's notes").clone();
                        eprintln!("{case}: the programs since the workload came back, by the watch (stopped, agent not answering, lapses): {}; its last sample: {:?}; the agents now: {:?}",
                            stopped_between(&samples, back, wall()).0, samples.last(), engine.binding.reports().await.map(|state| state.map(|state| (state.running, state.leased, state.lapses))));
                        eprintln!("{case}: the last of the probe's hand-overs: {:?}", probe.seen.lock().expect("the probe's notes").iter().rev().take(8).collect::<Vec<_>>());
                        panic!("{case}: the mail Mail had deferred was not taken once the revision was in force: {refusal:?}")
                    }
                }
            };
            // How long after Mail reported the revision as in force everywhere the transport took mail from Mail.
            first_taken.get_or_insert(reported.elapsed().as_millis() as u64);
            assert_eq!(receipt.recipients[0].outcome, Accepted::Accepted, "{case}: {receipt:?}");
            if filed(engine, address, secret, receipt.recipients[0].deliveries[0], Duration::from_secs(120)).await.is_some() { completed += 1 }
        }
        assert_eq!(completed, deferred.len(), "{case}: mail that Mail deferred was lost");
        // The probe goes on for three seconds under the revision that is now in force everywhere.
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
    let end = wall();
    probe.stop.store(true, Ordering::SeqCst);
    watch.stop.store(true, Ordering::SeqCst);
    let lost = probe.run.await.expect("the probe ends");
    watch.run.await.expect("the watch ends");
    // A probe whose task was lost left no note: what it handed over would be judged by nobody.
    assert_eq!(lost, 0, "{case}: {lost} of the probe's hand-overs were lost (their task panicked or was cancelled), so what they delivered was not judged");
    let seen = probe.seen.lock().expect("the probe's notes").clone();
    let samples = watch.samples.lock().expect("the watch's notes").clone();
    // Of each message the transport took: when its hand-over began, when the transport acknowledged it, its token.
    let taken: Vec<(f64, f64, Uuid)> = seen.iter().filter(|(_, _, came, _)| *came == Came::Taken).map(|(began, answered, _, token)| (*began, *answered, *token)).collect();
    let wanted: Vec<Uuid> = taken.iter().map(|(_, _, token)| *token).collect();
    // A delivery that the store put off for a moment is tried again by the transport after 5 to 10 minutes only: not
    // before 300 seconds are over, and it looks through its queue every 300 seconds (Postfix's own values). That is
    // longer than this case waits. So for what is in neither folder after a minute the transport is asked first what
    // it holds, and is then made to try its whole queue again at once, up to three times. What comes then was held, and is
    // counted. How long the transport would have taken by itself is not measured: the time printed is the one until it
    // came after all, and one longer than the transport's own next attempt fails. A message that does not come at all fails
    // below. The tokens of what is missing are left for the harness, which prints the logs' lines about them.
    const OWN_NEXT_ATTEMPT: f64 = 600.0;
    let absent = |found: &BTreeMap<String, (usize, usize)>| taken.iter().filter(|(_, _, token)| !found.contains_key(&token.to_string())).copied().collect::<Vec<(f64, f64, Uuid)>>();
    let mut open = absent(&where_filed(engine, address, secret, &wanted, Duration::from_secs(60)).await);
    let mut held_until_asked: Vec<i64> = Vec::new();
    missing(&open.iter().map(|(_, _, token)| *token).collect::<Vec<Uuid>>());
    if !open.is_empty() {
        let handed: Vec<String> = open.iter().map(|(began, _, token)| format!("{token} at {:.0} ms", (began - requested) * 1000.0)).collect();
        eprintln!("{case}: {} messages are in neither folder a minute after the probe, handed over after the request (at {requested:.3}): {handed:?}. The transport says that it holds, of this sender: {:?}", open.len(), held_of(sender).await);
        // The time counts from the hand-over, or after a stopped rollout from the moment every program ran again.
        let whole_again = healed.zip(in_force_after).map_or(0.0, |(back, after)| back + after);
        for _ in 0..3 {
            asked("flush-transport").await;
            let still = absent(&where_filed(engine, address, secret, &wanted, Duration::from_secs(60)).await);
            let now = wall();
            for (began, _, token) in open.iter().filter(|(_, _, token)| !still.iter().any(|(_, _, other)| other == token)) {
                let (waited, since) = if *began < whole_again { (now - whole_again, "every program ran again") } else { (now - began, "its hand-over") };
                eprintln!("{case}: the message {token} came once the transport was made to try again, at most {waited:.1} s after {since}");
                assert!(waited <= OWN_NEXT_ATTEMPT, "{case}: the message {token} came {waited:.1} s after {since}, later than the transport's own next attempt");
                held_until_asked.push((waited * 1000.0).round() as i64);
            }
            open = still;
            if open.is_empty() { break }
        }
    }
    // And again after five quiet seconds, which is what is judged: a second copy, or a message whose answer was
    // lost, can come after the last one that was waited for.
    tokio::time::sleep(Duration::from_secs(5)).await;
    let found = where_filed(engine, address, secret, &wanted, Duration::from_secs(60)).await;
    let place = |token: &Uuid| found.get(&token.to_string()).copied().unwrap_or((0, 0));
    // The inbox by acknowledgement too: a message is let through when the transport takes it, not when its session
    // began (one begun 4.9 s after the request and taken at 6 s was let through after the bound).
    let let_through: Vec<f64> = taken.iter().filter(|(_, _, token)| place(token).0 > 0).map(|(_, answered, _)| *answered).collect();
    let inbox: Vec<f64> = taken.iter().filter(|(_, _, token)| place(token).0 > 0).map(|(began, _, _)| *began).collect();
    let junk: Vec<f64> = taken.iter().filter(|(_, _, token)| place(token).1 > 0).map(|(began, _, _)| *began).collect();
    let taken: Vec<(f64, Uuid)> = taken.into_iter().map(|(began, _, token)| (began, token)).collect();
    let nowhere = taken.iter().filter(|(_, token)| place(token) == (0, 0)).count();
    let in_both = seen.iter().filter(|(_, _, _, token)| place(token).0 > 0 && place(token).1 > 0).count();
    // A message without an answer: refused by nobody and acknowledged by nobody, so it may be anywhere or nowhere.
    // In the inbox, one begun after the bound was let through after it; one begun before may have been taken in time
    // or not, which nobody can say, so it is reported.
    let unanswered_in_the_inbox: Vec<f64> = seen.iter().filter(|(_, _, came, token)| *came == Came::Unanswered && place(token).0 > 0).map(|(began, _, _, _)| *began).collect();
    let refused_and_filed = seen.iter().filter(|(_, _, came, token)| matches!(came, Came::Refused | Came::Deferred) && place(token) != (0, 0)).count();
    let twice = taken.iter().filter(|(_, token)| place(token).0 + place(token).1 > 1).count();
    let ms = |seconds: f64| (seconds * 1000.0).round() as i64;
    let (window, (programs, outage)) = (requested + 10.0, stopped_between(&samples, requested, end));
    let (_, outage_in_the_window) = stopped_between(&samples, requested, window);
    let got = |from: f64, to: f64| {
        let within: Vec<&Came> = seen.iter().filter(|(at, _, _, _)| *at > from && *at <= to).map(|(_, _, came, _)| came).collect();
        json!({"asked": within.len(), "takenByTheTransport": within.iter().filter(|came| ***came == Came::Taken).count(), "refused": within.iter().filter(|came| ***came == Came::Refused).count(),
            "temporaryError": within.iter().filter(|came| ***came == Came::Deferred).count(), "noAnswer": within.iter().filter(|came| ***came == Came::Unanswered).count(),
            "inTheInbox": inbox.iter().filter(|at| **at > from && **at <= to).count(), "inJunk": junk.iter().filter(|at| **at > from && **at <= to).count()})
    };
    assert!(let_through.iter().any(|at| *at < requested), "{case}: the probe shows nothing, because no mail of the sender reached the inbox before the change");
    let late = let_through.iter().copied().filter(|at| *at > requested + BOUND).reduce(f64::max);
    assert!(late.is_none(), "{case}: mail of the sender that the transport took {:.2} s after the request is in the inbox", late.unwrap_or(requested) - requested);
    assert!(!unanswered_in_the_inbox.iter().any(|began| *began > requested + BOUND), "{case}: mail of the sender that was handed over after the bound, and that the transport did not answer for, is in the inbox");
    assert_eq!(refused_and_filed, 0, "{case}: {refused_and_filed} messages that the transport refused or deferred are in a folder although nobody sent them again");
    if nowhere > 0 {
        let tokens: Vec<Uuid> = taken.iter().filter(|(_, token)| place(token) == (0, 0)).map(|(_, token)| *token).collect();
        missing(&tokens);
        let (held, unanswered) = (held_of(sender).await, seen.iter().filter(|(_, _, came, _)| *came == Came::Unanswered).count());
        eprintln!("{case}: in neither folder: {tokens:?}. The transport says that it holds, of this sender: {held:?}");
        // For the words only: one may have been filed between the look at the folders and the question to the transport.
        let since = where_filed(engine, address, secret, &tokens, Duration::from_secs(10)).await;
        let came = tokens.iter().filter(|token| since.contains_key(&token.to_string())).count();
        let what = match held {
            None => "late or LOST, because the transport did not say what it holds".to_owned(),
            Some(held) if held.len() + came >= nowhere => format!("by their number still in the queue or filed since: {held:?}"),
            Some(held) => format!("at least {} LOST, because the transport holds only these of the sender: {held:?}", nowhere - held.len() - came),
        };
        panic!("{case}: {nowhere} messages that the transport took are in neither folder, although it was made to try again: {tokens:?}; filed since: {came}; without an answer to Mail, and perhaps in the queue too: {unanswered}; {what}");
    }
    assert_eq!(in_both, 0, "{case}: {in_both} messages are in the inbox and in Junk, filed under both values of the setting");
    let asked_late = seen.iter().filter(|(at, _, _, _)| *at > requested + BOUND && *at <= window).count();
    assert!(asked_late > 0, "{case}: nothing was asked later than 5 seconds after the request");
    let first_in_junk = junk.iter().copied().filter(|at| *at > requested).reduce(f64::min);
    assert!(first_in_junk.is_some(), "{case}: no mail of the sender was filed in Junk after the request, so the new value was never seen at work; programs that are stopped do not show it (the programs: {programs})");
    let shown_in_the_window = junk.iter().any(|at| *at > requested + BOUND && *at <= window) && !outage_in_the_window;
    if cut.is_none() { assert!(junk.iter().any(|at| *at > requested + BOUND && *at <= window), "{case}: between 5 and 10 seconds after the request no mail of the sender was filed in Junk (the programs: {programs})"); }
    json!({"setting": probed_setting(level), "situation": cut.map_or("undisturbed".to_owned(), |part| format!("stopped by cutting off the {part}")), "revision": revision,
        "lastInTheInboxMsAfterTheRequest": inbox.iter().copied().filter(|at| *at > requested).reduce(f64::max).map(|at| ms(at - requested)),
        "lastInTheInboxAcknowledgedMsAfterTheRequest": let_through.iter().copied().filter(|at| *at > requested).reduce(f64::max).map(|at| ms(at - requested)),
        "firstInJunkMsAfterTheRequest": first_in_junk.map(|at| ms(at - requested)), "inForceMs": in_force_after.map(ms),
        "beforeTheRequest": got(0.0, requested), "withinTheBound": got(requested, requested + BOUND), "fromTheBoundToTenSeconds": got(requested + BOUND, window), "afterwards": got(window, end),
        "programsFromTheRequestToTheEnd": programs, "aProgramWasStoppedOrSilent": outage, "aProgramWasStoppedOrSilentInTheTenSeconds": outage_in_the_window,
        "shownByTheSettingWithEveryProgramRunning": shown_in_the_window, "inAFolderTwice": twice, "heldUntilTheTransportWasMadeToTryAgainAtMostMs": held_until_asked, "inTheInboxWithoutAnAnswer": unanswered_in_the_inbox.len(),
        "deferredByMail": deferred.len(), "completedAfterwards": completed, "handOversRepeatedAfterwards": repeated, "handOversUnavailableAfterwards": unavailable.len(), "unavailableHandOversTookMs": unavailable,
        "firstHandOverTakenMsAfterInForceWasReported": first_taken,
        "takenByTheTransportWhileTheRolloutWasPartial": healed.map(|back| taken.iter().filter(|(at, _)| *at > requested && *at <= back).count()), "ofThoseInNoFolder": nowhere})
}

/// E-8, an undisturbed rollout: for the blocked senders of each level and for the spam sensitivity, mail of the sender is handed over every 200 ms
/// from before the change until 10 seconds after it. None that the transport took later than 5 seconds after the
/// request is in the inbox, and between 5 and 10 seconds after it the sender's mail is filed in Junk. Whether a
/// program was stopped meanwhile is reported apart, and such a stop is not what passes the case.
#[tokio::test]
#[ignore = "needs the Engine A harness (tests/engine-a.sh)"]
async fn a_newly_blocked_sender_is_not_let_through_later_than_the_bound_after_an_undisturbed_change() {
    let engine = Arc::new(EngineA::new(binding(), generous(), None, 1000).introduced_as(PEER));
    let keeping = tokio::spawn(EngineA::keeping(Arc::downgrade(&engine)));
    let (address, secret) = ("olivia@e8-whole.test", Credential::from("synthetic-e8-whole-credential"));
    let mailbox = probe_mailbox(&engine, "org-e8-whole", "e8-whole.test", address, &secret).await;
    let mut cases = Vec::new();
    for level in ["server", "organization", "personal"] {
        let sender = format!("probe-{level}-whole@peer.test");
        cases.push(setting_probe(&engine, level, None, &sender, address, &secret, blocking(&engine, level, "org-e8-whole", mailbox, &sender)).await);
    }
    // The sensitivity, which the filter alone enforces: at low the sender's mail reaches the inbox, at medium it is spam.
    assert_eq!(engine.spam_sensitivity_set(&ServerChecked::synthetic(Uuid::new_v4()), Sensitivity::Low).await.expect("the sensitivity is lowered").state, RevisionState::Active);
    let sender = "probe-sensitivity@doubtful.test";
    cases.push(setting_probe(&engine, "sensitivity", None, sender, address, &secret, blocking(&engine, "sensitivity", "org-e8-whole", mailbox, sender)).await);
    keeping.abort();
    result("e8-undisturbed", &json!(cases));
}

/// E-8 and E-28, a rollout that stops: the same probe for the blocked senders of each level, with the rollout
/// stopped after the first program (the filter cut off the test network) and after the second (the transport cut
/// off). By the lease every program stops then, so the probe mostly finds nobody to ask: that is the deferral of the
/// restrictive reading, it is reported with its length for each program, and it is not counted as the setting at
/// work. What is held for the setting: nothing taken later than 5 seconds after the request is in the inbox, nothing
/// is in both folders or in none, and once the revision is in force everywhere the sender's mail is filed in Junk.
/// Mail defers what it is handed while the rollout is partial, and as many messages are delivered afterwards.
#[tokio::test]
#[ignore = "needs the Engine A harness (tests/engine-a.sh)"]
async fn a_newly_blocked_sender_is_not_let_through_later_than_the_bound_when_the_rollout_stops_after_one_or_two_programs() {
    let engine = Arc::new(EngineA::new(binding(), generous(), None, 1000).introduced_as(PEER));
    let keeping = tokio::spawn(EngineA::keeping(Arc::downgrade(&engine)));
    let (address, secret) = ("olivia@e8-partial.test", Credential::from("synthetic-e8-partial-credential"));
    let mailbox = probe_mailbox(&engine, "org-e8-partial", "e8-partial.test", address, &secret).await;
    let mut cases = Vec::new();
    // Every level with the rollout stopped after the store, which enforces them, and one with it stopped after the
    // filter too. All six pairs took about 100 seconds each in the hosted run of 72d052c, more than the engine job
    // leaves room for; the undisturbed case has all levels.
    for (part, reached, level) in [("filter", 1, "server"), ("filter", 1, "organization"), ("filter", 1, "personal"), ("transport", 2, "personal")] {
        let sender = format!("probe-{level}-{reached}@peer.test");
        let mut case = setting_probe(&engine, level, Some(part), &sender, address, &secret, blocking(&engine, level, "org-e8-partial", mailbox, &sender)).await;
        case["programsReached"] = json!(reached);
        cases.push(case);
    }
    keeping.abort();
    result("e8-partial", &json!(cases));
}

/// The mailbox of one entry of the match table, and the revision with a mailbox for each entry (the next case).
fn matched(number: usize) -> String { format!("match{number:03}@match.test") }
fn matching(deployment: &Deployment, entries: &[String], credential: Option<render::CredentialHash>) -> Revision {
    let mailboxes = entries.iter().enumerate().map(|(number, entry)| render::HostedMailbox { id: MailboxId(Uuid::from_u128(0x3a7c_0000 + number as u128)), address: Address::parse(&matched(number)).expect("an address"),
        enabled: true, credential: credential.clone(), blocked: vec![Entry::parse(entry).expect("an entry")] }).collect();
    render::render(&Settings { deployment: deployment.clone(), limits: generous(), sensitivity: Sensitivity::Low, blocked: Vec::new(), organizations: vec![render::Organization {
        id: render::OrganizationId::parse("org-match").expect("an organization"), blocked: Vec::new(),
        domains: vec![render::HostedDomain { domain: Domain::parse("match.test").expect("a domain"), state: render::DomainState::Active, dkim: None }], mailboxes }] }).expect("renders")
}
/// Mail stages the revision of the next case: every entry of the table can be on a member's list (E-4).
#[test]
fn a_member_can_block_every_entry_of_the_match_table() {
    let table: Vec<Value> = serde_json::from_str(include_str!("../../../tests/engine/render-fixtures/blocked-matching/cases.json")).expect("the match table");
    let entries: Vec<String> = table.iter().map(|case| crate::blocking::entry(case["entry"].as_str().expect("an entry")).expect("an entry as Mail stores it")).collect::<std::collections::BTreeSet<_>>().into_iter().collect();
    let engine = standin::Agents::new().engine();
    assert_eq!(allowed::outside(&matching(&engine.binding.deployment, &entries, None)), Vec::<String>::new());
}

/// E-13: the match table of blocked senders (PRD 0067, B-1) at a hosted mailbox. One revision holds a mailbox for every
/// entry of the table, with that entry as the member's whole list; every message of the table goes through the
/// transport and the filter to the mailbox of its entry. It is in Junk with the keyword of the personal level exactly
/// when Mail's own matching, which files mail of an external account, blocks the sender; where the table names a
/// difference, the engine must do what the table says. Then the rest of the row's list: a message with two From
/// addresses is filed when either is on the list, and is not when neither is (B-2). The levels are the smoke case
/// "blocked-senders-are-filed-by-each-recipients-lists". The table's domains publish nothing, and the sensitivity is
/// low: only the lists file here.
#[tokio::test]
#[ignore = "needs the Engine A harness (tests/engine-a.sh)"]
async fn the_match_table_of_blocked_senders_gives_the_same_answers_on_a_hosted_mailbox() {
    let engine = Arc::new(EngineA::new(binding(), generous(), None, 1000).introduced_as(PEER));
    let table: Vec<Value> = serde_json::from_str(include_str!("../../../tests/engine/render-fixtures/blocked-matching/cases.json")).expect("the match table");
    let (mut left_out, mut headers) = (Vec::new(), 0);
    let mut messages: Vec<(String, String, bool, bool)> = Vec::new(); // entry, From field, blocked by Mail, filed by the engine
    for case in &table {
        // What a sender can write in the From header that is no address stays with the check against the pinned store too.
        if case.get("header").is_some() { headers += 1; continue }
        let stored = crate::blocking::entry(case["entry"].as_str().expect("an entry")).expect("an entry as Mail stores it");
        let sender = case["sender"].as_str().expect("a sender");
        // The filter looks the sender's domain up, and the test resolver serves names under .test alone. The table's
        // few others (spammer.tes, spammer.test.example) stay with the check against the pinned store (tests/engine-render.sh).
        let domain = sender.rsplit('@').next().unwrap_or_default().trim_end_matches('.').to_ascii_lowercase();
        if domain.is_ascii() && domain.contains('.') && !domain.ends_with(".test") { left_out.push(sender.to_owned()); continue }
        let blocked = !crate::blocking::Lists::new(Vec::new(), Vec::new(), vec![stored.clone()]).blocking([sender]).is_empty();
        messages.push((stored, format!("<{sender}>"), blocked, match case.get("engine").and_then(Value::as_str) { None => blocked, Some(does) => does == "files" }));
    }
    for (first, second, blocked) in [("friend@peer.test", "a@spammer.test", true), ("a@spammer.test", "friend@peer.test", true), ("friend@peer.test", "other@peer.test", false)] {
        let mail = !crate::blocking::Lists::new(Vec::new(), Vec::new(), vec!["spammer.test".to_owned()]).blocking([first, second]).is_empty();
        assert_eq!(mail, blocked, "Mail's own answer for {first} and {second}");
        messages.push(("spammer.test".to_owned(), format!("<{first}>, <{second}>"), blocked, blocked));
    }
    let entries: Vec<String> = messages.iter().map(|(entry, ..)| entry.clone()).collect::<std::collections::BTreeSet<_>>().into_iter().collect();
    let secret = Credential::from("synthetic-match-credential");
    let hash = hosting::credential_hash(CredentialId(Uuid::new_v4()), &secret).await.expect("a hash");
    let credential = render::CredentialHash::parse(&format!("{{{}}}{hash}", render::CredentialHash::SCHEME)).expect("a credential hash");
    let address = |entry: &str| matched(entries.iter().position(|known| known == entry).expect("an entry of the table"));
    let revision = matching(&engine.binding.deployment, &entries, Some(credential));
    let number = next(&engine.binding).await;
    assert_eq!(engine.binding.apply(number, &revision).await, Applied::Active);
    let mut sent = Vec::new();
    for (entry, from, blocked, files) in &messages {
        let (token, receipt) = engine.hand_over(None, Some("sender@peer.test"), &[address(entry)], &message(from, "Match table")).await.unwrap_or_else(|refusal| panic!("mail from {from} was not taken: {refusal:?}"));
        assert_eq!(receipt.recipients[0].outcome, Accepted::Accepted, "mail from {from}");
        sent.push((token, entry, from, *blocked, *files));
    }
    let (mut wrong, mut junk, mut differences) = (Vec::new(), 0, 0);
    for entry in &entries {
        let mut imap = signed_in(&engine, &address(entry), &secret).await.expect("the credential signs in");
        for (token, _, from, blocked, files) in sent.iter().filter(|(_, of, ..)| *of == entry) {
            let waited = Instant::now();
            let found = loop {
                if let Some(found) = imap.find(&token.to_string()).await.expect("the store answers") { break found }
                assert!(waited.elapsed() < Duration::from_secs(120), "mail from {from} for the list [{entry}] is in neither folder");
                tokio::time::sleep(Duration::from_millis(200)).await;
            };
            let (in_junk, marked) = (found.folder == Folder::Junk, found.keywords.iter().any(|keyword| keyword == "$fp_blocked_personal"));
            if in_junk != *files || marked != *files || found.keywords.iter().any(|keyword| keyword == "$fp_spam") { wrong.push(format!("[{entry}] {from}: expected {}, found in {:?} with {:?}", if *files { "Junk" } else { "the inbox" }, found.folder, found.keywords)) }
            junk += usize::from(in_junk);
            differences += usize::from(files != blocked);
        }
    }
    result("match-table", &json!({"messages": sent.len(), "entries": entries.len(), "inJunk": junk, "inTheInbox": sent.len() - junk, "differencesTheTableNames": differences, "sendersOutsideTheTestZones": &left_out, "headersLeftToThePinnedStoresCheck": headers, "twoFromAddresses": 3, "wrong": wrong}));
    assert_eq!(left_out, ["a@spammer.test.example", "a@spammer.tes", "a@spammer.test.example."]);
    assert_eq!(sent.len() + left_out.len() + headers, table.len() + 3, "a case of the table was not judged");
    assert!(wrong.is_empty(), "the hosted mailbox does not answer as the match table says: {wrong:#?}");
}

/// Every program's lease was renewed by this adapter, waited for.
async fn renewing(engine: &EngineA, what: &str, within: Duration) {
    let waited = Instant::now();
    loop {
        let leases = engine.leases();
        if [leases.transport, leases.store, leases.filter] == [lease::Held::Renewed; 3] && leases.withdrawals_owed == 0 { return }
        assert!(waited.elapsed() < within, "{what}: Mail does not renew every lease: {leases:?}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// The review of pull request 56, "revocation does not preempt actual hosting calls" (piece 8c-20). As the case
/// before it, with both calls made through the hosting layer, so that the slow change has Mail's turn at the engine
/// and not only the adapter: a change of the server's sensitivity that the engine takes 12 seconds to stage, and then
/// a revocation, with two sessions of the member open and the credential still taken by the store. The revocation is
/// owed at the engine before it has the turn; the change gives way; the sessions are over and no later sign-in is
/// taken within 5 seconds of the request; the engine confirms; and the change is made when it is asked again.
#[tokio::test]
#[ignore = "needs the Engine A harness (tests/engine-a.sh)"]
async fn a_revocation_is_not_held_up_by_a_slow_settings_update_that_has_mails_turn_at_the_engine() {
    let db = database().await;
    let engine = Arc::new(EngineA::new(binding(), generous(), None, 1000).introduced_as(PEER));
    engine.attach(&db);
    let sealer = Sealer::new(&[7; 32]).expect("a key");
    let hosting = Hosting::new(&db, Some(&*engine), &sealer);
    let organization = "org-preempt";
    let who = Admitted::synthetic(organization, Uuid::new_v4());
    prepared(&engine).await;
    let _ = hosting.domain_add(&who, "preempt.test").await.expect("the domain is added");
    let _ = hosting.domain_verify(&who, &DnsProof::synthetic("preempt.test")).await.expect("the domain is verified");
    let account = member(&db, organization).await;
    let (mailbox, _) = hosting.mailbox_create(&who, "olivia@preempt.test", account).await.expect("the mailbox is created");
    let issued = hosting.credential_issue(&who, mailbox.0).await.expect("the credential is issued");
    let secret = sealer.open(&issued.sealed, organization, account, mailbox.0).expect("the sealed credential opens");
    let mut open = signed_in(&engine, "olivia@preempt.test", &secret).await.expect("the credential signs in");
    assert!(open.command("SELECT INBOX").await.expect("a folder").0);
    let quiet = signed_in(&engine, "olivia@preempt.test", &secret).await.expect("the credential signs in twice");

    // The server's sensitivity, through the hosting layer: 12 seconds before it is even staged. It has the turn.
    let server = AdmittedServer::synthetic(organization, Uuid::new_v4());
    let before = hosting.sensitivity(&server).await.expect("the sensitivity");
    let other = if before == Sensitivity::Low { Sensitivity::High } else { Sensitivity::Low };
    engine.stall(Duration::from_secs(12));
    let changing = { let (db, engine) = (db.clone(), engine.clone()); tokio::spawn(async move {
        let (sealer, server) = (Sealer::new(&[7; 32]).expect("a key"), AdmittedServer::synthetic(organization, Uuid::new_v4()));
        Hosting::new(&db, Some(&*engine), &sealer).sensitivity_set(&server, other).await
    }) };
    let waited = Instant::now();
    while engine.inner.try_lock().is_ok() { assert!(waited.elapsed() < Duration::from_secs(60), "the change did not start"); tokio::time::sleep(Duration::from_millis(20)).await; }
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(engine.inner.try_lock().is_err() && !changing.is_finished(), "the change does not hold the adapter");

    let leases = leased(&engine).await;
    let asked = Instant::now();
    let watched = watching(&engine, "olivia@preempt.test", &secret, vec![open, quiet], asked);
    let owing = { let engine = engine.clone(); tokio::spawn(async move {
        while engine.leases().withdrawals_owed == 0 { assert!(asked.elapsed() < Duration::from_secs(60), "the withdrawal was never owed"); tokio::time::sleep(Duration::from_millis(2)).await; }
        asked.elapsed()
    }) };
    let revoked = hosting.credential_revoke(&who, mailbox.0, issued.credential.0).await.expect("the revocation is recorded");
    let confirmed = asked.elapsed();
    let owed = owing.await.expect("the withdrawal is owed");
    let mut kept = json!({});
    let lease = leases.kept(&engine, "a slow settings update has the turn", asked, confirmed, &mut kept).await;
    let mut seen = watched.held("a slow settings update has the turn", asked, confirmed).await;
    lease.unwrap_or_else(|why| panic!("{why}"));
    let gave_way = changing.await.expect("the change ends");
    engine.stall(Duration::ZERO);
    // Asked again, as the recovery asks: the change that gave way is made.
    prepared(&engine).await;
    let reconciled = hosting.reconcile().await;
    let held = hosting.sensitivity(&server).await.expect("the sensitivity");
    let back = hosting.sensitivity_set(&AdmittedServer::synthetic(organization, Uuid::new_v4()), before).await;
    for (name, value) in kept.as_object().expect("an object") { seen[name.as_str()] = value.clone(); }
    seen["owedMs"] = json!(owed.as_millis() as u64);
    seen["confirmed"] = json!(revoked.confirmed);
    seen["theChangeWasAnswered"] = json!(format!("{:?}", gave_way.as_ref().map(|change| change.state)));
    seen["reconciled"] = json!(format!("{reconciled:?}"));
    seen["setBack"] = json!(format!("{:?}", back.as_ref().map(|change| change.state)));
    seen["leases"] = json!(engine.leases());
    result("preempt", &seen);
    assert!(owed < Duration::from_secs(1), "the engine was told that the withdrawal is owed {owed:?} after the request: it waited for the turn");
    assert!(revoked.confirmed, "the revocation was not confirmed while a slow change had the turn");
    assert_eq!(gave_way.map(|change| change.state), Ok(RevisionState::Pending), "the change that gave way is not recorded as pending");
    assert_eq!(held, other, "Mail's tables do not hold the change that gave way");
    assert_eq!(back.expect("the sensitivity is set back, after the change that gave way was made").state, RevisionState::Active);
    assert_eq!(engine.leases().withdrawals_owed, 0);
}

/// The review of pull request 56, "lost or corrupt active revision volume never reconverges" (piece 8c-20). The
/// store's workload is ended and started again with an empty revision volume (the harness does it: its mailboxes and
/// the transport's queue stay). From then on the case asks nothing of the adapter, no change and no status: it reads
/// what the agents report. Mail learns from the renewal the new agent refuses that the revision is not in force
/// there, renews it nowhere, stages and switches the same revision again, and renews it once all three run it. The
/// mail that was in the mailbox is still there, and new mail is delivered.
#[tokio::test]
#[ignore = "needs the Engine A harness (tests/engine-a.sh)"]
async fn a_store_whose_revision_volume_was_replaced_gets_the_revision_in_force_again_with_nothing_asked() {
    let db = database().await;
    let engine = Arc::new(EngineA::new(binding(), generous(), None, 1000).introduced_as(PEER));
    engine.attach(&db);
    let sealer = Sealer::new(&[7; 32]).expect("a key");
    let hosting = Hosting::new(&db, Some(&*engine), &sealer);
    let organization = "org-volume";
    let who = Admitted::synthetic(organization, Uuid::new_v4());
    prepared(&engine).await;
    let _ = hosting.domain_add(&who, "volume.test").await.expect("the domain is added");
    let _ = hosting.domain_verify(&who, &DnsProof::synthetic("volume.test")).await.expect("the domain is verified");
    let account = member(&db, organization).await;
    let (mailbox, _) = hosting.mailbox_create(&who, "olivia@volume.test", account).await.expect("the mailbox is created");
    let issued = hosting.credential_issue(&who, mailbox.0).await.expect("the credential is issued");
    assert_eq!(issued.change.state, RevisionState::Active);
    let secret = sealer.open(&issued.sealed, organization, account, mailbox.0).expect("the sealed credential opens");
    let mail = |subject: &str| Inbound { sender: Some("peer@peer.test".into()), recipients: vec!["olivia@volume.test".into()], message: message("peer@peer.test", subject) };
    let first = engine.receive(&mail("Before the volume was replaced")).await.expect("the transport is reached").recipients[0].deliveries[0];
    assert_eq!(filed(&engine, "olivia@volume.test", &secret, first, Duration::from_secs(60)).await, Some(Folder::Inbox));
    let keeping = tokio::spawn(EngineA::keeping(Arc::downgrade(&engine)));
    let (number, hash) = running(&engine.binding).await;
    renewing(&engine, "before the volume is replaced", Duration::from_secs(60)).await;
    let losses = engine.binding.lease.losses();

    asked("replace-revisions-store").await;
    let replaced = Instant::now();
    // Watched only, from here to the end of the wait.
    while engine.binding.lease.losses() == losses {
        assert!(replaced.elapsed() < Duration::from_secs(120), "Mail did not find that the store's agent does not hold the revision: {:?}", engine.leases());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let found = replaced.elapsed();
    loop {
        let reports = engine.binding.reports().await;
        let leases = engine.leases();
        if reports.iter().all(|state| state.as_ref().is_some_and(|state| state.leased && revision::runs(state, number, &hash)))
            && [leases.transport, leases.store, leases.filter] == [lease::Held::Renewed; 3] && leases.revision == Some(number) { break }
        assert!(replaced.elapsed() < Duration::from_secs(240), "the revision was not put in force again: {reports:?} {leases:?}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let restored = replaced.elapsed();
    keeping.abort();

    assert_eq!(engine.binding.lease.losses(), losses + 1, "the revision was given up more than once");
    // The mailbox is the one it was, and the store takes the member's sign-in and new mail.
    assert_eq!(filed(&engine, "olivia@volume.test", &secret, first, Duration::from_secs(60)).await, Some(Folder::Inbox), "the mail that was in the mailbox is not there");
    let second = engine.receive(&mail("After the volume was replaced")).await.expect("the transport is reached").recipients[0].deliveries[0];
    assert_eq!(filed(&engine, "olivia@volume.test", &secret, second, Duration::from_secs(60)).await, Some(Folder::Inbox));
    let status = hosting.status(&who).await.expect("status");
    assert!(in_force(&status, number) && status.parts[0].hash == hash, "{status:?}");
    let revisions = hosting.revisions_confirm(&who).await.expect("revisions");
    assert_eq!(revisions.active, revisions.target, "Mail's tables hold a revision that is not in force after the volume was replaced");
    result("volume", &json!({"revision": number, "hash": hash, "foundAfterMs": found.as_millis() as u64, "inForceAgainAfterMs": restored.as_millis() as u64, "losses": 1,
        "mailBeforeIsInTheMailbox": true, "mailAfterIsDelivered": true, "leases": engine.leases()}));
}

/// The review of pull request 56, "one-shot recovery of pending withdrawals can freeze all mail" (piece 8c-20). A
/// revocation is recorded while the store is cut off the test network, and Mail stops before it is confirmed. Mail
/// starts again with every agent answering and only the adapter's keeper running: the withdrawal that Mail's tables
/// hold is owed before anything is renewed, and no program runs. Then the store is cut off again and the recovery
/// runs: it asks again by itself, with pauses. When the store is back the revocation is confirmed and the engine
/// takes work again, and nobody asked for anything.
#[tokio::test]
#[ignore = "needs the Engine A harness (tests/engine-a.sh)"]
async fn a_revocation_mail_left_unconfirmed_is_owed_at_the_start_and_confirmed_by_the_recovery_when_the_store_is_back() {
    let db = database().await;
    let sealer = Sealer::new(&[7; 32]).expect("a key");
    let organization = "org-restart";
    let who = Admitted::synthetic(organization, Uuid::new_v4());
    let adapter = || { let engine = Arc::new(EngineA::new(binding(), generous(), None, 1000).introduced_as(PEER)); engine.attach(&db); engine };
    let confirmed_in_mail = |credential: Uuid| { let db = db.clone(); async move {
        sqlx::query_scalar::<_, bool>("SELECT confirmed_at IS NOT NULL FROM hosted_credential WHERE id=$1").bind(credential).fetch_one(&db).await.expect("the credential's row")
    } };

    // The first life of Mail.
    let first = adapter();
    prepared(&first).await;
    let (mailbox, credential, secret) = {
        let hosting = Hosting::new(&db, Some(&*first), &sealer);
        let _ = hosting.domain_add(&who, "restart.test").await.expect("the domain is added");
        let _ = hosting.domain_verify(&who, &DnsProof::synthetic("restart.test")).await.expect("the domain is verified");
        let account = member(&db, organization).await;
        let (mailbox, _) = hosting.mailbox_create(&who, "olivia@restart.test", account).await.expect("the mailbox is created");
        let issued = hosting.credential_issue(&who, mailbox.0).await.expect("the credential is issued");
        let secret = sealer.open(&issued.sealed, organization, account, mailbox.0).expect("the sealed credential opens");
        assert!(signed_in(&first, "olivia@restart.test", &secret).await.is_some(), "the credential does not sign in");
        asked("partition-store").await;
        let revoked = hosting.credential_revoke(&who, mailbox.0, issued.credential.0).await.expect("the revocation is recorded");
        assert!(!revoked.confirmed, "a revocation was confirmed by a store that was cut off");
        (mailbox, issued.credential, secret)
    };
    assert!(!confirmed_in_mail(credential.0).await);
    first.release_engine();
    drop(first);
    asked("heal-store").await;
    answering(&binding()).await;

    // The second life: only the adapter's keeper runs.
    let second = adapter();
    let keeping = tokio::spawn(EngineA::keeping(Arc::downgrade(&second)));
    let started = Instant::now();
    while second.leases().withdrawals_owed != 1 {
        assert!(started.elapsed() < Duration::from_secs(60), "the withdrawal that Mail's tables hold is not owed at the start: {:?}", second.leases());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let owed = started.elapsed();
    tokio::time::sleep(Duration::from_millis(wire::LEASE_MS + wire::STOPS_WITHIN_MS + 1_500)).await;
    assert_eq!(second.leases().revision, None, "Mail renews a revision with a withdrawal that is not confirmed");
    assert_eq!(second.binding.lease.renewed(), [None; 3], "a program's lease was renewed with a withdrawal that is not confirmed");
    let stopped = answering(&second.binding).await;
    for (index, state) in stopped.iter().enumerate() { assert!(!state.running && !state.leased, "{:?} runs with a withdrawal that is not confirmed: {state:?}", Program::ALL[index]); }
    let taken = tokio::time::timeout(Duration::from_secs(5), second.sign_in("olivia@restart.test", &secret)).await;
    assert!(!matches!(taken, Ok(Ok(_))), "the revoked credential signed in after the restart");

    // The store is out of reach again, and the recovery runs.
    asked("partition-store").await;
    let (passes, stop) = (Arc::new(std::sync::atomic::AtomicUsize::new(0)), Arc::new(AtomicBool::new(false)));
    let recovery = { let (db, engine, passes, stop) = (db.clone(), second.clone(), passes.clone(), stop.clone()); tokio::spawn(async move {
        let sealer = Sealer::new(&[7; 32]).expect("a key");
        let pauses = crate::hosting::Pauses { first: Duration::from_millis(500), most: Duration::from_secs(4), idle: Duration::from_secs(4) };
        Hosting::new(&db, Some(&*engine), &sealer).recovering_for(organization, pauses, |_| { passes.fetch_add(1, Ordering::SeqCst); stop.load(Ordering::SeqCst) }).await
    }) };
    let waited = Instant::now();
    while passes.load(Ordering::SeqCst) < 3 { assert!(waited.elapsed() < Duration::from_secs(600), "the recovery did not ask three times"); tokio::time::sleep(Duration::from_millis(100)).await; }
    let asked_while_cut_off = passes.load(Ordering::SeqCst);
    assert!(!confirmed_in_mail(credential.0).await && second.leases().withdrawals_owed == 1, "{:?}", second.leases());

    // The store is back. Nobody asks for anything.
    asked("heal-store").await;
    let healed = Instant::now();
    while !confirmed_in_mail(credential.0).await {
        assert!(healed.elapsed() < Duration::from_secs(300), "the revocation was not confirmed after the store came back: {:?}", second.leases());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let confirmed = healed.elapsed();
    renewing(&second, "after the revocation was confirmed", Duration::from_secs(120)).await;
    let renewed = healed.elapsed();
    stop.store(true, Ordering::SeqCst);
    let unasked = refused_by_the_store(&second, "olivia@restart.test", &secret, "the revoked credential signs in").await;
    let after = second.binding.ask(Program::Dovecot, &Request::Sessions { user: "olivia@restart.test".into() }, Duration::from_secs(20)).await.expect("the store's agent answers");
    assert_eq!((after.sessions, after.sign_in), (Some(0), Some(false)), "{after:?}");
    let hosting = Hosting::new(&db, Some(&*second), &sealer);
    assert_eq!(hosting.credentials(&who, mailbox.0).await.expect("the credentials").into_iter().map(|held| held.revoked).collect::<Vec<_>>(), [Some(true)]);
    let _ = tokio::time::timeout(Duration::from_secs(60), recovery).await.expect("the recovery ends when it is told to");
    keeping.abort();
    result("restart", &json!({"owedAfterTheStartMs": owed.as_millis() as u64, "passesWhileTheStoreWasCutOff": asked_while_cut_off, "passes": passes.load(Ordering::SeqCst),
        "confirmedAfterTheStoreCameBackMs": confirmed.as_millis() as u64, "renewedAfterTheStoreCameBackMs": renewed.as_millis() as u64, "theStoreCouldNotBeAsked": unasked, "leases": second.leases()}));
}
