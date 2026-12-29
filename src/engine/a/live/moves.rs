//! A domain moves between two installations of Engine A, each with its own network, volumes and names (PRD 0093,
//! "Moving between engines without losing mail"; E-25, E-30 to E-33). Run by tests/engine-a/moves.sh through
//! `harness.sh move`, beside what `live` names with:
//!
//!   FP_ENGINE_A_SECOND_BINDING   the binding of the second installation
//!   FP_ENGINE_A_SECOND_PEER      what the synthetic peer of the second installation's network received
//!
//! The sender and the member talk to the programs themselves, not through Mail's adapter: what is refused here is
//! refused by the running engine. A process of Mail that dies is a `Moves` that stops at a chosen point, with its two
//! adapters dropped, and two new adapters over the same database.

use std::collections::{BTreeSet, HashSet};
use super::*;
use crate::hosting::moves::{Answer as Told, Carried, Contents, Decision, Installations, Item, Moves, Moving, Outcome, Settled, Standing, Step as MoveStep, Stopped, Waiting};
use crate::engine::a::moving::Between;

const SECOND: &str = "second";
fn second_binding() -> Binding { Binding::load(Path::new(&variable("FP_ENGINE_A_SECOND_BINDING"))).expect("the binding of the second installation") }

/// A case that does not end says nothing of where it stands: after 15 minutes it is ended, with what it printed.
fn limited() {
    std::thread::spawn(|| { std::thread::sleep(Duration::from_secs(900)); eprintln!("the case did not end within 15 minutes"); std::process::exit(101) });
}

/// Mail as one process of it has the two installations: an adapter of each and what keeps their leases.
struct Pair { first: Arc<EngineA>, second: Arc<EngineA>, keeping: [tokio::task::JoinHandle<()>; 2] }
impl Pair {
    async fn start(db: &PgPool, keys: &Arc<FixtureKeys>) -> Pair {
        let made = |binding, name: &str| {
            let engine = Arc::new(EngineA::new(binding, generous(), Some(keys.clone()), 1000).introduced_as(PEER).installed_as(name));
            engine.attach(db);
            engine
        };
        let (first, second) = (made(binding(), crate::engine::PRIMARY), made(second_binding(), SECOND));
        let keeping = [tokio::spawn(EngineA::keeping(Arc::downgrade(&first))), tokio::spawn(EngineA::keeping(Arc::downgrade(&second)))];
        tokio::join!(prepared(&first), prepared(&second));
        Pair { first, second, keeping }
    }
    fn between(&self) -> Between { Between::new(vec![(self.first.clone(), None), (self.second.clone(), None)]) }
    fn at(&self, name: &str) -> &Arc<EngineA> { if name == SECOND { &self.second } else { &self.first } }
}
impl Drop for Pair { fn drop(&mut self) { for one in &self.keeping { one.abort(); } } }

async fn step_of(db: &PgPool, id: Uuid) -> String { sqlx::query_scalar("SELECT step FROM hosting_move WHERE id=$1").bind(id).fetch_one(db).await.expect("the move") }
async fn writers(db: &PgPool, domain: &str) -> Vec<(String, bool)> {
    sqlx::query_as("SELECT p.installation, p.open FROM hosting_place p JOIN hosted_domain d ON d.organization=p.organization AND d.id=p.domain_id WHERE d.name=$1 AND p.writer").bind(domain).fetch_all(db).await.expect("the places")
}

/// How the two installations are reached by somebody who is not Mail: names, and the certificate authority.
struct Outside { hosts: [(String, String); 2], tls: [Arc<rustls::ClientConfig>; 2], server: [String; 2], began: Instant }
impl Outside {
    fn new() -> Outside {
        let both = [binding(), second_binding()];
        Outside { hosts: [0, 1].map(|at| (both[at].host(Program::Postfix).to_owned(), both[at].host(Program::Dovecot).to_owned())), tls: [0, 1].map(|at| both[at].mail.clone()),
            server: [0, 1].map(|at| both[at].deployment.hostname.as_str().to_owned()), began: Instant::now() }
    }
    /// One message from the peer to one installation. None: nobody can say whether it was taken.
    async fn offered(&self, at: usize, recipient: &str, message: &[u8]) -> Option<bool> {
        let (step, recipients) = (mailer::Step::default(), [recipient]);
        let session = mailer::send_noting(&self.hosts[at].0, render::ports::INBOUND, None, PEER, Some("peer@peer.test"), &recipients, message, &step);
        came(tokio::time::timeout(Duration::from_secs(20), session).await, &step)
    }
    /// One message from a signed-in member, submitted at one installation.
    async fn submitted(&self, at: usize, user: &str, secret: &Credential, recipients: &[&str], message: &[u8]) -> Option<bool> {
        let step = mailer::Step::default();
        let signed = mailer::SignedIn { tls: &self.tls[at], server: &self.server[at], user, secret };
        let session = mailer::send_noting(&self.hosts[at].0, render::ports::SUBMISSION, Some(signed), PEER, Some(user), recipients, message, &step);
        came(tokio::time::timeout(Duration::from_secs(20), session).await, &step)
    }
    async fn opened(&self, at: usize, user: &str, secret: &Credential) -> Option<mailer::Imap> {
        let session = async {
            let mut imap = mailer::Imap::connect(&self.hosts[at].1, render::ports::IMAPS, &self.tls[at], &self.server[at]).await.ok()?;
            imap.login(user, secret).await.ok()?.then_some(imap)
        };
        tokio::time::timeout(Duration::from_secs(5), session).await.ok().flatten()
    }
}
fn came(result: Result<std::io::Result<mailer::Sent>, tokio::time::error::Elapsed>, step: &mailer::Step) -> Option<bool> {
    match result {
        Ok(Ok(sent)) => Some(sent.data.as_ref().is_some_and(mailer::Reply::positive) && sent.recipients.iter().all(mailer::Reply::positive)),
        _ if step.sending() => None,
        _ => Some(false),
    }
}
fn letter(from: &str, subject: &str) -> Vec<u8> {
    // The same bytes for the same subject, whenever it is asked for.
    format!("From: {from}\r\nTo: undisclosed-recipients:;\r\nSubject: {subject}\r\nMessage-ID: <{}@move.test>\r\nDate: Sun, 27 Dec 2026 12:00:00 +0000\r\n\r\nA synthetic message.\r\n", subject.replace(' ', "-")).into_bytes()
}
/// Every message of a folder: its UID, subject and flags.
async fn listed(imap: &mut mailer::Imap, folder: &str) -> Vec<(u32, String, Vec<String>)> {
    if !imap.command(&format!("EXAMINE \"{folder}\"")).await.expect("the store answers").0 { return Vec::new() }
    let (taken, pieces) = imap.command("UID FETCH 1:* (FLAGS BODY.PEEK[HEADER.FIELDS (SUBJECT)])").await.expect("the store answers");
    assert!(taken, "{folder} can not be read");
    let (mut found, mut head) = (Vec::new(), None);
    for piece in &pieces {
        match piece {
            mailer::Piece::Line(line) => head = Some(line),
            mailer::Piece::Literal(bytes) => {
                let head = head.take().expect("a line before the header");
                let uid = head.split_once("UID ").and_then(|(_, rest)| rest.split(' ').next()).and_then(|uid| uid.parse().ok()).expect("a UID");
                let flags = head.split_once("FLAGS (").and_then(|(_, rest)| rest.split(')').next()).expect("flags").split_whitespace().filter(|flag| *flag != "\\Recent").map(str::to_owned).collect();
                found.push((uid, String::from_utf8_lossy(bytes).trim().trim_start_matches("Subject:").trim().to_owned(), flags));
            }
        }
    }
    found
}

/// What the sender and the member know: only what an installation told them.
#[derive(Default)]
struct Known {
    /// Mail an installation took, and mail of which nobody can say whether it was taken.
    taken: BTreeSet<String>, unsure: BTreeSet<String>,
    kept: BTreeMap<String, bool>, expunged: BTreeSet<String>, folders: BTreeSet<String>, sent: BTreeSet<String>,
    /// For each kind of change: how often it was made, and how often it was refused before it was.
    made: BTreeMap<&'static str, u32>, refused: BTreeMap<&'static str, u32>,
    /// Every time an installation let somebody write: which one, from when to when.
    writes: Vec<(usize, Duration, Duration)>,
}
impl Known {
    fn wrote(&mut self, what: &'static str, at: usize, from: Duration, to: Duration) { *self.made.entry(what).or_default() += 1; self.writes.push((at, from, to)); }
    fn refused(&mut self, what: &'static str) { *self.refused.entry(what).or_default() += 1; }
}
struct Traffic { stop: Arc<AtomicBool>, known: Arc<Mutex<Known>>, outside: Arc<Outside>, runs: Vec<tokio::task::JoinHandle<()>> }
/// A sender that has one more message every 100 ms, and a member that makes one more change every 100 ms: an APPEND,
/// a flag and a keyword, an expunge, a folder and its subscription, a submission. Whatever is refused is tried again
/// until an installation takes it. Neither knows where the domain is served: each asks one installation first and
/// then the other, and which one is first changes every time, so that two that both took writes would be seen.
fn traffic(address: &'static str, secret: &Credential) -> Traffic {
    let (stop, known, outside) = (Arc::new(AtomicBool::new(false)), Arc::new(Mutex::new(Known::default())), Arc::new(Outside::new()));
    const PAUSE: Duration = Duration::from_millis(100);
    let (stopped, notes, reach) = (stop.clone(), known.clone(), outside.clone());
    let sender = tokio::spawn(async move {
        let mut number = 0;
        while !stopped.load(Ordering::SeqCst) {
            number += 1;
            let subject = format!("Steady {number}");
            let (message, mut turn) = (letter("peer@peer.test", &subject), number);
            loop {
                let (at, from) = (turn % 2, reach.began.elapsed());
                let came = reach.offered(at, address, &message).await;
                {
                    let mut known = notes.lock().expect("notes");
                    match came {
                        Some(true) => { known.taken.insert(subject); known.wrote("delivery", at, from, reach.began.elapsed()); break }
                        None => { known.unsure.insert(subject); break }
                        Some(false) => known.refused("delivery"),
                    }
                }
                turn += 1;
                if turn % 2 == number % 2 { tokio::time::sleep(PAUSE).await }
            }
            tokio::time::sleep(PAUSE).await;
        }
    });
    let (stopped, notes, reach, secret) = (stop.clone(), known.clone(), outside.clone(), Credential::from(secret.expose()));
    let member = tokio::spawn(async move {
        const KINDS: [&str; 5] = ["append", "flag", "expunge", "folder", "submission"];
        let (mut session, mut number): (Option<(usize, mailer::Imap)>, usize) = (None, 0);
        while !stopped.load(Ordering::SeqCst) {
            let (kind, round) = (KINDS[number % 5], number / 5);
            let mut turn = number;
            number += 1;
            loop {
                let from = reach.began.elapsed();
                if kind == "submission" {
                    let (at, subject) = (turn % 2, format!("Sent {round}"));
                    let came = reach.submitted(at, address, &secret, &["peer@peer.test"], &letter(address, &subject)).await;
                    let mut known = notes.lock().expect("notes");
                    match came {
                        Some(true) => { known.sent.insert(subject); known.wrote(kind, at, from, reach.began.elapsed()); break }
                        None => { known.unsure.insert(subject); break }
                        Some(false) => known.refused(kind),
                    }
                } else {
                    if session.is_none() {
                        session = reach.opened(turn % 2, address, &secret).await.map(|imap| (turn % 2, imap));
                        if let Some((_, imap)) = &mut session { let _ = imap.command("CREATE \"Kept\"").await; if !imap.command("SELECT \"Kept\"").await.is_ok_and(|(taken, _)| taken) { session = None } }
                    }
                    let done = match &mut session { Some((at, imap)) => { let at = *at; tokio::time::timeout(Duration::from_secs(10), changed(imap, kind, round)).await.ok().flatten().map(|_| at) } None => None };
                    let mut known = notes.lock().expect("notes");
                    match done {
                        Some(at) => {
                            match kind {
                                "append" => { known.kept.insert(format!("Kept {round}"), false); }
                                "flag" => { known.kept.insert(format!("Kept {round}"), true); }
                                // Every second one is taken out again.
                                "expunge" => if round % 2 == 1 { known.kept.remove(&format!("Kept {round}")); known.expunged.insert(format!("Kept {round}")); },
                                _ => { known.folders.insert(format!("Folder {round}")); }
                            }
                            known.wrote(kind, at, from, reach.began.elapsed());
                            break
                        }
                        None => { session = None; known.refused(kind) }
                    }
                }
                turn += 1;
                tokio::time::sleep(PAUSE).await;
            }
            tokio::time::sleep(PAUSE).await;
        }
    });
    Traffic { stop, known, outside, runs: vec![sender, member] }
}
/// One change of the member's, which can be asked for again when nobody knows whether it was made.
async fn changed(imap: &mut mailer::Imap, kind: &str, round: usize) -> Option<()> {
    let subject = format!("Kept {round}");
    let (searched, pieces) = imap.command(&format!("UID SEARCH HEADER SUBJECT \"{subject}\"")).await.ok()?;
    if !searched { return None }
    let numbers: Vec<u32> = pieces.iter().filter_map(|piece| match piece { mailer::Piece::Line(line) => line.strip_prefix("* SEARCH"), _ => None }).flat_map(|rest| rest.split_whitespace().filter_map(|uid| uid.parse().ok())).collect();
    // The search finds "Kept 1" in "Kept 10" too: the newest folder member with the exact subject is asked for.
    let mut uid = None;
    for one in numbers {
        let (_, pieces) = imap.command(&format!("UID FETCH {one} (BODY.PEEK[HEADER.FIELDS (SUBJECT)])")).await.ok()?;
        if pieces.iter().any(|piece| matches!(piece, mailer::Piece::Literal(bytes) if String::from_utf8_lossy(bytes).trim() == format!("Subject: {subject}"))) { uid = Some(one) }
    }
    let commands = match (kind, uid) {
        ("append", Some(_)) => Vec::new(),
        ("append", None) => { let text = String::from_utf8(letter("olivia@move.test", &subject)).ok()?; vec![format!("APPEND \"Kept\" (\\Seen) {{{}+}}\r\n{text}", text.len()), "NOOP".into()] }
        ("flag", uid) => vec![format!("UID STORE {} +FLAGS (\\Flagged $Kept)", uid?)],
        ("expunge", Some(uid)) if round % 2 == 1 => vec![format!("UID STORE {uid} +FLAGS (\\Deleted)"), "EXPUNGE".into()],
        ("expunge", _) => vec!["NOOP".into()],
        _ => { let _ = imap.command(&format!("CREATE \"Folder {round}\"")).await.ok()?; vec![format!("STATUS \"Folder {round}\" (MESSAGES)"), format!("SUBSCRIBE \"Folder {round}\"")] }
    };
    for command in commands { if !imap.command(&command).await.ok()?.0 { return None } }
    Some(())
}
impl Traffic {
    async fn more(&self, count: usize) {
        let (from, waited) = (self.known.lock().expect("notes").writes.len(), Instant::now());
        while self.known.lock().expect("notes").writes.len() < from + count { assert!(waited.elapsed() < Duration::from_secs(120), "nobody can write"); tokio::time::sleep(Duration::from_millis(100)).await; }
    }
    async fn ended(self) -> (Known, Arc<Outside>) {
        self.stop.store(true, Ordering::SeqCst);
        for run in self.runs { tokio::time::timeout(Duration::from_secs(120), run).await.expect("what was refused is taken in the end").expect("the traffic did not fail"); }
        let known = std::mem::take(&mut *self.known.lock().expect("notes"));
        (known, self.outside)
    }
}

/// Moves the domain while Mail's process dies again and again: at each point of a step in turn, before the switch, in
/// the middle of its transaction and after it. `kills` false: one process does it all. How it ended, and at which steps the process died.
async fn moved(db: &PgPool, keys: &Arc<FixtureKeys>, organization: &str, domain: &str, (from, to): (&str, &str), kills: bool) -> (Outcome, Vec<(String, String)>, Uuid) {
    let mut pair = Pair::start(db, keys).await;
    let id = { let between = pair.between(); Moves::new(db, &between).begin(organization, domain, from, to).await.expect("the move begins") };
    let (mut died, mut point, mut within, mut tried) = (Vec::new(), 0, String::new(), 0);
    let mut struck = HashSet::new();
    let started = Instant::now();
    loop {
        let before = step_of(db, id).await;
        if before != within { within = before.clone(); point = 0; }
        point += 1;
        let between = pair.between();
        let moves = Moves::new(db, &between);
        if kills { moves.kill.store(point, Ordering::SeqCst); }
        let result = moves.advance(organization, id).await;
        let after = step_of(db, id).await;
        eprintln!("{:?} point {point}: {before} to {after}, {}", started.elapsed(), match &result { Ok(_) => "ended".to_owned(), Err(stopped) => format!("{stopped:?}") });
        // A step has far fewer points than this: one that is always stopped before its end does not go on.
        assert!(point < 80, "the step {before} does not end");
        // One writer whatever happened, and which one it is follows the step.
        let switched = ["opening", "carrying", "done"].contains(&after.as_str());
        let writer = writers(db, domain).await;
        assert!(writer.len() == 1 && writer[0].0 == if switched { to } else { from }, "{after}: {writer:?}");
        match result {
            Ok(outcome) => return (outcome, died, id),
            Err(Stopped::Different(found)) => panic!("the two sides differ: {found:?}"),
            Err(_) if kills => died.push((before, after.clone())),
            Err(stopped) => { eprintln!("the move stopped at {after}: {stopped:?}"); tried += 1; assert!(tried < 10, "the move does not go on: {stopped:?}"); tokio::time::sleep(Duration::from_secs(1)).await; continue }
        }
        drop(moves);
        drop(between);
        drop(pair);
        // A workload dies too: the target's store before the switch, the target's transport after it.
        let other = if to == SECOND { "second-" } else { "" };
        if after == "reconciling" && struck.insert("store") { asked(&format!("{other}kill-store")).await; }
        if after == "opening" && struck.insert("transport") { asked(&format!("{other}kill-transport")).await; }
        pair = Pair::start(db, keys).await;
    }
}

/// How often the peers of the two networks received each subject.
fn received(starts: &str) -> BTreeMap<String, usize> {
    let mut found = BTreeMap::new();
    for peer in ["FP_ENGINE_A_PEER", "FP_ENGINE_A_SECOND_PEER"] {
        for entry in std::fs::read_dir(PathBuf::from(variable(peer)).join("received")).into_iter().flatten().flatten().filter(|entry| entry.path().extension().is_some_and(|extension| extension == "json")) {
            let Some(subject) = std::fs::read(entry.path()).ok().and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok()).and_then(|record| record["subject"].as_str().map(str::to_owned)) else { continue };
            if subject.starts_with(starts) { *found.entry(subject).or_default() += 1; }
        }
    }
    found
}
/// The delivery IDs the peers read, once for each message they received with this subject, and "" for one without.
fn delivery_ids(subject: &str) -> Vec<(String, Vec<String>)> {
    let mut found = Vec::new();
    for peer in ["FP_ENGINE_A_PEER", "FP_ENGINE_A_SECOND_PEER"] {
        for entry in std::fs::read_dir(PathBuf::from(variable(peer)).join("received")).into_iter().flatten().flatten().filter(|entry| entry.path().extension().is_some_and(|extension| extension == "json")) {
            let Some(record) = std::fs::read(entry.path()).ok().and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok()).filter(|record| record["subject"] == subject) else { continue };
            let recipients = record["recipients"].as_array().expect("recipients").iter().filter_map(Value::as_str).map(str::to_owned).collect();
            found.push((record["delivery"].as_str().unwrap_or_default().to_owned(), recipients));
        }
    }
    found.sort();
    found
}
/// Checks everything the sender and the member know against the mailbox where the domain is served now.
async fn verified(known: &Known, outside: &Outside, at: usize, address: &str, secret: &Credential) -> Value {
    // What was accepted shortly before is delivered first.
    let waited = Instant::now();
    let mut imap = outside.opened(at, address, secret).await.expect("the member signs in");
    let inbox = loop {
        let inbox = listed(&mut imap, "INBOX").await;
        let there: BTreeSet<&str> = inbox.iter().map(|(_, subject, _)| subject.as_str()).collect();
        let missing: Vec<&String> = known.taken.iter().filter(|subject| !there.contains(subject.as_str())).collect();
        if missing.is_empty() { break inbox }
        assert!(waited.elapsed() < Duration::from_secs(120), "accepted messages are missing: {missing:?}");
        tokio::time::sleep(Duration::from_millis(500)).await;
    };
    tokio::time::sleep(Duration::from_secs(3)).await;
    let mut times: BTreeMap<&str, u32> = BTreeMap::new();
    for (_, subject, _) in inbox.iter().filter(|(_, subject, _)| subject.starts_with("Steady ")) { *times.entry(subject).or_default() += 1; }
    assert!(times.values().all(|count| *count == 1), "messages are there more than once: {:?}", times.iter().filter(|(_, count)| **count > 1).collect::<Vec<_>>());
    assert!(times.keys().all(|subject| known.taken.contains(*subject) || known.unsure.contains(*subject)));
    assert_eq!(listed(&mut imap, "Junk").await, Vec::new(), "mail of the peer was filed as junk");
    let kept = listed(&mut imap, "Kept").await;
    for (subject, flagged) in &known.kept {
        let found: Vec<&(u32, String, Vec<String>)> = kept.iter().filter(|(_, of, _)| of == subject).collect();
        assert_eq!(found.len(), 1, "{subject}, which the member kept, is there {} times", found.len());
        let has = |flag: &str| found[0].2.iter().any(|one| one == flag);
        assert!(has("\\Seen") && has("\\Flagged") == *flagged && has("$Kept") == *flagged, "{subject}: {:?}", found[0].2);
    }
    for (_, subject, _) in &kept { assert!(!known.expunged.contains(subject), "{subject} returned after its expunge"); }
    let picture = { let (taken, pieces) = imap.command("LSUB \"\" \"*\"").await.expect("the store answers"); assert!(taken); pieces.iter().filter_map(|piece| match piece { mailer::Piece::Line(line) => Some(line.trim_end().to_owned()), _ => None }).collect::<Vec<_>>() };
    for folder in &known.folders { assert!(picture.iter().any(|line| line.ends_with(&format!("\"{folder}\"")) || line.ends_with(&format!(" {folder}"))), "{folder} is not subscribed: {picture:?}"); }
    let waited = Instant::now();
    let relayed = loop {
        let relayed = received("Sent ");
        let missing: Vec<&String> = known.sent.iter().filter(|subject| !relayed.contains_key(*subject)).collect();
        if missing.is_empty() { break relayed }
        assert!(waited.elapsed() < Duration::from_secs(120), "the peer did not receive what the member sent: {missing:?}");
        tokio::time::sleep(Duration::from_millis(500)).await;
    };
    assert!(relayed.values().all(|count| *count == 1), "the peer received a submission more than once: {relayed:?}");
    json!({"messages": known.taken.len(), "unsure": known.unsure.len(), "kept": known.kept.len(), "expunged": known.expunged.len(), "folders": known.folders.len(), "sent": known.sent.len(), "made": known.made, "refused": known.refused})
}
/// The operator's word on each recipient whose state is unknown after a move to the second installation: dropped when
/// the message arrived, under the delivery ID it was carried with or before the hold, and sent when an accepted message is missing.
async fn decided(db: &PgPool, pair: &Pair, organization: &str, unknown: &[Uuid], traffic: &Traffic, address: &str, secret: &Credential) -> Vec<&'static str> {
    let mut decisions = Vec::new();
    if unknown.is_empty() { return decisions }
    let between = pair.between();
    let moves = Moves::new(db, &between);
    for id in unknown {
        let accepted = { let known = traffic.known.lock().expect("notes"); (known.taken.clone(), known.sent.clone()) };
        let mut imap = signed_in(&pair.second, address, secret).await.expect("the member signs in at the target");
        // What was accepted a moment ago is still on its way: only what stays missing is.
        let waited = Instant::now();
        let missing = loop {
            let inbox: BTreeSet<String> = listed(&mut imap, "INBOX").await.into_iter().map(|(_, subject, _)| subject).collect();
            let relayed = received("Sent ");
            let missing: Vec<String> = accepted.0.iter().filter(|subject| !inbox.contains(*subject)).chain(accepted.1.iter().filter(|subject| !relayed.contains_key(*subject))).cloned().collect();
            if missing.is_empty() || waited.elapsed() > Duration::from_secs(20) { break missing }
            tokio::time::sleep(Duration::from_millis(500)).await;
        };
        assert!(missing.len() <= unknown.len() - decisions.len(), "accepted messages are missing that the move does not report: {missing:?}, unknown {unknown:?}");
        let (searched, pieces) = imap.command(&format!("UID SEARCH HEADER {} {id}", crate::engine::a::moving::DELIVERY)).await.expect("the store answers");
        assert!(searched);
        let filed = pieces.iter().any(|piece| matches!(piece, mailer::Piece::Line(line) if line.strip_prefix("* SEARCH").is_some_and(|rest| !rest.trim().is_empty())));
        let relayed = received("Sent ").keys().any(|subject| delivery_ids(subject).iter().any(|(delivery, _)| *delivery == id.to_string()));
        let (decision, word) = if filed || relayed || missing.is_empty() { (Decision::Drop, "drop") } else { (Decision::Send, "send") };
        eprintln!("{id} is unknown; missing: {missing:?}; arrived under its delivery ID: {}; the operator says {word}", filed || relayed);
        let after = moves.resolve(organization, *id, decision).await.expect("the operator decides");
        assert!(!after.unknown.contains(id), "{after:?}");
        decisions.push(word);
    }
    decisions
}
/// How often the installation that lets people write changed. Two that both did would change with every other write.
fn turns(known: &Known) -> Vec<usize> {
    let mut writes = known.writes.clone();
    writes.sort_by_key(|(_, from, _)| *from);
    let mut turns: Vec<usize> = Vec::new();
    for (at, _, _) in &writes { if turns.last() != Some(at) { turns.push(*at) } }
    // Nothing the writer that was still took ended after the first write that began at the next one.
    for (at, from, _) in &writes {
        if let Some((_, _, to)) = writes.iter().find(|(other, began, to)| other != at && began < from && to > from) { panic!("both installations took a write at the same moment: {from:?} to {to:?}") }
    }
    turns
}

/// E-25, E-30 and E-32 with the running programs. A domain with two mailboxes moves to the second installation while
/// Mail's process is killed at every point of every step, and the target's store and transport are killed too; then
/// it moves back undisturbed. The whole time a sender has a message every 100 ms and a member makes a change of each
/// kind every 100 ms. Nothing that was accepted is missing or there twice, nothing that was expunged returned, each
/// change that was refused was taken in the end, and no moment had two writers.
#[tokio::test]
#[ignore = "needs two installations of the Engine A harness (tests/engine-a/moves.sh)"]
async fn a_domain_moves_and_moves_back_with_mail_arriving_a_member_at_work_and_mail_killed_at_every_step() {
    limited();
    const ADDRESS: &str = "olivia@move.test";
    let db = database().await;
    let keys = Arc::new(FixtureKeys { secrets: Mutex::new(BTreeMap::new()) });
    let sealer = Sealer::new(&[7; 32]).expect("a key");
    let who = Admitted::synthetic("org-move", Uuid::new_v4());
    let pair = Pair::start(&db, &keys).await;
    let olivia = {
        let hosting = Hosting::new(&db, Some(&*pair.first), &sealer);
        let olivia = side(&hosting, &db, &sealer, &who, "org-move", "move.test", ADDRESS).await;
        // A mailbox that nobody uses moves with it.
        let nobody = member(&db, "org-move").await;
        let _ = hosting.mailbox_create(&who, "nobody@move.test", nobody).await.expect("a second mailbox");
        olivia
    };
    keys.secrets.lock().expect("secrets").insert(olivia.mailbox, olivia.secret.expose().to_owned());
    // Two messages with the same bytes in every respect that the store keeps, and what a member does with a mailbox.
    let mut imap = signed_in(&pair.first, ADDRESS, &olivia.secret).await.expect("the member signs in");
    let same = String::from_utf8(letter(ADDRESS, "The same twice")).expect("text");
    for command in [format!("APPEND INBOX (\\Answered) \"26-Dec-2026 08:00:00 +0000\" {{{}+}}\r\n{same}", same.len()), format!("APPEND INBOX \"26-Dec-2026 08:00:00 +0000\" {{{}+}}\r\n{same}", same.len()),
        "CREATE \"Work.Letters\"".into(), "SUBSCRIBE \"Work.Letters\"".into()] { assert!(imap.command(&command).await.expect("the store answers").0, "{command}"); }
    drop(imap);
    let before = picture(&pair.first, ADDRESS, &olivia.secret).await;
    let old = pair.first.binding.fence();
    let traffic = traffic(ADDRESS, &olivia.secret);
    traffic.more(30).await;
    drop(pair);

    let (there, died, id) = moved(&db, &keys, "org-move", "move.test", (crate::engine::PRIMARY, SECOND), true).await;
    assert_eq!(there.step, MoveStep::Done, "{there:?}");
    // The three moments E-32 names, among the kills: before the switch, in its transaction, and right after it.
    let at = |before: &str, after: &str| died.iter().filter(|(was, is)| was == before && is == after).count();
    assert!(at("reconciling", "reconciling") >= 4 && at("reconciling", "opening") >= 1 && at("opening", "opening") >= 2 && at("copying", "copying") >= 2 && at("holding", "holding") >= 2, "{died:?}");
    let pair = Pair::start(&db, &keys).await;
    // What waited at the hold is handed over one recipient at a time, and where Mail died nobody knows whether the
    // one under way was taken. It is not sent again by itself; the operator, who looks, decides.
    let died_carrying = died.iter().filter(|(was, _)| was == "carrying").count();
    assert!(there.unknown.len() <= died_carrying, "more is unknown than was under way when Mail died: {there:?} {died:?}");
    let decided = decided(&db, &pair, "org-move", &there.unknown, &traffic, ADDRESS, &olivia.secret).await;
    traffic.more(30).await;
    // What was there before the move has its folder, UID, date and bytes.
    let after = picture(&pair.second, ADDRESS, &olivia.secret).await;
    for (folder, was) in before["folders"].as_object().expect("folders") {
        let is = &after["folders"][folder];
        assert_eq!(is["uidValidity"], was["uidValidity"], "{folder}");
        for message in was["messages"].as_array().expect("messages") { assert!(is["messages"].as_array().is_some_and(|all| all.iter().any(|one| one == message)), "{folder}: {message}"); }
    }
    // Where the domain was, nobody signs in and mail is put off, not refused; and an agent takes no revision with a
    // number from before the move.
    let outside = Outside::new();
    assert!(outside.opened(0, ADDRESS, &olivia.secret).await.is_none(), "the kept copy is served");
    let put_off = mailer::send(&outside.hosts[0].0, render::ports::INBOUND, None, PEER, Some("peer@peer.test"), &[ADDRESS], b"Subject: none\r\n\r\n").await.expect("the transport is reached");
    let answers: Vec<u16> = put_off.recipients.iter().chain(&put_off.data).map(|reply| reply.code).collect();
    assert!(answers.last().is_some_and(|code| (400..500).contains(code)), "{answers:?}");
    let late = pair.first.binding.ask(Program::Dovecot, &Request::Switch { revision: 1, hash: "0".repeat(64), fence: old }, Duration::from_secs(20)).await.expect("the agent answers");
    assert_eq!(late.refused, Some(Why::Fenced));
    drop(pair);

    let (back, _, _) = moved(&db, &keys, "org-move", "move.test", (SECOND, crate::engine::PRIMARY), false).await;
    assert_eq!((back.step, back.unknown.len()), (MoveStep::Done, 0), "{back:?}");
    let pair = Pair::start(&db, &keys).await;
    traffic.more(30).await;
    let (known, outside) = traffic.ended().await;
    let seen = verified(&known, &outside, 0, ADDRESS, &olivia.secret).await;
    assert_eq!(turns(&known), [0, 1, 0], "the installation that takes writes changed more often than the domain moved");
    for kind in ["delivery", "append", "flag", "expunge", "folder", "submission"] { assert!(known.made.get(kind).is_some_and(|count| *count >= 5), "{kind}: {:?}", known.made); }
    assert!(known.refused.get("delivery").is_some_and(|count| *count > 0) && known.refused.keys().any(|kind| *kind != "delivery"), "nothing was refused during a hold: {:?}", known.refused);
    assert!(known.unsure.len() <= 5, "{:?}", known.unsure);
    let mut imap = signed_in(&pair.first, ADDRESS, &olivia.secret).await.expect("the member signs in");
    assert_eq!(listed(&mut imap, "INBOX").await.iter().filter(|(_, subject, _)| subject == "The same twice").count(), 2);
    drop(imap);
    result("move", &json!({"kills": died, "heldMs": {"withKills": there.held, "undisturbed": back.held}, "carried": [there.carried, back.carried], "unknownAfterTheKills": decided, "seen": seen, "move": id}));
}

/// The two installations, with somebody who changes one thing in the target's store between the last copy and the
/// moment it is read for the comparison.
struct Planted { between: Between, to: &'static str, plant: Mutex<Option<String>> }
impl Installations for Planted {
    fn knows(&self, installation: &str) -> bool { self.between.knows(installation) }
    fn provider(&self, installation: &str) -> Option<crate::net::Provider> { self.between.provider(installation) }
    fn placed<'a>(&'a self, installation: &'a str, moving: &'a Moving) -> Told<'a, Standing> { self.between.placed(installation, moving) }
    fn copied<'a>(&'a self, from: &'a str, to: &'a str, moving: &'a Moving, mailbox: Uuid, anew: bool) -> Told<'a, bool> { self.between.copied(from, to, moving, mailbox, anew) }
    fn contents<'a>(&'a self, installation: &'a str, moving: &'a Moving, mailbox: Uuid) -> Told<'a, Contents> {
        Box::pin(async move {
            let plant = if installation == self.to { self.plant.lock().expect("the plant").take() } else { None };
            if let Some(plant) = plant { asked(&format!("second-plant-{plant}-{mailbox}")).await; }
            self.between.contents(installation, moving, mailbox).await
        })
    }
    fn waiting<'a>(&'a self, installation: &'a str, moving: &'a Moving) -> Told<'a, Vec<Waiting>> { self.between.waiting(installation, moving) }
    fn carried<'a>(&'a self, from: &'a str, to: &'a str, moving: &'a Moving, waiting: &'a Waiting, delivery: Uuid) -> Told<'a, Carried> { self.between.carried(from, to, moving, waiting, delivery) }
    fn cleared<'a>(&'a self, installation: &'a str, moving: &'a Moving, settled: &'a Settled) -> Told<'a, ()> { self.between.cleared(installation, moving, settled) }
}

/// E-31 with the running stores. Two messages with identical bytes, delivered twice and appended twice, are two
/// messages on the target. One planted difference for each item of move step 4 that a store can have by itself stops
/// the move before its switch, with the source as the writer; the next copy makes the target the source's picture
/// again. (A size that differs alone, a special use, which
/// the store takes from its configuration and lets nobody change, and a recipient twice are planted in `hosting::moves_tests`.)
#[tokio::test]
#[ignore = "needs two installations of the Engine A harness (tests/engine-a/moves.sh)"]
async fn a_planted_difference_in_each_item_stops_the_move_before_its_switch() {
    limited();
    const ADDRESS: &str = "olivia@plant.test";
    let db = database().await;
    let keys = Arc::new(FixtureKeys { secrets: Mutex::new(BTreeMap::new()) });
    let sealer = Sealer::new(&[7; 32]).expect("a key");
    let who = Admitted::synthetic("org-plant", Uuid::new_v4());
    let pair = Pair::start(&db, &keys).await;
    let olivia = side(&Hosting::new(&db, Some(&*pair.first), &sealer), &db, &sealer, &who, "org-plant", "plant.test", ADDRESS).await;
    let outside = Outside::new();
    let twice = letter("peer@peer.test", "Delivered twice");
    for _ in 0..2 { assert_eq!(outside.offered(0, ADDRESS, &twice).await, Some(true)); }
    let mut imap = signed_in(&pair.first, ADDRESS, &olivia.secret).await.expect("the member signs in");
    let waited = Instant::now();
    while listed(&mut imap, "INBOX").await.len() < 2 { assert!(waited.elapsed() < Duration::from_secs(60), "the messages were not delivered"); tokio::time::sleep(Duration::from_millis(250)).await; }
    let same = String::from_utf8(letter(ADDRESS, "Appended twice")).expect("text");
    let append = format!("APPEND INBOX \"26-Dec-2026 08:00:00 +0000\" {{{}+}}\r\n{same}", same.len());
    for command in [append.as_str(), &append, "SELECT INBOX", "UID STORE 2 +FLAGS (\\Flagged $Mine)", "CREATE Work", "CREATE Empty", "SUBSCRIBE Empty", "UID COPY 1:4 Work"] {
        assert!(imap.command(command).await.expect("the store answers").0, "{command}");
    }
    drop(imap);
    let before = picture(&pair.first, ADDRESS, &olivia.secret).await;
    let planted = Planted { between: pair.between(), to: SECOND, plant: Mutex::new(None) };
    let moves = Moves::new(&db, &planted);
    let id = moves.begin("org-plant", "plant.test", crate::engine::PRIMARY, SECOND).await.expect("the move begins");
    let mut stopped = BTreeMap::new();
    for (plant, wanted) in [("flag", vec![Item::Flags]), ("keyword", vec![Item::Keywords]), ("subscription", vec![Item::Subscription]), ("validity", vec![Item::Validity]), ("next", vec![Item::NextUid]),
        ("extra", vec![Item::MessageExtra, Item::Count, Item::NextUid]), ("missing", vec![Item::MessageMissing, Item::Count]), ("uid", vec![Item::MessageMissing, Item::MessageExtra]), ("content", vec![Item::Content]),
        ("received", vec![Item::Received]), ("folderextra", vec![Item::FolderExtra]), ("foldermissing", vec![Item::FolderMissing])] {
        *planted.plant.lock().expect("the plant") = Some(plant.to_owned());
        let result = moves.advance("org-plant", id).await;
        eprintln!("planted {plant}: {result:?}");
        assert!(planted.plant.lock().expect("the plant").is_none(), "{plant} was not planted: {result:?}");
        let Err(Stopped::Different(found)) = result else { panic!("{plant}: the move did not stop: {result:?}") };
        let items: Vec<Item> = found.iter().map(|one| one.item).collect();
        assert!(wanted.iter().all(|item| items.contains(item)), "{plant}: {found:?}");
        assert!(found.iter().all(|one| one.mailbox == Some(olivia.mailbox.0)), "{plant}: {found:?}");
        assert_eq!((step_of(&db, id).await.as_str(), writers(&db, "plant.test").await), ("reconciling", vec![(crate::engine::PRIMARY.to_owned(), false)]), "{plant}");
        assert!(outside.opened(1, ADDRESS, &olivia.secret).await.is_none(), "{plant}: the target lets the member in");
        stopped.insert(plant, format!("{items:?}"));
    }
    let done = moves.advance("org-plant", id).await.expect("without a difference the move goes on to its end");
    assert_eq!(done.step, MoveStep::Done);
    assert_eq!(picture(&pair.second, ADDRESS, &olivia.secret).await, before, "the target is not what the source was");
    let mut imap = signed_in(&pair.second, ADDRESS, &olivia.secret).await.expect("the member signs in at the target");
    let inbox = listed(&mut imap, "INBOX").await;
    for subject in ["Delivered twice", "Appended twice"] { assert_eq!(inbox.iter().filter(|(_, of, _)| of == subject).count(), 2, "{subject}: {inbox:?}"); }
    let back = Moves::new(&db, &planted.between);
    let id = back.begin("org-plant", "plant.test", SECOND, crate::engine::PRIMARY).await.expect("the move back begins");
    assert_eq!(back.advance("org-plant", id).await.expect("the domain moves back").step, MoveStep::Done);
    result("move-planted", &json!({"stoppedBy": stopped, "messages": inbox.len(), "heldMs": done.held}));
}

/// The delivery IDs of the messages with a subject in the member's inbox.
async fn inbox_ids(imap: &mut mailer::Imap, subject: &str) -> Vec<String> {
    let uids: Vec<u32> = listed(imap, "INBOX").await.into_iter().filter(|(_, of, _)| of == subject).map(|(uid, _, _)| uid).collect();
    let mut found = Vec::new();
    for uid in uids {
        let (_, pieces) = imap.command(&format!("UID FETCH {uid} (BODY.PEEK[HEADER.FIELDS ({})])", crate::engine::a::moving::DELIVERY)).await.expect("the store answers");
        found.push(pieces.iter().find_map(|piece| match piece { mailer::Piece::Literal(bytes) => String::from_utf8_lossy(bytes).trim().split_once(": ").map(|(_, id)| id.to_owned()), _ => None }).unwrap_or_default());
    }
    found.sort();
    found
}
async fn until(what: &str, within: u64, mut done: impl AsyncFnMut() -> bool) {
    let waited = Instant::now();
    while !done().await { assert!(waited.elapsed() < Duration::from_secs(within), "{what}"); tokio::time::sleep(Duration::from_millis(250)).await; }
}

/// E-33 with the running transports, counted by the peers by delivery ID. At the hold wait: two recipients of a
/// member's message of which a third had it already, two messages of which the peer took the end and lost its answer,
/// two inbound messages with the same bytes, and one whose other recipient belongs to a domain that stays. Those that
/// certainly were not delivered are delivered once by the target; the two uncertain ones are reported and not sent
/// again until the operator says so. Then the domain moves back while the two transports hold a message under the same
/// queue identifier, for the same recipient and with the same bytes, which are two deliveries and stay two.
#[tokio::test]
#[ignore = "needs two installations of the Engine A harness (tests/engine-a/moves.sh)"]
async fn recipients_outstanding_at_the_hold_are_delivered_once_and_an_uncertain_one_only_by_the_operators_word() {
    limited();
    const ADDRESS: &str = "olivia@carry.test";
    let db = database().await;
    let keys = Arc::new(FixtureKeys { secrets: Mutex::new(BTreeMap::new()) });
    let sealer = Sealer::new(&[7; 32]).expect("a key");
    let (who, stays) = (Admitted::synthetic("org-carry", Uuid::new_v4()), Admitted::synthetic("org-stays", Uuid::new_v4()));
    let pair = Pair::start(&db, &keys).await;
    let (olivia, noah) = { let hosting = Hosting::new(&db, Some(&*pair.first), &sealer);
        (side(&hosting, &db, &sealer, &who, "org-carry", "carry.test", ADDRESS).await, side(&hosting, &db, &sealer, &stays, "org-stays", "stays.test", "noah@stays.test").await) };
    keys.secrets.lock().expect("secrets").insert(olivia.mailbox, olivia.secret.expose().to_owned());
    let outside = Outside::new();
    let queue = |engine: Arc<EngineA>| async move { engine.queued().await.expect("the transport's queue") };

    let submitted = async |at: usize, to: &[&str], subject: &str| assert_eq!(outside.submitted(at, ADDRESS, &olivia.secret, to, &letter(ADDRESS, subject)).await, Some(true), "{subject}");
    // What another case left in the queue is not this one's.
    let earlier: HashSet<String> = queue(pair.first.clone()).await.into_iter().map(|one| one.message).collect();
    submitted(0, &["first@peer.test", "carry-second@peer.test", "carry-third@peer.test"], "Three ways").await;
    submitted(0, &["silent-one@peer.test"], "No answer, dropped").await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    submitted(0, &["silent-two@peer.test"], "No answer, sent").await;
    until("the peer did not receive what it should", 90, async || delivery_ids("Three ways").len() == 1 && delivery_ids("No answer, dropped").len() == 1 && delivery_ids("No answer, sent").len() == 1).await;
    asked("partition-store").await;
    let recipients = [ADDRESS, "noah@stays.test"];
    for _ in 0..2 { assert_eq!(outside.offered(0, ADDRESS, &letter("peer@peer.test", "The same at the hold")).await, Some(true)); }
    let mixed = mailer::send(&outside.hosts[0].0, render::ports::INBOUND, None, PEER, Some("peer@peer.test"), &recipients, &letter("peer@peer.test", "For two domains")).await.expect("the transport is reached");
    assert!(mixed.data.is_some_and(|reply| reply.positive()));
    until("the transport did not give up on the store for now", 90, async || {
        let held: Vec<_> = queue(pair.first.clone()).await.into_iter().filter(|one| !earlier.contains(&one.message)).collect();
        held.iter().filter(|one| one.sender == "peer@peer.test" && one.recipients.iter().all(|to| to.certain)).count() == 3
            && held.iter().flat_map(|one| &one.recipients).filter(|to| !to.certain).count() == 2
    }).await;
    asked("heal-store").await;
    whole(&pair.first, "org-carry", "after the store came back").await;

    let between = pair.between();
    let moves = Moves::new(&db, &between);
    let report = moves.report("org-carry", "carry.test", crate::engine::PRIMARY, SECOND).await.expect("the report");
    assert_eq!((report.waiting, report.refused.len()), (7, 0), "{report:?}");
    let id = moves.begin("org-carry", "carry.test", crate::engine::PRIMARY, SECOND).await.expect("the move begins");
    // The transport can not take one recipient out of a message, so the move waits for the other domain's.
    let first = moves.advance("org-carry", id).await;
    assert!(matches!(first, Err(Stopped::Refused(Refused::Because(Refusal::Deferred)))), "{first:?}");
    assert_eq!(step_of(&db, id).await, "carrying");
    let mut there = signed_in(&pair.second, ADDRESS, &olivia.secret).await.expect("the domain is open at the target");
    asked("flush-transport").await;
    let mut noahs = signed_in(&pair.first, noah.address, &noah.secret).await.expect("the other member signs in");
    until("the other domain's recipient did not get its message", 120, async || listed(&mut noahs, "INBOX").await.len() == 1).await;
    let mut done = moves.advance("org-carry", id).await;
    for _ in 0..20 { if done.is_ok() { break } tokio::time::sleep(Duration::from_millis(500)).await; done = moves.advance("org-carry", id).await; }
    let done = done.expect("the move ends");
    assert_eq!((done.step, done.carried, done.unknown.len()), (MoveStep::Done, 5, 2), "{done:?}");
    // The inbound ones, once each, each with a delivery ID of its own although two have the same bytes.
    let (same, two) = (inbox_ids(&mut there, "The same at the hold").await, inbox_ids(&mut there, "For two domains").await);
    assert!(same.len() == 2 && two.len() == 1 && same.iter().chain(&two).all(|id| id.parse::<Uuid>().is_ok()) && same[0] != same[1], "{same:?} {two:?}");
    // The peer puts the outstanding ones off once more, and then takes each once, under the delivery ID it was carried with.
    asked("second-peer-accepts-carry").await;
    asked("second-flush-transport").await;
    until("the outstanding recipients did not get the message", 120, async || { asked("second-flush-transport").await; delivery_ids("Three ways").len() >= 3 }).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let three = delivery_ids("Three ways");
    let reached: BTreeSet<&str> = three.iter().flat_map(|(_, to)| to.iter().map(String::as_str)).collect();
    let ids: BTreeSet<&str> = three.iter().map(|(id, _)| id.as_str()).collect();
    assert!(three.len() == 3 && reached.len() == 3 && ids.len() == 3 && three.iter().all(|(id, to)| to.len() == 1 && id.is_empty() == (to[0] == "first@peer.test")), "{three:?}");
    // Nobody sent the uncertain ones again, although the transport was asked to try everything it holds.
    asked("flush-transport").await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!((delivery_ids("No answer, dropped").len(), delivery_ids("No answer, sent").len()), (1, 1));
    asked("second-peer-accepts-silent").await;
    let after = moves.resolve("org-carry", done.unknown[0], Decision::Drop).await.expect("the operator drops one");
    assert_eq!(after.unknown, done.unknown[1..], "{after:?}");
    let after = moves.resolve("org-carry", done.unknown[1], Decision::Send).await.expect("the operator sends the other");
    assert!(after.unknown.is_empty(), "{after:?}");
    until("what the operator sent again did not arrive", 120, async || delivery_ids("No answer, sent").len() == 2).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let sent = delivery_ids("No answer, sent");
    assert!(sent.len() == 2 && sent[0].0.is_empty() && sent[1].0 == done.unknown[1].to_string(), "{sent:?}");
    assert_eq!(delivery_ids("No answer, dropped").len(), 1);
    let left = queue(pair.first.clone()).await;
    assert!(left.iter().all(|one| !one.sender.starts_with(&olivia.mailbox.0.to_string()) && one.recipients.iter().all(|to| !to.address.starts_with(&olivia.mailbox.0.to_string()))), "the source still holds something of the domain: {left:?}");

    // Back again, with one queue identifier for two deliveries.
    const SAME: &str = "The same identifier";
    submitted(1, &["again-one@peer.test"], SAME).await;
    let of = |held: Vec<wire::Queued>| -> Vec<String> { held.into_iter().filter(|one| one.recipients.iter().any(|to| to.address == "again-one@peer.test")).map(|one| one.message).collect() };
    let deferred = async |engine: &Arc<EngineA>, count: usize| until("the message does not wait", 60, async || of(queue(engine.clone()).await).len() == count).await;
    deferred(&pair.second, 1).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let source = of(queue(pair.second.clone()).await).remove(0);
    let id = moves.begin("org-carry", "carry.test", SECOND, crate::engine::PRIMARY).await.expect("the move back begins");
    // The points are counted from the start of each step, so that the process dies where the last step begins and
    // hands nothing over.
    let (mut point, mut within) = (0, String::new());
    loop {
        let step = step_of(&db, id).await;
        if step == "carrying" { break }
        if step != within { within = step; point = 0; }
        point += 1;
        assert!(point < 30, "the move does not come to the recipients");
        let dying = Moves::new(&db, &between);
        dying.kill.store(point, Ordering::SeqCst);
        let _ = dying.advance("org-carry", id).await;
    }
    assert_eq!(of(queue(pair.second.clone()).await), [source.clone()], "the recipient was carried before the other message was there, so this case shows nothing");
    submitted(0, &["again-one@peer.test"], SAME).await;
    deferred(&pair.first, 1).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let own = of(queue(pair.first.clone()).await).remove(0);
    asked(&format!("renumber-{own}-{source}")).await;
    assert_eq!(of(queue(pair.first.clone()).await), [source.clone()], "the target's message did not get the source's identifier");
    let back = moves.advance("org-carry", id).await.expect("the move back ends");
    assert_eq!((back.step, back.carried, back.unknown.len()), (MoveStep::Done, 1, 0), "{back:?}");
    let held = of(queue(pair.first.clone()).await);
    assert!(held.len() == 2 && held.contains(&source), "{held:?}");
    assert!(of(queue(pair.second.clone()).await).is_empty(), "the source still has the message");
    assert_eq!(delivery_ids(SAME).len(), 0);
    asked("peer-accepts-again").await;
    until("the two deliveries did not arrive", 120, async || { asked("flush-transport").await; delivery_ids(SAME).len() >= 2 }).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let two = delivery_ids(SAME);
    assert!(two.len() == 2 && two[0].0.is_empty() && two[1].0.parse::<Uuid>().is_ok(), "{two:?}");
    result("move-queue", &json!({"waiting": report.waiting, "carried": done.carried, "unknown": done.unknown.len(), "threeWays": three, "afterTheOperator": sent.len(), "sameIdentifier": {"identifier": source, "delivered": two.len()}, "heldMs": [done.held, back.held]}));
}
