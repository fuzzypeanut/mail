//! Stand-ins for the three agents of Engine A, in memory, for tests of Mail's own side of the revision protocol and
//! the lease without an engine (`revision::StandIn`). No program runs and nothing is listened on. A stand-in keeps what
//! an agent keeps (the staged revisions, the one in force, whether its program runs and until when its lease lasts)
//! and answers the verbs of `wire` as the agent does (`agent/main.rs`), as far as Mail can tell from the answers.
//! The store's stand-in takes a sign-in for a user while it runs a revision whose `passwd` file names the user, and
//! holds the sessions a test opens. What only the real programs show (a reload, a checker, a session that is ended)
//! is the live cases' (`live.rs`), not this file's.

use std::{collections::BTreeMap, sync::{Arc, Mutex}, time::{Duration, Instant}};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use super::{EngineA, LIMITS, render::{Limits, Program}, revision::{Binding, StandIn}, wire::{self, Answer, Named, Request, State, Why}};

/// One request an agent's stand-in was asked, when it was let through (`still`), and whether it was done.
#[derive(Clone, Debug)]
pub(crate) struct Asked { pub at: Instant, pub verb: &'static str, pub revision: u64, pub done: bool }

#[derive(Default)]
struct Agent {
    /// The configuration volume: the staged revisions and the one in force.
    held: BTreeMap<(u64, String), (String, BTreeMap<String, Vec<u8>>)>,
    current: Option<Named>,
    loaded: Option<Named>,
    running: bool,
    until: Option<Instant>,
    reads: u64,
    lapses: u64,
    fence: u64,
    /// The agent is not reached.
    down: bool,
    sessions: BTreeMap<String, u32>,
    /// The store does not answer about sessions (it is starting, or its administration socket is not there).
    silent: bool,
    /// The next switches are held up, one each, for longer than the lease they bring.
    late: u32,
    /// What is on the program's other volumes (the mailboxes, the queue): a replaced configuration volume leaves it.
    data: u64,
    asked: Vec<Asked>,
    /// The transport only: what is on hold, what it becomes just before the next release is answered, and the messages
    /// that were released.
    waiting: Vec<wire::Waiting>,
    meanwhile: Option<Vec<wire::Waiting>>,
    released: Vec<String>,
    /// The next release is done and its answer is lost.
    release_lost: bool,
    release_busy: bool,
}

fn slot(program: Program) -> usize { match program { Program::Postfix => 0, Program::Dovecot => 1, Program::Rspamd => 2 } }
const LEASE: Duration = Duration::from_millis(wire::LEASE_MS);

impl Agent {
    fn lapsed(&mut self, now: Instant) {
        if self.running && self.until.is_none_or(|until| until <= now) { self.running = false; self.loaded = None; self.lapses += 1; }
    }
    fn named(&self, revision: u64, hash: &str) -> Option<Named> {
        self.held.get(&(revision, hash.to_owned())).map(|(part, _)| Named { revision, hash: hash.to_owned(), part: part.clone() })
    }
    fn intact(&self) -> bool { self.current.as_ref().is_some_and(|current| self.held.contains_key(&(current.revision, current.hash.clone()))) }
    fn whole(&self) -> bool { self.running && self.loaded.is_some() && self.loaded == self.current && self.intact() }
    fn state(&self, program: Program, now: Instant) -> State {
        let staged = self.held.iter().map(|((revision, hash), (part, _))| Named { revision: *revision, hash: hash.clone(), part: part.clone() }).filter(|named| Some(named) != self.current.as_ref()).collect();
        State { protocol: wire::PROTOCOL, program: program.directory().to_owned(), running: self.running, loaded: self.loaded.clone(), current: self.current.clone(), intact: self.intact(), staged,
            reads: self.reads, leased: self.running && self.until.is_some_and(|until| until > now), lapses: self.lapses, fence: self.fence }
    }
    /// Whether the store would let this user sign in: the revision it runs names the user in its password file.
    fn signs_in(&self, user: &str) -> bool {
        self.whole() && self.loaded.as_ref().and_then(|loaded| self.held.get(&(loaded.revision, loaded.hash.clone()))).is_some_and(|(_, files)| {
            files.iter().any(|(path, bytes)| path.ends_with("passwd") && String::from_utf8_lossy(bytes).lines().any(|line| line.starts_with(&format!("{user}:"))))
        })
    }
    /// None: it was done, and its answer is lost.
    fn answer(&mut self, program: Program, request: &Request, began: Instant) -> Option<Answer> {
        self.lapsed(began);
        let (mut sessions, mut sign_in, mut queued, mut held, mut mailboxes) = (None, None, None, None, None);
        let mut lost = false;
        let transport = |agent: &Agent| if program != Program::Postfix { Err(Why::NotThisProgram) } else if !agent.running { Err(Why::Failed) } else { Ok(()) };
        let (verb, revision) = match request {
            Request::Report {} => ("report", 0), Request::Stage { revision, .. } => ("stage", *revision), Request::Switch { revision, .. } => ("switch", *revision),
            Request::Renew { revision, .. } => ("renew", *revision), Request::Discard { revision, .. } => ("discard", *revision), Request::EndSessions { .. } => ("end-sessions", 0),
            Request::Sessions { .. } => ("sessions", 0), Request::Queue {} => ("queue", 0),
            Request::Held {} => ("held", 0), Request::Release { .. } => ("release", 0), Request::Mailboxes {} => ("mailboxes", 0), Request::Fence { fence } => ("fence", *fence),
            Request::Draining {} | Request::Queued {} | Request::Message { .. } | Request::Hold { .. } | Request::Remove { .. } | Request::Deliver { .. }
                | Request::Contents { .. } | Request::Send { .. } | Request::Take { .. } => ("move", 0),
        };
        let store = |agent: &Agent| if program != Program::Dovecot { Err(Why::NotThisProgram) } else if agent.silent || !agent.whole() { Err(Why::Failed) } else { Ok(()) };
        let done = match request {
            Request::Report {} => Ok(()),
            Request::Stage { fence, .. } | Request::Switch { fence, .. } if *fence < self.fence => Err(Why::Fenced),
            Request::Fence { fence } => if *fence < self.fence { Err(Why::Fenced) } else { self.fence = *fence; Ok(()) },
            Request::Stage { revision, hash, part, files, .. } => {
                let files = files.iter().map(|file| (file.path.clone(), STANDARD.decode(&file.content).unwrap_or_default())).collect();
                self.held.entry((*revision, hash.clone())).or_insert((part.clone(), files));
                Ok(())
            }
            Request::Switch { revision, hash, .. } => match self.named(*revision, hash) {
                None => Err(Why::NotStaged),
                Some(named) => {
                    if !self.running || self.loaded.as_ref().map(|loaded| &loaded.part) != Some(&named.part) { self.reads += 1; }
                    (self.current, self.loaded, self.running, self.until) = (Some(named.clone()), Some(named), true, Some(began + LEASE));
                    if self.late > 0 { self.late -= 1; (self.loaded, self.running, self.until) = (None, false, Some(began)); self.lapses += 1; }
                    Ok(())
                }
            },
            Request::Renew { revision, hash } => match self.current.clone().filter(|current| current.revision == *revision && current.hash == *hash) {
                None => Err(Why::NotInForce),
                Some(_) if !self.intact() => Err(Why::HashMismatch),
                Some(current) if self.running && self.loaded.as_ref() != Some(&current) => Err(Why::NotInForce),
                Some(current) => {
                    if !self.running { (self.running, self.loaded) = (true, Some(current)); self.reads += 1; }
                    self.until = Some(self.until.map_or(began + LEASE, |until| until.max(began + LEASE)));
                    Ok(())
                }
            },
            Request::Discard { revision, hash } => {
                if self.current.as_ref().is_some_and(|current| current.revision == *revision && current.hash == *hash) { Err(Why::InForce) } else { self.held.remove(&(*revision, hash.clone())); Ok(()) }
            }
            Request::EndSessions { user } => store(self).map(|_| { self.sessions.remove(user); sessions = Some(0); }),
            Request::Sessions { user } => store(self).map(|_| { sessions = Some(self.sessions.get(user).copied().unwrap_or(0)); sign_in = Some(self.signs_in(user)); }),
            Request::Queue {} => if program != Program::Postfix { Err(Why::NotThisProgram) } else if !self.running { Err(Why::Failed) } else { queued = Some(0); Ok(()) },
            // The held queue is what a test put there; no stand-in has a mailbox directory. The real ones are the live cases' (tests/engine-a.sh).
            Request::Held {} => transport(self).map(|_| held = Some(self.waiting.clone())),
            Request::Release { review } => transport(self).and_then(|_| {
                if std::mem::take(&mut self.release_busy) { return Err(Why::Busy) }
                if let Some(now) = self.meanwhile.take() { self.waiting = now }
                if wire::reviewed(&self.waiting) != *review { return Err(Why::NotReviewed) }
                self.released.extend(self.waiting.drain(..).map(|one| one.message));
                lost = std::mem::take(&mut self.release_lost);
                Ok(())
            }),
            Request::Mailboxes {} => store(self).map(|_| mailboxes = Some(Vec::new())),
            _ => Err(Why::Failed),
        };
        self.asked.push(Asked { at: began, verb, revision, done: done.is_ok() });
        if lost { return None }
        Some(Answer { refused: done.err(), sessions, sign_in, queued, held, mailboxes, ..Answer::of(self.state(program, began)) })
    }
}

/// The three stand-ins: transport, store, filter.
pub(crate) struct Agents { agents: Mutex<[Agent; 3]> }
impl Agents {
    pub(crate) fn new() -> Arc<Agents> { Arc::new(Agents { agents: Mutex::new(Default::default()) }) }
    fn agent<T>(&self, program: Program, act: impl FnOnce(&mut Agent) -> T) -> T { act(&mut self.agents.lock().unwrap_or_else(|poisoned| poisoned.into_inner())[slot(program)]) }
    /// An adapter bound to these stand-ins, with the limits of the binary and no tables attached.
    pub(crate) fn engine(self: &Arc<Self>) -> EngineA { EngineA::new(Binding::standing(self.clone()), Limits::new(LIMITS).expect("the limits"), None, 2) }
    /// What the agent reports now.
    pub(crate) fn state(&self, program: Program) -> State { self.agent(program, |agent| { let now = Instant::now(); agent.lapsed(now); agent.state(program, now) }) }
    /// Every request the agent was asked, in order.
    pub(crate) fn asked(&self, program: Program) -> Vec<Asked> { self.agent(program, |agent| agent.asked.clone()) }
    /// The agent is not reached, or is again.
    pub(crate) fn down(&self, program: Program, down: bool) { self.agent(program, |agent| agent.down = down) }
    /// The store answers nothing about sessions, or does again.
    pub(crate) fn silent(&self, silent: bool) { self.agent(Program::Dovecot, |agent| agent.silent = silent) }
    /// The next `times` switches of this program are held up for longer than the lease they bring.
    pub(crate) fn late(&self, program: Program, times: u32) { self.agent(program, |agent| agent.late = times) }
    /// The workload was replaced with an empty configuration volume: no revision is held and nothing runs. Its other
    /// volumes are the ones it had.
    pub(crate) fn replace_configuration(&self, program: Program) {
        self.agent(program, |agent| { agent.held.clear(); (agent.current, agent.loaded, agent.running, agent.until) = (None, None, false, None); agent.sessions.clear(); })
    }
    /// Something is written to the program's other volumes (a message in a mailbox, a message in the queue).
    pub(crate) fn keep(&self, program: Program) { self.agent(program, |agent| agent.data += 1) }
    pub(crate) fn kept(&self, program: Program) -> u64 { self.agent(program, |agent| agent.data) }
    /// What the transport holds back, as after a restore.
    pub(crate) fn hold(&self, waiting: &[wire::Waiting]) { self.agent(Program::Postfix, |agent| agent.waiting = waiting.to_vec()) }
    /// What is on hold becomes this between Mail's look and the release that follows it.
    pub(crate) fn hold_meanwhile(&self, waiting: &[wire::Waiting]) { self.agent(Program::Postfix, |agent| agent.meanwhile = Some(waiting.to_vec())) }
    pub(crate) fn busy_at_the_next_release(&self) { self.agent(Program::Postfix, |agent| agent.release_busy = true) }
    pub(crate) fn lose_the_next_release(&self) { self.agent(Program::Postfix, |agent| agent.release_lost = true) }
    /// The messages that were released, in order.
    pub(crate) fn released(&self) -> Vec<String> { self.agent(Program::Postfix, |agent| agent.released.clone()) }
    /// Sessions of a user are open at the store.
    pub(crate) fn open(&self, user: &str, sessions: u32) { self.agent(Program::Dovecot, |agent| { agent.sessions.insert(user.to_owned(), sessions); }) }
    /// The sessions of a user the store holds. A store that does not run holds none.
    pub(crate) fn sessions(&self, user: &str) -> u32 { self.agent(Program::Dovecot, |agent| { agent.lapsed(Instant::now()); if agent.running { agent.sessions.get(user).copied().unwrap_or(0) } else { 0 } }) }
    /// Whether the store takes a sign-in of this user now: it runs, under a lease, a revision that names the user.
    pub(crate) fn signs_in(&self, user: &str) -> bool { self.agent(Program::Dovecot, |agent| { agent.lapsed(Instant::now()); agent.signs_in(user) }) }
    /// Whether all three programs run this revision under a lease.
    pub(crate) fn run(&self, revision: u64, hash: &str) -> bool {
        Program::ALL.into_iter().all(|program| { let state = self.state(program); state.leased && super::revision::runs(&state, revision, hash) })
    }
}
impl StandIn for Agents {
    fn ask(&self, program: Program, request: &Request, still: Option<&(dyn Fn() -> bool + Sync)>) -> Option<Answer> {
        self.agent(program, |agent| {
            if agent.down { return None }
            // As the agent counts: from the connection, which stands when Mail looks once more whether to send.
            let began = Instant::now();
            if !still.is_none_or(|still| still()) { return None }
            agent.answer(program, request, began)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;
    use crate::{engine::{Address, Checked, CredentialId, Domain, Engine, Mailbox, MailboxId, Reach}, secret::Credential};
    use super::super::lease::Held;

    async fn until(what: &str, within: Duration, mut reached: impl FnMut() -> bool) {
        let began = Instant::now();
        while !reached() {
            assert!(began.elapsed() < within, "{what}: not within {within:?}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    fn renewed(engine: &EngineA) -> bool { let leases = engine.leases(); [leases.transport, leases.store, leases.filter] == [Held::Renewed; 3] }

    /// The review of pull request 56, "lost or corrupt active revision volume never reconverges". The store's
    /// workload is replaced with an empty configuration volume while its mailboxes, and the transport's queue, stay.
    /// Nothing is asked of the engine afterwards: no change, no status. Mail finds out by the renewal the new agent
    /// refuses, renews the revision nowhere from then on, and puts the same revision in force again through the
    /// revision protocol; only then is it renewed again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_replaced_configuration_volume_gets_the_revision_in_force_again_with_nothing_asked() {
        let agents = Agents::new();
        let engine = Arc::new(agents.engine());
        let who = Checked::synthetic("org-volume", Uuid::new_v4());
        let domain = Domain::parse("volume.test").expect("a domain");
        engine.domain_add(&who, &domain).await.expect("the domain is added");
        engine.domain_verify(&who, &domain).await.expect("the domain is verified");
        let mailbox = Mailbox { id: MailboxId(Uuid::new_v4()), address: Address::parse("olivia@volume.test").expect("an address"), account: Uuid::new_v4() };
        engine.mailbox_create(&who, &mailbox).await.expect("the mailbox is created");
        engine.credential_issue(&who, mailbox.id, CredentialId(Uuid::new_v4()), &Credential::from("a synthetic secret")).await.expect("the credential is issued");
        let status = engine.status(Reach::Organization(&who)).await.expect("the status");
        let (number, hash) = (status.active_revision, status.parts[0].hash.clone());
        assert!(status.healthy && agents.run(number, &hash), "the revision is not in force before the volume is replaced: {status:?}");
        tokio::spawn(EngineA::keeping(Arc::downgrade(&engine)));
        until("every lease is renewed", Duration::from_secs(10), || renewed(&engine)).await;
        assert!(agents.signs_in("olivia@volume.test"));
        agents.keep(Program::Dovecot);
        agents.keep(Program::Postfix);

        let replaced = Instant::now();
        agents.replace_configuration(Program::Dovecot);
        assert!(!agents.signs_in("olivia@volume.test") && agents.state(Program::Dovecot).current.is_none());
        // From here on the test only watches: the stand-ins, and what Mail says about its leases.
        until("Mail finds that an agent does not hold the revision", Duration::from_secs(10), || engine.losses() == 1).await;
        let found = engine.lost_at().expect("when Mail gave the revision up");
        until("the revision is in force everywhere and renewed again", Duration::from_secs(30), || agents.run(number, &hash) && renewed(&engine) && engine.leases().revision == Some(number)).await;
        let restored = replaced.elapsed();

        assert_eq!(engine.losses(), 1, "the revision was given up more than once");
        assert!(agents.signs_in("olivia@volume.test"), "the store does not take the member's sign-in again");
        assert_eq!((agents.kept(Program::Dovecot), agents.kept(Program::Postfix)), (1, 1), "the mailboxes or the queue were touched");
        // The same revision, under its own number: what Mail's tables acknowledged for it still names what runs.
        for program in Program::ALL {
            let state = agents.state(program);
            assert_eq!(state.loaded.as_ref().map(|loaded| (loaded.revision, loaded.hash.as_str())), Some((number, hash.as_str())), "{program:?}");
        }
        // The fencing: the store's new agent was staged the revision and asked to switch, as for any revision, and
        // from the moment Mail knew until the switch no agent was sent a renewal.
        let store = agents.asked(Program::Dovecot);
        let refused = store.iter().position(|asked| asked.at >= replaced && asked.verb == "renew" && !asked.done).expect("the new agent refused a renewal");
        let staged = store.iter().position(|asked| asked.at >= replaced && asked.verb == "stage" && asked.revision == number && asked.done).expect("the new agent was staged the revision");
        let switched = store.iter().position(|asked| asked.at >= replaced && asked.verb == "switch" && asked.revision == number && asked.done).expect("the new agent was asked to switch");
        assert!(refused < staged && staged < switched, "{store:?}");
        for program in Program::ALL {
            let asked = agents.asked(program);
            let switch = asked.iter().find(|asked| asked.at > found && asked.verb == "switch").map(|asked| asked.at).expect("every program is asked to switch");
            let between: Vec<&Asked> = asked.iter().filter(|asked| asked.verb == "renew" && asked.at > found && asked.at < switch).collect();
            assert!(between.is_empty(), "{program:?} was sent a renewal after Mail knew the revision was not in force everywhere and before it was switched: {between:?}");
        }
        eprintln!("the revision was in force again {restored:?} after the volume was replaced");
    }

    /// A mailbox with a credential, on an engine that runs. The engine, the caller, the mailbox and its credential.
    async fn serving(agents: &Arc<Agents>, name: &str) -> (Arc<EngineA>, Checked, MailboxId, CredentialId) {
        let engine = Arc::new(agents.engine());
        let who = Checked::synthetic(&format!("org-{name}"), Uuid::new_v4());
        let domain = Domain::parse(&format!("{name}.test")).expect("a domain");
        engine.domain_add(&who, &domain).await.expect("the domain is added");
        engine.domain_verify(&who, &domain).await.expect("the domain is verified");
        let mailbox = Mailbox { id: MailboxId(Uuid::new_v4()), address: Address::parse(&format!("olivia@{name}.test")).expect("an address"), account: Uuid::new_v4() };
        let credential = CredentialId(Uuid::new_v4());
        engine.mailbox_create(&who, &mailbox).await.expect("the mailbox is created");
        engine.credential_issue(&who, mailbox.id, credential, &Credential::from("a synthetic secret")).await.expect("the credential is issued");
        (engine, who, mailbox.id, credential)
    }

    /// The review of pull request 56, "one-shot recovery of pending withdrawals can freeze all mail", the rest of it.
    /// A withdrawal's revision is in force everywhere and the store does not say that the sessions ended. Nothing is
    /// renewed while the withdrawal is owed, so the programs stop, and a store that is stopped confirms nothing. Asked
    /// again, Mail puts the same revision in force again and gets its answer; `lost`: also when the store's volume was
    /// replaced meanwhile. Mail is not started again, and no other change is made.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_withdrawal_whose_confirmation_outlasted_the_lease_is_confirmed_when_it_is_asked_again() {
        for (name, lost, disables) in [("again-revoked", false, false), ("again-replaced", true, false), ("again-disabled", false, true)] {
            let agents = Agents::new();
            let (engine, who, mailbox, credential) = serving(&agents, name).await;
            let user = format!("olivia@{name}.test");
            tokio::spawn(EngineA::keeping(Arc::downgrade(&engine)));
            until("every lease is renewed", Duration::from_secs(10), || renewed(&engine)).await;
            agents.open(&user, 1);
            agents.silent(true);
            // True: confirmed.
            let ask = || async {
                if disables { engine.mailbox_disable(&who, mailbox).await.is_ok_and(|change| change.state == crate::engine::RevisionState::Active) }
                else { engine.credential_revoke(&who, mailbox, credential).await.is_ok_and(|answer| answer.sign_in_refused && answer.open_sessions == 0) }
            };
            assert!(!ask().await, "{name}: confirmed by a store that said nothing");
            tokio::time::sleep(LEASE + Duration::from_millis(300)).await;
            assert!(Program::ALL.into_iter().all(|program| !agents.state(program).running) && engine.leases().withdrawals_owed == 1, "{name}: a program runs on while the withdrawal is owed");
            if lost { agents.replace_configuration(Program::Dovecot) }
            agents.silent(false);
            let asked = Instant::now();
            assert!(ask().await, "{name}: the store is back and the withdrawal is not confirmed");
            // It was not a renewal that brought the programs back before the answer.
            for program in Program::ALL { assert!(agents.asked(program).iter().filter(|one| one.at > asked).find(|one| matches!(one.verb, "renew" | "switch")).is_some_and(|one| one.verb == "switch"), "{name}: {program:?}") }
            assert!(!agents.signs_in(&user) && agents.sessions(&user) == 0, "{name}");
            until("the engine takes work again", Duration::from_secs(10), || renewed(&engine) && engine.leases().withdrawals_owed == 0).await;
            engine.release_engine();
        }
    }

    /// The harness run of pull request 81 that failed on the development machine: an agent was held up for longer
    /// than a lease while it moved the link, so its program was stopped with the new revision in force, and the change
    /// was answered as pending although nothing was wrong. One such delay costs a second question; an agent that is
    /// late each time leaves the revision pending, and an agent that is not there is not asked twice.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_lease_that_ran_out_during_a_switch_costs_one_more_question() {
        use crate::engine::RevisionState::{Active, Pending};
        for program in Program::ALL {
            let agents = Agents::new();
            let (engine, who, ..) = serving(&agents, "late").await;
            let block = |entry: &str| vec![crate::engine::Entry::parse(entry).expect("an entry")];
            agents.late(program, 1);
            assert_eq!(engine.blocked_senders_set(crate::engine::Blocked::Organization(&who), &block("pest@peer.test")).await.expect("the list is taken").state, Active, "{program:?} was late once");
            agents.late(program, 2);
            assert_eq!(engine.blocked_senders_set(crate::engine::Blocked::Organization(&who), &block("other@peer.test")).await.expect("the list is taken").state, Pending, "{program:?} was late twice");
            assert_eq!(engine.leases().revision, None, "a revision is renewed that is not in force everywhere");
            engine.release_engine();
        }
    }
}
