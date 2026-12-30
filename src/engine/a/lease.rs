//! The lease, Mail's side (PRD 0093: "A stalled agent", E-29; the bound of E-16; the deferral of E-8 and E-28).
//!
//! A program of Engine A takes work only under a lease, which its agent holds for `wire::LEASE_MS` from the moment it
//! took the connection that carried a renewal or a switch (the agent's side is in `agent/main.rs`). Mail renews the
//! revision in force at every agent once a second, each agent on its own, so that one that does not answer costs the
//! others nothing. What Mail does NOT renew is the point:
//!
//! - From the moment a switch begins, the revision before is not renewed anywhere. A rollout that reaches only one or
//!   two programs therefore ends, within the lease, with no program taking work, and the work is deferred for the
//!   whole server until one revision is in force everywhere (E-28, the restrictive reading; provisional).
//! - While a withdrawal of access (a revoked credential, a disabled or removed mailbox, a disabled domain) is asked
//!   for and not confirmed, nothing is renewed, and no agent is asked to switch to a revision that does not carry
//!   every withdrawal owed (`pass`). Each request is checked against this once more after the connection stands and
//!   before it is sent (`still`), so a lease the agent counts from that connection was wanted by Mail at that moment.
//!   Every lease on a revision that still holds the access is then over `wire::LEASE_MS` after the withdrawal was
//!   asked for, and the program is ended `wire::STOPS_WITHIN_MS` later at the latest: 3.3 seconds, inside the 5
//!   seconds of E-16, whether the agent hears Mail or not.
//!
//! Nothing here holds the adapter's lock, and nothing here is held across a request to an agent but a counter.

use std::{collections::BTreeSet, sync::{Arc, Mutex, Weak, atomic::{AtomicBool, Ordering}}, time::Duration};
use serde::Serialize;
use tokio::sync::Notify;
use super::{render::Program, revision::Link, wire::{self, Request}};

/// How often each agent is sent a renewal. The PRD asks for at least every 2 seconds.
pub const RENEW_EVERY: Duration = Duration::from_secs(1);
/// The longest one renewal may take; one that takes longer is given up and sent again. The agent counts the lease
/// from the start of the connection, so a slow answer costs nothing. A slow request does: renewals to one agent
/// follow each other, so one that reaches the agent d after its connection must have max(RENEW_EVERY, d) + d below
/// `wire::LEASE_MS`, about 1.4 seconds; held back longer every time, the program is stopped and started again.
/// A handshake that takes more than a second each time still counts: another connection is started beside it, not in
/// its place (`revision::made`).
pub const RENEW_WITHIN: Duration = Duration::from_secs(2);

/// What Mail last learned about one program's lease.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Held {
    /// Nothing was asked yet.
    Unknown,
    /// The agent took the renewal and its program runs under the lease.
    Renewed,
    /// Mail does not renew: no revision is in force everywhere, or a withdrawal of access is not confirmed.
    Withheld,
    /// The agent answered and did not renew: it has another revision in force, or none whole.
    Refused,
    /// The agent did not answer.
    Unanswered,
}

struct State {
    /// Counts every change of what may be renewed or switched to.
    generation: u64,
    /// The revision in force everywhere, as the agents last reported it to the revision protocol.
    revision: Option<(u64, String)>,
    /// The withdrawals of access that were asked for and are not confirmed.
    owed: BTreeSet<String>,
    seen: [Held; 3],
    /// When Mail sent the last renewal each agent took: the agent counts the lease from the connection that carried
    /// it, which is not earlier, so the lease it gave is not over before this plus `wire::LEASE_MS`.
    renewed: [Option<std::time::Instant>; 3],
    /// How often a revision was renewed no more because an agent answered that it does not hold it (`lose`).
    losses: u64,
    /// When the last one was given up.
    lost: Option<std::time::Instant>,
    /// When a withdrawal was last owed with none owed before it.
    withheld: Option<std::time::Instant>,
    stopped: bool,
}

pub struct Lease { state: Mutex<State>, changed: Arc<Notify>, keeping: AtomicBool }

/// What `EngineA::leases` reports: the revision Mail renews, how many withdrawals are owed, and each program's lease.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Leases { pub revision: Option<u64>, pub withdrawals_owed: usize, pub transport: Held, pub store: Held, pub filter: Held }

fn slot(program: Program) -> usize { match program { Program::Postfix => 0, Program::Dovecot => 1, Program::Rspamd => 2 } }

impl Lease {
    pub fn new() -> Arc<Lease> {
        Arc::new(Lease { state: Mutex::new(State { generation: 0, revision: None, owed: BTreeSet::new(), seen: [Held::Unknown; 3], renewed: [None; 3], losses: 0, lost: None, withheld: None, stopped: false }), changed: Arc::new(Notify::new()),
            keeping: AtomicBool::new(false) })
    }
    fn state(&self) -> std::sync::MutexGuard<'_, State> { self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) }
    fn change(&self, act: impl FnOnce(&mut State)) {
        { let mut state = self.state(); act(&mut state); state.generation += 1; }
        self.changed.notify_waiters();
    }

    /// All three programs were seen to run this revision: it is renewed from now on.
    pub fn grant(&self, revision: u64, hash: &str) { self.change(|state| state.revision = Some((revision, hash.to_owned()))) }
    /// A switch begins: nothing is renewed until one revision is in force everywhere again. The revision that was renewed.
    pub fn suspend(&self) -> Option<(u64, String)> {
        let mut before = None;
        self.change(|state| before = state.revision.take());
        before
    }
    /// An agent answered a renewal and does not hold the revision that Mail renews (`lost`): its volume was replaced
    /// or its files are not the staged ones any more. No renewal will ever be taken there, so the revision is in force
    /// everywhere no longer: it is renewed nowhere from here on, like a revision during a switch, until Mail has put
    /// it in force again (`EngineA::ready`). Only if nothing changed since the renewal was decided on.
    fn lose(&self, generation: u64, program: Program) {
        let lost = {
            let mut state = self.state();
            let lost = !state.stopped && state.generation == generation && state.revision.is_some();
            if lost { state.revision = None; state.generation += 1; state.losses += 1; state.lost = Some(std::time::Instant::now()); }
            lost
        };
        if lost {
            // Content-free: the program.
            eprintln!("engine a: the agent of {} does not hold the revision in force; nothing is renewed until it is in force everywhere again", program.directory());
            self.changed.notify_waiters();
        }
    }
    /// How often a revision was given up because an agent did not hold it.
    pub fn losses(&self) -> u64 { self.state().losses }
    /// When the last such revision was given up: no renewal was let through later than this until a revision was in force again.
    pub fn lost_at(&self) -> Option<std::time::Instant> { self.state().lost }
    /// A withdrawal of access is asked for.
    pub fn withhold(&self, key: &str) { self.change(|state| { if state.owed.is_empty() { state.withheld = Some(std::time::Instant::now()) } state.owed.insert(key.to_owned()); }) }
    /// When a withdrawal was last owed with none owed before it: from then on nothing was renewed.
    pub fn withheld_at(&self) -> Option<std::time::Instant> { self.state().withheld }
    /// It is confirmed, or it was refused for a reason that is not the engine's.
    pub fn release(&self, key: &str) { self.change(|state| { state.owed.remove(key); }) }
    pub fn owed(&self) -> BTreeSet<String> { self.state().owed.clone() }
    pub fn granted(&self) -> Option<(u64, String)> { self.state().revision.clone() }
    /// The renewal loops end. Nothing is renewed afterwards.
    pub fn stop(&self) { self.change(|state| state.stopped = true) }

    /// Whether an agent may be asked to switch now. `clears`: the revision carries every withdrawal owed. The answer
    /// is the generation to hold the request to (`still`).
    pub fn pass(&self, clears: bool) -> Option<u64> {
        let state = self.state();
        (!state.stopped && (state.owed.is_empty() || clears)).then_some(state.generation)
    }
    /// Nothing changed since `pass` or `renewable` answered.
    pub fn still(&self, generation: u64) -> bool { let state = self.state(); !state.stopped && state.generation == generation }
    /// The revision to renew now, if there is one and nothing is owed.
    pub fn renewable(&self) -> Option<(u64, u64, String)> {
        let state = self.state();
        if state.stopped || !state.owed.is_empty() { return None }
        state.revision.as_ref().map(|(revision, hash)| (state.generation, *revision, hash.clone()))
    }
    /// Returns when a withdrawal of access is owed: what a change that is being staged gives way to.
    pub async fn owing(&self) {
        loop {
            let waiting = self.changed.notified();
            tokio::pin!(waiting);
            waiting.as_mut().enable();
            if !self.state().owed.is_empty() { return }
            waiting.await;
        }
    }

    fn saw(&self, program: Program, held: Held) {
        let mut state = self.state();
        if state.seen[slot(program)] != held {
            // Content-free: the program and what became of its lease.
            eprintln!("engine a: the lease of {} is {held:?}", program.directory());
            state.seen[slot(program)] = held;
        }
    }
    pub fn leases(&self) -> Leases {
        let state = self.state();
        Leases { revision: state.revision.as_ref().map(|(revision, _)| *revision), withdrawals_owed: state.owed.len(), transport: state.seen[0], store: state.seen[1], filter: state.seen[2] }
    }

    /// When the last renewal that each agent took was sent (transport, store, filter).
    pub fn renewed(&self) -> [Option<std::time::Instant>; 3] { self.state().renewed }

    /// One renewal of the revision in force at one agent, if Mail renews at all now.
    pub(super) async fn renew(&self, link: &Link, program: Program) -> Held {
        let sent = std::time::Instant::now();
        let held = match self.renewable() {
            None => Held::Withheld,
            Some((generation, revision, hash)) => {
                let still = || self.still(generation);
                match link.ask(program, &Request::Renew { revision, hash: hash.clone() }, RENEW_WITHIN, Some(&still)).await {
                    Some(answer) if answer.refused.is_none() && answer.state.leased => Held::Renewed,
                    Some(answer) => {
                        if lost(&answer.state, revision, &hash) { self.lose(generation, program) }
                        Held::Refused
                    }
                    // Not sent because something changed meanwhile: the next round says what.
                    None if !self.still(generation) => return self.state().seen[slot(program)],
                    None => Held::Unanswered,
                }
            }
        };
        if held == Held::Renewed { self.state().renewed[slot(program)] = Some(sent); }
        self.saw(program, held);
        held
    }

    /// Starts the three renewal loops, once, in the runtime of the caller. Each ends when the binding is dropped or
    /// `stop` is called; each renewal is bounded (`RENEW_WITHIN`); none holds a lock of the adapter.
    pub(super) fn keep(self: &Arc<Self>, link: &Arc<Link>) {
        if tokio::runtime::Handle::try_current().is_err() || self.keeping.swap(true, Ordering::SeqCst) { return }
        for program in Program::ALL {
            let (lease, link, changed) = (Arc::downgrade(self), link.clone(), self.changed.clone());
            tokio::spawn(keeping(lease, link, changed, program));
        }
    }
}

/// Whether an agent's answer says, for certain, that it does not hold the revision Mail renews: what it has in force
/// is not that revision (nothing, after its volume was replaced, or another), or the files in force are not the ones
/// that were staged. An agent that holds the revision and did not renew for another reason (the renewal came too
/// late, the program did not start) has lost nothing, and is asked again.
pub fn lost(state: &wire::State, revision: u64, hash: &str) -> bool {
    !state.current.as_ref().is_some_and(|current| current.revision == revision && current.hash == hash) || !state.intact
}

async fn keeping(lease: Weak<Lease>, link: Arc<Link>, changed: Arc<Notify>, program: Program) {
    loop {
        let started = tokio::time::Instant::now();
        let waiting = changed.notified();
        tokio::pin!(waiting);
        waiting.as_mut().enable();
        {
            let Some(lease) = lease.upgrade() else { return };
            if lease.state().stopped { return }
            lease.renew(&link, program).await;
        }
        tokio::select! { _ = tokio::time::sleep_until(started + RENEW_EVERY) => {}, _ = &mut waiting => {} }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What may be renewed and what may be switched to, without an engine.
    #[test]
    fn nothing_is_renewed_during_a_switch_or_while_a_withdrawal_is_owed() {
        let lease = Lease::new();
        assert_eq!(lease.renewable(), None, "a lease was renewed before any revision was in force");
        lease.grant(4, "aa");
        let (generation, revision, hash) = lease.renewable().expect("the revision in force is renewed");
        assert_eq!((revision, hash.as_str()), (4, "aa"));
        assert!(lease.still(generation));
        // A switch begins: the request that was about to be sent is not sent, and nothing is renewed.
        assert_eq!(lease.suspend(), Some((4, "aa".to_owned())));
        assert!(!lease.still(generation) && lease.renewable().is_none());
        lease.grant(5, "bb");
        // A withdrawal is owed: no renewal, and only a revision that carries it may be switched to.
        let generation = lease.pass(false).expect("nothing is owed");
        lease.withhold("credential/a");
        assert!(!lease.still(generation), "a request checked before the withdrawal was still sent after it");
        assert!(lease.renewable().is_none() && lease.pass(false).is_none() && lease.pass(true).is_some());
        lease.withhold("mailbox/b");
        lease.release("credential/a");
        assert!(lease.renewable().is_none(), "a lease was renewed with a withdrawal still owed");
        lease.release("mailbox/b");
        assert_eq!(lease.renewable().map(|(_, revision, _)| revision), Some(5));
        assert_eq!(lease.leases(), Leases { revision: Some(5), withdrawals_owed: 0, transport: Held::Unknown, store: Held::Unknown, filter: Held::Unknown });
        lease.stop();
        assert!(lease.renewable().is_none() && lease.pass(true).is_none());
    }

    /// The review of pull request 56, "lost or corrupt active revision volume": only an agent that answers and does
    /// not hold the revision has lost it, and a revision that is lost is renewed nowhere.
    #[test]
    fn a_revision_an_agent_does_not_hold_is_renewed_no_more() {
        let named = |revision: u64, hash: &str| wire::Named { revision, hash: hash.to_owned(), part: "cc".to_owned() };
        let state = |current: Option<wire::Named>, intact: bool, running: bool| wire::State { protocol: wire::PROTOCOL, program: "dovecot".into(), running, loaded: None, current, intact,
            staged: Vec::new(), reads: 0, leased: false, lapses: 0, fence: 0 };
        // A replaced volume holds nothing; another revision, or the same number with other content, is not this one;
        // files that are not the staged ones are not this one either.
        assert!(lost(&state(None, false, false), 4, "aa"));
        assert!(lost(&state(Some(named(3, "aa")), true, true), 4, "aa") && lost(&state(Some(named(4, "bb")), true, true), 4, "aa"));
        assert!(lost(&state(Some(named(4, "aa")), false, true), 4, "aa"));
        // The agent holds it and did not renew (too late, or the program did not start): nothing is lost.
        assert!(!lost(&state(Some(named(4, "aa")), true, false), 4, "aa"));

        let lease = Lease::new();
        lease.grant(4, "aa");
        let (generation, ..) = lease.renewable().expect("the revision in force is renewed");
        // A withdrawal was asked for meanwhile: the renewal that was decided on before it says nothing any more.
        lease.withhold("credential/a");
        lease.lose(generation, Program::Dovecot);
        assert_eq!((lease.granted(), lease.losses()), (Some((4, "aa".to_owned())), 0));
        lease.release("credential/a");
        let (generation, ..) = lease.renewable().expect("the revision in force is renewed");
        lease.lose(generation, Program::Dovecot);
        assert_eq!((lease.granted(), lease.losses()), (None, 1));
        assert!(lease.renewable().is_none() && !lease.still(generation), "a revision that an agent lost was still renewed elsewhere");
        // Said twice (two renewals that were on their way), it is one loss.
        lease.lose(generation, Program::Dovecot);
        assert_eq!(lease.losses(), 1);
    }
}
