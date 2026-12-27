//! Mail's own restraint when it signs in to the store and the transport (PRD 0093, piece 8c-18).
//!
//! The pinned store slows sign-ins by the address they come from, not by the account: after a refused sign-in from
//! an address the next one from it, for any account, waits 4 seconds, after two 8, after three 15, until a sign-in
//! from that address is taken or 15 seconds pass without a new refusal (measured, 2026-12-26). The transport waits
//! 10 seconds for the store and then answers a temporary error. Mail reaches both from one address for every member
//! of every organization, so refusals that Mail collects there would slow, and at the third stop, the sign-ins of
//! members who had nothing to do with them. The store's rule stays as it is: it is the protection against a client
//! that guesses from an address of its own. This is what keeps Mail from being such a client:
//!
//! - an account whose sign-in the engine refused is not presented to the engine again for [`QUIET`], twice as long
//!   after each further refusal, at most [`QUIET_MOST`]; a sign-in that is taken ends that;
//! - while the engine refused [`MOST`] sign-ins within [`FORGOTTEN`] and took none since, only accounts whose last
//!   sign-in was taken are presented. So whatever any number of accounts does, the store never counts a third
//!   refusal from Mail's address, a member's correct sign-in waits 8 seconds at most, and the transport's 10 are
//!   never reached. One account alone can make it 4 seconds, once in [`QUIET`].
//!
//! The transport also counts, by client address: sign-ins, connections, messages and recipients in a minute. Behind
//! Mail's one address those would be one count for every member, so that one member who submits twelve messages in
//! a minute leaves no sign-in for anyone else (measured: the 13th AUTH from an address answered 450). The operator
//! states Mail's address, the transport leaves that one address out of those counts, and Mail counts instead, for
//! each account: [`Gate::submission`] lets an account submit as often in a minute as the transport lets one address
//! sign in, to as many recipients as the transport lets one address name. One account's count is never another's.
//!
//! Nothing here is kept beyond the process and nothing holds a credential.

use std::{collections::{BTreeMap, BTreeSet, VecDeque}, sync::Mutex, time::{Duration, Instant}};

/// After a refusal, the account's next sign-in is not presented for this long. More than [`FORGOTTEN`], so that one
/// account's refusals are never counted together by the store.
pub const QUIET: Duration = Duration::from_secs(20);
pub const QUIET_MOST: Duration = Duration::from_secs(300);
/// The store forgets the refusals of an address this long after the last one (measured between 12 and 16 seconds).
pub const FORGOTTEN: Duration = Duration::from_secs(16);
/// Refusals within [`FORGOTTEN`], counted with the sign-ins that are under way and could be refused, before Mail
/// holds back every account it has not seen the engine take.
pub const MOST: usize = 2;

#[derive(Default)]
struct State {
    /// Accounts the engine refused: how often in a row, and until when they are not presented.
    quiet: BTreeMap<String, (u32, Instant)>,
    /// When the engine refused a sign-in, since it last took one.
    refused: VecDeque<Instant>,
    /// Accounts whose last sign-in the engine took.
    taken: BTreeSet<String>,
    /// Sign-ins under way for accounts that are not in `taken`.
    unproven: usize,
    /// Each account's submissions within [`MINUTE`]: when, and to how many recipients.
    sent: BTreeMap<String, VecDeque<(Instant, u32)>>,
}
/// The time the transport counts over (`anvil_rate_time_unit`).
pub const MINUTE: Duration = Duration::from_secs(60);
#[derive(Default)]
pub struct Gate { state: Mutex<State> }

/// Leave to present one sign-in. Dropped without an answer (the engine was not reached, the call was abandoned), it
/// counts as nothing.
pub struct Leave<'a> { gate: &'a Gate, user: String, unproven: bool }

impl Gate {
    fn state(&self) -> std::sync::MutexGuard<'_, State> { self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) }
    /// `None`: not now. The engine is not asked and learns nothing.
    pub fn ask(&self, user: &str, now: Instant) -> Option<Leave<'_>> {
        let mut state = self.state();
        if state.quiet.get(user).is_some_and(|(_, until)| *until > now) { return None }
        while state.refused.front().is_some_and(|at| now.saturating_duration_since(*at) >= FORGOTTEN) { state.refused.pop_front(); }
        let unproven = !state.taken.contains(user);
        if unproven {
            if state.refused.len() + state.unproven >= MOST { return None }
            state.unproven += 1;
        }
        Some(Leave { gate: self, user: user.to_owned(), unproven })
    }
}
impl Gate {
    /// Whether this account may hand one more message with this many recipients to the transport now. Counted when it
    /// says yes, whatever the transport then answers, as the transport counts. `false`: not now, and nothing is counted.
    pub fn submission(&self, user: &str, recipients: usize, now: Instant, submissions_most: u32, recipients_most: u32) -> bool {
        let mut state = self.state();
        if state.sent.len() > 4096 { state.sent.retain(|_, sent| sent.back().is_some_and(|(at, _)| now.saturating_duration_since(*at) < MINUTE)) }
        let sent = state.sent.entry(user.to_owned()).or_default();
        while sent.front().is_some_and(|(at, _)| now.saturating_duration_since(*at) >= MINUTE) { sent.pop_front(); }
        let recipients = u32::try_from(recipients).unwrap_or(u32::MAX);
        let named: u32 = sent.iter().fold(0u32, |sum, (_, count)| sum.saturating_add(*count));
        if sent.len() >= submissions_most as usize || named.saturating_add(recipients) > recipients_most { return false }
        sent.push_back((now, recipients));
        true
    }
}
impl Leave<'_> {
    /// The engine's own answer to the sign-in: taken or refused.
    pub fn answered(self, taken: bool, now: Instant) {
        let mut state = self.gate.state();
        if taken {
            state.quiet.remove(&self.user);
            state.taken.insert(self.user.clone());
            // The store forgets an address's refusals when it takes a sign-in from it.
            state.refused.clear();
        } else {
            state.taken.remove(&self.user);
            state.refused.push_back(now);
            let times = state.quiet.get(&self.user).map_or(0, |(times, _)| *times) + 1;
            let wait = QUIET.checked_mul(1 << (times - 1).min(8)).map_or(QUIET_MOST, |wait| wait.min(QUIET_MOST));
            state.quiet.insert(self.user.clone(), (times, now + wait));
        }
    }
}
impl Drop for Leave<'_> {
    fn drop(&mut self) { if self.unproven { let mut state = self.gate.state(); state.unproven = state.unproven.saturating_sub(1); } }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(gate: &Gate, user: &str, now: Instant) { gate.ask(user, now).unwrap_or_else(|| panic!("{user} is held back")).answered(false, now) }
    fn taken(gate: &Gate, user: &str, now: Instant) { gate.ask(user, now).unwrap_or_else(|| panic!("{user} is held back")).answered(true, now) }
    fn after(start: Instant, seconds: u64) -> Instant { start + Duration::from_secs(seconds) }

    /// One account can not make the store count two refusals together: it is quiet for longer than the store remembers.
    #[test]
    fn a_refused_account_is_not_presented_again_until_the_store_has_forgotten_it() {
        let (gate, start) = (Gate::default(), Instant::now());
        refused(&gate, "olivia@example.test", start);
        for seconds in [0, 1, 15, 16, 19] { assert!(gate.ask("olivia@example.test", after(start, seconds)).is_none(), "{seconds} s after the refusal") }
        assert!(QUIET > FORGOTTEN);
        // Each further refusal doubles the wait, up to five minutes.
        refused(&gate, "olivia@example.test", after(start, 20));
        assert!(gate.ask("olivia@example.test", after(start, 59)).is_none());
        refused(&gate, "olivia@example.test", after(start, 60));
        assert!(gate.ask("olivia@example.test", after(start, 139)).is_none());
        let mut at = after(start, 140);
        for _ in 0..12 { refused(&gate, "olivia@example.test", at); at += QUIET_MOST; }
        assert!(gate.ask("olivia@example.test", at - Duration::from_secs(1)).is_none() && gate.ask("olivia@example.test", at).is_some(), "never more than five minutes");
        // A sign-in that is taken ends it.
        taken(&gate, "olivia@example.test", at);
        refused(&gate, "olivia@example.test", at);
        assert!(gate.ask("olivia@example.test", at + QUIET - Duration::from_secs(1)).is_none() && gate.ask("olivia@example.test", at + QUIET).is_some());
    }

    /// E-15: what one account, or all accounts of one organization, do with refused sign-ins never holds back a
    /// member whose sign-in the engine took, and never lets the store count a third refusal from Mail's address.
    #[test]
    fn refusals_of_some_accounts_never_hold_back_an_account_the_engine_took() {
        let (gate, start) = (Gate::default(), Instant::now());
        taken(&gate, "noah@second.test", start);
        let mut counted = 0;
        for (index, second) in (0..40).zip((0..).step_by(1)) {
            let (user, now) = (format!("member{index}@example.test"), after(start, second));
            // Every account of the first organization tries; the gate lets through what it lets through.
            if let Some(leave) = gate.ask(&user, now) { leave.answered(false, now); counted += 1; }
            // What the store would count at this moment: refusals within what it remembers.
            let remembered = gate.state().refused.iter().filter(|at| now.saturating_duration_since(**at) < Duration::from_secs(15)).count();
            assert!(remembered <= MOST, "the store counts {remembered} refusals {second} s in");
            assert!(gate.ask("noah@second.test", now).is_some(), "a member of the other organization is held back {second} s in");
        }
        assert!((4..=6).contains(&counted), "{counted} of 40 refused sign-ins reached the engine in 40 s");
        // The member's sign-in is taken: the store forgets the address's refusals, and so does the gate.
        taken(&gate, "noah@second.test", after(start, 40));
        assert!(gate.ask("someone-new@example.test", after(start, 40)).is_some());
    }

    /// E-21 and E-15 behind Mail's one address: each account has its own count of submissions and recipients in a
    /// minute, at the transport's values for one address, and what one account uses another does not lack.
    #[test]
    fn each_account_has_its_own_count_of_submissions_in_a_minute() {
        let (gate, start) = (Gate::default(), Instant::now());
        for number in 0..12 { assert!(gate.submission("olivia@example.test", 1, after(start, number), 12, 600), "submission {number}") }
        assert!(!gate.submission("olivia@example.test", 1, after(start, 12), 12, 600), "the limit exceeded by one");
        assert!(!gate.submission("olivia@example.test", 1, after(start, 59), 12, 600));
        // Another account, of the same organization or another, is not counted with it.
        for user in ["liam@example.test", "noah@second.test"] { for number in 0..12 { assert!(gate.submission(user, 1, after(start, 12), 12, 600), "{user} {number}") } }
        // A minute after its first submission the account has one again, and no more than one.
        assert!(gate.submission("olivia@example.test", 1, after(start, 60), 12, 600) && !gate.submission("olivia@example.test", 1, after(start, 60), 12, 600));
        // Recipients: 600 in a minute, and a message that would pass that is not counted at all.
        for number in 0..6 { assert!(gate.submission("emma@example.test", 100, after(start, number), 12, 600)) }
        assert!(!gate.submission("emma@example.test", 1, after(start, 6), 12, 600), "601 recipients");
        assert!(gate.submission("emma@example.test", 100, after(start, 60), 12, 600) && !gate.submission("emma@example.test", 1, after(start, 60), 12, 600));
        // A submission that is held back is not counted: the account is not kept out by asking.
        for second in 61..120 { let _ = gate.submission("olivia@example.test", 1, after(start, second), 1, 600); }
        assert!(gate.submission("olivia@example.test", 1, after(start, 121), 12, 600));
    }

    #[test]
    fn sign_ins_under_way_count_and_one_that_is_abandoned_counts_no_longer() {
        let (gate, start) = (Gate::default(), Instant::now());
        let first = gate.ask("a@example.test", start).expect("the first");
        let second = gate.ask("b@example.test", start).expect("the second");
        assert!(gate.ask("c@example.test", start).is_none(), "a third sign-in that could be refused, beside two under way");
        drop(first);
        let third = gate.ask("c@example.test", start).expect("one was abandoned");
        second.answered(true, start);
        third.answered(false, start);
        // One refusal is remembered: one more account that was never taken may try, and no second one.
        let fourth = gate.ask("d@example.test", start).expect("one more");
        assert!(gate.ask("e@example.test", start).is_none());
        fourth.answered(false, start);
        assert!(gate.ask("e@example.test", after(start, 15)).is_none() && gate.ask("e@example.test", after(start, 16)).is_some(), "until the store has forgotten");
        assert!(gate.ask("b@example.test", after(start, 1)).is_some(), "an account the engine took is not held back");
    }
}
