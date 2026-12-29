//! Whose mailbox is synchronized next, and in whose the Sent copies are looked for. Few run at a time, and no member and no
//! mail server gets all of the places.

use std::{collections::HashSet, sync::{Arc, Mutex, MutexGuard, PoisonError}};
use uuid::Uuid;

/// How many mailboxes one process synchronizes at a time.
pub const PLACES: usize = 4;
/// How many of them can belong to one member, use one mail server, or be there because a member asked. The place that is
/// left goes to whoever has waited longest.
pub const PER_MEMBER: usize = 2;
const PER_SERVER: usize = 3;
const ASKED: usize = 3;

#[derive(Clone, Debug, PartialEq)]
pub struct Candidate { pub account: Uuid, pub member: (String, Uuid), pub server: String, pub asked: bool }

/// The synchronizations that run now.
#[derive(Default)]
pub struct Turns(Mutex<Vec<Candidate>>);

/// What has reached its limit.
#[derive(Default, Debug, PartialEq)]
pub struct Limits { pub places: bool, pub organizations: Vec<String>, pub actors: Vec<Uuid>, pub servers: Vec<String>, pub asked: bool }

impl Limits {
    pub fn any(&self) -> bool { self.places || self.asked || !self.actors.is_empty() || !self.servers.is_empty() }
}

/// One place. It is free again when this is dropped.
pub struct Turn { turns: Arc<Turns>, account: Uuid }

impl Drop for Turn {
    fn drop(&mut self) { self.turns.running().retain(|running| running.account != self.account) }
}

impl Turns {
    fn running(&self) -> MutexGuard<'_, Vec<Candidate>> { self.0.lock().unwrap_or_else(PoisonError::into_inner) }

    pub fn limits(&self) -> Limits { limits(&self.running()) }

    /// Which of these may start now, in their order.
    pub fn choose(&self, waiting: Vec<Candidate>) -> Vec<Candidate> { choose(&self.running(), waiting) }

    pub fn take(self: &Arc<Self>, candidate: Candidate) -> Turn {
        let turn = Turn { turns: self.clone(), account: candidate.account };
        self.running().push(candidate);
        turn
    }
}

fn limits(running: &[Candidate]) -> Limits {
    let count = |matches: &dyn Fn(&Candidate) -> bool| running.iter().filter(|r| matches(r)).count();
    let members: HashSet<_> = running.iter().map(|r| &r.member).filter(|member| count(&|r| r.member == **member) >= PER_MEMBER).collect();
    let servers: HashSet<_> = running.iter().map(|r| &r.server).filter(|server| count(&|r| r.server == **server) >= PER_SERVER).collect();
    Limits {
        places: running.len() >= PLACES,
        organizations: members.iter().map(|(organization, _)| organization.clone()).collect(),
        actors: members.iter().map(|(_, actor)| *actor).collect(),
        servers: servers.into_iter().cloned().collect(),
        asked: count(&|r| r.asked) >= ASKED,
    }
}

fn choose(running: &[Candidate], waiting: Vec<Candidate>) -> Vec<Candidate> {
    let mut all = running.to_vec();
    for candidate in waiting {
        let limits = limits(&all);
        if limits.places { break }
        let member = limits.organizations.iter().zip(&limits.actors).any(|(organization, actor)| (organization, *actor) == (&candidate.member.0, candidate.member.1));
        if member || limits.servers.contains(&candidate.server) || limits.asked && candidate.asked { continue }
        if all.iter().any(|r| r.account == candidate.account) { continue }
        all.push(candidate);
    }
    all.split_off(running.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mailbox(member: u128, server: &str, asked: bool) -> Candidate {
        Candidate { account: Uuid::new_v4(), member: ("org".into(), Uuid::from_u128(member)), server: server.into(), asked }
    }

    #[test]
    fn nobody_gets_every_place() {
        let one = |n| (0..n).map(|_| mailbox(1, "a", true)).collect::<Vec<_>>();
        assert_eq!(choose(&[], one(10)).len(), PER_MEMBER, "one member's mailboxes");
        let server = (0..10).map(|n| mailbox(n, "slow", false)).collect::<Vec<_>>();
        assert_eq!(choose(&[], server.clone()).len(), PER_SERVER, "one server's mailboxes");
        let asked = (0..10).map(|n| mailbox(n, &format!("s{n}"), true)).collect::<Vec<_>>();
        assert_eq!(choose(&[], asked.clone()).len(), ASKED, "mailboxes that members asked for");
        // What is left goes to the next in the order that is not held back.
        for mut first in [one(10), server, asked] {
            let last = mailbox(99, "z", false);
            first.push(last.clone());
            let chosen = choose(&[], first);
            assert!(chosen.len() <= PLACES && chosen.contains(&last));
        }
    }

    #[test]
    fn what_runs_already_counts() {
        let running = [mailbox(1, "a", true), mailbox(1, "a", true)];
        assert!(choose(&running, vec![mailbox(1, "b", false)]).is_empty(), "a third one of the same member");
        // The same person in another organization is another member.
        let mut other = mailbox(1, "b", false);
        other.member.0 = "other".into();
        assert_eq!(choose(&running, vec![other.clone()]), [other]);
        let full: Vec<_> = (0..PLACES as u128).map(|n| mailbox(n, &format!("s{n}"), false)).collect();
        assert!(choose(&full, vec![mailbox(9, "z", false)]).is_empty());
        assert!(choose(&running, vec![running[0].clone()]).is_empty(), "one that runs already");
    }

    #[test]
    fn a_place_is_free_again_when_its_turn_ends() {
        let turns = Arc::new(Turns::default());
        let held: Vec<Turn> = (0..PLACES as u128).map(|n| turns.take(mailbox(n, &format!("s{n}"), false))).collect();
        assert!(turns.limits().places && turns.limits().any());
        drop(held);
        assert_eq!(turns.limits(), Limits::default());
        assert!(!turns.limits().any());
    }
}
