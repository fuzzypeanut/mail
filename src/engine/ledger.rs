//! What an engine remembers of the changes it applied, so that being asked twice for one change is not a second change
//! and is never mistaken for a conflict (PRD 0093, the review of 2026-12-25).
//!
//! The hosting layer commits an intent before it asks an engine, and asks again when it did not record the answer. The
//! interface's changes are not idempotent: a second "create" is a conflict. So the engine itself keeps, for each
//! operation it applied, the intent's identifier with the organization and the content hash it was asked with
//! (`Intended`, carried by the proof). Asked again with the same three, it answers that the change is applied. The same
//! identifier for another organization or with another hash is refused as a conflict. An identifier it has not seen is
//! a new change like any other, and whatever that change is refused with is a refusal: the hosting layer never reads a
//! conflict as "already done".
//!
//! The ledger lives as long as the engine's adapter. An adapter that rebuilds what it holds from Mail's tables when it
//! starts (Engine A) seeds it there with the intents those tables already include.
//!
//! A change of the server's own values (the sensitivity, the server's blocked senders) is kept the same way, under the
//! server's proof and for no organization. An identifier applied for the server is never a repetition for an
//! organization, nor the other way round. It is resolved, admitted and forgotten by the same rules as an
//! organization's: it is no withdrawal of access, so it is asked for room.
//!
//! It is bounded, and it never forgets an operation that is not resolved (the review of pull request 50). An operation
//! is resolved when the engine was told that Mail will not ask for it again (`resolve`: for Engine A, Mail's tables
//! say so). Until then Mail may ask again, and an engine that had forgotten the operation would take the repetition
//! for a new change: a conflict, which Mail reads as a refusal and takes its own change back for. So only resolved
//! operations make room, the oldest first. When every operation kept is unresolved a new one is not admitted
//! (`admit`): the engine refuses it as deferred before it changes anything, and Mail keeps the intent and asks again.
//! Three kinds of operation are not asked for room and are kept beyond the bound: what Mail's tables hold unsettled
//! at a start (`seed`), an operation the tables hold as applied that the engine forgot and is asked for again, and
//! a change that takes access away. The first two are bounded by Mail's tables. The third must never wait: an engine
//! holds a withdrawal against everything else until it is confirmed, so nothing could be resolved to make its room.
//! Being asked again for an operation makes it unresolved again.

use std::{collections::{BTreeMap, VecDeque}, fmt, sync::atomic::{AtomicBool, AtomicU64, Ordering}};
use uuid::Uuid;
use super::{Checked, Intended, Refusal, ServerChecked};

/// The operations kept. An intent is asked about again soon after it was made or not at all.
const KEPT: usize = 4096;

/// `organization`: the one the operation was applied for; none for an operation of the server.
struct Applied<T> { organization: Option<String>, content: [u8; 32], kept: T, resolved: AtomicBool }

/// What an operator is told of a ledger, when it changes: numbers only, never an operation, an organization or an
/// address. An engine's adapter writes each as one line where Mail writes its other operational failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Notice {
    /// A new change was refused for want of room: every operation kept is one Mail may ask for again.
    Full { kept: usize, bound: usize },
    /// A new change was admitted again. `deferred`: how many were refused while there was no room.
    Room { deferred: u64 },
    /// More operations are kept than the bound: changes that took access away, or what was unsettled at a start.
    Over { kept: usize, bound: usize },
    /// Within the bound again. `most`: the most that were kept meanwhile.
    Within { most: usize },
}
impl fmt::Display for Notice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Notice::Full { kept, bound } => write!(f, "the ledger of applied operations has no room: all {kept} it keeps (bound {bound}) are not settled in Mail's tables, and new changes are deferred until one is"),
            Notice::Room { deferred } => write!(f, "the ledger of applied operations has room again; {deferred} requests for a change were deferred meanwhile"),
            Notice::Over { kept, bound } => write!(f, "the ledger of applied operations keeps {kept}, over its bound of {bound}: operations that took access away or were unsettled at the start stay until Mail's tables settle them"),
            Notice::Within { most } => write!(f, "the ledger of applied operations is within its bound again; it kept up to {most}"),
        }
    }
}

/// `T` is what the engine needs to answer a repetition (for Engine A, the users whose sessions the change ends).
pub struct Ledger<T> { applied: BTreeMap<Uuid, Applied<T>>, order: VecDeque<Uuid>, most: usize,
    /// For `notices`: whether the last new operation found no room, how many did since there was room, and what was
    /// last told (no room; over the bound, with the most kept since).
    full: AtomicBool, deferred: AtomicU64, told: (bool, Option<usize>) }
impl<T> Default for Ledger<T> { fn default() -> Self { Ledger::keeping(KEPT) } }

impl<T> Ledger<T> {
    /// A ledger that keeps `most` operations (at least one).
    pub fn keeping(most: usize) -> Ledger<T> {
        Ledger { applied: BTreeMap::new(), order: VecDeque::new(), most: most.max(1), full: AtomicBool::new(false), deferred: AtomicU64::new(0), told: (false, None) }
    }
    /// Whether the proof's operation was applied before. `Ok(Some)`: this very operation, for the same organization and
    /// with the same content; it was asked for again, so it is not resolved. `Ok(None)`: not seen, or the proof names
    /// no operation. A conflict: the identifier was applied for another organization or with other content, so this
    /// is not that change.
    pub fn seen(&self, who: &Checked) -> Result<Option<&T>, Refusal> {
        let Some(intended) = who.intended() else { return Ok(None) };
        match self.applied.get(&intended.id) {
            None => Ok(None),
            Some(applied) if applied.organization.as_deref() == Some(who.organization()) && applied.content == intended.content => {
                applied.resolved.store(false, Ordering::Relaxed);
                Ok(Some(&applied.kept))
            }
            Some(_) => Err(Refusal::Conflict),
        }
    }
    /// The same for a change of the server. A conflict: the identifier was applied for an organization or with other content.
    pub fn seen_server(&self, who: &ServerChecked) -> Result<Option<&T>, Refusal> {
        let Some(intended) = who.intended() else { return Ok(None) };
        match self.applied.get(&intended.id) {
            None => Ok(None),
            Some(applied) if applied.organization.is_none() && applied.content == intended.content => {
                applied.resolved.store(false, Ordering::Relaxed);
                Ok(Some(&applied.kept))
            }
            Some(_) => Err(Refusal::Conflict),
        }
    }
    /// Whether the proof's operation can be recorded without forgetting an unresolved one: it names none, it is kept
    /// already, fewer than the bound are kept, or one that is kept is resolved.
    pub fn room(&self, who: &Checked) -> bool { self.takes(who.intended()) }
    /// The same for a change of the server, which is asked for room like an organization's.
    pub fn room_server(&self, who: &ServerChecked) -> bool { self.takes(who.intended()) }
    fn takes(&self, intended: Option<Intended>) -> bool {
        let Some(intended) = intended else { return true };
        self.applied.contains_key(&intended.id) || self.order.len() < self.most || self.applied.values().any(|applied| applied.resolved.load(Ordering::Relaxed))
    }
    /// Before an engine changes anything for an operation it has not seen: refused as deferred when there is no room
    /// for it. Nothing was changed, and the caller asks again.
    pub fn admit(&self, who: &Checked) -> Result<(), Refusal> { self.admitted(who.intended()) }
    /// The same for a change of the server.
    pub fn admit_server(&self, who: &ServerChecked) -> Result<(), Refusal> { self.admitted(who.intended()) }
    fn admitted(&self, intended: Option<Intended>) -> Result<(), Refusal> {
        let new = intended.is_some_and(|intended| !self.applied.contains_key(&intended.id));
        if self.takes(intended) { if new { self.full.store(false, Ordering::Relaxed) } return Ok(()) }
        self.full.store(true, Ordering::Relaxed);
        self.deferred.fetch_add(1, Ordering::Relaxed);
        Err(Refusal::Deferred)
    }
    /// How many operations are kept beyond the bound.
    pub fn over(&self) -> usize { self.order.len().saturating_sub(self.most) }
    /// What changed since this was last asked, for the operator: no room or room again, over the bound or within it.
    /// Nothing while nothing changes, so a ledger that stays full is told once.
    pub fn notices(&mut self) -> Vec<Notice> {
        let (mut notices, full, kept) = (Vec::new(), self.full.load(Ordering::Relaxed), self.order.len());
        if full != self.told.0 {
            notices.push(if full { Notice::Full { kept, bound: self.most } } else { Notice::Room { deferred: self.deferred.swap(0, Ordering::Relaxed) } });
            self.told.0 = full;
        }
        match (self.over() > 0, self.told.1) {
            (true, None) => { notices.push(Notice::Over { kept, bound: self.most }); self.told.1 = Some(kept) }
            (true, Some(most)) => self.told.1 = Some(most.max(kept)),
            (false, Some(most)) => { notices.push(Notice::Within { most }); self.told.1 = None }
            (false, None) => {}
        }
        notices
    }
    /// The proof's operation is applied. It is unresolved. A caller that did not `admit` it first (a change that
    /// takes access away) pushes the ledger over its bound rather than an unresolved operation out of it.
    pub fn record(&mut self, who: &Checked, kept: T) { if let Some(intended) = who.intended() { self.seed(who.organization(), intended, kept) } }
    /// An operation that what the engine holds already includes, and that Mail will ask for. It is unresolved. A seed
    /// is never refused: what Mail's tables hold unsettled at a start is kept whole, also beyond the bound, and then
    /// nothing new is admitted until enough of it is resolved.
    pub fn seed(&mut self, organization: &str, intended: Intended, kept: T) { self.keep(Some(organization.to_owned()), intended, kept) }
    /// The server's proof's operation is applied. It is unresolved.
    pub fn record_server(&mut self, who: &ServerChecked, kept: T) { if let Some(intended) = who.intended() { self.seed_server(intended, kept) } }
    /// An operation of the server that what the engine holds already includes, and that Mail will ask for. Like `seed`.
    pub fn seed_server(&mut self, intended: Intended, kept: T) { self.keep(None, intended, kept) }
    fn keep(&mut self, organization: Option<String>, intended: Intended, kept: T) {
        let applied = Applied { organization, content: intended.content, kept, resolved: AtomicBool::new(false) };
        if self.applied.insert(intended.id, applied).is_none() { self.order.push_back(intended.id) }
        self.shed();
    }
    /// The operations kept that are not resolved, oldest first.
    pub fn unresolved(&self) -> Vec<Uuid> {
        self.order.iter().filter(|id| self.applied.get(id).is_some_and(|applied| !applied.resolved.load(Ordering::Relaxed))).copied().collect()
    }
    /// Every operation kept, oldest first.
    #[cfg(test)]
    pub fn all(&self) -> Vec<Uuid> { self.order.iter().copied().collect() }
    /// Mail will not ask for these operations again. They stay kept until their room is needed.
    pub fn resolve(&mut self, operations: impl IntoIterator<Item = Uuid>) {
        for id in operations { if let Some(applied) = self.applied.get(&id) { applied.resolved.store(true, Ordering::Relaxed) } }
        self.shed();
    }
    /// Down to the bound, by forgetting resolved operations only, the oldest first.
    fn shed(&mut self) {
        while self.order.len() > self.most {
            let Some(at) = self.order.iter().position(|id| self.applied.get(id).is_none_or(|applied| applied.resolved.load(Ordering::Relaxed))) else { return };
            if let Some(oldest) = self.order.remove(at) { self.applied.remove(&oldest); }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{Address, Blocked, CredentialId, Entry, Domain, Engine, Mailbox, MailboxId, Reach, RevisionState, ServerChecked, double::Double};
    use crate::secret::Credential;

    fn operation(content: u8) -> Intended { Intended { id: Uuid::new_v4(), content: [content; 32] } }

    #[tokio::test]
    async fn an_engine_takes_one_operation_once_and_only_the_same_operation_as_a_repetition() {
        let (double, actor) = (Double::new(), Uuid::new_v4());
        let server = ServerChecked::synthetic(Uuid::new_v4());
        let revision = || async { double.status(Reach::Server(&server)).await.unwrap().active_revision };
        let domain = Domain::parse("example.test").unwrap();
        let add = operation(1);
        let first = Checked::operating("org-first", actor, add);

        // Applied once. Asked again for the same operation it changes nothing and answers with the revision it runs.
        let applied = double.domain_add(&first, &domain).await.expect("the change");
        assert_eq!((applied.revision, applied.state, revision().await), (1, RevisionState::Active, 1));
        for _ in 0..3 {
            let again = double.domain_add(&Checked::operating("org-first", Uuid::new_v4(), add), &domain).await.expect("the same operation again");
            assert_eq!((again.revision, again.state, again.hash, revision().await), (1, RevisionState::Active, applied.hash, 1));
        }
        // The same identifier with other content, or for another organization, is not that operation.
        assert_eq!(double.domain_add(&Checked::operating("org-first", actor, Intended { content: [2; 32], ..add }), &domain).await.err(), Some(Refusal::Conflict));
        assert_eq!(double.domain_add(&Checked::operating("org-second", actor, add), &domain).await.err(), Some(Refusal::Conflict));
        assert_eq!(double.domain_verify(&Checked::operating("org-second", actor, add), &domain).await.err(), Some(Refusal::Conflict), "under another call too");
        // Another operation that asks for the same thing is a conflict on its first question, as is a call that names none.
        assert_eq!(double.domain_add(&Checked::operating("org-first", actor, operation(1)), &domain).await.err(), Some(Refusal::Conflict));
        assert_eq!(double.domain_add(&Checked::synthetic("org-first", actor), &domain).await.err(), Some(Refusal::Conflict));
        assert_eq!(double.domain_add(&Checked::operating("org-second", actor, operation(1)), &domain).await.err(), Some(Refusal::Conflict), "another organization's name");
        assert_eq!(revision().await, 1, "a refusal or a repetition made a revision");

        // An operation that was refused was not applied: asked again, it is refused again.
        let (mailbox, create) = (Mailbox { id: MailboxId(Uuid::new_v4()), address: Address::parse("olivia@example.test").unwrap(), account: Uuid::new_v4() }, operation(3));
        let unverified = Domain::parse("other.test").unwrap();
        let stray = Mailbox { id: MailboxId(Uuid::new_v4()), address: Address::parse("olivia@other.test").unwrap(), account: Uuid::new_v4() };
        for _ in 0..2 { assert_eq!(double.mailbox_create(&Checked::operating("org-first", actor, create), &stray).await.err(), Some(Refusal::NotFound), "{unverified:?}"); }
        // ...and the identifier is still free for the change that is applied under it.
        double.mailbox_create(&Checked::operating("org-first", actor, create), &mailbox).await.expect("a mailbox");

        // Every change of a mailbox the same way: once, then a repetition; a state reached by another operation conflicts.
        let (disable, restore, remove) = (operation(4), operation(5), operation(6));
        let disabled = double.mailbox_disable(&Checked::operating("org-first", actor, disable), mailbox.id).await.expect("disabled");
        assert_eq!(double.mailbox_disable(&Checked::operating("org-first", actor, disable), mailbox.id).await.map(|change| change.revision), Ok(disabled.revision));
        assert_eq!(double.mailbox_disable(&Checked::operating("org-first", actor, operation(4)), mailbox.id).await.err(), Some(Refusal::Conflict), "disabled already, by another operation");
        double.mailbox_restore(&Checked::operating("org-first", actor, restore), mailbox.id).await.expect("restored");
        assert!(double.mailbox_restore(&Checked::operating("org-first", actor, restore), mailbox.id).await.is_ok());
        assert_eq!(double.mailbox_restore(&Checked::synthetic("org-first", actor), mailbox.id).await.err(), Some(Refusal::Conflict));
        // A credential, and its revocation: the repetition of a revocation is answered as the first was.
        let (issue, revoke, credential, secret) = (operation(7), operation(8), CredentialId(Uuid::new_v4()), Credential::from("synthetic-secret-of-a-test"));
        double.credential_issue(&Checked::operating("org-first", actor, issue), mailbox.id, credential, &secret).await.expect("issued");
        assert!(double.credential_issue(&Checked::operating("org-first", actor, issue), mailbox.id, credential, &secret).await.is_ok());
        assert_eq!(double.credential_issue(&Checked::operating("org-first", actor, operation(7)), mailbox.id, credential, &secret).await.err(), Some(Refusal::Conflict));
        for _ in 0..2 {
            let revoked = double.credential_revoke(&Checked::operating("org-first", actor, revoke), mailbox.id, credential).await.expect("revoked");
            assert!(revoked.sign_in_refused && revoked.open_sessions == 0);
        }
        assert_eq!(double.credential_revoke(&Checked::operating("org-first", actor, operation(8)), mailbox.id, credential).await.err(), Some(Refusal::NotFound), "no such credential, on a first question");
        assert_eq!(double.credential_revoke(&Checked::operating("org-first", actor, Intended { content: [9; 32], ..revoke }), mailbox.id, credential).await.err(), Some(Refusal::Conflict));
        assert!(!double.credential_check(&Checked::synthetic("org-first", actor), mailbox.id, &secret).await.unwrap().accepted);
        let removed = double.mailbox_remove(&Checked::operating("org-first", actor, remove), mailbox.id).await.expect("removed");
        assert_eq!(double.mailbox_remove(&Checked::operating("org-first", actor, remove), mailbox.id).await.map(|change| change.revision), Ok(removed.revision));
        assert_eq!(double.mailbox_remove(&Checked::operating("org-first", actor, operation(6)), mailbox.id).await.err(), Some(Refusal::NotFound), "gone already, by another operation");
    }

    #[tokio::test]
    async fn the_servers_operation_is_taken_once_and_is_never_an_organizations() {
        use crate::engine::Sensitivity;
        let (double, actor) = (Double::new(), Uuid::new_v4());
        let plain = ServerChecked::synthetic(actor);
        let revision = || async { double.status(Reach::Server(&plain)).await.unwrap().active_revision };
        let (set, list) = (operation(1), operation(2));
        let entries = [Entry::parse("pest@blocked.test").unwrap()];
        // Applied once; asked again for the same operation nothing changes, whoever the administrator is.
        let applied = double.spam_sensitivity_set(&ServerChecked::operating(actor, set), Sensitivity::High).await.expect("the change");
        for _ in 0..3 {
            let again = double.spam_sensitivity_set(&ServerChecked::operating(Uuid::new_v4(), set), Sensitivity::High).await.expect("the same operation again");
            assert_eq!((again.revision, again.hash, revision().await), (applied.revision, applied.hash, applied.revision));
        }
        let listed = double.blocked_senders_set(Blocked::Server(&ServerChecked::operating(actor, list)), &entries).await.expect("the list");
        assert_eq!(double.blocked_senders_set(Blocked::Server(&ServerChecked::operating(actor, list)), &entries).await.map(|change| change.revision), Ok(listed.revision));
        assert_eq!(revision().await, applied.revision + 1);
        // The same identifier with other content is not that operation, under either call.
        let other = Intended { content: [9; 32], ..set };
        assert_eq!(double.spam_sensitivity_set(&ServerChecked::operating(actor, other), Sensitivity::Low).await.err(), Some(Refusal::Conflict));
        assert_eq!(double.blocked_senders_set(Blocked::Server(&ServerChecked::operating(actor, other)), &entries).await.err(), Some(Refusal::Conflict));
        // The server's identifier is no organization's operation, and an organization's is not the server's.
        let domain = Domain::parse("example.test").unwrap();
        assert_eq!(double.domain_add(&Checked::operating("org-first", actor, set), &domain).await.err(), Some(Refusal::Conflict));
        assert_eq!(double.blocked_senders_set(Blocked::Organization(&Checked::operating("org-first", actor, list)), &entries).await.err(), Some(Refusal::Conflict));
        let add = operation(3);
        double.domain_add(&Checked::operating("org-first", actor, add), &domain).await.expect("a domain");
        let before = revision().await;
        assert_eq!(double.spam_sensitivity_set(&ServerChecked::operating(actor, add), Sensitivity::Low).await.err(), Some(Refusal::Conflict));
        assert_eq!(revision().await, before, "a refusal or a repetition made a revision");
        // A call that names no operation is a change each time, as before.
        double.spam_sensitivity_set(&plain, Sensitivity::Low).await.expect("a change");
        double.spam_sensitivity_set(&plain, Sensitivity::Low).await.expect("a change");
        assert_eq!(revision().await, before + 2);
        // The ledger by itself: the server's operation is seen under the server's proof only.
        let mut ledger = Ledger::default();
        ledger.seed_server(set, ());
        assert_eq!(ledger.seen_server(&ServerChecked::operating(actor, set)), Ok(Some(&())));
        assert_eq!(ledger.seen_server(&plain), Ok(None));
        assert_eq!(ledger.seen(&Checked::operating("org-first", actor, set)), Err(Refusal::Conflict));
        assert_eq!(ledger.seen(&Checked::operating("", actor, set)), Err(Refusal::Conflict), "the empty name is not the server");
        ledger.seed("org-first", add, ());
        assert_eq!(ledger.seen_server(&ServerChecked::operating(actor, add)), Err(Refusal::Conflict));
        // The server's operation by the ledger's rule: unresolved when applied, refused as deferred without room and
        // before anything changes, forgotten only when resolved, and unresolved again when it is asked for again.
        let small = Double::keeping(2);
        let (first, second, third) = (operation(4), operation(5), operation(6));
        small.spam_sensitivity_set(&ServerChecked::operating(actor, first), Sensitivity::High).await.expect("the first");
        small.blocked_senders_set(Blocked::Server(&ServerChecked::operating(actor, second)), &entries).await.expect("the second");
        assert_eq!(small.unresolved(), [first.id, second.id]);
        assert_eq!(small.spam_sensitivity_set(&ServerChecked::operating(actor, third), Sensitivity::Low).await.err(), Some(Refusal::Deferred));
        assert_eq!(small.blocked_senders_set(Blocked::Server(&ServerChecked::operating(actor, third)), &[]).await.err(), Some(Refusal::Deferred));
        assert_eq!(small.server_values(), (Some(Sensitivity::High), vec!["pest@blocked.test".to_owned()]), "a deferred change of the server changed something");
        small.resolve(&[first.id]);
        assert_eq!(small.unresolved(), [second.id]);
        small.spam_sensitivity_set(&ServerChecked::operating(actor, first), Sensitivity::High).await.expect("asked for again");
        assert_eq!(small.unresolved(), [first.id, second.id], "asked for again, it is not resolved");
        small.resolve(&[first.id]);
        small.spam_sensitivity_set(&ServerChecked::operating(actor, third), Sensitivity::Low).await.expect("room, once one is resolved");
        assert_eq!((small.kept(), small.server_values().0), (vec![second.id, third.id], Some(Sensitivity::Low)));
    }

    #[tokio::test]
    async fn an_engine_with_no_room_refuses_a_new_operation_before_it_changes_anything() {
        let (double, actor) = (Double::keeping(3), Uuid::new_v4());
        let server = ServerChecked::synthetic(Uuid::new_v4());
        let revision = || async { double.status(Reach::Server(&server)).await.unwrap().active_revision };
        let names = ["one.test", "two.test", "three.test", "four.test"].map(|name| Domain::parse(name).unwrap());
        let operations = [operation(1), operation(2), operation(3), operation(4)];
        let who = |at: usize| Checked::operating("org-first", actor, operations[at]);
        for at in 0..3 { double.domain_add(&who(at), &names[at]).await.expect("a domain"); }
        assert_eq!(double.unresolved(), operations[..3].iter().map(|operation| operation.id).collect::<Vec<_>>());
        // Full of operations Mail may ask for again. A fourth is refused as deferred, as often as it is asked, under
        // every kind of change, and nothing changed: no revision, no domain, no list.
        for _ in 0..2 { assert_eq!(double.domain_add(&who(3), &names[3]).await.err(), Some(Refusal::Deferred)) }
        assert_eq!(double.domain_verify(&who(3), &names[0]).await.err(), Some(Refusal::Deferred));
        assert_eq!(double.blocked_senders_set(Blocked::Organization(&who(3)), &[Entry::parse("spam.test").unwrap()]).await.err(), Some(Refusal::Deferred));
        assert_eq!(revision().await, 3);
        assert_eq!(double.domain_verify(&Checked::operating("org-first", actor, operations[3]), &names[3]).await.err(), Some(Refusal::Deferred), "the refused domain was not added, or this would not be asked");
        // Each of the three is still answered as applied.
        for at in 0..3 { assert_eq!(double.domain_add(&who(at), &names[at]).await.map(|change| change.revision), Ok(3), "operation {at}") }
        assert_eq!(double.unresolved().len(), 3, "nothing was forgotten");
        // Mail settled the second: the fourth is taken, the second is forgotten, the first and third are not.
        double.resolve(&[operations[1].id]);
        assert_eq!(double.domain_add(&who(3), &names[3]).await.map(|change| change.revision), Ok(4));
        assert_eq!(double.unresolved(), [operations[0].id, operations[2].id, operations[3].id]);
        assert_eq!(double.domain_add(&who(0), &names[0]).await.map(|change| change.revision), Ok(4));
        assert_eq!(double.domain_add(&who(2), &names[2]).await.map(|change| change.revision), Ok(4));
        assert_eq!(double.domain_add(&who(1), &names[1]).await.err(), Some(Refusal::Deferred), "forgotten, so a new operation, and there is no room for one");
        // A change that takes access away is not asked for room: it is applied and kept, over the bound, and
        // answered as applied when it is asked again. Nothing else gets in for that.
        let disable = Checked::operating("org-first", actor, operation(5));
        assert_eq!(double.domain_disable(&disable, &names[0]).await.map(|change| change.revision), Ok(5));
        assert_eq!(double.domain_disable(&disable, &names[0]).await.map(|change| change.revision), Ok(5));
        assert_eq!(double.unresolved(), [operations[0].id, operations[2].id, operations[3].id, disable.intended().unwrap().id]);
        assert_eq!(double.domain_add(&who(1), &names[1]).await.err(), Some(Refusal::Deferred));
        // An operation the double forgot, which whoever asks read in Mail's tables: kept again, and a repetition.
        double.readmit(&who(1)).expect("taken again");
        assert_eq!(double.domain_add(&who(1), &names[1]).await.map(|change| change.revision), Ok(5));
        assert_eq!(double.readmit(&Checked::operating("org-second", actor, operations[1])), Err(Refusal::Conflict), "the same identifier for another organization");
        assert_eq!(double.kept().len(), 5);
    }

    fn asked(operation: Intended) -> Checked { Checked::operating("org-first", Uuid::new_v4(), operation) }
    fn kept(ledger: &Ledger<()>, operation: Intended) -> bool { ledger.applied.contains_key(&operation.id) }

    #[test]
    fn a_full_ledger_of_resolved_operations_forgets_the_oldest_resolved_one() {
        let mut ledger = Ledger::default();
        let operations: Vec<Intended> = (0..KEPT).map(|_| operation(1)).collect();
        for operation in &operations { ledger.seed("org-first", *operation, ()) }
        ledger.seed("org-first", operations[0], ());
        assert_eq!((ledger.applied.len(), ledger.order.len()), (KEPT, KEPT), "the same operation twice is one");
        ledger.resolve(operations.iter().map(|operation| operation.id));
        assert!(ledger.unresolved().is_empty());
        assert!(operations.iter().all(|operation| kept(&ledger, *operation)), "a resolved operation stays until its room is needed");
        // One more: the oldest goes, and no other.
        let next = asked(operation(2));
        assert_eq!(ledger.admit(&next), Ok(()));
        ledger.record(&next, ());
        assert!(!kept(&ledger, operations[0]) && operations[1..].iter().all(|operation| kept(&ledger, *operation)), "the oldest resolved one, and only that");
        assert_eq!(ledger.seen(&next), Ok(Some(&())));
        assert_eq!(ledger.seen(&asked(operations[0])), Ok(None), "the oldest is forgotten");
        // And so on, in the order they were applied.
        for expected in 1..4 {
            let next = asked(operation(2));
            assert_eq!(ledger.admit(&next), Ok(()));
            ledger.record(&next, ());
            assert!(!kept(&ledger, operations[expected]) && kept(&ledger, operations[expected + 1]));
        }
        assert_eq!((ledger.applied.len(), ledger.order.len()), (KEPT, KEPT));
    }

    #[test]
    fn a_full_ledger_of_unresolved_operations_refuses_a_new_one_and_forgets_nothing() {
        let mut ledger = Ledger::default();
        let operations: Vec<Intended> = (0..KEPT).map(|_| operation(1)).collect();
        for (at, operation) in operations.iter().enumerate() {
            assert_eq!(ledger.admit(&asked(*operation)), Ok(()), "room for operation {at}");
            ledger.record(&asked(*operation), ());
        }
        let new = asked(operation(2));
        for _ in 0..3 { assert_eq!(ledger.admit(&new), Err(Refusal::Deferred), "a refusal the caller acts on: it asks again") }
        assert_eq!(ledger.seen(&new), Ok(None), "a refused operation is not remembered");
        assert_eq!(ledger.admit(&Checked::synthetic("org-first", Uuid::new_v4())), Ok(()), "a call that names no operation needs no room");
        assert_eq!(ledger.unresolved(), operations.iter().map(|operation| operation.id).collect::<Vec<_>>(), "all of them, oldest first");
        // Each one is still answered as applied, and only as itself.
        for operation in &operations {
            assert_eq!(ledger.admit(&asked(*operation)), Ok(()), "an operation that is kept is asked again freely");
            assert_eq!(ledger.seen(&asked(*operation)), Ok(Some(&())));
        }
        assert_eq!(ledger.seen(&Checked::operating("org-second", Uuid::new_v4(), operations[7])), Err(Refusal::Conflict));
        // A caller that records all the same (an engine does for a change that takes access away) pushes nothing out.
        ledger.record(&new, ());
        assert!(operations.iter().all(|operation| kept(&ledger, *operation)) && ledger.applied.len() == KEPT + 1);
        // One of them is resolved, the newest: that is the room, and the older unresolved ones stay.
        ledger.resolve([operations[KEPT - 1].id]);
        assert!(!kept(&ledger, operations[KEPT - 1]) && operations[..KEPT - 1].iter().all(|operation| kept(&ledger, *operation)));
        assert_eq!(ledger.applied.len(), KEPT);
        assert_eq!(ledger.admit(&asked(operation(3))), Err(Refusal::Deferred), "full of unresolved ones again");
    }

    #[test]
    fn an_unresolved_operation_outlasts_any_number_of_resolved_ones() {
        let mut ledger = Ledger::default();
        let (waiting, later) = (operation(1), operation(1));
        ledger.record(&asked(waiting), ());
        for round in 0..3 * KEPT {
            if round == KEPT { ledger.record(&asked(later), ()) }
            let passing = asked(operation(2));
            assert_eq!(ledger.admit(&passing), Ok(()), "round {round}");
            ledger.record(&passing, ());
            ledger.resolve([passing.intended().unwrap().id]);
            assert!(ledger.applied.len() <= KEPT);
        }
        assert_eq!(ledger.unresolved(), [waiting.id, later.id]);
        assert_eq!(ledger.seen(&asked(waiting)), Ok(Some(&())), "the first operation, {} resolved ones later", 3 * KEPT);
        assert_eq!(ledger.seen(&asked(later)), Ok(Some(&())));
    }

    #[test]
    fn an_operation_asked_for_again_is_unresolved_again() {
        let mut ledger = Ledger::keeping(2);
        let (first, second) = (operation(1), operation(1));
        ledger.record(&asked(first), ());
        ledger.record(&asked(second), ());
        ledger.resolve([first.id, second.id, Uuid::new_v4()]);
        // Mail asks for the first again (a revision that went back to pending): it is not the one that makes room.
        assert_eq!(ledger.seen(&asked(first)), Ok(Some(&())));
        assert_eq!(ledger.unresolved(), [first.id]);
        ledger.record(&asked(operation(2)), ());
        assert!(kept(&ledger, first) && !kept(&ledger, second));
        // Recorded again (a revocation that is confirmed twice), a resolved operation is unresolved too.
        ledger.resolve([first.id]);
        ledger.record(&asked(first), ());
        assert_eq!(ledger.unresolved().first(), Some(&first.id));
    }

    #[test]
    fn an_operator_is_told_once_when_there_is_no_room_and_when_the_bound_is_exceeded_and_never_what_is_kept() {
        let mut ledger = Ledger::keeping(2);
        let (first, second, third) = (operation(1), operation(1), operation(1));
        for operation in [first, second] { assert_eq!(ledger.admit(&asked(operation)), Ok(())); ledger.record(&asked(operation), ()); }
        assert_eq!(ledger.notices(), [], "nothing to tell of a ledger at its bound");
        // No room: told once, however often a change is refused.
        for _ in 0..3 { assert_eq!(ledger.admit(&asked(third)), Err(Refusal::Deferred)) }
        assert_eq!(ledger.notices(), [Notice::Full { kept: 2, bound: 2 }]);
        assert_eq!(ledger.admit(&asked(third)), Err(Refusal::Deferred));
        assert_eq!(ledger.admit(&asked(first)), Ok(()), "an operation that is kept says nothing about room");
        assert_eq!(ledger.notices(), []);
        // A change that takes access away is recorded without room: over the bound, told once.
        let (withdrawal, another) = (operation(2), operation(2));
        ledger.record(&asked(withdrawal), ());
        assert_eq!((ledger.over(), ledger.notices()), (1, vec![Notice::Over { kept: 3, bound: 2 }]));
        ledger.record(&asked(another), ());
        assert_eq!((ledger.over(), ledger.notices()), (2, vec![]));
        // Mail settles: within the bound, then room, each told once, with what happened meanwhile.
        ledger.resolve([withdrawal.id, another.id]);
        assert_eq!(ledger.notices(), [Notice::Within { most: 4 }]);
        ledger.resolve([first.id]);
        assert_eq!(ledger.admit(&asked(third)), Ok(()));
        ledger.record(&asked(third), ());
        assert_eq!(ledger.notices(), [Notice::Room { deferred: 4 }]);
        assert_eq!(ledger.notices(), []);
        // The lines are numbers and fixed words: no identifier, organization or address.
        for notice in [Notice::Full { kept: 4096, bound: 4096 }, Notice::Room { deferred: 7 }, Notice::Over { kept: 4100, bound: 4096 }, Notice::Within { most: 4100 }] {
            let line = notice.to_string();
            assert!(line.starts_with("the ledger of applied operations ") && !line.contains('@') && !line.contains("org-") && !line.contains(&first.id.to_string()), "{line}");
            assert!(line.split(|c: char| !c.is_ascii_digit()).filter(|number| !number.is_empty()).all(|number| ["4096", "4100", "7"].contains(&number)), "{line}");
        }
    }

    #[test]
    fn changes_that_take_access_away_pass_through_a_full_ledger_and_leave_it_one_over_its_bound_at_most() {
        // Full of operations Mail has not settled. Each withdrawal is recorded without room; Mail settles it with the
        // engine's answer, and the engine asks Mail's tables whenever it is over its bound, so the one before goes.
        let mut ledger = Ledger::default();
        let waiting: Vec<Intended> = (0..KEPT).map(|_| operation(1)).collect();
        for operation in &waiting { ledger.record(&asked(*operation), ()) }
        let mut settled = Vec::new();
        for round in 0..10_000 {
            let withdrawal = operation(2);
            ledger.record(&asked(withdrawal), ());
            // What the adapter does when it is over the bound: what Mail's tables hold as settled is resolved.
            if ledger.over() > 0 { ledger.resolve(settled.drain(..)) }
            assert_eq!(ledger.over(), 1, "round {round}");
            settled.push(withdrawal.id);
        }
        assert_eq!(ledger.unresolved().len(), KEPT + 1);
        assert!(waiting.iter().all(|operation| kept(&ledger, *operation)), "an unsettled operation was forgotten");
        // Withdrawals Mail does not settle (lost answers) stay, each one: that is what is not bounded by a number here.
        for _ in 0..5 { ledger.record(&asked(operation(3)), ()); ledger.resolve(settled.drain(..)); }
        assert_eq!(ledger.over(), 5);
    }

    #[test]
    fn a_start_keeps_every_unsettled_operation_and_admits_nothing_new_until_enough_are_resolved() {
        // What Mail's tables hold unsettled is seeded whole, also when it is more than the bound.
        let mut ledger = Ledger::keeping(4);
        let seeded: Vec<Intended> = (0..6).map(|_| operation(1)).collect();
        for operation in &seeded { ledger.seed("org-first", *operation, ()) }
        assert_eq!(ledger.unresolved().len(), 6);
        // The replay of each is answered as applied; a new operation is deferred.
        for operation in &seeded { assert_eq!((ledger.admit(&asked(*operation)), ledger.seen(&asked(*operation))), (Ok(()), Ok(Some(&())))) }
        let new = asked(operation(2));
        assert_eq!(ledger.admit(&new), Err(Refusal::Deferred));
        // Two are resolved: the ledger is at its bound, with no room. A third: there is room.
        ledger.resolve(seeded[..2].iter().map(|operation| operation.id));
        assert_eq!((ledger.applied.len(), ledger.admit(&new)), (4, Err(Refusal::Deferred)));
        ledger.resolve([seeded[2].id]);
        assert_eq!(ledger.admit(&new), Ok(()));
        ledger.record(&new, ());
        assert!(!kept(&ledger, seeded[2]) && seeded[3..].iter().all(|operation| kept(&ledger, *operation)) && ledger.applied.len() == 4);
    }
}
