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
//! organization, nor the other way round.

use std::collections::{BTreeMap, VecDeque};
use uuid::Uuid;
use super::{Checked, Intended, Refusal, ServerChecked};

/// The operations kept. An intent is asked about again soon after it was made or not at all.
const KEPT: usize = 4096;

/// `T` is what the engine needs to answer a repetition (for Engine A, the users whose sessions the change ends).
/// Each operation is kept with the organization it was applied for; the server's with none.
pub struct Ledger<T> { applied: BTreeMap<Uuid, (Option<String>, [u8; 32], T)>, order: VecDeque<Uuid> }
impl<T> Default for Ledger<T> { fn default() -> Self { Ledger { applied: BTreeMap::new(), order: VecDeque::new() } } }

impl<T> Ledger<T> {
    /// Whether the proof's operation was applied before. `Ok(Some)`: this very operation, for the same organization and
    /// with the same content. `Ok(None)`: not seen, or the proof names no operation. A conflict: the identifier was
    /// applied for another organization or with other content, so this is not that change.
    pub fn seen(&self, who: &Checked) -> Result<Option<&T>, Refusal> {
        let Some(intended) = who.intended() else { return Ok(None) };
        match self.applied.get(&intended.id) {
            None => Ok(None),
            Some((Some(organization), content, kept)) if organization == who.organization() && *content == intended.content => Ok(Some(kept)),
            Some(_) => Err(Refusal::Conflict),
        }
    }
    /// The same for a change of the server. A conflict: the identifier was applied for an organization or with other content.
    pub fn seen_server(&self, who: &ServerChecked) -> Result<Option<&T>, Refusal> {
        let Some(intended) = who.intended() else { return Ok(None) };
        match self.applied.get(&intended.id) {
            None => Ok(None),
            Some((None, content, kept)) if *content == intended.content => Ok(Some(kept)),
            Some(_) => Err(Refusal::Conflict),
        }
    }
    /// The proof's operation is applied.
    pub fn record(&mut self, who: &Checked, kept: T) { if let Some(intended) = who.intended() { self.seed(who.organization(), intended, kept) } }
    /// An operation that what the engine holds already includes.
    pub fn seed(&mut self, organization: &str, intended: Intended, kept: T) { self.keep(Some(organization.to_owned()), intended, kept) }
    /// The server's proof's operation is applied.
    pub fn record_server(&mut self, who: &ServerChecked, kept: T) { if let Some(intended) = who.intended() { self.seed_server(intended, kept) } }
    /// An operation of the server that what the engine holds already includes.
    pub fn seed_server(&mut self, intended: Intended, kept: T) { self.keep(None, intended, kept) }
    fn keep(&mut self, owner: Option<String>, intended: Intended, kept: T) {
        if self.applied.insert(intended.id, (owner, intended.content, kept)).is_none() { self.order.push_back(intended.id) }
        while self.order.len() > KEPT { if let Some(oldest) = self.order.pop_front() { self.applied.remove(&oldest); } }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{Address, CredentialId, Domain, Engine, Mailbox, MailboxId, Reach, RevisionState, ServerChecked, double::Double};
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
        use crate::engine::{Blocked, Entry, Sensitivity};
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
    }

    #[test]
    fn a_ledger_keeps_a_bounded_number_of_operations() {
        let mut ledger = Ledger::default();
        let first = operation(1);
        ledger.seed("org-first", first, ());
        ledger.seed("org-first", first, ());
        for _ in 0..KEPT - 1 { ledger.seed("org-first", operation(1), ()) }
        assert_eq!(ledger.seen(&Checked::operating("org-first", Uuid::new_v4(), first)), Ok(Some(&())));
        ledger.seed("org-first", operation(1), ());
        assert_eq!(ledger.seen(&Checked::operating("org-first", Uuid::new_v4(), first)), Ok(None), "the oldest is forgotten");
        assert_eq!((ledger.applied.len(), ledger.order.len()), (KEPT, KEPT));
    }
}
