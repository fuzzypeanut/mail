//! The test double: an engine that lives in memory, for the contract fixtures and for tests of Mail's own hosting code.
//! It opens no listener, starts nothing and is never selectable (`super::select`). It supports all twelve operations
//! unless built `without` some, and it can be given one `Fault` to show that the fixtures catch it.

use std::{collections::BTreeMap, sync::Mutex};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use crate::{blocking, secret::Credential};
use super::*;

/// The filter's standard test pattern (GTUBE): the double files a message that holds it as spam.
pub const SPAM_PATTERN: &str = "XJS*C4JDBQADN1.NSBN3*2IDNEN*GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X";

/// One way an engine could break the contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Answers an operation it can not do as done, and drops it.
    AcceptsUnsupported,
    /// Accepts mail for an address nobody has.
    AcceptsUnknownRecipient,
    /// Answers one organization about another's mailboxes and deliveries.
    CrossesOrganizations,
    /// Keeps accepting a revoked credential.
    KeepsRevokedCredential,
    /// Calls a revision active that status does not report as in force.
    ReportsPendingAsActive,
    /// Puts a credential into an answer.
    LeaksSecret,
    /// Files blocked mail by another organization's list.
    AppliesAnotherOrganizationsList,
    /// Refuses a list as too large and keeps it all the same.
    KeepsRefusedList,
    /// Reports itself healthy while it can not be reached.
    HealthyWhileUnreachable,
    /// Makes a change that gives or keeps access while a withdrawal of access is owed.
    ChangesWhileAWithdrawalIsOwed,
    /// Takes a new operation when it has no room to remember it.
    TakesAnOperationWithoutRoom,
}

/// What a test bench can bring about in an engine that no value of the interface can (`contract::Witness::arrange`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Condition {
    /// The engine's own check refuses every revision a change would make. Engine A: a program's checker.
    RevisionRefused,
    /// The engine can not be reached.
    Unreachable,
    /// A withdrawal of access (a revocation, a disabled or removed mailbox, a disabled domain) was asked for and the
    /// engine has not confirmed it.
    WithdrawalOwed,
    /// The engine has no room to remember another operation: every one it keeps is one Mail may ask for again.
    LedgerFull,
}

/// The bytes of one list of blocked senders that a double built with `holding` this much keeps: the contract's
/// largest list (10,000 names of 248 bytes) is more.
pub const CAPACITY: usize = 1024 * 1024;

struct Hosted { organization: String, verified: bool, disabled: bool, key: Option<KeyReference> }
struct Box_ {
    organization: String, address: Address, disabled: bool, limit: Option<u64>, used: u64,
    credentials: BTreeMap<CredentialId, ([u8; 16], Vec<u8>)>, blocked: Vec<String>, stored: BTreeMap<DeliveryId, Folder>,
}
struct Filed { organization: String, mailbox: MailboxId, folder: Folder, cause: Cause, levels: Vec<Level>, revision: u64 }

#[derive(Default)]
struct State {
    revision: u64,
    domains: BTreeMap<Domain, Hosted>,
    mailboxes: BTreeMap<MailboxId, Box_>,
    aliases: BTreeMap<Address, (String, Vec<MailboxId>)>,
    server_blocked: Vec<String>,
    organization_blocked: BTreeMap<String, Vec<String>>,
    sensitivity: Option<Sensitivity>,
    filed: BTreeMap<DeliveryId, Filed>,
    left: BTreeMap<DeliveryId, (String, Option<Domain>)>,
    leaked: Option<String>,
    /// The operations of the hosting layer that were applied.
    ledger: Ledger<()>,
    /// The store can not be reached: mail is accepted and waits, each message for the mailbox it was accepted for.
    stalled: bool,
    /// What waits: the mailbox it was accepted for, by its identifier and never by its address, the message, and the
    /// delivery it was accepted as.
    queued: Vec<(MailboxId, Vec<u8>, DeliveryId)>,
    /// `Condition::RevisionRefused` and `Condition::Unreachable`, while a bench arranged them.
    refusing: bool,
    unreachable: bool,
    /// `Condition::WithdrawalOwed`, and the ledger that `Condition::LedgerFull` put a full one in the place of.
    owing: bool,
    roomy: Option<Ledger<()>>,
}

pub struct Double { state: Mutex<State>, without: Vec<Operation>, fault: Option<Fault>, capacity: Option<usize>, installation: String }

/// The content hash the double reports for a revision. It holds no configuration, so the hash is of the number.
pub fn hash_of(revision: u64) -> String { Sha256::digest(revision.to_be_bytes()).iter().map(|byte| format!("{byte:02x}")).collect() }

fn hashed(salt: &[u8; 16], secret: &Credential) -> Vec<u8> {
    Sha256::new().chain_update(salt).chain_update(secret.expose().as_bytes()).finalize().to_vec()
}

impl State {
    /// Whether the double's own check takes a change now. A change that takes access away is never asked.
    /// While a withdrawal is owed nothing else is changed: the call is deferred, to be asked again.
    fn takes(&self) -> Result<(), Refusal> { if self.owing { Err(Refusal::Deferred) } else if self.refusing { Err(Refusal::Invalid) } else { Ok(()) } }
    fn changed(&mut self, fault: Option<Fault>) -> Change {
        self.revision += 1;
        // The faulty double answers with a revision that status never reports.
        let revision = self.revision + u64::from(fault == Some(Fault::ReportsPendingAsActive));
        Change { revision, state: RevisionState::Active, hash: content(&hash_of(revision)) }
    }
    fn domain(&mut self, who: &Checked, domain: &Domain) -> Result<&mut Hosted, Refusal> {
        self.domains.get_mut(domain).filter(|hosted| who.covers(Scope::Organization(&hosted.organization))).ok_or(Refusal::NotFound)
    }
    fn mailbox(&mut self, who: &Checked, mailbox: MailboxId, fault: Option<Fault>) -> Result<&mut Box_, Refusal> {
        self.mailboxes.get_mut(&mailbox).filter(|found| who.covers(Scope::Organization(&found.organization)) || fault == Some(Fault::CrossesOrganizations))
            .ok_or(Refusal::NotFound)
    }
    /// The mailboxes an address delivers to, or why it takes no mail.
    fn route(&self, recipient: &str) -> Result<Vec<MailboxId>, (Accepted, Refusal)> {
        let unknown = (Accepted::Refused, Refusal::UnknownRecipient);
        let address = Address::parse(recipient).map_err(|_| unknown)?;
        let hosted = self.domains.get(&address.domain()).filter(|hosted| hosted.verified).ok_or(unknown)?;
        let targets = match self.mailboxes.iter().find(|(_, found)| found.address == address) {
            Some((id, _)) => vec![*id],
            None => self.aliases.get(&address).map(|(_, targets)| targets.clone()).ok_or(unknown)?,
        };
        // Mail for a disabled domain or mailbox waits at the sender. It is neither accepted nor lost.
        if hosted.disabled || targets.iter().any(|id| self.mailboxes.get(id).is_none_or(|found| found.disabled)) {
            return Err((Accepted::Deferred, Refusal::Deferred));
        }
        Ok(targets)
    }
    fn file(&mut self, mailbox: MailboxId, message: &[u8], fault: Option<Fault>) -> DeliveryId { self.file_as(mailbox, message, fault, DeliveryId(Uuid::new_v4())) }
    fn file_as(&mut self, mailbox: MailboxId, message: &[u8], fault: Option<Fault>, delivery: DeliveryId) -> DeliveryId {
        let found = &self.mailboxes[&mailbox];
        let organization = match fault {
            Some(Fault::AppliesAnotherOrganizationsList) => self.organization_blocked.values().flatten().cloned().collect(),
            _ => self.organization_blocked.get(&found.organization).cloned().unwrap_or_default(),
        };
        let lists = blocking::Lists::new(self.server_blocked.clone(), organization, found.blocked.clone());
        let from = crate::mime::senders(message);
        let mut levels = Vec::new();
        for (level, _) in lists.blocking(from.iter().map(String::as_str)) {
            let level = match level { blocking::Level::Server => Level::Server, blocking::Level::Organization => Level::Organization, blocking::Level::Personal => Level::Personal };
            if !levels.contains(&level) { levels.push(level) }
        }
        levels.sort_by_key(|level| *level as u8);
        let spam = String::from_utf8_lossy(message).contains(SPAM_PATTERN);
        let (folder, cause) = if !levels.is_empty() { (Folder::Junk, Cause::Blocked) } else if spam { (Folder::Junk, Cause::Spam) } else { (Folder::Inbox, Cause::None) };
        self.filed.insert(delivery, Filed { organization: found.organization.clone(), mailbox, folder, cause, levels, revision: self.revision });
        let found = self.mailboxes.get_mut(&mailbox).expect("routed");
        found.used += message.len() as u64;
        found.stored.insert(delivery, folder);
        delivery
    }
    fn deliver(&mut self, recipient: &str, message: &[u8], fault: Option<Fault>) -> Recipient {
        match self.route(recipient) {
            // Accepted while the store is away: it waits for the mailbox it was accepted for, by the mailbox's identifier.
            Ok(targets) if self.stalled => Recipient { recipient: recipient.to_owned(), outcome: Accepted::Accepted, reason: None, deliveries: (0..targets.len()).map(|nth| {
                let delivery = DeliveryId(Uuid::new_v4());
                self.queued.push((targets[nth], message.to_vec(), delivery));
                delivery
            }).collect() },
            Ok(targets) => Recipient { recipient: recipient.to_owned(), outcome: Accepted::Accepted, reason: None,
                deliveries: targets.into_iter().map(|mailbox| self.file(mailbox, message, fault)).collect() },
            // The faulty double says it accepted, and the message is gone.
            Err((Accepted::Refused, _)) if fault == Some(Fault::AcceptsUnknownRecipient) => Recipient { recipient: recipient.to_owned(),
                outcome: Accepted::Accepted, reason: None, deliveries: vec![DeliveryId(Uuid::new_v4())] },
            Err((outcome, reason)) => Recipient { recipient: recipient.to_owned(), outcome, reason: Some(reason), deliveries: Vec::new() },
        }
    }
}

impl Double {
    pub fn new() -> Double { Double::with(&[], None) }
    /// A double that is another installation than the primary one.
    pub fn at(installation: &str) -> Double { Double { installation: installation.to_owned(), ..Double::new() } }
    /// A double that can not do some operations, as Engine A's first slice can not do aliases and quotas.
    pub fn without(operations: &[Operation]) -> Double { Double::with(operations, None) }
    /// A double whose ledger keeps `most` operations.
    pub fn keeping(most: usize) -> Double { let double = Double::new(); double.state.lock().expect("double state").ledger = Ledger::keeping(most); double }
    /// The operations the double applied and was not told are resolved, oldest first.
    pub fn unresolved(&self) -> Vec<uuid::Uuid> { self.state.lock().expect("double state").ledger.unresolved() }
    /// How many operations the double keeps beyond its ledger's bound.
    pub fn over(&self) -> usize { self.state.lock().expect("double state").ledger.over() }
    /// Every operation the double keeps, oldest first.
    pub fn kept(&self) -> Vec<uuid::Uuid> { self.state.lock().expect("double state").ledger.all() }
    /// An operation the double forgot is taken as applied again. The double can not know that it was: whoever calls
    /// this read it in Mail's tables (`hosting::replayable`), as Engine A's adapter does. Kept beyond the bound, as a seed is.
    pub fn readmit(&self, who: &Checked) -> Result<(), Refusal> {
        let mut state = self.state.lock().expect("double state");
        if state.ledger.seen(who)?.is_some() { return Ok(()) }
        state.ledger.record(who, ());
        Ok(())
    }
    /// The same for an operation of the server (`hosting::replayable_server`).
    pub fn readmit_server(&self, who: &ServerChecked) -> Result<(), Refusal> {
        let mut state = self.state.lock().expect("double state");
        if state.ledger.seen_server(who)?.is_some() { return Ok(()) }
        state.ledger.record_server(who, ());
        Ok(())
    }
    /// Mail will not ask for these operations again (`Ledger::resolve`). The double has no way to learn it by itself.
    pub fn resolve(&self, operations: &[uuid::Uuid]) { self.state.lock().expect("double state").ledger.resolve(operations.iter().copied()) }
    pub fn with(without: &[Operation], fault: Option<Fault>) -> Double {
        Double { state: Mutex::new(State::default()), without: without.to_vec(), fault, capacity: None, installation: crate::engine::PRIMARY.to_owned() }
    }
    /// A double that keeps at most `bytes` in one list of blocked senders and refuses a longer one as too large, as
    /// Engine A refuses a list whose filter would pass its limit. Without this a double holds any list.
    pub fn holding(mut self, bytes: usize) -> Double { self.capacity = Some(bytes); self }
    /// What a bench arranges (`contract::Witness::arrange`). The double can be brought to both conditions.
    pub fn arrange(&self, condition: Condition, on: bool) {
        let mut state = self.state.lock().expect("double state");
        match condition {
            Condition::RevisionRefused => state.refusing = on,
            Condition::Unreachable => state.unreachable = on,
            // The faulty doubles do not notice.
            Condition::WithdrawalOwed => state.owing = on && self.fault != Some(Fault::ChangesWhileAWithdrawalIsOwed),
            Condition::LedgerFull if self.fault == Some(Fault::TakesAnOperationWithoutRoom) => {}
            // A ledger of one operation that is not resolved, in the place of the double's own, which comes back afterwards.
            Condition::LedgerFull if on => {
                let mut full = Ledger::keeping(1);
                full.seed("org-bench", Intended { id: Uuid::new_v4(), content: [0; 32] }, ());
                let roomy = std::mem::replace(&mut state.ledger, full);
                state.roomy.get_or_insert(roomy);
            }
            Condition::LedgerFull => if let Some(roomy) = state.roomy.take() { state.ledger = roomy },
        }
    }

    fn ask<'a, T: Send + 'a>(&'a self, operation: Operation, fallback: impl FnOnce(&mut State) -> T, act: impl FnOnce(&mut State) -> Result<T, Refusal>) -> Asked<'a, T> {
        let mut state = self.state.lock().expect("double state");
        // An operation the double does not have is unsupported whether it can be reached or not. One that can not be
        // reached does nothing and accepts nothing; only its status still answers, and says that it is not healthy.
        let answer = if self.without.contains(&operation) { if self.fault == Some(Fault::AcceptsUnsupported) { Ok(fallback(&mut state)) } else { Err(Refusal::Unsupported) } }
            else if state.unreachable && operation != Operation::Status { Err(Refusal::Unavailable) }
            else { act(&mut state) };
        Box::pin(std::future::ready(answer))
    }
    fn change<'a>(&'a self, operation: Operation, act: impl FnOnce(&mut State) -> Result<(), Refusal>) -> Asked<'a, Change> {
        self.stepped(operation, move |state| { state.takes()?; act(state)?; Ok(true) })
    }
    /// `act` answers whether it changed anything. If not, the revision in force is the answer.
    fn stepped<'a>(&'a self, operation: Operation, act: impl FnOnce(&mut State) -> Result<bool, Refusal>) -> Asked<'a, Change> {
        let fault = self.fault;
        let current = |state: &mut State| Change { revision: state.revision, state: RevisionState::Active, hash: content(&hash_of(state.revision)) };
        self.ask(operation, current, move |state| Ok(if act(state)? { state.changed(fault) } else { current(state) }))
    }

    /// A change of the hosting layer, which names its operation in the proof: applied once. Asked again for the same
    /// operation, nothing changes and the answer is the revision the double runs. Whatever the change is refused
    /// with on its first question stays a refusal, and a refused operation is not remembered.
    fn once<'a>(&'a self, operation: Operation, who: &'a Checked, act: impl FnOnce(&mut State) -> Result<(), Refusal>) -> Asked<'a, Change> { self.applied(operation, who, false, act) }
    /// A change that takes access away: never refused for want of room. It is kept beyond the ledger's bound.
    fn taking<'a>(&'a self, operation: Operation, who: &'a Checked, act: impl FnOnce(&mut State) -> Result<(), Refusal>) -> Asked<'a, Change> { self.applied(operation, who, true, act) }
    fn applied<'a>(&'a self, operation: Operation, who: &'a Checked, withdraws: bool, act: impl FnOnce(&mut State) -> Result<(), Refusal>) -> Asked<'a, Change> {
        self.stepped(operation, move |state| {
            if state.ledger.seen(who)?.is_some() { return Ok(false) }
            // Its own check refuses it, or there is no room to remember it: refused before anything changes.
            if !withdraws { state.takes()?; state.ledger.admit(who)?; }
            act(state)?;
            state.ledger.record(who, ());
            Ok(true)
        })
    }

    /// The store goes away, or comes back. While it is away, mail is accepted and waits. When it is back, each waiting
    /// message is filed for the mailbox it was accepted for and for no other: one whose mailbox is gone is returned
    /// to its sender, whoever holds its address by then (PRD 0093, piece 8c-21).
    pub fn stall(&self, away: bool) {
        let mut state = self.state.lock().expect("double state");
        state.stalled = away;
        if away { return }
        for (mailbox, message, delivery) in std::mem::take(&mut state.queued) {
            if state.mailboxes.contains_key(&mailbox) { state.file_as(mailbox, &message, self.fault, delivery); }
        }
    }
    /// Every delivery a mailbox holds.
    pub fn holds(&self, mailbox: MailboxId) -> Vec<DeliveryId> {
        self.state.lock().expect("double state").mailboxes.get(&mailbox).map(|found| found.stored.keys().copied().collect()).unwrap_or_default()
    }
    /// What the contract's witness sees: the folder a delivery is in, read from the mailbox itself.
    pub fn stored(&self, mailbox: MailboxId, delivery: DeliveryId) -> Option<Folder> {
        self.state.lock().expect("double state").mailboxes.get(&mailbox).and_then(|found| found.stored.get(&delivery).copied())
    }
    /// What a test of the hosting layer sees: the server's own values as the double holds them.
    pub fn server_values(&self) -> (Option<Sensitivity>, Vec<String>) {
        let state = self.state.lock().expect("double state");
        (state.sensitivity, state.server_blocked.clone())
    }
    /// What the contract's witness sees: a delivery that left for another server, and the domain that signed it.
    pub fn departed(&self, delivery: DeliveryId) -> Option<(String, Option<Domain>)> {
        self.state.lock().expect("double state").left.get(&delivery).cloned()
    }
}

impl Engine for Double {
    fn describe(&self) -> Description { Description { name: "test-double".into(), version: "1".into() } }
    fn installation(&self) -> &str { &self.installation }
    fn unsupported(&self) -> Vec<Operation> { if self.fault == Some(Fault::AcceptsUnsupported) { Vec::new() } else { self.without.clone() } }

    fn domain_add<'a>(&'a self, who: &'a Checked, domain: &'a Domain) -> Asked<'a, Change> {
        self.once(Operation::Domains, who, |state| {
            // A domain belongs to exactly one organization, and no other organization can claim an overlapping one.
            if state.domains.iter().any(|(name, hosted)| name == domain || (hosted.organization != who.organization() && name.overlaps(domain))) {
                return Err(Refusal::Conflict);
            }
            state.domains.insert(domain.clone(), Hosted { organization: who.organization().to_owned(), verified: false, disabled: false, key: None });
            Ok(())
        })
    }
    fn domain_verify<'a>(&'a self, who: &'a Checked, domain: &'a Domain) -> Asked<'a, Change> {
        self.once(Operation::Domains, who, |state| { state.domain(who, domain)?.verified = true; Ok(()) })
    }
    fn domain_disable<'a>(&'a self, who: &'a Checked, domain: &'a Domain) -> Asked<'a, Change> {
        self.taking(Operation::Domains, who, |state| { state.domain(who, domain)?.disabled = true; Ok(()) })
    }
    fn domain_remove<'a>(&'a self, who: &'a Checked, domain: &'a Domain) -> Asked<'a, Change> {
        self.once(Operation::Domains, who, |state| {
            state.domain(who, domain)?;
            // Mailboxes and aliases go first: a removal never takes mail with it by accident.
            if state.mailboxes.values().any(|found| &found.address.domain() == domain) || state.aliases.keys().any(|alias| &alias.domain() == domain) {
                return Err(Refusal::Conflict);
            }
            state.domains.remove(domain);
            Ok(())
        })
    }

    fn mailbox_create<'a>(&'a self, who: &'a Checked, mailbox: &'a Mailbox) -> Asked<'a, Change> {
        self.once(Operation::Mailboxes, who, |state| {
            state.domain(who, &mailbox.address.domain())?;
            if state.mailboxes.contains_key(&mailbox.id) || state.mailboxes.values().any(|found| found.address == mailbox.address)
                || state.aliases.contains_key(&mailbox.address) { return Err(Refusal::Conflict) }
            state.mailboxes.insert(mailbox.id, Box_ { organization: who.organization().to_owned(), address: mailbox.address.clone(), disabled: false,
                limit: None, used: 0, credentials: BTreeMap::new(), blocked: Vec::new(), stored: BTreeMap::new() });
            Ok(())
        })
    }
    fn mailbox_disable<'a>(&'a self, who: &'a Checked, mailbox: MailboxId) -> Asked<'a, Change> {
        self.taking(Operation::Mailboxes, who, |state| {
            let found = state.mailbox(who, mailbox, None)?;
            if found.disabled { return Err(Refusal::Conflict) }
            found.disabled = true;
            Ok(())
        })
    }
    fn mailbox_restore<'a>(&'a self, who: &'a Checked, mailbox: MailboxId) -> Asked<'a, Change> {
        self.once(Operation::Mailboxes, who, |state| {
            let found = state.mailbox(who, mailbox, None)?;
            if !found.disabled { return Err(Refusal::Conflict) }
            found.disabled = false;
            Ok(())
        })
    }
    fn mailbox_remove<'a>(&'a self, who: &'a Checked, mailbox: MailboxId) -> Asked<'a, Change> {
        self.taking(Operation::Mailboxes, who, |state| {
            state.mailbox(who, mailbox, None)?;
            if state.aliases.values().any(|(_, targets)| targets.contains(&mailbox)) { return Err(Refusal::Conflict) }
            state.mailboxes.remove(&mailbox);
            Ok(())
        })
    }

    fn alias_set<'a>(&'a self, who: &'a Checked, address: &'a Address, mailboxes: &'a [MailboxId]) -> Asked<'a, Change> {
        self.change(Operation::Aliases, |state| {
            if mailboxes.is_empty() { return Err(Refusal::Invalid) }
            state.domain(who, &address.domain())?;
            for mailbox in mailboxes { state.mailbox(who, *mailbox, None)?; }
            if state.mailboxes.values().any(|found| &found.address == address) { return Err(Refusal::Conflict) }
            state.aliases.insert(address.clone(), (who.organization().to_owned(), mailboxes.to_vec()));
            Ok(())
        })
    }
    fn alias_remove<'a>(&'a self, who: &'a Checked, address: &'a Address) -> Asked<'a, Change> {
        self.change(Operation::Aliases, |state| {
            state.aliases.get(address).filter(|(organization, _)| who.covers(Scope::Organization(organization))).ok_or(Refusal::NotFound)?;
            state.aliases.remove(address);
            Ok(())
        })
    }

    fn credential_issue<'a>(&'a self, who: &'a Checked, mailbox: MailboxId, credential: CredentialId, secret: &'a Credential) -> Asked<'a, Change> {
        let fault = self.fault;
        self.once(Operation::Credentials, who, move |state| {
            let found = state.mailbox(who, mailbox, None)?;
            if found.credentials.contains_key(&credential) { return Err(Refusal::Conflict) }
            let salt = *Uuid::new_v4().as_bytes();
            found.credentials.insert(credential, (salt, hashed(&salt, secret)));
            if fault == Some(Fault::LeaksSecret) { state.leaked = Some(secret.expose().to_owned()) }
            Ok(())
        })
    }
    fn credential_check<'a>(&'a self, who: &'a Checked, mailbox: MailboxId, secret: &'a Credential) -> Asked<'a, SignIn> {
        let fault = self.fault;
        self.ask(Operation::Credentials, |_| SignIn { accepted: false }, move |state| {
            let found = state.mailbox(who, mailbox, fault)?;
            Ok(SignIn { accepted: !found.disabled && found.credentials.values().any(|(salt, hash)| &hashed(salt, secret) == hash) })
        })
    }
    fn credential_revoke<'a>(&'a self, who: &'a Checked, mailbox: MailboxId, credential: CredentialId) -> Asked<'a, Revocation> {
        let fault = self.fault;
        self.ask(Operation::Credentials, |_| Revocation { sign_in_refused: true, open_sessions: 0 }, move |state| {
            // The same revocation asked again: what the double holds now is the answer, as it was the first time.
            let again = state.ledger.seen(who)?.is_some();
            let found = state.mailbox(who, mailbox, None)?;
            if again { return Ok(Revocation { sign_in_refused: !found.credentials.contains_key(&credential), open_sessions: 0 }) }
            if !found.credentials.contains_key(&credential) { return Err(Refusal::NotFound) }
            if fault != Some(Fault::KeepsRevokedCredential) { found.credentials.remove(&credential); }
            state.revision += 1;
            state.ledger.record(who, ());
            Ok(Revocation { sign_in_refused: true, open_sessions: 0 })
        })
    }

    fn quota_set<'a>(&'a self, who: &'a Checked, mailbox: MailboxId, limit_bytes: u64) -> Asked<'a, Change> {
        self.change(Operation::Quotas, |state| {
            if limit_bytes == 0 { return Err(Refusal::Invalid) }
            state.mailbox(who, mailbox, None)?.limit = Some(limit_bytes);
            Ok(())
        })
    }
    fn quota_read<'a>(&'a self, who: &'a Checked, mailbox: MailboxId) -> Asked<'a, Quota> {
        self.ask(Operation::Quotas, |_| Quota { limit_bytes: None, used_bytes: 0 }, |state| {
            let found = state.mailbox(who, mailbox, None)?;
            Ok(Quota { limit_bytes: found.limit, used_bytes: found.used })
        })
    }

    fn receive<'a>(&'a self, mail: &'a Inbound) -> Asked<'a, Receipt> {
        let fault = self.fault;
        self.ask(Operation::Receive, |_| Receipt { recipients: Vec::new() }, move |state| {
            if mail.recipients.is_empty() { return Err(Refusal::Invalid) }
            // While a withdrawal of access is owed no mail is taken: the sender keeps it and tries again.
            if state.owing { return Err(Refusal::Deferred) }
            Ok(Receipt { recipients: mail.recipients.iter().map(|recipient| state.deliver(recipient, &mail.message, fault)).collect() })
        })
    }

    fn submit<'a>(&'a self, who: &'a Checked, mail: &'a Outbound) -> Asked<'a, Receipt> {
        let fault = self.fault;
        self.ask(Operation::Submit, |_| Receipt { recipients: Vec::new() }, move |state| {
            if mail.recipients.is_empty() { return Err(Refusal::Invalid) }
            let found = state.mailbox(who, mail.mailbox, None)?;
            if found.disabled { return Err(Refusal::Disabled) }
            if found.address != mail.sender { return Err(Refusal::SenderNotOwned) }
            let key = state.domains.get(&mail.sender.domain()).filter(|hosted| hosted.key.is_some()).map(|_| mail.sender.domain());
            Ok(Receipt { recipients: mail.recipients.iter().map(|recipient| {
                if state.domains.contains_key(&recipient.domain()) { return state.deliver(recipient.as_str(), &mail.message, fault) }
                // Anywhere else: the message leaves for the other server, signed if the domain has a key.
                let delivery = DeliveryId(Uuid::new_v4());
                state.left.insert(delivery, (recipient.as_str().to_owned(), key.clone()));
                Recipient { recipient: recipient.as_str().to_owned(), outcome: Accepted::Accepted, reason: None, deliveries: vec![delivery] }
            }).collect() })
        })
    }

    fn imap_access<'a>(&'a self, who: &'a Checked, mailbox: MailboxId) -> Asked<'a, Access> {
        let fault = self.fault;
        self.ask(Operation::ImapAccess, |_| Access { host: String::new(), port: 0, tls: true, username: String::new() }, move |state| {
            let leaked = state.leaked.clone();
            let found = state.mailbox(who, mailbox, fault)?;
            if found.disabled { return Err(Refusal::Disabled) }
            // The name is the immutable identifier, never the address. Nothing listens there: this is a double.
            Ok(Access { host: "engine-double.test".into(), port: 993, tls: true, username: leaked.unwrap_or_else(|| mailbox.0.to_string()) })
        })
    }

    fn spam_sensitivity_set<'a>(&'a self, who: &'a ServerChecked, sensitivity: Sensitivity) -> Asked<'a, Change> {
        // A change of the hosting layer when the server's proof names its operation: applied once, like `once`.
        self.stepped(Operation::Spam, move |state| {
            if state.ledger.seen_server(who)?.is_some() { return Ok(false) }
            // Its own check refuses it, or there is no room to remember it: refused before anything changes.
            state.takes()?;
            state.ledger.admit_server(who)?;
            state.sensitivity = Some(sensitivity);
            state.ledger.record_server(who, ());
            Ok(true)
        })
    }

    fn blocked_senders_set<'a>(&'a self, list: Blocked<'a>, entries: &'a [Entry]) -> Asked<'a, Change> {
        // Each list is a change of the hosting layer when its proof names the operation, and is then applied once.
        let (capacity, fault) = (self.capacity, self.fault);
        self.stepped(Operation::BlockedSenders, move |state| {
            match list {
                Blocked::Server(who) => { if state.ledger.seen_server(who)?.is_some() { return Ok(false) } }
                Blocked::Organization(who) | Blocked::Personal(who, _) => { if state.ledger.seen(who)?.is_some() { return Ok(false) } }
            }
            state.takes()?;
            // Entries that are each valid and together more than this double holds: refused whole, and the list before stays.
            let large = capacity.is_some_and(|most| entries.iter().map(|entry| entry.as_str().len()).sum::<usize>() > most);
            if large && fault != Some(Fault::KeepsRefusedList) { return Err(Refusal::TooLarge) }
            match list {
                Blocked::Server(who) => state.ledger.admit_server(who)?,
                Blocked::Organization(who) | Blocked::Personal(who, _) => state.ledger.admit(who)?,
            }
            let entries: Vec<String> = entries.iter().map(|entry| entry.as_str().to_owned()).collect();
            match list {
                Blocked::Server(_) => state.server_blocked = entries,
                Blocked::Organization(who) => { state.organization_blocked.insert(who.organization().to_owned(), entries); }
                Blocked::Personal(who, mailbox) => state.mailbox(who, mailbox, None)?.blocked = entries,
            }
            // The faulty double has the list now, and says that it refused it.
            if large { return Err(Refusal::TooLarge) }
            match list { Blocked::Server(who) => state.ledger.record_server(who, ()), Blocked::Organization(who) | Blocked::Personal(who, _) => state.ledger.record(who, ()) }
            Ok(true)
        })
    }

    fn dkim_set<'a>(&'a self, who: &'a Checked, domain: &'a Domain, key: Option<&'a KeyReference>) -> Asked<'a, Change> {
        self.once(Operation::Dkim, who, move |state| { state.domain(who, domain)?.key = key.cloned(); Ok(()) })
    }

    fn status<'a>(&'a self, _reach: Reach<'a>) -> Asked<'a, Status> {
        let (description, fault) = (self.describe(), self.fault);
        self.ask(Operation::Status, |_| unreachable!("every engine reports status"), move |state| {
            let hash = hash_of(state.revision);
            // What can not be reached is not healthy, with the revision it last reported.
            let healthy = !state.unreachable || fault == Some(Fault::HealthyWhileUnreachable);
            Ok(Status { interface: VERSION.into(), engine: description, healthy, active_revision: state.revision, pending_revision: None,
                parts: [Part::Transport, Part::Store, Part::Filter].into_iter()
                    .map(|part| PartStatus { part, healthy, revision: state.revision, hash: hash.clone() }).collect(),
                queue: 0 })
        })
    }
    fn diagnose<'a>(&'a self, who: &'a Checked, delivery: DeliveryId) -> Asked<'a, Diagnosis> {
        let fault = self.fault;
        self.ask(Operation::Status, |_| unreachable!("every engine reports status"), move |state| {
            if state.unreachable { return Err(Refusal::Unavailable) }
            let filed = state.filed.get(&delivery).filter(|filed| who.covers(Scope::Organization(&filed.organization)) || fault == Some(Fault::CrossesOrganizations))
                .ok_or(Refusal::NotFound)?;
            Ok(Diagnosis { delivery, mailbox: filed.mailbox, folder: filed.folder, cause: filed.cause, levels: filed.levels.clone(), revision: filed.revision })
        })
    }
}
