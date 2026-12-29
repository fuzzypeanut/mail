//! The engine interface (PRD 0093, "One interface"; requirements E-1 and E-2): what the Mail service asks of whichever
//! hosting engine the operator selected. It is internal to Mail and versioned (`VERSION`, `contract.json`), and it is not
//! a platform capability (owner decision 11).
//!
//! - No engine is the default. Without a selection Mail holds no engine, starts none and opens no mail listener (E-1).
//! - Every call needs proof that platform Authorization admitted the request (`Checked`, `ServerChecked`). A proof can
//!   be made only by the code that received Authorization's decision for the hosting permission and that scope
//!   (`proof`). An engine checks it against the organization it acts on, to keep organizations apart, and never uses
//!   it to decide who may do something.
//! - Mail's database is the authority for domains, mailboxes, aliases, quotas and settings. An engine is told; it holds
//!   mail and working state.
//! - Values are typed (`Domain`, `Address`, `KeyReference`, a choice, a number). Nothing takes configuration text, a file,
//!   a script or a command, and nothing takes or returns a private key. A credential is handed over only as
//!   `secret::Credential`, which is never serialized.
//! - An operation an engine can not do is refused as `Refusal::Unsupported`. It is never accepted and dropped.
//! - Answers are these types, serialized by Mail. An engine can not change their shape, so a response has the same shape
//!   for every engine; only `Status::engine` names the engine and its version.
//!
//! Only `crate::hosting` asks an engine, and no route calls that yet. Engine A (`a`) can be selected, with the operator's
//! binding. The test double (`double`) and the contract fixtures (`contract`, `fixtures.json`) are compiled for tests only.
#![allow(dead_code)]

use std::{future::Future, pin::Pin, sync::Arc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use crate::{blocking, secret::Credential};

pub mod a;
mod proof;
pub use proof::{Checked, Intended, Scope, ServerChecked};
mod ledger;
pub use ledger::Ledger;
#[cfg(test)]
pub(crate) mod contract;
#[cfg(test)]
pub mod double;

pub const INTERFACE: &str = "org.fuzzypeanut.mail.engine";
/// The version of the one definition in `contract.json`. A test fails if that file changes under the same version.
pub const VERSION: &str = "1.1.0";
pub const DEFINITION: &str = include_str!("contract.json");

/// Operator configuration, like the approved destinations: delivered beside them, never one of the settings levels.
/// No deployment delivers this file today, so the selection is "none" everywhere outside the Engine A test harness.
const SELECTION: &str = "/run/fp/application/engine/mail-engine.json";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SelectionFile { version: u32, engine: String }

/// What the operator selected, with the adapter itself where Mail must give it something after the start.
pub struct Selected { pub engine: Option<Arc<dyn Engine>>, engine_a: Option<Arc<a::EngineA>> }
impl Selected {
    /// Mail's database is the authority for what an engine hosts. Engine A is configured from it.
    pub fn attach(&self, db: &sqlx::PgPool) { if let Some(engine) = &self.engine_a { engine.attach(db) } }
    /// The operator's two commands after a restore (PRD 0093, E-22; `a::restored`), once `attach` was called: what the
    /// transport holds back and the mailboxes that only one side has, and with the `review` that names what was listed the
    /// release of exactly that.
    pub async fn restored(&self, review: Option<&str>) -> anyhow::Result<serde_json::Value> {
        let Some(engine) = &self.engine_a else { anyhow::bail!("Engine A is not the selected mail engine") };
        let unavailable = "the mail engine or Mail's database did not answer; ask again";
        let found = match review {
            None => engine.restored().await.map_err(|_| anyhow::anyhow!(unavailable))?,
            Some(review) => engine.release_held(review).await.map_err(|why| anyhow::anyhow!(match why {
                a::restored::NotReleased::Changed => "what is on hold is not what was reviewed; nothing was released. Review it again with engine-restored",
                a::restored::NotReleased::Unavailable => unavailable,
                a::restored::NotReleased::Busy => "the transport has too many requests about its queue; nothing was released. Ask again",
                a::restored::NotReleased::Unknown => "the release was asked for and its result is not known; engine-restored lists what is still on hold",
            }))?,
        };
        Ok(serde_json::to_value(found)?)
    }
    /// With Engine A selected, and only then: Mail keeps looking whether the engine runs what its tables say, and puts
    /// that in force when it does not. The programs of Engine A run under leases that only Mail renews (E-29), so
    /// without this an engine would stay stopped after a restart of Mail until the first change. Call once, in the
    /// runtime, after `attach`. The task ends with the adapter.
    pub fn keep(&self) { if let Some(engine) = &self.engine_a { tokio::spawn(a::EngineA::keeping(Arc::downgrade(engine))); } }
}

/// The engine a selection file names. No file is no engine. Anything Mail does not understand stops the start: a
/// selection is never guessed, and never falls back to another engine. Engine A needs the operator's binding, read
/// from `binding`; nothing is contacted here.
pub fn select(file: Option<&[u8]>, binding: &std::path::Path) -> anyhow::Result<Selected> {
    let none = Selected { engine: None, engine_a: None };
    let Some(bytes) = file else { return Ok(none) };
    let file: SelectionFile = serde_json::from_slice(bytes).map_err(|_| anyhow::anyhow!("the mail engine selection is not valid"))?;
    anyhow::ensure!(file.version == 1, "the mail engine selection has an unknown version");
    match file.engine.as_str() {
        "none" => Ok(none),
        a::NAME => {
            let engine = Arc::new(a::EngineA::bound(binding)?);
            Ok(Selected { engine: Some(engine.clone()), engine_a: Some(engine) })
        }
        // The native parts are not built. The test double is never selectable.
        _ => anyhow::bail!("the selected mail engine is not available in this build of Mail"),
    }
}

/// The operator's selection, read once at start.
pub fn selected() -> anyhow::Result<Selected> {
    let binding = std::path::Path::new(a::BINDING);
    match std::fs::read(SELECTION) {
        Ok(bytes) => select(Some(&bytes), binding),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => select(None, binding),
        Err(_) => anyhow::bail!("the mail engine selection can not be read"),
    }
}

/// Whose view of status is asked for. An organization sees its own domains only.
#[derive(Clone, Copy)]
pub enum Reach<'a> { Server(&'a ServerChecked), Organization(&'a Checked) }

/// Which blocked-senders list of PRD 0067 is set.
#[derive(Clone, Copy)]
pub enum Blocked<'a> { Server(&'a ServerChecked), Organization(&'a Checked), Personal(&'a Checked, MailboxId) }

/// A hosted domain in its ASCII form, lower case.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct Domain(String);
impl Domain {
    pub fn parse(value: &str) -> Result<Domain, Refusal> {
        // Only the form Mail stores: no spaces to trim, no upper case, no trailing dot, nothing to convert.
        blocking::domain(value).filter(|ascii| ascii == value && ascii.len() <= 253).map(Domain).ok_or(Refusal::Invalid)
    }
    pub fn as_str(&self) -> &str { &self.0 }
    /// The same name, or one below the other.
    pub fn overlaps(&self, other: &Domain) -> bool {
        self == other || self.0.ends_with(&format!(".{}", other.0)) || other.0.ends_with(&format!(".{}", self.0))
    }
}

/// An address of a mailbox or an alias: a plain local part and a domain. Quoted local parts, routes, percent and bang
/// paths are not addresses here.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct Address(String);
impl Address {
    pub fn parse(value: &str) -> Result<Address, Refusal> {
        let (local, host) = value.split_once('@').ok_or(Refusal::Invalid)?;
        let plain = !local.is_empty() && local.len() <= 64 && !local.starts_with('.') && !local.ends_with('.') && !local.contains("..")
            && local.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'+' | b'-'));
        if !plain { return Err(Refusal::Invalid) }
        Ok(Address(format!("{local}@{}", Domain::parse(host)?.0)))
    }
    pub fn as_str(&self) -> &str { &self.0 }
    pub fn domain(&self) -> Domain { Domain(self.0.split_once('@').map(|(_, host)| host.to_owned()).unwrap_or_default()) }
}

/// The name of an operator secret that holds a DKIM key. Never the key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct KeyReference(String);
impl KeyReference {
    pub fn parse(value: &str) -> Result<KeyReference, Refusal> {
        let named = !value.is_empty() && value.len() <= 63 && !value.starts_with('-') && !value.ends_with('-')
            && value.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        named.then(|| KeyReference(value.to_owned())).ok_or(Refusal::Invalid)
    }
}

/// An entry of a blocked-senders list, as PRD 0067 B-1 stores it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct Entry(String);
impl Entry {
    pub fn parse(value: &str) -> Result<Entry, Refusal> {
        blocking::entry(value).filter(|stored| stored == value).map(Entry).ok_or(Refusal::Invalid)
    }
    pub fn as_str(&self) -> &str { &self.0 }
}

macro_rules! identifier {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
        #[serde(transparent)]
        pub struct $name(pub Uuid);
    };
}
identifier!(/// Mail's immutable identifier of a hosted mailbox. An engine names storage by it, never by address.
    MailboxId);
identifier!(/// Mail's identifier of one credential of a mailbox.
    CredentialId);
identifier!(/// One accepted delivery of one message to one mailbox. It never changes.
    DeliveryId);

/// A mailbox tied to a platform account.
pub struct Mailbox { pub id: MailboxId, pub address: Address, pub account: Uuid }

/// Mail offered by another server. The sender and the recipients are what that server said, unchecked.
pub struct Inbound { pub sender: Option<String>, pub recipients: Vec<String>, pub message: Vec<u8> }

/// Mail from a hosted mailbox.
pub struct Outbound { pub mailbox: MailboxId, pub sender: Address, pub recipients: Vec<Address>, pub message: Vec<u8> }

/// The twelve operations of the interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation { Domains, Mailboxes, Aliases, Credentials, Quotas, Receive, Submit, ImapAccess, Spam, BlockedSenders, Dkim, Status }
impl Operation {
    pub const ALL: [Operation; 12] = [Operation::Domains, Operation::Mailboxes, Operation::Aliases, Operation::Credentials, Operation::Quotas,
        Operation::Receive, Operation::Submit, Operation::ImapAccess, Operation::Spam, Operation::BlockedSenders, Operation::Dkim, Operation::Status];
}

/// Why an engine did not do what was asked. Nothing was changed, accepted or queued.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    /// This engine can not do the operation.
    Unsupported,
    /// A value is not of its declared type or range. Typed values refuse it before an engine is asked.
    Invalid,
    /// No such domain, mailbox, alias, credential or delivery in this organization. Another organization's is the same.
    NotFound,
    /// The domain, address or identifier is taken, or the item is not in a state the change applies to.
    Conflict,
    /// The mailbox or its domain is disabled.
    Disabled,
    /// No hosted mailbox or alias has this address. Mail for anywhere else is never relayed.
    UnknownRecipient,
    /// The sender is not an address the mailbox owns.
    SenderNotOwned,
    /// Not now: the sender keeps the message and retries. Nothing was accepted.
    Deferred,
    /// The engine can not be reached or is not healthy.
    Unavailable,
    /// The values are each valid, and together they are more than this engine can hold. Its message says what to shorten.
    TooLarge,
}
impl Refusal {
    pub fn message(self) -> &'static str {
        match self {
            Refusal::Unsupported => "The mail engine in use can not do this.",
            Refusal::Invalid => "Check the request details.",
            Refusal::NotFound => "This item could not be found.",
            Refusal::Conflict => "This request conflicts with the current state.",
            Refusal::Disabled => "This mailbox or its domain is disabled.",
            Refusal::UnknownRecipient => "No mailbox has this address.",
            Refusal::SenderNotOwned => "This mailbox can not send from that address.",
            Refusal::Deferred => "Mail hosting is busy. Try again shortly.",
            Refusal::Unavailable => "Mail hosting is temporarily unavailable.",
            // Engine A: a blocked-senders list whose generated filter would pass `a::render::SCRIPT_BYTES`.
            Refusal::TooLarge => "This list is too large for mail hosting: the filter made from it would be larger than 8 MiB. Remove entries or shorten the longest ones. Names in other alphabets take the most room.",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RevisionState { Active, Pending }

/// The configuration revision a change made. It is in force only once `state` is active: pending never counts.
/// `hash` is the content hash of that revision as the engine made it for this change, the one its parts report in
/// `Status` once they run it. It is how Mail tells this revision from any other with a number as high; an engine that
/// gives none can not have a change confirmed by its number. It is not part of the serialized answer (contract 1.0.0).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Change { pub revision: u64, pub state: RevisionState, #[serde(skip)] pub hash: Option<[u8; 32]> }

/// A content hash as `PartStatus::hash` gives it: 64 hexadecimal digits, lower case. Anything else is no hash.
pub fn content(hash: &str) -> Option<[u8; 32]> {
    if hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)) { return None }
    let mut bytes = [0u8; 32];
    for (at, byte) in bytes.iter_mut().enumerate() { *byte = u8::from_str_radix(&hash[at * 2..at * 2 + 2], 16).ok()? }
    Some(bytes)
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignIn { pub accepted: bool }

/// What the engine confirmed after withdrawing a credential. Only this confirmation counts as revoked.
#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Revocation { pub sign_in_refused: bool, pub open_sessions: u32 }

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Quota { pub limit_bytes: Option<u64>, pub used_bytes: u64 }

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Accepted { Accepted, Refused, Deferred }

/// What happened to one recipient. An alias to several mailboxes gives one delivery for each.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Recipient { pub recipient: String, pub outcome: Accepted, pub reason: Option<Refusal>, pub deliveries: Vec<DeliveryId> }

#[derive(Clone, Debug, Serialize)]
pub struct Receipt { pub recipients: Vec<Recipient> }

/// Where Mail's own client reaches a hosted mailbox, through the account model it uses for a provider. No secret.
#[derive(Clone, Debug, Serialize)]
pub struct Access { pub host: String, pub port: u16, pub tls: bool, pub username: String }

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Sensitivity { Low, Medium, High }

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Folder { Inbox, Junk }

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Cause { None, Spam, Blocked }

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Level { Server, Organization, Personal }

/// Why a delivery was filed where it is. No message content.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Diagnosis { pub delivery: DeliveryId, pub mailbox: MailboxId, pub folder: Folder, pub cause: Cause, pub levels: Vec<Level>, pub revision: u64 }

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Part { Transport, Store, Filter }

/// One of the three parts an engine is made of, and the revision it runs.
#[derive(Clone, Debug, Serialize)]
pub struct PartStatus { pub part: Part, pub healthy: bool, pub revision: u64, pub hash: String }

/// The only place that names the engine.
#[derive(Clone, Debug, Serialize)]
pub struct Description { pub name: String, pub version: String }

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub interface: String,
    pub engine: Description,
    pub healthy: bool,
    /// The one revision all three parts run.
    pub active_revision: u64,
    /// A newer revision not yet in force everywhere. Never reported as active.
    pub pending_revision: Option<u64>,
    pub parts: Vec<PartStatus>,
    pub queue: u64,
}

pub type Asked<'a, T> = Pin<Box<dyn Future<Output = Result<T, Refusal>> + Send + 'a>>;

/// An access that Mail takes away from users who may be signed in: a credential, a mailbox (disabled or removed), or
/// a domain (disabled). What `Engine::withdrawal_owed` and `Engine::withdrawal_settled` name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Withdrawal<'a> { Credential(MailboxId, CredentialId), Mailbox(MailboxId), Domain(&'a Domain) }

/// The installation of a domain that never moved (migration 0020).
pub const PRIMARY: &str = "primary";

/// What Mail asks of an engine: the twelve operations, in the order of the PRD's table.
pub trait Engine: Send + Sync {
    fn describe(&self) -> Description;
    /// Which installation this is, as `hosting_place` names it. With one installation it is the primary one.
    fn installation(&self) -> &str { PRIMARY }
    /// The operations this engine refuses as unsupported. Every call of one answers `Refusal::Unsupported`.
    fn unsupported(&self) -> Vec<Operation>;

    // Domains: add, verify, disable and remove a hosted domain. A domain belongs to one organization; a domain that is
    // not verified accepts no mail.
    fn domain_add<'a>(&'a self, who: &'a Checked, domain: &'a Domain) -> Asked<'a, Change>;
    fn domain_verify<'a>(&'a self, who: &'a Checked, domain: &'a Domain) -> Asked<'a, Change>;
    fn domain_disable<'a>(&'a self, who: &'a Checked, domain: &'a Domain) -> Asked<'a, Change>;
    fn domain_remove<'a>(&'a self, who: &'a Checked, domain: &'a Domain) -> Asked<'a, Change>;

    // Mailboxes: create, disable, restore and remove a mailbox tied to a platform account.
    fn mailbox_create<'a>(&'a self, who: &'a Checked, mailbox: &'a Mailbox) -> Asked<'a, Change>;
    fn mailbox_disable<'a>(&'a self, who: &'a Checked, mailbox: MailboxId) -> Asked<'a, Change>;
    fn mailbox_restore<'a>(&'a self, who: &'a Checked, mailbox: MailboxId) -> Asked<'a, Change>;
    fn mailbox_remove<'a>(&'a self, who: &'a Checked, mailbox: MailboxId) -> Asked<'a, Change>;

    // Aliases: map an address to one or more mailboxes of the same organization.
    fn alias_set<'a>(&'a self, who: &'a Checked, address: &'a Address, mailboxes: &'a [MailboxId]) -> Asked<'a, Change>;
    fn alias_remove<'a>(&'a self, who: &'a Checked, address: &'a Address) -> Asked<'a, Change>;

    // Credentials: issue, check and revoke what a client presents to reach a mailbox. An engine keeps a salted hash only.
    fn credential_issue<'a>(&'a self, who: &'a Checked, mailbox: MailboxId, credential: CredentialId, secret: &'a Credential) -> Asked<'a, Change>;
    fn credential_check<'a>(&'a self, who: &'a Checked, mailbox: MailboxId, secret: &'a Credential) -> Asked<'a, SignIn>;
    fn credential_revoke<'a>(&'a self, who: &'a Checked, mailbox: MailboxId, credential: CredentialId) -> Asked<'a, Revocation>;

    // Quotas: set and read a storage limit and usage.
    fn quota_set<'a>(&'a self, who: &'a Checked, mailbox: MailboxId, limit_bytes: u64) -> Asked<'a, Change>;
    fn quota_read<'a>(&'a self, who: &'a Checked, mailbox: MailboxId) -> Asked<'a, Quota>;

    // Receive: accept mail for a hosted address from another server. No member asks for this, so there is no proof of
    // Authorization: the engine accepts for existing hosted addresses only and relays nothing.
    fn receive<'a>(&'a self, mail: &'a Inbound) -> Asked<'a, Receipt>;

    // Submit: accept mail from an authorized sender and deliver it. The sender must be an address the mailbox owns.
    fn submit<'a>(&'a self, who: &'a Checked, mail: &'a Outbound) -> Asked<'a, Receipt>;

    // IMAP access: serve a mailbox over IMAP. The answer is where Mail's own client reaches it.
    fn imap_access<'a>(&'a self, who: &'a Checked, mailbox: MailboxId) -> Asked<'a, Access>;

    // Spam verdict and Junk filing: score a message and file spam in Junk. The verdict of a delivery is in its diagnosis.
    fn spam_sensitivity_set<'a>(&'a self, who: &'a ServerChecked, sensitivity: Sensitivity) -> Asked<'a, Change>;

    // Blocked senders: apply the server, organization and personal lists of PRD 0067. A list replaces the one before.
    fn blocked_senders_set<'a>(&'a self, list: Blocked<'a>, entries: &'a [Entry]) -> Asked<'a, Change>;

    // DKIM signing: sign outgoing mail for a hosted domain with the key an operator secret holds, or stop signing.
    fn dkim_set<'a>(&'a self, who: &'a Checked, domain: &'a Domain, key: Option<&'a KeyReference>) -> Asked<'a, Change>;

    // Status and diagnosis: health, the configuration revision in force, queue size and why a message was filed.
    fn status<'a>(&'a self, reach: Reach<'a>) -> Asked<'a, Status>;
    fn diagnose<'a>(&'a self, who: &'a Checked, delivery: DeliveryId) -> Asked<'a, Diagnosis>;

    // Not operations, and nothing is answered: what Mail says about a withdrawal of access beside the operation that
    // asks for it. Neither waits for anything, so Mail can say it at the moment its own record is durable.
    /// Mail has committed this withdrawal of access and the engine has not confirmed it: it is owed from now on,
    /// whenever the operation that asks for it gets its turn. An engine whose programs run only as long as Mail lets
    /// them (Engine A's leases) lets none run on from here until the withdrawal is confirmed. Said again for a
    /// withdrawal that is owed already, it changes nothing. An engine without such a hold does nothing.
    fn withdrawal_owed(&self, _who: &Checked, _access: Withdrawal<'_>) {}
    /// Mail's record of this withdrawal is settled: the engine confirmed it, or refused it and Mail took it back. It
    /// is owed no longer.
    fn withdrawal_settled(&self, _who: &Checked, _access: Withdrawal<'_>) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_engine_is_the_default_and_nothing_else_can_be_selected() {
        let nowhere = std::path::Path::new("/nonexistent/engine-a");
        assert!(select(None, nowhere).unwrap().engine.is_none());
        assert!(select(Some(br#"{"version":1,"engine":"none"}"#), nowhere).unwrap().engine.is_none());
        // Engine A is selectable, and only with the operator's binding: without one Mail stops, and names the binding.
        let unbound = select(Some(br#"{"version":1,"engine":"engine-a"}"#), nowhere).err().expect("Engine A without a binding").to_string();
        assert!(unbound.contains("mail engine binding"), "{unbound}");
        // The test double is never selectable, and nothing unknown is guessed.
        for refused in [r#"{"version":1,"engine":"engine-b"}"#, r#"{"version":1,"engine":"Engine-A"}"#, r#"{"version":1,"engine":"test-double"}"#, r#"{"version":1,"engine":"double"}"#,
            r#"{"version":1,"engine":""}"#, r#"{"version":1,"engine":"None"}"#, r#"{"version":2,"engine":"none"}"#, r#"{"engine":"none"}"#,
            r#"{"version":1}"#, r#"{"version":1,"engine":"none","image":"postfix:latest"}"#, r#"{"version":1,"engine":"none","listen":25}"#,
            r#"{"version":1,"engine":["none"]}"#, "", "none", "[]", "null"] {
            assert!(select(Some(refused.as_bytes()), nowhere).is_err(), "{refused}");
        }
    }

    #[test]
    fn values_are_typed_and_take_no_configuration_text() {
        for domain in ["example.test", "mail.example.test", "xn--bcher-kva.test"] { assert!(Domain::parse(domain).is_ok(), "{domain}") }
        for domain in ["", "test", "Example.test", " example.test", "example.test.", "example.test\nmydestination = *", "example.test, other.test",
            "example.test other.test", "{{domain}}.test", "$(hostname).test", "example.test;", "exa mple.test", "example..test", "b\u{fc}cher.test",
            "example.test/../x", "*.example.test", "[192.0.2.1]"] {
            assert_eq!(Domain::parse(domain), Err(Refusal::Invalid), "{domain:?}");
        }
        assert!(Domain::parse("mail.example.test").unwrap().overlaps(&Domain::parse("example.test").unwrap()));
        assert!(!Domain::parse("notexample.test").unwrap().overlaps(&Domain::parse("example.test").unwrap()));
        for address in ["olivia@example.test", "first.last+tag@mail.example.test", "o_o-1@example.test"] { assert!(Address::parse(address).is_ok(), "{address}") }
        for address in ["", "olivia", "@example.test", "olivia@", "Olivia@example.test", "olivia@Example.test", "a@b@example.test",
            "someone%elsewhere.test@example.test", "elsewhere.test!someone@example.test", "\"someone@elsewhere.test\"@example.test",
            "olivia@example.test\nother@example.test", "olivia @example.test", ".olivia@example.test", "olivia.@example.test", "o..o@example.test",
            "olivia@example.test, other@example.test", "<olivia@example.test>", "olivia@[192.0.2.1]", "{{user}}@example.test", "|program@example.test"] {
            assert_eq!(Address::parse(address), Err(Refusal::Invalid), "{address:?}");
        }
        assert!(KeyReference::parse("example-test-2026").is_ok());
        for key in ["", "-key", "key-", "Key", "a key", "key\n", "../key", "keys/one", "-----BEGIN PRIVATE KEY-----", &"k".repeat(64)] {
            assert_eq!(KeyReference::parse(key), Err(Refusal::Invalid), "{key:?}");
        }
        assert!(Entry::parse("pest@personal.test").is_ok() && Entry::parse("blocked.test").is_ok());
        for entry in ["", "Blocked.test", " blocked.test", "blocked.test\nredirect \"x\";", "test", "a b@blocked.test"] {
            assert_eq!(Entry::parse(entry), Err(Refusal::Invalid), "{entry:?}");
        }
    }
}
