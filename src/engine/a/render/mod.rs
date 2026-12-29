//! The Engine A configuration renderer (PRD 0093, "Configuration is generated only by Mail", step 2; E-4, E-5, E-6).
//!
//! `render` is a pure function from validated, typed values and a fixed template to the complete configuration of the
//! three programs: a revision directory tree in memory, path to bytes. It reads no file, clock or random number, and the
//! same values give the same bytes in whatever order they are handed over.
//!
//! - Nothing here takes configuration text. A value is a `Domain`, an `Address`, an `Entry`, a `KeyReference`, an
//!   identifier, a choice or a number in a range, and each constructor refuses anything else. `render` checks the whole
//!   set again before it writes a byte, and each program's module encodes a value for the place it is written to and
//!   refuses a byte that place can not hold. A value therefore never becomes configuration syntax.
//! - A credential arrives only as `CredentialHash`, a salted hash. The renderer has no type that could carry a secret
//!   or a private key: a key is named by its `KeyReference` and read by the program from an operator secret.
//! - The template sets only identifiers on the allow-list (parity/engine-a-allow-list.json). The check is outside this
//!   crate: tools/parity/engine_allow_list.py parses the expected trees of tests/engine/render-fixtures, which a test
//!   below holds byte for byte to what this renderer writes.
//!
//! The paths and ports are the ones the deployment definitions (deploy/engine-a) mount and can reach: each program
//! reads `/revision/current/<program>/`, every listener is above 1023 and nothing is published.

use std::{collections::{BTreeMap, BTreeSet}, net::IpAddr};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use crate::engine::{Address, Domain, Entry, KeyReference, MailboxId, Sensitivity};

mod dovecot;
mod postfix;
mod rspamd;
pub use rspamd::FROM_REFUSED;

/// Listeners, all above 1023 and all on the engine's private network. The agents and the definitions use the same numbers.
pub mod ports {
    /// Postfix: mail from other servers. Sign-in is not offered here.
    pub const INBOUND: u16 = 2525;
    /// Postfix: submission. STARTTLS and sign-in are required.
    pub const SUBMISSION: u16 = 2587;
    /// Dovecot: IMAP inside TLS. There is no IMAP listener without TLS.
    pub const IMAPS: u16 = 10993;
    /// Dovecot: delivery from Postfix (LMTP).
    pub const DELIVERY: u16 = 2424;
    /// Dovecot: the sign-in check Postfix asks for submission.
    pub const SIGN_IN: u16 = 12345;
    /// Rspamd: the filter Postfix hands every message to.
    pub const FILTER: u16 = 11332;
    /// Rspamd: the scanner behind the filter, on the loopback address only.
    pub const SCANNER: u16 = 11333;
}

/// Where a program finds things that are not rendered. A private key is an operator secret: it is never part of a
/// revision, and each workload reads its own from a read-only mount below `/secrets` that the deployment definitions
/// give it (deploy/engine-a/hardening.json: the TLS key for Postfix and Dovecot, the DKIM keys for Rspamd).
pub mod paths {
    pub const REVISION: &str = "/revision/current";
    pub const MAIL: &str = "/srv/vmail";
    pub const TLS_CERTIFICATE: &str = "/secrets/tls/cert.pem";
    pub const TLS_KEY: &str = "/secrets/tls/key.pem";
    pub const DKIM_KEYS: &str = "/secrets/dkim";
}

/// How a rendered revision is put in place for a program (measured by the harness, tests/engine-a). The renderer
/// writes bytes and no file; whoever stages them, the agent of piece 8c or the writer of the tests, uses these.
pub mod staging {
    use super::Program;
    pub const DIRECTORY_MODE: u32 = 0o755;
    /// Postfix reads its configuration as root and refuses one that anybody else could write. The files of the other
    /// two programs belong to the program's own user: readable by it and its group, by nobody else, and with the
    /// owner's write bit, because Pigeonhole gives the directories it makes the mode of the script it runs (a script
    /// without that bit yields a mailbox directory its owner can not write to). The revision volume is mounted read-only.
    pub fn file_mode(program: Program) -> u32 {
        match program { Program::Postfix => 0o644, Program::Dovecot | Program::Rspamd => 0o640 }
    }
}

/// The largest maximum message size a setting may ask for. Postfix takes no mail while its queue volume has less free
/// space than one and a half times its limit, so the definitions declare that much (hardening.json, min_free_mib).
pub const MESSAGE_BYTES_MOST: u64 = 157_286_400;

/// The domain of the one address a mailbox is delivered under: its identifier before the @, this after it. The
/// transport rewrites a recipient to it when it takes a message, so what it holds and hands to the store names the
/// mailbox and never the address, and mail taken for a mailbox reaches that mailbox or nobody (PRD 0093, piece
/// 8c-21). The name is reserved (RFC 2606) and resolves nowhere; no listener takes it as a sender or a recipient, no
/// sign-in knows it, and Mail hosts nothing at or below it.
pub const INTERNAL_DOMAIN: &str = "mailbox.invalid";
/// The domain of a mailbox as the sender of a message (piece 8c-31): the same identifier before the @. It is another name
/// than the one a mailbox is delivered under, because the transport writes the address again for a sender as a message
/// leaves, and it does that by one table for the sender, the recipient and the headers alike. A recipient never has this
/// form there. It is below `INTERNAL_DOMAIN`, so whatever closes that closes this.
pub const SENDER_DOMAIN: &str = "sender.mailbox.invalid";

/// The user and group the Dovecot image runs as and stores mail as (deploy/engine-a/hardening.json).
pub const STORE_USER: u32 = 1000;
/// Blocked-senders limits of PRD 0067 B-13.
pub const SHARED_ENTRIES: usize = 10_000;
pub const PERSONAL_ENTRIES: usize = 1_000;
/// No generated script may be larger. Rendered as `sieve_max_script_size` too.
pub const SCRIPT_BYTES: usize = 8 * 1024 * 1024;

/// Why nothing was rendered. It names the kind of value, never the value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenderError {
    /// A value is not of its type or range, or holds a byte its place in a configuration can not hold.
    Invalid(&'static str),
    /// Two values that must differ are the same, or a value belongs to another organization.
    Conflict(&'static str),
    /// More entries than PRD 0067 allows, or a rendered file beyond a program's limit.
    TooLarge(&'static str),
}

/// A host name on the private network: lower-case labels, one or more.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Host(String);
impl Host {
    pub fn parse(value: &str) -> Result<Host, RenderError> {
        let labels = value.len() <= 253 && value.split('.').all(|label| !label.is_empty() && label.len() <= 63 && !label.starts_with('-') && !label.ends_with('-')
            && label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'));
        // An address is not a name: all digits and dots would be read as one by the programs.
        (labels && value.bytes().any(|b| b.is_ascii_lowercase())).then(|| Host(value.to_owned())).ok_or(RenderError::Invalid("host"))
    }
    pub fn as_str(&self) -> &str { &self.0 }
}

/// The platform's identifier of an organization, as one lower-case label. It names a directory and a script.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct OrganizationId(String);
impl OrganizationId {
    pub fn parse(value: &str) -> Result<OrganizationId, RenderError> {
        let label = !value.is_empty() && value.len() <= 63 && !value.starts_with('-') && !value.ends_with('-')
            && value.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        label.then(|| OrganizationId(value.to_owned())).ok_or(RenderError::Invalid("organization"))
    }
    pub fn as_str(&self) -> &str { &self.0 }
}

/// A salted hash of a mailbox's machine credential, in the one scheme the template accepts: Argon2id, as the pinned
/// Dovecot writes it. Never the credential. It is not printed by `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct CredentialHash(String);
impl CredentialHash {
    pub const SCHEME: &'static str = "ARGON2ID";
    pub fn parse(value: &str) -> Result<CredentialHash, RenderError> {
        fn number(text: &str, name: &str, range: std::ops::RangeInclusive<u32>) -> bool {
            text.strip_prefix(name).is_some_and(|digits| !digits.is_empty() && digits.len() <= 7 && !digits.starts_with('0')
                && digits.bytes().all(|b| b.is_ascii_digit()) && digits.parse().is_ok_and(|n: u32| range.contains(&n)))
        }
        fn base64(text: &str, least: usize) -> bool {
            (least..=128).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
        }
        let invalid = RenderError::Invalid("credential hash");
        let parts: Vec<&str> = value.strip_prefix("{ARGON2ID}$argon2id$v=19$").ok_or(invalid)?.split('$').collect();
        let [cost, salt, hash] = parts.as_slice() else { return Err(invalid) };
        let costs: Vec<&str> = cost.split(',').collect();
        let [memory, time, lanes] = costs.as_slice() else { return Err(invalid) };
        // At least 8 bytes of salt and 32 bytes of hash, without padding.
        let sound = number(memory, "m=", 8..=4_194_304) && number(time, "t=", 1..=64) && number(lanes, "p=", 1..=64) && base64(salt, 11) && base64(hash, 43);
        sound.then(|| CredentialHash(value.to_owned())).ok_or(invalid)
    }
}
impl CredentialHash {
    /// The hash as the store's own table holds it, without the scheme's name: for Mail to check a secret against it.
    pub(in crate::engine::a) fn stored(&self) -> &str { self.0.strip_prefix("{ARGON2ID}").unwrap_or(&self.0) }
}
impl std::fmt::Debug for CredentialHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("CredentialHash(..)") }
}

/// The numbers an administrator may set, before they are checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LimitValues {
    pub message_bytes: u64,
    pub connections_per_minute: u32,
    pub messages_per_minute: u32,
    pub recipients_per_minute: u32,
    pub sign_ins_per_minute: u32,
    pub recipients_per_message: u32,
    pub connections_per_mailbox: u32,
    pub sign_in_delay_seconds: u32,
}

/// Maximum message size and the sending limits, each inside its range. Zero means "no limit" to the programs, so zero
/// is never in a range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits(LimitValues);
impl Limits {
    pub fn new(values: LimitValues) -> Result<Limits, RenderError> {
        let within = (65_536..=MESSAGE_BYTES_MOST).contains(&values.message_bytes) && (1..=10_000).contains(&values.connections_per_minute)
            && (1..=10_000).contains(&values.messages_per_minute) && (1..=100_000).contains(&values.recipients_per_minute)
            && (1..=10_000).contains(&values.sign_ins_per_minute) && (1..=1_000).contains(&values.recipients_per_message)
            && (1..=1_000).contains(&values.connections_per_mailbox) && (1..=30).contains(&values.sign_in_delay_seconds);
        within.then_some(Limits(values)).ok_or(RenderError::Invalid("limit"))
    }
    pub fn values(&self) -> LimitValues { self.0 }
}

/// Operator configuration, never a setting: what the server is called and where the three workloads and the resolver are.
#[derive(Clone, Debug)]
pub struct Deployment {
    /// The name the server gives itself. It is not a hosted domain.
    pub hostname: Domain,
    pub transport: Host,
    pub store: Host,
    pub filter: Host,
    pub resolver: IpAddr,
    /// The one address Mail's own client reaches the transport from, when the operator states it. The transport's
    /// limits by client address do not count that address (PRD 0093, piece 8c-18): Mail is every member behind one
    /// address and counts each account itself (`gate`). Without it nothing is exempt.
    pub mail: Option<IpAddr>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DomainState {
    /// Added and not verified: it accepts no mail and nobody signs in.
    Unverified,
    Active,
    /// Mail for it is deferred, nobody signs in and nothing is signed.
    Disabled,
    /// The domain is being moved, or was moved, to another installation (PRD 0093, "Moving a domain between
    /// engines", step 3): as `Disabled`, and nothing that waits in the queue for one of its mailboxes or from one of
    /// its senders is delivered either. Its mailboxes stay known to the store, so that they can be copied.
    Closed,
}

#[derive(Clone, Debug)]
pub struct HostedDomain { pub domain: Domain, pub state: DomainState, pub dkim: Option<KeyReference> }

#[derive(Clone, Debug)]
pub struct HostedMailbox {
    pub id: MailboxId,
    pub address: Address,
    /// A disabled mailbox keeps its mail; new mail for it is deferred and nobody signs in.
    pub enabled: bool,
    /// At most one credential in the first slice. Without one nobody signs in.
    pub credential: Option<CredentialHash>,
    /// The member's own blocked senders.
    pub blocked: Vec<Entry>,
}

#[derive(Clone, Debug)]
pub struct Organization { pub id: OrganizationId, pub domains: Vec<HostedDomain>, pub mailboxes: Vec<HostedMailbox>, pub blocked: Vec<Entry> }

/// Everything a revision is rendered from.
#[derive(Clone, Debug)]
pub struct Settings {
    pub deployment: Deployment,
    pub limits: Limits,
    pub sensitivity: Sensitivity,
    /// The server's blocked senders.
    pub blocked: Vec<Entry>,
    pub organizations: Vec<Organization>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Program { Postfix, Dovecot, Rspamd }
impl Program {
    pub const ALL: [Program; 3] = [Program::Postfix, Program::Dovecot, Program::Rspamd];
    /// The directory of the program below a revision.
    pub fn directory(self) -> &'static str {
        match self { Program::Postfix => "postfix", Program::Dovecot => "dovecot", Program::Rspamd => "rspamd" }
    }
}

/// A rendered revision: every file of the three programs, by its path below the revision directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Revision { files: BTreeMap<String, Vec<u8>> }
impl Revision {
    pub fn files(&self) -> &BTreeMap<String, Vec<u8>> { &self.files }
    /// The files of one program, by their path below that program's directory.
    pub fn of(&self, program: Program) -> impl Iterator<Item = (&str, &[u8])> {
        let prefix = format!("{}/", program.directory());
        self.files.iter().filter_map(move |(path, bytes)| path.strip_prefix(&prefix).map(|rest| (rest, bytes.as_slice())))
    }
    /// SHA-256 over every path and its bytes, each with its length, in path order.
    pub fn hash(&self) -> String { digest(self.files.iter().map(|(path, bytes)| (path.as_str(), bytes.as_slice()))) }
    /// For tests of the agents' checks: this revision with one file replaced by bytes the renderer would never write.
    #[cfg(test)]
    pub fn empty() -> Revision { Revision { files: BTreeMap::new() } }
    #[cfg(test)]
    pub fn with(mut self, path: &str, bytes: &[u8]) -> Revision { self.files.insert(path.to_owned(), bytes.to_vec()); self }
    /// The same over one program's files: what that program's agent reports.
    pub fn hash_of(&self, program: Program) -> String { digest(self.of(program)) }
}

fn digest<'a>(files: impl Iterator<Item = (&'a str, &'a [u8])>) -> String {
    let mut hash = Sha256::new();
    for (path, bytes) in files {
        hash.update((path.len() as u64).to_be_bytes());
        hash.update(path.as_bytes());
        hash.update((bytes.len() as u64).to_be_bytes());
        hash.update(bytes);
    }
    hash.finalize().iter().map(|byte| format!("{byte:02x}")).collect()
}

/// One mailbox as the programs see it.
struct Slot<'a> {
    address: &'a str,
    organization: &'a str,
    id: Uuid,
    /// New mail is deferred: the mailbox or its domain is disabled.
    held: bool,
    /// Present only when sign-in is allowed.
    credential: Option<&'a str>,
    blocked: Vec<&'a str>,
    /// The mailbox is in a closed domain: what already waits for it stays in the queue, and its mail may be copied.
    closed: bool,
}
impl Slot<'_> {
    /// The address the mailbox is delivered under (`INTERNAL_DOMAIN`).
    fn internal(&self) -> String { format!("{}@{INTERNAL_DOMAIN}", self.id.as_hyphenated()) }
    /// The mailbox as the sender of what it sent (`SENDER_DOMAIN`).
    fn sender(&self) -> String { format!("{}@{SENDER_DOMAIN}", self.id.as_hyphenated()) }
}
/// At or below the domain of the internal addresses.
fn internal(name: &str) -> bool { name == INTERNAL_DOMAIN || name.strip_suffix(INTERNAL_DOMAIN).is_some_and(|above| above.ends_with('.')) }

/// The checked values in the one order they are written in.
struct Plan<'a> {
    settings: &'a Settings,
    /// Active and disabled domains. An unverified domain is not hosted yet.
    domains: Vec<&'a str>,
    /// Disabled and closed domains.
    held: Vec<&'a str>,
    /// Active domains with a key, and the key's name.
    signing: Vec<(&'a str, &'a str)>,
    slots: Vec<Slot<'a>>,
    /// The server's list, then each organization's by its identifier.
    blocked: Vec<&'a str>,
    organizations: Vec<(&'a str, Vec<&'a str>)>,
}

struct Tree(BTreeMap<String, Vec<u8>>);
impl Tree {
    fn put(&mut self, program: Program, path: &str, text: String) -> Result<(), RenderError> {
        // A path is made of the program's fixed names and of values already limited to a file name's characters.
        let named = !path.is_empty() && path.split('/').all(|part| !part.is_empty() && part != "." && part != ".."
            && part.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'+' | b'-' | b'@')));
        if !named { return Err(RenderError::Invalid("file name")) }
        match self.0.insert(format!("{}/{path}", program.directory()), text.into_bytes()) { None => Ok(()), Some(_) => Err(RenderError::Conflict("file name")) }
    }
}

fn entries<'a>(list: &'a [Entry], most: usize) -> Result<Vec<&'a str>, RenderError> {
    if list.len() > most { return Err(RenderError::TooLarge("blocked senders")) }
    let mut sorted = Vec::with_capacity(list.len());
    for entry in list {
        // What PRD 0067 stores, once more: the constructor is not the only thing between a value and a file.
        if Entry::parse(entry.as_str()).is_err() || entry.as_str().len() > 320 { return Err(RenderError::Invalid("blocked sender")) }
        sorted.push(entry.as_str());
    }
    sorted.sort_unstable();
    sorted.dedup();
    Ok(sorted)
}

fn plan(settings: &Settings) -> Result<Plan<'_>, RenderError> {
    let deployment = &settings.deployment;
    if Domain::parse(deployment.hostname.as_str()).is_err() || internal(deployment.hostname.as_str()) { return Err(RenderError::Invalid("host")) }
    for host in [&deployment.transport, &deployment.store, &deployment.filter] { Host::parse(host.as_str())?; }
    Limits::new(settings.limits.0)?;
    let mut plan = Plan { settings, domains: Vec::new(), held: Vec::new(), signing: Vec::new(), slots: Vec::new(), blocked: entries(&settings.blocked, SHARED_ENTRIES)?, organizations: Vec::new() };
    let mut organizations: Vec<&Organization> = settings.organizations.iter().collect();
    organizations.sort_by(|a, b| a.id.cmp(&b.id));
    let (mut claimed, mut addresses, mut identifiers): (Vec<(usize, &Domain)>, BTreeSet<&str>, BTreeSet<Uuid>) = (Vec::new(), BTreeSet::new(), BTreeSet::new());
    for (index, organization) in organizations.iter().enumerate() {
        OrganizationId::parse(organization.id.as_str())?;
        if index > 0 && organizations[index - 1].id == organization.id { return Err(RenderError::Conflict("organization")) }
        for hosted in &organization.domains {
            let domain = &hosted.domain;
            // Nothing is hosted where the internal addresses are: such a domain would open them to senders.
            if Domain::parse(domain.as_str()).is_err() || internal(domain.as_str()) { return Err(RenderError::Invalid("domain")) }
            // A domain belongs to one organization, and no other organization has a domain above or below it.
            if claimed.iter().any(|(owner, other)| *other == domain || (*owner != index && other.overlaps(domain))) { return Err(RenderError::Conflict("domain")) }
            claimed.push((index, domain));
            if hosted.state != DomainState::Unverified { plan.domains.push(domain.as_str()) }
            if matches!(hosted.state, DomainState::Disabled | DomainState::Closed) { plan.held.push(domain.as_str()) }
            if let (DomainState::Active, Some(key)) = (hosted.state, &hosted.dkim) {
                if KeyReference::parse(&key.0).is_err() { return Err(RenderError::Invalid("key reference")) }
                plan.signing.push((domain.as_str(), key.0.as_str()));
            }
        }
        for mailbox in &organization.mailboxes {
            let address = &mailbox.address;
            if Address::parse(address.as_str()).is_err() { return Err(RenderError::Invalid("address")) }
            // A mailbox is in a domain of its own organization, whatever another organization hosts.
            let Some(hosted) = organization.domains.iter().find(|hosted| hosted.domain == address.domain()) else { return Err(RenderError::Conflict("mailbox domain")) };
            if !addresses.insert(address.as_str()) { return Err(RenderError::Conflict("address")) }
            if !identifiers.insert(mailbox.id.0) { return Err(RenderError::Conflict("mailbox")) }
            if let Some(hash) = &mailbox.credential { CredentialHash::parse(&hash.0)?; }
            let blocked = entries(&mailbox.blocked, PERSONAL_ENTRIES)?;
            if hosted.state == DomainState::Unverified { continue }
            let open = mailbox.enabled && hosted.state == DomainState::Active;
            plan.slots.push(Slot { address: address.as_str(), organization: organization.id.as_str(), id: mailbox.id.0, held: !open,
                credential: mailbox.credential.as_ref().filter(|_| open).map(|hash| hash.0.as_str()), blocked, closed: hosted.state == DomainState::Closed });
        }
        plan.organizations.push((organization.id.as_str(), entries(&organization.blocked, SHARED_ENTRIES)?));
    }
    plan.domains.sort_unstable();
    plan.held.sort_unstable();
    plan.signing.sort_unstable();
    plan.slots.sort_by(|a, b| a.address.cmp(b.address));
    Ok(plan)
}

/// The complete configuration of the three programs for these values, or nothing.
pub fn render(settings: &Settings) -> Result<Revision, RenderError> {
    let plan = plan(settings)?;
    let mut tree = Tree(BTreeMap::new());
    postfix::render(&plan, &mut tree)?;
    dovecot::render(&plan, &mut tree)?;
    rspamd::render(&plan, &mut tree)?;
    Ok(Revision { files: tree.0 })
}

#[cfg(test)]
mod tests;
