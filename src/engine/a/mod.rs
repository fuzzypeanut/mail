//! Engine A (PRD 0093): pinned Postfix, Dovecot CE and Rspamd containers that only Mail configures.
//!
//! `EngineA` is the adapter: `engine::Engine` for a deployment the operator bound Mail to (`revision::Binding`). It keeps what
//! the engine is configured from (domains, mailboxes, one credential hash for each mailbox, blocked senders, DKIM key
//! names, the sensitivity), renders the whole configuration from it for every change (`render`), and puts the
//! revision in force through the agents (`revision`). Mail's database stays the authority: with a database attached the
//! adapter starts from what `hosting::held` reads there, which leaves out a change no engine answered for
//! (`Model::start`), and no error of that first rendering is answered as a refusal of anybody's change (`started`).
//!
//! - A message belongs to the mailbox that held its address when the transport took it, and to no other: the rendered
//!   transport renames the recipient to the mailbox's identifier at once and the store knows the mailbox by it
//!   (`render`, PRD 0093 piece 8c-21), so what waits for a mailbox that is removed is returned, whoever holds the
//!   address then. A delivery is noted here for the mailbox that held the address when the message was handed over.
//!
//! - A change is answered as active only when all three agents report that their programs run its revision. Otherwise
//!   it is pending, or it was refused and the revision before is still in force everywhere (`Refusal::Unavailable`).
//!   One refusal is the engine's definite answer to the change, and is answered as `Refusal::Invalid` so that Mail
//!   takes the change back: the revision was refused at the staging, by Mail's own reader of the allow-list or by a
//!   program's checker with every agent answering, before any program was asked to switch (`definite`).
//! - While a revision is pending, a further change is deferred (`Refusal::Deferred`) until the programs agree.
//! - Aliases and quotas are not in the first slice and answer unsupported. Submit needs the mailbox's own credential,
//!   which only Mail's account model holds: without a `Keys` source it is unsupported too, and a diagnosis is unavailable.
//! - Revoking a credential or disabling a mailbox ends the user's open sessions through the store's agent, and the
//!   answer is what the store reported afterwards, never what Mail assumes (E-16).
//!
//! - Every program runs under a lease that Mail renews (`lease`, E-29). A withdrawal of access (a revoked credential, a
//!   disabled or removed mailbox, a disabled domain) is owed from the moment it is asked for until the engine confirms
//!   it: meanwhile nothing is renewed, nothing that does not carry it is put in force, every other change is deferred
//!   and a change that is being staged gives way to it. So access ends within the lease whatever the agents do.
//!
//! - What the adapter keeps is read from Mail's tables (`hosting::held`, migration 0016): the sensitivity, the
//!   server's and each organization's blocked senders and the DKIM key names with the rest. A change of the server's
//!   own values is asked for under the server's proof, which names the operation of the server's intent (migration
//!   0017), and is taken once (`Ledger`). Without a database attached (some live cases) the adapter keeps only what it
//!   was asked for.
//!
//! - A withdrawal is owed before its operation gets the adapter's turn: Mail says so at the moment its own record is
//!   durable (`Engine::withdrawal_owed`), and what Mail's tables hold as not confirmed when the adapter starts is owed
//!   before any revision is renewed (`unconfirmed`). A revision that an agent answers it does not hold (a replaced or
//!   damaged volume) is renewed nowhere and put in force again through the revision protocol, with nothing asked
//!   (`Lease::lose`, `ready`). PRD 0093, piece 8c-20.
//!
//! Provisional, each listed in the PRD under order step 8, "8c": one Mail service drives one engine; the limits are
//! constants; a message's delivery is recognised by a token header that the adapter adds to mail it hands over itself.
#![allow(dead_code)]

pub mod allowed;
pub mod gate;
pub mod lease;
pub mod mailer;
pub mod moving;
pub mod render;
pub mod restored;
pub mod revision;
pub mod wire;
#[cfg(test)]
mod live;
#[cfg(test)]
pub(crate) mod standin;

use std::{collections::{BTreeMap, VecDeque}, future::Future, pin::Pin, sync::{Arc, OnceLock}, time::Duration};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tokio::sync::Mutex;
use uuid::Uuid;
use crate::{blocking, hosting, secret::Credential};
use super::*;
use self::{render::{CredentialHash, DomainState, LimitValues, Limits, OrganizationId, Program, RenderError, ports}, revision::{Applied, Binding, Staged}, wire::{Request, State}};

pub const NAME: &str = "engine-a";
/// The programs of the engine image lock (parity/engine-images.json).
pub const VERSION: &str = "postfix 3.11.8, dovecot 2.4.5, rspamd 4.3.4";
/// Where the operator's binding is delivered, beside the selection.
pub const BINDING: &str = "/run/fp/application/engine/engine-a";
/// Provisional: the limits have no setting yet. These are the values of the two-organization settings fixture.
pub const LIMITS: LimitValues = LimitValues { message_bytes: 26_214_400, connections_per_minute: 60, messages_per_minute: 120, recipients_per_minute: 600,
    sign_ins_per_minute: 12, recipients_per_message: 100, connections_per_mailbox: 10, sign_in_delay_seconds: 2 };
/// The longest one session with the transport may take. The adapter's lock is not held meanwhile.
const HAND_OVER: Duration = Duration::from_secs(60);
/// How long a revocation waits for the adapter's turn. A change that is being staged gives way to it at once, and no
/// other change starts while it waits, so what it can still wait for is a switch that is under way. The interface gives
/// it 5 seconds to end access (E-16): one that can not start in time is answered as unavailable, which the hosting
/// layer records as not confirmed; the revocation stays owed, so the engine takes no sign-in until it is confirmed.
const REVOCATION_TURN: Duration = Duration::from_secs(4);
/// How often Mail looks whether the engine runs what it should, when nothing asks (`EngineA::keeping`).
const CONVERGE_EVERY: Duration = Duration::from_secs(2);
const NOTHING: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const KEYWORDS: [(&str, Level); 3] = [("$fp_blocked_server", Level::Server), ("$fp_blocked_organization", Level::Organization), ("$fp_blocked_personal", Level::Personal)];
const SPAM_KEYWORD: &str = "$fp_spam";

/// Where the adapter gets the credential of a hosted mailbox when it must sign in as that mailbox (submit, diagnosis).
/// Mail's account model holds it sealed; nothing of Engine A stores it.
pub trait Keys: Send + Sync {
    fn secret<'a>(&'a self, organization: &'a str, mailbox: MailboxId) -> Pin<Box<dyn Future<Output = Option<Credential>> + Send + 'a>>;
}

#[derive(Clone)]
struct Hosted { verified: bool, disabled: bool, closed: bool, key: Option<KeyReference> }
#[derive(Clone)]
struct Held { address: Address, disabled: bool, credential: Option<(CredentialId, CredentialHash)>, revoking: Vec<CredentialId>, blocked: Vec<Entry> }
#[derive(Clone, Default)]
struct Organization { domains: BTreeMap<Domain, Hosted>, mailboxes: BTreeMap<MailboxId, Held>, blocked: Vec<Entry> }
/// Everything a revision is rendered from.
#[derive(Clone)]
struct Model { fence: u64, sensitivity: Sensitivity, blocked: Vec<Entry>, organizations: BTreeMap<String, Organization> }

impl Model {
    fn organization(&mut self, who: &Checked) -> &mut Organization { self.organizations.entry(who.organization().to_owned()).or_default() }
    fn domain(&mut self, who: &Checked, domain: &Domain) -> Result<&mut Hosted, Refusal> {
        self.organizations.get_mut(who.organization()).and_then(|own| own.domains.get_mut(domain)).ok_or(Refusal::NotFound)
    }
    fn mailbox(&mut self, who: &Checked, mailbox: MailboxId) -> Result<&mut Held, Refusal> {
        self.organizations.get_mut(who.organization()).and_then(|own| own.mailboxes.get_mut(&mailbox)).ok_or(Refusal::NotFound)
    }
    fn held(&self, who: &Checked, mailbox: MailboxId) -> Result<&Held, Refusal> {
        self.organizations.get(who.organization()).and_then(|own| own.mailboxes.get(&mailbox)).ok_or(Refusal::NotFound)
    }
    /// The organization and mailbox an address belongs to.
    fn addressed(&self, address: &str) -> Option<(&str, MailboxId)> {
        self.organizations.iter().find_map(|(name, own)| own.mailboxes.iter().find(|(_, held)| held.address.as_str() == address).map(|(id, _)| (name.as_str(), *id)))
    }
    /// Who holds each of these addresses now: the address, its organization and its mailbox. Taken before a message is
    /// handed over, so that its deliveries are noted for whoever held the address then (`EngineA::recorded`).
    fn owners(&self, recipients: impl Iterator<Item = impl AsRef<str>>) -> Vec<(String, String, MailboxId)> {
        recipients.filter_map(|recipient| self.addressed(recipient.as_ref()).map(|(organization, mailbox)| (recipient.as_ref().to_owned(), organization.to_owned(), mailbox))).collect()
    }
    /// Everything Mail's tables hold that a revision is rendered from: the server's sensitivity and blocked senders,
    /// and each organization's domains with their DKIM key names, mailboxes, credential hashes and blocked senders.
    /// What the adapter starts from, so that a restart of Mail renders the revision that was in force.
    /// `asked`: with the unsettled changes the engine was asked for (`hosting::held`).
    /// Only the domains that `installation` has a place in.
    async fn read(db: &PgPool, installation: &str, ledger: &mut Ledger<Vec<String>>, asked: bool) -> Result<Model, Refusal> {
        let all = hosting::held(db, asked, installation).await.map_err(|_| Refusal::Unavailable)?;
        let entries = |list: Vec<String>| list.iter().map(|entry| Entry::parse(entry)).collect::<Result<Vec<_>, _>>().map_err(|_| Refusal::Unavailable);
        let mut model = Model { fence: all.fence, sensitivity: all.sensitivity, blocked: entries(all.blocked)?, organizations: BTreeMap::new() };
        // The server's values that are read here include its changes that Mail committed and has no answer for.
        for intended in all.resumed { ledger.seed_server(intended, Vec::new()); }
        for held in all.organizations {
            // The intents Mail committed and has no answer for are part of what is read here.
            for resumed in held.resumed { ledger.seed(&held.organization, resumed.intended, resumed.users); }
            let own = model.organizations.entry(held.organization).or_default();
            own.blocked = entries(held.blocked)?;
            for domain in held.domains {
                let key = domain.key.as_deref().map(KeyReference::parse).transpose().map_err(|_| Refusal::Unavailable)?;
                own.domains.insert(Domain::parse(&domain.name)?, Hosted { verified: domain.verified, disabled: domain.disabled, closed: domain.closed, key });
            }
            for mailbox in held.mailboxes {
                let credential = match mailbox.credential {
                    Some((id, hash)) => Some((CredentialId(id), CredentialHash::parse(&format!("{{{}}}{hash}", CredentialHash::SCHEME)).map_err(|_| Refusal::Unavailable)?)),
                    None => None,
                };
                own.mailboxes.insert(MailboxId(mailbox.id), Held { address: Address::parse(&mailbox.address)?, disabled: mailbox.disabled, credential,
                    revoking: mailbox.revoking.into_iter().map(CredentialId).collect(), blocked: entries(mailbox.blocked)? });
            }
        }
        Ok(model)
    }
    /// What the adapter starts from. Mail's tables with every unsettled change the engine was asked for, which is what
    /// an engine that applied one runs, so a start makes no revision and applies nothing twice. If that does not
    /// render, one of those changes is the reason (the engine was asked, refused, and Mail died before it recorded
    /// the refusal), and nobody can say here whose: the adapter starts from the tables without any of them, a state
    /// the engine acknowledged, and the reconciler asks for each by itself, so the refusal is that change's own.
    async fn start(db: &PgPool, installation: &str, ledger: &mut Ledger<Vec<String>>, deployment: &render::Deployment, limits: Limits, taken: impl Fn(Model) -> Model) -> Result<Model, Refusal> {
        let whole = Model::read(db, installation, &mut Ledger::default(), true).await.map(&taken);
        let renders = whole.is_ok_and(|model| model.settings(deployment, limits).and_then(|settings| render::render(&settings)).is_ok());
        Model::read(db, installation, ledger, renders).await.map(taken)
    }
    fn settings(&self, deployment: &render::Deployment, limits: Limits) -> Result<render::Settings, RenderError> {
        let organizations = self.organizations.iter().map(|(name, own)| Ok(render::Organization {
            id: OrganizationId::parse(name)?,
            domains: own.domains.iter().map(|(domain, hosted)| render::HostedDomain { domain: domain.clone(), dkim: hosted.key.clone(),
                state: if !hosted.verified { DomainState::Unverified } else if hosted.closed { DomainState::Closed } else if hosted.disabled { DomainState::Disabled } else { DomainState::Active } }).collect(),
            mailboxes: own.mailboxes.iter().map(|(id, held)| render::HostedMailbox { id: *id, address: held.address.clone(), enabled: !held.disabled,
                credential: held.credential.as_ref().map(|(_, hash)| hash.clone()), blocked: held.blocked.clone() }).collect(),
            blocked: own.blocked.clone(),
        })).collect::<Result<Vec<_>, RenderError>>()?;
        Ok(render::Settings { deployment: deployment.clone(), limits, sensitivity: self.sensitivity, blocked: self.blocked.clone(), organizations })
    }
    /// The model after one change and the revision it renders to, or a refusal and nothing: this model is not changed.
    fn after(&self, act: impl FnOnce(&mut Model) -> Result<(), Refusal>, deployment: &render::Deployment, limits: Limits) -> Result<(Model, render::Revision), Refusal> {
        let mut model = self.clone();
        act(&mut model)?;
        let rendered = render::render(&model.settings(deployment, limits).map_err(refused)?).map_err(refused)?;
        Ok((model, rendered))
    }
}

struct Delivered { organization: String, mailbox: MailboxId, address: String, token: Uuid, revision: u64 }

struct Inner {
    /// The model was read (from Mail's tables, if a database is attached) and the engine runs what it renders to.
    ready: bool,
    model: Model,
    /// The last revision number given out.
    number: u64,
    /// The last revision all three programs were seen to run.
    active: Option<(u64, String)>,
    /// A revision staged everywhere and not yet in force everywhere.
    pending: Option<(u64, String)>,
    /// The revisions put in force by this adapter that the agents still hold, oldest first.
    kept: VecDeque<(u64, String)>,
    /// What each part last reported, for a part that does not answer.
    seen: [(u64, String); 3],
    deliveries: BTreeMap<DeliveryId, Delivered>,
    /// The hosting layer's operations that the model includes, each with the users whose sessions it ends.
    ledger: Ledger<Vec<String>>,
    /// The withdrawals of access that the model includes and the engine has not confirmed (`Lease::withhold`), each
    /// with the users whose sessions it ends. The model keeps a withdrawal from the moment it is asked for, whether
    /// the engine could be told or not: no revision rendered afterwards gives that access back.
    owed: BTreeMap<String, Vec<String>>,
    /// Revisions that were being staged when a withdrawal took their turn. They are in force nowhere and are removed
    /// with the next revision that is.
    abandoned: Vec<(u64, String)>,
}

pub struct EngineA { binding: Binding, limits: Limits, keys: Option<Arc<dyn Keys>>, keep: usize, source: OnceLock<PgPool>, inner: Mutex<Inner>,
    /// The name of the installation this adapter configures (`hosting_place`).
    installation: String,
    /// The name `receive` gives the transport for the server the mail comes from. Mail's own name unless a test says otherwise.
    introduces: Option<String>,
    /// For the live cases only: another place to hand mail to than the transport, to see what a stalled session does.
    transport: Option<(String, u16)>,
    /// For the live cases only: a change waits this long before it is staged, to see what a withdrawal does meanwhile.
    /// Zero otherwise.
    stalls: std::sync::Mutex<Duration>,
    /// Which accounts Mail presents to the engine for a sign-in now (`gate`): Mail is one address to the store.
    gate: gate::Gate,
    #[cfg(test)]
    spoils: std::sync::Mutex<Option<(String, String, String)>>,
    /// For tests that share one database with others: the organizations this adapter is configured from, and none
    /// of the server's own values.
    #[cfg(test)]
    only: Option<Vec<String>>,
    /// For tests: the number of `hosting_fence` rises, as with a move, right after the next change was found to be new.
    #[cfg(test)]
    raises: std::sync::atomic::AtomicBool }

/// The identifier of one delivery of a message the adapter handed over: from the message's token and the recipient.
pub fn delivery(token: &Uuid, recipient: &str) -> DeliveryId {
    let digest = Sha256::new().chain_update(b"org.fuzzypeanut.mail.engine-a.delivery\0").chain_update(token.as_bytes()).chain_update(recipient.as_bytes()).finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x80;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    DeliveryId(Uuid::from_bytes(bytes))
}

/// For tests without an engine: the revision that Mail's tables render to for these organizations, as the adapter
/// renders it at its start.
#[cfg(test)]
pub(crate) async fn rendered_from(db: &PgPool, deployment: &render::Deployment, limits: Limits, organizations: &[&str]) -> Result<render::Revision, Refusal> {
    let mut model = Model::start(db, PRIMARY, &mut Ledger::default(), deployment, limits, |model| model).await?;
    model.organizations.retain(|name, _| organizations.contains(&name.as_str()));
    render::render(&model.settings(deployment, limits).map_err(refused)?).map_err(refused)
}

/// Whether a revision that was refused for good at the staging (`Staged::Refused`) is answered to the hosting layer
/// as a refusal of the change, `Refusal::Invalid`, and not as "unavailable". Only when the model before the change is
/// the revision in force everywhere (`alone`), so that the refused revision differs from a running one by this
/// change only, and only for a change that takes no access away. Everything else that keeps a revision from being
/// put in force stays "unavailable" or "deferred": an agent that was not reached, an answer that did not come, a
/// program that did not load the revision and went back, a rollout that stopped part-way.
fn definite(alone: bool, withdrawing: bool) -> bool { alone && !withdrawing }

/// The revision of a model that no call changed: what Mail's tables hold when the adapter starts, or the model kept
/// with a pending revision. If it does not render, that is nobody's change: the call that happens to come first, of
/// whatever organization, is not answered with a refusal of its own change (which Mail would take back), only that
/// the engine can not be used. What the adapter starts from holds no change that an engine did not render before
/// (`Model::start`).
fn started(model: &Model, deployment: &render::Deployment, limits: Limits) -> Result<render::Revision, Refusal> {
    let rendered = model.settings(deployment, limits).and_then(|settings| render::render(&settings));
    if rendered.is_err() { eprintln!("engine a: what Mail's tables hold for mail hosting does not render; no change is refused for it") }
    rendered.map_err(|_| Refusal::Unavailable)
}

/// For tests without an engine: what the adapter answers the first call after its start when Mail's tables hold these
/// blocked senders of the server, or None when they render.
#[cfg(test)]
pub(crate) fn start_refusal(blocked: &[Entry], deployment: &render::Deployment, limits: Limits) -> Option<Refusal> {
    started(&Model { fence: 0, sensitivity: Sensitivity::Medium, blocked: blocked.to_vec(), organizations: BTreeMap::new() }, deployment, limits).err()
}

/// For the tests: a text in a rendered file, and what replaces it, that Mail's reader of the allow-list passes and the
/// pinned Dovecot's checker refuses ("Invalid boolean value").
#[cfg(test)]
const CHECKER_REFUSES: (&str, &str, &str) = ("dovecot/dovecot.conf", "auth_allow_cleartext = no\n", "auth_allow_cleartext = perhaps\n");

/// A generated script beyond the store's limit is the one refusal an administrator can act on: the list is valid and
/// too large once every spelling is written out. Its message names the limit and what to shorten, and no entry.
/// The name of a withdrawal of access while it is owed (`Lease::withhold`): the same for the operation that asks for
/// it, for Mail's word that it is committed (`Engine::withdrawal_owed`) and for what is read at the start (`unconfirmed`).
fn owing(organization: &str, access: Withdrawal<'_>) -> String {
    match access {
        Withdrawal::Credential(mailbox, credential) => format!("credential/{organization}/{}/{}", mailbox.0, credential.0),
        Withdrawal::Mailbox(mailbox) => format!("mailbox/{organization}/{}", mailbox.0),
        Withdrawal::Domain(domain) => format!("domain/{organization}/{}", domain.as_str()),
    }
}

fn refused(error: RenderError) -> Refusal {
    match error { RenderError::Conflict(_) => Refusal::Conflict, RenderError::TooLarge("script") => Refusal::TooLarge, RenderError::Invalid(_) | RenderError::TooLarge(_) => Refusal::Invalid }
}

impl EngineA {
    /// The adapter for the binding in one directory. Nothing is contacted until the first call.
    pub fn bound(directory: &std::path::Path) -> anyhow::Result<EngineA> {
        Ok(EngineA::new(Binding::load(directory)?, Limits::new(LIMITS).map_err(|_| anyhow::anyhow!("the limits of Engine A are not valid"))?, None, 2))
    }
    /// `keep`: how many of the revisions this adapter put in force stay in the agents' volumes (at least the current one).
    pub fn new(binding: Binding, limits: Limits, keys: Option<Arc<dyn Keys>>, keep: usize) -> EngineA {
        let seen = [(); 3].map(|_| (0, NOTHING.to_owned()));
        EngineA { binding, limits, keys, keep: keep.max(1), source: OnceLock::new(), inner: Mutex::new(Inner { ready: false,
            model: Model { fence: 0, sensitivity: Sensitivity::Medium, blocked: Vec::new(), organizations: BTreeMap::new() }, number: 0, active: None, pending: None,
            kept: VecDeque::new(), seen, deliveries: BTreeMap::new(), ledger: Ledger::default(), owed: BTreeMap::new(), abandoned: Vec::new() }), installation: PRIMARY.to_owned(), introduces: None, transport: None, stalls: std::sync::Mutex::new(Duration::ZERO), gate: gate::Gate::default(),
            #[cfg(test)]
            spoils: std::sync::Mutex::new(None),
            #[cfg(test)]
            only: None,
            #[cfg(test)]
            raises: std::sync::atomic::AtomicBool::new(false) }
    }
    /// The adapter of another installation than the one the operator selected, by its name in Mail's tables.
    #[cfg(test)]
    pub(crate) fn installed_as(mut self, installation: &str) -> EngineA { self.installation = installation.to_owned(); self }
    #[cfg(test)]
    pub(crate) fn confined(mut self, organizations: &[&str]) -> EngineA { self.only = Some(organizations.iter().map(|name| (*name).to_owned()).collect()); self }
    #[cfg(test)]
    pub(crate) fn stalling(&self, before_the_stage: Duration) { self.stall(before_the_stage) }
    /// For tests: see `raises`.
    #[cfg(test)]
    pub(crate) async fn raising(&self) {
        // The adapter has read Mail's tables under the present number, so the next change is new to it.
        let began = std::time::Instant::now();
        while let Err(refusal) = { let mut inner = self.inner.lock().await; self.ready(&mut inner, false).await } {
            assert!(began.elapsed() < Duration::from_secs(30), "the engine is not ready: {refusal:?}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        self.raises.store(true, std::sync::atomic::Ordering::SeqCst)
    }
    #[cfg(test)]
    pub(crate) fn raised(&self) -> bool { !self.raises.swap(false, std::sync::atomic::Ordering::SeqCst) }
    /// For tests: whether a call holds the adapter now.
    #[cfg(test)]
    pub(crate) fn held(&self) -> bool { self.inner.try_lock().is_err() }
    /// For tests: how often a revision was given up because an agent did not hold it.
    #[cfg(test)]
    pub(crate) fn losses(&self) -> u64 { self.binding.lease.losses() }
    #[cfg(test)]
    pub(crate) fn lost_at(&self) -> Option<std::time::Instant> { self.binding.lease.lost_at() }
    #[cfg(test)]
    pub(crate) fn withheld_at(&self) -> Option<std::time::Instant> { self.binding.lease.withheld_at() }
    /// For the live cases: every revision rendered from here on has this text in one of its files replaced, so that
    /// a program's own checker meets a revision it refuses. No value that Mail admits renders one.
    #[cfg(test)]
    fn spoil(&self, spoiling: Option<(&str, &str, &str)>) { *self.spoils.lock().expect("the spoiling") = spoiling.map(|(path, from, to)| (path.to_owned(), from.to_owned(), to.to_owned())) }
    #[cfg(test)]
    fn spoiled(&self, rendered: render::Revision) -> render::Revision {
        let Some((path, from, to)) = self.spoils.lock().expect("the spoiling").clone() else { return rendered };
        let text = String::from_utf8(rendered.files()[path.as_str()].clone()).expect("text");
        assert!(text.contains(&from), "the rendered {path} does not hold {from:?}");
        rendered.with(&path, text.replace(&from, &to).as_bytes())
    }
    /// For the live cases: a ledger that keeps `most` operations.
    #[cfg(test)]
    fn remembering(mut self, most: usize) -> EngineA { self.inner.get_mut().ledger = Ledger::keeping(most); self }
    /// For the live cases: `receive` is mail from another server, and the transport is told that server's name.
    #[cfg(test)]
    fn introduced_as(mut self, name: &str) -> EngineA { self.introduces = Some(name.to_owned()); self }
    #[cfg(test)]
    fn handing_over_at(mut self, host: &str, port: u16) -> EngineA { self.transport = Some((host.to_owned(), port)); self }
    #[cfg(test)]
    fn stall(&self, before_the_stage: Duration) { *self.stalls.lock().expect("the stall") = before_the_stage }

    /// What Mail renews and what it last learned about each program's lease. Not part of `Status`, whose form is the
    /// interface's (`contract.json`): a part without a lease is unhealthy there.
    pub fn leases(&self) -> lease::Leases { self.binding.lease.leases() }
    /// The renewal loops end, and nothing is renewed any more: every program stops when its lease is over.
    pub fn release_engine(&self) { self.binding.lease.stop() }

    /// Runs beside Mail while Engine A is selected (`engine::Selected::keep`): when no revision is renewed although
    /// nothing is owed (Mail just started, a rollout stopped half-way, the engine was out of reach), Mail looks again
    /// and puts in force what its tables say. The work is `ready`, as before any change; this only asks for it when
    /// nobody else does. It ends when the adapter is dropped or `release_engine` was called.
    pub async fn keeping(adapter: std::sync::Weak<EngineA>) {
        loop {
            {
                let Some(engine) = adapter.upgrade() else { return };
                if engine.binding.lease.pass(true).is_none() { return }
                if engine.binding.lease.granted().is_none() && engine.binding.lease.owed().is_empty() {
                    let mut inner = engine.inner.lock().await;
                    let _ = engine.ready(&mut inner, false).await;
                }
            }
            tokio::time::sleep(CONVERGE_EVERY).await;
        }
    }

    /// Whether the model includes every withdrawal that is owed: only then may a revision rendered from it be put in force.
    fn clears(&self, inner: &Inner) -> bool { self.binding.lease.owed().iter().all(|key| inner.owed.contains_key(key)) }
    /// Mail's database, the authority for what is hosted. Attached once, before the first call.
    pub fn attach(&self, db: &PgPool) { let _ = self.source.set(db.clone()); }

    async fn load(&self, ledger: &mut Ledger<Vec<String>>) -> Result<Model, Refusal> {
        let Some(db) = self.source.get() else { return Ok(Model { fence: 0, sensitivity: Sensitivity::Medium, blocked: Vec::new(), organizations: BTreeMap::new() }) };
        Model::start(db, &self.installation, ledger, &self.binding.deployment, self.limits, |model| self.confining(model)).await
    }
    /// For tests, which share one database: only the organizations this adapter was given (`confined`). Otherwise
    /// what was read.
    #[allow(unused_mut)]
    fn confining(&self, mut model: Model) -> Model {
        #[cfg(test)]
        if let Some(only) = &self.only {
            model.organizations.retain(|name, _| only.contains(name));
            (model.sensitivity, model.blocked) = (Sensitivity::Medium, Vec::new());
        }
        model
    }
    /// The withdrawals of access that Mail's tables hold as committed and not confirmed (`hosting::owed`), each with
    /// its name here and the users whose sessions it ends. Read before the model, so the model includes each of them.
    /// Without tables there are none.
    async fn unconfirmed(&self) -> Result<Vec<(String, Vec<String>)>, Refusal> {
        let Some(db) = self.source.get() else { return Ok(Vec::new()) };
        #[allow(unused_mut)]
        let mut owed = hosting::owed(db, &self.installation).await.map_err(|_| Refusal::Unavailable)?;
        #[cfg(test)]
        if let Some(only) = &self.only { owed.retain(|owed| only.contains(&owed.organization)) }
        Ok(owed.into_iter().map(|owed| (owing(&owed.organization, owed.access.of()), owed.users)).collect())
    }


    /// Before anything is asked of the engine: the model is read, a pending revision is finished or the call deferred,
    /// and the engine runs what the model renders to.
    /// `withdrawing`: the call is a withdrawal of access. Every other call is deferred while one is owed; a withdrawal
    /// does not finish a pending revision first, because its own revision takes that one's place.
    async fn ready(&self, inner: &mut Inner, withdrawing: bool) -> Result<(), Refusal> {
        if !withdrawing && !self.binding.lease.owed().is_empty() { return Err(Refusal::Deferred) }
        // A domain was closed, moved or opened since the model was read, by this process or by another: what is
        // rendered from it now could open what is closed. The agents refuse it too, by the number it would carry.
        if let (true, Some(db)) = (inner.ready, self.source.get()) {
            if hosting::fence_number(db).await.map_err(|_| Refusal::Unavailable)? != inner.model.fence { self.reread(inner) }
        }
        // The revision in force is renewed no more and nothing took its place: an agent answered that it does not
        // hold it (`Lease::lose`). It is taken up like a revision that was left pending: staged again where it is
        // not whole and switched where it is not in force, under its own number, and renewed again only when all
        // three run it. Nothing is renewed meanwhile, so no program runs on beside one that can not.
        if inner.ready && !withdrawing && inner.pending.is_none() && self.binding.lease.granted().is_none() {
            if let Some((number, hash)) = inner.active.clone() {
                eprintln!("engine a: revision {number} is renewed no more and nothing took its place; it is put in force again");
                inner.pending = Some((number, hash));
            }
        }
        if let Some((number, hash)) = inner.pending.clone().filter(|_| !withdrawing) {
            if self.binding.switch(number, &hash, false).await != Applied::Active {
                // An agent that was stopped in between may not hold the revision any more: Mail pushes it again. The
                // model that renders to it is the one kept with it.
                let rendered = started(&inner.model, &self.binding.deployment, self.limits)?;
                if rendered.hash() != hash || self.binding.resume(number, &rendered).await != Applied::Active { return Err(Refusal::Deferred) }
            }
            self.settled(inner, number, hash).await;
        }
        if inner.ready { return Ok(()) }
        // Before anything is renewed: what Mail's tables hold as a withdrawal of access that is not confirmed is owed.
        // Mail may have stopped between its record and the engine's answer, and the engine may still run a revision
        // with that access, or hold a session of it. Only the withdrawal's own operation, asked again, ends that.
        let owed = self.unconfirmed().await?;
        for (key, _) in &owed { self.binding.lease.withhold(key) }
        if !withdrawing && !owed.is_empty() { return Err(Refusal::Deferred) }
        let reports = self.binding.reports().await;
        let Some(states) = reports.iter().map(|state| state.as_ref()).collect::<Option<Vec<&State>>>() else { return Err(Refusal::Unavailable) };
        // Numbers go on from the highest any agent holds, so a revision number is never used twice in a volume.
        inner.number = states.iter().flat_map(|state| state.loaded.iter().chain(&state.current).chain(&state.staged)).map(|named| named.revision).max().unwrap_or(0).max(inner.number);
        let model = self.load(&mut inner.ledger).await?;
        self.noticed(inner);
        // Every agent has the number of this reading before anything of it is put in force or renewed.
        if !self.binding.fenced(model.fence).await { return Err(Refusal::Unavailable) }
        let rendered = started(&model, &self.binding.deployment, self.limits)?;
        let hash = rendered.hash();
        let running = states[0].loaded.clone().filter(|loaded| loaded.hash == hash && states.iter().all(|state| revision::runs(state, loaded.revision, &hash)));
        match running {
            // The engine runs what the tables say: Mail renews it from here on.
            Some(loaded) => { self.binding.grant(loaded.revision, &hash); inner.active = Some((loaded.revision, hash)) }
            // A withdrawal of access puts its own revision in force, which is rendered from this model too.
            None if withdrawing => {}
            None => {
                inner.number += 1;
                match self.binding.apply(inner.number, &rendered).await {
                    Applied::Active => self.settled(inner, inner.number, hash).await,
                    // Staged everywhere and not switched (a withdrawal is owed) or switched in part: the call that
                    // comes next takes it up, or puts a revision in its place.
                    Applied::Pending | Applied::Withheld => { inner.pending = Some((inner.number, hash)); self.loaded(inner, model, owed); return Err(Refusal::Deferred) }
                    Applied::Refused => return Err(Refusal::Unavailable),
                }
            }
        }
        self.loaded(inner, model, owed);
        Ok(())
    }

    /// The model is read again before anything else is done with the engine. A revision that was pending is given up:
    /// what is rendered from the new reading takes its place, under a number of its own.
    fn reread(&self, inner: &mut Inner) {
        if let Some(pending) = inner.pending.take() { inner.abandoned.push(pending) }
        inner.ready = false;
    }

    /// The model that was read is the adapter's from here on. It includes every withdrawal that was owed when it was
    /// read (`unconfirmed`), so a revision rendered from it carries each of them.
    fn loaded(&self, inner: &mut Inner, model: Model, owed: Vec<(String, Vec<String>)>) {
        inner.model = model;
        for (key, users) in owed { inner.owed.entry(key).or_insert(users); }
        inner.ready = true;
    }

    /// A revision is in force everywhere: it is the active one, and the agents drop what is older than `keep` revisions.
    async fn settled(&self, inner: &mut Inner, number: u64, hash: String) {
        inner.pending = None;
        inner.active = Some((number, hash.clone()));
        // A revision that was put in force again (`ready`) is kept once.
        if inner.kept.back() != Some(&(number, hash.clone())) { inner.kept.push_back((number, hash)); }
        while inner.kept.len() > self.keep {
            if let Some((old, hash)) = inner.kept.pop_front() { self.binding.discard(old, &hash).await; }
        }
        for (old, hash) in std::mem::take(&mut inner.abandoned) { self.binding.discard(old, &hash).await; }
    }

    /// One change: the model with the change is rendered and put in force, or nothing changes.
    /// A change of the server's own values: the sensitivity and the server's blocked senders. Asked by the hosting
    /// layer, the server's proof names the operation, and one that the model already includes (`Ledger`) changes
    /// nothing, like an organization's (`change`). A proof that names none is a change each time.
    /// The ledger's rule holds for it as for an organization's: an operation the ledger forgot is taken again only on
    /// the word of Mail's tables (`hosting::replayable_server`; when they can not be read the engine is unavailable),
    /// and a new one is refused as deferred, before the model changes, when the ledger has no room. It gives or takes
    /// no access, so it is never recorded beyond the bound.
    async fn server(&self, who: &ServerChecked, act: impl FnOnce(&mut Model) -> Result<(), Refusal>) -> Result<Change, Refusal> {
        let mut inner = self.inner.lock().await;
        self.ready(&mut inner, false).await?;
        let mut known = inner.ledger.seen_server(who)?.is_some();
        if let (false, Some(db), Some(_)) = (known, self.source.get(), who.intended()) {
            known = hosting::replayable_server(db, who).await.map_err(|_| Refusal::Unavailable)?;
            if known { inner.ledger.record_server(who, Vec::new()) }
        }
        if known { return self.changed(&mut inner, |_| Ok(()), false).await }
        if !inner.ledger.room_server(who) { self.resolve(&mut inner).await }
        if !inner.ledger.room_server(who) { return Err(Refusal::Deferred) }
        let change = self.changed(&mut inner, act, false).await?;
        inner.ledger.record_server(who, Vec::new());
        Ok(change)
    }
    /// An operation of the hosting layer that the model already includes (`Ledger`) changes nothing: the model is rendered
    /// as it is, and the answer is the revision that puts in force.
    async fn change(&self, who: &Checked, act: impl FnOnce(&mut Model) -> Result<(), Refusal>) -> Result<Change, Refusal> {
        let mut inner = self.inner.lock().await;
        self.ready(&mut inner, false).await?;
        if self.known(&mut inner, who).await?.is_some() { return self.changed(&mut inner, |_| Ok(()), false).await }
        if !self.room(&mut inner, who).await { return Err(Refusal::Deferred) }
        let change = self.changed(&mut inner, act, false).await?;
        self.remembered(&mut inner, who, Vec::new()).await;
        Ok(change)
    }
    /// What the ledger keeps for the proof's operation, if the model includes it. An operation the ledger does not hold
    /// may still be one this engine applied: the ledger forgets resolved operations, and a start seeds only unsettled
    /// intents. Mail asks for such an operation again when its revision went back to pending. So Mail's tables are
    /// asked (`hosting::replayable`): if they hold it as acknowledged with exactly this identifier, organization and
    /// content, it is recorded again and answered as a repetition. The model includes it, because the model is those
    /// tables with what was applied since. Nothing the caller says decides this. It is not recorded again: Mail's
    /// tables answer for it each time it is asked, so it takes no room. (A change that takes access away is
    /// recorded when it is confirmed, as always.) When the tables can not be read the engine is unavailable;
    /// without tables nothing is taken again.
    async fn known(&self, inner: &mut Inner, who: &Checked) -> Result<Option<Vec<String>>, Refusal> {
        if let Some(kept) = inner.ledger.seen(who)?.cloned() { return Ok(Some(kept)) }
        let (Some(db), Some(_)) = (self.source.get(), who.intended()) else { return Ok(None) };
        let known = hosting::replayable(db, who).await.map_err(|_| Refusal::Unavailable);
        #[cfg(test)]
        self.raise(db).await;
        known
    }
    #[cfg(test)]
    async fn raise(&self, db: &PgPool) {
        if self.raises.swap(false, std::sync::atomic::Ordering::SeqCst) { sqlx::query("UPDATE hosting_fence SET fence=fence+1").execute(db).await.expect("the number is raised"); }
    }
    /// What Mail's tables hold as settled for good is resolved in the ledger (`hosting::resolved`), which makes room
    /// and brings a ledger that is over its bound back under it. One query over the unresolved identifiers.
    async fn relieve(&self, inner: &mut Inner) {
        let Some(db) = self.source.get() else { return };
        if let Ok(resolved) = hosting::resolved(db, &inner.ledger.unresolved()).await { inner.ledger.resolve(resolved) }
    }
    /// The operation is applied and recorded. Over its bound, the ledger is relieved at once and not when the next
    /// change needs room: so a change that takes access away, which is recorded without room, is forgotten as soon
    /// as Mail has settled it and another is recorded, and the ledger does not grow with settled ones.
    async fn remembered(&self, inner: &mut Inner, who: &Checked, kept: Vec<String>) {
        inner.ledger.record(who, kept);
        if inner.ledger.over() > 0 { self.relieve(inner).await }
        self.noticed(inner);
    }
    /// What changed about the ledger's room, one line each, where Mail writes its operational failures. Numbers only.
    fn noticed(&self, inner: &mut Inner) { for notice in inner.ledger.notices() { eprintln!("engine a: {notice}") } }
    /// Whether the ledger can take the proof's operation without forgetting one that is not resolved. When it can
    /// not, Mail's tables are asked which of the unresolved ones are settled for good (`hosting::resolved`); those
    /// make room, the oldest first. Without the tables, or when they can not be read, nothing is resolved.
    /// A change that adds or gives something is refused as deferred without room, before the model changes. A
    /// withdrawal of access is never refused or held back for room: it is recorded beyond the bound. (Held back, it
    /// would stay owed, every other call would be deferred, and nothing could be resolved to make the room.)
    async fn room(&self, inner: &mut Inner, who: &Checked) -> bool {
        if !inner.ledger.room(who) { self.relieve(inner).await }
        let room = inner.ledger.admit(who).is_ok();
        self.noticed(inner);
        room
    }
    /// Asks Mail's tables which of the ledger's unresolved operations are settled for good, the organizations' and
    /// the server's alike, and marks those.
    async fn resolve(&self, inner: &mut Inner) {
        if let Some(db) = self.source.get() {
            if let Ok(resolved) = hosting::resolved(db, &inner.ledger.unresolved()).await { inner.ledger.resolve(resolved) }
        }
    }
    /// `withdrawing`: the change is a withdrawal of access, which the model already includes (`Inner::owed`). Any other
    /// change is deferred while a withdrawal is owed, and gives way to one that is asked for while it is being staged:
    /// nothing was switched then, and the call can be made again.
    /// The caller has the adapter's turn and called `ready` before it asked anything of the model or the ledger. It is not
    /// called here again: Mail's tables hold the change by now, committed, and a second reading of them (`fence_number`
    /// rose in between) would bring it into the model after the caller found it was not there. The change would then
    /// be refused as a conflict with itself. Agents that have the new number refuse what is rendered under the old one,
    /// and Mail asks again; the next `ready` reads the tables either way.
    async fn changed(&self, inner: &mut Inner, act: impl FnOnce(&mut Model) -> Result<(), Refusal>, withdrawing: bool) -> Result<Change, Refusal> {
        // Refused here, nothing was numbered, staged or switched: the revision before stays the one in force.
        let (model, rendered) = inner.model.after(act, &self.binding.deployment, self.limits)?;
        #[cfg(test)]
        let rendered = self.spoiled(rendered);
        let hash = rendered.hash();
        // What Mail rendered for this change: the hosting layer confirms the change by this hash, not by a number.
        let acknowledged = content(&hash);
        // A change that renders to the same bytes (a domain that is not verified yet is not hosted) is in force already.
        let already = inner.active.as_ref().filter(|(_, active)| inner.pending.is_none() && *active == hash).map(|(number, _)| *number);
        if let (Some(number), false) = (already, withdrawing) { inner.model = model; return Ok(Change { revision: number, state: RevisionState::Active, hash: acknowledged }) }
        // Another withdrawal is owed that this model does not include yet: it is waiting for its turn, and its revision
        // carries this one too.
        if withdrawing && !self.clears(inner) { return Err(Refusal::Deferred) }
        // A withdrawal that is asked again, because the store did not confirm it the first time. Nothing is renewed
        // while it is owed, so by now the programs may be stopped, and a store that does not run confirms nothing:
        // the same revision, which carries every withdrawal owed, is switched to again where it does not run under a
        // lease, and staged again where a volume lost it. Without that no later question could be answered either.
        if let Some(number) = already {
            inner.model = model;
            if !self.binding.reports().await.iter().all(|state| state.as_ref().is_some_and(|state| state.leased && revision::runs(state, number, &hash)))
                && self.binding.switch_as(number, &hash, false, true).await != Applied::Active && self.binding.resume_as(number, &rendered, true).await != Applied::Active {
                return Err(Refusal::Unavailable)
            }
            return Ok(Change { revision: number, state: RevisionState::Active, hash: acknowledged })
        }
        inner.number += 1;
        let number = inner.number;
        // A revision that takes the place of one that is in force on some programs was not "untouched" anywhere.
        let untouched = inner.pending.is_none();
        // The model before this change is the revision in force everywhere: what a checker refuses of the revision
        // rendered now is then this change, and nothing else.
        let alone = untouched && inner.active.is_some();
        let staged = if withdrawing { self.binding.staging(number, &rendered).await } else {
            let least = *self.stalls.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            let staging = async { tokio::time::sleep(least).await; self.binding.staging(number, &rendered).await };
            tokio::select! {
                biased;
                _ = self.binding.lease.owing() => { inner.abandoned.push((number, hash)); return Err(Refusal::Deferred) }
                staged = staging => staged,
            }
        };
        match staged {
            Staged::Everywhere => {}
            // The engine's definite answer to this change, with nothing changed anywhere: no program was asked to
            // switch, and the revision is discarded. It is refused as invalid, so that Mail takes the change back
            // instead of asking for it for ever (`definite`). A withdrawal of access is never answered so: it stays
            // owed, and Mail asks again.
            Staged::Refused if definite(alone, withdrawing) => return Err(Refusal::Invalid),
            Staged::Refused | Staged::Not => return Err(Refusal::Unavailable),
        }
        match self.binding.switch_as(number, &hash, untouched, withdrawing).await {
            Applied::Active => { inner.model = model; self.settled(inner, number, hash).await; Ok(Change { revision: number, state: RevisionState::Active, hash: acknowledged }) }
            Applied::Pending => { inner.model = model; inner.pending = Some((number, hash)); Ok(Change { revision: number, state: RevisionState::Pending, hash: acknowledged }) }
            Applied::Refused => Err(Refusal::Unavailable),
            Applied::Withheld => { inner.abandoned.push((number, hash)); Err(Refusal::Deferred) }
        }
    }

    /// Ends the open sessions of these users at the store. The number the store still reports, or None if it did not answer.
    async fn end_sessions(&self, users: &[String]) -> Option<u32> {
        let mut left = 0;
        for user in users {
            let answer = self.binding.ask(Program::Dovecot, &Request::EndSessions { user: user.clone() }, Duration::from_secs(20)).await?;
            if answer.refused.is_some() { return None }
            left += answer.sessions?;
        }
        Some(left)
    }

    /// A change that takes access away: once its revision is in force, the open sessions of the users are ended, and
    /// the change counts as active only if the store then reports none. `key` names the withdrawal: it is owed from
    /// here until it is active, or until it is refused for a reason that is not the engine's.
    async fn withdrawn(&self, key: String, who: &Checked, act: impl FnOnce(&mut Model) -> Result<Vec<String>, Refusal>) -> Result<Change, Refusal> {
        self.binding.lease.withhold(&key);
        let done = async {
            let mut inner = self.inner.lock().await;
            self.ready(&mut inner, true).await?;
            let users = match (self.known(&mut inner, who).await?, inner.owed.get(&key).cloned()) {
                // Asked again, for an operation the model includes: the sessions of the same users are ended again.
                (Some(ended), _) | (None, Some(ended)) => ended,
                (None, None) => {
                    let mut model = inner.model.clone();
                    let users = act(&mut model)?;
                    inner.model = model;
                    users
                }
            };
            inner.owed.insert(key.clone(), users.clone());
            let mut change = self.changed(&mut inner, |_| Ok(()), true).await?;
            if change.state == RevisionState::Active && self.end_sessions(&users).await == Some(0) {
                self.remembered(&mut inner, who, users).await;
                inner.owed.remove(&key);
            } else { change.state = RevisionState::Pending }
            Ok(change)
        }.await;
        self.settle(&key, match &done { Ok(change) => change.state == RevisionState::Active, Err(refusal) => !matches!(refusal, Refusal::Unavailable | Refusal::Deferred) });
        done
    }
    async fn revoke(&self, key: &str, who: &Checked, mailbox: MailboxId, credential: CredentialId) -> Result<Revocation, Refusal> {
        // A revocation does not queue without a bound behind a switch that is under way.
        let mut inner = tokio::time::timeout(REVOCATION_TURN, self.inner.lock()).await.map_err(|_| Refusal::Unavailable)?;
        self.ready(&mut inner, true).await?;
        // The same revocation asked again: the sessions are ended and the store is asked again, as the first time.
        let again = inner.ledger.seen(who)?.is_some();
        #[cfg(test)]
        if let Some(db) = self.source.get() { self.raise(db).await }
        let user = match inner.owed.get(key).and_then(|users| users.first().cloned()) {
            Some(user) => user,
            None => {
                let held = inner.model.held(who, mailbox)?;
                let user = held.address.as_str().to_owned();
                if held.credential.as_ref().is_some_and(|(id, _)| *id == credential) {
                    // The credential leaves the model now, and the store's sign-in file with the revision put in force below.
                    let held = inner.model.mailbox(who, mailbox)?;
                    held.credential = None;
                    held.revoking.push(credential);
                } else if !held.revoking.contains(&credential) && !again { return Err(Refusal::NotFound) }
                inner.owed.insert(key.to_owned(), vec![user.clone()]);
                user
            }
        };
        self.changed(&mut inner, |_| Ok(()), true).await?;
        // Open sessions are ended, and then the store says what is left and whether it would take a sign-in.
        self.end_sessions(std::slice::from_ref(&user)).await.ok_or(Refusal::Unavailable)?;
        let answer = self.binding.ask(Program::Dovecot, &Request::Sessions { user }, Duration::from_secs(20)).await.filter(|answer| answer.refused.is_none()).ok_or(Refusal::Unavailable)?;
        let (sessions, sign_in) = (answer.sessions.ok_or(Refusal::Unavailable)?, answer.sign_in.ok_or(Refusal::Unavailable)?);
        // The answer confirms the revocation only if it comes from a store that runs the revision without the
        // credential: the active one, loaded, linked and intact. From any other store it confirms nothing.
        let current = inner.pending.is_none() && inner.active.as_ref().is_some_and(|(number, hash)| revision::runs(&answer.state, *number, hash));
        let confirmed = Revocation { sign_in_refused: !sign_in && current, open_sessions: sessions };
        // A confirmed revocation is over: asking again finds no such credential.
        if confirmed.sign_in_refused && sessions == 0 {
            if let Ok(held) = inner.model.mailbox(who, mailbox) { held.revoking.retain(|id| *id != credential) }
            self.remembered(&mut inner, who, Vec::new()).await;
            inner.owed.remove(key);
        }
        Ok(confirmed)
    }
    /// A withdrawal that is confirmed, or refused for a reason that is not the engine's, is owed no longer.
    fn settle(&self, key: &str, over: bool) { if over { self.binding.lease.release(key) } }

    async fn status_now(&self, reach: Reach<'_>) -> Result<Status, Refusal> {
        let mut inner = self.inner.lock().await;
        // Mail keeps trying to finish a revision that is not in force everywhere.
        if let Some((number, hash)) = inner.pending.clone() {
            if self.binding.switch_as(number, &hash, false, self.clears(&inner)).await == Applied::Active { self.settled(&mut inner, number, hash).await; }
        }
        let reports = self.binding.reports().await;
        let mut parts = Vec::new();
        for (index, part) in [Part::Transport, Part::Store, Part::Filter].into_iter().enumerate() {
            let healthy = match &reports[index] {
                Some(state) => {
                    inner.seen[index] = state.loaded.as_ref().map_or((0, NOTHING.to_owned()), |loaded| (loaded.revision, loaded.hash.clone()));
                    // A program without a lease takes no work.
                    state.running && state.leased && state.intact && state.loaded.is_some() && state.loaded == state.current
                }
                // A part that does not answer is unhealthy, with the revision it last reported.
                None => false,
            };
            parts.push(PartStatus { part, healthy, revision: inner.seen[index].0, hash: inner.seen[index].1.clone() });
        }
        let agreed = parts.iter().all(|part| part.revision == parts[0].revision && part.hash == parts[0].hash);
        let active = parts.iter().map(|part| part.revision).min().unwrap_or(0);
        let newest = parts.iter().map(|part| part.revision).max().unwrap_or(0).max(inner.pending.as_ref().map_or(0, |(number, _)| *number));
        if agreed && parts.iter().all(|part| part.healthy) { inner.active = Some((parts[0].revision, parts[0].hash.clone())); }
        // An organization is not told how much mail the whole server holds (provisional).
        let queue = match reach {
            Reach::Server(_) => self.binding.ask(Program::Postfix, &Request::Queue {}, Duration::from_secs(20)).await.and_then(|answer| answer.queued),
            Reach::Organization(_) => Some(0),
        };
        Ok(Status { interface: super::VERSION.into(), engine: self.describe(), healthy: agreed && queue.is_some() && parts.iter().all(|part| part.healthy), active_revision: active,
            pending_revision: (newest > active).then_some(newest), parts, queue: queue.unwrap_or(0) })
    }

    async fn sign_in(&self, user: &str, secret: &Credential) -> Result<mailer::Imap, Refusal> {
        let work = async {
            let mut imap = mailer::Imap::connect(self.binding.host(Program::Dovecot), ports::IMAPS, &self.binding.mail, self.binding.deployment.hostname.as_str()).await?;
            Ok::<_, std::io::Error>(if imap.login(user, secret).await? { Some(imap) } else { None })
        };
        match tokio::time::timeout(Duration::from_secs(30), work).await { Ok(Ok(Some(imap))) => Ok(imap), Ok(Ok(None)) => Err(Refusal::Disabled), _ => Err(Refusal::Unavailable) }
    }

    /// Hands one message to the transport and maps its replies, with the adapter's lock released: a session with the
    /// transport can take up to a minute, and nothing else (a revocation above all) waits for it. The token that marks
    /// the message is returned with the receipt; `recorded` notes the deliveries afterwards.
    async fn hand_over(&self, member: Option<(&str, &Credential)>, sender: Option<&str>, recipients: &[String], message: &[u8]) -> Result<(Uuid, Receipt), Refusal> {
        self.hand_over_as(Uuid::new_v4(), member, sender, recipients, message).await
    }
    /// The same with a token the caller chose, who then knows the message also when no answer came.
    async fn hand_over_as(&self, token: Uuid, member: Option<(&str, &Credential)>, sender: Option<&str>, recipients: &[String], message: &[u8]) -> Result<(Uuid, Receipt), Refusal> {
        if recipients.is_empty() || !sender.is_none_or(mailer::path) { return Err(Refusal::Invalid) }
        let mut marked = format!("{}: {token}\r\n", mailer::TOKEN).into_bytes();
        marked.extend_from_slice(message);
        let offered: Vec<&str> = recipients.iter().map(String::as_str).filter(|recipient| mailer::path(recipient)).collect();
        let hostname = self.binding.deployment.hostname.as_str();
        let signed = member.map(|(user, secret)| mailer::SignedIn { tls: &self.binding.mail, server: hostname, user, secret });
        let (host, port) = match &self.transport { Some((host, port)) => (host.as_str(), *port), None => (self.binding.host(Program::Postfix), if member.is_some() { ports::SUBMISSION } else { ports::INBOUND }) };
        let greeting = self.introduces.as_deref().filter(|_| member.is_none()).unwrap_or(hostname);
        // A session that gives no answer says in Mail's log what it waited for and for how long: the step and the
        // kind of failure, and nothing of the message, its sender or its recipients.
        let (step, began) = (mailer::Step::default(), std::time::Instant::now());
        let sent = match tokio::time::timeout(HAND_OVER, mailer::send_noting(host, port, signed, greeting, sender, &offered, &marked, &step)).await {
            Ok(Ok(sent)) => sent,
            failed => {
                let how = match failed { Ok(Err(error)) => format!("failed ({:?})", error.kind()), _ => "was given up on".to_owned() };
                eprintln!("engine a: a session with the transport on port {port} {how} after {} ms, waiting for {}", began.elapsed().as_millis(), step.name());
                return Err(Refusal::Unavailable)
            }
        };
        // A sign-in the transport could not decide (the store did not answer it in time, or the address signed in too
        // often) is not a refusal of the credential: the member tries again.
        if let Some(answer) = &sent.sign_in { return Err(if answer.temporary() { Refusal::Deferred } else { Refusal::Disabled }) }
        let from = sent.sender.as_ref().ok_or(Refusal::Unavailable)?;
        if !from.positive() { return Err(if from.temporary() { Refusal::Deferred } else { Refusal::Invalid }) }
        // A member may send only from the mailbox's own address: the transport refuses every recipient for that reason.
        if member.is_some() && !sent.recipients.is_empty() && sent.recipients.iter().all(|reply| reply.code == 553) { return Err(Refusal::SenderNotOwned) }
        // The same for the From field, which the filter reads when the whole message is there (`render::FROM_REFUSED`).
        if member.is_some() && sent.data.as_ref().is_some_and(|data| !data.positive() && !data.temporary() && data.text.contains(render::FROM_REFUSED)) { return Err(Refusal::SenderNotOwned) }
        let mut replies = sent.recipients.iter();
        let recipients = recipients.iter().map(|recipient| {
            let refused = |outcome, reason| Recipient { recipient: recipient.clone(), outcome, reason: Some(reason), deliveries: Vec::new() };
            if !mailer::path(recipient) { return refused(Accepted::Refused, Refusal::UnknownRecipient) }
            let Some(reply) = replies.next() else { return refused(Accepted::Deferred, Refusal::Deferred) };
            if reply.temporary() { return refused(Accepted::Deferred, Refusal::Deferred) }
            if !reply.positive() { return refused(Accepted::Refused, Refusal::UnknownRecipient) }
            match &sent.data {
                Some(data) if data.positive() => Recipient { recipient: recipient.clone(), outcome: Accepted::Accepted, reason: None, deliveries: vec![delivery(&token, recipient)] },
                Some(data) if !data.temporary() => refused(Accepted::Refused, Refusal::Invalid),
                _ => refused(Accepted::Deferred, Refusal::Deferred),
            }
        }).collect();
        Ok((token, Receipt { recipients }))
    }

    /// Notes the accepted deliveries of a message for the mailboxes they belong to, under the lock, after the session.
    /// `owners` is who held each address before the message was handed over (`Model::owners`): a delivery is noted
    /// for that organization and mailbox, and only if they still hold the address now. The session takes up to a
    /// minute with the lock released, and an address that changed hands meanwhile belongs to nobody this adapter
    /// could name for certain, so nothing is noted for it and no organization can ask about it.
    fn recorded(inner: &mut Inner, token: Uuid, revision: u64, owners: &[(String, String, MailboxId)], receipt: &Receipt) {
        Self::noted(&inner.model, &mut inner.deliveries, token, revision, owners, receipt)
    }
    fn noted(model: &Model, deliveries: &mut BTreeMap<DeliveryId, Delivered>, token: Uuid, revision: u64, owners: &[(String, String, MailboxId)], receipt: &Receipt) {
        for recipient in receipt.recipients.iter().filter(|recipient| recipient.outcome == Accepted::Accepted) {
            let Some((_, organization, mailbox)) = owners.iter().find(|(address, _, _)| *address == recipient.recipient) else { continue };
            if model.addressed(&recipient.recipient) != Some((organization.as_str(), *mailbox)) { continue }
            for id in &recipient.deliveries { deliveries.insert(*id, Delivered { organization: organization.clone(), mailbox: *mailbox, address: recipient.recipient.clone(), token, revision }); }
        }
    }
}

impl Engine for EngineA {
    fn describe(&self) -> Description { Description { name: NAME.into(), version: VERSION.into() } }
    fn installation(&self) -> &str { &self.installation }
    fn unsupported(&self) -> Vec<Operation> {
        let mut absent = vec![Operation::Aliases, Operation::Quotas];
        if self.keys.is_none() { absent.push(Operation::Submit) }
        absent
    }

    fn domain_add<'a>(&'a self, who: &'a Checked, domain: &'a Domain) -> Asked<'a, Change> {
        Box::pin(self.change(who, move |model| {
            // A domain belongs to exactly one organization, and no other organization can claim an overlapping one.
            if model.organizations.iter().any(|(name, own)| own.domains.keys().any(|held| held == domain || (name != who.organization() && held.overlaps(domain)))) { return Err(Refusal::Conflict) }
            model.organization(who).domains.insert(domain.clone(), Hosted { verified: false, disabled: false, closed: false, key: None });
            Ok(())
        }))
    }
    fn domain_verify<'a>(&'a self, who: &'a Checked, domain: &'a Domain) -> Asked<'a, Change> {
        Box::pin(self.change(who, move |model| { model.domain(who, domain)?.verified = true; Ok(()) }))
    }
    fn domain_disable<'a>(&'a self, who: &'a Checked, domain: &'a Domain) -> Asked<'a, Change> {
        Box::pin(self.withdrawn(owing(who.organization(), Withdrawal::Domain(domain)), who, move |model| {
            model.domain(who, domain)?.disabled = true;
            Ok(model.organization(who).mailboxes.values().filter(|held| &held.address.domain() == domain).map(|held| held.address.as_str().to_owned()).collect())
        }))
    }
    fn domain_remove<'a>(&'a self, who: &'a Checked, domain: &'a Domain) -> Asked<'a, Change> {
        Box::pin(self.change(who, move |model| {
            model.domain(who, domain)?;
            let own = model.organization(who);
            // Mailboxes go first: a removal never takes mail with it by accident.
            if own.mailboxes.values().any(|held| &held.address.domain() == domain) { return Err(Refusal::Conflict) }
            own.domains.remove(domain);
            Ok(())
        }))
    }

    fn mailbox_create<'a>(&'a self, who: &'a Checked, mailbox: &'a Mailbox) -> Asked<'a, Change> {
        Box::pin(self.change(who, move |model| {
            model.domain(who, &mailbox.address.domain())?;
            if model.organizations.values().any(|own| own.mailboxes.iter().any(|(id, held)| *id == mailbox.id || held.address == mailbox.address)) { return Err(Refusal::Conflict) }
            model.organization(who).mailboxes.insert(mailbox.id, Held { address: mailbox.address.clone(), disabled: false, credential: None, revoking: Vec::new(), blocked: Vec::new() });
            Ok(())
        }))
    }
    fn mailbox_disable<'a>(&'a self, who: &'a Checked, mailbox: MailboxId) -> Asked<'a, Change> {
        Box::pin(self.withdrawn(owing(who.organization(), Withdrawal::Mailbox(mailbox)), who, move |model| {
            let held = model.mailbox(who, mailbox)?;
            if held.disabled { return Err(Refusal::Conflict) }
            held.disabled = true;
            Ok(vec![held.address.as_str().to_owned()])
        }))
    }
    fn mailbox_restore<'a>(&'a self, who: &'a Checked, mailbox: MailboxId) -> Asked<'a, Change> {
        Box::pin(self.change(who, move |model| {
            let held = model.mailbox(who, mailbox)?;
            if !held.disabled { return Err(Refusal::Conflict) }
            held.disabled = false;
            Ok(())
        }))
    }
    fn mailbox_remove<'a>(&'a self, who: &'a Checked, mailbox: MailboxId) -> Asked<'a, Change> {
        Box::pin(self.withdrawn(owing(who.organization(), Withdrawal::Mailbox(mailbox)), who, move |model| {
            let address = model.mailbox(who, mailbox)?.address.as_str().to_owned();
            model.organization(who).mailboxes.remove(&mailbox);
            Ok(vec![address])
        }))
    }

    fn alias_set<'a>(&'a self, _who: &'a Checked, _address: &'a Address, _mailboxes: &'a [MailboxId]) -> Asked<'a, Change> { Box::pin(std::future::ready(Err(Refusal::Unsupported))) }
    fn alias_remove<'a>(&'a self, _who: &'a Checked, _address: &'a Address) -> Asked<'a, Change> { Box::pin(std::future::ready(Err(Refusal::Unsupported))) }

    fn credential_issue<'a>(&'a self, who: &'a Checked, mailbox: MailboxId, credential: CredentialId, secret: &'a Credential) -> Asked<'a, Change> {
        Box::pin(async move {
            let mut inner = self.inner.lock().await;
            self.ready(&mut inner, false).await?;
            if self.known(&mut inner, who).await?.is_some() { return self.changed(&mut inner, |_| Ok(()), false).await }
            if !self.room(&mut inner, who).await { return Err(Refusal::Deferred) }
            {
                let held = inner.model.held(who, mailbox)?;
                // One credential for each mailbox in the first slice, and an identifier is never used twice.
                if held.credential.is_some() || held.revoking.contains(&credential) { return Err(Refusal::Conflict) }
            }
            // The hash is the one Mail's own table keeps, in the form the store checks.
            let hash = CredentialHash::parse(&format!("{{{}}}{}", CredentialHash::SCHEME, hosting::credential_hash(credential, secret).await?)).map_err(|_| Refusal::Unavailable)?;
            let change = self.changed(&mut inner, move |model| { model.mailbox(who, mailbox)?.credential = Some((credential, hash)); Ok(()) }, false).await?;
            self.remembered(&mut inner, who, Vec::new()).await;
            Ok(change)
        })
    }
    fn credential_check<'a>(&'a self, who: &'a Checked, mailbox: MailboxId, secret: &'a Credential) -> Asked<'a, SignIn> {
        Box::pin(async move {
let (address, held) = {
                let mut inner = self.inner.lock().await;
                self.ready(&mut inner, false).await?;
                let held = inner.model.held(who, mailbox)?;
                (held.address.clone(), if held.disabled { None } else { held.credential.as_ref().map(|(_, hash)| hash.clone()) })
            };
            // Mail presents to the store only a secret that its own model says the store holds for this mailbox. A
            // guess is refused here, and the store, which counts refusals by the address they come from and would
            // slow every member behind Mail's, never sees it (piece 8c-18).
            let Some(hash) = held else { return Ok(SignIn { accepted: false }) };
            if !hosting::credential_verified(secret, hash.stored()).await { return Ok(SignIn { accepted: false }) }
            // The store itself is asked: a sign-in over IMAP inside TLS, as Mail's client makes it.
            let leave = self.gate.ask(address.as_str(), std::time::Instant::now()).ok_or(Refusal::Deferred)?;
            match self.sign_in(address.as_str(), secret).await {
                Ok(_) => { leave.answered(true, std::time::Instant::now()); Ok(SignIn { accepted: true }) }
                Err(Refusal::Disabled) => { leave.answered(false, std::time::Instant::now()); Ok(SignIn { accepted: false }) }
                Err(refusal) => Err(refusal),
            }
        })
    }
    fn credential_revoke<'a>(&'a self, who: &'a Checked, mailbox: MailboxId, credential: CredentialId) -> Asked<'a, Revocation> {
        Box::pin(async move {
            // Owed from here on: no lease is renewed and nothing that still holds the credential is put in force
            // until the store confirms that it is gone, however long that takes and whatever this call returns.
            let key = owing(who.organization(), Withdrawal::Credential(mailbox, credential));
            self.binding.lease.withhold(&key);
            let done = self.revoke(&key, who, mailbox, credential).await;
            self.settle(&key, match &done { Ok(revoked) => revoked.sign_in_refused && revoked.open_sessions == 0, Err(refusal) => !matches!(refusal, Refusal::Unavailable | Refusal::Deferred) });
            done
        })
    }

    fn quota_set<'a>(&'a self, _who: &'a Checked, _mailbox: MailboxId, _limit_bytes: u64) -> Asked<'a, Change> { Box::pin(std::future::ready(Err(Refusal::Unsupported))) }
    fn quota_read<'a>(&'a self, _who: &'a Checked, _mailbox: MailboxId) -> Asked<'a, Quota> { Box::pin(std::future::ready(Err(Refusal::Unsupported))) }

    fn receive<'a>(&'a self, mail: &'a Inbound) -> Asked<'a, Receipt> {
        Box::pin(async move {
            let (revision, owners) = {
                let mut inner = self.inner.lock().await;
                self.ready(&mut inner, false).await?;
                (inner.active.as_ref().map_or(0, |(number, _)| *number), inner.model.owners(mail.recipients.iter()))
            };
            let (token, receipt) = self.hand_over(None, mail.sender.as_deref(), &mail.recipients, &mail.message).await?;
            Self::recorded(&mut *self.inner.lock().await, token, revision, &owners, &receipt);
            Ok(receipt)
        })
    }

    fn submit<'a>(&'a self, who: &'a Checked, mail: &'a Outbound) -> Asked<'a, Receipt> {
        Box::pin(async move {
            let Some(keys) = &self.keys else { return Err(Refusal::Unsupported) };
            let (user, revision, owners) = {
                let mut inner = self.inner.lock().await;
                self.ready(&mut inner, false).await?;
                let held = inner.model.held(who, mail.mailbox)?;
                if held.disabled { return Err(Refusal::Disabled) }
                (held.address.as_str().to_owned(), inner.active.as_ref().map_or(0, |(number, _)| *number), inner.model.owners(mail.recipients.iter().map(Address::as_str)))
            };
            let secret = keys.secret(who.organization(), mail.mailbox).await.ok_or(Refusal::Unavailable)?;
            let recipients: Vec<String> = mail.recipients.iter().map(|recipient| recipient.as_str().to_owned()).collect();
            let leave = self.gate.ask(&user, std::time::Instant::now()).ok_or(Refusal::Deferred)?;
            // Mail is one address for every member, so the count the transport keeps by address is kept here by account.
            let limits = self.limits.values();
            if !self.gate.submission(&user, recipients.len(), std::time::Instant::now(), limits.sign_ins_per_minute, limits.recipients_per_minute) { return Err(Refusal::Deferred) }
            let handed = self.hand_over(Some((&user, &secret)), Some(mail.sender.as_str()), &recipients, &mail.message).await;
            // Only the transport's own answer to the sign-in counts: taken (the session went on), or refused for good.
            match &handed { Ok(_) | Err(Refusal::SenderNotOwned) => leave.answered(true, std::time::Instant::now()), Err(Refusal::Disabled) => leave.answered(false, std::time::Instant::now()), Err(_) => drop(leave) }
            let (token, receipt) = handed?;
            Self::recorded(&mut *self.inner.lock().await, token, revision, &owners, &receipt);
            Ok(receipt)
        })
    }

    fn imap_access<'a>(&'a self, who: &'a Checked, mailbox: MailboxId) -> Asked<'a, Access> {
        Box::pin(async move {
            let mut inner = self.inner.lock().await;
            self.ready(&mut inner, false).await?;
            let held = inner.model.held(who, mailbox)?;
            if held.disabled { return Err(Refusal::Disabled) }
            Ok(Access { host: self.binding.host(Program::Dovecot).to_owned(), port: ports::IMAPS, tls: true, username: held.address.as_str().to_owned() })
        })
    }

    fn spam_sensitivity_set<'a>(&'a self, who: &'a ServerChecked, sensitivity: Sensitivity) -> Asked<'a, Change> {
        Box::pin(self.server(who, move |model| { model.sensitivity = sensitivity; Ok(()) }))
    }

    fn blocked_senders_set<'a>(&'a self, list: Blocked<'a>, entries: &'a [Entry]) -> Asked<'a, Change> {
        // Each list is a change of the hosting layer, with an intent: an organization's, a member's and the server's.
        Box::pin(async move {
            match list {
                Blocked::Server(who) => self.server(who, move |model| { model.blocked = entries.to_vec(); Ok(()) }).await,
                Blocked::Organization(who) => self.change(who, move |model| { model.organization(who).blocked = entries.to_vec(); Ok(()) }).await,
                Blocked::Personal(who, mailbox) => self.change(who, move |model| { model.mailbox(who, mailbox)?.blocked = entries.to_vec(); Ok(()) }).await,
            }
        })
    }

    fn dkim_set<'a>(&'a self, who: &'a Checked, domain: &'a Domain, key: Option<&'a KeyReference>) -> Asked<'a, Change> {
        Box::pin(self.change(who, move |model| { model.domain(who, domain)?.key = key.cloned(); Ok(()) }))
    }

    fn status<'a>(&'a self, reach: Reach<'a>) -> Asked<'a, Status> { Box::pin(self.status_now(reach)) }

    /// Owed from here on, before the operation has the adapter's turn or Mail's: no lease is renewed, nothing that
    /// does not carry the withdrawal is put in force, and a change that is being staged gives way.
    fn withdrawal_owed(&self, who: &Checked, access: Withdrawal<'_>) { self.binding.lease.withhold(&owing(who.organization(), access)) }
    fn withdrawal_settled(&self, who: &Checked, access: Withdrawal<'_>) { self.binding.lease.release(&owing(who.organization(), access)) }

    fn diagnose<'a>(&'a self, who: &'a Checked, delivery: DeliveryId) -> Asked<'a, Diagnosis> {
        Box::pin(async move {
            let (mailbox, address, token, revision, lists) = {
                let inner = self.inner.lock().await;
                let found = inner.deliveries.get(&delivery).filter(|found| found.organization == who.organization()).ok_or(Refusal::NotFound)?;
                // The mailbox the delivery was accepted for, and no other: one that was removed since is not found,
                // whoever holds its address now, and the lists read below are those of that mailbox and its organization.
                if !inner.model.held(who, found.mailbox).is_ok_and(|held| held.address.as_str() == found.address) { return Err(Refusal::NotFound) }
                let own = inner.model.organizations.get(who.organization());
                let text = |entries: &[Entry]| entries.iter().map(|entry| entry.as_str().to_owned()).collect::<Vec<_>>();
                let lists = blocking::Lists::new(text(&inner.model.blocked), own.map(|own| text(&own.blocked)).unwrap_or_default(),
                    own.and_then(|own| own.mailboxes.get(&found.mailbox)).map(|held| text(&held.blocked)).unwrap_or_default());
                (found.mailbox, found.address.clone(), found.token, found.revision, lists)
            };
            // The mailbox itself is read, as the member's client reads it, with the credential Mail holds for it.
            let keys = self.keys.as_ref().ok_or(Refusal::Unavailable)?;
            let secret = keys.secret(who.organization(), mailbox).await.ok_or(Refusal::Unavailable)?;
            let leave = self.gate.ask(&address, std::time::Instant::now()).ok_or(Refusal::Unavailable)?;
            let signed = self.sign_in(&address, &secret).await;
            match &signed { Ok(_) => leave.answered(true, std::time::Instant::now()), Err(Refusal::Disabled) => leave.answered(false, std::time::Instant::now()), Err(_) => drop(leave) }
            let mut imap = signed.map_err(|_| Refusal::Unavailable)?;
            // The transport took the message a moment ago; the store may not have filed it yet.
            let mut found = None;
            for _ in 0..150 {
                found = tokio::time::timeout(Duration::from_secs(20), imap.find(&token.to_string())).await.map_err(|_| Refusal::Unavailable)?.map_err(|_| Refusal::Unavailable)?;
                if found.is_some() { break }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            let found = found.ok_or(Refusal::Unavailable)?;
            let marked: Vec<Level> = KEYWORDS.iter().filter(|(keyword, _)| found.keywords.iter().any(|flag| flag == keyword)).map(|(_, level)| *level).collect();
            let (cause, mut levels) = if !marked.is_empty() { (Cause::Blocked, marked) } else if found.keywords.iter().any(|flag| flag == SPAM_KEYWORD) { (Cause::Spam, Vec::new()) } else { (Cause::None, Vec::new()) };
            if cause == Cause::Blocked {
                // The store marks the first level that matched. Every level whose list names a sender is given, by Mail's own match (PRD 0067 B-1).
                for (level, _) in lists.blocking(found.from.iter().map(String::as_str)) {
                    let level = match level { blocking::Level::Server => Level::Server, blocking::Level::Organization => Level::Organization, blocking::Level::Personal => Level::Personal };
                    if !levels.contains(&level) { levels.push(level) }
                }
                levels.sort_by_key(|level| *level as u8);
            }
            Ok(Diagnosis { delivery, mailbox, folder: found.folder, cause, levels, revision })
        })
    }
}
