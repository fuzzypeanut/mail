//! The revision protocol, Mail's side (PRD 0093, "Configuration is generated only by Mail", steps 4 to 6; E-7).
//!
//! Mail renders a revision and hands each agent its program's files. An agent checks them (the hash, the paths, and
//! the program's own checker inside the workload) and stages them. Only when all three have staged the revision is any
//! of them asked to switch: store, filter, transport, one after the other. A revision that an agent refuses to stage
//! is discarded everywhere and the one before stays in force. A switch that does not finish everywhere leaves the
//! revision pending: Mail does not go back on its own (owner decision 15), reports each part as it is, and tries again.
//! A revision is active only when every agent reports that its program loaded it, with the same number and hash.
//!
//! The lease (`lease.rs`, E-29) is part of this: before the first program is asked to switch, the revision before is
//! renewed one last time and then no more; each agent that takes the new revision holds its first lease from that
//! switch; and the new revision is renewed only once all three run it. No agent is asked to switch while a withdrawal
//! of access is owed that the revision does not carry.

use std::{net::IpAddr, path::Path, sync::Arc, time::Duration};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use futures::{StreamExt, stream::FuturesUnordered};
use rustls::{ClientConfig, RootCertStore, pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject}};
use serde::Deserialize;
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::TcpStream};
use tokio_rustls::TlsConnector;
use crate::engine::Domain;
use super::{allowed, lease::Lease, render::{Deployment, Host, Program, Revision}, wire::{self, Answer, Request, State}};

/// The order of a switch. The store first, so that a mailbox exists before the transport takes mail for it.
pub const ORDER: [Program; 3] = [Program::Dovecot, Program::Rspamd, Program::Postfix];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BindingFile { version: u32, hostname: String, transport: String, store: String, filter: String, resolver: IpAddr, #[serde(default)] mail: Option<IpAddr> }

/// The operator's binding of Mail to one Engine A deployment: what the server is called, the names of the three
/// workloads on the private network, the resolver, and the certificates of the control link. Operator configuration,
/// never a setting. The ports are fixed (`wire::PORT`, `render::ports`).
pub struct Binding {
    pub deployment: Deployment,
    /// The control link to the three agents.
    link: Arc<Link>,
    /// For the engine's own TLS listeners (submission and IMAP), as any client verifies them.
    pub mail: Arc<ClientConfig>,
    /// What Mail renews, and what it may ask an agent to switch to.
    pub lease: Arc<Lease>,
    /// For the live cases only: how long a switch waits after it began (the revision before is renewed no more) and
    /// before the first program is asked, to see what a rollout does that then reaches only some programs. Zero otherwise.
    pub(super) pause: std::sync::Mutex<Duration>,
    /// The number Mail's tables had when what is rendered now was read from them (`hosting_fence`). An agent that was
    /// given a newer one takes no revision that carries this one.
    fence: std::sync::atomic::AtomicU64,
}
impl Drop for Binding { fn drop(&mut self) { self.lease.stop() } }

/// The control link: where the agents are, and the CA that issued their certificates with Mail's own certificate and key.
pub struct Link { transport: String, store: String, filter: String, control: Arc<ClientConfig>,
    /// For tests without an engine: what answers in the place of the three agents (`standin`). Nothing is connected to.
    #[cfg(test)]
    stand_in: Option<Arc<dyn StandIn>> }

/// For tests without an engine: the three agents, in memory. `None` is an agent that was not reached.
#[cfg(test)]
pub trait StandIn: Send + Sync {
    fn ask(&self, program: Program, request: &Request, still: Option<&(dyn Fn() -> bool + Sync)>) -> Option<Answer>;
}

/// How long Mail waits for a connection to an agent to stand, the handshake included, before it starts another one
/// beside it: after the first, and after the second. There is no fourth.
const STANDS_WITHIN: [Duration; 2] = [Duration::from_secs(1), Duration::from_secs(2)];

/// How one attempt to connect ended.
enum Attempt<T> {
    Stands(T),
    /// The network has no way to the address it was sent to. Another connection can be sent elsewhere (`made`).
    Lost,
    Failed,
}

/// The first connection that stands, of up to three that `make` starts one after another: the next one when the last
/// one does not stand in time (`STANDS_WITHIN`), or at once when one was lost. The ones before go on, so a host whose
/// handshakes are slow each time is still reached; the others are dropped unused. None when all that were started have
/// ended without one. On Kubernetes a renewal sent to a pod that was just killed stays in the node's connection table
/// for two minutes, with that pod's address, and a later connection from the same port of Mail's is sent there too
/// (issue 111). Another connection normally has another port. Nothing is sent before a connection stands, and then on
/// that one only, so nothing is asked twice.
async fn made<T, F: Future<Output = Attempt<T>>>(make: impl Fn() -> F) -> Option<T> {
    let mut making = FuturesUnordered::new();
    making.push(make());
    for within in STANDS_WITHIN {
        let another = tokio::time::Instant::now() + within;
        loop {
            match tokio::time::timeout_at(another, making.next()).await {
                Ok(Some(Attempt::Stands(made))) => return Some(made),
                Ok(Some(Attempt::Failed)) => {}
                Ok(None) => return None,
                Ok(Some(Attempt::Lost)) | Err(_) => break,
            }
        }
        making.push(make());
    }
    while let Some(ended) = making.next().await { if let Attempt::Stands(made) = ended { return Some(made) } }
    None
}

impl Link {
    /// A connection to one agent, whose certificate was checked. Nothing is sent on it yet.
    async fn connected(&self, program: Program) -> Attempt<tokio_rustls::client::TlsStream<TcpStream>> {
        let tcp = match TcpStream::connect((self.host(program), wire::PORT)).await {
            Ok(tcp) => tcp,
            Err(error) if error.kind() == std::io::ErrorKind::HostUnreachable => return Attempt::Lost,
            Err(_) => return Attempt::Failed,
        };
        let Ok(name) = ServerName::try_from(wire::agent_name(program.directory())) else { return Attempt::Failed };
        TlsConnector::from(self.control.clone()).connect(name, tcp).await.map_or(Attempt::Failed, Attempt::Stands)
    }

    fn host(&self, program: Program) -> &str { match program { Program::Postfix => &self.transport, Program::Dovecot => &self.store, Program::Rspamd => &self.filter } }

    /// One request to one agent. None: the agent was not reached, what came back is not an answer of that agent, or
    /// `still` said, once the connection stood and before anything was sent on it, that the request is not to be sent
    /// any more. The agent counts a lease from the start of the connection, so what `still` allows was allowed then.
    pub async fn ask(&self, program: Program, request: &Request, wait: Duration, still: Option<&(dyn Fn() -> bool + Sync)>) -> Option<Answer> {
        #[cfg(test)]
        if let Some(agents) = &self.stand_in { return agents.ask(program, request, still).filter(|answer| answer.state.protocol == wire::PROTOCOL && answer.state.program == program.directory()) }
        let exchange = async {
            let mut stream = made(|| self.connected(program)).await?;
            if !still.is_none_or(|still| still()) { return None }
            stream.write_all(&wire::frame(&serde_json::to_vec(request).ok()?)?).await.ok()?;
            stream.flush().await.ok()?;
            let mut length = [0; 4];
            stream.read_exact(&mut length).await.ok()?;
            let mut document = vec![0; wire::framed(length)?];
            stream.read_exact(&mut document).await.ok()?;
            let answer: Answer = serde_json::from_slice(&document).ok()?;
            (answer.state.protocol == wire::PROTOCOL && answer.state.program == program.directory()).then_some(answer)
        };
        tokio::time::timeout(wait, exchange).await.ok().flatten()
    }
}

impl Link {
    /// A request whose answer is followed by pieces in both directions (`wire::Piece`): the connection, after an
    /// answer that is no refusal.
    async fn converse(&self, program: Program, request: &Request) -> Option<tokio_rustls::client::TlsStream<TcpStream>> {
        let begun = async {
            let mut stream = made(|| self.connected(program)).await?;
            stream.write_all(&wire::frame(&serde_json::to_vec(request).ok()?)?).await.ok()?;
            stream.flush().await.ok()?;
            let mut length = [0; 4];
            stream.read_exact(&mut length).await.ok()?;
            let mut document = vec![0; wire::framed(length)?];
            stream.read_exact(&mut document).await.ok()?;
            let answer: Answer = serde_json::from_slice(&document).ok()?;
            if let Some(why) = answer.refused { eprintln!("engine a: the agent of {} refused a copy: {why:?}", program.directory()) }
            (answer.state.protocol == wire::PROTOCOL && answer.state.program == program.directory() && answer.refused.is_none()).then_some(stream)
        };
        tokio::time::timeout(Duration::from_secs(60), begun).await.ok().flatten()
    }
}

fn roots(path: &Path) -> anyhow::Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    for certificate in CertificateDer::pem_file_iter(path)? { roots.add(certificate?)?; }
    anyhow::ensure!(!roots.is_empty(), "no certificate");
    Ok(roots)
}

impl Binding {
    /// Reads `binding.json`, `agent-ca.pem`, `client-cert.pem`, `client-key.pem` and `engine-ca.pem` from one directory.
    /// Nothing is contacted.
    pub fn load(directory: &Path) -> anyhow::Result<Binding> {
        let wrong = || anyhow::anyhow!("the mail engine binding for Engine A is not valid");
        let file: BindingFile = serde_json::from_slice(&std::fs::read(directory.join("binding.json")).map_err(|_| anyhow::anyhow!("the mail engine binding for Engine A can not be read"))?)
            .map_err(|_| wrong())?;
        anyhow::ensure!(file.version == 1, "the mail engine binding for Engine A has an unknown version");
        let host = |name: &str| Host::parse(name).map_err(|_| wrong());
        let deployment = Deployment { hostname: Domain::parse(&file.hostname).map_err(|_| wrong())?, transport: host(&file.transport)?, store: host(&file.store)?,
            filter: host(&file.filter)?, resolver: file.resolver, mail: file.mail };
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let chain = CertificateDer::pem_file_iter(directory.join("client-cert.pem")).map_err(|_| wrong())?.collect::<Result<Vec<_>, _>>().map_err(|_| wrong())?;
        let key = PrivateKeyDer::from_pem_file(directory.join("client-key.pem")).map_err(|_| wrong())?;
        let control = ClientConfig::builder_with_provider(provider.clone()).with_protocol_versions(&[&rustls::version::TLS13]).map_err(|_| wrong())?
            .with_root_certificates(roots(&directory.join("agent-ca.pem")).map_err(|_| wrong())?).with_client_auth_cert(chain, key).map_err(|_| wrong())?;
        let mail = ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions().map_err(|_| wrong())?
            .with_root_certificates(roots(&directory.join("engine-ca.pem")).map_err(|_| wrong())?).with_no_client_auth();
        let link = Link { transport: deployment.transport.as_str().to_owned(), store: deployment.store.as_str().to_owned(), filter: deployment.filter.as_str().to_owned(), control: Arc::new(control),
            #[cfg(test)]
            stand_in: None };
        Ok(Binding { deployment, link: Arc::new(link), mail: Arc::new(mail), lease: Lease::new(), pause: std::sync::Mutex::new(Duration::ZERO), fence: Default::default() })
    }

    /// For tests without an engine: a binding whose agents are stand-ins. No certificate is read and nothing is contacted.
    #[cfg(test)]
    pub(super) fn standing(agents: Arc<dyn StandIn>) -> Binding {
        let host = |name: &str| Host::parse(name).expect("a host");
        let deployment = Deployment { hostname: Domain::parse("mail.example.test").expect("a name"), transport: host("postfix"), store: host("dovecot"), filter: host("rspamd"),
            resolver: "192.0.2.53".parse().expect("an address"), mail: None };
        let nobody = || Arc::new(ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider())).with_safe_default_protocol_versions().expect("the protocol versions")
            .with_root_certificates(RootCertStore::empty()).with_no_client_auth());
        let link = Link { transport: "postfix".into(), store: "dovecot".into(), filter: "rspamd".into(), control: nobody(), stand_in: Some(agents) };
        Binding { deployment, link: Arc::new(link), mail: nobody(), lease: Lease::new(), pause: std::sync::Mutex::new(Duration::ZERO), fence: Default::default() }
    }

    pub fn fence(&self) -> u64 { self.fence.load(std::sync::atomic::Ordering::SeqCst) }
    /// From here on every revision carries this number. Every agent is given it: `false`, one has a newer one or did
    /// not answer, and nothing that carries this one may be relied on.
    pub async fn fenced(&self, fence: u64) -> bool {
        self.fence.store(fence, std::sync::atomic::Ordering::SeqCst);
        let request = &Request::Fence { fence };
        let ask = |program| async move { let answer = self.ask(program, request, Duration::from_secs(20)).await; answer.is_some_and(|answer| answer.refused.is_none() && answer.state.fence == fence) };
        let (transport, store, filter) = tokio::join!(ask(Program::Postfix), ask(Program::Dovecot), ask(Program::Rspamd));
        transport && store && filter
    }

    pub fn host(&self, program: Program) -> &str {
        match program { Program::Postfix => self.deployment.transport.as_str(), Program::Dovecot => self.deployment.store.as_str(), Program::Rspamd => self.deployment.filter.as_str() }
    }

    /// One request to one agent. None: the agent was not reached, or what came back is not an answer of that agent.
    pub async fn ask(&self, program: Program, request: &Request, wait: Duration) -> Option<Answer> { self.link.ask(program, request, wait, None).await }

    pub(super) async fn converse(&self, program: Program, request: &Request) -> Option<tokio_rustls::client::TlsStream<TcpStream>> { self.link.converse(program, request).await }

    /// What each agent reports, in the order transport, store, filter.
    pub async fn reports(&self) -> [Option<State>; 3] {
        let ask = |program| async move { self.ask(program, &Request::Report {}, Duration::from_secs(10)).await.map(|answer| answer.state) };
        let (transport, store, filter) = tokio::join!(ask(Program::Postfix), ask(Program::Dovecot), ask(Program::Rspamd));
        [transport, store, filter]
    }

    pub(super) async fn stage(&self, program: Program, number: u64, hash: &str, revision: &Revision) -> bool { self.stage_asked(program, number, hash, revision).await == Some(None) }
    /// What the agent answered to the staging: `None` if it was not reached, `Some(None)` if it holds the revision,
    /// `Some(Some(why))` if it refused it.
    pub(super) async fn stage_asked(&self, program: Program, number: u64, hash: &str, revision: &Revision) -> Option<Option<wire::Why>> {
        let files = revision.of(program).map(|(path, bytes)| wire::File { path: path.to_owned(), content: STANDARD.encode(bytes) }).collect();
        let request = Request::Stage { revision: number, hash: hash.to_owned(), part: revision.hash_of(program), files, fence: self.fence() };
        self.ask(program, &request, Duration::from_secs(120)).await.map(|answer| answer.refused)
    }

    /// Removes a staged revision wherever it is not in force.
    pub async fn discard(&self, number: u64, hash: &str) {
        let request = Request::Discard { revision: number, hash: hash.to_owned() };
        tokio::join!(self.ask(Program::Postfix, &request, Duration::from_secs(20)), self.ask(Program::Dovecot, &request, Duration::from_secs(20)),
            self.ask(Program::Rspamd, &request, Duration::from_secs(20)));
    }

    /// Stages a revision everywhere. False: an agent refused it, or Mail itself did, and it is discarded everywhere.
    pub async fn staged(&self, number: u64, revision: &Revision) -> bool { self.staging(number, revision).await == Staged::Everywhere }
    /// The same, and why it is not staged (`Staged`). Staging switches nothing: whatever the answer, every program
    /// runs what it ran.
    pub async fn staging(&self, number: u64, revision: &Revision) -> Staged {
        let (hash, began) = (revision.hash(), std::time::Instant::now());
        // E-4: nothing that sets or names an identifier outside the rendering allow-list leaves Mail. The agents'
        // checkers and the reader of CI come after this, not instead of it.
        let outside = allowed::outside(revision);
        if !outside.is_empty() {
            // The count only: a reason quotes the line it could not read, and a line can hold an address.
            eprintln!("engine a: revision {number} is not staged: {} departures from the rendering allow-list", outside.len());
            return Staged::Refused
        }
        let answers = tokio::join!(self.stage_asked(Program::Postfix, number, &hash, revision), self.stage_asked(Program::Dovecot, number, &hash, revision),
            self.stage_asked(Program::Rspamd, number, &hash, revision));
        let answers = [answers.0, answers.1, answers.2];
        let staged = staged_by(answers);
        if staged != Staged::Everywhere {
            // Content-free: each program and why. Without it nobody can tell afterwards which one kept a change pending.
            stopped_at(number, &hash, "is not staged everywhere", began, answers.map(|answer| match answer {
                None => "no answer".to_owned(), Some(None) => "staged".to_owned(), Some(Some(why)) => format!("{why:?}") }));
            self.discard(number, &hash).await;
        }
        staged
    }

    /// Stages a revision everywhere and, only then, switches to it.
    pub async fn apply(&self, number: u64, revision: &Revision) -> Applied {
        if !self.staged(number, revision).await { return Applied::Refused }
        self.switch(number, &revision.hash(), true).await
    }

    /// Takes up a revision that was left pending: it is staged again wherever it is not there whole (an agent that was
    /// stopped while it wrote it, a volume that was replaced), which changes nothing where it is, and then switched
    /// wherever it is not in force. Nothing is discarded: a program may run it already.
    pub async fn resume(&self, number: u64, revision: &Revision) -> Applied { self.resume_as(number, revision, false).await }
    /// `clears`: as for `switch_as`.
    pub async fn resume_as(&self, number: u64, revision: &Revision, clears: bool) -> Applied {
        let (hash, began) = (revision.hash(), std::time::Instant::now());
        if !allowed::outside(revision).is_empty() { return Applied::Pending }
        let (transport, store, filter) = tokio::join!(self.stage(Program::Postfix, number, &hash, revision), self.stage(Program::Dovecot, number, &hash, revision),
            self.stage(Program::Rspamd, number, &hash, revision));
        if !(transport && store && filter) {
            stopped_at(number, &hash, "could not be staged again", began, [transport, store, filter].map(|staged| if staged { "staged" } else { "not staged" }.to_owned()));
            return Applied::Pending
        }
        self.switch_as(number, &hash, false, clears).await
    }

    /// Switches the programs that do not run a staged revision yet. `untouched`: no program was asked to switch to
    /// it before, so a first program that keeps the revision before means nothing changed anywhere.
    pub async fn switch(&self, number: u64, hash: &str, untouched: bool) -> Applied { self.switch_as(number, hash, untouched, false).await }

    /// `clears`: the revision carries every withdrawal of access that is owed. Any other is not switched to while one is.
    /// A program takes a switch and has no lease left when its agent was held up for longer than one (a disk that
    /// answers late, a loaded host). Nothing is wrong with the revision then, and every agent answers: the programs
    /// are asked once more, at once, and not only when Mail next looks (`EngineA::keeping`). Once: a host that is
    /// that slow twice in a row is left pending, as any rollout that stopped half-way. An agent that did not answer,
    /// or refused for another reason, is not asked again here.
    pub async fn switch_as(&self, number: u64, hash: &str, untouched: bool, clears: bool) -> Applied {
        match self.switching(number, hash, untouched, clears).await {
            Switched::Done(applied) => applied,
            Switched::Late => {
                eprintln!("engine a: revision {number} is in place and a program's lease ran out during the switch; the switch is asked once more");
                match self.switching(number, hash, false, clears).await { Switched::Done(applied) => applied, Switched::Late => Applied::Pending }
            }
        }
    }

    async fn switching(&self, number: u64, hash: &str, untouched: bool, clears: bool) -> Switched {
        use Switched::Done;
        if self.lease.pass(clears).is_none() { return Done(Applied::Withheld) }
        let request = Request::Switch { revision: number, hash: hash.to_owned(), fence: self.fence() };
        // Nobody is asked to switch unless every agent answers now and holds the revision. A rollout that could only
        // reach some programs is not begun, and one that stopped half-way is not taken up for the programs that can
        // be reached alone: each such attempt would let them run, under the lease a switch gives, beside one that can not.
        let asked = std::time::Instant::now();
        let reports = self.reports().await;
        let holds = |state: &State| state.current.iter().chain(&state.staged).any(|named| named.revision == number && named.hash == hash);
        if !reports.iter().all(|state| state.as_ref().is_some_and(holds)) {
            stopped_at(number, hash, "is switched to nowhere now", asked, reports.each_ref().map(|state| match state {
                None => "no answer".to_owned(), Some(state) => if holds(state) { "holds it" } else { "does not hold it" }.to_owned() }));
            if !untouched { return Done(Applied::Pending) }
            self.discard(number, hash).await;
            return Done(Applied::Refused)
        }
        // What every agent reports before anything is asked to switch: a refusal of the first program counts as
        // "nothing changed" only against this.
        let before = untouched.then_some(reports);
        // The revision before is renewed a last time, so that every program holds a whole lease while the others
        // switch, and then no more: from here on a program runs only under the lease its own switch gives it, until
        // all three run the new revision.
        tokio::join!(self.lease.renew(&self.link, Program::Postfix), self.lease.renew(&self.link, Program::Dovecot), self.lease.renew(&self.link, Program::Rspamd));
        let renewed = self.lease.suspend();
        let Some(generation) = self.lease.pass(clears) else { return Done(Applied::Pending) };
        let still = || self.lease.still(generation);
        let began = tokio::time::Instant::now();
        while began.elapsed() < *self.pause.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) { tokio::time::sleep(Duration::from_millis(20)).await; }
        for (index, program) in ORDER.into_iter().enumerate() {
            match self.link.ask(program, &request, Duration::from_secs(90), Some(&still)).await {
                Some(answer) if answer.refused.is_none() && runs(&answer.state, number, hash) => {}
                Some(answer) if index == 0 && before.as_ref().is_some_and(|before| nothing_changed(before[slot(program)].as_ref(), &answer)) => {
                    self.discard(number, hash).await;
                    // Nothing changed anywhere: the revision before is in force as it was, and is renewed again.
                    if let Some((revision, hash)) = renewed { self.grant(revision, &hash) }
                    return Done(Applied::Refused)
                }
                Some(answer) if late(&answer, number, hash) => return Switched::Late,
                other => {
                    let said = match &other { None => "no answer to the switch".to_owned(), Some(Answer { refused: Some(why), .. }) => format!("{why:?}"), Some(_) => "does not run it after the switch".to_owned() };
                    stopped_at(number, hash, "is switched to in part or nowhere", asked, [Program::Postfix, Program::Dovecot, Program::Rspamd].map(|one| if one == program { said.clone() } else { "-".to_owned() }));
                    return Done(Applied::Pending)
                }
            }
        }
        let reports = self.reports().await;
        if reports.iter().all(|state| state.as_ref().is_some_and(|state| runs(state, number, hash))) {
            // Renewed only while nothing is owed (`Lease::renewable`), whatever happened meanwhile.
            self.grant(number, hash);
            last().clear();
            Done(Applied::Active)
        } else if reports.iter().all(|state| state.as_ref().is_some_and(|state| runs(state, number, hash) || stopped(state, number, hash))) {
            // Every program took it, and one that took it first was stopped while the others were asked.
            Switched::Late
        } else {
            stopped_at(number, hash, "does not run everywhere after the switch", asked, reports.each_ref().map(|state| match state {
                None => "no answer".to_owned(), Some(state) => if runs(state, number, hash) { "runs it" } else { "does not run it" }.to_owned() }));
            Done(Applied::Pending)
        }
    }

    /// All three programs run this revision: Mail renews it, in loops that start with the first one.
    pub fn grant(&self, number: u64, hash: &str) {
        self.lease.grant(number, hash);
        self.lease.keep(&self.link);
    }
}

/// What one round of a switch came to.
enum Switched { Done(Applied), Late }

/// The program is stopped with this revision in force and whole: what an agent reports when the lease ran out.
fn stopped(state: &State, number: u64, hash: &str) -> bool {
    !state.running && state.intact && state.current.as_ref().is_some_and(|current| current.revision == number && current.hash == hash)
}
/// Whether an agent's answer to a switch says that only time was short: it took the revision and its program is
/// stopped, or the switch reached it when the lease it brings was over and it moved nothing (`Why::NotInForce`).
fn late(answer: &Answer, number: u64, hash: &str) -> bool {
    match answer.refused { None => stopped(&answer.state, number, hash), Some(why) => why == wire::Why::NotInForce }
}

/// The last line of `stopped_at`; empty once a revision is in force.
static LAST: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());
fn last() -> std::sync::MutexGuard<'static, String> { LAST.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) }

/// Writes which program kept a revision from going on, and how long that took. No address, no name, no content. Mail
/// asks for a pending revision again every few seconds while an agent is out of reach: the same line is written once.
/// A change that is staged anew has a number of its own, and a line of its own.
fn stopped_at(number: u64, hash: &str, what: &str, since: std::time::Instant, [transport, store, filter]: [String; 3]) {
    let line = format!("engine a: revision {number} {} {what}: transport: {transport}, store: {store}, filter: {filter}", hash.get(..8).unwrap_or(hash));
    let mut last = last();
    if *last != line { eprintln!("{line} (after {} ms)", since.elapsed().as_millis()); *last = line }
}

/// Where a program's report is in `Binding::reports`: transport, store, filter.
fn slot(program: Program) -> usize { match program { Program::Postfix => 0, Program::Dovecot => 1, Program::Rspamd => 2 } }

/// Whether the first program's refusal to switch left everything as it was, so that the revision can be discarded and
/// reported as refused. Not assumed: the agent must say that the program did not take the revision and is back on the
/// one before (or that the revision was not there to switch to), and must report, affirmatively, what it reported
/// before: the same revision loaded and linked, its files intact and the program running; or, as before, nothing
/// loaded. Anything else (the return to the revision before failed, the agent could not say) leaves the revision
/// pending and the part unhealthy.
pub fn nothing_changed(before: Option<&State>, answer: &Answer) -> bool {
    let (Some(before), after) = (before, &answer.state) else { return false };
    matches!(answer.refused, Some(wire::Why::NotLoaded | wire::Why::NotStaged | wire::Why::HashMismatch))
        && after.loaded == before.loaded && after.current == before.current && after.running == before.running
        && match &after.loaded { Some(loaded) => runs(after, loaded.revision, &loaded.hash), None => true }
}

/// Whether a switch to this revision makes a program read its configuration again. It does not when the program's own
/// part of the revision (`Revision::hash_of`) is the one the agent reports in force with its files intact: then the
/// agent moves the link and leaves the program alone. The agent decides by the same rule on what it holds. The agent
/// of the store goes further, which this does not say: it also leaves the store alone when the part differs only in
/// files the store reads at each use (PRD 0093, piece 8c-5).
pub fn reloads(state: &State, revision: &Revision, program: Program) -> bool {
    !(state.running && state.intact && state.loaded.is_some() && state.loaded == state.current
        && state.loaded.as_ref().is_some_and(|loaded| loaded.part == revision.hash_of(program)))
}

/// Whether an agent's report says its program runs this revision: alive, loaded, and the files in force unchanged.
pub fn runs(state: &State, number: u64, hash: &str) -> bool {
    state.running && state.intact && state.loaded.is_some() && state.loaded == state.current
        && state.loaded.as_ref().is_some_and(|loaded| loaded.revision == number && loaded.hash == hash)
}

/// Whether a revision was staged, and if not, whether that is the engine's definite answer to the revision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Staged {
    /// Every agent holds it.
    Everywhere,
    /// The revision itself is refused, for good, and nothing was switched anywhere: Mail's own reader found an
    /// identifier outside the rendering allow-list before any agent was asked, or every agent answered and each one
    /// that does not hold it says that its program's own checker refused it. Asked again with the same content the
    /// answer is the same.
    Refused,
    /// Not staged, and that says nothing about the revision: an agent was not reached, or refused for another reason
    /// (it could not write its volume, the files were not the ones the hash names).
    Not,
}

/// What three answers to a staging amount to (`Binding::stage_asked`). In doubt it is `Not`: one agent that was not
/// reached, or one refusal that is not the checker's, and nothing is said about the revision.
pub fn staged_by(answers: [Option<Option<wire::Why>>; 3]) -> Staged {
    if answers.iter().all(|answer| *answer == Some(None)) { return Staged::Everywhere }
    if answers.iter().all(|answer| matches!(answer, Some(None | Some(wire::Why::CheckRefused)))) { Staged::Refused } else { Staged::Not }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Applied {
    /// All three programs run it.
    Active,
    /// Staged everywhere, in force on some. Never reported as active.
    Pending,
    /// Refused before anything switched: the revision before is in force everywhere.
    Refused,
    /// No agent was asked: a withdrawal of access is owed, and this revision does not carry it. Nothing changed.
    Withheld,
}

#[cfg(test)]
mod tests {
    use super::*;
    use wire::{Named, Why};

    fn named(revision: u64) -> Named { Named { revision, hash: format!("{revision:064x}"), part: format!("{:064x}", revision + 100) } }
    fn state(loaded: Option<u64>, current: Option<u64>, running: bool, intact: bool) -> State {
        State { protocol: wire::PROTOCOL, program: "dovecot".into(), running, loaded: loaded.map(named), current: current.map(named), intact, staged: Vec::new(), reads: 1, leased: running, lapses: 0, fence: 0 }
    }
    fn answer(refused: Option<Why>, state: State) -> Answer { Answer { refused, ..Answer::of(state) } }

    /// Issue 111: another connection is started beside one that does not stand, and at once after one that was lost; the
    /// first that stands is used. A definite failure is not tried again, but does not end the wait for one that is
    /// still being made.
    #[tokio::test]
    async fn another_connection_is_started_beside_one_that_does_not_stand_and_a_failure_is_an_answer() {
        /// Each connection by its number: when it ends, in milliseconds, and how. None: never.
        async fn run(connections: [Option<(u64, Attempt<()>)>; 3]) -> (Option<usize>, usize, Duration) {
            let left = std::sync::Mutex::new(connections.into_iter().enumerate());
            let began = std::time::Instant::now();
            let made = made(|| {
                let (number, connection) = left.lock().expect("the connections").next().expect("a fourth connection was started");
                async move {
                    let Some((after, how)) = connection else { return std::future::pending().await };
                    tokio::time::sleep(Duration::from_millis(after)).await;
                    match how { Attempt::Stands(()) => Attempt::Stands(number + 1), Attempt::Lost => Attempt::Lost, Attempt::Failed => Attempt::Failed }
                }
            }).await;
            (made, 3 - left.into_inner().expect("the connections").count(), began.elapsed())
        }
        let stands = |after| Some((after, Attempt::Stands(())));
        let (lost, failed) = (|after| Some((after, Attempt::Lost)), |after| Some((after, Attempt::Failed)));
        let (silent, slow, refused, late, both, third, unreachable, gone) = tokio::join!(
            run([None, stands(50), None]), run([stands(1_200), stands(1_200), stands(1_200)]), run([failed(0), None, None]),
            run([failed(1_200), stands(500), None]), run([failed(1_200), failed(500), None]), run([None, None, stands(2_500)]),
            run([lost(300), lost(300), stands(50)]), run([lost(10), lost(10), lost(10)]));
        let in_time = super::super::lease::RENEW_WITHIN;
        assert_eq!((silent.0, silent.1), (Some(2), 2));
        assert!(silent.2 < in_time, "a renewal had no time left after a connection without an answer");
        assert_eq!((slow.0, slow.1), (Some(1), 2), "a handshake that is slow each time");
        assert!(slow.2 < in_time, "a renewal had no time left after a slow handshake");
        assert_eq!((refused.0, refused.1), (None, 1), "a definite failure was asked again");
        assert_eq!((late.0, late.1), (Some(2), 2), "a late failure ended the wait for the other connection");
        assert_eq!((both.0, both.1), (None, 2));
        assert_eq!((third.0, third.1), (Some(3), 3));
        assert_eq!((unreachable.0, unreachable.1), (Some(3), 3), "a lost connection was taken for an answer");
        assert!(unreachable.2 < Duration::from_secs(1), "a lost connection was not followed by another at once");
        assert_eq!((gone.0, gone.1), (None, 3));
    }

    /// A revision is refused for good only when every agent answered and each refusal is its program's checker's.
    #[test]
    fn a_staging_is_a_definite_refusal_only_when_every_agent_answered_and_only_checkers_refused() {
        let (held, checker) = (Some(None), Some(Some(Why::CheckRefused)));
        assert_eq!(staged_by([held, held, held]), Staged::Everywhere);
        for refused in [[checker, held, held], [held, checker, held], [held, held, checker], [checker, checker, checker]] { assert_eq!(staged_by(refused), Staged::Refused, "{refused:?}") }
        // An agent that was not reached, alone or beside a checker's refusal.
        for unknown in [[None, held, held], [held, None, held], [None, None, None], [checker, None, held], [None, checker, checker]] { assert_eq!(staged_by(unknown), Staged::Not, "{unknown:?}") }
        // Every other refusal of an agent, alone or beside a checker's refusal: the volume, the hash, the request.
        for why in [Why::Malformed, Why::NotThisProgram, Why::HashMismatch, Why::Unsafe, Why::NotStaged, Why::InForce, Why::NotLoaded, Why::NotRestored, Why::NotInForce, Why::Fenced, Why::NotNoted, Why::Busy, Why::Failed] {
            assert_eq!(staged_by([Some(Some(why)), held, held]), Staged::Not, "{why:?}");
            assert_eq!(staged_by([checker, Some(Some(why)), held]), Staged::Not, "{why:?} beside a checker's refusal");
        }
    }

    /// A revision refused for good is a refusal of the change only when the model before it is the revision in force,
    /// and never for a withdrawal of access.
    #[test]
    fn a_refused_staging_is_a_refusal_of_the_change_only_beside_a_revision_in_force_and_never_for_a_withdrawal() {
        assert!(super::super::definite(true, false));
        for (alone, withdrawing) in [(false, false), (true, true), (false, true)] { assert!(!super::super::definite(alone, withdrawing), "{alone} {withdrawing}") }
    }

    /// Finding A of the review of PR 46: a first program that refuses a switch means "nothing changed" only when its
    /// agent confirms the revision before, loaded, linked, intact and running.
    #[test]
    fn a_first_refusal_means_nothing_changed_only_when_the_agent_confirms_the_revision_before() {
        let before = state(Some(4), Some(4), true, true);
        assert!(nothing_changed(Some(&before), &answer(Some(Why::NotLoaded), state(Some(4), Some(4), true, true))));
        assert!(nothing_changed(Some(&before), &answer(Some(Why::NotStaged), state(Some(4), Some(4), true, true))));
        // The first revision of a volume: nothing was loaded before, and nothing is now.
        assert!(nothing_changed(Some(&state(None, None, false, false)), &answer(Some(Why::NotLoaded), state(None, None, false, false))));
        for (what, after) in [
            ("the return to the revision before failed", answer(Some(Why::NotRestored), state(None, Some(4), true, true))),
            ("the agent names the cause as a failure of its own", answer(Some(Why::Failed), state(Some(4), Some(4), true, true))),
            ("nothing is reported as loaded", answer(Some(Why::NotLoaded), state(None, Some(4), true, true))),
            ("the link names the new revision", answer(Some(Why::NotLoaded), state(Some(4), Some(5), true, true))),
            ("the new revision is loaded", answer(Some(Why::NotLoaded), state(Some(5), Some(5), true, true))),
            ("the program is not running", answer(Some(Why::NotLoaded), state(Some(4), Some(4), false, true))),
            ("the files in force are not the staged ones", answer(Some(Why::NotLoaded), state(Some(4), Some(4), true, false))),
            ("the switch was not refused", answer(None, state(Some(4), Some(4), true, true))),
        ] {
            assert!(!nothing_changed(Some(&before), &after), "{what}");
        }
        assert!(!nothing_changed(None, &answer(Some(Why::NotLoaded), state(Some(4), Some(4), true, true))), "the agent did not report before the switch");
    }
}
