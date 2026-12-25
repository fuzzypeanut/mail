//! The revision protocol, Mail's side (PRD 0093, "Configuration is generated only by Mail", steps 4 to 6; E-7).
//!
//! Mail renders a revision and hands each agent its program's files. An agent checks them (the hash, the paths, and
//! the program's own checker inside the workload) and stages them. Only when all three have staged the revision is any
//! of them asked to switch: store, filter, transport, one after the other. A revision that an agent refuses to stage
//! is discarded everywhere and the one before stays in force. A switch that does not finish everywhere leaves the
//! revision pending: Mail does not go back on its own (owner decision 15), reports each part as it is, and tries again.
//! A revision is active only when every agent reports that its program loaded it, with the same number and hash.

use std::{net::IpAddr, path::Path, sync::Arc, time::Duration};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use rustls::{ClientConfig, RootCertStore, pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject}};
use serde::Deserialize;
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::TcpStream};
use tokio_rustls::TlsConnector;
use crate::engine::Domain;
use super::{allowed, render::{Deployment, Host, Program, Revision}, wire::{self, Answer, Request, State}};

/// The order of a switch. The store first, so that a mailbox exists before the transport takes mail for it.
pub const ORDER: [Program; 3] = [Program::Dovecot, Program::Rspamd, Program::Postfix];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BindingFile { version: u32, hostname: String, transport: String, store: String, filter: String, resolver: IpAddr }

/// The operator's binding of Mail to one Engine A deployment: what the server is called, the names of the three
/// workloads on the private network, the resolver, and the certificates of the control link. Operator configuration,
/// never a setting. The ports are fixed (`wire::PORT`, `render::ports`).
pub struct Binding {
    pub deployment: Deployment,
    /// For the agents: the CA that issued their certificates, and Mail's own certificate and key.
    control: Arc<ClientConfig>,
    /// For the engine's own TLS listeners (submission and IMAP), as any client verifies them.
    pub mail: Arc<ClientConfig>,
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
            filter: host(&file.filter)?, resolver: file.resolver };
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let chain = CertificateDer::pem_file_iter(directory.join("client-cert.pem")).map_err(|_| wrong())?.collect::<Result<Vec<_>, _>>().map_err(|_| wrong())?;
        let key = PrivateKeyDer::from_pem_file(directory.join("client-key.pem")).map_err(|_| wrong())?;
        let control = ClientConfig::builder_with_provider(provider.clone()).with_protocol_versions(&[&rustls::version::TLS13]).map_err(|_| wrong())?
            .with_root_certificates(roots(&directory.join("agent-ca.pem")).map_err(|_| wrong())?).with_client_auth_cert(chain, key).map_err(|_| wrong())?;
        let mail = ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions().map_err(|_| wrong())?
            .with_root_certificates(roots(&directory.join("engine-ca.pem")).map_err(|_| wrong())?).with_no_client_auth();
        Ok(Binding { deployment, control: Arc::new(control), mail: Arc::new(mail) })
    }

    pub fn host(&self, program: Program) -> &str {
        match program { Program::Postfix => self.deployment.transport.as_str(), Program::Dovecot => self.deployment.store.as_str(), Program::Rspamd => self.deployment.filter.as_str() }
    }

    /// One request to one agent. None: the agent was not reached, or what came back is not an answer of that agent.
    pub async fn ask(&self, program: Program, request: &Request, wait: Duration) -> Option<Answer> {
        let exchange = async {
            let tcp = TcpStream::connect((self.host(program), wire::PORT)).await.ok()?;
            let name = ServerName::try_from(wire::agent_name(program.directory())).ok()?;
            let mut stream = TlsConnector::from(self.control.clone()).connect(name, tcp).await.ok()?;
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

    /// What each agent reports, in the order transport, store, filter.
    pub async fn reports(&self) -> [Option<State>; 3] {
        let ask = |program| async move { self.ask(program, &Request::Report {}, Duration::from_secs(10)).await.map(|answer| answer.state) };
        let (transport, store, filter) = tokio::join!(ask(Program::Postfix), ask(Program::Dovecot), ask(Program::Rspamd));
        [transport, store, filter]
    }

    pub(super) async fn stage(&self, program: Program, number: u64, hash: &str, revision: &Revision) -> bool {
        let files = revision.of(program).map(|(path, bytes)| wire::File { path: path.to_owned(), content: STANDARD.encode(bytes) }).collect();
        let request = Request::Stage { revision: number, hash: hash.to_owned(), part: revision.hash_of(program), files };
        self.ask(program, &request, Duration::from_secs(120)).await.is_some_and(|answer| answer.refused.is_none())
    }

    /// Removes a staged revision wherever it is not in force.
    pub async fn discard(&self, number: u64, hash: &str) {
        let request = Request::Discard { revision: number, hash: hash.to_owned() };
        tokio::join!(self.ask(Program::Postfix, &request, Duration::from_secs(20)), self.ask(Program::Dovecot, &request, Duration::from_secs(20)),
            self.ask(Program::Rspamd, &request, Duration::from_secs(20)));
    }

    /// Stages a revision everywhere and, only then, switches to it.
    pub async fn apply(&self, number: u64, revision: &Revision) -> Applied {
        let hash = revision.hash();
        // E-4: nothing that sets or names an identifier outside the rendering allow-list leaves Mail. The agents'
        // checkers and the reader of CI come after this, not instead of it.
        let outside = allowed::outside(revision);
        if !outside.is_empty() {
            // The count only: a reason quotes the line it could not read, and a line can hold an address.
            eprintln!("engine a: revision {number} is not staged: {} departures from the rendering allow-list", outside.len());
            return Applied::Refused
        }
        let (transport, store, filter) = tokio::join!(self.stage(Program::Postfix, number, &hash, revision), self.stage(Program::Dovecot, number, &hash, revision),
            self.stage(Program::Rspamd, number, &hash, revision));
        if !(transport && store && filter) {
            self.discard(number, &hash).await;
            return Applied::Refused
        }
        self.switch(number, &hash, true).await
    }

    /// Takes up a revision that was left pending: it is staged again wherever it is not there whole (an agent that was
    /// stopped while it wrote it, a volume that was replaced), which changes nothing where it is, and then switched
    /// wherever it is not in force. Nothing is discarded: a program may run it already.
    pub async fn resume(&self, number: u64, revision: &Revision) -> Applied {
        let hash = revision.hash();
        if !allowed::outside(revision).is_empty() { return Applied::Pending }
        let (transport, store, filter) = tokio::join!(self.stage(Program::Postfix, number, &hash, revision), self.stage(Program::Dovecot, number, &hash, revision),
            self.stage(Program::Rspamd, number, &hash, revision));
        if !(transport && store && filter) { return Applied::Pending }
        self.switch(number, &hash, false).await
    }

    /// Switches the programs that do not run a staged revision yet. `untouched`: no program was asked to switch to
    /// it before, so a first program that keeps the revision before means nothing changed anywhere.
    pub async fn switch(&self, number: u64, hash: &str, untouched: bool) -> Applied {
        let request = Request::Switch { revision: number, hash: hash.to_owned() };
        // What every agent reports before anything is asked to switch: a refusal of the first program counts as
        // "nothing changed" only against this.
        let before = if untouched { Some(self.reports().await) } else { None };
        for (index, program) in ORDER.into_iter().enumerate() {
            match self.ask(program, &request, Duration::from_secs(90)).await {
                Some(answer) if answer.refused.is_none() && runs(&answer.state, number, hash) => {}
                Some(answer) if index == 0 && before.as_ref().is_some_and(|before| nothing_changed(before[slot(program)].as_ref(), &answer)) => {
                    self.discard(number, hash).await;
                    return Applied::Refused
                }
                _ => return Applied::Pending,
            }
        }
        if self.reports().await.iter().all(|state| state.as_ref().is_some_and(|state| runs(state, number, hash))) { Applied::Active } else { Applied::Pending }
    }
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
/// agent moves the link and leaves the program alone. The agent decides by the same rule on what it holds.
pub fn reloads(state: &State, revision: &Revision, program: Program) -> bool {
    !(state.running && state.intact && state.loaded.is_some() && state.loaded == state.current
        && state.loaded.as_ref().is_some_and(|loaded| loaded.part == revision.hash_of(program)))
}

/// Whether an agent's report says its program runs this revision: alive, loaded, and the files in force unchanged.
pub fn runs(state: &State, number: u64, hash: &str) -> bool {
    state.running && state.intact && state.loaded.is_some() && state.loaded == state.current
        && state.loaded.as_ref().is_some_and(|loaded| loaded.revision == number && loaded.hash == hash)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Applied {
    /// All three programs run it.
    Active,
    /// Staged everywhere, in force on some. Never reported as active.
    Pending,
    /// Refused before anything switched: the revision before is in force everywhere.
    Refused,
}

#[cfg(test)]
mod tests {
    use super::*;
    use wire::{Named, Why};

    fn named(revision: u64) -> Named { Named { revision, hash: format!("{revision:064x}"), part: format!("{:064x}", revision + 100) } }
    fn state(loaded: Option<u64>, current: Option<u64>, running: bool, intact: bool) -> State {
        State { protocol: wire::PROTOCOL, program: "dovecot".into(), running, loaded: loaded.map(named), current: current.map(named), intact, staged: Vec::new(), reads: 1 }
    }
    fn answer(refused: Option<Why>, state: State) -> Answer { Answer { refused, state, sessions: None, sign_in: None, queued: None } }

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
