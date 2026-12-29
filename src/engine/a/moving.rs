//! Installations of Engine A as `hosting::moves` needs them (PRD 0093, "Moving a domain between engines"; E-25 and
//! E-30 to E-33). `Between` holds the adapters of the installations a domain can move between, each by its name.
//!
//! - **Told and confirmed** (`placed`). The adapter reads Mail's tables again, gives every agent the number they have
//!   now, and puts in force what they render to. A closed domain is confirmed only when the store reports no session
//!   of any of its mailboxes and would take no sign-in, and the transport has no process left that began its work
//!   under an earlier revision: no session that could still bring a message, and no delivery under way.
//! - **Copied** (`copied`). The two stores' own synchronization, one mailbox at a time. The installations do not reach
//!   each other: Mail hands what one side writes to the other, and reads none of it.
//! - **Read** (`contents`). Each store reads its own mailbox, message by message, whatever the copy said.
//! - **The queue** (`waiting`, `carried`, `cleared`). A recipient that may have been delivered is never called
//!   certain. A message for a mailbox goes to the target's store as its own transport delivers it, with the verdict
//!   the source's filter gave; a member's message to somebody elsewhere is submitted at the target as that member.

use std::{collections::BTreeSet, sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio_rustls::client::TlsStream;
use tokio::net::TcpStream;
use uuid::Uuid;
use crate::{engine::{Address, MailboxId, Refusal}, hosting::moves::{self, Carried, Contents, Installations, Moving, Settled, Standing, Waiting}, net::Provider};
use super::{EngineA, mailer, render::{INTERNAL_DOMAIN, Program, SENDER_DOMAIN, ports}, revision, wire::{self, Delivered, Piece, Pieces, Request}};

/// The header that carries a delivery ID with a message that is handed over.
pub const DELIVERY: &str = "X-FP-Delivery-ID";
/// How long an installation has to confirm a closed domain. What the transport delivers slowly can take longer: then
/// the move stops where it is, and is asked to go on.
const CLOSED_WITHIN: Duration = Duration::from_secs(90);
/// A copy in which nothing moves for this long is given up. The agents give up at the same time.
const QUIET_WITHIN: Duration = Duration::from_secs(120);
/// For a store to read one mailbox whole.
const READ_WITHIN: Duration = Duration::from_secs(3_600);

/// The installations, each with the destination the operator approved for Mail's own client, if there is one.
pub struct Between { installations: Vec<(Arc<EngineA>, Option<Provider>)> }
impl Between {
    pub fn new(installations: Vec<(Arc<EngineA>, Option<Provider>)>) -> Between { Between { installations } }
    fn at(&self, name: &str) -> Result<&EngineA, Refusal> { self.installations.iter().find(|(engine, _)| engine.installation == name).map(|(engine, _)| engine.as_ref()).ok_or(Refusal::Unavailable) }
}

impl Installations for Between {
    fn knows(&self, installation: &str) -> bool { self.at(installation).is_ok() }
    fn provider(&self, installation: &str) -> Option<Provider> { self.installations.iter().find(|(engine, _)| engine.installation == installation).and_then(|(_, provider)| provider.clone()) }
    fn placed<'a>(&'a self, installation: &'a str, moving: &'a Moving) -> moves::Answer<'a, Standing> { Box::pin(async move { self.at(installation)?.placed(moving).await }) }
    fn copied<'a>(&'a self, from: &'a str, to: &'a str, _moving: &'a Moving, mailbox: Uuid, anew: bool) -> moves::Answer<'a, bool> {
        Box::pin(async move { copied(self.at(from)?, self.at(to)?, mailbox, anew).await })
    }
    fn contents<'a>(&'a self, installation: &'a str, _moving: &'a Moving, mailbox: Uuid) -> moves::Answer<'a, Contents> {
        Box::pin(async move {
            let answer = self.at(installation)?.binding.ask(Program::Dovecot, &Request::Contents { mailbox: mailbox.as_hyphenated().to_string() }, READ_WITHIN).await;
            answer.filter(|answer| answer.refused.is_none()).and_then(|answer| answer.contents).and_then(read).ok_or(Refusal::Unavailable)
        })
    }
    fn waiting<'a>(&'a self, installation: &'a str, moving: &'a Moving) -> moves::Answer<'a, Vec<Waiting>> {
        Box::pin(async move {
            let engine = self.at(installation)?;
            let mailboxes = engine.mailboxes_of(moving).await?;
            Ok(engine.queued().await?.iter().flat_map(|message| outstanding(message, &mailboxes).0).collect())
        })
    }
    fn carried<'a>(&'a self, from: &'a str, to: &'a str, moving: &'a Moving, waiting: &'a Waiting, delivery: Uuid) -> moves::Answer<'a, Carried> {
        Box::pin(async move { carried(self.at(from)?, self.at(to)?, moving, waiting, delivery).await })
    }
    fn cleared<'a>(&'a self, installation: &'a str, moving: &'a Moving, settled: &'a Settled) -> moves::Answer<'a, ()> {
        Box::pin(async move {
            let engine = self.at(installation)?;
            let mailboxes = engine.mailboxes_of(moving).await?;
            let queue = engine.queued().await?;
            // Gone already: nothing is left to do.
            let Some(message) = queue.iter().find(|one| one.message == settled.queue && one.arrived == settled.arrived) else { return Ok(()) };
            let (ours, others) = outstanding(message, &mailboxes);
            // Another domain's recipient still waits in the same message, and the transport can not take single
            // recipients out: the message stays as it is until that one is over, and the move goes on afterwards.
            if others > 0 { return Err(Refusal::Deferred) }
            let (message, arrived) = (settled.queue.clone(), settled.arrived);
            let request = if ours.iter().all(|one| settled.over.contains(&one.hash())) { Request::Remove { message, arrived } } else { Request::Hold { message, arrived } };
            engine.binding.ask(Program::Postfix, &request, Duration::from_secs(60)).await.filter(|answer| answer.refused.is_none()).map(|_| ()).ok_or(Refusal::Unavailable)
        })
    }
}

impl EngineA {
    /// The installation is configured from Mail's tables as they are now, and says what it does with the domain.
    async fn placed(&self, moving: &Moving) -> Result<Standing, Refusal> {
        let until = tokio::time::Instant::now() + CLOSED_WITHIN;
        loop {
            // What Mail's tables say, in force on all three programs. A revision is put in force only when it is not.
            let (closed, fence, users) = {
                let mut inner = self.inner.lock().await;
                self.reread(&mut inner);
                self.ready(&mut inner, false).await?;
                let own = inner.model.organizations.get(&moving.organization).ok_or(Refusal::Unavailable)?;
                let hosted = own.domains.iter().find(|(domain, _)| domain.as_str() == moving.name).map(|(_, hosted)| hosted).ok_or(Refusal::Unavailable)?;
                let users: Vec<String> = own.mailboxes.values().filter(|held| held.address.domain().as_str() == moving.name).map(|held| held.address.as_str().to_owned()).collect();
                (hosted.closed, inner.model.fence, users)
            };
            if !closed { return Ok(Standing { open: true, fence }) }
            // The lock is free here: a revocation does not wait for a session to end or a delivery to finish.
            if self.quiet(&users).await {
                let inner = self.inner.lock().await;
                let reports = self.binding.reports().await;
                let still = inner.ready && inner.pending.is_none() && inner.model.fence == fence && inner.active.as_ref().is_some_and(|(number, hash)|
                    reports.iter().all(|state| state.as_ref().is_some_and(|state| revision::runs(state, *number, hash) && state.fence == fence)));
                if still { return Ok(Standing { open: false, fence }) }
            }
            if tokio::time::Instant::now() >= until { return Err(Refusal::Unavailable) }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    /// Nobody is signed in to any of these mailboxes and nobody could, and the transport does nothing that it began
    /// before it read the revision in force. An agent that does not say so has not said it.
    async fn quiet(&self, users: &[String]) -> bool {
        if self.end_sessions(users).await != Some(0) { return false }
        for user in users {
            let answer = self.binding.ask(Program::Dovecot, &Request::Sessions { user: user.clone() }, Duration::from_secs(20)).await;
            if !answer.is_some_and(|answer| answer.refused.is_none() && answer.sessions == Some(0) && answer.sign_in == Some(false)) { return false }
        }
        self.binding.ask(Program::Postfix, &Request::Draining {}, Duration::from_secs(20)).await.is_some_and(|answer| answer.refused.is_none() && answer.draining == Some(0))
    }

    async fn mailboxes_of(&self, moving: &Moving) -> Result<Vec<(MailboxId, Address)>, Refusal> {
        let inner = self.inner.lock().await;
        let own = inner.model.organizations.get(&moving.organization).filter(|_| inner.ready).ok_or(Refusal::Unavailable)?;
        Ok(own.mailboxes.iter().filter(|(_, held)| held.address.domain().as_str() == moving.name).map(|(id, held)| (*id, held.address.clone())).collect())
    }
    /// The mailbox with this identifier and its address, whichever organization's it is.
    async fn address_of(&self, id: &str) -> Result<Option<(MailboxId, Address)>, Refusal> {
        let inner = self.inner.lock().await;
        if !inner.ready { return Err(Refusal::Unavailable) }
        Ok(inner.model.organizations.values().flat_map(|own| &own.mailboxes).find(|(mailbox, _)| mailbox.0.as_hyphenated().to_string() == id).map(|(mailbox, held)| (*mailbox, held.address.clone())))
    }
    pub(super) async fn queued(&self) -> Result<Vec<wire::Queued>, Refusal> {
        self.binding.ask(Program::Postfix, &Request::Queued {}, Duration::from_secs(90)).await.filter(|answer| answer.refused.is_none()).and_then(|answer| answer.queue).ok_or(Refusal::Unavailable)
    }
}

/// The mailbox an internal address names.
fn internal(address: &str) -> Option<&str> { address.rsplit_once('@').filter(|(_, domain)| *domain == INTERNAL_DOMAIN).map(|(id, _)| id) }

/// The mailbox that sent a message, by the name the queue has for it as a sender. A message that an older configuration
/// took names it as it names a recipient.
fn sending(address: &str) -> Option<&str> { address.rsplit_once('@').filter(|(_, domain)| [SENDER_DOMAIN, INTERNAL_DOMAIN].contains(domain)).map(|(id, _)| id) }

/// The recipients of a message in the queue that belong to the moved domain, and the number of those that do not: a
/// mailbox of it, or a recipient elsewhere when one of its members sent the message. The queue names a member who
/// sent, like one who receives, by the mailbox's identifier (piece 8c-31); a bare address is no member's.
fn outstanding(message: &wire::Queued, mailboxes: &[(MailboxId, Address)]) -> (Vec<Waiting>, usize) {
    let moved = |id: &str| mailboxes.iter().any(|(mailbox, _)| mailbox.0.as_hyphenated().to_string() == id);
    let sent = sending(&message.sender).is_some_and(moved);
    let (ours, others): (Vec<&wire::Outstanding>, Vec<&wire::Outstanding>) = message.recipients.iter().partition(|recipient| internal(&recipient.address).map_or(sent, moved));
    (ours.into_iter().map(|one| Waiting { queue: message.message.clone(), arrived: message.arrived, recipient: one.address.clone(), certain: one.certain }).collect(), others.len())
}

/// What a store said of a mailbox, in the form of the comparison. None: it names something twice or names no folder.
fn read(contents: wire::Contents) -> Option<Contents> {
    let names: Vec<String> = contents.folders.iter().map(|folder| folder.name.clone()).collect();
    let mut read = Contents::default();
    for folder in contents.folders {
        let status = folder.status.map(|status| moves::FolderStatus { validity: status.validity, next: status.next, count: status.count });
        let kept = moves::Folder { subscribed: folder.subscribed, special_use: folder.special_use.into_iter().collect(), status };
        if read.folders.insert(folder.name, kept).is_some() { return None }
    }
    for message in contents.messages {
        let (flags, keywords): (BTreeSet<String>, BTreeSet<String>) = message.flags.into_iter().partition(|flag| flag.starts_with('\\'));
        let mut content = [0u8; 32];
        if !wire::is_hash(&message.content) { return None }
        for (byte, digits) in content.iter_mut().zip(message.content.as_bytes().chunks(2)) { *byte = u8::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok()?; }
        let kept = moves::Message { flags, keywords, received: message.received, size: message.size, content };
        if read.messages.insert((names.get(message.folder as usize)?.clone(), message.uid), kept).is_some() { return None }
    }
    Some(read)
}

type Link = TlsStream<TcpStream>;

/// Hands on what one agent sends until it says how its command ended. A side that takes no more is not written to
/// any longer: how both commands ended decides, and not where the bytes stopped.
async fn handed_on(mut from: ReadHalf<Link>, mut to: WriteHalf<Link>) -> Option<i32> {
    let (mut pieces, mut chunk, mut takes) = (Pieces::default(), vec![0u8; 64 * 1024], true);
    loop {
        while let Some(piece) = pieces.next().ok()? {
            if let Piece::Ended(code) = piece { return Some(code) }
            if takes { takes = tokio::time::timeout(QUIET_WITHIN, async { to.write_all(&piece.framed()).await?; to.flush().await }).await.is_ok_and(|written| written.is_ok()); }
        }
        let read = tokio::time::timeout(QUIET_WITHIN, from.read(&mut chunk)).await.ok()?.ok().filter(|read| *read > 0)?;
        pieces.push(&chunk[..read]);
    }
}

async fn copied(from: &EngineA, to: &EngineA, mailbox: Uuid, anew: bool) -> Result<bool, Refusal> {
    let mailbox = mailbox.as_hyphenated().to_string();
    let ended = copy(from, to, &mailbox, anew).await?;
    // The store's command does not get from what the target has to what the source has (the inbox of an older copy that
    // went on by itself, for example, which it would have to delete and can not). Then the copy is made from nothing.
    let ended = if !anew && matches!(ended, (Some(_), Some(code)) if code != 0 && code != 2) { eprintln!("engine a: a copy of a mailbox ended with {ended:?} (source, target) and is made anew"); copy(from, to, &mailbox, true).await? } else { ended };
    match ended {
        (Some(0), Some(0)) => Ok(true),
        // The program's own word for "some changes could not be made, run it again": the mailbox changed meanwhile.
        (Some(_), Some(2)) => Ok(false),
        ended => { eprintln!("engine a: a copy of a mailbox ended with {ended:?} (source, target)"); Err(Refusal::Unavailable) }
    }
}
/// One run of the two stores' commands, and how each ended.
async fn copy(from: &EngineA, to: &EngineA, mailbox: &str, anew: bool) -> Result<(Option<i32>, Option<i32>), Refusal> {
    // The target first: it refuses a mailbox that is open there, and a number that is over.
    let target = to.binding.converse(Program::Dovecot, &Request::Take { mailbox: mailbox.to_owned(), fence: to.binding.fence(), anew }).await.ok_or(Refusal::Unavailable)?;
    let source = from.binding.converse(Program::Dovecot, &Request::Send { mailbox: mailbox.to_owned() }).await.ok_or(Refusal::Unavailable)?;
    let ((source_reads, source_writes), (target_reads, target_writes)) = (tokio::io::split(source), tokio::io::split(target));
    Ok(tokio::join!(handed_on(source_reads, target_writes), handed_on(target_reads, source_writes)))
}

async fn carried(from: &EngineA, to: &EngineA, moving: &Moving, waiting: &Waiting, delivery: Uuid) -> Result<Carried, Refusal> {
    // Until the message is on its way to the target nothing can have happened there.
    let sender = match from.queued().await { Ok(queue) => queue.into_iter().find(|one| one.message == waiting.queue && one.arrived == waiting.arrived).map(|one| one.sender), Err(_) => None };
    let content = from.binding.ask(Program::Postfix, &Request::Message { message: waiting.queue.clone() }, Duration::from_secs(90)).await.and_then(|answer| answer.message);
    let (Some(sender), Some(content)) = (sender, content) else { return Ok(Carried::No) };
    // The sender as the transport writes it on the way out: the address of the mailbox that sent it.
    let (author, sender) = match sending(&sender) {
        Some(id) => match from.address_of(id).await? {
            Some((mailbox, address)) => (Some(mailbox), address.as_str().to_owned()),
            // The mailbox is gone and its address may be somebody else's. The message names no sender, and what it
            // was to bring to another server stays here.
            None if internal(&waiting.recipient).is_some() => (None, String::new()),
            None => return Ok(Carried::No),
        },
        None => (None, sender),
    };
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let Ok(content) = STANDARD.decode(content) else { return Ok(Carried::No) };
    let mut message = format!("{DELIVERY}: {delivery}\r\n").into_bytes();
    message.extend_from_slice(&content);
    if let Some(mailbox) = internal(&waiting.recipient) {
        if to.binding.ask(Program::Dovecot, &Request::Report {}, Duration::from_secs(10)).await.is_none() { return Ok(Carried::No) }
        let request = Request::Deliver { mailbox: mailbox.to_owned(), sender, content: STANDARD.encode(message) };
        let Some(answer) = to.binding.ask(Program::Dovecot, &request, Duration::from_secs(240)).await else { return Ok(Carried::Unknown) };
        return Ok(match (answer.refused, answer.delivered) { (Some(_), _) | (None, Some(Delivered::No)) => Carried::No, (None, Some(Delivered::Accepted)) => Carried::Accepted, (None, Some(Delivered::Unknown) | None) => Carried::Unknown })
    }
    let member = to.mailboxes_of(moving).await?.into_iter().find(|(mailbox, _)| Some(*mailbox) == author);
    let (Some((mailbox, address)), Some(keys)) = (member, &to.keys) else { return Ok(Carried::No) };
    let Some(secret) = keys.secret(&moving.organization, mailbox).await else { return Ok(Carried::No) };
    let signed = mailer::SignedIn { tls: &to.binding.mail, server: to.binding.deployment.hostname.as_str(), user: address.as_str(), secret: &secret };
    let step = mailer::Step::default();
    let recipients = [waiting.recipient.as_str()];
    let session = mailer::send_noting(to.binding.host(Program::Postfix), ports::SUBMISSION, Some(signed), to.binding.deployment.hostname.as_str(), Some(address.as_str()), &recipients, &message, &step);
    Ok(match tokio::time::timeout(super::HAND_OVER, session).await {
        Ok(Ok(sent)) if sent.data.as_ref().is_some_and(mailer::Reply::positive) && sent.recipients.first().is_some_and(mailer::Reply::positive) => Carried::Accepted,
        Ok(Ok(_)) => Carried::No,
        // The session broke, or gave no answer. Only from the end of the message on can the target have taken it.
        _ if step.sending() => Carried::Unknown,
        _ => Carried::No,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a member of the moved domain sent is found by the mailbox, and an address alone is nobody's.
    #[test]
    fn a_message_is_the_moved_domains_by_the_mailbox_that_sent_it() {
        let (own, other) = (Uuid::new_v4(), Uuid::new_v4());
        let mailboxes = [(MailboxId(own), Address::parse("olivia@moved.test").expect("an address"))];
        let within = |id: Uuid| format!("{id}@{INTERNAL_DOMAIN}");
        let by = |id: Uuid| format!("{id}@{SENDER_DOMAIN}");
        let count = |sender: &str, recipients: &[String]| {
            let message = wire::Queued { message: "4B1".into(), on_hold: false, arrived: 1, sender: sender.into(), recipients: recipients.iter().map(|to| wire::Outstanding { address: to.clone(), certain: true }).collect() };
            let (ours, others) = outstanding(&message, &mailboxes);
            (ours.len(), others)
        };
        let outside = "someone@peer.test".to_owned();
        assert_eq!(count(&within(own), &[outside.clone(), within(own), within(other)]), (2, 1));
        assert_eq!(count(&within(other), &[outside.clone(), within(own)]), (1, 1));
        assert_eq!(count(&by(own), &[outside.clone(), within(own), within(other)]), (2, 1));
        assert_eq!(count(&by(other), &[outside.clone(), within(own)]), (1, 1));
        assert_eq!((sending(&by(own)), internal(&by(own))), (Some(&own.to_string()[..]), None), "the name of a sender is not a recipient's");
        for sender in ["olivia@moved.test", "peer@peer.test", ""] { assert_eq!(count(sender, &[outside.clone(), within(own)]), (1, 1), "{sender}") }
    }
}
