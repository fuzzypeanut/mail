//! IMAP adapter over `async-imap` with pinned, policy-checked TLS connections.

use std::{collections::HashSet, future::Future, time::Duration};
use async_imap::{Client, types::{Fetch, Flag, NameAttribute}};
use futures::TryStreamExt;
use std::{pin::Pin, task::{Context, Poll, ready}};
use tokio::{io::{AsyncRead, AsyncWrite, ReadBuf}, net::TcpStream, time::timeout};
use tokio_rustls::client::TlsStream;
use crate::{net::{self, Endpoint, Failure, Policy, Security}, secret::Credential};

pub type Session = async_imap::Session<Parts<TlsStream<TcpStream>>>;
pub const COMMAND_TIMEOUT: Duration = Duration::from_secs(60);

pub struct Login<'a> {
    pub provider: &'a str,
    pub endpoint: Endpoint,
    pub username: &'a str,
    pub credential: &'a Credential,
}

pub struct Connection {
    pub session: Session,
    pub condstore: bool,
    pub move_supported: bool,
    pub uidplus: bool,
}

async fn within<T>(future: impl Future<Output = Result<T, async_imap::error::Error>>) -> Result<T, Failure> {
    use async_imap::error::Error;
    timeout(COMMAND_TIMEOUT, future).await.map_err(|_| Failure::Timeout)?.map_err(|error| {
        match error {
            // Server responses can include mailbox names but never credentials, which are only sent at login.
            Error::No(_) | Error::Bad(_) => eprintln!("mail imap command failed: {}", error.to_string().chars().take(300).collect::<String>()),
            // The text of another error can have the answer in it, which can be a message.
            _ => eprintln!("mail imap command failed: the connection ended or the answer could not be read"),
        }
        Failure::Protocol
    })
}

pub async fn connect(policy: &Policy, login: Login<'_>) -> Result<Connection, Failure> {
    let (allow_private, tls) = policy.admit(login.provider, &login.endpoint)?;
    let tcp = net::connect(&login.endpoint, allow_private).await?;
    let stream = match login.endpoint.security {
        Security::Tls => net::tls(tcp, &login.endpoint.host, tls).await?,
        Security::Starttls => {
            let mut client = Client::new(tcp);
            timeout(net::CONNECT_TIMEOUT, client.read_response()).await.map_err(|_| Failure::Timeout)?
                .map_err(|_| Failure::Protocol)?.ok_or(Failure::Protocol)?;
            // A server without STARTTLS fails here; there is no plaintext fallback.
            timeout(net::CONNECT_TIMEOUT, client.run_command_and_check_ok("STARTTLS", None)).await
                .map_err(|_| Failure::Timeout)?.map_err(|_| Failure::Tls)?;
            // Any plaintext buffered after the STARTTLS reply is discarded with the client.
            net::tls(client.into_inner(), &login.endpoint.host, tls).await?
        }
    };
    let mut client = Client::new(Parts::new(stream));
    if login.endpoint.security == Security::Tls {
        timeout(net::CONNECT_TIMEOUT, client.read_response()).await.map_err(|_| Failure::Timeout)?
            .map_err(|_| Failure::Protocol)?.ok_or(Failure::Protocol)?;
    }
    let mut session = match timeout(COMMAND_TIMEOUT, client.login(login.username, login.credential.expose())).await {
        Err(_) => return Err(Failure::Timeout),
        Ok(Err((async_imap::error::Error::No(_) | async_imap::error::Error::Bad(_), _))) => return Err(Failure::Authentication),
        Ok(Err(_)) => return Err(Failure::Protocol),
        Ok(Ok(session)) => session,
    };
    let capabilities = within(session.capabilities()).await?;
    Ok(Connection {
        condstore: capabilities.has_str("CONDSTORE"),
        move_supported: capabilities.has_str("MOVE"),
        uidplus: capabilities.has_str("UIDPLUS"),
        session,
    })
}

/// Some servers leave out the space between the name of a part of a message and its content: `BODY[]<0>{12}` instead of
/// `BODY[]<0> {12}`. The parser insists on it, so it is put in while a message is fetched in parts. Everything else passes
/// as it is, and so does all content.
#[derive(Debug)]
pub struct Parts<S> {
    stream: S,
    on: bool,
    /// Bytes of a literal that are still to come.
    literal: usize,
    /// The size of a literal, as far as it was read.
    size: Option<usize>,
    quoted: bool,
    last: u8,
    /// What was read and is not passed on yet.
    ready: Vec<u8>,
}

impl<S> Parts<S> {
    fn new(stream: S) -> Parts<S> { Parts { stream, on: false, literal: 0, size: None, quoted: false, last: 0, ready: Vec::new() } }

    /// From now on, or until now. Only between two commands.
    pub fn expected(&mut self, on: bool) { self.on = on }

    fn pass(&mut self, byte: u8) {
        if self.literal > 0 { self.literal -= 1; self.ready.push(byte); return }
        if !self.quoted && self.last == b'>' && matches!(byte, b'{' | b'"') { self.ready.push(b' ') }
        self.ready.push(byte);
        match byte {
            b'{' if !self.quoted => self.size = Some(0),
            b'0'..=b'9' => self.size = self.size.and_then(|size| size.checked_mul(10)?.checked_add((byte - b'0').into())),
            b'}' | b'\r' => {}
            b'\n' => { self.literal = self.size.take().filter(|_| self.last == b'\r').unwrap_or(0); self.quoted = false }
            _ => { self.size = None; if byte == b'"' && !(self.quoted && self.last == b'\\') { self.quoted = !self.quoted } }
        }
        // An escaped backslash escapes nothing.
        self.last = if byte == b'\\' && self.last == b'\\' { 0 } else { byte };
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Parts<S> {
    fn poll_read(mut self: Pin<&mut Self>, context: &mut Context<'_>, buffer: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        if this.ready.is_empty() {
            if !this.on { return Pin::new(&mut this.stream).poll_read(context, buffer) }
            if this.literal > 0 {
                let count = this.literal.min(buffer.remaining());
                let mut content = ReadBuf::new(buffer.initialize_unfilled_to(count));
                ready!(Pin::new(&mut this.stream).poll_read(context, &mut content))?;
                let count = content.filled().len();
                buffer.advance(count);
                this.literal -= count;
                return Poll::Ready(Ok(()));
            }
            let mut some = [0; 512];
            let mut some = ReadBuf::new(&mut some);
            ready!(Pin::new(&mut this.stream).poll_read(context, &mut some))?;
            for byte in some.filled() { this.pass(*byte) }
        }
        let count = this.ready.len().min(buffer.remaining());
        buffer.put_slice(&this.ready[..count]);
        this.ready.drain(..count);
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Parts<S> {
    fn poll_write(mut self: Pin<&mut Self>, context: &mut Context<'_>, bytes: &[u8]) -> Poll<std::io::Result<usize>> { Pin::new(&mut self.stream).poll_write(context, bytes) }
    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<std::io::Result<()>> { Pin::new(&mut self.stream).poll_flush(context) }
    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<std::io::Result<()>> { Pin::new(&mut self.stream).poll_shutdown(context) }
}

pub struct RemoteFolder {
    pub name: String,
    pub delimiter: Option<String>,
    pub role: Option<&'static str>,
    pub selectable: bool,
}

fn guess_role(name: &str) -> Option<&'static str> {
    let leaf = name.rsplit(['/', '.']).next().unwrap_or(name).to_ascii_lowercase();
    if name.eq_ignore_ascii_case("INBOX") { return Some("inbox") }
    match leaf.as_str() {
        "drafts" | "draft" => Some("drafts"),
        "sent" | "sent items" | "sent messages" | "sent mail" => Some("sent"),
        "archive" | "archives" => Some("archive"),
        "junk" | "spam" | "junk e-mail" | "junk email" => Some("junk"),
        "trash" | "deleted items" | "deleted messages" | "bin" => Some("trash"),
        _ => None,
    }
}

pub async fn folders(connection: &mut Connection) -> Result<Vec<RemoteFolder>, Failure> {
    let names: Vec<_> = within(async {
        connection.session.list(Some(""), Some("*")).await?.try_collect::<Vec<_>>().await
    }).await?;
    let mut folders: Vec<RemoteFolder> = names.iter().take(2000).map(|name| {
        let mut role = None;
        let mut selectable = true;
        for attribute in name.attributes() {
            match attribute {
                NameAttribute::NoSelect => selectable = false,
                NameAttribute::Drafts => role = Some("drafts"),
                NameAttribute::Sent => role = Some("sent"),
                NameAttribute::Archive => role = Some("archive"),
                NameAttribute::Junk => role = Some("junk"),
                NameAttribute::Trash => role = Some("trash"),
                NameAttribute::All => role = Some("all"),
                NameAttribute::Flagged => role = Some("flagged"),
                NameAttribute::Extension(value) if value.eq_ignore_ascii_case("\\NonExistent") => selectable = false,
                _ => {}
            }
        }
        let name_text = name.name().to_owned();
        if name_text.eq_ignore_ascii_case("INBOX") { role = Some("inbox") }
        RemoteFolder { role, selectable, delimiter: name.delimiter().map(str::to_owned), name: name_text }
    }).collect();
    // Use name heuristics only where SPECIAL-USE did not name a role.
    let claimed: HashSet<&'static str> = folders.iter().filter_map(|f| f.role).collect();
    let mut guessed = HashSet::new();
    for folder in &mut folders {
        if folder.role.is_none() {
            if let Some(role) = guess_role(&folder.name).filter(|r| !claimed.contains(r) && !guessed.contains(r)) {
                guessed.insert(role);
                folder.role = Some(role);
            }
        }
    }
    Ok(folders)
}

pub struct Status { pub uidvalidity: u32, pub uidnext: u32, pub messages: u32, pub unseen: u32, pub highest_modseq: Option<u64> }

pub async fn status(connection: &mut Connection, folder: &str) -> Result<Status, Failure> {
    let items = if connection.condstore { "(MESSAGES UIDNEXT UIDVALIDITY UNSEEN HIGHESTMODSEQ)" } else { "(MESSAGES UIDNEXT UIDVALIDITY UNSEEN)" };
    let mailbox = within(connection.session.status(folder, items)).await?;
    Ok(Status {
        uidvalidity: mailbox.uid_validity.ok_or(Failure::Protocol)?,
        uidnext: mailbox.uid_next.unwrap_or(0),
        messages: mailbox.exists,
        unseen: mailbox.unseen.unwrap_or(0),
        highest_modseq: mailbox.highest_modseq,
    })
}

pub struct Selected { pub uidvalidity: u32, pub keywords: bool }

pub async fn select(connection: &mut Connection, folder: &str) -> Result<Selected, Failure> {
    let mailbox = if connection.condstore {
        within(connection.session.select_condstore(folder)).await?
    } else {
        within(connection.session.select(folder)).await?
    };
    Ok(Selected {
        uidvalidity: mailbox.uid_validity.ok_or(Failure::Protocol)?,
        keywords: mailbox.permanent_flags.iter().any(|f| matches!(f, Flag::MayCreate)),
    })
}

pub async fn all_uids(connection: &mut Connection) -> Result<HashSet<u32>, Failure> {
    within(connection.session.uid_search("ALL")).await
}

pub async fn uid_search(connection: &mut Connection, query: &str) -> Result<HashSet<u32>, Failure> {
    within(connection.session.uid_search(query)).await
}

pub fn uid_set(uids: &[u32]) -> String {
    let mut sorted = uids.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut parts: Vec<String> = Vec::new();
    let mut iter = sorted.into_iter().peekable();
    while let Some(start) = iter.next() {
        let mut end = start;
        while iter.peek() == Some(&(end + 1)) { end = iter.next().unwrap_or(end); }
        parts.push(if start == end { start.to_string() } else { format!("{start}:{end}") });
    }
    parts.join(",")
}

pub async fn fetch(connection: &mut Connection, uids: &[u32], items: &str) -> Result<Vec<Fetch>, Failure> {
    if uids.is_empty() { return Ok(Vec::new()) }
    let set = uid_set(uids);
    within(async { connection.session.uid_fetch(&set, items).await?.try_collect::<Vec<_>>().await }).await
}

pub async fn changed_flags(connection: &mut Connection, since: u64) -> Result<Vec<Fetch>, Failure> {
    let query = format!("(UID FLAGS) (CHANGEDSINCE {since})");
    within(async { connection.session.uid_fetch("1:*", &query).await?.try_collect::<Vec<_>>().await }).await
}

pub async fn store(connection: &mut Connection, uids: &[u32], change: &str) -> Result<(), Failure> {
    if uids.is_empty() { return Ok(()) }
    let set = uid_set(uids);
    within(async { connection.session.uid_store(&set, change).await?.try_collect::<Vec<_>>().await }).await.map(|_| ())
}

/// How messages may leave a mailbox once they carry the deleted flag.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Removal {
    /// These messages and no others: UID EXPUNGE, which needs UIDPLUS. Without it the call fails before it changes
    /// anything. For everything Mail does on its own, such as rules and blocked senders.
    Targeted,
    /// Without UIDPLUS, EXPUNGE, which removes every message in the mailbox that is marked deleted, whoever marked it
    /// (RFC 4315, section 2.1). Only for what a member asked for.
    Mailbox,
}

/// Whether the server can remove messages in the way asked for.
fn removable(uidplus: bool, removal: Removal) -> bool { uidplus || removal == Removal::Mailbox }

impl Connection {
    /// Whether a move can take exactly the moved messages out of the source mailbox: with MOVE, or with UID EXPUNGE.
    pub fn moves_exactly(&self) -> bool { self.move_supported || removable(self.uidplus, Removal::Targeted) }
}

/// Move messages. `confirm` runs before each command that changes the server: MOVE, or without it COPY, the deleted flag
/// and the expunge, so that a caller that has lost the right to change the mailbox stops between them. A move that
/// `removal` does not allow on this server fails before the COPY.
pub async fn move_to<F: Future<Output = Result<(), Failure>>>(connection: &mut Connection, uids: &[u32], target: &str, removal: Removal,
    mut confirm: impl FnMut() -> F) -> Result<(), Failure>
{
    if uids.is_empty() { return Ok(()) }
    let set = uid_set(uids);
    if !connection.move_supported && !removable(connection.uidplus, removal) { return Err(Failure::Protocol) }
    confirm().await?;
    if connection.move_supported {
        return within(connection.session.uid_mv(&set, target)).await;
    }
    within(connection.session.uid_copy(&set, target)).await?;
    remove(connection, uids, removal, confirm).await
}

/// What a member asked for: mark deleted and expunge these UIDs, and only these where UIDPLUS allows it.
pub async fn expunge(connection: &mut Connection, uids: &[u32]) -> Result<(), Failure> {
    remove(connection, uids, Removal::Mailbox, || async { Ok(()) }).await
}

/// Mark deleted and expunge exactly these UIDs, running `confirm` before each command. Fails, with nothing changed, on a
/// server without UIDPLUS.
pub async fn delete_confirmed<F: Future<Output = Result<(), Failure>>>(connection: &mut Connection, uids: &[u32],
    confirm: impl FnMut() -> F) -> Result<(), Failure>
{
    if uids.is_empty() { return Ok(()) }
    remove(connection, uids, Removal::Targeted, confirm).await
}

async fn remove<F: Future<Output = Result<(), Failure>>>(connection: &mut Connection, uids: &[u32], removal: Removal,
    mut confirm: impl FnMut() -> F) -> Result<(), Failure>
{
    if !removable(connection.uidplus, removal) { return Err(Failure::Protocol) }
    let set = uid_set(uids);
    confirm().await?;
    store(connection, uids, "+FLAGS.SILENT (\\Deleted)").await?;
    confirm().await?;
    if connection.uidplus {
        within(async { connection.session.uid_expunge(&set).await?.try_collect::<Vec<_>>().await }).await.map(|_| ())
    } else {
        within(async { connection.session.expunge().await?.try_collect::<Vec<_>>().await }).await.map(|_| ())
    }
}

pub async fn append(connection: &mut Connection, folder: &str, flags: &str, raw: &[u8]) -> Result<(), Failure> {
    within(connection.session.append(folder, Some(flags), None, raw)).await
}

pub async fn create(connection: &mut Connection, name: &str) -> Result<(), Failure> {
    within(connection.session.create(name)).await?;
    let _ = within(connection.session.subscribe(name)).await;
    Ok(())
}
pub async fn rename(connection: &mut Connection, from: &str, to: &str) -> Result<(), Failure> {
    within(connection.session.rename(from, to)).await
}
pub async fn delete(connection: &mut Connection, name: &str) -> Result<(), Failure> {
    within(connection.session.delete(name)).await
}

pub async fn logout(mut connection: Connection) {
    let _ = timeout(Duration::from_secs(5), connection.session.logout()).await;
}

pub fn flags(fetch: &Fetch) -> (bool, bool, bool, Vec<String>) {
    let (mut seen, mut flagged, mut answered, mut keywords) = (false, false, false, Vec::new());
    for flag in fetch.flags() {
        match flag {
            Flag::Seen => seen = true,
            Flag::Flagged => flagged = true,
            Flag::Answered => answered = true,
            Flag::Custom(value) if !value.starts_with('\\') && value.len() <= 64 && keywords.len() < 32 => keywords.push(value.to_string()),
            _ => {}
        }
    }
    (seen, flagged, answered, keywords)
}

/// Decode RFC 3501 modified UTF-7 mailbox names for display.
pub fn decode_utf7(name: &str) -> String {
    let mut output = String::new();
    let mut rest = name;
    while let Some(start) = rest.find('&') {
        output.push_str(&rest[..start]);
        let tail = &rest[start + 1..];
        let Some(end) = tail.find('-') else { output.push_str(&rest[start..]); return output };
        let encoded = &tail[..end];
        if encoded.is_empty() {
            output.push('&');
        } else {
            use base64::Engine;
            let standard = encoded.replace(',', "/");
            match base64::engine::general_purpose::STANDARD_NO_PAD.decode(standard.trim_end_matches('=')) {
                Ok(bytes) if bytes.len() % 2 == 0 => {
                    let units: Vec<u16> = bytes.chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
                    output.push_str(&String::from_utf16_lossy(&units));
                }
                _ => { output.push('&'); output.push_str(encoded); output.push('-'); }
            }
        }
        rest = &tail[end + 1..];
    }
    output.push_str(rest);
    output
}

pub fn encode_utf7(name: &str) -> String {
    use base64::Engine;
    let mut output = String::new();
    let mut pending: Vec<u16> = Vec::new();
    let flush = |pending: &mut Vec<u16>, output: &mut String| {
        if pending.is_empty() { return }
        let bytes: Vec<u8> = pending.iter().flat_map(|u| u.to_be_bytes()).collect();
        output.push('&');
        output.push_str(&base64::engine::general_purpose::STANDARD_NO_PAD.encode(bytes).replace('/', ","));
        output.push('-');
        pending.clear();
    };
    for ch in name.chars() {
        if ('\x20'..='\x7e').contains(&ch) {
            flush(&mut pending, &mut output);
            if ch == '&' { output.push_str("&-") } else { output.push(ch) }
        } else {
            let mut buffer = [0u16; 2];
            pending.extend_from_slice(ch.encode_utf16(&mut buffer));
        }
    }
    flush(&mut pending, &mut output);
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_space_before_a_part_is_put_in_and_content_stays_as_it_is() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let content = "]<0>{5}\r\n BODY[]<0>\"x\" \\\" \r\n";
        let answer = |space: &str| format!("* 1 FETCH (UID 1 BODY[]<0>{space}{{{}}}\r\n{content})\r\n* 1 FETCH (FLAGS (\\Seen))\r\n\
            * 2 FETCH (BODY[]<9>{space}\"a>\\\\\" UID 2)\r\n* 3 FETCH (BODY[]<9> \"b>\\\">{{1}}\" UID 3)\r\nA1 OK {{2}} done\r\n", content.len());
        for (on, sent, expected) in [(true, answer(""), answer(" ")), (true, answer(" "), answer(" ")), (false, answer(""), answer(""))] {
            for step in [1, 2, 3, 7, 1000] {
                let (server, client) = tokio::io::duplex(step);
                let mut client = Parts::new(client);
                client.expected(on);
                let sending = sent.clone();
                tokio::spawn(async move { let mut server = server; server.write_all(sending.as_bytes()).await });
                let (mut read, mut some) = (Vec::new(), vec![0; step + 1]);
                loop { match client.read(&mut some).await.unwrap() { 0 => break, count => read.extend_from_slice(&some[..count]) } }
                assert_eq!(String::from_utf8(read).unwrap(), expected, "{step}");
            }
        }
    }
    #[test]
    fn utf7_round_trip() {
        for name in ["INBOX", "Entwürfe", "日本語/Sub", "A&B", "Ünïcødé & more"] {
            assert_eq!(decode_utf7(&encode_utf7(name)), name);
        }
        assert_eq!(decode_utf7("&ZeVnLIqe-"), "日本語");
    }
    #[test]
    fn only_a_members_own_request_may_expunge_the_mailbox() {
        assert!(removable(true, Removal::Targeted) && removable(true, Removal::Mailbox) && removable(false, Removal::Mailbox));
        assert!(!removable(false, Removal::Targeted), "without UIDPLUS, EXPUNGE would remove other messages marked deleted");
    }
    #[test]
    fn uid_sets() {
        assert_eq!(uid_set(&[5, 1, 2, 3, 9, 10]), "1:3,5,9:10");
    }
}
