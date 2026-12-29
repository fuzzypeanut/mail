//! The two small clients the Engine A adapter needs on the engine's private network: SMTP, to hand the transport a
//! message the way another server or a signed-in member does, and IMAP inside TLS, to ask the store whether it takes a
//! sign-in and where it filed a delivery. They speak only to the hosts of the operator's binding.

use std::{io, sync::Arc, time::Duration};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use rustls::{ClientConfig, pki_types::ServerName};
use tokio::{io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufStream}, net::TcpStream};
use tokio_rustls::TlsConnector;
use crate::{engine::Folder, secret::Credential};

pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}
type Buffered = BufStream<Box<dyn Stream>>;

/// The header that carries the token of a message the adapter handed over. A delivery's identifier is made from the
/// token and the recipient (`super::delivery`), so whoever reads the mailbox can tell which delivery a message is.
pub const TOKEN: &str = "X-FP-Delivery-Token";

fn other(text: &str) -> io::Error { io::Error::other(text.to_owned()) }
fn name(host: &str) -> io::Result<ServerName<'static>> { ServerName::try_from(host.to_owned()).map_err(|_| other("not a server name")) }

#[derive(Clone, Debug)]
pub struct Reply { pub code: u16, pub text: String }
impl Reply {
    pub fn positive(&self) -> bool { (200..400).contains(&self.code) }
    pub fn temporary(&self) -> bool { (400..500).contains(&self.code) }
}

async fn reply(stream: &mut Buffered) -> io::Result<Reply> {
    let mut text = String::new();
    loop {
        let mut line = String::new();
        if stream.read_line(&mut line).await? == 0 || line.len() < 4 { return Err(other("the transport closed the session")) }
        text.push_str(line[4..].trim_end());
        if line.as_bytes()[3] != b'-' { return Ok(Reply { code: line[..3].parse().map_err(|_| other("not a reply"))?, text }) }
        text.push(' ');
    }
}
async fn command(stream: &mut Buffered, line: &str) -> io::Result<Reply> {
    stream.write_all(format!("{line}\r\n").as_bytes()).await?;
    stream.flush().await?;
    reply(stream).await
}

/// A path of an SMTP command: nothing that could end the command or start another.
pub fn path(value: &str) -> bool { value.len() <= 320 && !value.is_empty() && value.bytes().all(|b| b.is_ascii_graphic() && !matches!(b, b'<' | b'>')) }

pub struct SignedIn<'a> { pub tls: &'a Arc<ClientConfig>, pub server: &'a str, pub user: &'a str, pub secret: &'a Credential }

/// How far a message got. `recipients` has the transport's reply to each one that was offered.
#[derive(Debug, Default)]
pub struct Sent { pub sign_in: Option<Reply>, pub sender: Option<Reply>, pub recipients: Vec<Reply>, pub data: Option<Reply> }

/// Which step of a session is being waited for. Whoever gives up on a session, or is told that it failed, can say
/// where it stood: a transport that takes the connection and never greets, one that does not answer the end of the
/// message (its filter does not answer it), and one that is not there are three different faults.
#[derive(Default)]
pub struct Step(std::sync::atomic::AtomicUsize);
impl Step {
    const NAMES: [&'static str; 8] = ["the connection", "the greeting", "EHLO", "TLS and the sign-in", "MAIL", "RCPT", "DATA", "the end of the message"];
    /// The message was being sent, or its end was: the server may have taken it.
    pub fn sending(&self) -> bool { self.0.load(std::sync::atomic::Ordering::Relaxed) >= 7 }
    fn at(&self, step: usize) { self.0.store(step, std::sync::atomic::Ordering::Relaxed) }
    pub fn name(&self) -> &'static str { Self::NAMES[self.0.load(std::sync::atomic::Ordering::Relaxed).min(Self::NAMES.len() - 1)] }
}

/// One SMTP session with one message. With `member` the session is the submission of a signed-in member: STARTTLS and
/// sign-in first. The sender and the recipients must be `path`s; the caller checks.
pub async fn send(host: &str, port: u16, member: Option<SignedIn<'_>>, greeting: &str, sender: Option<&str>, recipients: &[&str], message: &[u8]) -> io::Result<Sent> {
    send_noting(host, port, member, greeting, sender, recipients, message, &Step::default()).await
}

/// `send`, noting in `step` what the session waits for.
#[allow(clippy::too_many_arguments)]
pub async fn send_noting(host: &str, port: u16, member: Option<SignedIn<'_>>, greeting: &str, sender: Option<&str>, recipients: &[&str], message: &[u8], step: &Step) -> io::Result<Sent> {
    if !sender.is_none_or(path) || !recipients.iter().all(|recipient| path(recipient)) || !path(greeting) { return Err(other("not a path")) }
    let mut stream: Buffered = BufStream::new(Box::new(TcpStream::connect((host, port)).await?));
    let mut sent = Sent::default();
    step.at(1);
    if reply(&mut stream).await?.code != 220 { return Err(other("the transport did not greet")) }
    step.at(2);
    if !command(&mut stream, &format!("EHLO {greeting}")).await?.positive() { return Err(other("the transport did not greet")) }
    if let Some(member) = member {
        step.at(3);
        if command(&mut stream, "STARTTLS").await?.code != 220 { return Err(other("the transport offers no TLS")) }
        let secured = TlsConnector::from(member.tls.clone()).connect(name(member.server)?, stream.into_inner()).await?;
        stream = BufStream::new(Box::new(secured));
        if !command(&mut stream, &format!("EHLO {greeting}")).await?.positive() { return Err(other("the transport did not greet")) }
        let plain = STANDARD.encode(format!("\0{}\0{}", member.user, member.secret.expose()));
        let answer = command(&mut stream, &format!("AUTH PLAIN {plain}")).await?;
        if answer.code != 235 { sent.sign_in = Some(answer); let _ = command(&mut stream, "QUIT").await; return Ok(sent) }
    }
    step.at(4);
    let from = command(&mut stream, &format!("MAIL FROM:<{}>", sender.unwrap_or_default())).await?;
    let accepted = from.positive();
    sent.sender = Some(from);
    if accepted {
        step.at(5);
        for recipient in recipients { sent.recipients.push(command(&mut stream, &format!("RCPT TO:<{recipient}>")).await?); }
        if sent.recipients.iter().any(Reply::positive) {
            step.at(6);
            let ready = command(&mut stream, "DATA").await?;
            if ready.code == 354 {
                let mut body = Vec::with_capacity(message.len() + 16);
                for line in message.split_inclusive(|byte| *byte == b'\n') {
                    if line.first() == Some(&b'.') { body.push(b'.') }
                    body.extend_from_slice(line);
                }
                if !body.ends_with(b"\r\n") { body.extend_from_slice(b"\r\n") }
                body.extend_from_slice(b".\r\n");
                step.at(7);
                stream.write_all(&body).await?;
                stream.flush().await?;
                sent.data = Some(reply(&mut stream).await?);
            } else { sent.data = Some(ready) }
        }
    }
    let _ = command(&mut stream, "QUIT").await;
    Ok(sent)
}

pub enum Piece { Line(String), Literal(Vec<u8>) }

/// An IMAP session inside TLS with the store.
pub struct Imap { stream: BufStream<tokio_rustls::client::TlsStream<TcpStream>>, tag: u32 }

impl Imap {
    pub async fn connect(host: &str, port: u16, tls: &Arc<ClientConfig>, server: &str) -> io::Result<Imap> {
        let stream = TlsConnector::from(tls.clone()).connect(name(server)?, TcpStream::connect((host, port)).await?).await?;
        let mut imap = Imap { stream: BufStream::new(stream), tag: 0 };
        let mut greeting = String::new();
        imap.stream.read_line(&mut greeting).await?;
        if greeting.starts_with("* OK") { Ok(imap) } else { Err(other("the store did not greet")) }
    }

    /// One command to its tagged answer: whether it was OK, and everything the store sent before.
    pub async fn command(&mut self, text: &str) -> io::Result<(bool, Vec<Piece>)> {
        self.tag += 1;
        let tag = format!("a{}", self.tag);
        self.stream.write_all(format!("{tag} {text}\r\n").as_bytes()).await?;
        self.stream.flush().await?;
        let mut pieces = Vec::new();
        loop {
            let mut line = String::new();
            if self.stream.read_line(&mut line).await? == 0 { return Err(other("the store closed the session")) }
            if let Some(rest) = line.strip_prefix(&format!("{tag} ")) { return Ok((rest.starts_with("OK"), pieces)) }
            let literal = line.trim_end().strip_suffix('}').and_then(|start| start.rsplit_once('{')).and_then(|(_, length)| length.parse::<usize>().ok());
            pieces.push(Piece::Line(line));
            if let Some(length) = literal {
                if length > 16 * 1024 * 1024 { return Err(other("a literal beyond the limit")) }
                let mut bytes = vec![0; length];
                self.stream.read_exact(&mut bytes).await?;
                pieces.push(Piece::Literal(bytes));
            }
        }
    }

    pub async fn login(&mut self, user: &str, secret: &Credential) -> io::Result<bool> {
        let quoted = |text: &str| -> io::Result<String> {
            if text.chars().any(|c| c.is_control() || !c.is_ascii()) { return Err(other("not a sign-in value")) }
            Ok(format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\"")))
        };
        Ok(self.command(&format!("LOGIN {} {}", quoted(user)?, quoted(secret.expose())?)).await?.0)
    }

    /// Starts waiting in the selected folder, as an idle client does.
    pub async fn idle(&mut self) -> io::Result<()> {
        self.tag += 1;
        self.stream.write_all(format!("a{} IDLE\r\n", self.tag).as_bytes()).await?;
        self.stream.flush().await?;
        loop {
            let mut line = String::new();
            if self.stream.read_line(&mut line).await? == 0 { return Err(other("the store closed the session")) }
            if line.starts_with('+') { return Ok(()) }
        }
    }

    /// Appends to a folder without an end, for the live cases (E-16): message after message, each in pieces with a
    /// pause between them, so that the session is in the middle of one nearly all the time. Returns when the store
    /// ends the session, with the number of messages it acknowledged.
    #[cfg(test)]
    pub async fn appending(&mut self, folder: &str) -> usize {
        let mut acknowledged = 0;
        while self.append(folder, Duration::from_millis(20)).await.is_ok() { acknowledged += 1; }
        acknowledged
    }
    /// One message of 1 MiB in 16 pieces, with this pause after each.
    #[cfg(test)]
    pub async fn append(&mut self, folder: &str, pause: Duration) -> io::Result<()> {
        self.tag += 1;
        let tag = format!("a{} ", self.tag);
        let mut message = b"From: peer@peer.test\r\nSubject: Appended\r\n\r\n".to_vec();
        while message.len() + 72 <= 1024 * 1024 { message.extend_from_slice(b"A line of a synthetic message that a member's client keeps for them.\r\n"); }
        self.stream.write_all(format!("{tag}APPEND {folder} {{{}}}\r\n", message.len()).as_bytes()).await?;
        self.stream.flush().await?;
        self.until(|line| line.starts_with('+')).await?;
        for piece in message.chunks(64 * 1024) {
            self.stream.write_all(piece).await?;
            self.stream.flush().await?;
            tokio::time::sleep(pause).await;
        }
        self.stream.write_all(b"\r\n").await?;
        self.stream.flush().await?;
        if self.until(|line| line.starts_with(&tag)).await?.starts_with(&format!("{tag}OK")) { Ok(()) } else { Err(other("the store did not keep the message")) }
    }
    /// The next line that is the one waited for. A goodbye or a closed connection is an error.
    #[cfg(test)]
    async fn until(&mut self, wanted: impl Fn(&str) -> bool) -> io::Result<String> {
        loop {
            let mut line = String::new();
            if self.stream.read_line(&mut line).await? == 0 || line.starts_with("* BYE") { return Err(other("the store closed the session")) }
            if wanted(&line) { return Ok(line) }
        }
    }

    /// Whether the store ends this session within the time given: it says goodbye or closes the connection.
    pub async fn ended(&mut self, within: Duration) -> bool {
        let closed = async {
            loop {
                let mut line = String::new();
                match self.stream.read_line(&mut line).await { Ok(0) | Err(_) => return true, Ok(_) if line.starts_with("* BYE") => return true, Ok(_) => {} }
            }
        };
        tokio::time::timeout(within, closed).await.unwrap_or(false)
    }

    /// The tokens of the messages in one folder that carry one.
    pub async fn tokens(&mut self, folder: &str) -> io::Result<Vec<String>> {
        // A folder that was not opened or not read is not an empty folder.
        if !self.command(&format!("EXAMINE {folder}")).await?.0 { return Err(other("the folder was not opened")) }
        let (read, pieces) = self.command(&format!("UID FETCH 1:* (BODY.PEEK[HEADER.FIELDS ({TOKEN})])")).await?;
        if !read { return Err(other("the folder was not read")) }
        Ok(pieces.iter().filter_map(|piece| match piece { Piece::Literal(bytes) => header(bytes, TOKEN), Piece::Line(_) => None }).collect())
    }

    /// Where the message with this token is, with its keywords and its From header block. None: in neither folder.
    pub async fn find(&mut self, token: &str) -> io::Result<Option<Found>> {
        if !token.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') { return Err(other("not a token")) }
        for (folder, named) in [(Folder::Inbox, "INBOX"), (Folder::Junk, "Junk")] {
            if !self.command(&format!("EXAMINE {named}")).await?.0 { continue }
            let (_, pieces) = self.command(&format!("UID SEARCH HEADER {TOKEN} {token}")).await?;
            let uid = pieces.iter().find_map(|piece| match piece { Piece::Line(line) => line.strip_prefix("* SEARCH")?.split_whitespace().next()?.parse::<u32>().ok(), _ => None });
            let Some(uid) = uid else { continue };
            let (_, pieces) = self.command(&format!("UID FETCH {uid} (FLAGS BODY.PEEK[HEADER.FIELDS (FROM)])")).await?;
            let mut found = Found { folder, keywords: Vec::new(), from: Vec::new() };
            for piece in pieces {
                match piece {
                    Piece::Line(line) => if let Some((_, flags)) = line.split_once("FLAGS (") {
                        found.keywords.extend(flags.split(')').next().unwrap_or_default().split_whitespace().map(str::to_owned));
                    },
                    Piece::Literal(bytes) => found.from = crate::mime::senders(&bytes),
                }
            }
            return Ok(Some(found))
        }
        Ok(None)
    }
}

pub struct Found { pub folder: Folder, pub keywords: Vec<String>, pub from: Vec<String> }

fn header(block: &[u8], wanted: &str) -> Option<String> {
    String::from_utf8_lossy(block).lines().find_map(|line| {
        let (field, value) = line.split_once(':')?;
        field.eq_ignore_ascii_case(wanted).then(|| value.trim().to_owned())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};

    /// A transport that answers the first `answers` lines of a session and then says nothing more, keeping the
    /// connection open. With none it does not even greet.
    fn silent_after(answers: usize) -> u16 {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("a port");
        let port = listener.local_addr().expect("its address").port();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("a session");
            let mut lines = BufReader::new(stream.try_clone().expect("the session, to read"));
            let script = ["220 test ESMTP", "250 test", "250 2.1.0 Ok", "250 2.1.5 Ok", "354 End data with <CR><LF>.<CR><LF>"];
            for (number, answer) in script.iter().take(answers).enumerate() {
                if number > 0 { let mut line = String::new(); let _ = lines.read_line(&mut line); }
                let _ = stream.write_all(format!("{answer}\r\n").as_bytes());
            }
            std::thread::sleep(Duration::from_secs(5));
        });
        port
    }

    /// The hosted failure of the integration branch at 67a0229: one hand-over ended as unavailable after a minute and
    /// nothing said what the session had waited for. A session that is given up on names the step it stood at.
    #[tokio::test]
    async fn a_session_that_is_given_up_on_says_what_it_waited_for() {
        for (answers, waited_for) in [(0, "the greeting"), (1, "EHLO"), (2, "MAIL"), (3, "RCPT"), (4, "DATA"), (5, "the end of the message")] {
            let (port, step) = (silent_after(answers), Step::default());
            let session = send_noting("127.0.0.1", port, None, "mail.test", Some("peer@peer.test"), &["olivia@first.test"], b"Subject: a\r\n\r\nb\r\n", &step);
            assert!(tokio::time::timeout(Duration::from_millis(700), session).await.is_err(), "a transport that stopped answering after {answers} lines was not waited for");
            assert_eq!(step.name(), waited_for, "after {answers} answers");
        }
        // Nobody listens: the connection is what failed.
        let port = { let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("a port"); listener.local_addr().expect("its address").port() };
        let step = Step::default();
        assert!(send_noting("127.0.0.1", port, None, "mail.test", Some("peer@peer.test"), &["olivia@first.test"], b"a\r\n", &step).await.is_err());
        assert_eq!(step.name(), "the connection");
    }
}
