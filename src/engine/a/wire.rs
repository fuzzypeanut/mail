//! What Mail and the Engine A agents say to each other (PRD 0093, "Configuration is generated only by Mail", steps 4
//! to 6). This file is compiled into Mail and into the agent (`agent/main.rs`), so both read one definition.
//!
//! One request and one answer for each connection (and after the answer to `Send` and `Take` the pieces of a copy), each a 4-byte length and a JSON document, inside TLS 1.3 with a
//! certificate on both sides. The verbs are this closed set. None takes a command, a path outside the program's own
//! revision directory, a file mode or a script to run: an agent runs only the fixed commands compiled into it.
#![allow(dead_code)]

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// The agents' one listener, on the engine's private network. Above 1023, like every listener of the engine.
pub const PORT: u16 = 2610;
/// 2: a report also says how often the program was made to read its configuration (`State::reads`).
/// 3: the lease (`Request::Renew`, `State::leased`, `State::lapses`).
/// 4: the held queue and the store's mailbox directories (`Request::Held`, `Release`, `Mailboxes`).
/// 5: the number of the fence (`Request::Fence`, `fence` of `Stage` and `Switch`, `State::fence`), what is left of the
/// work that was begun before the last revision (`Draining`), a mailbox's contents and its copy (`Contents`, `Send`,
/// `Take`), and the queue message by message (`Queued`, `Message`, `Hold`, `Remove`, `Deliver`).
pub const PROTOCOL: u32 = 5;
/// How long a lease lasts, in milliseconds, counted by the agent from the moment it took the connection that carried
/// the renewal or the switch: before Mail sent that request, whatever happened to it afterwards. Provisional (PRD
/// 0093, E-29): with the time the program is given to stop (`STOPS_WITHIN_MS`) it stays below the 5 seconds of E-16.
pub const LEASE_MS: u64 = 3_000;
/// How long a program whose lease lapsed has to stop by itself before every process of it is ended.
pub const STOPS_WITHIN_MS: u64 = 300;
/// The largest request or answer. A revision of one program must fit.
pub const FRAME_BYTES_MOST: usize = 96 * 1024 * 1024;
pub const FILES_MOST: usize = 200_000;
/// The names certificates are issued for. An agent takes requests only from the first; Mail takes answers only from
/// the agent of the program it asked.
pub const MAIL_NAME: &str = "mail.control.mail-engine-a.internal";
pub fn agent_name(program: &str) -> String { format!("{program}.agent.mail-engine-a.internal") }

/// The domain a mailbox is delivered and copied under (`render::INTERNAL_DOMAIN`, which a test holds to this).
pub const INTERNAL_DOMAIN: &str = "mailbox.invalid";

pub const PROGRAMS: [&str; 3] = ["postfix", "dovecot", "rspamd"];
pub const DIRECTORY_MODE: u32 = 0o755;
/// The mode of a staged file. The same numbers as `render::staging`, which a test holds to these.
pub fn file_mode(program: &str) -> u32 { if program == "postfix" { 0o644 } else { 0o640 } }

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct File { pub path: String, pub content: String }

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verb", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Request {
    /// What the program runs. Changes nothing.
    Report {},
    /// Fetch, check and stage: the files of this program for one revision, base64. `hash` names the whole revision,
    /// `part` is the hash of these files. Nothing is put in force. `fence`: the number Mail's tables had when the
    /// revision was made from them; older than the one the agent was given last, it is refused. Without one it is 0.
    Stage { revision: u64, hash: String, part: String, files: Vec<File>, #[serde(default)] fence: u64 },
    /// Put a staged revision in force atomically and make the program read it.
    Switch { revision: u64, hash: String, #[serde(default)] fence: u64 },
    /// The number of a hold, a switch or a back-out of a move (PRD 0093, "Moving a domain between engines"). The agent
    /// keeps the highest it was given, in its volume, and takes nothing that carries an older one.
    Fence { fence: u64 },
    /// The lease: Mail still holds this revision to be the one in force. Moves nothing. If the program's agent has that
    /// revision in force, whole, the program may take work until the lease is over (`LEASE_MS`), and is started with
    /// it if it does not run. Any other revision is refused and renews nothing.
    Renew { revision: u64, hash: String },
    /// Remove a staged revision that is not in force.
    Discard { revision: u64, hash: String },
    /// The store only: end every open session of one user, then count what is left.
    EndSessions { user: String },
    /// The store only: the open sessions of one user, and whether the program would let the user sign in at all.
    Sessions { user: String },
    /// The transport only: the number of messages in the queue.
    Queue {},
    /// The transport only: the messages on hold, each with the recipients it was not delivered to (E-22).
    Held {},
    /// The transport only: the messages on hold may be delivered, if they are still exactly the ones the operator
    /// reviewed (`reviewed`); otherwise nothing is released. Only an operator's command asks for this.
    Release { review: String },
    /// The store only: the mailbox directories that are there. Changes nothing.
    Mailboxes {},
    /// The transport only: ends the sessions that were open before the revision in force was read, whose mail was not
    /// taken yet, and counts the processes that still work under the revision before: sessions, and deliveries.
    Draining {},
    /// The transport only: every message in the queue, with the recipients outstanding.
    Queued {},
    /// The transport only: the content of one message in the queue.
    Message { message: String },
    /// The transport only: one message stays where it is, without an attempt and without an end, until it is released.
    Hold { message: String, arrived: i64 },
    /// The transport only: one message leaves the queue without a delivery and without a word to its sender. Mail asks
    /// for it when every recipient that was outstanding was handed over elsewhere or dropped by the operator.
    Remove { message: String, arrived: i64 },
    /// The store only: one message, base64, for one mailbox, as the transport delivers it. Not for a closed mailbox.
    Deliver { mailbox: String, sender: String, content: String },
    /// The store only: everything of one mailbox that a comparison needs. Changes nothing.
    Contents { mailbox: String },
    /// The store only: the source's end of a copy of one mailbox. The answer is followed by pieces (`Piece`).
    Send { mailbox: String },
    /// The store only: the target's end, which makes the mailbox here what it is at the source. Only for a mailbox that
    /// the revision in force closes, and only under the number the agent was given last. `anew`: what is here is put
    /// aside first, and the copy begins with nothing; it is deleted when a copy has ended well.
    Take { mailbox: String, fence: u64, anew: bool },
}

/// A message in the transport's queue, by its identifier there and the time it was taken (seconds), with its envelope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Queued { pub message: String, pub on_hold: bool, pub arrived: i64, pub sender: String, pub recipients: Vec<Outstanding> }
/// `certain`: nothing says that it may have been delivered already.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Outstanding { pub address: String, pub certain: bool }
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Delivered { Accepted, No, Unknown }

/// One mailbox, as its store reads it. `folder` of a message is an index into `folders`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Contents { pub folders: Vec<Folder>, pub messages: Vec<Message> }
/// `status` is absent for a folder that holds no messages: a level of the hierarchy, or one that was never opened.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Folder { pub name: String, pub subscribed: bool, pub special_use: Vec<String>, pub status: Option<Status> }
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Status { pub validity: u32, pub next: u32, pub count: u32 }
/// `flags` are system flags and keywords, without `\Recent`. `content` is the SHA-256 of the message's bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Message { pub folder: u32, pub uid: u32, pub flags: Vec<String>, pub received: i64, pub size: u64, pub content: String }

/// What goes over a connection after the answer to `Send` or `Take`, in both directions: a kind, a length and bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Piece {
    /// What a store's command wrote, for the command at the other store.
    Data(Vec<u8>),
    /// The command writes no more.
    Closed,
    /// From an agent only, and last: the exit code of its command.
    Ended(i32),
}
/// The largest piece.
pub const PIECE_BYTES_MOST: usize = 1024 * 1024;
impl Piece {
    pub fn framed(&self) -> Vec<u8> {
        let (kind, bytes): (u8, &[u8]) = match self { Piece::Data(bytes) => (0, bytes), Piece::Closed => (1, &[]), Piece::Ended(code) => (2, &code.to_be_bytes()) };
        let mut framed = vec![kind];
        framed.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        framed.extend_from_slice(bytes);
        framed
    }
}
/// The pieces in bytes that arrive in any division.
#[derive(Default)]
pub struct Pieces { read: Vec<u8>, at: usize }
impl Pieces {
    pub fn push(&mut self, bytes: &[u8]) { self.read.extend_from_slice(bytes); }
    /// The next whole piece, or none yet. An error: the bytes are no pieces.
    pub fn next(&mut self) -> Result<Option<Piece>, ()> {
        let left = &self.read[self.at..];
        let piece = left.get(..5).map(|head| (head[0], u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize));
        if piece.is_some_and(|(_, length)| length > PIECE_BYTES_MOST) { return Err(()) }
        let Some((kind, bytes)) = piece.and_then(|(kind, length)| Some((kind, left.get(5..5 + length)?))) else {
            self.read.drain(..self.at);
            self.at = 0;
            return Ok(None)
        };
        let piece = match (kind, bytes) {
            (0, [_, ..]) => Piece::Data(bytes.to_vec()),
            (1, []) => Piece::Closed,
            (2, [a, b, c, d]) => Piece::Ended(i32::from_be_bytes([*a, *b, *c, *d])),
            _ => return Err(()),
        };
        self.at += 5 + bytes.len();
        Ok(Some(piece))
    }
}

/// A message on hold in the transport's queue: its queue identifier, when the transport took it (seconds), its
/// envelope sender and the recipients still outstanding, as the transport names them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Waiting { pub message: String, pub arrived: i64, pub sender: String, pub recipients: Vec<String> }

/// What names a held queue as one reviewed it: SHA-256 over every held message with all that `Waiting` says of it, in
/// the order of the queue identifiers. A message that joins, leaves or changes makes it another one; a queue
/// identifier that is used again does too, by the time of its message.
pub fn reviewed(held: &[Waiting]) -> String {
    let mut held: Vec<Waiting> = held.to_vec();
    for one in &mut held { one.recipients.sort() }
    held.sort_by(|a, b| a.message.cmp(&b.message));
    Sha256::digest(serde_json::to_vec(&held).unwrap_or_default()).iter().map(|byte| format!("{byte:02x}")).collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Why {
    /// Not a request of this protocol, or a value outside its type.
    Malformed,
    /// A verb of another program's agent.
    NotThisProgram,
    /// The files are not the ones the hash names.
    HashMismatch,
    /// A path, a size or content a revision can not hold (key material, for one).
    Unsafe,
    /// The program's own checker refused the staged revision.
    CheckRefused,
    NotStaged,
    /// The revision is in force and can not be discarded.
    InForce,
    /// The program did not start with, or did not reload, the revision. The one before is in force again.
    NotLoaded,
    /// The program did not take the revision, and the one before could not be confirmed in force again (the link could
    /// not be put back, or the program did not read it): what the program runs is not known, and nothing is reported as loaded.
    NotRestored,
    /// A renewal names a revision that is not the one in force here, or came too late to be one.
    NotInForce,
    /// The request carries an older number than the agent was given: Mail's tables have changed since it was made.
    Fenced,
    /// What is on hold is not what was reviewed: nothing was released.
    NotReviewed,
    /// The revision closes a domain, and what the transport's deliveries so far left uncertain was not noted yet:
    /// nothing was switched or started. The agent notes it now, beside its other work, and can be asked again.
    NotNoted,
    /// Too many requests about the queue wait for their turn. This one was not begun: nothing was read or released.
    Busy,
    /// A fixed command of the agent failed, or the volume could not be written.
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Named { pub revision: u64, pub hash: String, pub part: String }

/// What an agent knows, sent with every answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub protocol: u32,
    pub program: String,
    /// The program's main process is alive.
    pub running: bool,
    /// The revision the program last started with or reloaded. Only this counts as in force.
    pub loaded: Option<Named>,
    /// Where `current` points.
    pub current: Option<Named>,
    /// The files `current` points at still hash to `part`.
    pub intact: bool,
    pub staged: Vec<Named>,
    /// How often this agent started the program or made it read its configuration again, since the agent started.
    /// A switch to a revision whose part for this program is the one it runs does neither.
    pub reads: u64,
    /// The program runs under a lease that is not over. Without one it does not run: it takes no work.
    pub leased: bool,
    /// How often this agent's program was stopped because its lease was over, since the agent started.
    pub lapses: u64,
    /// The highest number the agent was given (`Request::Fence`).
    pub fence: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Answer {
    /// None: done.
    pub refused: Option<Why>,
    pub state: State,
    pub sessions: Option<u32>,
    pub sign_in: Option<bool>,
    pub queued: Option<u64>,
    pub held: Option<Vec<Waiting>>,
    /// `ORGANIZATION/MAILBOX` for each directory.
    pub mailboxes: Option<Vec<String>>,
    /// What `Draining` counted.
    pub draining: Option<u32>,
    pub contents: Option<Contents>,
    pub queue: Option<Vec<Queued>>,
    /// The content of a message, base64, with network line ends.
    pub message: Option<String>,
    pub delivered: Option<Delivered>,
}
impl Answer {
    /// Done, with nothing but the state.
    pub fn of(state: State) -> Answer { Answer { refused: None, state, sessions: None, sign_in: None, queued: None, held: None, mailboxes: None, draining: None, contents: None, queue: None, message: None, delivered: None } }
}

/// SHA-256 over every path and its bytes, each with its length, in path order: `Revision::hash_of`.
pub fn digest<'a>(files: impl Iterator<Item = (&'a str, &'a [u8])>) -> String {
    let mut hash = Sha256::new();
    for (path, bytes) in files {
        hash.update((path.len() as u64).to_be_bytes());
        hash.update(path.as_bytes());
        hash.update((bytes.len() as u64).to_be_bytes());
        hash.update(bytes);
    }
    hash.finalize().iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn is_hash(text: &str) -> bool { text.len() == 64 && text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) }

/// A path below a program's revision directory: the renderer's own rule for a file name, at most four levels deep.
pub fn is_path(path: &str) -> bool {
    !path.is_empty() && path.len() <= 512 && path.split('/').count() <= 4 && path.split('/').all(|part| !part.is_empty() && part != "." && part != ".."
        && part.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'+' | b'-' | b'@')))
}

/// A user as the store knows it: a hosted address in the interface's own form. Nothing a program reads as an option,
/// a pattern or a second argument.
pub fn is_user(user: &str) -> bool {
    let Some((local, host)) = user.split_once('@') else { return false };
    let plain = |text: &str, more: &[u8]| !text.is_empty() && !text.starts_with(['-', '.']) && !text.ends_with('.') && !text.contains("..")
        && text.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || more.contains(&b));
    user.len() <= 320 && plain(local, b"._+-") && local.len() <= 64 && plain(host, b".-") && host.contains('.')
}

/// A mailbox by its identifier, as `render` writes it: a hyphenated UUID in lower case.
pub fn is_mailbox(text: &str) -> bool {
    text.len() == 36 && text.bytes().enumerate().all(|(at, b)| if [8, 13, 18, 23].contains(&at) { b == b'-' } else { b.is_ascii_digit() || (b'a'..=b'f').contains(&b) })
}

/// A queue identifier of the transport, in its short or its long form.
/// `ALL` is none: it is the word by which the transport's own command means every message.
pub fn is_message(text: &str) -> bool { (1..=64).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_alphanumeric()) && !text.eq_ignore_ascii_case("all") }
/// An envelope sender, or none: nothing that could end the address or the command it is written in.
pub fn is_sender(text: &str) -> bool { text.len() <= 320 && text.bytes().all(|b| b.is_ascii_graphic() && !matches!(b, b'<' | b'>')) }

/// The request in one frame: a JSON object that is one of the verbs with exactly its own fields. Anything else is none.
pub fn request(document: &[u8]) -> Option<Request> {
    let value: serde_json::Value = serde_json::from_slice(document).ok()?;
    if !value.is_object() { return None }
    serde_json::from_value(value).ok()
}

pub fn frame(document: &[u8]) -> Option<Vec<u8>> {
    if document.len() > FRAME_BYTES_MOST { return None }
    let mut bytes = (document.len() as u32).to_be_bytes().to_vec();
    bytes.extend_from_slice(document);
    Some(bytes)
}

/// The length a frame announces, if it is one this protocol allows.
pub fn framed(length: [u8; 4]) -> Option<usize> {
    let length = u32::from_be_bytes(length) as usize;
    (1..=FRAME_BYTES_MOST).contains(&length).then_some(length)
}
