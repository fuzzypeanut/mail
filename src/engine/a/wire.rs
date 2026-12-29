//! What Mail and the Engine A agents say to each other (PRD 0093, "Configuration is generated only by Mail", steps 4
//! to 6). This file is compiled into Mail and into the agent (`agent/main.rs`), so both read one definition.
//!
//! One request and one answer for each connection, each a 4-byte length and a JSON document, inside TLS 1.3 with a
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
pub const PROTOCOL: u32 = 4;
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
    /// `part` is the hash of these files. Nothing is put in force.
    Stage { revision: u64, hash: String, part: String, files: Vec<File> },
    /// Put a staged revision in force atomically and make the program read it.
    Switch { revision: u64, hash: String },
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

/// A queue identifier as the transport writes one, and never the word that means every message.
pub fn is_message(id: &str) -> bool { (1..=32).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric()) && !id.eq_ignore_ascii_case("all") }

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
    /// What is on hold is not what was reviewed: nothing was released.
    NotReviewed,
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
