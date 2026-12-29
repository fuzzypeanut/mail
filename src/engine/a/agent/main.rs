//! The Engine A agent (PRD 0093, "Configuration is generated only by Mail", steps 4 to 6): one small first-party
//! program beside each of Postfix, Dovecot and Rspamd. It holds no upstream code. The pinned images are not changed:
//! this one static binary is copied into a read-only volume of the workload (`install`) and is the workload's first
//! process (`run PROGRAM`), which starts the program once a revision is in force and stops with it.
//!
//! What it does is the closed set of verbs in `wire.rs`: report, stage (fetch and check), switch, discard, and for
//! the store the sessions of one user and the copy of one mailbox to another installation (`copy.rs`), for the
//! transport the size of the queue. It has no shell and takes no command:
//! every program it runs is one of the constants below, with at most a staged revision's own directory or a checked
//! user name as an argument. It never opens a mailbox, a message or a queue file itself: the store's own commands
//! read and write the mailboxes, also in a copy. It listens on one port of the
//! engine's private network, inside TLS 1.3, and answers only a client whose certificate the operator's CA issued
//! for Mail's name.
//!
//! The lease (E-29). The program runs only while Mail keeps saying that the revision in force here is still the one
//! in force: a renewal, or the switch that put it in force, lets it run for `wire::LEASE_MS` from the moment the agent
//! took that connection. When the time is over the program is stopped, so it takes no sign-in and no mail and its
//! open sessions end; a renewal that names the revision in force starts it again. The stopping is not left to this
//! process, which can hang: a second process of this same binary, forked before anything else is set up, holds
//! nothing but a pipe from the agent and a clock, and ends the program when the time it was last told is over or the
//! agent is gone. It runs no command and reads nothing of the workload.
//!
//! Provisional, all of it: PRD 0093, order step 8, "8c: the agents and the revision protocol" lists each choice.

#[path = "../wire.rs"]
mod wire;
mod copy;
mod queue;

use std::{collections::BTreeMap, fs, io::{Read, Write}, net::{TcpListener, TcpStream}, os::{fd::FromRawFd, unix::{fs::{PermissionsExt, symlink}, process::CommandExt}}, path::{Path, PathBuf},
    process::{Command, Stdio}, sync::{Arc, atomic::{AtomicBool, Ordering}}, time::{Duration, Instant}};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned, pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject}, server::WebPkiClientVerifier};
use wire::{Answer, Named, Request, State, Why};

const NAME: &str = "fp-mail-engine-agent";
/// Where the workload mounts its revision volume, and the operator secret with this agent's key, its certificate
/// and the CA that issued Mail's.
const REVISION: &str = "/revision";
const SECRET: &str = "/secrets/agent";
const PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/dovecot/bin:/dovecot/sbin";
/// The staged revision's own directory for this program, in a checker's arguments.
const STAGED: &str = "{staged}";
/// How far in the past the staged files of a program that waits for new files are dated (`Program::cools`), in seconds.
const COOLED: i64 = 3;
/// A user name, in the arguments of the store's session commands. Always one whole argument, after `wire::is_user`.
const USER: &str = "{user}";

// What each workload ran before there was an agent, unchanged (deploy/engine-a/hardening.json, "program").
const START_POSTFIX: &[&str] = &["postfix", "-c", "/revision/current/postfix", "start-fg"];
const START_DOVECOT: &[&str] = &["/dovecot/sbin/dovecot", "-F", "-c", "/revision/current/dovecot/dovecot.conf"];
const START_RSPAMD: &[&str] = &["/usr/bin/rspamd", "-f", "-c", "/revision/current/rspamd/rspamd.conf"];

/// A fixed command, and whether anything it writes to its error stream is a refusal (the two checkers that report a
/// setting they do not know as a warning and still exit with 0).
struct Fixed { command: &'static [&'static str], silent: bool }

struct Program {
    name: &'static str,
    start: &'static [&'static str],
    /// The program's own checkers, run on a staged revision before it may be switched to.
    checks: &'static [Fixed],
    /// How the running program is made to read `current` again. None: its main process is sent SIGHUP, and the
    /// agent waits to see that it started new workers (`reloaded`).
    reload: Option<&'static [&'static str]>,
    /// A port of the program on this host that takes connections once it is ready for work, if the agent is to wait
    /// for that. A program that was started is answered for (as running, and its revision as in force) only once it
    /// takes a connection there, or `SETTLES_MS` after its start (`Agent::listening`).
    ready: Option<u16>,
    /// What the agent says on that port, for a program whose port takes connections before anything serves them (a
    /// main process binds the socket, and the workers that answer come later): the program is ready once it answers
    /// with its own options, whole (`options_answered`). None: taking the connection is enough.
    asks: Option<&'static [u8]>,
    /// The program's own commands wait before they read a configuration file that was written a moment ago, until it
    /// is two seconds old (the pinned transport: "pausing to let the file cool down", in steps of 300 ms; its checker
    /// took 1.5 to 2.4 seconds for that alone on every staged revision). The wait is for a file that someone may
    /// still be writing. The agent has written and synced each staged file whole before any command reads it, so for
    /// such a program it gives the staged files a time `COOLED` in the past.
    cools: bool,
    /// Run once before the program starts with the first revision of its volume, with that revision, for a program
    /// whose other volume can hold work from before the revisions did. It fails: the revision is not put in force.
    first: Option<&'static [&'static str]>,
    /// A command of the program that lists its processes which keep what they read of the files read at each use
    /// (tab-separated, a header line with a column `pid`). The program starts such a process again when it needs one,
    /// and a new one reads the files that are in force then. None: there is no such process to end.
    anew: Option<&'static [&'static str]>,
    /// The files of its part that the running program reads only when it is made to (`reload`). Empty: all of them.
    /// Every other file of the part it opens by its path under `current` each time it uses it, so a revision that
    /// differs from the one in force only in those is put in force by the link (`settled`), and the program is not
    /// made to read anything again. Only a program for which that was shown on the pinned version has an entry.
    told: &'static [&'static str],
    /// Settings in the told files that the running program does not read itself: one of its processes reads the
    /// file and hands the settings to every other process when that one starts (`Given`). None: there is none, and
    /// every change to a told file makes the program read its configuration again.
    given: Option<Given>,
}

/// The transport's lookup tables. Its checkers do not open them: `postconf` reads `main.cf` and `master.cf`, and
/// `postfix check` asks `postconf`, looks at the owners and modes of its directories and goes through the whole queue.
/// Shown on the pinned version: with every table replaced by random bytes, and with no table there at all, all three
/// answer as they did before. A file that is not named here counts as read, so a new one is checked until it is listed.
const POSTFIX_TABLES: &[&str] = &["closed_addresses", "header_checks", "held_recipients", "internal_senders", "own_addresses", "return_checks", "sender_identities", "sender_logins",
    "sender_routes", "store_replies", "virtual_aliases", "virtual_domains", "virtual_mailboxes"];

impl Program {
    /// The files of its part that its checkers do not read (`Volume::stage`).
    fn unread(&self) -> &'static [&'static str] { if self.name == "postfix" { POSTFIX_TABLES } else { &[] } }
    /// Whether the program answers what the agent asks on a connection its port took, within the time given. A
    /// program with nothing to be asked has answered by taking the connection.
    fn answers(&self, stream: &mut TcpStream, within: Duration) -> bool {
        self.asks.is_none_or(|asks| {
            let end = Instant::now() + within;
            stream.set_write_timeout(Some(within)).is_ok() && stream.write_all(asks).is_ok() && options_answered(stream, end)
        })
    }
}

/// The longest answer to `MILTER_OPTIONS` that is read. The pinned filter's has 13 bytes after its length; the protocol
/// lets a list of macro names follow, which it does not send.
const OPTIONS_MOST: usize = 1024;
/// Whether the other side sends the whole answer to `MILTER_OPTIONS` before `end`: a length, then that many bytes, of
/// which the first is the same command and the next twelve are version, actions and steps. A part of it, another
/// command and a connection that ends are no answer. The time is for the answer as a whole, not for each part of it.
fn options_answered(stream: &mut TcpStream, end: Instant) -> bool {
    let mut take = |bytes: &mut [u8]| {
        let mut held = 0;
        while held < bytes.len() {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() || stream.set_read_timeout(Some(left)).is_err() { return false }
            match stream.read(&mut bytes[held..]) {
                Ok(0) => return false,
                Ok(read) => held += read,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return false,
            }
        }
        true
    };
    let mut length = [0; 4];
    if !take(&mut length) { return false }
    let length = u32::from_be_bytes(length) as usize;
    if !(13..=OPTIONS_MOST).contains(&length) { return false }
    let mut answer = vec![0; length];
    take(&mut answer) && answer[0] == b'O'
}

/// `settings`: names of settings whose value is a number, each set on a line of its own that begins with the name
/// (so outside every section), and which only processes that start for one session use. `holder`: a command of the
/// program that lists the process which read the file (as `Program::anew` lists). A revision whose told files
/// differ from those in force only in the numbers of such settings is put in force by the link and by ending that
/// process: the program starts it again when the next process asks, it reads the file in force, and every process
/// started from then on has the new numbers. No running process is told to stop, so no delivery is cut (the pinned
/// store, made to read its configuration again, ends its delivery processes at once, and one that has just stored a
/// message answers the transport with a temporary error: the copies of PRD 0093, order step 8, "duplicates"). A
/// session that was open before keeps the number it started with, as it does when the program reads its
/// configuration again. Only a setting for which all of that was shown on the pinned version is listed.
struct Given { settings: &'static [&'static str], holder: &'static [&'static str] }

/// Where the filter's proxy worker listens (the renderer's ports::FILTER): the port the transport hands mail to.
const RSPAMD_PROXY: u16 = 11332;
/// The transport's listener for mail from other servers, and the store's for deliveries from the transport: the
/// ports of the profile's links. Each program opens all its listeners together.
const POSTFIX_SMTP: u16 = 2525;
const DOVECOT_LMTP: u16 = 2424;
/// How long a program that is signalled has to show that it read its configuration again.
const RELOADED_WITHIN: Duration = Duration::from_secs(30);
/// The file in a volume that says a switch is under way, and from which revision: written before the link moves and
/// removed when the switch has ended either way. An agent that finds it at its start was stopped in between.
const SWITCHING: &str = "switching";
/// The file in a volume with the highest number the agent was given (`Request::Fence`).
const FENCE: &str = "fence";

const PROGRAMS: [Program; 3] = [
    Program { name: "postfix", start: START_POSTFIX, ready: Some(POSTFIX_SMTP), asks: None, cools: true, first: Some(HOLD), reload: Some(&["postfix", "-c", "/revision/current/postfix", "reload"]), given: None, told: &[], anew: None, checks: &[
        Fixed { command: &["postconf", "-c", STAGED, "-n"], silent: true },
        Fixed { command: &["postconf", "-c", STAGED, "-M"], silent: true },
        Fixed { command: &["postfix", "-c", STAGED, "check"], silent: false },
    ] },
    // The store. A reload makes Dovecot end its delivery processes at once, and one that has just stored a message
    // answers the transport with a temporary error, so the transport delivers the message again (PRD 0093, order
    // step 8, "duplicates"). Its account files and its Sieve scripts are read at each sign-in, lookup and delivery,
    // by their path under `current`; only `dovecot.conf` is read at a start or a reload.
    Program { name: "dovecot", start: START_DOVECOT, ready: Some(DOVECOT_LMTP), asks: None, cools: false, first: None, reload: Some(&["doveadm", "-c", "/revision/current/dovecot/dovecot.conf", "reload"]),
        given: Some(Given { settings: &["mail_max_userip_connections"], holder: STORE_SETTINGS }), told: &["dovecot.conf"], anew: Some(STORE_LOOKUPS), checks: &[
        Fixed { command: &["doveconf", "-c", "{staged}/dovecot.conf", "-n"], silent: true },
    ] },
    Program { name: "rspamd", start: START_RSPAMD, ready: Some(RSPAMD_PROXY), asks: Some(MILTER_OPTIONS), cools: false, first: None, reload: None, given: None, told: &[], anew: None, checks: &[
        Fixed { command: &["rspamadm", "configtest", "-c", "{staged}/rspamd.conf"], silent: false },
    ] },
];
// The store's process that answers sign-ins and lookups of accounts. It looks at an account file at most once in a
// second; one that is ended is started again by the store at the next sign-in or lookup, and reads the files in force.
const STORE_LOOKUPS: &[&str] = &["doveadm", "-c", "/revision/current/dovecot/dovecot.conf", "-f", "tab", "process", "status", "auth"];
// The store's process that read `dovecot.conf` and hands its settings to each process that starts (shown on the
// pinned store: with the file changed and nothing else done, new sessions had the old limit and the old name; with
// this process ended, the next sign-ins were held to the new limit). The limit on a member's sessions is used by
// the processes that start for a sign-in and by nothing that keeps running.
const STORE_SETTINGS: &[&str] = &["doveadm", "-c", "/revision/current/dovecot/dovecot.conf", "-f", "tab", "process", "status", "config"];
// The store only. The agent reads a count and an exit code, never what a session holds.
const SESSIONS_END: &[&str] = &["doveadm", "-c", "/revision/current/dovecot/dovecot.conf", "kick", USER];
const SESSIONS: &[&str] = &["doveadm", "-c", "/revision/current/dovecot/dovecot.conf", "-f", "tab", "who", USER];
const SIGN_IN: &[&str] = &["doveadm", "-c", "/revision/current/dovecot/dovecot.conf", "auth", "lookup", USER];
// The transport only. One line for each queued message; the agent counts the lines.
const QUEUE: &[&str] = &["postqueue", "-c", "/revision/current/postfix", "-j"];
// The transport only (E-22). A volume without a revision beside a queue with mail is a restored installation (or a
// replaced volume), and nobody can say from here what was delivered after that queue was copied. So everything in the
// queue is put on hold before the transport starts for the first time, and stays there until Mail asks for the
// release. The queue itself keeps the state: a restart of the agent, the transport or Mail releases nothing.
const HOLD: &[&str] = &["postsuper", "-c", STAGED, "-h", "ALL"];
/// Releases the messages whose queue identifiers it is given, one a line, and no other.
const RELEASE: &[&str] = &["postsuper", "-c", "/revision/current/postfix", "-H", "-"];
/// Where the store keeps the mailboxes: a directory for each organization, in it one for each mailbox.
const MAILBOXES: &str = "/srv/vmail";

/// The commands of the agent's own that are running now. The agent is the first process of its workload and collects
/// every process that ends there, but not these: whoever started one collects it. The lock is held while one is
/// started and while the agent looks for ended processes, so neither sees the other half-done.
static OURS: std::sync::Mutex<std::collections::BTreeSet<u32>> = std::sync::Mutex::new(std::collections::BTreeSet::new());
fn ours() -> std::sync::MutexGuard<'static, std::collections::BTreeSet<u32>> { OURS.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) }
struct Ours(u32);
impl Drop for Ours { fn drop(&mut self) { ours().remove(&self.0); } }

static STOP: AtomicBool = AtomicBool::new(false);
extern "C" fn stop(_: libc::c_int) { STOP.store(true, Ordering::SeqCst) }

fn log(text: &str) { eprintln!("{NAME}: {text}") }

/// Sets the time a file was last changed, in whole seconds. Nothing else of the file changes.
fn dated(path: &Path, seconds: i64) -> bool {
    let Ok(path) = std::ffi::CString::new(std::os::unix::ffi::OsStrExt::as_bytes(path.as_os_str())) else { return false };
    let times = [libc::timespec { tv_sec: 0, tv_nsec: libc::UTIME_OMIT }, libc::timespec { tv_sec: seconds as _, tv_nsec: 0 }];
    unsafe { libc::utimensat(libc::AT_FDCWD, path.as_ptr(), times.as_ptr(), 0) == 0 }
}
fn clock_seconds() -> i64 {
    // The unit tests can hold the clock still, as a clock that is set back does for a while.
    #[cfg(test)]
    { let held = tests::CLOCK.load(std::sync::atomic::Ordering::SeqCst); if held != 0 { return held } }
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |since| since.as_secs() as i64)
}

/// Runs one fixed command to its end, for at most a minute. Its output never leaves the workload: the error stream
/// goes to the workload's own log, and only the exit code and, for a count, the number of lines are used.
fn fixed(command: &[&str], replace: (&str, &str), silent: bool) -> Option<(bool, Vec<u8>)> {
    ran(command, replace).map(|ran| (ran.code == Some(0) && !(silent && !ran.errors.is_empty()), ran.output))
}

/// What a fixed command left: its exit code (None when a signal ended it), its output and its error stream.
struct Ran { code: Option<i32>, output: Vec<u8>, errors: Vec<u8> }

fn ran(command: &[&str], replace: (&str, &str)) -> Option<Ran> { fed(command, replace, None) }

/// `given` is what the command reads on its input: nothing without it.
fn fed(command: &[&str], replace: (&str, &str), given: Option<String>) -> Option<Ran> {
    let arguments: Vec<String> = command.iter().map(|argument| argument.replace(replace.0, replace.1)).collect();
    let (mut child, _ours) = {
        let mut running = ours();
        let child = Command::new(&arguments[0]).args(&arguments[1..]).env_clear().env("PATH", PATH).stdin(if given.is_some() { Stdio::piped() } else { Stdio::null() }).stdout(Stdio::piped()).stderr(Stdio::piped())
            .spawn().map_err(|error| log(&format!("{} could not be run: {error}", command[0]))).ok()?;
        running.insert(child.id());
        let id = child.id();
        (child, Ours(id))
    };
    let (mut out, mut err) = (child.stdout.take()?, child.stderr.take()?);
    // Written beside the readers, and closed at the end; a command that does not read it ends by itself or is ended.
    if let (Some(given), Some(mut input)) = (given, child.stdin.take()) { std::thread::spawn(move || { let _ = input.write_all(given.as_bytes()); }); }
    let reader = std::thread::spawn(move || { let mut bytes = Vec::new(); let _ = out.read_to_end(&mut bytes); bytes });
    let errors = std::thread::spawn(move || { let mut bytes = Vec::new(); let _ = err.read_to_end(&mut bytes); bytes });
    let end = Instant::now() + Duration::from_secs(60);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < end => std::thread::sleep(Duration::from_millis(10)),
            _ => { let _ = child.kill(); let _ = child.wait(); log(&format!("{} did not end", command[0])); return None }
        }
    };
    let (output, errors) = (reader.join().ok()?, errors.join().ok()?);
    if !errors.is_empty() { let _ = std::io::stderr().write_all(&errors); }
    Some(Ran { code: status.code(), output, errors })
}

/// The open sessions of one user in what `doveadm -f tab who USER` printed: the header, then one row for each
/// service the user has sessions with, the count in the second column. None for anything else. A row that can not be
/// read is not skipped: a count is never guessed.
fn sessions_in(output: &[u8], user: &str) -> Option<u32> {
    let mut lines = std::str::from_utf8(output).ok()?.lines();
    let header: Vec<&str> = lines.next()?.split('\t').collect();
    if header.len() < 2 || header[0] != "username" || header[1] != "#" { return None }
    let mut sessions = 0u32;
    for line in lines {
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() != header.len() || fields[0] != user || !fields[1].bytes().all(|b| b.is_ascii_digit()) { return None }
        sessions = sessions.checked_add(fields[1].parse().ok()?)?;
    }
    Some(sessions)
}

/// The messages on hold in what `postqueue -j` printed: one JSON object for each queued message, which lists the
/// recipients it still has to be delivered to and no other. None: a line can not be read; nothing is left out silently.
fn held_in(output: &[u8]) -> Option<Vec<wire::Waiting>> {
    let mut held = Vec::new();
    for line in std::str::from_utf8(output).ok()?.lines() {
        let message: serde_json::Value = serde_json::from_str(line).ok()?;
        if message["queue_name"].as_str()? != "hold" { continue }
        let recipients = message["recipients"].as_array()?.iter().map(|one| one["address"].as_str().map(str::to_owned)).collect::<Option<Vec<_>>>()?;
        held.push(wire::Waiting { message: message["queue_id"].as_str()?.to_owned(), arrived: message["arrival_time"].as_i64()?, sender: message["sender"].as_str()?.to_owned(), recipients });
    }
    Some(held)
}

/// The queue identifiers to release: every held message, if what is held is what was reviewed. Refused otherwise, and
/// for an identifier the transport does not write.
fn releasing(held: &[wire::Waiting], review: &str) -> Result<Vec<String>, Why> {
    if wire::reviewed(held) != review { return Err(Why::NotReviewed) }
    if !held.iter().all(|one| wire::is_message(&one.message)) { return Err(Why::Failed) }
    Ok(held.iter().map(|one| one.message.clone()).collect())
}

/// How many messages the transport's command says it put on hold ("postsuper: Placed on hold: 3 messages"). It says
/// nothing when there was none to hold.
fn placed_on_hold(errors: &[u8]) -> u64 {
    String::from_utf8_lossy(errors).lines().filter_map(|line| line.split_once("Placed on hold: ")?.1.split(' ').next()?.parse::<u64>().ok()).sum()
}

/// What the transport holds back now.
fn on_hold() -> Result<Vec<wire::Waiting>, Why> { fixed(QUEUE, ("", ""), false).filter(|(done, _)| *done).and_then(|(_, output)| held_in(&output)).ok_or(Why::Failed) }

/// Releases what was reviewed and nothing else: what is on hold is read again here, and only its identifiers are given
/// to the command, so a message that is put on hold meanwhile stays. Done only when none of them is on hold any more;
/// a failure after the command ran may have released some of them.
fn release(review: &str) -> Result<(), Why> {
    let wanted = releasing(&on_hold()?, review)?;
    if wanted.is_empty() { return Ok(()) }
    fed(RELEASE, ("", ""), Some(wanted.iter().map(|id| format!("{id}\n")).collect())).filter(|ran| ran.code == Some(0)).ok_or(Why::Failed)?;
    if on_hold()?.iter().any(|one| wanted.contains(&one.message)) { return Err(Why::Failed) }
    Ok(())
}

/// The mailbox directories, as `ORGANIZATION/MAILBOX`, in order. None: the volume could not be read.
fn mailboxes_in(root: &Path) -> Option<Vec<String>> {
    let directories = |of: &Path| -> Option<Vec<String>> {
        fs::read_dir(of).ok()?.map(|entry| { let entry = entry.ok()?; Some(entry.file_type().ok()?.is_dir().then(|| entry.file_name().to_string_lossy().into_owned())) }).collect::<Option<Vec<_>>>().map(|found| found.into_iter().flatten().collect())
    };
    let mut found = Vec::new();
    for organization in directories(root)? {
        // A new volume's own directory, which is no organization's.
        if organization == "lost+found" { continue }
        for mailbox in directories(&root.join(&organization))? { found.push(format!("{organization}/{mailbox}")); }
    }
    found.sort();
    Some(found)
}

/// The process ids in the answer of a command that lists processes (`Program::anew`): a header line with a column
/// `pid`, then one line for each process. None: the answer is not of that form, and nothing is concluded from it. A number
/// that is no positive `pid_t` is not of that form: as a negative one it would name a process group to `kill`.
fn processes_in(output: &[u8]) -> Option<Vec<u32>> {
    let mut lines = std::str::from_utf8(output).ok()?.lines();
    let header: Vec<&str> = lines.next()?.split('\t').collect();
    let column = header.iter().position(|name| *name == "pid")?;
    let mut found = Vec::new();
    for line in lines {
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() != header.len() || fields[column].is_empty() || !fields[column].bytes().all(|b| b.is_ascii_digit()) { return None }
        found.push(fields[column].parse().ok().filter(|pid| *pid > 1 && libc::pid_t::try_from(*pid).is_ok())?);
    }
    Some(found)
}

/// The transport's programs that take mail from a client, and those that queue it, route it and deliver it.
const TAKES_MAIL: [&str; 1] = ["smtpd"];
const DELIVERS: [&str; 5] = ["cleanup", "smtp", "lmtp", "qmgr", "trivial-rewrite"];
/// Ends every session process that was started before `since` (its client got no answer for a message that was not
/// taken, and sends it again), and counts the processes of the transport from before that still work.
/// None: it can not be said.
fn drained(since: u64) -> Option<u32> {
    if since == 0 { return None }
    let (mut left, mut sessions) = (0, Vec::new());
    for entry in fs::read_dir("/proc").ok()?.flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(|name| name.parse::<u32>().ok()) else { continue };
        // A process that ended since is none.
        let Ok(stat) = fs::read_to_string(entry.path().join("stat")) else { continue };
        let (name, rest) = stat.split_once('(').and_then(|(_, rest)| rest.rsplit_once(')'))?;
        let fields: Vec<&str> = rest.split_whitespace().collect();
        let (state, began) = (*fields.first()?, fields.get(19)?.parse::<u64>().ok()?);
        if state == "Z" || began > since { continue }
        if TAKES_MAIL.contains(&name) { sessions.push(pid); left += 1 } else if DELIVERS.contains(&name) { left += 1 }
    }
    signalled(&sessions, libc::SIGTERM);
    Some(left)
}
/// The transport's programs that carry a message to its recipient, and note in the queue what became of it.
const CARRIES: [&str; 2] = ["smtp", "lmtp"];
/// The processes of one of these names that are not over.
fn at_work(names: &[&str]) -> Vec<u32> {
    fs::read_dir("/proc").into_iter().flatten().flatten().filter_map(|entry| {
        let pid = entry.file_name().to_str()?.parse::<u32>().ok()?;
        let stat = fs::read_to_string(entry.path().join("stat")).ok()?;
        let (name, rest) = stat.split_once('(')?.1.rsplit_once(')')?;
        (names.contains(&name) && !rest.trim_start().starts_with('Z')).then_some(pid)
    }).collect()
}
/// Now, on the clock that /proc gives the start of a process in.
fn ticks() -> u64 {
    let mut now = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    let each = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if each <= 0 || unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut now) } != 0 { return 0 }
    now.tv_sec as u64 * each as u64 + now.tv_nsec as u64 * each as u64 / 1_000_000_000
}

/// Whether a process is over: it is not there, or only its exit is left to be collected by the one that started it.
fn gone(pid: u32) -> bool {
    match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => stat.rsplit_once(')').is_some_and(|(_, rest)| rest.trim_start().starts_with('Z')),
        Err(error) => error.kind() == std::io::ErrorKind::NotFound,
    }
}

/// What the exit code of `doveadm auth lookup USER` says. 0: the store knows the user and would take a sign-in.
/// 67 (no such user): definitely not. Anything else, 75 (temporary failure) above all, a signal, a command that did
/// not run: the store did not answer, and that is never read as "sign-in refused".
fn sign_in_of(code: Option<i32>) -> Option<bool> { match code { Some(0) => Some(true), Some(67) => Some(false), _ => None } }

fn digest_of(directory: &Path) -> Option<String> {
    fn walk(directory: &Path, prefix: &str, found: &mut BTreeMap<String, Vec<u8>>) -> Option<()> {
        for entry in fs::read_dir(directory).ok()? {
            let entry = entry.ok()?;
            let (name, kind) = (entry.file_name().into_string().ok()?, entry.file_type().ok()?);
            let path = if prefix.is_empty() { name } else { format!("{prefix}/{name}") };
            if kind.is_dir() { walk(&entry.path(), &path, found)? } else if kind.is_file() { found.insert(path, fs::read(entry.path()).ok()?); } else { return None }
        }
        Some(())
    }
    let mut found = BTreeMap::new();
    walk(directory, "", &mut found)?;
    Some(wire::digest(found.iter().map(|(path, bytes)| (path.as_str(), bytes.as_slice()))))
}

/// A program's revision volume: what is staged there and what is in force. Nothing here is the agent's own state, so
/// a connection can check and stage a revision while the agent answers others.
#[derive(Clone)]
struct Volume { program: &'static Program, root: PathBuf,
    /// The copies that write into this store now (`copy.rs`).
    takes: Arc<copy::Takes>,
    /// What the connections of the transport's agent noted about its queue (`queue.rs`).
    noting: Arc<queue::Noting>,
    /// The digest of the files the program's checkers read, as they last accepted them in the life of this agent.
    accepted: Arc<std::sync::Mutex<Option<String>>> }

struct Agent { volume: Volume, child: Option<u32>, loaded: Option<Named>, reads: u64,
    /// When the lease is over, on the clock of `monotonic_ms`. 0: there was none yet.
    until: u64,
    /// What a switch that is under way gives the program if it takes the revision.
    offered: u64,
    lapses: u64,
    /// When the program was last made to read its configuration, in the clock ticks of /proc. 0: not known.
    read_at: u64,
    /// When the program was last started, on the clock of the lease.
    started: u64,
    /// The program took a connection on its port since that start, or was given `SETTLES_MS` to.
    listens: bool,
    /// Until when the watcher may still be ending a program whose lease was over: what the agent can no longer find
    /// (a process whose parent the watcher's request ended first) is gone by then, and nothing is started before.
    clear: u64,
    /// The pipe to the process that stops the program when the lease is over, and that process.
    watch: Option<Watch>,
    /// That process is gone, or can not be told: the program may not run.
    alone: bool }
struct Watch { pipe: fs::File, pid: u32 }

/// The clock of the lease: the same for the agent and the process that watches it, and never set back.
fn monotonic_ms() -> u64 {
    let mut now = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now); }
    let now = now.tv_sec as u64 * 1000 + now.tv_nsec as u64 / 1_000_000;
    // The unit tests move this clock ahead where a case needs time to pass.
    #[cfg(test)]
    let now = now + tests::AHEAD.load(std::sync::atomic::Ordering::SeqCst);
    now
}
/// How long after its start a program may answer its reload command with a failure that says nothing about the revision.
const SETTLES_MS: u64 = 3_000;
#[cfg(not(test))]
const fn settles_ms() -> u64 { SETTLES_MS }
#[cfg(test)]
fn settles_ms() -> u64 { tests::SETTLES.load(std::sync::atomic::Ordering::SeqCst) }
/// How long the watcher waits at most before it looks at the clock again. Shorter in the unit tests, which move it.
const LOOKS_AGAIN_MS: u64 = if cfg!(test) { 10 } else { 60_000 };
/// A lease with less than this left is over for the agent: the watcher may be ending the program already.
/// The first packet of a milter session (SMFIC_OPTNEG: version 6, every action, no step left out), which a worker of
/// the filter's proxy answers with its own options at once (the pinned image: 17 bytes, within a millisecond). The
/// transport begins every session with the filter this way. The agent closes the connection after the answer.
const MILTER_OPTIONS: &[u8] = &[0, 0, 0, 13, b'O', 0, 0, 0, 6, 0, 0, 1, 0xff, 0, 0, 0, 0];
const LEASE_MARGIN_MS: u64 = 50;
/// How long the agent waits for the clock of the day to show the next second (`Agent::settled`).
const CLOCK_WITHIN_MS: u64 = 1_200;

/// How long an ordinary stop of the workload waits for the program. Less than the time Compose (10 seconds) and
/// Kubernetes (30 seconds) give a workload that names none, before they end it. The definitions name none.
const ENDS_WITHIN: Duration = Duration::from_secs(8);
/// How long a renewal or a switch lets the program run: `wire::LEASE_MS`, and nothing else in the agent that is
/// built. Only the unit tests have another value: a lease that no machine is too slow for, which is over when a test
/// moves the clock past it, and not because the machine was busy.
#[cfg(not(test))]
const fn lease_ms() -> u64 { wire::LEASE_MS }
#[cfg(test)]
fn lease_ms() -> u64 { tests::LEASE.load(std::sync::atomic::Ordering::SeqCst) }

/// The processes that descend from the ones in `known`, added to it, as /proc names them now. A program is not one
/// process group: Postfix's master makes a session of its own, so a signal to the group of what the agent started
/// reaches the script that started the master and not the master.
fn family(known: &mut std::collections::BTreeSet<u32>) {
    loop {
        let Ok(entries) = fs::read_dir("/proc") else { return };
        let mut grew = false;
        for entry in entries.flatten() {
            let Some(pid) = entry.file_name().to_str().and_then(|name| name.parse::<u32>().ok()) else { continue };
            if known.contains(&pid) { continue }
            let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else { continue };
            let parent = stat.rsplit_once(')').and_then(|(_, after)| after.split_whitespace().nth(1)?.parse::<u32>().ok());
            if parent.is_some_and(|parent| known.contains(&parent)) { grew |= known.insert(pid); }
        }
        if !grew { return }
    }
}
/// The process is there and is more than an entry that waits to be collected.
fn runs(pid: u32) -> bool {
    fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| stat.rsplit_once(')').is_some_and(|(_, after)| !after.trim_start().starts_with('Z')))
}

/// The user a process runs as (its real one, which is what the right to signal it is decided by).
fn user_of(pid: u32) -> Option<u32> {
    fs::read_to_string(format!("/proc/{pid}/status")).ok()?.lines().find_map(|line| line.strip_prefix("Uid:"))?.split_whitespace().next()?.parse().ok()
}
/// Sends a signal to processes of the workload, whatever user they run as. The workload has no right to signal the
/// processes of another user (CAP_KILL is not in the profile), and most of the transport's programs run as one. The
/// refusal went unseen: a session that was open when the lease ended still handed in its message. The agent may change
/// its user, as the programs do when they start. This thread takes the other user as its effective one, signals, and
/// takes its own again. No process is started for it, so it works when the workload may have no more processes, which is
/// when many sessions are open. The real and the saved user stay the agent's, so the other user can signal nothing here.
/// The system call is made directly: the C library's function would change every thread of the agent. This thread does
/// nothing but signal in between, and if it can not go back the whole process ends, and the workload with it.
fn signalled(pids: &[u32], signal: libc::c_int) {
    let mut others = std::collections::BTreeMap::<u32, Vec<libc::pid_t>>::new();
    for pid in pids {
        if unsafe { libc::kill(*pid as libc::pid_t, signal) } == 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) { continue }
        if let Some(user) = user_of(*pid) { others.entry(user).or_default().push(*pid as libc::pid_t) }
    }
    const SAME: libc::c_long = -1;
    let own = unsafe { libc::geteuid() };
    for (user, pids) in others {
        if unsafe { libc::syscall(libc::SYS_setresuid, SAME, libc::c_long::from(user), SAME) } != 0 {
            log(&format!("{} processes of user {user} could not be signalled: {}", pids.len(), std::io::Error::last_os_error()));
            continue
        }
        for pid in &pids { unsafe { libc::kill(*pid, signal); } }
        if unsafe { libc::syscall(libc::SYS_setresuid, SAME, libc::c_long::from(own), SAME) } != 0 || unsafe { libc::geteuid() } != own {
            log("the agent could not take its own user again after it signalled another user's processes, and ends");
            unsafe { libc::_exit(1) }
        }
    }
}

/// How long `ended` goes on ending what still runs after the first SIGKILL. Even then everything is over within the
/// 5 seconds of E-29: the lease (3 s), the time to stop (300 ms), this, and the agent's own last look (`LAST_LOOK_MS`).
const GONE_WITHIN_MS: u64 = 1_000;
/// The same, when the workload ends right after it, which ends whatever is left.
const LAST_LOOK_MS: u64 = 100;
/// Ends a program whose lease is over, with everything it started, in whatever group or session: it is told to stop,
/// and after `within` milliseconds every process of it is ended, whether it stopped or not. Before they are ended
/// they are held where they stand, so that none starts another that is not seen. A process that outlived its parent
/// before it was first seen here is not found; the family is read every 10 ms while the program is told to stop.
/// What carries a message to its recipient (`CARRIES`) is not told to stop, which would end it at once: it has the same
/// `within` milliseconds at most to finish, so that a message its receiver took is not delivered again.
/// Returns when none of them runs any more, or after `still` milliseconds with those that still do.
#[must_use]
fn ended(program: u32, within: u64, still: u64) -> Vec<u32> {
    let group = -(program as libc::pid_t);
    let (mut known, mut told) = (std::collections::BTreeSet::from([program]), std::collections::BTreeSet::new());
    let stop = monotonic_ms() + within;
    while within > 0 {
        family(&mut known);
        let carries = at_work(&CARRIES);
        let new: Vec<u32> = known.iter().copied().filter(|pid| !carries.contains(pid) && told.insert(*pid)).collect();
        signalled(&new, libc::SIGTERM);
        if monotonic_ms() >= stop || !known.iter().any(|pid| runs(*pid)) { break }
        std::thread::sleep(Duration::from_millis(10));
    }
    loop {
        unsafe { libc::kill(group, libc::SIGSTOP); }
        signalled(&known.iter().copied().collect::<Vec<_>>(), libc::SIGSTOP);
        let before = known.len();
        family(&mut known);
        if known.len() == before { break }
    }
    unsafe { libc::kill(group, libc::SIGKILL); }
    let end = monotonic_ms() + still;
    loop {
        // Only what was there all the time: a number that is free again could be another process's.
        known.retain(|pid| runs(*pid));
        family(&mut known);
        let left: Vec<u32> = known.iter().copied().collect();
        if left.is_empty() { return left }
        if monotonic_ms() >= end {
            log(&format!("processes that still run although the lease is over: {left:?}"));
            return left
        }
        signalled(&left, libc::SIGKILL);
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The watcher: reads what the agent tells it (16 bytes: when the lease is over, and the program's process), and ends
/// the program at that moment unless it was told a later one first. When the agent is gone it ends the program and
/// returns; also when something of the program still runs after that. It never extends a lease by itself.
fn watching(pipe: libc::c_int) {
    let (mut until, mut program) = (0u64, 0u32);
    loop {
        let wait = if program == 0 { -1 } else { until.saturating_sub(monotonic_ms()).min(LOOKS_AGAIN_MS) as libc::c_int };
        let mut asked = libc::pollfd { fd: pipe, events: libc::POLLIN, revents: 0 };
        if unsafe { libc::poll(&mut asked, 1, wait) } > 0 {
            let (mut message, mut read) = ([0u8; 16], 0);
            while read < message.len() {
                let got = unsafe { libc::read(pipe, message[read..].as_mut_ptr().cast(), message.len() - read) };
                if got < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted { continue }
                if got <= 0 {
                    if program != 0 { let _ = ended(program, wire::STOPS_WITHIN_MS, GONE_WITHIN_MS); }
                    return
                }
                read += got as usize;
            }
            until = u64::from_be_bytes(message[..8].try_into().expect("8 bytes"));
            program = u32::from_be_bytes(message[8..12].try_into().expect("4 bytes"));
            continue
        }
        if program != 0 && monotonic_ms() >= until {
            // Something can not be ended from here. Without its watcher the agent ends the workload, and that ends it.
            if !ended(program, wire::STOPS_WITHIN_MS, GONE_WITHIN_MS).is_empty() { return }
            program = 0
        }
    }
}

/// Starts the watcher as a process of its own. Called before the agent has a thread, a key or a listener.
fn watch() -> Result<Watch, String> {
    let mut ends = [0 as libc::c_int; 2];
    if unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) } != 0 { return Err("the lease watcher's pipe could not be made".into()) }
    match unsafe { libc::fork() } {
        -1 => Err("the lease watcher could not be started".into()),
        0 => {
            unsafe { libc::close(ends[1]); }
            watching(ends[0]);
            unsafe { libc::_exit(0) }
        }
        pid => {
            unsafe { libc::close(ends[0]); }
            Ok(Watch { pipe: unsafe { fs::File::from_raw_fd(ends[1]) }, pid: pid as u32 })
        }
    }
}
impl std::ops::Deref for Agent { type Target = Volume; fn deref(&self) -> &Volume { &self.volume } }

impl Volume {
    fn revisions(&self) -> PathBuf { self.root.join("revisions") }
    fn directory(&self, named: (u64, &str)) -> PathBuf { self.revisions().join(if named.0 == 0 { named.1.to_owned() } else { format!("{}-{}", named.0, named.1) }) }

    /// A revision directory by its name: `NUMBER-HASH` as this agent staged it, or `HASH` alone as an operator restored
    /// it into the volume (revision 0). The hash of its files is the one recorded beside them when it was staged.
    fn named(&self, name: &str) -> Option<Named> {
        let (revision, hash) = match name.split_once('-') { Some((number, hash)) => (number.parse::<u64>().ok().filter(|n| *n > 0 && n.to_string() == number)?, hash), None => (0, name) };
        if !wire::is_hash(hash) { return None }
        let directory = self.revisions().join(name);
        let part = match fs::read_to_string(directory.join("part.sha256")) { Ok(part) => part.trim().to_owned(), Err(_) if revision == 0 => digest_of(&directory.join(self.program.name))?, Err(_) => return None };
        wire::is_hash(&part).then(|| Named { revision, hash: hash.to_owned(), part })
    }
    fn current(&self) -> Option<Named> {
        let target = fs::read_link(self.root.join("current")).ok()?;
        self.named(target.strip_prefix("revisions").ok()?.to_str()?)
    }
    /// The highest number this agent was given: 0 before the first. None: it is there and can not be read, and then
    /// nothing may be taken for new enough.
    fn fence(&self) -> Option<u64> {
        match fs::read_to_string(self.root.join(FENCE)) { Ok(text) => text.trim().parse().ok(), Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(0), Err(_) => None }
    }
    /// The mailboxes that a revision of the store closes (`render`'s file `closed`): those of the one in force, or of
    /// the one in this directory. None: it could not be read.
    fn closed_in(&self, directory: &Path) -> Option<std::collections::BTreeSet<String>> {
        match fs::read_to_string(directory.join(self.program.name).join("closed")) { Ok(text) => Some(text.lines().map(str::to_owned).collect()), Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(Default::default()), Err(_) => None }
    }
    fn closed(&self) -> Option<std::collections::BTreeSet<String>> { self.closed_in(&self.root.join("current")) }
    /// Takes a number that is not older than the last. A copy that was begun under an older one is ended first, so
    /// nothing writes into a store under a number that is over.
    fn fenced(&self, fence: u64) -> Result<(), Why> {
        let running = copy::takes(self);
        let now = self.fence().ok_or(Why::Failed)?;
        if fence < now { return Err(Why::Fenced) }
        if fence == now { return Ok(()) }
        if !copy::end_takes(&running, &Default::default()) { return Err(Why::Failed) }
        let next = self.root.join(".fence");
        let written = fs::File::create(&next).and_then(|mut file| { writeln!(file, "{fence}")?; file.sync_all() }).and_then(|_| fs::rename(&next, self.root.join(FENCE)))
            .and_then(|_| fs::File::open(&self.root)?.sync_all());
        drop(running);
        written.map_err(|error| { log(&format!("the number could not be kept: {error}")); Why::Failed })
    }
    fn current_fence(&self, fence: u64) -> Result<(), Why> { match self.fence() { Some(now) if fence >= now => Ok(()), Some(_) => Err(Why::Fenced), None => Err(Why::Failed) } }

    fn intact(&self, named: &Named) -> bool { digest_of(&self.directory((named.revision, &named.hash)).join(self.program.name)).is_some_and(|found| found == named.part) }

    fn stage(&self, revision: u64, hash: &str, part: &str, files: &[wire::File]) -> Result<(), Why> {
        if revision == 0 || !wire::is_hash(hash) || !wire::is_hash(part) || files.is_empty() || files.len() > wire::FILES_MOST { return Err(Why::Malformed) }
        let mut decoded = BTreeMap::new();
        for file in files {
            if !wire::is_path(&file.path) { return Err(Why::Unsafe) }
            let bytes = STANDARD.decode(&file.content).map_err(|_| Why::Malformed)?;
            // A key is an operator secret and is never part of a revision.
            if bytes.windows(10).any(|window| window == b"-----BEGIN") { return Err(Why::Unsafe) }
            if decoded.insert(file.path.as_str(), bytes).is_some() { return Err(Why::Malformed) }
        }
        if wire::digest(decoded.iter().map(|(path, bytes)| (*path, bytes.as_slice()))) != part { return Err(Why::HashMismatch) }
        let end = self.directory((revision, hash));
        if end.exists() {
            if self.named(end.file_name().and_then(|name| name.to_str()).unwrap_or_default()).is_some_and(|named| named.part == part && self.intact(&named)) { return Ok(()) }
            if self.current().is_some_and(|current| current.revision == revision && current.hash == hash) { return Err(Why::InForce) }
            fs::remove_dir_all(&end).map_err(|_| Why::Failed)?;
        }
        let incoming = self.revisions().join(format!(".incoming-{revision}-{hash}"));
        let _ = fs::remove_dir_all(&incoming);
        let written = (|| -> std::io::Result<()> {
            let home = incoming.join(self.program.name);
            fs::create_dir_all(&home)?;
            for directory in [&self.revisions(), &incoming, &home] { fs::set_permissions(directory, fs::Permissions::from_mode(wire::DIRECTORY_MODE))?; }
            for (path, bytes) in &decoded {
                let target = home.join(path);
                let mut parent = target.parent().expect("a file has a directory").to_path_buf();
                fs::create_dir_all(&parent)?;
                while parent != home { fs::set_permissions(&parent, fs::Permissions::from_mode(wire::DIRECTORY_MODE))?; parent.pop(); }
                let mut file = fs::File::create(&target)?;
                file.write_all(bytes)?;
                file.set_permissions(fs::Permissions::from_mode(wire::file_mode(self.program.name)))?;
                file.sync_all()?;
                drop(file);
                if self.program.cools && !dated(&target, clock_seconds() - COOLED) { return Err(std::io::Error::other("the file's time could not be set")) }
            }
            fs::write(incoming.join("part.sha256"), format!("{part}\n"))?;
            fs::set_permissions(incoming.join("part.sha256"), fs::Permissions::from_mode(0o644))
        })();
        let checked = written.map_err(|error| { log(&format!("revision {revision} could not be written: {error}")); Why::Failed }).and_then(|_| {
            let staged = incoming.join(self.program.name);
            // The checkers are fixed programs of this image. Given the bytes they accepted before, they accept them
            // again, so they are run only when a file they read is another one. The transport's checker took 0.6 to
            // 1.1 seconds of the lease from every withdrawal of access, which changes tables only (PRD 0093, piece
            // 8c-34), and longer the more mail is queued. An agent that was started again checks once.
            let read = wire::digest(decoded.iter().filter(|(path, _)| !self.program.unread().contains(*path)).map(|(path, bytes)| (*path, bytes.as_slice())));
            let mut accepted = self.accepted.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            let checks = if accepted.as_ref() == Some(&read) { &[] } else { self.program.checks };
            for check in checks {
                match fixed(check.command, (STAGED, staged.to_str().ok_or(Why::Failed)?), check.silent) {
                    Some((true, _)) => {}
                    Some((false, _)) => { log(&format!("{} refused revision {revision}", check.command[0])); return Err(Why::CheckRefused) }
                    None => return Err(Why::Failed),
                }
            }
            *accepted = Some(read);
            fs::rename(&incoming, &end).and_then(|_| fs::File::open(self.revisions())?.sync_all()).map_err(|_| Why::Failed)
        });
        if checked.is_err() { let _ = fs::remove_dir_all(&incoming); }
        checked
    }
}

impl Agent {
    fn state(&self) -> State {
        let current = self.current();
        let mut staged: Vec<Named> = fs::read_dir(self.revisions()).into_iter().flatten().flatten()
            .filter_map(|entry| self.named(entry.file_name().to_str()?)).filter(|named| Some(named) != current.as_ref()).collect();
        staged.sort_by(|a, b| (a.revision, &a.hash).cmp(&(b.revision, &b.hash)));
        State { protocol: wire::PROTOCOL, program: self.program.name.to_owned(), running: self.child.is_some(), loaded: self.loaded.clone(),
            intact: current.as_ref().is_some_and(|named| self.intact(named)), current, staged, reads: self.reads, leased: self.child.is_some() && self.leased(), lapses: self.lapses, fence: self.fence().unwrap_or(u64::MAX) }
    }

    fn transport(&self) -> Result<(), Why> { if self.program.name != "postfix" { Err(Why::NotThisProgram) } else if self.child.is_none() { Err(Why::Failed) } else { Ok(()) } }

    fn leased(&self) -> bool { self.until > monotonic_ms() + LEASE_MARGIN_MS }

    /// Tells the watcher when the lease is over and which process is the program's.
    fn tell(&mut self) {
        let Some(watch) = &mut self.watch else { return };
        let mut message = [0u8; 16];
        message[..8].copy_from_slice(&self.until.to_be_bytes());
        message[8..12].copy_from_slice(&self.child.unwrap_or(0).to_be_bytes());
        if watch.pipe.write_all(&message).is_err() { self.alone = true }
    }

    /// Ends the program and collects it. If something of it still runs afterwards the agent goes on as it does without its
    /// watcher: it starts nothing any more, and `collect` ends the workload, and with it what is left. The program is
    /// not waited for then: that could last for ever.
    fn finish(&mut self, child: u32) {
        if ended(child, 0, GONE_WITHIN_MS).is_empty() { unsafe { libc::waitpid(child as libc::pid_t, std::ptr::null_mut(), 0); } } else { self.alone = true }
    }

    /// Ends what is left of a transport that is over. What the agent started is a script, and the watcher finds the
    /// transport only through it. When the script ended by itself, or the watcher had to wait for the processor, the
    /// transport can still be there, and would take mail without a lease while the agent says that nothing runs (E-29).
    /// So once the watcher has had its time (`clear`) and the agent runs no program, a `master` or a session is ended
    /// from here, whether anybody renews or not. What can not be ended ends the workload, as in `finish`.
    /// The two other programs are what the agent started, so nothing stands between them and the watcher.
    fn leaves_nothing(&mut self) {
        if self.program.name != "postfix" || self.watch.is_none() || self.child.is_some() || monotonic_ms() < self.clear { return }
        for left in at_work(&["master"]).into_iter().chain(at_work(&TAKES_MAIL)) {
            if !runs(left) { continue }
            log(&format!("process {left} of a transport that is over still ran, and is ended"));
            if !ended(left, 0, GONE_WITHIN_MS).is_empty() { self.alone = true }
        }
    }

    /// The lease is over and the program is still there, because the watcher is about to end it or is ending it:
    /// the agent ends it now, so that nothing it answers afterwards speaks of a program that is on its way out.
    fn lapsed(&mut self) {
        let Some(child) = self.child else { return };
        // Without a watcher (the unit tests that are not about the lease) nothing ends a program, and neither does this.
        if self.leased() || self.watch.is_none() { return }
        self.clearing(self.until);
        self.finish(child);
        (self.child, self.loaded) = (None, None);
        self.lapses += 1;
        log(&format!("the lease is over: {} was stopped", self.program.name));
        self.tell();
    }

    /// A renewal: Mail still holds this revision to be the one in force. `began`: when the agent took the connection
    /// it came on. Nothing is moved; the program is started if it does not run.
    fn renew(&mut self, revision: u64, hash: &str, began: u64) -> Result<(), Why> {
        if !wire::is_hash(hash) { return Err(Why::Malformed) }
        let current = self.current().filter(|current| current.revision == revision && current.hash == hash).ok_or(Why::NotInForce)?;
        if !self.intact(&current) { return Err(Why::HashMismatch) }
        let until = began + lease_ms();
        // A renewal that waited here until its own time was over renews nothing.
        if until <= monotonic_ms() + LEASE_MARGIN_MS { return Err(Why::NotInForce) }
        match self.child {
            // The program runs something else than the link names (a switch whose outcome is not known).
            Some(_) if self.loaded.as_ref() != Some(&current) => return Err(Why::NotInForce),
            Some(_) => {}
            None => self.resume(current, until)?,
        }
        self.until = self.until.max(until);
        self.tell();
        Ok(())
    }

    /// Starts the program with the revision in force, under a lease. After a switch that an agent was stopped in,
    /// nobody saw the program take the revision the link names: the agent looks, and if the program did not take it,
    /// the link goes back to the one before, as the switch would have put it, and nothing runs until that is renewed.
    fn resume(&mut self, current: Named, until: u64) -> Result<(), Why> {
        let directory = self.directory((current.revision, &current.hash));
        if self.unnoted(&directory) { return Err(Why::NotNoted) }
        let interrupted = fs::read_to_string(self.root.join(SWITCHING)).ok();
        self.until = until;
        if !self.start() { return Err(Why::Failed) }
        if let Some(before) = interrupted {
            let took = self.took();
            let _ = fs::remove_file(self.root.join(SWITCHING));
            if !took {
                let before = before.trim();
                let back = Some(before).filter(|before| !before.is_empty()).and_then(|before| self.named(before)).filter(|named| self.intact(named) && *named != current);
                match back {
                    Some(named) if self.point(Some(Path::new(before))) =>
                        log(&format!("{} did not take revision {}; revision {} is in force again and starts when it is renewed", self.program.name, current.revision, named.revision)),
                    _ => log("the program did not take the revision in force and the one before is not there whole; the program is not started"),
                }
                self.tell();
                return Err(Why::NotLoaded)
            }
        }
        self.loaded = Some(current);
        self.closed_now(&directory);
        Ok(())
    }

    /// Whether the transport may not run this revision yet: it closes a domain that the program, as it runs now, does
    /// not, and what the deliveries so far left uncertain was not noted just now. The next attempt could write over it.
    fn unnoted(&self, directory: &Path) -> bool {
        if self.program.name != "postfix" { return false }
        let running = if self.child.is_some() { self.closing(&self.root.join("current")) } else { Some(Default::default()) };
        !matches!((self.closing(directory), running), (Some(next), Some(running)) if next.is_subset(&running)) && !self.is_noted_lately()
    }
    /// The transport runs a revision that closes a domain: a connection notes what was left uncertain up to now.
    fn closed_now(&self, directory: &Path) {
        if self.program.name == "postfix" && self.closing(directory).is_none_or(|closing| !closing.is_empty()) { self.noting.again.store(true, Ordering::SeqCst) }
    }

    /// The watcher begins to end a program at the moment its lease is over, `over`, and ends everything of it within
    /// `STOPS_WITHIN_MS`; the rest is for the watcher to be scheduled and to read the program's family once more.
    fn clearing(&mut self, over: u64) { self.clear = over + wire::STOPS_WITHIN_MS + 200; }

    fn start(&mut self) -> bool {
        if self.alone { log(&format!("{} was not started: the workload is about to end", self.program.name)); return false }
        // A program is not started beside what is left of the one before: Postfix refuses to ("already running"). The
        // time is what the watcher needs when it gets to run at once; what is there after it is ended here.
        while self.watch.is_some() && monotonic_ms() < self.clear { std::thread::sleep(Duration::from_millis(10)); }
        self.leaves_nothing();
        if self.alone { return false }
        // The lease the program was to start under can be over by now (the wait above, or whatever came before): no
        // program is started without one, not even for the moment the watcher would need to end it.
        if self.watch.is_some() && !self.leased() { log(&format!("{} was not started: the lease it was to run under is over", self.program.name)); return false }
        if !self.interrupted() { log("what the program was delivering when it ended could not be noted"); return false }
        self.read_at = ticks();
        let spawned = { let _starting = ours(); Command::new(self.program.start[0]).args(&self.program.start[1..]).env_clear().env("PATH", PATH).stdin(Stdio::null()).process_group(0).spawn() };
        match spawned {
            Ok(child) => { self.child = Some(child.id()); self.started = monotonic_ms(); self.listens = false; self.reads += 1; log(&format!("started {}", self.program.name)); self.tell(); true }
            Err(error) => { log(&format!("{} could not be started: {error}", self.program.name)); false }
        }
    }

    /// A program that was started takes no work until its listeners are open, which is later than its first process:
    /// answered for before that, it is "running" and its revision "in force" while whoever acts on the answer is
    /// refused the connection. So before the agent answers anything about a program it started, it waits until the
    /// program takes a connection on its port, for at most `SETTLES_MS` since the start. After that time the agent
    /// stops the program, which is alive and not at work, and answers that it does not run (false). The wait is made on the
    /// agent's one thread of work, as the wait of a reload is: requests that arrive meanwhile hold their places.
    fn listening(&mut self) -> bool {
        let (Some(child), Some(port), false) = (self.child, self.program.ready, self.listens) else { return true };
        loop {
            if !runs(child) { return true }
            if let Ok(mut stream) = TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), Duration::from_millis(200)) {
                // A bound socket takes the connection before anybody serves it: where the program has something to
                // be asked, only its answer counts, waited for until the settle time is over at the longest.
                let left = (self.started + settles_ms()).saturating_sub(monotonic_ms()).max(10);
                if self.program.answers(&mut stream, Duration::from_millis(left)) {
                    log(&format!("{} {} on port {port} {} ms after its start", self.program.name, if self.program.asks.is_some() { "answered" } else { "took a connection" }, monotonic_ms().saturating_sub(self.started)));
                    break
                }
            }
            if monotonic_ms() >= self.started + settles_ms() {
                // Alive and not at work: it is not answered for as running, and it is not left running unanswered for.
                log(&format!("{} took no connection on port {port} within {} ms of its start: it was stopped, and starts again when its lease is renewed", self.program.name, settles_ms()));
                (self.child, self.loaded) = (None, None);
                self.finish(child);
                self.tell();
                return false
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        self.listens = true;
        true
    }

    /// Whether the program that was just started is still there once it had its time to show otherwise: until it
    /// takes a connection on its port, or, for a program without one, half a second.
    fn took(&mut self) -> bool {
        if self.program.ready.is_some() { if !self.listening() { return false } } else { std::thread::sleep(Duration::from_millis(500)) }
        !self.reap()
    }

    /// Collects every process that ended. True if the program's main process is among them.
    fn reap(&mut self) -> bool {
        let mut ended = false;
        // The program itself first, by its own number: nothing else that waits to be collected can hide that it ended.
        if let Some(child) = self.child {
            if unsafe { libc::waitpid(child as libc::pid_t, std::ptr::null_mut(), libc::WNOHANG) } == child as libc::pid_t { self.child = None; self.loaded = None; ended = true; }
        }
        loop {
            let running = ours();
            // Looks first and collects after: a command of the agent's own that ended is left to whoever started it.
            let mut found: libc::siginfo_t = unsafe { std::mem::zeroed() };
            if unsafe { libc::waitid(libc::P_ALL, 0, &mut found, libc::WEXITED | libc::WNOHANG | libc::WNOWAIT) } != 0 { return ended }
            let pid = unsafe { found.si_pid() };
            if pid <= 0 || running.contains(&(pid as u32)) { return ended }
            unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG); }
            if Some(pid as u32) == self.child { self.child = None; self.loaded = None; ended = true; }
            if self.watch.as_ref().is_some_and(|watch| watch.pid == pid as u32) { self.alone = true; }
        }
    }

    /// An ordinary stop of the workload: the program is told to end, and this process, with which everything in the
    /// workload ends, waits for it for at most `ENDS_WITHIN`. A withdrawal of access does not come here: it lets the
    /// lease run out, and the watcher ends the program then, whatever it does (`ended`).
    /// The transport is told twice. What the agent started is a script; the program itself, `master`, is a process under
    /// it that a signal to the script does not reach. No delivery begins after `master` ended, and one that is under way
    /// is waited for: cut off after the receiver took the message and before the queue has a note of that, the message
    /// would be delivered again. `master` passes the signal on to its whole process group, and the deliveries survive that
    /// only because they run as another user and the workload has no CAP_KILL. With that capability every ordinary stop
    /// would cut them off (deploy/engine-a/hardening.json). For the same reason this uses `kill` and never `signalled`.
    /// Nothing here is waited for beyond the lease, which nothing renews by now. The watcher could not see to that: once
    /// the script is gone it no longer finds what the script started.
    fn stops(&mut self) {
        let transport = self.program.name == "postfix";
        let Some(child) = self.child else {
            if transport { log("postfix was not running when the workload was stopped: its lease was over before, and a delivery may have been cut off then"); }
            return
        };
        let end = monotonic_ms() + ENDS_WITHIN.as_millis() as u64;
        if transport {
            let mut known = std::collections::BTreeSet::from([child]);
            family(&mut known);
            for pid in at_work(&["master"]).into_iter().filter(|pid| known.contains(pid)) { unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM); } }
        }
        unsafe { libc::kill(child as libc::pid_t, libc::SIGTERM); }
        while self.child.is_some() && monotonic_ms() < end { self.reap(); std::thread::sleep(Duration::from_millis(20)); }
        if !transport { return }
        let end = end.min(self.until);
        let left = loop {
            self.reap();
            let left = at_work(&["master"]).len() + at_work(&CARRIES).len();
            if left == 0 || monotonic_ms() >= end { break left }
            std::thread::sleep(Duration::from_millis(20));
        };
        log(&match left {
            0 => "postfix ended in order, no delivery was cut off".to_owned(),
            _ => format!("{left} processes of postfix are cut off, the lease or the time for a stop is over: a message that its receiver took by now can be delivered again"),
        });
    }

    /// Collects what ended. Under a lease the program ended by itself, and the workload ends with it (the error).
    /// Without one it was stopped because the lease was over, and the agent stays, to start it again when the revision
    /// in force is renewed. Without its watcher the agent lets nothing run.
    fn collect(&mut self) -> Result<(), String> {
        if self.reap() {
            if self.leased() { return Err(format!("{} ended", self.program.name)) }
            self.clearing(self.until);
            self.lapses += 1;
            log(&format!("the lease is over: {} was stopped", self.program.name));
            self.tell();
        }
        self.leaves_nothing();
        if self.alone {
            if let Some(child) = self.child { let _ = ended(child, 0, LAST_LOOK_MS); }
            return Err(format!("the lease watcher is gone, or something of {} could not be ended: it does not run like that", self.program.name))
        }
        Ok(())
    }

    fn reload(&mut self) -> bool {
        let Some(child) = self.child else { return false };
        self.reads += 1;
        // The link names the revision already: whatever starts from now on reads it.
        self.read_at = ticks();
        // A program that was started a moment ago and has a port to wait for is given until it takes connections
        // there, for at most `SETTLES_MS` since its start: signalled while it still loads, it starts no new workers.
        if let Some(port) = self.program.ready {
            while monotonic_ms() < self.started + settles_ms() && runs(child) && TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), Duration::from_millis(200)).is_err() {
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        match self.program.reload {
            // A program that was started a moment ago may not take the command yet (Postfix answers "not running"
            // until its master holds its lock). That is no refusal of the revision: it is asked again until the
            // program has had `SETTLES_MS` since its start.
            Some(command) => loop {
                if fixed(command, ("", ""), false).is_some_and(|(done, _)| done) { break true }
                if monotonic_ms() >= self.started + settles_ms() || !runs(child) { break false }
                std::thread::sleep(Duration::from_millis(200));
            },
            None => self.reloaded(child, RELOADED_WITHIN),
        }
    }

    /// Signals the program's main process and waits to see that it read its configuration again. That the signal was
    /// delivered says nothing: a main process that can not read the new configuration keeps its old workers. It is
    /// confirmed when the main process, still alive, has a worker it did not have before, and takes connections at
    /// its port if it has one to wait for, and answers there if it has something to be asked.
    ///
    /// The wait ends at once when the main process has ended (an entry that only waits to be collected is not a
    /// process that can start workers: `kill(pid, 0)` still finds it, so the process is read from /proc), and when the
    /// program's lease is over: the watcher is ending the program then, with the workers it started for the signal,
    /// and nothing more can be learnt from it. Seen on the hosted runner: the filter was signalled in the moment its
    /// lease was over, and the agent waited twice `RELOADED_WITHIN` for workers of a process that had ended.
    fn reloaded(&self, main: u32, within: Duration) -> bool {
        let before = children(main);
        if unsafe { libc::kill(main as libc::pid_t, libc::SIGHUP) } != 0 { return false }
        let end = Instant::now() + within;
        loop {
            std::thread::sleep(Duration::from_millis(50));
            if !runs(main) { log(&format!("{} ended while it was to read its configuration again", self.program.name)); return false }
            if self.watch.is_some() && self.until <= monotonic_ms() { return false }
            let fresh = children(main).iter().any(|worker| !before.contains(worker));
            // As after a start (`listening`): the main process holds the socket all along, so a connection that is
            // taken says nothing about the new workers. Where the program has something to be asked, it must answer.
            if fresh && self.program.ready.is_none_or(|port| TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), Duration::from_secs(1))
                .is_ok_and(|mut stream| self.program.answers(&mut stream, Duration::from_secs(1)))) { return true }
            if Instant::now() >= end { log(&format!("{} was signalled and did not start new workers", self.program.name)); return false }
        }
    }

    /// What an agent does first: clears what a stopped agent left half-done. It starts nothing: the program runs under
    /// a lease, and an agent that just started holds none. Whatever it finds, the program later runs one whole revision
    /// or does not run (`resume`).
    fn begin(&mut self) -> Result<(), String> {
        fs::create_dir_all(self.revisions()).map_err(|error| format!("{} can not be written: {error}", self.root.display()))?;
        // A revision that was being written or checked when the agent was stopped was never staged.
        for entry in fs::read_dir(self.revisions()).into_iter().flatten().flatten() {
            if entry.file_name().to_str().is_some_and(|name| name.starts_with(".incoming-")) { let _ = fs::remove_dir_all(entry.path()); }
        }
        let _ = fs::remove_file(self.root.join("current.next"));
        // A switch that was under way: the link names the revision before or the new one, never anything between.
        if self.root.join(SWITCHING).exists() { log("the agent was stopped during a switch"); }
        match self.current() {
            Some(current) if self.intact(&current) => log(&format!("revision {} is in force; {} starts when Mail renews its lease", current.revision, self.program.name)),
            Some(_) => log("the revision in force is not the one that was staged; the program is not started"),
            None => log("no revision is in force yet; the program starts with the first one"),
        }
        Ok(())
    }

    fn point(&self, name: Option<&Path>) -> bool {
        let (next, current) = (self.root.join("current.next"), self.root.join("current"));
        let _ = fs::remove_file(&next);
        let done = match name { Some(name) => symlink(Path::new("revisions").join(name), &next).and_then(|_| fs::rename(&next, &current)), None => fs::remove_file(&current) };
        done.and_then(|_| fs::File::open(&self.root)?.sync_all()).map_err(|error| log(&format!("current could not be switched: {error}"))).is_ok()
    }

    #[cfg(test)]
    fn switch(&mut self, revision: u64, hash: &str) -> Result<(), Why> { self.switch_at(revision, hash, monotonic_ms()) }

    /// `began`: when the agent took the connection the request came on. A switch that puts the revision in force is
    /// also its first lease, from that moment and not from the end of the switch.
    fn switch_at(&mut self, revision: u64, hash: &str, began: u64) -> Result<(), Why> {
        if !wire::is_hash(hash) { return Err(Why::Malformed) }
        self.lapsed();
        self.offered = began + lease_ms();
        // A switch that waited until the lease it brings was over gives none: nothing is moved and nothing started.
        if self.offered <= monotonic_ms() + LEASE_MARGIN_MS { return Err(Why::NotInForce) }
        let directory = self.directory((revision, hash));
        let name = PathBuf::from(directory.file_name().ok_or(Why::Malformed)?);
        let named = self.named(name.to_str().ok_or(Why::Malformed)?).filter(|_| revision > 0).ok_or(Why::NotStaged)?;
        if !self.intact(&named) { return Err(Why::HashMismatch) }
        if self.unnoted(&directory) { return Err(Why::NotNoted) }
        if self.loaded.as_ref() == Some(&named) && self.current().as_ref() == Some(&named) && self.child.is_some() {
            self.until = self.until.max(self.offered);
            self.tell();
            return Ok(())
        }
        let before = fs::read_link(self.root.join("current")).ok().and_then(|target| target.strip_prefix("revisions").ok().map(Path::to_path_buf));
        // The program's own files in this revision are, byte for byte, the ones it runs: the revision is put in force
        // for it by the link alone. It is not made to read them again, so a change to another program's part never
        // interrupts this one (a store that reloads can answer a delivery it has stored with a temporary error).
        let whole = self.child.is_some() && self.loaded.as_ref().is_some_and(|loaded| self.current().as_ref() == Some(loaded) && self.intact(loaded));
        let same = whole && self.loaded.as_ref().is_some_and(|loaded| loaded.part == named.part);
        // The files that differ are ones the program reads at each use: also in force by the link, once the program
        // can be relied on to see them (`settled`).
        let unread = whole && !same && before.as_deref().is_some_and(|before| self.told_alike(before, &name));
        // The told files differ only in numbers the program hands to each process at its start (`Given`).
        let handed = whole && !same && !unread && before.as_deref().is_some_and(|before| self.given_alike(before, &name));
        // From here to the end of the switch the volume says that one is under way, and from which revision.
        let marked = fs::write(self.root.join(SWITCHING), format!("{}\n", before.as_deref().and_then(Path::to_str).unwrap_or_default()))
            .and_then(|_| fs::File::open(self.root.join(SWITCHING))?.sync_all());
        if marked.is_err() { return Err(Why::Failed) }
        // The first revision of this volume. What the program's other volume holds is from before it.
        if let Some(first) = self.program.first.filter(|_| before.is_none() && self.child.is_none()) {
            let staged = directory.join(self.program.name);
            let Some(ran) = staged.to_str().and_then(|staged| ran(first, (STAGED, staged))).filter(|ran| ran.code == Some(0)) else {
                log(&format!("{} was not started: what it held before revision {revision} could not be put on hold", self.program.name));
                let _ = fs::remove_file(self.root.join(SWITCHING));
                return Err(Why::Failed)
            };
            log(&format!("revision {revision} is the first in this volume: {} messages that were in the queue of {} before it were put on hold", placed_on_hold(&ran.errors), self.program.name));
        }
        // A mailbox that this revision does not close is written by nobody but its own store from here on. No copy is
        // begun until the link says which mailboxes are closed.
        let volume = self.volume.clone();
        let running = copy::takes(&volume);
        let closed = self.closed_in(&directory);
        if self.program.name == "dovecot" && !closed.is_some_and(|closed| copy::end_takes(&running, &closed)) {
            let _ = fs::remove_file(self.root.join(SWITCHING));
            return Err(Why::Failed)
        }
        let outcome = self.switched(revision, hash, &name, named, before.as_deref(), same, unread, handed);
        drop(running);
        // Kept when the outcome is not known, so that the next start still knows which revision was before.
        if outcome != Err(Why::NotRestored) { let _ = fs::remove_file(self.root.join(SWITCHING)); }
        // The lease is for the revision that was asked for: a program that kept the one before keeps the lease it had.
        if outcome.is_ok() {
            self.closed_now(&directory);
            // The lease the program had was over before this one could be given (a rollout takes the programs one
            // after the other, and the one before is not renewed meanwhile): the watcher is ending the program, or has.
            // That is no failure of the program. It is ended here, and started again with the revision now in force.
            let over = self.watch.is_some() && self.child.is_some() && self.until <= monotonic_ms();
            if over { self.clearing(self.until) }
            self.until = self.offered;
            if over {
                if let Some(child) = self.child.take() { self.finish(child); }
                let named = self.loaded.take();
                self.lapses += 1;
                log(&format!("the lease was over during the switch: {} was stopped and starts again with revision {revision}", self.program.name));
                if self.leased() && self.start() && self.took() { self.loaded = named }
            }
            self.tell();
        }
        outcome
    }

    /// The files of a revision's part, with their paths in it.
    fn part(&self, name: &Path) -> Option<Vec<(String, PathBuf)>> {
        fn walk(directory: &Path, prefix: &str, found: &mut Vec<(String, PathBuf)>) -> Option<()> {
            for entry in fs::read_dir(directory).ok()? {
                let entry = entry.ok()?;
                let (name, kind) = (entry.file_name().into_string().ok()?, entry.file_type().ok()?);
                let path = if prefix.is_empty() { name } else { format!("{prefix}/{name}") };
                if kind.is_dir() { walk(&entry.path(), &path, found)? } else if kind.is_file() { found.push((path, entry.path())) } else { return None }
            }
            Some(())
        }
        let mut found = Vec::new();
        walk(&self.revisions().join(name).join(self.program.name), "", &mut found)?;
        Some(found)
    }

    /// Whether the files the program reads only when told are, byte for byte, the same in two staged revisions.
    fn told_alike(&self, before: &Path, name: &Path) -> bool {
        let told = self.program.told;
        let read = |revision: &Path, file: &str| fs::read(self.revisions().join(revision).join(self.program.name).join(file)).ok();
        !told.is_empty() && told.iter().all(|file| read(before, file).is_some_and(|bytes| Some(bytes) == read(name, file)))
    }

    /// Whether the told files of two revisions differ, and only in the numbers of settings the program hands to each
    /// of its processes at that process's start: the same lines, but for lines that set such a setting, the same
    /// one, to digits and nothing else. Anything else that differs, or a file that can not be read: false.
    fn given_alike(&self, before: &Path, name: &Path) -> bool {
        let Some(given) = &self.program.given else { return false };
        let read = |revision: &Path, file: &str| fs::read(self.revisions().join(revision).join(self.program.name).join(file)).ok();
        let set = |line: &[u8]| given.settings.iter().copied().find(|setting| {
            line.strip_prefix(setting.as_bytes()).and_then(|rest| rest.strip_prefix(b" = ")).is_some_and(|value| !value.is_empty() && value.len() <= 9 && value.iter().all(u8::is_ascii_digit))
        });
        let mut differs = false;
        for file in self.program.told {
            let (Some(was), Some(is)) = (read(before, file), read(name, file)) else { return false };
            let (was, is): (Vec<&[u8]>, Vec<&[u8]>) = (was.split(|byte| *byte == b'\n').collect(), is.split(|byte| *byte == b'\n').collect());
            if was.len() != is.len() { return false }
            for (old, new) in was.iter().zip(&is) {
                if old == new { continue }
                match (set(old), set(new)) { (Some(one), Some(other)) if one == other => differs = true, _ => return false }
            }
        }
        differs
    }

    /// Whether the files the program reads at each use are the same in two revisions, byte for byte.
    fn rest_alike(&self, before: &Path, name: &Path) -> bool {
        let rest = |revision: &Path| -> Option<BTreeMap<String, Vec<u8>>> {
            self.part(revision)?.into_iter().filter(|(file, _)| !self.program.told.contains(&file.as_str())).map(|(file, path)| Some((file, fs::read(path).ok()?))).collect()
        };
        matches!((rest(before), rest(name)), (Some(was), Some(is)) if was == is)
    }

    /// Puts in force a revision that differs in settings the program hands to its processes (`Given`), and in
    /// nothing else that it must be made to read: the link moves (as in `settled`, with its waits, if files read at
    /// each use changed as well), then the process that holds the settings is ended, and the agent answers when it
    /// is gone. False: the program is to be made to read the revision instead (`reload`), whether the link moved or not.
    fn handed(&mut self, before: &Path, name: &Path) -> bool {
        let Some(holder) = self.program.given.as_ref().map(|given| given.holder) else { return false };
        let moved = if self.rest_alike(before, name) { self.point(Some(name)) } else { self.settled(before, name) };
        if !moved || !self.anew(holder) { return false }
        self.reads += 1;
        true
    }

    /// Puts a revision in force by the link for a program that reads the changed files at each use, and returns when
    /// the program can be relied on to use them. The pinned store decides whether to read an account file again by
    /// its modification time, in whole seconds, and its size, and looks at most once in a second. So every such file
    /// of the new revision is first given a time later than any file of the revision before and not earlier than
    /// now, and then the link moves. After that:
    ///
    /// - a revision that takes nothing away (every such file of the one before is there with all its lines) only
    ///   adds, and nothing is urgent: the agent waits until the clock shows a later second than the one in which the
    ///   link moved, and nothing of the program is disturbed;
    /// - any other revision may take access away, which must not wait for the clock: the processes of the program
    ///   that keep what they read (`Program::anew`) are ended, and the agent answers when they are gone. What the
    ///   program starts in their place reads the files in force. A sign-in or a lookup that was being answered at
    ///   that moment fails once, as a temporary failure; no delivery process is ended.
    ///
    /// False: the program is to be made to read the revision instead (`reload`), whether the link moved or not.
    fn settled(&self, before: &Path, name: &Path) -> bool {
        let seconds = clock_seconds;
        let modified = |path: &Path| fs::metadata(path).and_then(|found| found.modified()).ok().and_then(|at| at.duration_since(std::time::UNIX_EPOCH).ok()).map(|since| since.as_secs() as i64);
        let (Some(old), Some(new)) = (self.part(before), self.part(name)) else { return false };
        let Some(latest) = old.iter().map(|(_, path)| modified(path)).collect::<Option<Vec<i64>>>() else { return false };
        let stamp = seconds().max(latest.into_iter().max().unwrap_or(0) + 1);
        for (file, path) in &new {
            if self.program.told.contains(&file.as_str()) { continue }
            if !dated(path, stamp) { return false }
        }
        // Whether the revision only adds: read before the link moves, so that nothing is decided on a file that could not be read.
        let Some(adds) = self.only_adds(&old, &new) else { return false };
        if !self.point(Some(name)) { return false }
        if !adds { if let Some(listed) = self.program.anew { return self.anew(listed) } }
        // The next second is at most a second away, by the clock that can not be set (the one the lease runs on). A
        // clock of the day that does not get there in that time was set back, and is not waited for: the agent would
        // hold its work, and the renewals with it, until the lease is over. The link has moved; the processes that
        // keep what they read are ended instead, as for a revision that takes something away, and where there are
        // none the program is made to read the revision.
        #[cfg(test)]
        tests::WAITED.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let (moved, began) = (seconds(), monotonic_ms());
        while seconds() <= moved {
            if monotonic_ms() >= began + CLOCK_WITHIN_MS {
                log(&format!("the clock did not reach the next second within {CLOCK_WITHIN_MS} ms: {} is not left to see the files by their time", self.program.name));
                return self.program.anew.is_some_and(|listed| self.anew(listed))
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        std::thread::sleep(Duration::from_millis(20));
        true
    }

    /// Whether every file of the part before that the program reads at each use is in the new part with all its
    /// lines. None: a file could not be read.
    fn only_adds(&self, old: &[(String, PathBuf)], new: &[(String, PathBuf)]) -> Option<bool> {
        for (file, path) in old {
            if self.program.told.contains(&file.as_str()) { continue }
            let Some((_, next)) = new.iter().find(|(name, _)| name == file) else { return Some(false) };
            let (was, is) = (fs::read(path).ok()?, fs::read(next).ok()?);
            let lines: std::collections::BTreeSet<&[u8]> = is.split(|byte| *byte == b'\n').collect();
            if !was.split(|byte| *byte == b'\n').all(|line| lines.contains(line)) { return Some(false) }
        }
        Some(true)
    }

    /// Ends the processes the program lists and returns when they are gone. False: they could not be listed, or one
    /// of them was still there after two seconds.
    fn anew(&self, listed: &[&str]) -> bool {
        let Some(processes) = ran(listed, ("", "")).filter(|ran| ran.code == Some(0)).and_then(|ran| processes_in(&ran.output)) else { return false };
        // Never the program's first process, and never this one.
        let processes: Vec<u32> = processes.into_iter().filter(|pid| Some(*pid) != self.child && *pid != std::process::id()).collect();
        signalled(&processes, libc::SIGTERM);
        let end = Instant::now() + Duration::from_secs(2);
        while !processes.iter().all(|pid| gone(*pid)) {
            if Instant::now() >= end { return false }
            std::thread::sleep(Duration::from_millis(2));
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn switched(&mut self, revision: u64, hash: &str, name: &Path, named: Named, before: Option<&Path>, same: bool, unread: bool, handed: bool) -> Result<(), Why> {
        if handed && before.is_some_and(|before| self.handed(before, name)) {
            log(&format!("revision {revision} {hash} is in force; {} hands the settings that changed to each process at its start: the process that held them was ended, and no other was made to read its configuration again", self.program.name));
            self.loaded = Some(named);
            return Ok(())
        }
        if unread && before.is_some_and(|before| self.settled(before, name)) {
            log(&format!("revision {revision} {hash} is in force; {} reads the files that changed at each use and was not made to read its configuration again", self.program.name));
            self.loaded = Some(named);
            return Ok(())
        }
        if !self.point(Some(name)) { return Err(Why::Failed) }
        if same {
            log(&format!("revision {revision} {hash} is in force; {} runs the same files and was not made to read them again", self.program.name));
            self.loaded = Some(named);
            return Ok(())
        }
        let loaded = if self.child.is_some() { self.reload() || self.over(revision) } else {
            // The first revision of this volume, or the program is down: it starts with what is in force now.
            self.until = self.offered;
            self.start() && self.took()
        };
        if loaded {
            log(&format!("revision {revision} {hash} is in force"));
            self.loaded = Some(named);
            return Ok(())
        }
        // The one before is put back. It is reported as in force only if that was seen to succeed: the link is back
        // and the running program read it again. Where nothing ran before, nothing runs now.
        let restored = self.point(before);
        let back = match (&before, self.child) {
            (Some(_), Some(_)) => restored && self.reload(),
            (_, None) => restored,
            (None, Some(_)) => false,
        };
        if back {
            log(&format!("{} did not take revision {revision}; the one before is in force again", self.program.name));
            return Err(Why::NotLoaded)
        }
        log(&format!("{} did not take revision {revision}, and the one before could not be confirmed in force again: what it runs is not known", self.program.name));
        self.loaded = None;
        Err(Why::NotRestored)
    }

    /// The program did not show that it read the revision, and its lease was over meanwhile: the watcher was ending
    /// it while it was asked. That says nothing about the revision, and nothing about the program. What is left of
    /// the program is ended here and collected, and it is started with the revision the link names now, under the
    /// lease this switch offers: the same as a program that is down when a switch reaches it. False when the lease
    /// was not over (the program itself did not take the revision), or when the start fails.
    fn over(&mut self, revision: u64) -> bool {
        let Some(child) = self.child else { return false };
        if self.watch.is_none() || self.until > monotonic_ms() { return false }
        self.clearing(self.until);
        self.child = None;
        self.loaded = None;
        self.finish(child);
        self.lapses += 1;
        log(&format!("the lease was over while {} was to read revision {revision}: it was stopped and starts again with that revision", self.program.name));
        self.until = self.offered;
        self.leased() && self.start() && self.took()
    }

    fn discard(&self, revision: u64, hash: &str) -> Result<(), Why> {
        if revision == 0 || !wire::is_hash(hash) { return Err(Why::Malformed) }
        if self.current().is_some_and(|current| current.revision == revision && current.hash == hash) { return Err(Why::InForce) }
        let directory = self.directory((revision, hash));
        if !directory.is_dir() { return Err(Why::NotStaged) }
        fs::remove_dir_all(directory).map_err(|_| Why::Failed)
    }

    /// `staged`: for a stage request, what checking and staging it gave, if the connection did that already (`Beside`).
    #[cfg(test)]
    fn answer(&mut self, request: Request, staged: Option<Result<(), Why>>) -> Answer { self.answer_at(request, staged.map(Beside::Staged), monotonic_ms()) }

    /// `began`: when the agent took the connection the request came on.
    fn answer_at(&mut self, request: Request, beside: Option<Beside>, began: u64) -> Answer {
        self.lapsed();
        let mut renewed = None;
        if let Request::Renew { revision, hash } = &request { renewed = Some(self.renew(*revision, hash, began)); }
        // Whatever is answered now about a program that was just started is answered once it takes connections. One
        // that a renewal started and that took none was stopped: the renewal did not put it to work.
        if !self.listening() && renewed == Some(Ok(())) { renewed = Some(Err(Why::NotLoaded)); }
        let (mut sessions, mut sign_in, mut queued, mut held, mut mailboxes, mut draining) = (None, None, None, None, None, None);
        let (mut queue, mut message) = (None, None);
        // The store is asked only while it runs the revision in force with its files intact: an answer from a store
        // in any other state says nothing about that revision.
        let whole = self.child.is_some() && self.loaded.is_some() && self.loaded == self.current() && self.loaded.as_ref().is_some_and(|loaded| self.intact(loaded));
        let store = |user: &str| if self.program.name != "dovecot" { Err(Why::NotThisProgram) } else if !wire::is_user(user) { Err(Why::Malformed) } else if !whole { Err(Why::Failed) } else { Ok(()) };
        let count = |user: &str| ran(SESSIONS, (USER, user)).filter(|ran| ran.code == Some(0)).and_then(|ran| sessions_in(&ran.output, user)).ok_or(Why::Failed);
        let done = match &request {
            Request::Report {} => Ok(()),
            Request::Stage { revision, hash, part, files, fence } => match beside { Some(Beside::Staged(done)) => done, _ => self.current_fence(*fence).and_then(|_| self.stage(*revision, hash, part, files)) },
            Request::Renew { .. } => renewed.unwrap_or(Err(Why::Failed)),
            Request::Switch { revision, hash, fence } => self.current_fence(*fence).and_then(|_| self.switch_at(*revision, hash, began)),
            Request::Fence { fence } => self.fenced(*fence),
            Request::Discard { revision, hash } => self.discard(*revision, hash),
            Request::EndSessions { user } => store(user).and_then(|_| {
                // The command answers with a failure when the user has no session, which is what is wanted: the count decides.
                fixed(SESSIONS_END, (USER, user), false).ok_or(Why::Failed)?;
                sessions = Some(count(user)?);
                Ok(())
            }),
            Request::Sessions { user } => store(user).and_then(|_| {
                sessions = Some(count(user)?);
                sign_in = Some(ran(SIGN_IN, (USER, user)).and_then(|ran| sign_in_of(ran.code)).ok_or(Why::Failed)?);
                Ok(())
            }),
            // Read or released by the connection (`Queued::work`), never here: however long the queue is, the agent
            // renews leases meanwhile. Without that work the transport was not there to be asked.
            Request::Queue {} | Request::Held {} | Request::Release { .. } | Request::Queued {} | Request::Message { .. } | Request::Hold { .. } | Request::Remove { .. } => match beside {
                Some(Beside::Queue(work)) => work.map(|read| match read { Queued::Count(count) => queued = Some(count), Queued::Held(list) => held = Some(list), Queued::Listed(list) => queue = Some(list), Queued::Message(text) => message = Some(text), Queued::Done => () }),
                _ => self.transport().and(Err(Why::Failed)),
            },
            Request::Mailboxes {} => if self.program.name != "dovecot" { Err(Why::NotThisProgram) } else { mailboxes_in(Path::new(MAILBOXES)).map(|found| mailboxes = Some(found)).ok_or(Why::Failed) },
            // The connection lists the queue after this answer (`answered`).
            Request::Draining {} => self.transport().and_then(|_| { draining = Some(drained(self.read_at).ok_or(Why::Failed)?); Ok(()) }),
            // Answered on the connection itself (`connection`), which the agent does not wait for.
            Request::Contents { .. } | Request::Send { .. } | Request::Take { .. } | Request::Deliver { .. } => Err(Why::Malformed),
        };
        Answer { refused: done.err(), state: self.state(), sessions, sign_in, queued, held, mailboxes, draining, contents: None, queue, message, delivered: None }
    }
}

/// The most connections the agent holds at once. One more is closed at once, unanswered.
const CONNECTIONS_MOST: usize = 8;
/// From the accepted connection to the end of the handshake, with the client's certificate read.
const HANDSHAKE_WITHIN: Duration = Duration::from_secs(10);
/// From there to the whole request, which may be a revision.
const REQUEST_WITHIN: Duration = Duration::from_secs(60);
/// For the agent's work on a request: its fixed commands end within a minute each.
const WORK_WITHIN: Duration = Duration::from_secs(240);
const ANSWER_WITHIN: Duration = Duration::from_secs(20);

/// A connection that ends at a fixed moment, however slowly its peer reads or writes. A limit on each read alone
/// would let a peer that sends a byte now and then hold a connection for as long as it likes.
struct Timed { socket: TcpStream, until: Instant }
impl Timed {
    fn left(&self) -> std::io::Result<Duration> {
        self.until.checked_duration_since(Instant::now()).filter(|left| !left.is_zero()).ok_or_else(|| std::io::Error::new(std::io::ErrorKind::TimedOut, "the connection's time is over"))
    }
}
impl Read for Timed {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.socket.set_read_timeout(Some(self.left()?))?;
        self.socket.read(buffer).map_err(|error| if error.kind() == std::io::ErrorKind::WouldBlock { std::io::ErrorKind::TimedOut.into() } else { error })
    }
}
impl Write for Timed {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.socket.set_write_timeout(Some(self.left()?))?;
        self.socket.write(buffer).map_err(|error| if error.kind() == std::io::ErrorKind::WouldBlock { std::io::ErrorKind::TimedOut.into() } else { error })
    }
    fn flush(&mut self) -> std::io::Result<()> { self.socket.flush() }
}

/// One of the places for a connection. Given back when the connection ends.
struct Place(Arc<std::sync::atomic::AtomicUsize>);
impl Place {
    fn take(held: &Arc<std::sync::atomic::AtomicUsize>, most: usize) -> Option<Place> {
        held.try_update(Ordering::SeqCst, Ordering::SeqCst, |now| (now < most).then_some(now + 1)).ok().map(|_| Place(held.clone()))
    }
}
impl Drop for Place { fn drop(&mut self) { self.0.fetch_sub(1, Ordering::SeqCst); } }

/// The part of a request that a connection did in its own thread, before it asks the agent for the answer: work that
/// touches nothing of the agent and can take longer than a lease lasts.
enum Beside { Staged(Result<(), Why>), Queue(Result<Queued, Why>) }
/// What the transport's queue commands gave.
#[derive(Debug, PartialEq, Eq)]
enum Queued { Count(u64), Held(Vec<wire::Waiting>), Listed(Vec<wire::Queued>), Message(String), Done }
impl Queued {
    /// The work of a request about the transport's queue, one after the other. None: it is not such a request.
    fn work(request: &Request, volume: &Volume, busy: &Arc<std::sync::atomic::AtomicUsize>) -> Option<Result<Queued, Why>> {
        if !matches!(request, Request::Queue {} | Request::Held {} | Request::Release { .. } | Request::Queued {} | Request::Message { .. } | Request::Hold { .. } | Request::Remove { .. }) { return None }
        // Those that wait here hold a place for a connection each. The renewals always find one.
        let Some(_place) = Place::take(busy, QUEUE_WORK_MOST) else { log("a request about the queue was refused: others are waiting for theirs"); return Some(Err(Why::Busy)) };
        let _one = QUEUE_TURN.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        Some(match request {
            Request::Queue {} => fixed(QUEUE, ("", ""), false).filter(|(done, _)| *done).map(|(_, output)| Queued::Count(output.iter().filter(|byte| **byte == b'\n').count() as u64)).ok_or(Why::Failed),
            Request::Held {} => on_hold().map(Queued::Held),
            Request::Release { review } => release(review).map(|_| Queued::Done),
            Request::Queued {} => volume.queued().map(Queued::Listed).ok_or(Why::Failed),
            Request::Message { message: id } | Request::Hold { message: id, .. } | Request::Remove { message: id, .. } if !wire::is_message(id) => Err(Why::Malformed),
            Request::Message { message: id } => queue::message(id).map(Queued::Message),
            Request::Hold { message: id, arrived } => volume.hold(id, *arrived).map(|_| Queued::Done),
            Request::Remove { message: id, arrived } => volume.remove(id, *arrived).map(|_| Queued::Done),
            _ => return None,
        })
    }
}
/// The most connections that work on the queue or wait to, of `CONNECTIONS_MOST`.
const QUEUE_WORK_MOST: usize = 3;
static QUEUE_TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// A request for the agent, from the connection that read it. None: what came was not a request.
struct Asked { request: Option<Request>, beside: Option<Beside>, answer: std::sync::mpsc::Sender<Answer>,
    /// When the agent took the connection, on the clock of the lease.
    began: u64 }
/// Revisions are checked and staged one after the other.
static STAGING: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Hands one request to the agent and waits for its answer.
fn asked(agent: &std::sync::mpsc::Sender<Asked>, request: Option<Request>, beside: Option<Beside>, began: u64) -> Result<Answer, String> {
    let (answer, answered) = std::sync::mpsc::channel();
    agent.send(Asked { request, beside, answer, began }).map_err(|_| "the agent is stopping")?;
    Ok(answered.recv_timeout(WORK_WITHIN).map_err(|_| "the agent did not answer in time")?)
}
/// The answer to one request, with what is done beside the agent done here first.
fn answered(request: Option<Request>, volume: &Volume, agent: &std::sync::mpsc::Sender<Asked>, busy: &Arc<std::sync::atomic::AtomicUsize>, began: u64) -> Result<Answer, String> {
    let beside = match &request {
        Some(Request::Stage { revision, hash, part, files, fence }) => {
            let staged = { let _one = STAGING.lock().unwrap_or_else(|poisoned| poisoned.into_inner()); volume.current_fence(*fence).and_then(|_| volume.stage(*revision, hash, part, files)) };
            // A revision that closes a domain: the note its switch needs is made now, while the revision before is
            // still renewed everywhere. If it can not be made, the switch is refused, not the revision.
            let closes = || !matches!((volume.closing(&volume.directory((*revision, hash))), volume.closing(&volume.root.join("current"))), (Some(next), Some(now)) if next.is_subset(&now));
            if staged.is_ok() && volume.program.name == "postfix" && closes() { volume.noted_lately(true); }
            Some(Beside::Staged(staged))
        }
        // The queue commands are run only beside a transport that runs, and never by another program's agent. A
        // transport that ends meanwhile makes them fail, or leaves a release that was reviewed.
        Some(asks @ (Request::Queue {} | Request::Held {} | Request::Release { .. } | Request::Queued {} | Request::Message { .. } | Request::Hold { .. } | Request::Remove { .. })) if volume.program.name == "postfix" && asked(agent, Some(Request::Report {}), None, began)?.state.running => Queued::work(asks, volume, busy).map(Beside::Queue),
        _ => None,
    };
    let draining = matches!(request, Some(Request::Draining {}));
    let again = match &request { Some(request @ (Request::Switch { .. } | Request::Renew { .. })) => Some(request.clone()), _ => None };
    let mut answer = asked(agent, request, beside, began)?;
    // The agent put nothing in force and started nothing, because the note about the queue is missing. It is made here,
    // where it holds up no renewal, and the agent is asked once more. If that took longer than the lease the request
    // brings, it is refused all the same, and Mail's next request finds the note. A renewal waits for no other connection.
    if let Some(request) = again.filter(|_| answer.refused == Some(Why::NotNoted)) {
        let wait = matches!(request, Request::Switch { .. });
        if volume.noted_lately(wait) { answer = asked(agent, Some(request), None, began)?; }
    }
    // The transport was made to run a revision that closes a domain. What lost its answer between the note before it
    // and now is noted well before the next attempt; until that is done, every later connection tries it.
    if volume.noting.again.swap(false, Ordering::SeqCst) {
        let volume = volume.clone();
        std::thread::spawn(move || if !volume.note_again() { volume.noting.again.store(true, Ordering::SeqCst) });
    }
    // After the count and not before it: a delivery from before that lost its answer is noted before another attempt
    // could write over it, also one that ended just now.
    if draining && answer.refused.is_none() && !matches!(Queued::work(&Request::Queued {}, volume, busy), Some(Ok(_))) { answer.refused = Some(Why::Failed); answer.draining = None }
    Ok(answer)
}

/// One connection, in a thread of its own: the handshake, the client's name, one request, one answer, each within its
/// time. The agent itself answers, one request after the other; only the checking and staging of a revision and the
/// commands about the transport's queue, which touch nothing of the agent, are done here (`beside`), so that the agent
/// stays free for other requests meanwhile.
fn connection(tcp: TcpStream, tls: &Arc<ServerConfig>, volume: &Volume, agent: &std::sync::mpsc::Sender<Asked>, busy: &Arc<std::sync::atomic::AtomicUsize>, began: u64) -> Result<(), String> {
    let wrong = |error: &dyn std::fmt::Display| error.to_string();
    tcp.set_nonblocking(false).map_err(|e| wrong(&e))?;
    let mut stream = StreamOwned::new(ServerConnection::new(tls.clone()).map_err(|e| wrong(&e))?, Timed { socket: tcp, until: Instant::now() + HANDSHAKE_WITHIN });
    while stream.conn.is_handshaking() { stream.conn.complete_io(&mut stream.sock).map_err(|e| wrong(&e))?; }
    // The CA's signature was checked in the handshake. The name keeps out every other certificate of that CA,
    // another agent's above all.
    let certificate = stream.conn.peer_certificates().and_then(|chain| chain.first()).ok_or("no client certificate")?;
    let parsed = rustls::server::ParsedCertificate::try_from(certificate).map_err(|e| wrong(&e))?;
    rustls::client::verify_server_name(&parsed, &ServerName::try_from(wire::MAIL_NAME).map_err(|e| wrong(&e))?).map_err(|_| "the client's certificate is not Mail's")?;
    stream.sock.until = Instant::now() + REQUEST_WITHIN;
    let mut length = [0; 4];
    stream.read_exact(&mut length).map_err(|e| wrong(&e))?;
    let mut document = vec![0; wire::framed(length).ok_or("a frame beyond the limit")?];
    stream.read_exact(&mut document).map_err(|e| wrong(&e))?;
    let request = wire::request(&document);
    drop(document);
    // The verbs about one mailbox's mail are long. They are done here, beside the agent, which says first whether the
    // store runs the revision in force.
    let answer = match request {
        Some(request @ (Request::Contents { .. } | Request::Send { .. } | Request::Take { .. } | Request::Deliver { .. })) => {
            let (Request::Contents { mailbox } | Request::Send { mailbox } | Request::Take { mailbox, .. } | Request::Deliver { mailbox, .. }) = &request else { return Err("not a request about a mailbox".into()) };
            let mut answer = asked(agent, Some(Request::Report {}), None, began)?;
            let state = &answer.state;
            let refused = if volume.program.name != "dovecot" { Some(Why::NotThisProgram) } else if !wire::is_mailbox(mailbox) { Some(Why::Malformed) }
                else if !(state.running && state.leased && state.intact && state.loaded.is_some() && state.loaded == state.current) { Some(Why::Failed) } else { None };
            match (refused, &request) {
                (Some(why), _) => answer.refused = Some(why),
                (None, Request::Contents { mailbox }) => match copy::contents(mailbox) { Ok(contents) => answer.contents = Some(contents), Err(why) => { log("a mailbox could not be read for a comparison"); answer.refused = Some(why) } },
                (None, Request::Deliver { mailbox, sender, content }) => {
                    if !volume.closed().is_some_and(|closed| !closed.contains(mailbox)) { answer.refused = Some(Why::InForce) }
                    else { match queue::deliver(mailbox, sender, content) { Ok(delivered) => answer.delivered = Some(delivered), Err(why) => answer.refused = Some(why) } }
                }
                (None, _) => return copy::serve(stream, volume, answer.state, &request),
            }
            answer
        }
        request => answered(request, volume, agent, busy, began)?,
    };
    let bytes = wire::frame(&serde_json::to_vec(&answer).map_err(|e| wrong(&e))?).ok_or("an answer beyond the limit")?;
    stream.sock.until = Instant::now() + ANSWER_WITHIN;
    stream.write_all(&bytes).and_then(|_| stream.flush()).map_err(|e| wrong(&e))?;
    stream.conn.send_close_notify();
    let _ = stream.conn.complete_io(&mut stream.sock);
    Ok(())
}

/// The processes whose parent is this one, from /proc. The agent reads who is whose parent and nothing else.
fn children(parent: u32) -> std::collections::BTreeSet<u32> {
    fs::read_dir("/proc").into_iter().flatten().flatten().filter_map(|entry| {
        let pid: u32 = entry.file_name().to_str()?.parse().ok()?;
        let stat = fs::read_to_string(entry.path().join("stat")).ok()?;
        // "PID (NAME) STATE PARENT ...": the name can hold anything, so the fields are counted from its end.
        let mut after = stat.rsplit_once(')')?.1.split_whitespace();
        (after.next()? != "Z" && after.next()?.parse::<u32>().ok()? == parent).then_some(pid)
    }).collect()
}
fn alive(pid: u32) -> bool { unsafe { libc::kill(pid as libc::pid_t, 0) == 0 } }

fn tls() -> Result<Arc<ServerConfig>, String> {
    let wrong = |what: &str| format!("{SECRET}/{what} can not be used");
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    for certificate in CertificateDer::pem_file_iter(format!("{SECRET}/ca.pem")).map_err(|_| wrong("ca.pem"))? {
        roots.add(certificate.map_err(|_| wrong("ca.pem"))?).map_err(|_| wrong("ca.pem"))?;
    }
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build().map_err(|_| wrong("ca.pem"))?;
    let chain = CertificateDer::pem_file_iter(format!("{SECRET}/cert.pem")).map_err(|_| wrong("cert.pem"))?.collect::<Result<Vec<_>, _>>().map_err(|_| wrong("cert.pem"))?;
    let key = PrivateKeyDer::from_pem_file(format!("{SECRET}/key.pem")).map_err(|_| wrong("key.pem"))?;
    let config = ServerConfig::builder_with_provider(provider).with_protocol_versions(&[&rustls::version::TLS13]).map_err(|_| wrong("key.pem"))?
        .with_client_cert_verifier(verifier).with_single_cert(chain, key).map_err(|_| wrong("key.pem"))?;
    Ok(Arc::new(config))
}

fn run(program: &'static Program) -> Result<(), String> {
    // First of all, while this process is one thread and holds no key: the process that ends the program when its lease is over.
    let watch = watch()?;
    let tls = tls()?;
    unsafe { libc::signal(libc::SIGTERM, stop as *const () as libc::sighandler_t); libc::signal(libc::SIGINT, stop as *const () as libc::sighandler_t); }
    let mut agent = Agent { volume: Volume { program, root: PathBuf::from(REVISION), takes: Default::default(), noting: Default::default(), accepted: Default::default() }, child: None, loaded: None, reads: 0, until: 0, lapses: 0, read_at: 0, offered: 0, started: 0, listens: false, clear: 0, watch: Some(watch), alone: false };
    let (asked, inbox) = std::sync::mpsc::channel::<Asked>();
    let (held, busy) = (Arc::new(std::sync::atomic::AtomicUsize::new(0)), Arc::new(std::sync::atomic::AtomicUsize::new(0)));
    agent.begin()?;
    let listener = TcpListener::bind(("0.0.0.0", wire::PORT)).map_err(|error| format!("port {} can not be opened: {error}", wire::PORT))?;
    listener.set_nonblocking(true).map_err(|error| error.to_string())?;
    loop {
        if STOP.load(Ordering::SeqCst) {
            agent.stops();
            return Ok(())
        }
        agent.collect()?;
        // Every request that a connection has read whole, one after the other.
        let mut idle = true;
        while let Ok(asked) = inbox.try_recv() {
            idle = false;
            let answer = match asked.request {
                Some(request) => agent.answer_at(request, asked.beside, asked.began),
                None => Answer { refused: Some(Why::Malformed), ..Answer::of(agent.state()) },
            };
            let _ = asked.answer.send(answer);
        }
        // New connections, each in a thread of its own and for a limited time, and only so many at once: a peer that
        // is slow, silent or not Mail holds a place for a while and never the agent.
        match listener.accept() {
            Ok((tcp, _)) => match Place::take(&held, CONNECTIONS_MOST) {
                Some(place) => {
                    let began = monotonic_ms();
                    let (tls, volume, asked, busy) = (tls.clone(), agent.volume.clone(), asked.clone(), busy.clone());
                    let spawned = std::thread::Builder::new().name("connection".into()).spawn(move || {
                        let _place = place;
                        if let Err(error) = connection(tcp, &tls, &volume, &asked, &busy, began) { log(&format!("a connection was refused: {error}")) }
                    });
                    if let Err(error) = spawned { log(&format!("a connection could not be served: {error}")) }
                }
                None => log("a connection was closed unanswered: every place is taken"),
            },
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => { if idle { std::thread::sleep(Duration::from_millis(10)) } }
            Err(error) => log(&format!("accept: {error}")),
        }
    }
}

/// Copies this binary into the volume the workloads mount read-only.
fn install(directory: &str) -> Result<(), String> {
    let (next, end) = (Path::new(directory).join(format!(".{NAME}")), Path::new(directory).join(NAME));
    fs::copy("/proc/self/exe", &next).and_then(|_| fs::set_permissions(&next, fs::Permissions::from_mode(0o555))).and_then(|_| fs::rename(&next, &end))
        .map_err(|error| format!("the agent could not be copied to {directory}: {error}"))
}

pub fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let done = match arguments.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["install", directory] => install(directory),
        // Run by the store's own command, inside a copy (`copy.rs`). That command adds the last word itself: the name
        // of what it expects at the other end.
        ["join", name, "dsync-server"] => copy::join(name),
        ["run", name] => match PROGRAMS.iter().find(|program| program.name == *name) { Some(program) => run(program), None => Err("run postfix, dovecot or rspamd".into()) },
        _ => Err(format!("usage: {NAME} install DIRECTORY | run postfix|dovecot|rspamd")),
    };
    if let Err(error) = done { log(&error); std::process::exit(1) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_command_is_fixed_and_takes_at_most_one_checked_value() {
        // The names a folder's special use is asked by are the store's own answer, after the mark that ends the options.
        assert_eq!(copy::SPECIAL_USE.last(), Some(&"--"));
        assert_eq!(PROGRAMS.map(|program| program.name), wire::PROGRAMS);
        let all = PROGRAMS.iter().flat_map(|program| program.checks.iter().map(|check| check.command).chain(program.reload).chain(program.anew).chain(program.first).chain([program.start]))
            .chain([SESSIONS_END, SESSIONS, SIGN_IN, QUEUE, RELEASE, copy::SEND, copy::TAKE, copy::FOLDERS, copy::SUBSCRIBED, copy::STATUS, copy::SPECIAL_USE, copy::MESSAGES, queue::MESSAGE, queue::HOLD_ONE, queue::REMOVE_ONE]);
        // The lease adds no command: a program whose lease is over is ended by signals to its own process group.
        for command in all {
            assert!(!["sh", "bash", "/bin/sh", "env", "xargs", "sudo"].contains(&command[0]), "{command:?}");
            assert!(command.iter().filter(|argument| argument.contains('{')).count() <= 1, "{command:?}");
            assert!(command.iter().all(|argument| !argument.contains('{') || argument.starts_with(STAGED) || *argument == USER), "{command:?}");
        }
        // A request is one of the verbs with exactly its own fields, and nothing else.
        for request in [r#"{"verb":"report"}"#, r#"{"verb":"queue"}"#, r#"{"verb":"held"}"#, r#"{"verb":"release","review":"00"}"#, r#"{"verb":"mailboxes"}"#, r#"{"verb":"sessions","user":"olivia@example.test"}"#, r#"{"verb":"renew","revision":1,"hash":"00"}"#] { assert!(wire::request(request.as_bytes()).is_some(), "{request}") }
        for request in [r#"{"verb":"report","command":"id"}"#, r#"{"verb":"queue","flush":true}"#, r#"{"verb":"release"}"#, r#"{"verb":"release","review":"00","message":"-r"}"#, r#"{"verb":"mailboxes","path":"/"}"#, r#"{"verb":"run","command":["id"]}"#, r#"{"verb":"exec"}"#, r#"{"verb":"stage"}"#,
            r#"{"verb":"switch","revision":1,"hash":"00","force":true}"#, r#"{"verb":"renew"}"#, r#"{"verb":"renew","revision":1,"hash":"00","seconds":600}"#, r#"{"verb":"renew","revision":1,"hash":"00","until":0}"#, r#"{"verb":"Report"}"#, r#"["report"]"#, r#""report""#] { assert!(wire::request(request.as_bytes()).is_none(), "{request}") }
        for user in ["olivia@example.test", "first.last+tag@mail.example.test"] { assert!(wire::is_user(user), "{user}") }
        for user in ["", "olivia", "*@example.test", "-A", "-f@example.test", "olivia@example.test other@example.test", "olivia@example.test\n", "o?ivia@example.test",
            "olivia@*", "Olivia@example.test", "olivia@example", "../x@example.test", "olivia@example.test/..", "$(id)@example.test"] { assert!(!wire::is_user(user), "{user:?}") }
        for id in ["D69F748F7EA", "4bXqCv1Zyz"] { assert!(wire::is_message(id), "{id}") }
        for id in ["", "ALL", "all", "-", "-q", "A B", "../A1", "A1\n"] { assert!(!wire::is_message(id), "{id:?}") }
        for path in ["main.cf", "sieve/mailbox/olivia@example.test.sieve"] { assert!(wire::is_path(path), "{path}") }
        for path in ["", "/etc/passwd", "../main.cf", "a/../b", "a//b", "a/b/c/d/e", "Main.cf", "a b", "a\nb", "a/./b", "..", "a\\b"] { assert!(!wire::is_path(path), "{path:?}") }
    }

    /// Stand-ins for a program, each with a volume of its own under /tmp. They run until they are ended and have no
    /// checker. STILL can never be made to read its configuration again. FRAGILE reads it only if the revision in
    /// force holds a file named "loadable". JAMMED fails to read it and leaves the agent unable to move the link.
    const STILL: Program = Program { name: "still", start: &["sleep", "600"], checks: &[], reload: Some(&["false"]), ready: None, asks: None, given: None, told: &[], anew: None, cools: false, first: None };
    const FRAGILE: Program = Program { name: "fragile", start: &["sleep", "600"], checks: &[], reload: Some(&["test", "-f", "/tmp/fp-agent-test-fragile/current/fragile/loadable"]), ready: None, asks: None, given: None, told: &[], anew: None, cools: false, first: None };
    const READS: Program = Program { name: "reads", start: &["sleep", "600"], checks: &[], reload: Some(&["test", "-f", "/tmp/fp-agent-test-reads/current/reads/loadable"]), ready: None, asks: None, given: None, told: &[], anew: None, cools: false, first: None };
    const JAMMED: Program = Program { name: "jammed", start: &["sleep", "600"], checks: &[], reload: Some(&["mkdir", "-p", "/tmp/fp-agent-test-jammed/current.next/x", "/proc/fp-agent-none/x"]), ready: None, asks: None, given: None, told: &[], anew: None, cools: false, first: None };
    fn volume_of(program: &'static Program) -> Agent {
        let root = PathBuf::from(format!("/tmp/fp-agent-test-{}", program.name));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("revisions")).expect("a volume");
        Agent { volume: Volume { program, root, takes: Default::default(), noting: Default::default(), accepted: Default::default() }, child: None, loaded: None, reads: 0, until: 0, lapses: 0, read_at: 0, offered: 0, started: 0, listens: false, clear: 0, watch: None, alone: false }
    }
    /// An agent with a watcher, here a thread of the test: what `watch` starts as a process.
    fn watched(program: &'static Program) -> Agent {
        let mut agent = volume_of(program);
        let mut ends = [0 as libc::c_int; 2];
        assert_eq!(unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        let read = ends[0];
        std::thread::spawn(move || { watching(read); unsafe { libc::close(read); } });
        agent.watch = Some(Watch { pipe: unsafe { fs::File::from_raw_fd(ends[1]) }, pid: 0 });
        agent
    }
    fn files(content: &[(&str, &str)]) -> (Vec<wire::File>, String) {
        let sorted: BTreeMap<&str, &str> = content.iter().copied().collect();
        let part = wire::digest(sorted.iter().map(|(path, text)| (*path, text.as_bytes())));
        (content.iter().map(|(path, text)| wire::File { path: (*path).to_owned(), content: STANDARD.encode(text) }).collect(), part)
    }
    /// An agent collects every process that ends in its workload, so two agents in one process would take each
    /// other's programs: the tests that start one run one at a time.
    static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    fn one() -> std::sync::MutexGuard<'static, ()> { ONE.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) }
    // Time in these tests. A limit of seconds between two steps of a test fails on a machine that is busy for that
    // long and says nothing about the agent. So a test says in which order things happen: the lease is far longer
    // than any test runs, and where a case needs it to be over (or a wait to end) the test moves the clock past that
    // moment, once it has seen the step it is to follow. Limits in real time are left where the agent's own wait is
    // what is looked at and nothing else can end it, as lower bounds, and as `PATIENCE`: how long a test waits for
    // something that has to happen before it says that it did not.
    const PATIENCE: Duration = Duration::from_secs(120);
    /// The lease of the agents of these tests. How the real one of 3 seconds holds is shown on the running engine (tests/engine-a/lease.sh).
    const LONG: u64 = 600_000;
    pub(super) static LEASE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(LONG);
    /// How far the clock of the lease is ahead of the machine's. It begins an hour ahead, so that a moment before now exists on a machine that was just started, and only ever moves on.
    pub(super) static AHEAD: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(3_600_000);
    /// How often an agent began to wait for the next second of the clock of the day (`Agent::settled`).
    pub(super) static WAITED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    fn waits() -> u64 { WAITED.load(Ordering::SeqCst) }
    /// From here on the clock of the lease shows a moment after this one.
    fn passes(moment: u64) { AHEAD.fetch_add((moment + 1).saturating_sub(monotonic_ms()), Ordering::SeqCst); }
    /// Waits for what has to happen.
    fn sees(what: &str, mut seen: impl FnMut() -> bool) {
        let waited = Instant::now();
        while !seen() { assert!(waited.elapsed() < PATIENCE, "{what}: not seen"); std::thread::sleep(Duration::from_millis(5)); }
    }
    /// The settle time of the agents of these tests: `SETTLES_MS`, unless a test holds this for a program that does get ready.
    pub(super) static SETTLES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(SETTLES_MS);
    struct Patient;
    fn patient() -> Patient { SETTLES.store(LONG, Ordering::SeqCst); Patient }
    impl Drop for Patient { fn drop(&mut self) { SETTLES.store(SETTLES_MS, Ordering::SeqCst); } }
    /// The lease is over while the program reads a revision: once the program was told to read it (it, or its reload
    /// command, makes the file `reading`), the clock passes `until`; and once the watcher has ended the program, the
    /// file `over` is there, which a reload command waits for.
    fn over_while_reading(agent: &Agent, main: u32) -> std::thread::JoinHandle<()> {
        let (root, until) = (agent.root.clone(), agent.until);
        std::thread::spawn(move || {
            sees("the program is told to read", || root.join("reading").exists());
            assert!(runs(main) && monotonic_ms() < until, "the lease was over before the program was told to read");
            passes(until);
            sees("the watcher ends the program", || !runs(main));
            fs::write(root.join("over"), "").expect("the sign");
        })
    }
    /// The second the clock of the day shows to the agents of these tests while one holds it still; 0: the real one.
    pub(super) static CLOCK: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);
    struct Held;
    fn held() -> Held { CLOCK.store(clock_seconds(), std::sync::atomic::Ordering::SeqCst); Held }
    impl Drop for Held { fn drop(&mut self) { CLOCK.store(0, std::sync::atomic::Ordering::SeqCst); } }
    fn hash(byte: char) -> String { std::iter::repeat_n(byte, 64).collect() }
    fn numbers(state: &State) -> (Option<u64>, Option<u64>) { (state.loaded.as_ref().map(|named| named.revision), state.current.as_ref().map(|named| named.revision)) }
    /// The program and everything it started end at once, as they do when the agent, the first process of the workload, is killed.
    fn stopped(agent: &mut Agent) {
        if let Some(child) = agent.child.take() { unsafe { libc::kill(-(child as libc::pid_t), libc::SIGKILL); libc::waitpid(child as libc::pid_t, std::ptr::null_mut(), 0); } }
    }
    fn end(agent: &mut Agent) {
        stopped(agent);
        let _ = fs::remove_dir_all(&agent.root);
    }

    #[test]
    fn a_switch_makes_the_program_read_again_only_when_its_own_part_changed() {
        let _one = one();
        let mut agent = volume_of(&READS);
        let (same, part) = files(&[("main.cf", "a = 1\n"), ("loadable", "")]);
        agent.stage(1, &hash('1'), &part, &same).expect("the first revision is staged");
        agent.switch(1, &hash('1')).expect("the program starts with the first revision");
        assert_eq!((agent.reads, agent.state().running), (1, true));
        // Another revision whose files for this program are the same bytes: in force by the link, and nothing is read again.
        agent.stage(2, &hash('2'), &part, &same).expect("the second revision is staged");
        agent.switch(2, &hash('2')).expect("a revision with the same part is in force by the link");
        let state = agent.state();
        assert_eq!(agent.reads, 1, "the program was made to read the same files again");
        assert_eq!((numbers(&state), state.intact, state.running), ((Some(2), Some(2)), true, true));
        assert_eq!(fs::read_link(agent.root.join("current")).expect("current"), Path::new("revisions").join(format!("2-{}", hash('2'))));
        // A revision that changes this program's files: it is made to read them.
        let (other, changed) = files(&[("main.cf", "a = 2\n"), ("loadable", "")]);
        agent.stage(3, &hash('3'), &changed, &other).expect("the third revision is staged");
        agent.switch(3, &hash('3')).expect("the program reads the changed part");
        assert_eq!((agent.reads, numbers(&agent.state())), (2, (Some(3), Some(3))));
        // Files in force that something else changed are not "the same": the program is made to read the staged ones.
        fs::write(agent.root.join("current/reads/main.cf"), "a = 9\n").expect("a change behind the agent's back");
        assert!(!agent.state().intact);
        agent.stage(4, &hash('4'), &changed, &other).expect("the fourth revision is staged");
        agent.switch(4, &hash('4')).expect("the program reads the staged files");
        assert_eq!((agent.reads, numbers(&agent.state()), agent.state().intact), (3, (Some(4), Some(4)), true));
        end(&mut agent);
    }

    /// Review of pull request 50, item 3. A program that reads some of its files at each use is not made to read its
    /// configuration again for a revision that changes only those: the link moves, every such file carries a time
    /// later than any file of the revision before, and the agent answers in a later second than the one in which the
    /// link moved. A change to a file it reads only when told makes it read again, as before.
    #[test]
    fn a_change_to_files_the_program_reads_at_each_use_is_in_force_by_the_link_alone() {
        let _one = one();
        const USES: Program = Program { name: "uses", start: &["sleep", "600"], checks: &[], reload: Some(&["test", "-f", "/tmp/fp-agent-test-uses/current/uses/main.conf"]), ready: None, asks: None, given: None, told: &["main.conf"], anew: None, cools: false, first: None };
        let mut agent = volume_of(&USES);
        let seconds = |path: PathBuf| fs::metadata(path).and_then(|found| found.modified()).expect("a time").duration_since(std::time::UNIX_EPOCH).expect("a time").as_secs();
        let table = |agent: &Agent, revision: u64, byte: char, file: &str| agent.revisions().join(format!("{revision}-{}", hash(byte))).join("uses").join(file);
        let (first, part) = files(&[("main.conf", "a = 1\n"), ("accounts", "olivia\n"), ("scripts/one", "x\n")]);
        agent.stage(1, &hash('1'), &part, &first).expect("the first revision is staged");
        agent.switch(1, &hash('1')).expect("the program starts with the first revision");
        assert_eq!(agent.reads, 1);
        // Two revisions in a row that change only what is read at each use, the second with a file of the same size.
        let mut last = seconds(table(&agent, 1, '1', "accounts"));
        for (revision, byte, accounts) in [(2, '2', "olivia\nnoah\n"), (3, '3', "olivia\nliam\n")] {
            let (next, part) = files(&[("main.conf", "a = 1\n"), ("accounts", accounts), ("scripts/one", "x\n")]);
            agent.stage(revision, &hash(byte), &part, &next).expect("staged");
            let began = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("a time").as_secs();
            agent.switch(revision, &hash(byte)).expect("in force by the link");
            let ended = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("a time").as_secs();
            let state = agent.state();
            assert_eq!((agent.reads, numbers(&state), state.intact, state.running), (1, (Some(revision), Some(revision)), true, true), "revision {revision}: the program was made to read again");
            assert_eq!(fs::read_to_string(agent.root.join("current/uses/accounts")).expect("the file in force"), accounts);
            let (stamp, nested) = (seconds(table(&agent, revision, byte, "accounts")), seconds(table(&agent, revision, byte, "scripts/one")));
            assert!(stamp > last && nested == stamp && stamp >= began, "revision {revision}: its files are not later than those before: {stamp} after {last}");
            assert!(ended > began, "revision {revision}: answered in the second in which the link moved");
            last = stamp;
        }
        // The file it reads only when told changes: it is told.
        let (other, part) = files(&[("main.conf", "a = 2\n"), ("accounts", "olivia\nliam\n"), ("scripts/one", "x\n")]);
        agent.stage(4, &hash('4'), &part, &other).expect("staged");
        agent.switch(4, &hash('4')).expect("the program reads its configuration");
        assert_eq!((agent.reads, numbers(&agent.state())), (2, (Some(4), Some(4))));
        // Files in force that something else changed: the program is made to read the staged ones.
        fs::write(agent.root.join("current/uses/accounts"), "mallory\n").expect("a change behind the agent's back");
        let (again, part) = files(&[("main.conf", "a = 2\n"), ("accounts", "olivia\n"), ("scripts/one", "x\n")]);
        agent.stage(5, &hash('5'), &part, &again).expect("staged");
        agent.switch(5, &hash('5')).expect("the program reads the staged files");
        assert_eq!((agent.reads, numbers(&agent.state()), agent.state().intact), (3, (Some(5), Some(5)), true));
        end(&mut agent);
    }

    /// A program with a port is answered for only once it takes a connection there: the switch that starts it, and
    /// a report that follows a start by a renewal. One that never opens its port is stopped after the settle time
    /// and not answered for. One that ends before it listens is not reported as started, and is not waited for.
    /// What is looked at is what the agent decided and in which order, not how long it took: on a busy machine a test
    /// that allowed 2.5 seconds for a program that ended after 0.3 failed at 3.6, although the agent had seen the end.
    #[test]
    fn a_started_program_is_answered_for_when_it_takes_connections() {
        let _one = one();
        const PORT: u16 = 39_417;
        const LISTENS: Program = Program { name: "listens", start: &["sleep", "600"], checks: &[], reload: Some(&["true"]), ready: Some(PORT), asks: None, given: None, told: &[], anew: None, cools: false, first: None };
        const ENDS_FIRST: Program = Program { name: "endsfirst", start: &["sleep", "0.3"], checks: &[], reload: Some(&["true"]), ready: Some(PORT), asks: None, given: None, told: &[], anew: None, cools: false, first: None };
        // The stand-in's port, opened by the test a while after the program was started, and open until it is closed.
        // The first is true from the moment before it opens: an answer that comes while it is false did not wait.
        let opens = || {
            let (opened, (close, closed)) = (Arc::new(AtomicBool::new(false)), std::sync::mpsc::channel::<()>());
            let opens = opened.clone();
            (opened, close, std::thread::spawn(move || { std::thread::sleep(Duration::from_millis(400)); opens.store(true, Ordering::SeqCst); let _listener = TcpListener::bind(("127.0.0.1", PORT)).expect("the port"); let _ = closed.recv(); }))
        };
        let patient = patient();
        let mut agent = volume_of(&LISTENS);
        let (first, part) = files(&[("main.conf", "a = 1\n")]);
        agent.stage(1, &hash('1'), &part, &first).expect("staged");
        let (opened, close, port) = opens();
        agent.switch(1, &hash('1')).expect("the program starts with the first revision");
        assert!(opened.load(Ordering::SeqCst), "the switch was answered before the port opened");
        assert!(agent.listens && agent.state().running);
        // Seen once, it is not waited for again: the port is closed now, and waiting for it would stop the program.
        drop(close);
        port.join().expect("the port's thread");
        assert!(agent.answer(Request::Report {}, None).state.running);
        // Started by a renewal after its lease was over: the renewal's own answer waits for the port.
        stopped(&mut agent);
        agent.loaded = None;
        assert!(agent.child.is_none() && !agent.answer(Request::Report {}, None).state.running);
        let (opened, close, port) = opens();
        let answer = agent.answer(Request::Renew { revision: 1, hash: hash('1') }, None);
        assert!(answer.refused.is_none() && answer.state.running && agent.listens, "{answer:?}");
        assert!(opened.load(Ordering::SeqCst), "the renewal that started the program was answered before the port opened");
        drop(close);
        port.join().expect("the port's thread");
        drop(patient);
        // The port never opens (review of pull request 55): the program is alive and not at work. After the settle
        // time it is stopped, the renewal that started it is refused, and nothing is reported as running or loaded.
        stopped(&mut agent);
        agent.loaded = None;
        let answer = agent.answer(Request::Renew { revision: 1, hash: hash('1') }, None);
        assert!(monotonic_ms() >= agent.started + SETTLES_MS, "it was given up before its settle time was over: {answer:?}");
        assert_eq!((answer.refused, answer.state.running, numbers(&answer.state)), (Some(Why::NotLoaded), false, (None, Some(1))), "a program that never opened its port was answered for: {answer:?}");
        assert!(agent.child.is_none() && !agent.listens);
        // The same for the switch that starts it: not loaded, and the link is back where it was.
        let (second, other) = files(&[("main.conf", "a = 2\n")]);
        agent.stage(2, &hash('2'), &other, &second).expect("staged");
        assert_eq!(agent.switch(2, &hash('2')), Err(Why::NotLoaded), "a switch that started a program which never opened its port succeeded");
        assert_eq!((agent.child, agent.state().running, numbers(&agent.state())), (None, false, (None, Some(1))));
        end(&mut agent);
        // A program that ends before it listens is not answered for as started.
        let mut agent = volume_of(&ENDS_FIRST);
        agent.stage(1, &hash('1'), &part, &first).expect("staged");
        assert!(agent.switch(1, &hash('1')).is_err(), "a program that ended was reported as started");
        assert!(!agent.state().running);
        // Nor is it waited for: with a settle time that is far from over, the agent stops waiting because it ended. True
        // says that; false would say that the time was over.
        assert!(agent.start());
        agent.started = monotonic_ms() + 20_000;
        assert!(agent.listening() && !agent.listens, "the agent waited for the port of a program that had ended");
        assert!(agent.reap() && agent.child.is_none());
        end(&mut agent);
    }

    /// What the program's other volume held before its first revision is put on hold before the program starts (E-22):
    /// once, with the staged revision, and never for a later one. If that fails nothing is in force and nothing starts.
    #[test]
    fn what_was_there_before_the_first_revision_is_held_before_the_program_starts() {
        let _one = one();
        const HOLDS: Program = Program { name: "holds", start: &["sleep", "600"], checks: &[], reload: Some(&["true"]), ready: None, asks: None, given: None, told: &[], anew: None, cools: false, first: Some(&["mkdir", "{staged}/held"]) };
        const CANNOT: Program = Program { name: "cannot", start: &["sleep", "600"], checks: &[], reload: Some(&["true"]), ready: None, asks: None, given: None, told: &[], anew: None, cools: false, first: Some(&["false"]) };
        assert_eq!(HOLDS.first.expect("a command")[1], format!("{STAGED}/held"));
        let (first, part) = files(&[("main.conf", "a = 1\n")]);
        let mut agent = volume_of(&HOLDS);
        agent.stage(1, &hash('1'), &part, &first).expect("staged");
        agent.switch(1, &hash('1')).expect("in force");
        assert!(agent.root.join("current/holds/held").is_dir() && agent.state().running);
        let (second, other) = files(&[("main.conf", "a = 2\n")]);
        agent.stage(2, &hash('2'), &other, &second).expect("staged");
        agent.switch(2, &hash('2')).expect("in force");
        assert!(!agent.root.join("current/holds/held").exists(), "a later revision held the program's work again");
        end(&mut agent);
        let mut agent = volume_of(&CANNOT);
        agent.stage(1, &hash('1'), &part, &first).expect("staged");
        assert_eq!(agent.switch(1, &hash('1')), Err(Why::Failed));
        assert!(agent.child.is_none() && agent.current().is_none() && !agent.root.join(SWITCHING).exists());
        end(&mut agent);
    }

    /// An ordinary stop reaches the transport itself, which is not the process the agent started, and lets a delivery
    /// that is under way finish; but not beyond the lease. The script stands for the transport: a wrapper, `master`
    /// under it, and a delivery that no longer needs either.
    #[test]
    fn an_ordinary_stop_ends_the_transport_and_lets_a_delivery_finish_within_the_lease() {
        const STANDS: &str = "d=/tmp/fp-agent-test-stop; mkdir -p $d; for name in master lmtp; do cp -f \"$(command -v sleep)\" $d/$name; done; ($d/lmtp \"$1\" &); $d/master 600 & wait";
        static SHORT: Program = Program { name: "postfix", start: &["sh", "-c", STANDS, "sh", "1.5"], checks: &[], reload: Some(&["true"]), ready: None, asks: None, given: None, told: &[], anew: None, cools: false, first: None };
        static ENDLESS: Program = Program { name: "postfix", start: &["sh", "-c", STANDS, "sh", "600"], checks: &[], reload: Some(&["true"]), ready: None, asks: None, given: None, told: &[], anew: None, cools: false, first: None };
        let _one = one();
        for (program, finishes) in [(&SHORT, true), (&ENDLESS, false)] {
            let mut agent = volume_of(program);
            assert!(agent.start());
            sees("the transport's stand-in", || !at_work(&["master"]).is_empty() && !at_work(&CARRIES).is_empty());
            // The lease is over a second from here, long before the time for a stop is; or long after it.
            let began = monotonic_ms();
            let until = began + if finishes { LONG } else { 1_000 };
            agent.until = until;
            agent.stops();
            let over = monotonic_ms();
            assert!(agent.child.is_none() && at_work(&["master"]).is_empty(), "the transport still runs");
            assert_eq!(at_work(&CARRIES).is_empty(), finishes, "finishes: {finishes}");
            if !finishes { assert!(over >= until && over < began + ENDS_WITHIN.as_millis() as u64, "{over} is not the end of the lease, {until}, but the end of the time for a stop") }
            for pid in at_work(&CARRIES) { unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL); } }
            end(&mut agent);
        }
        let _ = fs::remove_dir_all("/tmp/fp-agent-test-stop");
    }

    /// E-29. The shipped workload has no right to signal the processes of another user, and its programs run as one.
    /// Here a thread without that right (it is each thread's own) ends such processes: with one signal, at the end of a
    /// lease, and at the end of a lease with a delivery that finishes in time and is not interrupted. An ordinary stop
    /// under the same conditions signals no delivery at all. The rights and the user are the same afterwards, it works
    /// when no process can be started any more, and what could not be ended is said and not taken for ended.
    #[test]
    fn processes_of_another_user_are_ended_without_the_right_to_signal_them() {
        use std::os::unix::process::{CommandExt, ExitStatusExt};
        let _one = one();
        let directory = PathBuf::from("/tmp/fp-agent-test-other");
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).expect("a directory");
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o777)).expect("a directory for another user");
        // A shell under the name of the delivery program, in a directory of its own.
        fs::create_dir_all(directory.join("shell")).expect("a directory");
        assert!(Command::new("sh").args(["-c", "cp \"$(command -v sh)\" /tmp/fp-agent-test-other/shell/lmtp"]).status().expect("cp").success());
        for name in ["smtpd", "lmtp"] { assert!(Command::new("sh").args(["-c", &format!("cp \"$(command -v sleep)\" /tmp/fp-agent-test-other/{name}")]).status().expect("cp").success()); }
        std::thread::spawn(|| {
            // Version 3 of the kernel's interface; the right to signal any process is the fifth bit of the first word.
            let mut header = [0x2008_0522u32, 0];
            let mut held = || { let mut rights = [0u32; 6]; assert_eq!(unsafe { libc::syscall(libc::SYS_capget, header.as_mut_ptr(), rights.as_mut_ptr()) }, 0); rights };
            let without = |right: u32, mut rights: [u32; 6]| { let mut header = [0x2008_0522u32, 0]; for word in &mut rights[..3] { *word &= !(1 << right) } assert_eq!(unsafe { libc::syscall(libc::SYS_capset, header.as_mut_ptr(), rights.as_ptr()) }, 0); };
            // The five of the profile and nothing else: CHOWN, DAC_OVERRIDE, FOWNER, SETGID, SETUID.
            let shipped = held().map(|word| word & 0b1100_1011);
            assert_eq!(unsafe { libc::syscall(libc::SYS_capset, [0x2008_0522u32, 0].as_mut_ptr(), shipped.as_ptr()) }, 0);
            let rights = held();
            assert_eq!(rights[0], 0b1100_1011, "the rights of the profile");
            let start = |name: &str, seconds: &str| {
                let child = Command::new(format!("/tmp/fp-agent-test-other/{name}")).arg(seconds).uid(995).spawn().expect("a process of another user");
                assert_eq!((unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) }, std::io::Error::last_os_error().raw_os_error()), (-1, Some(libc::EPERM)), "this thread may signal it, so this case shows nothing");
                child
            };
            let mut session = start("smtpd", "600");
            signalled(&[session.id()], libc::SIGTERM);
            assert_eq!(session.wait().expect("it ended").signal(), Some(libc::SIGTERM));
            assert_eq!((held(), unsafe { (libc::getuid(), libc::geteuid()) }), (rights, (0, 0)), "the rights or the user are not what they were");
            for (name, seconds, within, by) in [("smtpd", "600", LONG, Some(libc::SIGTERM)), ("lmtp", "600", 300, Some(libc::SIGKILL)), ("lmtp", "0.5", LONG, None)] {
                let mut child = start(name, seconds);
                assert_eq!(ended(child.id(), within, PATIENCE.as_millis() as u64), [0u32; 0]);
                assert_eq!(child.wait().expect("it ended").signal(), by, "{name} {seconds}");
            }
            // An ordinary stop is the other way: the delivery of another user is waited for and is not interrupted.
            static STOPS: Program = Program { name: "postfix", start: &["sh", "-c", "cp \"$(command -v sleep)\" /tmp/fp-agent-test-other/master; /tmp/fp-agent-test-other/master 600 & wait"], checks: &[], reload: Some(&["true"]), ready: None, asks: None, given: None, told: &[], anew: None, cools: false, first: None };
            let mut agent = volume_of(&STOPS);
            agent.until = monotonic_ms() + LONG;
            assert!(agent.start());
            sees("the transport's stand-in", || !at_work(&["master"]).is_empty());
            // The agent collects every process that ended, so the delivery itself writes down that it finished.
            Command::new("/tmp/fp-agent-test-other/shell/lmtp").args(["-c", "sleep 1.5; echo finished >/tmp/fp-agent-test-other/noted"]).uid(995).spawn().expect("a delivery of another user");
            sees("the delivery", || !at_work(&["lmtp"]).is_empty());
            agent.stops();
            assert!(agent.child.is_none() && at_work(&["master"]).is_empty(), "the transport still runs");
            assert_eq!(fs::read_to_string("/tmp/fp-agent-test-other/noted").unwrap_or_default(), "finished\n", "the delivery was interrupted");
            end(&mut agent);
            // The limit of processes is reached: the kernel starts none for this thread any more, with the same answer.
            let (mut sessions, mut last) = (Vec::from([start("smtpd", "600"), start("smtpd", "600"), start("smtpd", "600")]), start("smtpd", "600"));
            let (load, equal, answer) = ((libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16, (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16, (libc::BPF_RET | libc::BPF_K) as u16);
            let mut refuses = vec![libc::sock_filter { code: load, jt: 0, jf: 0, k: 0 }];
            let starts = [libc::SYS_clone, libc::SYS_clone3, libc::SYS_fork, libc::SYS_vfork];
            for (at, call) in starts.iter().enumerate() { refuses.push(libc::sock_filter { code: equal, jt: (starts.len() - at) as u8, jf: 0, k: *call as u32 }); }
            refuses.push(libc::sock_filter { code: answer, jt: 0, jf: 0, k: libc::SECCOMP_RET_ALLOW });
            refuses.push(libc::sock_filter { code: answer, jt: 0, jf: 0, k: libc::SECCOMP_RET_ERRNO | libc::EAGAIN as u32 });
            let filter = libc::sock_fprog { len: refuses.len() as u16, filter: refuses.as_mut_ptr() };
            assert_eq!(unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) }, 0);
            assert_eq!(unsafe { libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &filter) }, 0, "{}", std::io::Error::last_os_error());
            assert_eq!(Command::new("true").spawn().expect_err("a process was started, so this case shows nothing").raw_os_error(), Some(libc::EAGAIN));
            signalled(&sessions.iter().map(|session| session.id()).collect::<Vec<_>>(), libc::SIGTERM);
            for session in &mut sessions { assert_eq!(session.wait().expect("it ended").signal(), Some(libc::SIGTERM)); }
            // And without the right to change the user nothing can be ended: that is what is answered, and it is answered.
            without(7, rights);
            assert_eq!(ended(last.id(), 100, GONE_WITHIN_MS), [last.id()]);
            assert!(last.try_wait().expect("it can be asked for").is_none());
            // The agent that meets this itself does not wait for the program for ever and starts nothing: the workload ends.
            let mut agent = volume_of(&STOPS);
            agent.watch = Some(Watch { pipe: fs::File::options().write(true).open("/dev/null").expect("a pipe that nobody reads"), pid: 0 });
            agent.child = Some(last.id());
            agent.lapsed();
            assert!(agent.alone && agent.child.is_none() && !agent.start() && agent.collect().is_err(), "the agent goes on beside a program it could not end");
            // The same for a session of a transport whose script is gone, which the watcher did not find.
            static LEFT: Program = Program { name: "postfix", start: &["sleep", "600"], checks: &[], reload: Some(&["true"]), ready: None, asks: None, given: None, told: &[], anew: None, cools: false, first: None };
            for begins in [true, false] {
                let mut agent = volume_of(&LEFT);
                agent.watch = Some(Watch { pipe: fs::File::options().write(true).open("/dev/null").expect("a pipe that nobody reads"), pid: 0 });
                agent.until = monotonic_ms() + LONG;
                assert!(!(begins && agent.start()) && agent.collect().is_err() && agent.alone && agent.child.is_none(), "the agent goes on beside a session it could not end");
                assert!(runs(last.id()), "the session ended, so this case shows nothing");
                end(&mut agent);
            }
            last
        }).join().map(|mut last| { last.kill().expect("this thread has the right"); last.wait().expect("it ended"); }).expect("the thread without the right");
        let _ = fs::remove_dir_all(&directory);
    }

    /// Review of pull request 84. A list of the queue that takes longer than a lease does not hold up the renewals: its
    /// commands run in the connection's thread. Requests about the queue leave places for other connections, are not
    /// worked on beside a transport that does not run, and the agent never does their work itself.
    #[test]
    fn a_long_list_of_the_queue_does_not_hold_up_the_agent() {
        let _one = one();
        static POSTFIX: Program = Program { name: "postfix", start: &["sleep", "600"], checks: &[], reload: Some(&["true"]), ready: None, asks: None, given: None, told: &[], anew: None, cools: false, first: None };
        let busy = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut agent = volume_of(&POSTFIX);
        let (first, part) = files(&[("main.cf", "a = 1\n")]);
        // The agent's side of one request, with what it was asked in order.
        let exchange = |agent: &mut Agent, request: Request| {
            let (sender, inbox) = std::sync::mpsc::channel();
            let (volume, busy) = (agent.volume.clone(), busy.clone());
            let peer = std::thread::spawn(move || answered(Some(request), &volume, &sender, &busy, monotonic_ms()));
            let mut seen = Vec::new();
            while let Ok(asked) = inbox.recv() {
                let request = asked.request.expect("a request");
                seen.push((request.clone(), asked.beside.is_some()));
                let _ = asked.answer.send(agent.answer_at(request, asked.beside, asked.began));
            }
            (peer.join().expect("the connection").expect("an answer"), seen)
        };
        // Not running: the commands are not run.
        let (answer, seen) = exchange(&mut agent, Request::Held {});
        assert_eq!((answer.refused, seen), (Some(Why::Failed), vec![(Request::Report {}, false), (Request::Held {}, false)]));
        agent.stage(1, &hash('1'), &part, &first).expect("staged");
        agent.switch(1, &hash('1')).expect("in force");
        // Running: the connection ran them (there is no postqueue here, so they fail) before it came back to the agent.
        for request in [Request::Queue {}, Request::Held {}, Request::Release { review: "00".into() }] {
            let (answer, seen) = exchange(&mut agent, request.clone());
            assert_eq!((answer.refused, answer.held, answer.queued, seen), (Some(Why::Failed), None, None, vec![(Request::Report {}, false), (request.clone(), true)]));
            // What the connection gives is what is answered; without it the agent does not do the work.
            assert_eq!(agent.answer(request, None).refused, Some(Why::Failed));
        }
        // While that work goes on (here it waits for its turn) the agent renews the lease.
        let turn = QUEUE_TURN.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let (sender, inbox) = std::sync::mpsc::channel();
        let (volume, work) = (agent.volume.clone(), busy.clone());
        let peer = std::thread::spawn(move || answered(Some(Request::Held {}), &volume, &sender, &work, monotonic_ms()));
        let report = inbox.recv().expect("the look at the transport");
        let _ = report.answer.send(agent.answer_at(Request::Report {}, None, report.began));
        while busy.load(Ordering::SeqCst) == 0 { std::thread::sleep(Duration::from_millis(5)); }
        std::thread::sleep(Duration::from_millis(100));
        let before = agent.until;
        assert_eq!(agent.answer(Request::Renew { revision: 1, hash: hash('1') }, None).refused, None);
        assert!(agent.until > before && inbox.try_recv().is_err(), "the list was asked of the agent before it was there");
        drop(turn);
        let asked = inbox.recv().expect("the list");
        let _ = asked.answer.send(agent.answer_at(asked.request.expect("a request"), asked.beside, asked.began));
        assert_eq!(peer.join().expect("the connection").expect("an answer").refused, Some(Why::Failed));
        let held = vec![wire::Waiting { message: "4B1".into(), arrived: 7, sender: String::new(), recipients: vec!["b@peer.test".into()] }];
        let answer = agent.answer_at(Request::Held {}, Some(Beside::Queue(Ok(Queued::Held(held.clone())))), monotonic_ms());
        assert_eq!((answer.refused, answer.held), (None, Some(held)));
        assert_eq!(agent.answer_at(Request::Queue {}, Some(Beside::Queue(Ok(Queued::Count(20_000)))), monotonic_ms()).queued, Some(20_000));
        // As many as may wait do; one more is refused at once, and connections are left for the renewals.
        let waiting: Vec<Place> = (0..QUEUE_WORK_MOST).map(|_| Place::take(&busy, QUEUE_WORK_MOST).expect("a place")).collect();
        for request in [Request::Held {}, Request::Release { review: String::new() }] { assert_eq!(Queued::work(&request, &agent.volume, &busy), Some(Err(Why::Busy)), "{request:?}") }
        drop(waiting);
        assert!(QUEUE_WORK_MOST + 2 < CONNECTIONS_MOST && busy.load(Ordering::SeqCst) == 0);
        assert_eq!(Queued::work(&Request::Report {}, &agent.volume, &busy), None);
        end(&mut agent);
        assert_eq!([&b"postsuper: Placed on hold: 3 messages\n"[..], b"postsuper: Placed on hold: 1 message\n", b"", b"postsuper: warning: x\n"].map(placed_on_hold), [3, 1, 0, 0]);
    }

    /// Review of pull request 88. The transport closes a domain, or starts with one closed, only when what its last
    /// attempts left uncertain is noted. Reading that for longer than a lease holds up no renewal and is not lost:
    /// the next switch finds the note. What can not be read closes nothing.
    #[test]
    fn a_domain_is_closed_only_when_what_is_uncertain_was_noted_however_long_that_takes() {
        let _one = one();
        static POSTFIX: Program = Program { name: "postfix", start: &["sleep", "600"], checks: &[], reload: Some(&["true"]), ready: None, asks: None, given: None, told: &[], anew: None, cools: false, first: None };
        const OPEN: &str = "a@sender.mailbox.invalid DUNNO\nb@sender.mailbox.invalid DUNNO\n";
        const CLOSED: &str = "a@sender.mailbox.invalid DUNNO\nb@sender.mailbox.invalid retry:4.2.1 mail waits\n";
        const LOST: &str = "\n<p@peer.test>: lost\nrecipient=p@peer.test\nreason=lost connection -- message may be sent more than once\n\n";
        let busy = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        // One request over a connection, with the agent's side here. `meanwhile` runs whenever the agent has nothing to do.
        let exchange = |agent: &mut Agent, request: Request, meanwhile: &mut dyn FnMut(&mut Agent)| {
            let (sender, inbox) = std::sync::mpsc::channel::<Asked>();
            let (volume, busy) = (agent.volume.clone(), busy.clone());
            let peer = std::thread::spawn(move || answered(Some(request), &volume, &sender, &busy, monotonic_ms()));
            loop {
                match inbox.recv_timeout(Duration::from_millis(20)) {
                    Ok(asked) => { let _ = asked.answer.send(agent.answer_at(asked.request.expect("a request"), asked.beside, asked.began)); }
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => meanwhile(agent),
                    Err(_) => break,
                }
            }
            peer.join().expect("the connection").expect("an answer")
        };
        let switch = |revision, byte| Request::Switch { revision, hash: hash(byte), fence: 0 };
        let nothing = &mut |_: &mut Agent| ();
        let mut agent = volume_of(&POSTFIX);
        // A thread that notes the queue after a switch holds the volume while it is there.
        let alone = Arc::strong_count(&agent.volume.noting);
        let deferred = agent.root.join("spool/defer/4");
        fs::create_dir_all(&deferred).expect("a queue");
        fs::write(deferred.join("4B1"), LOST).expect("a reason");
        let noted = |agent: &Agent| fs::read_to_string(agent.root.join("uncertain")).unwrap_or_default();
        let wanted = format!("4B1 {}\n", sha2::Digest::finalize(<sha2::Sha256 as sha2::Digest>::new_with_prefix("p@peer.test")).iter().map(|byte| format!("{byte:02x}")).collect::<String>());
        for (revision, routes) in [(1, OPEN), (2, CLOSED), (3, OPEN)] {
            let (files, part) = files(&[("main.cf", "a = 1\n"), ("sender_routes", routes)]);
            agent.stage(revision, &hash(char::from(b'0' + revision as u8)), &part, &files).expect("staged");
        }
        // A revision that closes nothing needs no note.
        assert_eq!(exchange(&mut agent, switch(1, '1'), nothing).refused, None);
        assert_eq!((agent.reads, noted(&agent)), (1, String::new()));

        // The reasons take longer to read than a lease lasts. The program is renewed all the time and nothing is switched.
        // The lease is shorter here than a note is good for, which would be over with a longer one.
        LEASE.store(queue::LATELY_MS / 2, Ordering::SeqCst);
        let slow = std::cell::RefCell::new(Some(queue::READING.lock().unwrap_or_else(|poisoned| poisoned.into_inner())));
        let mut renewals = 0;
        let answer = exchange(&mut agent, switch(2, '2'), &mut |agent| {
            assert_eq!(agent.answer(Request::Renew { revision: 1, hash: hash('1') }, None).refused, None);
            renewals += 1;
            if renewals > 20 && slow.borrow().is_some() { passes(monotonic_ms() + lease_ms()); slow.borrow_mut().take(); }
        });
        LEASE.store(LONG, Ordering::SeqCst);
        assert_eq!((answer.refused, numbers(&answer.state), answer.state.running, agent.reads), (Some(Why::NotInForce), (Some(1), Some(1)), true, 1));
        // The note is there, and the next switch does not read the queue again.
        assert_eq!(noted(&agent), wanted);
        fs::rename(agent.root.join("spool"), agent.root.join("away")).expect("moved");
        fs::write(agent.root.join("spool"), "no directory").expect("written");
        assert_eq!(exchange(&mut agent, switch(2, '2'), nothing).refused, None);
        assert_eq!((noted(&agent), numbers(&agent.state())), (wanted.clone(), (Some(2), Some(2))));
        // Right after it the queue is read once more. That fails here, so it stays to be done.
        sees("the queue is read again", || agent.noting.again.load(Ordering::SeqCst));
        // A domain that is closed already needs no other note.
        assert_eq!(exchange(&mut agent, switch(2, '2'), nothing).refused, None);
        assert_eq!(exchange(&mut agent, switch(3, '3'), nothing).refused, None);

        // Without a note that can be made, the domain is not closed, and the program goes on as it was.
        let forget = |agent: &Agent| agent.volume.forget_the_note();
        forget(&agent);
        assert_eq!(exchange(&mut agent, switch(2, '2'), nothing).refused, Some(Why::NotNoted));
        assert_eq!((numbers(&agent.state()), agent.child.is_some()), ((Some(3), Some(3)), true));
        // The program is down, and the revision in force closes a domain: it is not started without a note.
        fs::remove_file(agent.root.join("spool")).expect("removed");
        fs::rename(agent.root.join("away"), agent.root.join("spool")).expect("back");
        assert_eq!(exchange(&mut agent, switch(2, '2'), nothing).refused, None);
        stopped(&mut agent);
        (agent.loaded, agent.until) = (None, 0);
        fs::rename(agent.root.join("spool"), agent.root.join("away")).expect("moved");
        fs::write(agent.root.join("spool"), "no directory").expect("written");
        // The thread that reads the queue after the switch may still be at work with the directory as it was.
        let waited = Instant::now();
        while !agent.noting.again.load(Ordering::SeqCst) && waited.elapsed() < Duration::from_secs(1) { std::thread::sleep(Duration::from_millis(5)); }
        forget(&agent);
        let renew = || Request::Renew { revision: 2, hash: hash('2') };
        assert_eq!(exchange(&mut agent, renew(), nothing).refused, Some(Why::NotNoted));
        assert!(agent.child.is_none(), "the transport was started although nothing is noted");
        fs::remove_file(agent.root.join("spool")).expect("removed");
        fs::rename(agent.root.join("away"), agent.root.join("spool")).expect("back");
        fs::write(deferred.join("4B2"), LOST).expect("a reason");
        // A renewal does not wait while another connection reads.
        let reading = queue::READING.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        forget(&agent);
        assert_eq!(exchange(&mut agent, renew(), nothing).refused, Some(Why::NotNoted));
        drop(reading);
        // Nor for the thread that notes the queue after a switch, which may read it right now: then the next renewal is taken.
        let waited = Instant::now();
        while let Some(refused) = exchange(&mut agent, renew(), nothing).refused {
            assert!(refused == Why::NotNoted && waited.elapsed() < PATIENCE, "{refused:?}");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(agent.child.is_some() && noted(&agent).contains("4B2 "), "{}", noted(&agent));
        // With nobody else at work the renewal makes the note itself, and the first one starts the program.
        stopped(&mut agent);
        (agent.loaded, agent.until) = (None, 0);
        sees("the queue is read to the end", || Arc::strong_count(&agent.volume.noting) == alone);
        assert!(!agent.noting.again.load(Ordering::SeqCst), "a reading of the queue is still to be done");
        fs::write(deferred.join("4B3"), LOST).expect("a reason");
        forget(&agent);
        assert_eq!(exchange(&mut agent, renew(), nothing).refused, None);
        assert!(agent.child.is_some() && noted(&agent).contains("4B3 "), "{}", noted(&agent));
        end(&mut agent);
    }

    #[test]
    fn the_held_queue_and_the_mailboxes_are_read_whole_or_not_at_all() {
        let line = |queue: &str, id: &str| format!(r#"{{"queue_name": "{queue}", "queue_id": "{id}", "arrival_time": 1766800000, "message_size": 400, "forced_expire": false, "sender": "", "recipients": [{{"address": "a@peer.test", "delay_reason": "later"}}, {{"address": "b@peer.test"}}]}}"#);
        let held = held_in(format!("{}\n{}\n", line("deferred", "A1"), line("hold", "B2")).as_bytes()).expect("read");
        assert_eq!(held, [wire::Waiting { message: "B2".into(), arrived: 1_766_800_000, sender: String::new(), recipients: vec!["a@peer.test".into(), "b@peer.test".into()] }]);
        assert_eq!(held_in(b""), Some(Vec::new()));
        for wrong in ["Mail queue is empty\n", "{}\n", r#"{"queue_name":"hold","queue_id":"C3","arrival_time":1,"sender":"x","recipients":[{}]}"#] { assert_eq!(held_in(wrong.as_bytes()), None, "{wrong}") }
        let root = Path::new("/tmp/fp-agent-test-mailboxes");
        let _ = fs::remove_dir_all(root);
        for directory in ["org-b/2", "org-a/1", "lost+found/x"] { fs::create_dir_all(root.join(directory)).expect("a directory"); }
        fs::write(root.join("org-a/file"), "").expect("a file");
        assert_eq!(mailboxes_in(root), Some(vec!["org-a/1".to_owned(), "org-b/2".to_owned()]));
        assert_eq!(mailboxes_in(&root.join("nowhere")), None);
        fs::remove_dir_all(root).expect("removed");
    }

    #[test]
    fn every_message_of_a_mailbox_is_read_by_its_size_whatever_it_holds() {
        // What Dovecot 2.4.5 prints: a text that ends without a line end, one that looks like the next message, one
        // without a body, and a last one without a line end.
        let texts = ["Subject: c\n\nno end", "Subject: d\n\nform\n\x0c\nmailbox: x\n\n", "Subject: e\n\n", "Subject: last\n\nno end"];
        let printed: Vec<String> = texts.iter().enumerate().map(|(at, text)| format!("mailbox: INBOX\nuid: {}\nflags: \\Seen \\Recent Mine\ndate.received.unixtime: 1798400817\nsize.physical: {}\ntext:\n{text}", at + 7, text.len())).collect();
        let folders = std::collections::BTreeSet::from(["INBOX".to_owned()]);
        let read = |output: &str| copy::messages(output.as_bytes(), &folders);
        let found = read(&printed.join("\x0c\n")).expect("read");
        assert_eq!(found.iter().map(|one| (one.uid, one.size as usize)).collect::<Vec<_>>(), texts.iter().enumerate().map(|(at, text)| (at as u32 + 7, text.len())).collect::<Vec<_>>());
        for (one, text) in found.iter().zip(texts) {
            let hash: String = sha2::Digest::finalize(sha2::Digest::chain_update(sha2::Sha256::default(), text)).iter().map(|byte: &u8| format!("{byte:02x}")).collect();
            assert_eq!((one.content.as_str(), &one.flags[..]), (hash.as_str(), &["\\Seen".to_owned(), "Mine".to_owned()][..]));
        }
        assert_eq!(read("").expect("an empty mailbox"), []);
        // Cut short, longer than its size, in a folder nobody listed, or ended after the mark: not read at all.
        let (first, all) = (&printed[0], printed.join("\x0c\n"));
        for wrong in [all[..all.len() - 1].to_owned(), format!("{first}x"), format!("{first}\n\x0c\n{}", printed[1]), format!("{first}\x0c\n"), first.replace("INBOX", "Other")] { assert!(read(&wrong).is_err(), "{wrong:?}"); }
    }

    #[test]
    fn what_joins_two_stores_hands_on_every_byte_as_it_comes() {
        use std::os::{fd::AsRawFd, unix::net::UnixStream};
        let ((mut store, near), (far, mut agent)) = (UnixStream::pair().expect("a pair"), UnixStream::pair().expect("a pair"));
        near.set_nonblocking(true).expect("an end that does not wait");
        far.set_nonblocking(true).expect("an end that does not wait");
        agent.set_read_timeout(Some(Duration::from_secs(5))).expect("a limit");
        let passing = std::thread::spawn(move || copy::passed(near.as_raw_fd(), far.as_raw_fd()));
        // Without a line end, and with something after one: nothing waits for more.
        for part in [&b"no line end"[..], b"a line\nand a rest"] {
            store.write_all(part).expect("written");
            let mut came = vec![0u8; part.len()];
            agent.read_exact(&mut came).expect("handed on at once");
            assert_eq!(came, part);
        }
        // More than the buffers between them hold.
        let much: Vec<u8> = (0..4_000_000u32).map(|at| (at % 251) as u8).collect();
        let sent = much.clone();
        let writing = std::thread::spawn(move || { store.write_all(&sent).expect("written"); });
        let mut came = vec![0u8; much.len()];
        agent.read_exact(&mut came).expect("all of it");
        assert!(came == much);
        writing.join().expect("written");
        passing.join().expect("ended").expect("ended well");
    }

    #[test]
    fn a_mailbox_that_is_copied_anew_is_put_aside_whole_and_only_once() {
        let root = Path::new("/tmp/fp-agent-test-aside");
        let _ = fs::remove_dir_all(root);
        let home = root.join("org-a/1");
        fs::create_dir_all(home.join("mail/cur")).expect("a mailbox");
        fs::create_dir_all(root.join("org-a/2")).expect("another");
        fs::write(home.join("mail/cur/old"), "old").expect("a message");
        assert_eq!((copy::home(root, "1"), copy::home(root, "3")), (Ok(Some(home.clone())), Ok(None)));
        copy::put_aside(&home).expect("put aside");
        assert!(!home.join("mail").exists() && home.join(copy::ASIDE).join("cur/old").exists());
        // The copy dies half done and is begun again: what was there first is still aside, and the half is gone.
        fs::create_dir_all(home.join("mail/cur")).expect("half a copy");
        fs::write(home.join("mail/cur/half"), "half").expect("a message");
        copy::put_aside(&home).expect("put aside again");
        assert!(!home.join("mail").exists() && home.join(copy::ASIDE).join("cur/old").exists());
        copy::removed(&home.join(copy::ASIDE)).and_then(|_| copy::removed(&home.join(copy::ASIDE))).expect("deleted, and nothing to delete");
        // Nothing stored yet: nothing to put aside. One mailbox at two places is not guessed at.
        copy::put_aside(&home).expect("nothing to put aside");
        assert!(!home.join(copy::ASIDE).exists());
        fs::create_dir_all(root.join("org-b/1")).expect("the same again");
        assert_eq!(copy::home(root, "1"), Err(()));
        fs::remove_dir_all(root).expect("removed");
    }

    /// A program whose commands wait for a file that was just written gets its staged files dated in the past, so
    /// that its checker reads them at once; the files of any other program keep the time they were written.
    /// The release is of the queue that was reviewed: whatever changed in it since, nothing is released.
    #[test]
    fn only_the_held_queue_that_was_reviewed_is_released() {
        let one = |message: &str, arrived: i64, recipients: &[&str]| wire::Waiting { message: message.into(), arrived, sender: "a@peer.test".into(), recipients: recipients.iter().map(|to| to.to_string()).collect() };
        let queue = [one("4B1", 7, &["b@peer.test", "c@peer.test"]), one("4C2", 8, &["b@peer.test"])];
        let review = wire::reviewed(&queue);
        assert!(wire::is_hash(&review));
        assert_eq!(releasing(&queue, &review), Ok(vec!["4B1".into(), "4C2".into()]));
        // The order in which the transport lists them is not a change.
        assert_eq!(releasing(&[one("4C2", 8, &["b@peer.test"]), one("4B1", 7, &["c@peer.test", "b@peer.test"])], &review), Ok(vec!["4C2".into(), "4B1".into()]));
        let changed: [Vec<wire::Waiting>; 6] = [
            vec![], vec![queue[0].clone()], [&queue[..], &[one("4D3", 9, &["b@peer.test"])]].concat(),
            // The same identifier for another message, one recipient less, and another sender.
            vec![queue[0].clone(), one("4C2", 9, &["b@peer.test"])], vec![one("4B1", 7, &["b@peer.test"]), queue[1].clone()],
            vec![queue[0].clone(), wire::Waiting { sender: "z@peer.test".into(), ..queue[1].clone() }]];
        for now in changed { assert_eq!(releasing(&now, &review), Err(Why::NotReviewed), "{now:?}") }
        assert_eq!(releasing(&queue, ""), Err(Why::NotReviewed));
        for id in ["ALL", "all", "", "-", "-r", "4B1\n4C2", "4B1 deferred"] { let queue = [one(id, 7, &["b@peer.test"])]; assert_eq!(releasing(&queue, &wire::reviewed(&queue)), Err(Why::Failed), "{id:?}") }
        // The command reads what it is given to its end, and is given nothing else.
        assert_eq!(fed(&["cat"], ("", ""), Some("4B1\n4C2\n".into())).map(|ran| ran.output), Some(b"4B1\n4C2\n".to_vec()));
        assert_eq!(ran(&["cat"], ("", "")).map(|ran| ran.output), Some(Vec::new()));
        assert!(!HOLD.is_empty() && !RELEASE.contains(&"ALL"));
    }

    #[test]
    fn the_staged_files_of_a_program_that_waits_for_new_files_are_dated_in_the_past() {
        let _one = one();
        const WAITS: Program = Program { name: "waits", start: &["sleep", "600"], checks: &[], reload: Some(&["true"]), ready: None, asks: None, given: None, told: &[], anew: None, cools: true, first: None };
        const READS_AT_ONCE: Program = Program { name: "atonce", start: &["sleep", "600"], checks: &[], reload: Some(&["true"]), ready: None, asks: None, given: None, told: &[], anew: None, cools: false, first: None };
        let seconds = |path: PathBuf| fs::metadata(path).and_then(|found| found.modified()).expect("a time").duration_since(std::time::UNIX_EPOCH).expect("a time").as_secs() as i64;
        for (program, cooled) in [(&WAITS, true), (&READS_AT_ONCE, false)] {
            let agent = volume_of(program);
            let (first, part) = files(&[("main.conf", "a = 1\n"), ("tables/one", "x\n")]);
            let began = clock_seconds();
            agent.stage(1, &hash('1'), &part, &first).expect("staged");
            let staged = clock_seconds();
            for file in ["main.conf", "tables/one"] {
                let stamp = seconds(agent.revisions().join(format!("1-{}", hash('1'))).join(program.name).join(file));
                // The pinned transport reads a file at once when it is more than a second older than the moment it began.
                // That moment is while the revision is staged: the file is dated from the time it was written at.
                if cooled { assert!((began - COOLED..=staged - COOLED).contains(&stamp) && COOLED > 2, "{file}: {stamp}, staged from {began} to {staged}") } else { assert!((began..=staged).contains(&stamp), "{file}: {stamp}, staged from {began} to {staged}") }
            }
            assert!(agent.intact(&agent.named(&format!("1-{}", hash('1'))).expect("the revision")), "a file's time is no part of what makes a revision whole");
            let _ = fs::remove_dir_all(&agent.root);
        }
    }

    /// A port that takes connections while nobody serves them (the filter: its main process binds the socket, and
    /// the workers that answer come later; the hosted failure of the integration branch at 67a0229) does not make
    /// the program ready. A program with something to be asked is ready when it answers.
    #[test]
    fn a_program_whose_port_is_bound_and_not_served_is_not_ready() {
        let _one = one();
        const PORT: u16 = 39_418;
        const ASKED: Program = Program { name: "asked", start: &["sleep", "600"], checks: &[], reload: Some(&["true"]), ready: Some(PORT), asks: Some(MILTER_OPTIONS), given: None, told: &[], anew: None, cools: false, first: None };
        let patient = patient();
        let mut agent = volume_of(&ASKED);
        let (first, part) = files(&[("main.conf", "a = 1\n")]);
        agent.stage(1, &hash('1'), &part, &first).expect("staged");
        // Bound, and served only after 900 ms: connections made before that wait unanswered, as with a main
        // process whose workers are not there yet.
        let listener = TcpListener::bind(("127.0.0.1", PORT)).expect("the port");
        let (served, done) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
        let (serves, until) = (served.clone(), done.clone());
        let serving = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(900));
            serves.store(true, Ordering::SeqCst);
            listener.set_nonblocking(true).expect("non-blocking");
            let mut asked = Vec::new();
            while !until.load(Ordering::SeqCst) {
                if let Ok((mut stream, _)) = listener.accept() {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                    let mut packet = [0u8; 17];
                    if stream.read_exact(&mut packet).is_ok() { asked.push(packet.to_vec()); let _ = stream.write_all(&[0, 0, 0, 13, b'O', 0, 0, 0, 6, 0, 0, 1, 0xff, 0, 0x0f, 0xf0, 0x80]); }
                } else { std::thread::sleep(Duration::from_millis(5)); }
            }
            (listener, asked)
        });
        agent.switch(1, &hash('1')).expect("the program starts and answers");
        assert!(served.load(Ordering::SeqCst), "answered for before anybody served the port, which was bound all along");
        done.store(true, Ordering::SeqCst);
        assert!(agent.listens && agent.state().running);
        let (listener, asked) = serving.join().expect("the port's thread");
        assert!(asked.iter().any(|packet| packet == MILTER_OPTIONS), "the program was not asked what the agent asks: {asked:?}");
        drop(patient);
        // Bound and never served: not ready, stopped after the settle time, and not answered for.
        stopped(&mut agent);
        agent.loaded = None;
        let answer = agent.answer(Request::Renew { revision: 1, hash: hash('1') }, None);
        assert!(monotonic_ms() >= agent.started + SETTLES_MS, "it was given up before its settle time was over: {answer:?}");
        assert_eq!((answer.refused, answer.state.running, agent.child), (Some(Why::NotLoaded), false, None), "a program whose port nobody served was answered for: {answer:?}");
        drop(listener);
        end(&mut agent);
    }

    /// Review of pull request 91. The answer that makes the filter ready is its whole answer: not the first byte of a
    /// length, not another command, not a length without its bytes, and not one that comes too slowly.
    #[test]
    fn only_the_whole_answer_of_a_program_makes_it_ready() {
        const ANSWER: &[u8] = &[0, 0, 0, 13, b'O', 0, 0, 0, 6, 0, 0, 1, 0xff, 0, 0x0f, 0xf0, 0x80];
        const SHORT: Duration = Duration::from_millis(400);
        const ASKED: Program = Program { name: "asked", start: &[], checks: &[], reload: None, ready: None, asks: Some(MILTER_OPTIONS), given: None, told: &[], anew: None, cools: false, first: None };
        // What is answered, in parts with this pause between them, whether the connection is held open afterwards, and
        // how long the agent waits: long for an answer that is one, so that only what was sent decides.
        let ask = |parts: Vec<Vec<u8>>, pause: u64, open: bool, within: Duration| {
            let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a port");
            let address = listener.local_addr().expect("its address");
            let serving = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().expect("the agent connects");
                let mut packet = [0u8; 17];
                stream.read_exact(&mut packet).expect("the agent asks");
                assert_eq!(packet, MILTER_OPTIONS);
                for part in parts { if stream.write_all(&part).is_err() { return } std::thread::sleep(Duration::from_millis(pause)); }
                if open { let _ = stream.read(&mut [0u8; 1]); }
            });
            let mut stream = TcpStream::connect(address).expect("connects");
            let ready = ASKED.answers(&mut stream, within);
            drop(stream);
            serving.join().expect("the port's thread");
            ready
        };
        assert!(ask(vec![ANSWER.to_vec()], 0, true, PATIENCE), "the pinned filter's answer");
        assert!(ask(ANSWER.chunks(5).map(<[u8]>::to_vec).collect(), 5, false, PATIENCE), "the same in parts");
        let mut longer = ANSWER.to_vec(); longer[3] = 17; longer.extend([0; 4]);
        assert!(ask(vec![longer], 0, true, PATIENCE), "with something after the steps");
        let changed = |at: usize, byte: u8| { let mut answer = ANSWER.to_vec(); answer[at] = byte; answer };
        for (answer, what) in [(vec![0], "one byte of a length"), (ANSWER[..4].to_vec(), "a length alone"), (ANSWER[..5].to_vec(), "a length and the command"), (ANSWER[..16].to_vec(), "all but one byte"),
            (changed(4, b'c'), "another command"), (changed(3, 1), "a command without options"), (changed(3, 0), "nothing"), (changed(0, 0xff), "a length beyond the bound"), (Vec::new(), "no byte")] {
            for open in [false, true] { assert!(!ask(vec![answer.clone()], 0, open, SHORT), "{what} counted as ready (held open: {open})") }
        }
        // Every part comes well within the time, the whole does not: the time is not for each part.
        assert!(!ask(ANSWER.chunks(1).map(<[u8]>::to_vec).collect(), 60, true, SHORT), "an answer that takes longer than its time counted as ready");
    }

    /// Review of pull request 51. A switch gives a lease from the moment the agent took its connection. One that
    /// waited until that lease was over moves nothing and starts nothing, whether a program runs or not and whether
    /// the link would move or not; and a program is not started when the lease ran out while the agent waited for
    /// what was left of the program before.
    #[test]
    fn a_switch_whose_lease_is_over_starts_nothing() {
        let _one = one();
        const LATE: Program = Program { name: "late", start: &["sleep", "600"], checks: &[], reload: Some(&["true"]), ready: None, asks: None, given: None, told: &[], anew: None, cools: false, first: None };
        let (first, part) = files(&[("main.cf", "a = 1\n")]);
        let (second, other) = files(&[("main.cf", "a = 2\n")]);
        let mut agent = watched(&LATE);
        agent.stage(1, &hash('1'), &part, &first).expect("staged");
        agent.stage(2, &hash('2'), &other, &second).expect("staged");
        agent.begin().expect("the agent starts");
        // No program and no link yet: a switch that is a lease old starts none.
        assert_eq!(agent.switch_at(1, &hash('1'), monotonic_ms() - LONG), Err(Why::NotInForce));
        assert_eq!((agent.child, agent.reads, numbers(&agent.state())), (None, 0, (None, None)));
        agent.switch_at(1, &hash('1'), monotonic_ms()).expect("the switch is the first lease");
        let main = agent.child.expect("a program");
        // The program runs: a switch that is a lease old does not move the link, and gives the program no lease.
        let until = agent.until;
        assert_eq!(agent.switch_at(2, &hash('2'), monotonic_ms() - LONG), Err(Why::NotInForce));
        assert_eq!((agent.child, agent.until, agent.reads, numbers(&agent.state())), (Some(main), until, 1, (Some(1), Some(1))));
        // The program is down (its lease was over): neither the revision in force, where no link would move, nor another one starts it.
        stopped(&mut agent);
        agent.loaded = None;
        for (revision, byte) in [(1, '1'), (2, '2')] {
            assert_eq!(agent.switch_at(revision, &hash(byte), monotonic_ms() - LONG), Err(Why::NotInForce));
            assert_eq!((agent.child, agent.reads, numbers(&agent.state())), (None, 1, (None, Some(1))));
        }
        // The lease runs out while the agent waits for what is left of the program before: half of it is left when the
        // switch begins, the wait is longer, and the clock passes it once the link has moved. The link goes back and
        // nothing was started.
        let began = monotonic_ms();
        let clear = began + LONG * 3 / 4;
        agent.clear = clear;
        let current = agent.root.join("current");
        let passing = std::thread::spawn(move || { sees("the link moves", || fs::read_link(&current).is_ok_and(|to| to.ends_with(format!("2-{}", hash('2'))))); assert!(monotonic_ms() < began + LONG / 2); passes(clear); });
        assert_eq!(agent.switch_at(2, &hash('2'), began - LONG / 2), Err(Why::NotLoaded));
        passing.join().expect("the lease ran out after the link had moved");
        assert!(monotonic_ms() >= clear, "the agent did not wait for the program before to be gone");
        assert_eq!((agent.child, agent.reads, agent.state().running, numbers(&agent.state())), (None, 1, false, (None, Some(1))));
        // A switch in time starts it.
        agent.switch_at(2, &hash('2'), monotonic_ms()).expect("the switch succeeds");
        assert_eq!((agent.child.is_some(), agent.reads, numbers(&agent.state())), (true, 2, (Some(2), Some(2))));
        end(&mut agent);
    }

    /// The checkers run for each revision that changes a file they read, and for no other: one that changes a table of
    /// the transport is staged without them. What they refused is never taken as accepted, and an agent that was
    /// started again knows of nothing accepted.
    #[test]
    fn checkers_run_again_only_for_what_they_read() {
        let _one = one();
        // Counts its runs, and refuses a main.cf that says so.
        static POSTFIX: Program = Program { name: "postfix", start: &["sleep", "600"], checks: &[Fixed { command: &["sh", "-c", "echo run >> /tmp/fp-agent-test-postfix/runs; ! grep -q refused \"$1/main.cf\"", "sh", STAGED], silent: true }],
            reload: Some(&["true"]), ready: None, asks: None, given: None, told: &[], anew: None, cools: false, first: None };
        static OTHER: Program = Program { name: "other", start: &["sleep", "600"], checks: &[Fixed { command: &["sh", "-c", "echo run >> /tmp/fp-agent-test-other/runs"], silent: true }],
            reload: Some(&["true"]), ready: None, asks: None, given: None, told: &[], anew: None, cools: false, first: None };
        let runs = |agent: &Agent| fs::read_to_string(agent.root.join("runs")).unwrap_or_default().lines().count();
        let staged = |agent: &Agent, revision: u64, content: &[(&str, &str)]| { let (next, part) = files(content); (agent.stage(revision, &hash('1'), &part, &next), runs(agent)) };
        let agent = volume_of(&POSTFIX);
        let main = ("main.cf", "a = 1\n");
        assert_eq!(staged(&agent, 1, &[main, ("sender_logins", "olivia\n")]), (Ok(()), 1), "the first revision is checked");
        assert_eq!(staged(&agent, 2, &[main, ("sender_logins", "")]), (Ok(()), 1), "a table is another one");
        assert_eq!(staged(&agent, 3, &[main]), (Ok(()), 1), "a table is gone");
        assert_eq!(staged(&agent, 4, &[main, ("another_file", "x\n")]), (Ok(()), 2), "a file that is not known to be unread");
        assert_eq!(staged(&agent, 5, &[("main.cf", "refused\n")]), (Err(Why::CheckRefused), 3));
        assert_eq!(staged(&agent, 6, &[("main.cf", "refused\n")]), (Err(Why::CheckRefused), 4), "refused once is not accepted later");
        assert!(!agent.directory((6, &hash('1'))).exists(), "a refused revision is not staged");
        assert_eq!(staged(&agent, 7, &[main]), (Ok(()), 5), "not the files that were accepted last");
        let again = Volume { program: &POSTFIX, root: agent.root.clone(), takes: Default::default(), noting: Default::default(), accepted: Default::default() };
        let (next, part) = files(&[main]);
        assert_eq!((again.stage(8, &hash('1'), &part, &next), runs(&agent)), (Ok(()), 6), "an agent that was started again");
        // No other program has a file that its checkers are known not to read.
        let agent = volume_of(&OTHER);
        assert_eq!(staged(&agent, 1, &[("sender_logins", "olivia\n")]), (Ok(()), 1));
        assert_eq!(staged(&agent, 2, &[("sender_logins", "")]), (Ok(()), 2));
        assert_eq!(staged(&agent, 3, &[("sender_logins", "")]), (Ok(()), 2), "the same part");
        assert!(PROGRAMS.iter().all(|program| program.name == "postfix" || program.unread().is_empty()));
    }

    /// Review of pull request 55. A revision that only adds to files read at each use is answered in the second after
    /// the link moved. With a clock of the day that does not get there (it was set back) the agent does not wait on:
    /// after 1.2 seconds it ends the processes that keep what they read and answers, or, for a program that has
    /// none, makes it read the revision. Either way the revision is in force and the program was not stopped.
    #[test]
    fn a_clock_that_was_set_back_does_not_hold_a_revision_that_only_adds() {
        let _one = one();
        // The clock stands still for as long as the switch runs, so that it returns at all is the proof.
        const KEPT: Program = Program { name: "kept", start: &["sleep", "600"], checks: &[], reload: Some(&["test", "-f", "/tmp/fp-agent-test-kept/current/kept/main.conf"]), ready: None, asks: None, given: None,
            told: &["main.conf"], anew: Some(&["cat", "/tmp/fp-agent-test-kept/listed"]), cools: false, first: None };
        const BARE: Program = Program { name: "bare", start: &["sleep", "600"], checks: &[], reload: Some(&["test", "-f", "/tmp/fp-agent-test-bare/current/bare/main.conf"]), ready: None, asks: None, given: None,
            told: &["main.conf"], anew: None, cools: false, first: None };
        let stage = |agent: &Agent, revision: u64, byte: char, accounts: &str| { let (next, part) = files(&[("main.conf", "a = 1\n"), ("accounts", accounts)]); agent.stage(revision, &hash(byte), &part, &next).expect("staged"); };
        for (program, reads) in [(&KEPT, 1), (&BARE, 2)] {
            let mut agent = volume_of(program);
            stage(&agent, 1, '1', "olivia\n");
            agent.switch(1, &hash('1')).expect("the program starts with the first revision");
            let main = agent.child.expect("a program");
            let mut keeper = Command::new("sleep").arg("600").spawn().expect("a process that keeps what it read");
            fs::write(agent.root.join("listed"), format!("name\tpid\nkept\t{}\n", keeper.id())).expect("the list");
            stage(&agent, 2, '2', "olivia\nnoah\n");
            let (clock, began) = (held(), Instant::now());
            agent.switch(2, &hash('2')).expect("in force although the clock stands still");
            let took = began.elapsed();
            drop(clock);
            assert!(took >= Duration::from_millis(CLOCK_WITHIN_MS), "{}: answered after {took:?}", program.name);
            assert_eq!((agent.child, agent.reads, numbers(&agent.state()), agent.state().running), (Some(main), reads, (Some(2), Some(2)), true), "{}", program.name);
            assert_eq!(gone(keeper.id()), program.anew.is_some(), "{}", program.name);
            let _ = keeper.kill();
            let _ = keeper.wait();
            end(&mut agent);
        }
    }

    /// A revision that changes only a number the program hands to each of its processes at its start is put in
    /// force by the link and by ending the process that holds the settings; the program is not made to read its
    /// configuration again. Any other change to the same file makes it read it, and ends nothing.
    #[test]
    fn a_setting_handed_to_each_process_at_its_start_is_in_force_without_the_program_reading_again() {
        let _one = one();
        const HANDS: Program = Program { name: "hands", start: &["sleep", "600"], checks: &[], reload: Some(&["mkdir", "/tmp/fp-agent-test-hands/read-again"]), ready: None, asks: None,
            given: Some(Given { settings: &["limit"], holder: &["cat", "/tmp/fp-agent-test-hands/listed"] }), told: &["main.conf"], anew: None, cools: false, first: None };
        let mut agent = volume_of(&HANDS);
        let (listed, read_again) = (agent.root.join("listed"), agent.root.join("read-again"));
        let holder = || Command::new("sleep").arg("600").spawn().expect("a process that holds the settings");
        let stage = |agent: &Agent, revision: u64, byte: char, configuration: &str, accounts: &str| { let (next, part) = files(&[("main.conf", configuration), ("accounts", accounts)]); agent.stage(revision, &hash(byte), &part, &next).expect("staged"); };
        let list = |process: &std::process::Child| fs::write(&listed, format!("name\tpid\tavailable_count\nconfig\t{}\t1\n", process.id())).expect("the list");
        stage(&agent, 1, '1', "name = a\nlimit = 10\nsection {\n  limit = 3\n}\n", "olivia\n");
        agent.switch(1, &hash('1')).expect("the program starts with the first revision");
        // Only the number: the holder is ended, the program is not made to read anything, and the agent does not wait for the clock.
        let mut first = holder();
        list(&first);
        stage(&agent, 2, '2', "name = a\nlimit = 9\nsection {\n  limit = 3\n}\n", "olivia\n");
        let before = waits();
        agent.switch(2, &hash('2')).expect("in force by the link");
        assert!(gone(first.id()), "the process that held the old number was still there when the agent answered");
        assert!(!read_again.exists(), "the program was made to read its configuration");
        assert_eq!(waits(), before, "the agent waited for the clock");
        assert_eq!((agent.reads, numbers(&agent.state()), agent.state().running), (2, (Some(2), Some(2)), true));
        let _ = first.wait();
        // The number, and a file read at each use: that file as ever (here it only adds, so the clock is waited for), and the holder is ended.
        let mut second = holder();
        list(&second);
        stage(&agent, 3, '3', "name = a\nlimit = 8\nsection {\n  limit = 3\n}\n", "olivia\nnoah\n");
        agent.switch(3, &hash('3')).expect("in force by the link");
        assert!(gone(second.id()) && !read_again.exists());
        assert_eq!((agent.reads, numbers(&agent.state())), (3, (Some(3), Some(3))));
        let _ = second.wait();
        // Anything else: the program reads its configuration again, and the holder is left alone. A number inside a
        // section, a value that is not a number, another setting, a line more.
        let mut third = holder();
        list(&third);
        let mut revision = 3;
        for configuration in ["name = a\nlimit = 8\nsection {\n  limit = 4\n}\n", "name = a\nlimit = 8 \\\nsection {\n  limit = 4\n}\n", "name = b\nlimit = 7\nsection {\n  limit = 4\n}\n", "name = b\nlimit = 7\nlimit = 6\nsection {\n  limit = 4\n}\n"] {
            revision += 1;
            let byte = char::from_digit(revision as u32, 10).expect("a digit");
            stage(&agent, revision, byte, configuration, "olivia\nnoah\n");
            agent.switch(revision, &hash(byte)).expect("the program reads the staged files");
            assert!(read_again.exists() && !gone(third.id()), "revision {revision} was not read by the program itself");
            fs::remove_dir(&read_again).expect("the mark");
            assert_eq!((agent.reads, numbers(&agent.state())), (revision, (Some(revision), Some(revision))));
        }
        // The holder can not be listed: the program reads its configuration again.
        fs::write(&listed, "nothing of the kind\n").expect("the list");
        stage(&agent, 8, '8', "name = b\nlimit = 5\nlimit = 6\nsection {\n  limit = 4\n}\n", "olivia\nnoah\n");
        agent.switch(8, &hash('8')).expect("the program reads the staged files");
        assert!(read_again.exists() && !gone(third.id()));
        let _ = third.kill();
        let _ = third.wait();
        end(&mut agent);
    }

    /// A revision that takes a line away is not waited for by the clock: the processes the program lists are ended,
    /// and the answer comes when they are gone. One that only adds ends nothing. A list that can not be read: the
    /// program is made to read its configuration again, as before.
    #[test]
    fn a_change_that_takes_something_away_ends_the_processes_that_keep_what_they_read() {
        let _one = one();
        const KEEPS: Program = Program { name: "keeps", start: &["sleep", "600"], checks: &[], reload: Some(&["test", "-f", "/tmp/fp-agent-test-keeps/current/keeps/main.conf"]), ready: None, asks: None,
            given: None, told: &["main.conf"], anew: Some(&["cat", "/tmp/fp-agent-test-keeps/listed"]), cools: false, first: None };
        let mut agent = volume_of(&KEEPS);
        let listed = agent.root.join("listed");
        let keeper = || Command::new("sleep").arg("600").spawn().expect("a process that keeps what it read");
        let stage = |agent: &Agent, revision: u64, byte: char, accounts: &str| { let (next, part) = files(&[("main.conf", "a = 1\n"), ("accounts", accounts)]); agent.stage(revision, &hash(byte), &part, &next).expect("staged"); };
        stage(&agent, 1, '1', "olivia\nnoah\n");
        agent.switch(1, &hash('1')).expect("the program starts with the first revision");
        // A line is taken away.
        let mut first = keeper();
        fs::write(&listed, format!("name\tpid\tavailable_count\nkeeps\t{}\t1\n", first.id())).expect("the list");
        stage(&agent, 2, '2', "olivia\n");
        let before = waits();
        agent.switch(2, &hash('2')).expect("in force by the link");
        assert!(gone(first.id()), "the process that kept the line was still there when the agent answered");
        assert_eq!(waits(), before, "the agent waited for the clock");
        assert_eq!((agent.reads, numbers(&agent.state()), agent.state().running), (1, (Some(2), Some(2)), true));
        let _ = first.wait();
        // Lines are only added: nothing is ended.
        let mut second = keeper();
        fs::write(&listed, format!("name\tpid\tavailable_count\nkeeps\t{}\t1\n", second.id())).expect("the list");
        stage(&agent, 3, '3', "liam\nolivia\n");
        agent.switch(3, &hash('3')).expect("in force by the link");
        assert!(!gone(second.id()), "a revision that only adds ended a process");
        assert_eq!(waits(), before + 1, "the agent did not wait for the clock");
        assert_eq!((agent.reads, numbers(&agent.state())), (1, (Some(3), Some(3))));
        // The list is not one: the program reads its configuration again, and nothing is ended.
        fs::write(&listed, format!("name\tpid\nkeeps\t{} or so\n", second.id())).expect("the list");
        stage(&agent, 4, '4', "liam\n");
        agent.switch(4, &hash('4')).expect("the program reads the staged files");
        assert!(!gone(second.id()));
        assert_eq!((agent.reads, numbers(&agent.state())), (2, (Some(4), Some(4))));
        // No process is listed: there is none to end, and whatever the program starts reads what is in force.
        fs::write(&listed, "name\tpid\n").expect("the list");
        stage(&agent, 5, '5', "noah\n");
        agent.switch(5, &hash('5')).expect("in force by the link");
        assert_eq!((agent.reads, numbers(&agent.state())), (2, (Some(5), Some(5))));
        let _ = second.kill();
        let _ = second.wait();
        assert_eq!(processes_in(b"name\tpid\tavailable_count\nauth\t16\t999\nauth\t17\t1\n"), Some(vec![16, 17]));
        for refused in ["", "name\tuser\nauth\t16\n", "name\tpid\nauth\t1\n", "name\tpid\nauth\t-4\n", "name\tpid\nauth\n", "name\tpid\nauth\t16\tmore\n",
            "name\tpid\nauth\t2147483648\n", "name\tpid\nauth\t4294967295\n", "name\tpid\nauth\t4294967296\n"] { assert_eq!(processes_in(refused.as_bytes()), None, "{refused:?}"); }
        assert_eq!(processes_in(b"name\tpid\nauth\t2147483647\n"), Some(vec![2_147_483_647]));
        end(&mut agent);
    }

    /// E-29. A program runs only under a lease, which only a renewal or a switch that names the revision in force
    /// gives, for `wire::LEASE_MS` from the moment the agent took the connection. When it is over the program and
    /// everything it started are ended, by the watcher alone if the agent does nothing, and at once when the agent is gone.
    #[test]
    fn a_program_runs_only_under_a_lease_and_is_ended_when_the_lease_is_over() {
        let _one = one();
        // A program that does not stop when it is told to, with a worker in a session of its own, as Postfix's master
        // is: a signal to the program's group does not reach the worker, only the end of everything it started does.
        const LEASED: Program = Program { name: "leased", start: &["sh", "-c", "trap '' TERM; setsid sleep 600 & wait"], checks: &[], reload: Some(&["true"]), ready: None, asks: None, given: None, told: &[], anew: None, cools: false, first: None };
        let worker_of = |main: u32| { sees("the stand-in's worker", || !children(main).is_empty()); children(main).into_iter().next().expect("the worker") };
        // The 5 seconds of E-16 and E-29, from the last renewal: the lease and the time to stop are below it.
        assert!(wire::LEASE_MS + wire::STOPS_WITHIN_MS + GONE_WITHIN_MS < 5_000);
        let (first, part) = files(&[("main.cf", "a = 1\n")]);
        let (second, other) = files(&[("main.cf", "a = 2\n")]);
        let mut agent = watched(&LEASED);
        agent.stage(1, &hash('1'), &part, &first).expect("staged");
        agent.stage(2, &hash('2'), &other, &second).expect("staged");
        agent.begin().expect("the agent starts");
        assert_eq!(agent.renew(1, &hash('1'), monotonic_ms()), Err(Why::NotInForce), "a renewal put a revision in force");
        assert!(!agent.state().running);
        agent.switch_at(1, &hash('1'), monotonic_ms()).expect("the switch is the first lease");
        let main = agent.child.expect("a program");
        let worker = worker_of(main);
        assert!(agent.state().leased);
        // What renews nothing: a revision that is staged and not in force, and a renewal older than a lease.
        assert_eq!(agent.renew(2, &hash('2'), monotonic_ms()), Err(Why::NotInForce));
        assert_eq!(agent.renew(1, &hash('1'), monotonic_ms() - LONG), Err(Why::NotInForce));
        // Renewed in time, for longer than two leases: the same process runs on, and nothing was stopped.
        for _ in 0..8 {
            agent.renew(1, &hash('1'), monotonic_ms()).expect("renewed");
            passes(monotonic_ms() + LONG / 3);
            // The watcher has looked at the clock several times by then.
            std::thread::sleep(Duration::from_millis(20 * LOOKS_AGAIN_MS));
            agent.collect().expect("the program runs on");
        }
        assert_eq!((agent.child, agent.lapses, agent.reads), (Some(main), 0, 1), "a program whose lease was renewed in time was stopped");
        // No renewal any more: stopped when the lease is over, not before, and its worker with it.
        assert!(runs(main) && runs(worker) && monotonic_ms() < agent.until, "the program was stopped before its lease was over");
        passes(agent.until);
        sees("the program is stopped for its lease", || { agent.collect().expect("a program stopped for its lease is no failure of the workload"); agent.child.is_none() });
        sees("the program's worker is ended with it", || !runs(worker));
        let state = agent.state();
        assert_eq!((state.running, state.leased, state.lapses, numbers(&state)), (false, false, 1, (None, Some(1))));
        // A report changes nothing, and neither does a renewal of another revision: only one of the revision in force starts it again.
        assert!(!agent.answer(Request::Report {}, None).state.running);
        assert_eq!(agent.answer(Request::Renew { revision: 2, hash: hash('2') }, None).refused, Some(Why::NotInForce));
        assert!(!agent.state().running, "a renewal of a revision that is not in force started the program");
        let answer = agent.answer(Request::Renew { revision: 1, hash: hash('1') }, None);
        assert_eq!((answer.refused, answer.state.running, answer.state.leased, answer.state.reads, numbers(&answer.state)), (None, true, true, 2, (Some(1), Some(1))));
        // An agent that hangs (it does nothing here): the watcher ends the program without it.
        let main = agent.child.expect("a program");
        let worker = worker_of(main);
        assert!(runs(main) && monotonic_ms() < agent.until);
        passes(agent.until);
        sees("the program is ended with the agent doing nothing", || !runs(main) && !runs(worker));
        agent.collect().expect("stopped for its lease");
        assert_eq!((agent.child, agent.lapses), (None, 2));
        // An agent that is gone (its end of the pipe closes): the program is ended at once, lease or not.
        agent.renew(1, &hash('1'), monotonic_ms()).expect("renewed");
        let main = agent.child.expect("a program");
        let worker = worker_of(main);
        agent.watch = None;
        sees("the program is ended with its agent", || !runs(main) && !runs(worker));
        assert!(monotonic_ms() < agent.until, "the program outlived its agent until the lease was over");
        let _ = agent.reap();
        end(&mut agent);
    }

    /// A switch that reaches a program a moment after it was started (an agent that came back, started its program for
    /// a renewal, and is asked to switch at once) is not refused because the program does not take its reload command
    /// yet: seen on the hosted runner with Postfix, where Mail's one attempt then left the revision pending.
    #[test]
    fn a_program_that_was_just_started_is_given_time_before_its_reload_counts_as_a_refusal() {
        let _one = one();
        // The reload command fails when it is first asked and for a while after, as Postfix's does until its master is up.
        const LATE: Program = Program { name: "late", start: &["sh", "-c", "while [ ! -e /tmp/fp-agent-test-late/asked ]; do sleep 0.01; done; sleep 0.3; touch /tmp/fp-agent-test-late/up; exec sleep 600"], checks: &[],
            reload: Some(&["sh", "-c", "test -e /tmp/fp-agent-test-late/up || { touch /tmp/fp-agent-test-late/asked; exit 1; }"]), ready: None, asks: None, given: None, told: &[], anew: None, cools: false, first: None };
        let (first, part) = files(&[("main.cf", "a = 1\n")]);
        let (second, other) = files(&[("main.cf", "a = 2\n")]);
        let patient = patient();
        let mut agent = volume_of(&LATE);
        agent.stage(1, &hash('1'), &part, &first).expect("staged");
        agent.stage(2, &hash('2'), &other, &second).expect("staged");
        agent.switch(1, &hash('1')).expect("the program starts");
        assert!(!Path::new("/tmp/fp-agent-test-late/up").exists(), "the stand-in was ready before the switch was asked");
        agent.switch(2, &hash('2')).expect("the switch waits for a program that was just started");
        assert_eq!(numbers(&agent.state()), (Some(2), Some(2)));
        drop(patient);
        // A reload that fails once the program has had its time is a refusal, as before.
        fs::remove_file("/tmp/fp-agent-test-late/up").expect("the stand-in's sign");
        let (third, more) = files(&[("main.cf", "a = 3\n")]);
        agent.stage(3, &hash('3'), &more, &third).expect("staged");
        passes(agent.started + SETTLES_MS);
        assert_eq!(agent.switch(3, &hash('3')), Err(Why::NotRestored), "the reload fails for the revision before as well, so what runs is not known");
        end(&mut agent);
    }

    /// E-29. A switch that takes longer than what is left of the lease (the last program of a rollout: the revision
    /// before is not renewed while the others switch) ends with the watcher ending the program. That is not the
    /// program ending by itself, which would end the workload: the program is started again with the new revision.
    #[test]
    fn a_lease_that_is_over_during_a_switch_restarts_the_program_and_does_not_end_the_workload() {
        let _one = one();
        const SLOW: Program = Program { name: "slow", start: &["sleep", "600"], checks: &[], reload: Some(&["sh", "-c", "touch /tmp/fp-agent-test-slow/reading; while [ ! -e /tmp/fp-agent-test-slow/over ]; do sleep 0.01; done"]), ready: None, asks: None, given: None, told: &[], anew: None, cools: false, first: None };
        let (first, part) = files(&[("main.cf", "a = 1\n")]);
        let (second, other) = files(&[("main.cf", "a = 2\n")]);
        let mut agent = watched(&SLOW);
        agent.stage(1, &hash('1'), &part, &first).expect("staged");
        agent.stage(2, &hash('2'), &other, &second).expect("staged");
        agent.begin().expect("the agent starts");
        // Half of the lease is left, so the one the next switch gives is over later than this one.
        agent.switch_at(1, &hash('1'), monotonic_ms() - LONG / 2).expect("the switch is the first lease");
        let main = agent.child.expect("a program");
        // The switch begins under the lease, and the lease is over before the revision is read.
        let passing = over_while_reading(&agent, main);
        agent.switch_at(2, &hash('2'), monotonic_ms()).expect("the switch succeeds");
        passing.join().expect("the lease was over while the program was reading");
        let state = agent.state();
        assert_eq!((state.running, state.leased, state.lapses, numbers(&state)), (true, true, 1, (Some(2), Some(2))));
        // Started, asked to read the revision while it ran, and started again: the switch did begin under the lease.
        assert_eq!(agent.reads, 3, "the lease was over before the switch began: this is not what the test is about");
        assert_ne!(agent.child, Some(main), "the program the watcher was ending was reported as running");
        let again = agent.child.expect("a program");
        // The watcher finishes with the program it was ending, and leaves the new one alone.
        std::thread::sleep(Duration::from_millis(wire::STOPS_WITHIN_MS + 700));
        agent.collect().expect("the workload goes on");
        assert_eq!((agent.child, agent.lapses), (Some(again), 1));
        end(&mut agent);
    }

    /// E-29. The same, with a program like Postfix: its master is in a session of its own, is still there for a moment
    /// after it was told to stop (here: until the watcher ends it), and a start beside a master that still runs fails ("the Postfix mail system is already running").
    /// The watcher's request to stop ends the process the agent started first, and the master, which then has no parent
    /// the agent could find it by, a moment later. Seen on the hosted runner: the agent started the program again while
    /// that master still ran, the start failed, and the workload ended.
    #[test]
    fn a_program_started_again_after_its_lease_was_over_waits_for_the_one_before_to_be_gone() {
        let _one = one();
        static MASTER: Program = Program { name: "postfix", start: &["sh", "-c", concat!(
            "cd /tmp/fp-agent-test-postfix; p=$(cat pid 2>/dev/null); ",
            "if [ -n \"$p\" ] && [ -e /proc/$p/stat ] && ! grep -q ') Z ' /proc/$p/stat; then exit 1; fi; ",
            "cp -f \"$(command -v sh)\" master; setsid ./master -c 'echo $$ >pid; trap \"\" TERM; while :; do sleep 0.05; done' & wait")],
            checks: &[], reload: Some(&["sh", "-c", "touch /tmp/fp-agent-test-postfix/reading; while [ ! -e /tmp/fp-agent-test-postfix/over ]; do sleep 0.01; done"]), ready: None, asks: None, given: None, told: &[], anew: None, cools: false, first: None };
        let (first, part) = files(&[("main.cf", "a = 1\n")]);
        let (second, other) = files(&[("main.cf", "a = 2\n")]);
        let mut agent = watched(&MASTER);
        agent.stage(1, &hash('1'), &part, &first).expect("staged");
        agent.stage(2, &hash('2'), &other, &second).expect("staged");
        agent.begin().expect("the agent starts");
        // Half of the lease is left, so the one the next switch gives is over later than this one.
        agent.switch_at(1, &hash('1'), monotonic_ms() - LONG / 2).expect("the switch is the first lease");
        let main = agent.child.expect("a program");
        sees("the stand-in's master", || !at_work(&["master"]).is_empty());
        // The lease is over while the revision is read, and the agent is back as soon as the process it started has
        // ended, while the master is still stopping.
        let passing = over_while_reading(&agent, main);
        agent.switch_at(2, &hash('2'), monotonic_ms()).expect("the switch succeeds");
        passing.join().expect("the lease was over while the program was reading");
        let state = agent.state();
        assert_eq!((state.running, state.leased, state.lapses, numbers(&state)), (true, true, 1, (Some(2), Some(2))), "the program did not start again beside the one that was stopping");
        assert_eq!(agent.reads, 3, "the lease was over before the switch began: this is not what the test is about");
        assert_ne!(agent.child, Some(main));
        let again = agent.child.expect("a program");
        std::thread::sleep(Duration::from_millis(wire::STOPS_WITHIN_MS + 700));
        agent.collect().expect("the workload goes on");
        assert_eq!((agent.child, agent.lapses), (Some(again), 1));
        stopped(&mut agent);
        for master in at_work(&["master"]) { unsafe { libc::kill(master as libc::pid_t, libc::SIGKILL); } }
        sees("the master is gone", || at_work(&["master"]).is_empty());
        end(&mut agent);
    }

    /// Review of 3f043d8. A master whose script is gone is one that the watcher does not find, and nobody else ends it:
    /// not the test either. The agent does, with nobody renewing and before it starts another; and when it can not,
    /// it starts nothing and the workload ends.
    #[test]
    fn a_master_that_is_left_without_its_script_is_ended_or_ends_the_workload() {
        let _one = one();
        static MASTER: Program = Program { name: "postfix", start: &["sh", "-c", concat!(
            "cd /tmp/fp-agent-test-postfix; cp -f \"$(command -v sh)\" master; cp -f \"$(command -v sh)\" smtpd; ",
            "setsid ./master -c 'trap \"\" TERM; ./smtpd -c \"trap : TERM; while :; do sleep 0.05; done\" & while :; do sleep 0.05; done' & wait")],
            checks: &[], reload: Some(&["true"]), ready: None, asks: None, given: None, told: &[], anew: None, cools: false, first: None };
        let there = || !at_work(&["master"]).is_empty() && !at_work(&["smtpd"]).is_empty();
        let gone = || at_work(&["master", "smtpd"]).is_empty();
        let (first, part) = files(&[("main.cf", "a = 1\n")]);
        let mut agent = watched(&MASTER);
        agent.stage(1, &hash('1'), &part, &first).expect("staged");
        agent.begin().expect("the agent starts");
        agent.switch(1, &hash('1')).expect("the program starts");
        // The script ends by itself just before the lease is over: the watcher looks for its family and finds nobody.
        let left = |agent: &mut Agent| {
            sees("the transport", there);
            let script = agent.child.expect("a program");
            unsafe { libc::kill(script as libc::pid_t, libc::SIGKILL); }
            sees("the script is over", || !runs(script));
            assert!(there(), "the transport ended with its script, so this case shows nothing");
            let until = agent.until;
            passes(until + wire::STOPS_WITHIN_MS + 200);
        };
        left(&mut agent);
        // Nobody renews. The first look finds that the script is over; once the watcher has had its time the rest is ended.
        sees("what was left is ended", || { agent.collect().expect("the workload goes on"); gone() });
        assert_eq!((agent.child, agent.lapses, agent.state().running, agent.alone), (None, 1, false, false));
        // The same, and the next thing the agent does is to start the transport again.
        agent.renew(1, &hash('1'), monotonic_ms()).expect("it starts again");
        left(&mut agent);
        let before = at_work(&["master", "smtpd"]);
        agent.reap();
        (agent.clear, agent.until) = (0, monotonic_ms() + LONG);
        assert!(agent.start() && !agent.alone, "the transport was not started again");
        assert!(before.iter().all(|pid| !runs(*pid)), "the transport was started beside one that still ran");
        sees("the new transport", there);
        stopped(&mut agent);
        for pid in at_work(&["master", "smtpd"]) { unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL); } }
        end(&mut agent);
    }

    /// Finding A of the review of PR 46. A program that does not take a revision is reported as running the one before
    /// only when the return to it was seen to succeed.
    #[test]
    fn a_failed_switch_reports_the_revision_before_only_when_the_return_to_it_succeeded() {
        let _one = one();
        // The program does not read the new revision and reads the one before again: nothing changed, and the agent says so.
        let mut agent = volume_of(&FRAGILE);
        let (good, part) = files(&[("main.cf", "a = 1\n"), ("loadable", "")]);
        let (bad, broken) = files(&[("main.cf", "a = 2\n")]);
        agent.stage(1, &hash('1'), &part, &good).expect("staged");
        agent.switch(1, &hash('1')).expect("the program starts");
        agent.stage(2, &hash('2'), &broken, &bad).expect("staged");
        assert_eq!(agent.switch(2, &hash('2')), Err(Why::NotLoaded));
        let state = agent.state();
        assert_eq!((numbers(&state), state.running, state.intact), ((Some(1), Some(1)), true, true));
        end(&mut agent);

        // A failed reload on the way back: the link names the revision before, but the program did not read it. Nothing is reported as loaded.
        let mut agent = volume_of(&STILL);
        agent.stage(1, &hash('1'), &part, &good).expect("staged");
        agent.switch(1, &hash('1')).expect("the program starts");
        agent.stage(2, &hash('2'), &broken, &bad).expect("staged");
        assert_eq!(agent.switch(2, &hash('2')), Err(Why::NotRestored));
        let state = agent.state();
        assert_eq!((numbers(&state), state.running), ((None, Some(1)), true), "a revision is reported as loaded although the program did not read it again");
        end(&mut agent);

        // A failed restore: the link could not be put back and still names the revision the program did not take.
        let mut agent = volume_of(&JAMMED);
        agent.stage(1, &hash('1'), &part, &good).expect("staged");
        agent.switch(1, &hash('1')).expect("the program starts");
        agent.stage(2, &hash('2'), &broken, &bad).expect("staged");
        assert_eq!(agent.switch(2, &hash('2')), Err(Why::NotRestored));
        let state = agent.state();
        assert_eq!((numbers(&state), state.running), ((None, Some(2)), true), "the revision before is reported as in force although the link was not put back");
        end(&mut agent);
    }

    /// Finding B of the review of PR 46. What the store's commands print is read strictly, and a command that failed
    /// or could not run is never an answer.
    #[test]
    fn the_stores_answers_about_a_user_are_read_strictly_or_not_at_all() {
        let _one = one();
        let user = "olivia@example.test";
        assert_eq!(sessions_in(b"username\t#\tservice\t(pids)\t(ips)\n", user), Some(0));
        assert_eq!(sessions_in(b"username\t#\tservice\t(pids)\t(ips)\nolivia@example.test\t2\timap\t(41 42)\t(192.0.2.40)\nolivia@example.test\t1\tlmtp\t(43)\t()\n", user), Some(3));
        for malformed in [&b""[..], b"\n", b"Fatal: Failed to read configuration\n", b"username\tservice\t#\n", b"olivia@example.test\t2\timap\t(41 42)\t(192.0.2.40)\n",
            b"username\t#\tservice\t(pids)\t(ips)\nolivia@example.test\ttwo\timap\t(41)\t()\n", b"username\t#\tservice\t(pids)\t(ips)\nolivia@example.test\t2\n",
            b"username\t#\tservice\t(pids)\t(ips)\nolivia@example.test\t-1\timap\t(41)\t()\n", b"username\t#\tservice\t(pids)\t(ips)\nsam@second.test\t1\timap\t(41)\t()\n",
            b"username\t#\tservice\t(pids)\t(ips)\nolivia@example.test\t1\timap\t(41)\t()\ndoveadm: Error: anvil lookup failed\n",
            b"username\t#\tservice\t(pids)\t(ips)\nolivia@example.test\t99999999999\timap\t(41)\t()\n", b"username\t#\tservice\t(pids)\t(ips)\n\xff\xfe\t1\n"] {
            assert_eq!(sessions_in(malformed, user), None, "{:?}", String::from_utf8_lossy(malformed));
        }
        assert_eq!((sign_in_of(Some(0)), sign_in_of(Some(67))), (Some(true), Some(false)));
        for unavailable in [Some(75), Some(1), Some(2), Some(64), Some(127), None] { assert_eq!(sign_in_of(unavailable), None, "{unavailable:?}"); }

        // The agent of a store whose commands can not be run (there is no doveadm here): no count and no verdict, for
        // either verb, although the program runs the revision in force.
        static DOVECOT: Program = Program { name: "dovecot", start: &["sleep", "600"], checks: &[], reload: None, ready: None, asks: None, given: None, told: &[], anew: None, cools: false, first: None };
        let mut agent = volume_of(&DOVECOT);
        let (good, part) = files(&[("dovecot.conf", "protocols = imap\n")]);
        agent.stage(1, &hash('1'), &part, &good).expect("staged");
        agent.switch(1, &hash('1')).expect("the program starts");
        for request in [Request::Sessions { user: user.to_owned() }, Request::EndSessions { user: user.to_owned() }] {
            let answer = agent.answer(request, None);
            assert_eq!((answer.refused, answer.sessions, answer.sign_in), (Some(Why::Failed), None, None));
        }
        // And a store that does not run the revision in force with its files intact is not asked at all.
        fs::write(agent.root.join("current/dovecot/dovecot.conf"), "protocols = imap pop3\n").expect("a change behind the agent's back");
        assert_eq!(agent.answer(Request::Sessions { user: user.to_owned() }, None).refused, Some(Why::Failed));
        end(&mut agent);
    }

    /// Finding D of the review of PR 46. A connection ends at its fixed moment however its peer dribbles, and the
    /// places for connections are counted.
    #[test]
    fn a_connection_ends_at_its_moment_and_the_places_are_counted() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a listener");
        let mut peer = TcpStream::connect(listener.local_addr().expect("an address")).expect("a peer");
        let (socket, _) = listener.accept().expect("a connection");
        // One byte every 50 ms: each read succeeds well within any limit on a read alone.
        let dribbling = std::thread::spawn(move || while peer.write_all(b"x").is_ok() { std::thread::sleep(Duration::from_millis(50)); });
        let mut timed = Timed { socket, until: Instant::now() + Duration::from_millis(400) };
        let mut wanted = vec![0; 1 << 20];
        let error = timed.read_exact(&mut wanted).expect_err("the peer never sends as much");
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert!(!dribbling.is_finished(), "the peer ended the connection, not its moment");
        assert_eq!(timed.write(b"late").expect_err("nothing is written after the moment").kind(), std::io::ErrorKind::TimedOut);
        drop(timed);
        dribbling.join().expect("the peer ends when the connection is closed");

        let held = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut places: Vec<Place> = (0..CONNECTIONS_MOST).map(|_| Place::take(&held, CONNECTIONS_MOST).expect("a place")).collect();
        assert!(Place::take(&held, CONNECTIONS_MOST).is_none(), "one connection more than the most was given a place");
        places.pop();
        assert!(Place::take(&held, CONNECTIONS_MOST).is_some(), "a place that was given back was not given again");
        assert_eq!(held.load(Ordering::SeqCst), CONNECTIONS_MOST - 1, "the place taken in the line above was not given back when it was dropped");
    }

    /// The filter is told to read its configuration by a signal. That the signal was delivered is not taken as done:
    /// the agent waits to see a worker the main process did not have before.
    #[test]
    fn a_signalled_program_has_reloaded_only_when_it_shows_new_workers() {
        let _one = one();
        const WORKERS: Program = Program { name: "workers", start: &["sh", "-c", "trap 'sleep 600 &' HUP; sleep 600 & wait; wait; wait; wait"], checks: &[], reload: None, ready: None, asks: None, given: None, told: &[], anew: None, cools: false, first: None };
        const DEAF: Program = Program { name: "deaf", start: &["sh", "-c", "trap '' HUP; sleep 600 & wait"], checks: &[], reload: None, ready: None, asks: None, given: None, told: &[], anew: None, cools: false, first: None };
        let (files, part) = files(&[("main.cf", "a = 1\n")]);
        for (program, expected) in [(&WORKERS, true), (&DEAF, false)] {
            let mut agent = volume_of(program);
            agent.stage(1, &hash('1'), &part, &files).expect("staged");
            agent.switch(1, &hash('1')).expect("the program starts");
            let main = agent.child.expect("a program");
            // The stand-in has its first worker once it listens for the signal.
            sees("the stand-in's worker", || !children(main).is_empty());
            assert_eq!(agent.reloaded(main, Duration::from_secs(if expected { 600 } else { 2 })), expected, "{}", program.name);
            end(&mut agent);
        }
    }

    /// New workers and a bound port are not enough where the program has something to be asked: a reload is
    /// confirmed only when the port answers.
    #[test]
    fn a_signalled_program_whose_port_does_not_answer_has_not_reloaded() {
        let _one = one();
        const PORT: u16 = 39_419;
        const SILENT: Program = Program { name: "silent", start: &["sh", "-c", "trap 'sleep 600 &' HUP; sleep 600 & wait; wait; wait; wait"], checks: &[], reload: None, ready: Some(PORT), asks: Some(MILTER_OPTIONS), given: None, told: &[], anew: None, cools: false, first: None };
        let _patient = patient();
        let mut agent = volume_of(&SILENT);
        let (files, part) = files(&[("main.cf", "a = 1\n")]);
        agent.stage(1, &hash('1'), &part, &files).expect("staged");
        let listener = TcpListener::bind(("127.0.0.1", PORT)).expect("the port");
        let serving = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let (served, stop) = (serving.clone(), Arc::new(std::sync::atomic::AtomicBool::new(false)));
        let stopped = stop.clone();
        let thread = std::thread::spawn(move || {
            listener.set_nonblocking(true).expect("non-blocking");
            // The connections of the time without service get one byte and are kept open: refused would be another case.
            let mut held = Vec::new();
            while !stopped.load(std::sync::atomic::Ordering::SeqCst) {
                let Ok((mut stream, _)) = listener.accept() else { std::thread::sleep(Duration::from_millis(5)); continue };
                let whole = served.load(std::sync::atomic::Ordering::SeqCst);
                let _ = stream.write_all(if whole { &[0, 0, 0, 13, b'O', 0, 0, 0, 6, 0, 0, 1, 0xff, 0, 0x0f, 0xf0, 0x80] } else { &[0] });
                held.push(stream);
            }
        });
        agent.switch(1, &hash('1')).expect("the program starts and answers");
        let main = agent.child.expect("a program");
        sees("the stand-in's worker", || !children(main).is_empty());
        assert!(agent.reloaded(main, Duration::from_secs(600)), "new workers and an answer are a reload");
        serving.store(false, std::sync::atomic::Ordering::SeqCst);
        assert!(!agent.reloaded(main, Duration::from_secs(3)), "a port that is bound and does not answer was taken for a reload");
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        thread.join().expect("the port's thread");
        end(&mut agent);
    }

    /// E-29, seen on the hosted runner with the filter (measured on the pinned Rspamd: its new workers are there 70 to
    /// 910 ms after the signal; signalled in the moment the watcher ends it, it logs broken pipes to its workers and
    /// ends). The lease is over while the signalled program has not shown new workers yet. The agent does not wait
    /// for workers of a main process that has ended, and does not report the revision as refused: the program is
    /// started again with it, as it is when a lease is over during any other switch.
    #[test]
    fn a_signalled_program_whose_lease_is_over_before_it_shows_new_workers_is_started_again_with_the_revision() {
        let _one = one();
        // It takes the signal, starts no new worker for it and no other process (the shell itself makes the file); told
        // to stop, the main process ends at once.
        const SIGNALLED: Program = Program { name: "signalled", start: &["sh", "-c", "trap ': >/tmp/fp-agent-test-signalled/reading' HUP; sleep 600 & while :; do wait; done"], checks: &[], reload: None, ready: None, asks: None, given: None, told: &[], anew: None, cools: false, first: None };
        let (first, part) = files(&[("main.cf", "a = 1\n")]);
        let (second, other) = files(&[("main.cf", "a = 2\n")]);
        let mut agent = watched(&SIGNALLED);
        agent.stage(1, &hash('1'), &part, &first).expect("staged");
        agent.stage(2, &hash('2'), &other, &second).expect("staged");
        agent.begin().expect("the agent starts");
        // Half of the lease is left, so the one the next switch gives is over later than this one.
        agent.switch_at(1, &hash('1'), monotonic_ms() - LONG / 2).expect("the switch is the first lease");
        let main = agent.child.expect("a program");
        // The program is signalled under the lease, and the lease is over before a new worker is there.
        sees("the stand-in's worker", || !children(main).is_empty());
        let (passing, asked) = (over_while_reading(&agent, main), Instant::now());
        agent.switch_at(2, &hash('2'), monotonic_ms()).expect("a revision the program would have read is not refused because its lease was over");
        passing.join().expect("the lease was over before the program showed new workers");
        assert!(asked.elapsed() < RELOADED_WITHIN, "the agent waited for workers of a program that had ended");
        let state = agent.state();
        assert_eq!((state.running, state.leased, state.lapses, numbers(&state)), (true, true, 1, (Some(2), Some(2))));
        assert_eq!(agent.reads, 3, "the lease was over before the program was signalled: this is not what the test is about");
        assert_ne!(agent.child, Some(main), "the program the watcher ended was reported as running");
        let again = agent.child.expect("a program");
        std::thread::sleep(Duration::from_millis(wire::STOPS_WITHIN_MS + 700));
        agent.collect().expect("the workload goes on");
        assert_eq!((agent.child, agent.lapses), (Some(again), 1));
        end(&mut agent);

        // A main process that ended by itself under a lease is seen as ended at once, not after the whole wait.
        const ENDS: Program = Program { name: "ends", start: &["sh", "-c", "trap 'exit 0' HUP; sleep 600 & wait"], checks: &[], reload: None, ready: None, asks: None, given: None, told: &[], anew: None, cools: false, first: None };
        let mut agent = volume_of(&ENDS);
        agent.stage(1, &hash('1'), &part, &first).expect("staged");
        agent.switch(1, &hash('1')).expect("the program starts");
        let main = agent.child.expect("a program");
        sees("the stand-in's worker", || !children(main).is_empty());
        let waited = Instant::now();
        assert!(!agent.reloaded(main, Duration::from_secs(600)) && waited.elapsed() < Duration::from_secs(600), "an ended main process was waited for");
        end(&mut agent);
    }

    /// E-7. An agent can be stopped at any moment of a stage or a switch; its workload ends with it. Whatever it left
    /// in the volume, the agent that starts next runs one whole revision, the one before or the new one, or nothing,
    /// and reports that.
    #[test]
    fn an_agent_stopped_at_any_step_starts_again_with_one_whole_revision() {
        let _one = one();
        const WHOLE: Program = Program { name: "whole", start: &["sh", "-c", "test -f /tmp/fp-agent-test-whole/current/whole/loadable && exec sleep 600"], checks: &[],
            reload: Some(&["test", "-f", "/tmp/fp-agent-test-whole/current/whole/loadable"]), ready: None, asks: None, given: None, told: &[], anew: None, cools: false, first: None };
        fn again(mut agent: Agent) -> Agent {
            stopped(&mut agent);
            let mut next = Agent { volume: agent.volume.clone(), child: None, loaded: None, reads: 0, until: 0, lapses: 0, read_at: 0, offered: 0, started: 0, listens: false, clear: 0, watch: None, alone: false };
            next.begin().expect("the agent starts");
            // An agent that just started holds no lease, and its program does not run. Mail renews what the link names;
            // if the program does not take that, the link is back on the one before, and Mail renews that.
            assert!(!next.state().running, "a program runs although its agent holds no lease");
            let first = next.current();
            if let Some(current) = &first {
                if next.renew(current.revision, &current.hash, monotonic_ms()).is_err() {
                    if let Some(back) = next.current().filter(|back| Some(back) != first.as_ref()) { next.renew(back.revision, &back.hash, monotonic_ms()).expect("the revision before starts"); }
                }
            }
            next
        }
        let whole = |agent: &Agent, revision: u64, what: &str| {
            let state = agent.state();
            assert_eq!((numbers(&state), state.running, state.intact), ((Some(revision), Some(revision)), true, true), "{what}");
            assert!(!agent.root.join(SWITCHING).exists() && !agent.root.join("current.next").exists(), "{what}: the volume still says a switch is under way");
            assert!(fs::read_dir(agent.revisions()).expect("revisions").flatten().all(|entry| !entry.file_name().to_string_lossy().starts_with('.')), "{what}: a half-written revision is still there");
            state
        };
        let link = |agent: &Agent, revision: u64, byte: char| assert!(agent.point(Some(Path::new(&format!("{revision}-{}", hash(byte))))));
        let mark = |agent: &Agent, revision: u64, byte: char| fs::write(agent.root.join(SWITCHING), format!("{revision}-{}\n", hash(byte))).expect("the mark");
        let (first, part) = files(&[("main.cf", "a = 1\n"), ("loadable", "")]);
        let (second, other) = files(&[("main.cf", "a = 2\n"), ("loadable", "")]);
        let (broken, third) = files(&[("main.cf", "a = 3\n")]);
        let mut agent = volume_of(&WHOLE);
        agent.stage(1, &hash('1'), &part, &first).expect("staged");
        agent.switch(1, &hash('1')).expect("the program starts");

        // Stopped while a revision was written or checked: what was written is gone, and was never staged.
        let incoming = agent.revisions().join(format!(".incoming-2-{}", hash('2')));
        fs::create_dir_all(incoming.join("whole")).expect("a directory");
        fs::write(incoming.join("whole/main.cf"), "a = ").expect("half a file");
        symlink("revisions/nothing", agent.root.join("current.next")).expect("a link that was being made");
        let agent = again(agent);
        assert!(whole(&agent, 1, "stopped during a stage").staged.is_empty());

        // Stopped after the stage, before the switch: the one before runs, the new one is there to switch to.
        agent.stage(2, &hash('2'), &other, &second).expect("staged");
        let agent = again(agent);
        assert_eq!(whole(&agent, 1, "stopped after a stage").staged.iter().map(|named| named.revision).collect::<Vec<u64>>(), [2]);

        // Stopped in a switch before the link moved.
        mark(&agent, 1, '1');
        let agent = again(agent);
        whole(&agent, 1, "stopped in a switch before the link moved");

        // Stopped after the link moved, before the program read the revision: it starts with the new one, whole.
        mark(&agent, 1, '1');
        link(&agent, 2, '2');
        let agent = again(agent);
        whole(&agent, 2, "stopped in a switch after the link moved");

        // The same with a revision the program does not take: the one before is put back, as the switch would have done.
        agent.stage(3, &hash('3'), &third, &broken).expect("staged");
        mark(&agent, 2, '2');
        link(&agent, 3, '3');
        let agent = again(agent);
        whole(&agent, 2, "stopped in a switch to a revision the program does not take");

        // Stopped while the one before was being put back: the link is back already.
        mark(&agent, 2, '2');
        let agent = again(agent);
        whole(&agent, 2, "stopped while the revision before was put back");

        // The program does not take the revision in force and the one before is gone: nothing runs, and the agent says so.
        mark(&agent, 1, '1');
        link(&agent, 3, '3');
        fs::remove_dir_all(agent.revisions().join(format!("1-{}", hash('1')))).expect("the first revision is removed");
        let mut agent = again(agent);
        let state = agent.state();
        assert_eq!((numbers(&state), state.running), ((None, Some(3)), false), "a program that runs nothing is reported as running a revision");
        // And it takes a revision again when it is asked to.
        agent.switch(2, &hash('2')).expect("the program starts with a revision it takes");
        whole(&agent, 2, "switched after a start with nothing running");
        end(&mut agent);
    }
}
