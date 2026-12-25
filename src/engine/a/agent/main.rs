//! The Engine A agent (PRD 0093, "Configuration is generated only by Mail", steps 4 to 6): one small first-party
//! program beside each of Postfix, Dovecot and Rspamd. It holds no upstream code. The pinned images are not changed:
//! this one static binary is copied into a read-only volume of the workload (`install`) and is the workload's first
//! process (`run PROGRAM`), which starts the program once a revision is in force and stops with it.
//!
//! What it does is the closed set of verbs in `wire.rs`: report, stage (fetch and check), switch, discard, and for
//! the store the sessions of one user, for the transport the size of the queue. It has no shell and takes no command:
//! every program it runs is one of the constants below, with at most a staged revision's own directory or a checked
//! user name as an argument. It never opens a mailbox, a message or a queue file. It listens on one port of the
//! engine's private network, inside TLS 1.3, and answers only a client whose certificate the operator's CA issued
//! for Mail's name.
//!
//! Provisional, all of it: PRD 0093, order step 8, "8c: the agents and the revision protocol" lists each choice.

#[path = "../wire.rs"]
mod wire;

use std::{collections::BTreeMap, fs, io::{Read, Write}, net::{TcpListener, TcpStream}, os::unix::{fs::{PermissionsExt, symlink}, process::CommandExt}, path::{Path, PathBuf},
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
    /// A port of the program on this host that takes connections once it is ready for work, if the agent is to wait for that.
    ready: Option<u16>,
}

/// Where the filter's proxy worker listens (the renderer's ports::FILTER): the port the transport hands mail to.
const RSPAMD_PROXY: u16 = 11332;
/// How long a program that is signalled has to show that it read its configuration again.
const RELOADED_WITHIN: Duration = Duration::from_secs(30);
/// The file in a volume that says a switch is under way, and from which revision: written before the link moves and
/// removed when the switch has ended either way. An agent that finds it at its start was stopped in between.
const SWITCHING: &str = "switching";

const PROGRAMS: [Program; 3] = [
    Program { name: "postfix", start: START_POSTFIX, ready: None, reload: Some(&["postfix", "-c", "/revision/current/postfix", "reload"]), checks: &[
        Fixed { command: &["postconf", "-c", STAGED, "-n"], silent: true },
        Fixed { command: &["postconf", "-c", STAGED, "-M"], silent: true },
        Fixed { command: &["postfix", "-c", STAGED, "check"], silent: false },
    ] },
    Program { name: "dovecot", start: START_DOVECOT, ready: None, reload: Some(&["doveadm", "-c", "/revision/current/dovecot/dovecot.conf", "reload"]), checks: &[
        Fixed { command: &["doveconf", "-c", "{staged}/dovecot.conf", "-n"], silent: true },
    ] },
    Program { name: "rspamd", start: START_RSPAMD, ready: Some(RSPAMD_PROXY), reload: None, checks: &[
        Fixed { command: &["rspamadm", "configtest", "-c", "{staged}/rspamd.conf"], silent: false },
    ] },
];
// The store only. The agent reads a count and an exit code, never what a session holds.
const SESSIONS_END: &[&str] = &["doveadm", "-c", "/revision/current/dovecot/dovecot.conf", "kick", USER];
const SESSIONS: &[&str] = &["doveadm", "-c", "/revision/current/dovecot/dovecot.conf", "-f", "tab", "who", USER];
const SIGN_IN: &[&str] = &["doveadm", "-c", "/revision/current/dovecot/dovecot.conf", "auth", "lookup", USER];
// The transport only. One line for each queued message; the agent counts the lines.
const QUEUE: &[&str] = &["postqueue", "-c", "/revision/current/postfix", "-j"];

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

/// Runs one fixed command to its end, for at most a minute. Its output never leaves the workload: the error stream
/// goes to the workload's own log, and only the exit code and, for a count, the number of lines are used.
fn fixed(command: &[&str], replace: (&str, &str), silent: bool) -> Option<(bool, Vec<u8>)> {
    ran(command, replace).map(|ran| (ran.code == Some(0) && !(silent && ran.complained), ran.output))
}

/// What a fixed command left: its exit code (None when a signal ended it), whether it wrote to its error stream, and
/// its output.
struct Ran { code: Option<i32>, complained: bool, output: Vec<u8> }

fn ran(command: &[&str], replace: (&str, &str)) -> Option<Ran> {
    let arguments: Vec<String> = command.iter().map(|argument| argument.replace(replace.0, replace.1)).collect();
    let (mut child, _ours) = {
        let mut running = ours();
        let child = Command::new(&arguments[0]).args(&arguments[1..]).env_clear().env("PATH", PATH).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped())
            .spawn().map_err(|error| log(&format!("{} could not be run: {error}", command[0]))).ok()?;
        running.insert(child.id());
        let id = child.id();
        (child, Ours(id))
    };
    let (mut out, mut err) = (child.stdout.take()?, child.stderr.take()?);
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
    Some(Ran { code: status.code(), complained: !errors.is_empty(), output })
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
struct Volume { program: &'static Program, root: PathBuf }

struct Agent { volume: Volume, child: Option<u32>, loaded: Option<Named>, reads: u64 }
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
            }
            fs::write(incoming.join("part.sha256"), format!("{part}\n"))?;
            fs::set_permissions(incoming.join("part.sha256"), fs::Permissions::from_mode(0o644))
        })();
        let checked = written.map_err(|error| { log(&format!("revision {revision} could not be written: {error}")); Why::Failed }).and_then(|_| {
            let staged = incoming.join(self.program.name);
            for check in self.program.checks {
                match fixed(check.command, (STAGED, staged.to_str().ok_or(Why::Failed)?), check.silent) {
                    Some((true, _)) => {}
                    Some((false, _)) => { log(&format!("{} refused revision {revision}", check.command[0])); return Err(Why::CheckRefused) }
                    None => return Err(Why::Failed),
                }
            }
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
            intact: current.as_ref().is_some_and(|named| self.intact(named)), current, staged, reads: self.reads }
    }

    fn start(&mut self) -> bool {
        let spawned = { let _starting = ours(); Command::new(self.program.start[0]).args(&self.program.start[1..]).env_clear().env("PATH", PATH).stdin(Stdio::null()).process_group(0).spawn() };
        match spawned {
            Ok(child) => { self.child = Some(child.id()); self.reads += 1; log(&format!("started {}", self.program.name)); true }
            Err(error) => { log(&format!("{} could not be started: {error}", self.program.name)); false }
        }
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
        }
    }

    fn reload(&mut self) -> bool {
        let Some(child) = self.child else { return false };
        self.reads += 1;
        match self.program.reload {
            Some(command) => fixed(command, ("", ""), false).is_some_and(|(done, _)| done),
            None => self.reloaded(child, RELOADED_WITHIN),
        }
    }

    /// Signals the program's main process and waits to see that it read its configuration again. That the signal was
    /// delivered says nothing: a main process that can not read the new configuration keeps its old workers. It is
    /// confirmed when the main process, still alive, has a worker it did not have before, and takes connections at
    /// its port if it has one to wait for.
    fn reloaded(&self, main: u32, within: Duration) -> bool {
        let before = children(main);
        if unsafe { libc::kill(main as libc::pid_t, libc::SIGHUP) } != 0 { return false }
        let end = Instant::now() + within;
        loop {
            std::thread::sleep(Duration::from_millis(50));
            if !alive(main) { return false }
            let fresh = children(main).iter().any(|worker| !before.contains(worker));
            if fresh && self.program.ready.is_none_or(|port| TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), Duration::from_secs(1)).is_ok()) { return true }
            if Instant::now() >= end { log(&format!("{} was signalled and did not start new workers", self.program.name)); return false }
        }
    }

    /// What an agent does first: clears what a stopped agent left half-done, and starts the program with the revision
    /// in force, if it is whole. Whatever it finds, the program then runs one whole revision or does not run.
    fn begin(&mut self) -> Result<(), String> {
        fs::create_dir_all(self.revisions()).map_err(|error| format!("{} can not be written: {error}", self.root.display()))?;
        // A revision that was being written or checked when the agent was stopped was never staged.
        for entry in fs::read_dir(self.revisions()).into_iter().flatten().flatten() {
            if entry.file_name().to_str().is_some_and(|name| name.starts_with(".incoming-")) { let _ = fs::remove_dir_all(entry.path()); }
        }
        let _ = fs::remove_file(self.root.join("current.next"));
        // A switch that was under way: the link names the revision before or the new one, never anything between.
        let interrupted = fs::read_to_string(self.root.join(SWITCHING)).ok();
        if interrupted.is_some() { log("the agent was stopped during a switch"); }
        match self.current() {
            Some(current) if self.intact(&current) => {
                let started = self.start();
                // After an interrupted switch nobody saw the program take the revision the link names: the agent looks.
                if started && (interrupted.is_none() || { std::thread::sleep(Duration::from_millis(500)); !self.reap() }) {
                    self.loaded = Some(current);
                } else if let Some(before) = interrupted.as_deref().map(str::trim).filter(|before| !before.is_empty()) {
                    // The program did not take it, as it would have refused it in the switch: the one before is put back.
                    let back = self.named(before).filter(|named| self.intact(named) && *named != current);
                    match back {
                        Some(named) if self.point(Some(Path::new(before))) && self.start() => {
                            log(&format!("{} did not take revision {}; it runs revision {} again", self.program.name, current.revision, named.revision));
                            self.loaded = Some(named);
                        }
                        _ => log("the program did not take the revision in force and the one before is not there whole; the program is not started"),
                    }
                } else if !started {
                    return Err("the program could not be started".into())
                } else {
                    log("the program did not take the revision in force and there is none before it; the program is not started");
                }
            }
            Some(_) => log("the revision in force is not the one that was staged; the program is not started"),
            None => log("no revision is in force yet; the program starts with the first one"),
        }
        let _ = fs::remove_file(self.root.join(SWITCHING));
        Ok(())
    }

    fn point(&self, name: Option<&Path>) -> bool {
        let (next, current) = (self.root.join("current.next"), self.root.join("current"));
        let _ = fs::remove_file(&next);
        let done = match name { Some(name) => symlink(Path::new("revisions").join(name), &next).and_then(|_| fs::rename(&next, &current)), None => fs::remove_file(&current) };
        done.and_then(|_| fs::File::open(&self.root)?.sync_all()).map_err(|error| log(&format!("current could not be switched: {error}"))).is_ok()
    }

    fn switch(&mut self, revision: u64, hash: &str) -> Result<(), Why> {
        if !wire::is_hash(hash) { return Err(Why::Malformed) }
        let directory = self.directory((revision, hash));
        let name = PathBuf::from(directory.file_name().ok_or(Why::Malformed)?);
        let named = self.named(name.to_str().ok_or(Why::Malformed)?).filter(|_| revision > 0).ok_or(Why::NotStaged)?;
        if !self.intact(&named) { return Err(Why::HashMismatch) }
        if self.loaded.as_ref() == Some(&named) && self.current().as_ref() == Some(&named) && self.child.is_some() { return Ok(()) }
        let before = fs::read_link(self.root.join("current")).ok().and_then(|target| target.strip_prefix("revisions").ok().map(Path::to_path_buf));
        // The program's own files in this revision are, byte for byte, the ones it runs: the revision is put in force
        // for it by the link alone. It is not made to read them again, so a change to another program's part never
        // interrupts this one (a store that reloads can answer a delivery it has stored with a temporary error).
        let same = self.child.is_some() && self.loaded.as_ref().is_some_and(|loaded| loaded.part == named.part && self.current().as_ref() == Some(loaded) && self.intact(loaded));
        // From here to the end of the switch the volume says that one is under way, and from which revision.
        let marked = fs::write(self.root.join(SWITCHING), format!("{}\n", before.as_deref().and_then(Path::to_str).unwrap_or_default()))
            .and_then(|_| fs::File::open(self.root.join(SWITCHING))?.sync_all());
        if marked.is_err() { return Err(Why::Failed) }
        let outcome = self.switched(revision, hash, &name, named, before.as_deref(), same);
        // Kept when the outcome is not known, so that the next start still knows which revision was before.
        if outcome != Err(Why::NotRestored) { let _ = fs::remove_file(self.root.join(SWITCHING)); }
        outcome
    }

    fn switched(&mut self, revision: u64, hash: &str, name: &Path, named: Named, before: Option<&Path>, same: bool) -> Result<(), Why> {
        if !self.point(Some(name)) { return Err(Why::Failed) }
        if same {
            log(&format!("revision {revision} {hash} is in force; {} runs the same files and was not made to read them again", self.program.name));
            self.loaded = Some(named);
            return Ok(())
        }
        let loaded = if self.child.is_some() { self.reload() } else {
            // The first revision of this volume, or the program is down: it starts with what is in force now.
            self.start() && { std::thread::sleep(Duration::from_millis(500)); !self.reap() }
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

    fn discard(&self, revision: u64, hash: &str) -> Result<(), Why> {
        if revision == 0 || !wire::is_hash(hash) { return Err(Why::Malformed) }
        if self.current().is_some_and(|current| current.revision == revision && current.hash == hash) { return Err(Why::InForce) }
        let directory = self.directory((revision, hash));
        if !directory.is_dir() { return Err(Why::NotStaged) }
        fs::remove_dir_all(directory).map_err(|_| Why::Failed)
    }

    /// `staged`: for a stage request, what checking and staging it gave, if the connection did that already.
    fn answer(&mut self, request: Request, staged: Option<Result<(), Why>>) -> Answer {
        let (mut sessions, mut sign_in, mut queued) = (None, None, None);
        // The store is asked only while it runs the revision in force with its files intact: an answer from a store
        // in any other state says nothing about that revision.
        let whole = self.child.is_some() && self.loaded.is_some() && self.loaded == self.current() && self.loaded.as_ref().is_some_and(|loaded| self.intact(loaded));
        let store = |user: &str| if self.program.name != "dovecot" { Err(Why::NotThisProgram) } else if !wire::is_user(user) { Err(Why::Malformed) } else if !whole { Err(Why::Failed) } else { Ok(()) };
        let count = |user: &str| ran(SESSIONS, (USER, user)).filter(|ran| ran.code == Some(0)).and_then(|ran| sessions_in(&ran.output, user)).ok_or(Why::Failed);
        let done = match &request {
            Request::Report {} => Ok(()),
            Request::Stage { revision, hash, part, files } => match staged { Some(done) => done, None => self.stage(*revision, hash, part, files) },
            Request::Switch { revision, hash } => self.switch(*revision, hash),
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
            Request::Queue {} => if self.program.name != "postfix" { Err(Why::NotThisProgram) } else if self.child.is_none() { Err(Why::Failed) } else {
                fixed(QUEUE, ("", ""), false).filter(|(done, _)| *done).map(|(_, output)| queued = Some(output.iter().filter(|byte| **byte == b'\n').count() as u64)).ok_or(Why::Failed)
            },
        };
        Answer { refused: done.err(), state: self.state(), sessions, sign_in, queued }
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

/// A request for the agent, from the connection that read it. None: what came was not a request.
struct Asked { request: Option<Request>, staged: Option<Result<(), Why>>, answer: std::sync::mpsc::Sender<Answer> }
/// Revisions are checked and staged one after the other.
static STAGING: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// One connection, in a thread of its own: the handshake, the client's name, one request, one answer, each within its
/// time. The agent itself answers, one request after the other; only the checking and staging of a revision, which
/// touches the volume and nothing of the agent, is done here, so that the agent stays free for other requests meanwhile.
fn connection(tcp: TcpStream, tls: &Arc<ServerConfig>, volume: &Volume, agent: &std::sync::mpsc::Sender<Asked>) -> Result<(), String> {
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
    let staged = match &request {
        Some(Request::Stage { revision, hash, part, files }) => { let _one = STAGING.lock().unwrap_or_else(|poisoned| poisoned.into_inner()); Some(volume.stage(*revision, hash, part, files)) }
        _ => None,
    };
    let (answer, answered) = std::sync::mpsc::channel();
    agent.send(Asked { request, staged, answer }).map_err(|_| "the agent is stopping")?;
    let answer = answered.recv_timeout(WORK_WITHIN).map_err(|_| "the agent did not answer in time")?;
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
    let tls = tls()?;
    unsafe { libc::signal(libc::SIGTERM, stop as *const () as libc::sighandler_t); libc::signal(libc::SIGINT, stop as *const () as libc::sighandler_t); }
    let mut agent = Agent { volume: Volume { program, root: PathBuf::from(REVISION) }, child: None, loaded: None, reads: 0 };
    let (asked, inbox) = std::sync::mpsc::channel::<Asked>();
    let held = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    agent.begin()?;
    let listener = TcpListener::bind(("0.0.0.0", wire::PORT)).map_err(|error| format!("port {} can not be opened: {error}", wire::PORT))?;
    listener.set_nonblocking(true).map_err(|error| error.to_string())?;
    loop {
        if STOP.load(Ordering::SeqCst) {
            if let Some(child) = agent.child {
                unsafe { libc::kill(child as libc::pid_t, libc::SIGTERM); }
                let end = Instant::now() + Duration::from_secs(8);
                while agent.child.is_some() && Instant::now() < end { agent.reap(); std::thread::sleep(Duration::from_millis(20)); }
            }
            return Ok(())
        }
        if agent.reap() { return Err(format!("{} ended", program.name)) }
        // Every request that a connection has read whole, one after the other.
        let mut idle = true;
        while let Ok(asked) = inbox.try_recv() {
            idle = false;
            let answer = match asked.request {
                Some(request) => agent.answer(request, asked.staged),
                None => Answer { refused: Some(Why::Malformed), state: agent.state(), sessions: None, sign_in: None, queued: None },
            };
            let _ = asked.answer.send(answer);
        }
        // New connections, each in a thread of its own and for a limited time, and only so many at once: a peer that
        // is slow, silent or not Mail holds a place for a while and never the agent.
        match listener.accept() {
            Ok((tcp, _)) => match Place::take(&held, CONNECTIONS_MOST) {
                Some(place) => {
                    let (tls, volume, asked) = (tls.clone(), agent.volume.clone(), asked.clone());
                    let spawned = std::thread::Builder::new().name("connection".into()).spawn(move || {
                        let _place = place;
                        if let Err(error) = connection(tcp, &tls, &volume, &asked) { log(&format!("a connection was refused: {error}")) }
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
        assert_eq!(PROGRAMS.map(|program| program.name), wire::PROGRAMS);
        let all = PROGRAMS.iter().flat_map(|program| program.checks.iter().map(|check| check.command).chain(program.reload).chain([program.start]))
            .chain([SESSIONS_END, SESSIONS, SIGN_IN, QUEUE]);
        for command in all {
            assert!(!["sh", "bash", "/bin/sh", "env", "xargs", "sudo"].contains(&command[0]), "{command:?}");
            assert!(command.iter().filter(|argument| argument.contains('{')).count() <= 1, "{command:?}");
            assert!(command.iter().all(|argument| !argument.contains('{') || argument.starts_with(STAGED) || *argument == USER), "{command:?}");
        }
        // A request is one of the verbs with exactly its own fields, and nothing else.
        for request in [r#"{"verb":"report"}"#, r#"{"verb":"queue"}"#, r#"{"verb":"sessions","user":"olivia@example.test"}"#] { assert!(wire::request(request.as_bytes()).is_some(), "{request}") }
        for request in [r#"{"verb":"report","command":"id"}"#, r#"{"verb":"queue","flush":true}"#, r#"{"verb":"run","command":["id"]}"#, r#"{"verb":"exec"}"#, r#"{"verb":"stage"}"#,
            r#"{"verb":"switch","revision":1,"hash":"00","force":true}"#, r#"{"verb":"Report"}"#, r#"["report"]"#, r#""report""#] { assert!(wire::request(request.as_bytes()).is_none(), "{request}") }
        for user in ["olivia@example.test", "first.last+tag@mail.example.test"] { assert!(wire::is_user(user), "{user}") }
        for user in ["", "olivia", "*@example.test", "-A", "-f@example.test", "olivia@example.test other@example.test", "olivia@example.test\n", "o?ivia@example.test",
            "olivia@*", "Olivia@example.test", "olivia@example", "../x@example.test", "olivia@example.test/..", "$(id)@example.test"] { assert!(!wire::is_user(user), "{user:?}") }
        for path in ["main.cf", "sieve/mailbox/olivia@example.test.sieve"] { assert!(wire::is_path(path), "{path}") }
        for path in ["", "/etc/passwd", "../main.cf", "a/../b", "a//b", "a/b/c/d/e", "Main.cf", "a b", "a\nb", "a/./b", "..", "a\\b"] { assert!(!wire::is_path(path), "{path:?}") }
    }

    /// Stand-ins for a program, each with a volume of its own under /tmp. They run until they are ended and have no
    /// checker. STILL can never be made to read its configuration again. FRAGILE reads it only if the revision in
    /// force holds a file named "loadable". JAMMED fails to read it and leaves the agent unable to move the link.
    const STILL: Program = Program { name: "still", start: &["sleep", "600"], checks: &[], reload: Some(&["false"]), ready: None };
    const FRAGILE: Program = Program { name: "fragile", start: &["sleep", "600"], checks: &[], reload: Some(&["test", "-f", "/tmp/fp-agent-test-fragile/current/fragile/loadable"]), ready: None };
    const READS: Program = Program { name: "reads", start: &["sleep", "600"], checks: &[], reload: Some(&["test", "-f", "/tmp/fp-agent-test-reads/current/reads/loadable"]), ready: None };
    const JAMMED: Program = Program { name: "jammed", start: &["sleep", "600"], checks: &[], reload: Some(&["mkdir", "-p", "/tmp/fp-agent-test-jammed/current.next/x", "/proc/fp-agent-none/x"]), ready: None };
    fn volume_of(program: &'static Program) -> Agent {
        let root = PathBuf::from(format!("/tmp/fp-agent-test-{}", program.name));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("revisions")).expect("a volume");
        Agent { volume: Volume { program, root }, child: None, loaded: None, reads: 0 }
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
        static DOVECOT: Program = Program { name: "dovecot", start: &["sleep", "600"], checks: &[], reload: None, ready: None };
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
        let dribbling = std::thread::spawn(move || { for _ in 0..200 { if peer.write_all(b"x").is_err() { break } std::thread::sleep(Duration::from_millis(50)); } });
        let began = Instant::now();
        let mut timed = Timed { socket, until: began + Duration::from_millis(400) };
        let mut wanted = [0; 4096];
        let error = timed.read_exact(&mut wanted).expect_err("the peer never sends as much");
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert!(began.elapsed() < Duration::from_secs(3), "the read went on for {:?} past a moment 400 ms away", began.elapsed());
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
        const WORKERS: Program = Program { name: "workers", start: &["sh", "-c", "trap 'sleep 600 &' HUP; sleep 600 & wait; wait; wait; wait"], checks: &[], reload: None, ready: None };
        const DEAF: Program = Program { name: "deaf", start: &["sh", "-c", "trap '' HUP; sleep 600 & wait"], checks: &[], reload: None, ready: None };
        let (files, part) = files(&[("main.cf", "a = 1\n")]);
        for (program, expected) in [(&WORKERS, true), (&DEAF, false)] {
            let mut agent = volume_of(program);
            agent.stage(1, &hash('1'), &part, &files).expect("staged");
            agent.switch(1, &hash('1')).expect("the program starts");
            let main = agent.child.expect("a program");
            // The stand-in has its first worker once it listens for the signal.
            let waited = Instant::now();
            while children(main).is_empty() { assert!(waited.elapsed() < Duration::from_secs(20), "the stand-in did not start"); std::thread::sleep(Duration::from_millis(10)); }
            assert_eq!(agent.reloaded(main, Duration::from_secs(if expected { 20 } else { 2 })), expected, "{}", program.name);
            end(&mut agent);
        }
    }

    /// E-7. An agent can be stopped at any moment of a stage or a switch; its workload ends with it. Whatever it left
    /// in the volume, the agent that starts next runs one whole revision, the one before or the new one, or nothing,
    /// and reports that.
    #[test]
    fn an_agent_stopped_at_any_step_starts_again_with_one_whole_revision() {
        let _one = one();
        const WHOLE: Program = Program { name: "whole", start: &["sh", "-c", "test -f /tmp/fp-agent-test-whole/current/whole/loadable && exec sleep 600"], checks: &[],
            reload: Some(&["test", "-f", "/tmp/fp-agent-test-whole/current/whole/loadable"]), ready: None };
        fn again(mut agent: Agent) -> Agent {
            stopped(&mut agent);
            let mut next = Agent { volume: agent.volume.clone(), child: None, loaded: None, reads: 0 };
            next.begin().expect("the agent starts");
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
