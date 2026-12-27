//! The copy of one mailbox from the store of another installation, and the reading of one mailbox for the comparison
//! (PRD 0093, "Moving a domain between engines", steps 2 and 4).
//!
//! The copying is the store's own synchronization: `doveadm dsync-server` at the source and `doveadm backup -R` at
//! the target, which makes the mailbox at the target what it is at the source, with the UIDs. The two never meet:
//! what one writes goes to Mail inside the control link, and Mail hands it to the other. The agent looks at none of
//! it. The program at the target is given this same binary as the command that reaches the other side (`join`), which
//! hands its input and output over to the agent through a socket whose name is made for this one copy.
//!
//! A mailbox is written over only while it is closed in the revision in force here (the file `closed` of the store's
//! part), under the number Mail gave last, and every such copy is ended before a revision is switched to that does not
//! close the mailbox, and before a newer number is taken (`Takes`). So no copy writes into a mailbox that is served.
//!
//! The reading asks the store for every folder and every message with its content, and gives back names, states and
//! hashes. It is made by the store of each side alone, and says nothing about what the copy did.

use super::*;
use std::{collections::BTreeSet, os::{fd::{AsFd, AsRawFd, OwnedFd}, linux::net::SocketAddrExt, unix::net::{SocketAddr, UnixListener, UnixStream}}, process::Child, sync::Mutex};

const CONF: &str = "/revision/current/dovecot/dovecot.conf";
/// The store's end that is read, and the store's end that is written.
pub const SEND: &[&str] = &["doveadm", "-c", CONF, "dsync-server", "-u", USER];
pub const TAKE: &[&str] = &["doveadm", "-c", CONF, "backup", "-R", "-u", USER];
/// The command the store runs to reach the other side: this binary, as the workload has it.
const JOIN: &[&str] = &["/agent/fp-mail-engine-agent", "join"];
pub const FOLDERS: &[&str] = &["doveadm", "-c", CONF, "-f", "json", "mailbox", "list", "-u", USER];
pub const SUBSCRIBED: &[&str] = &["doveadm", "-c", CONF, "-f", "json", "mailbox", "list", "-s", "-u", USER];
pub const STATUS: &[&str] = &["doveadm", "-c", CONF, "-f", "json", "mailbox", "status", "-u", USER, "messages uidnext uidvalidity", "*"];
/// Followed by a folder's name, which the store itself gave, and `SPECIAL_USE_OF`.
pub const SPECIAL_USE: &[&str] = &["doveadm", "-c", CONF, "mailbox", "metadata", "get", "-u", USER, "--"];
const SPECIAL_USE_OF: &str = "/private/specialuse";
pub const MESSAGES: &[&str] = &["doveadm", "-c", CONF, "-f", "pager", "fetch", "-u", USER, "mailbox uid flags date.received.unixtime size.physical text", "ALL"];

/// A copy or a reading in which nothing moves for this long is ended.
const QUIET_WITHIN: Duration = Duration::from_secs(120);
/// Copies and readings at once, of the places for a connection. The others stay free for the renewals.
const COPIES_MOST: usize = 2;
const CHUNK: usize = 64 * 1024;
static COPIES: std::sync::LazyLock<Arc<std::sync::atomic::AtomicUsize>> = std::sync::LazyLock::new(Default::default);

/// The copies that write into this store now, each with its mailbox. The lock is held while one is started, and from
/// before copies are ended until the revision or the number that ended them is in force.
pub type Takes = Mutex<BTreeMap<u32, String>>;
pub fn takes(volume: &Volume) -> std::sync::MutexGuard<'_, BTreeMap<u32, String>> { volume.takes.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) }
/// Ends every copy into a mailbox that is not in `closed`. False: one could not be seen to end.
pub fn end_takes(running: &BTreeMap<u32, String>, closed: &BTreeSet<String>) -> bool {
    let over: Vec<u32> = running.iter().filter(|(_, mailbox)| !closed.contains(*mailbox)).map(|(pid, _)| *pid).collect();
    for pid in &over { unsafe { libc::kill(*pid as libc::pid_t, libc::SIGKILL); } }
    let end = Instant::now() + Duration::from_secs(2);
    while !over.iter().all(|pid| gone(*pid)) { if Instant::now() > end { return false } std::thread::sleep(Duration::from_millis(5)); }
    true
}

fn user(mailbox: &str) -> String { format!("{mailbox}@{}", wire::INTERNAL_DOMAIN) }
fn arguments(command: &[&str], user: &str) -> Vec<String> { command.iter().map(|one| one.replace(USER, user)).collect() }

/// A command of this file, entered among the agent's own (`OURS`) for as long as it is there. It is ended with this value.
struct Running { child: Child, _ours: Ours }
impl Drop for Running { fn drop(&mut self) { let _ = self.child.kill(); let _ = self.child.wait(); } }
fn started(arguments: &[String], input: Stdio, output: Stdio) -> Result<Running, Why> {
    let mut running = ours();
    let child = Command::new(&arguments[0]).args(&arguments[1..]).env_clear().env("PATH", PATH).stdin(input).stdout(output).stderr(Stdio::inherit())
        .spawn().map_err(|error| { log(&format!("{} could not be run: {error}", arguments[0])); Why::Failed })?;
    running.insert(child.id());
    let id = child.id();
    Ok(Running { child, _ours: Ours(id) })
}
impl Running {
    /// The exit code, once the command has ended by itself within the time. None: a signal ended it, or it did not end.
    fn code(&mut self, within: Duration) -> Option<i32> {
        let end = Instant::now() + within;
        loop {
            match self.child.try_wait() { Ok(Some(status)) => return status.code(), Ok(None) if Instant::now() < end => std::thread::sleep(Duration::from_millis(5)), _ => return None }
        }
    }
}

/// The other side of `JOIN`: this process hands its input and its output to the agent, and ends when the agent says so.
pub fn join(name: &str) -> Result<(), String> {
    let wrong = |error: std::io::Error| error.to_string();
    // Read and written here and not with `std::io::copy`: that one splices, and a splice that waits for the socket keeps
    // the store's pipe locked, so that the store can not read what is in it already and the two stores wait for ever.
    let (input, output) = (std::io::stdin().as_fd().try_clone_to_owned().map_err(wrong)?, std::io::stdout().as_fd().try_clone_to_owned().map_err(wrong)?);
    let socket = UnixStream::connect_addr(&SocketAddr::from_abstract_name(name).map_err(wrong)?).map_err(wrong)?;
    let back = socket.try_clone().map_err(wrong)?;
    std::thread::spawn(move || {
        let _ = passed(input.as_raw_fd(), back.as_raw_fd());
        let _ = back.shutdown(std::net::Shutdown::Write);
    });
    passed(socket.as_raw_fd(), output.as_raw_fd()).map_err(wrong)
}
/// Hands on every byte as it comes, until there are no more. The store may have made its ends ones that do not wait.
pub fn passed(from: i32, to: i32) -> std::io::Result<()> {
    let wait = |fd, events| { let mut polled = libc::pollfd { fd, events, revents: 0 }; unsafe { libc::poll(&mut polled, 1, -1); } };
    let again = |error: &std::io::Error| matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted);
    let mut chunk = vec![0u8; CHUNK];
    loop {
        wait(from, libc::POLLIN);
        let read = unsafe { libc::read(from, chunk.as_mut_ptr().cast(), chunk.len()) };
        if read == 0 { return Ok(()) }
        let Ok(read) = usize::try_from(read) else { let error = std::io::Error::last_os_error(); if again(&error) { continue } return Err(error) };
        let mut left = &chunk[..read];
        while !left.is_empty() {
            wait(to, libc::POLLOUT);
            let written = unsafe { libc::write(to, left.as_ptr().cast(), left.len()) };
            let Ok(written) = usize::try_from(written) else { let error = std::io::Error::last_os_error(); if again(&error) { continue } return Err(error) };
            left = &left[written..];
        }
    }
}

type Stream = StreamOwned<ServerConnection, Timed>;

/// The two ends of what a store's command says: where it reads and where it writes.
struct Ends { input: Option<OwnedFd>, output: OwnedFd }

/// Serves `Send` or `Take` on a connection whose request was read: the answer, and after it, if it is not a refusal,
/// the pieces in both directions until the command has ended (`wire::Piece`).
pub fn serve(mut stream: Stream, volume: &Volume, state: State, request: &Request) -> Result<(), String> {
    let place = Place::take(&COPIES, COPIES_MOST);
    let begun = if place.is_none() { Err(Why::Failed) } else {
        match request {
            Request::Send { mailbox } => send(mailbox),
            Request::Take { mailbox, fence, anew } => take(volume, mailbox, *fence, *anew),
            _ => Err(Why::Malformed),
        }
    };
    let (refused, begun) = match begun { Ok(begun) => (None, Some(begun)), Err(why) => (Some(why), None) };
    let answer = Answer { refused, ..Answer::of(state) };
    let bytes = wire::frame(&serde_json::to_vec(&answer).map_err(|error| error.to_string())?).ok_or("an answer beyond the limit")?;
    stream.sock.until = Instant::now() + ANSWER_WITHIN;
    stream.write_all(&bytes).and_then(|_| stream.flush()).map_err(|error| error.to_string())?;
    let Some((mut running, ends, taking)) = begun else { return Ok(()) };
    let moved = pump(&mut stream, ends);
    // Mail is told how the command ended, and nothing if it did not end by itself.
    let code = if moved.is_ok() { running.code(Duration::from_secs(20)) } else { None };
    drop(running);
    moved?;
    let code = code.ok_or("the store's command did not end by itself")?;
    // Before Mail is told that the copy is whole: nothing that the source does not have is left here.
    if code == 0 && let Some(home) = taking.as_ref().and_then(|taking| taking.home.as_ref()) { removed(&home.join(ASIDE)).map_err(|error| format!("what was put aside could not be deleted: {error}"))?; }
    drop(taking);
    stream.sock.until = Instant::now() + ANSWER_WITHIN;
    stream.write_all(&wire::Piece::Ended(code).framed()).and_then(|_| stream.flush()).map_err(|error| error.to_string())?;
    stream.conn.send_close_notify();
    let _ = stream.conn.complete_io(&mut stream.sock);
    // What the other store still said is read first. A connection that is closed with something unread is reset, and
    // Mail could lose the word above.
    let (mut socket, end) = (&stream.sock.socket, Instant::now() + Duration::from_secs(5));
    let _ = socket.shutdown(std::net::Shutdown::Write);
    let mut chunk = vec![0u8; CHUNK];
    while let Some(left) = end.checked_duration_since(Instant::now()).filter(|left| !left.is_zero()) {
        if socket.set_read_timeout(Some(left)).is_err() || !socket.read(&mut chunk).is_ok_and(|read| read > 0) { break }
    }
    Ok(())
}

/// A copy into this store is known by its process until it is over.
struct Taking<'a> { volume: &'a Volume, pid: u32, home: Option<PathBuf> }
impl Drop for Taking<'_> { fn drop(&mut self) { takes(self.volume).remove(&self.pid); } }

/// Where the store keeps a mailbox's folders in its home, and where what was there waits until a copy made anew is whole.
const MAIL: &str = "mail";
pub const ASIDE: &str = "mail-put-aside";
/// The home of a mailbox. None: nothing was ever stored in it.
pub fn home(root: &Path, mailbox: &str) -> Result<Option<PathBuf>, ()> {
    let mut found = mailboxes_in(root).ok_or(())?.into_iter().filter(|one| one.rsplit('/').next() == Some(mailbox));
    let first = found.next().map(|one| root.join(one));
    if found.next().is_some() { Err(()) } else { Ok(first) }
}
pub fn removed(directory: &Path) -> std::io::Result<()> {
    match fs::remove_dir_all(directory) { Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error), _ => Ok(()) }
}
/// Leaves the mailbox empty. What is aside already is from before a copy that did not end: that one is kept, and what
/// the copy had made is deleted.
pub fn put_aside(home: &Path) -> std::io::Result<()> {
    let (mail, aside) = (home.join(MAIL), home.join(ASIDE));
    if fs::exists(&aside)? { return removed(&mail) }
    match fs::rename(&mail, &aside) { Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error), _ => Ok(()) }
}

fn send(mailbox: &str) -> Result<(Running, Ends, Option<Taking<'static>>), Why> {
    let mut running = started(&arguments(SEND, &user(mailbox)), Stdio::piped(), Stdio::piped())?;
    let (input, output) = (running.child.stdin.take().ok_or(Why::Failed)?, running.child.stdout.take().ok_or(Why::Failed)?);
    Ok((running, Ends { input: Some(input.into()), output: output.into() }, None))
}

fn take<'a>(volume: &'a Volume, mailbox: &str, fence: u64, anew: bool) -> Result<(Running, Ends, Option<Taking<'a>>), Why> {
    let mut name = [0u8; 16];
    fs::File::open("/dev/urandom").and_then(|mut random| random.read_exact(&mut name)).map_err(|_| Why::Failed)?;
    let name = format!("fp-mail-copy-{}", name.iter().map(|byte| format!("{byte:02x}")).collect::<String>());
    let listener = SocketAddr::from_abstract_name(&name).and_then(|address| UnixListener::bind_addr(&address)).map_err(|_| Why::Failed)?;
    listener.set_nonblocking(true).map_err(|_| Why::Failed)?;
    let mut command = arguments(TAKE, &user(mailbox));
    command.extend(JOIN.iter().map(|one| (*one).to_owned()).chain([name]));
    // In this order: a copy that is given up is ended before it is forgotten.
    let (taking, mut running) = {
        let mut now = takes(volume);
        // Under the lock: neither the revision nor the number changes between this look and the entry.
        if volume.fence() != Some(fence) { return Err(Why::Fenced) }
        if !volume.closed().is_some_and(|closed| closed.contains(mailbox)) { return Err(Why::InForce) }
        if now.values().any(|other| other == mailbox) { return Err(Why::Failed) }
        let home = home(Path::new(MAILBOXES), mailbox).map_err(|()| Why::Failed)?;
        if anew && let Some(home) = &home { put_aside(home).map_err(|error| { log(&format!("a mailbox could not be put aside: {error}")); Why::Failed })?; }
        let running = started(&command, Stdio::null(), Stdio::null())?;
        now.insert(running.child.id(), mailbox.to_owned());
        let pid = running.child.id();
        (Taking { volume, pid, home }, running)
    };
    let end = Instant::now() + Duration::from_secs(20);
    let joined = loop {
        match listener.accept() {
            Ok((joined, _)) => break joined,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < end && matches!(running.child.try_wait(), Ok(None)) => std::thread::sleep(Duration::from_millis(5)),
            _ => return Err(Why::Failed),
        }
    };
    let input = joined.try_clone().map_err(|_| Why::Failed)?;
    Ok((running, Ends { input: Some(input.into()), output: joined.into() }, Some(taking)))
}

fn nonblocking(fd: i32) -> bool { unsafe { let flags = libc::fcntl(fd, libc::F_GETFL); flags >= 0 && libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) == 0 } }

/// Moves what the command writes to Mail, and what Mail sends to the command, until the command writes no more. One
/// thread and no more memory than a few pieces: nothing is read from a side while the other does not take it.
fn pump(stream: &mut Stream, mut ends: Ends) -> Result<(), String> {
    let wrong = |error: &dyn std::fmt::Display| error.to_string();
    let socket = stream.sock.socket.as_raw_fd();
    if !nonblocking(socket) || !nonblocking(ends.output.as_raw_fd()) || !ends.input.as_ref().is_some_and(|input| nonblocking(input.as_raw_fd())) { return Err("a side could not be prepared".into()) }
    let (mut pieces, mut waiting, mut chunk) = (wire::Pieces::default(), std::collections::VecDeque::<u8>::new(), vec![0u8; CHUNK]);
    let (mut finished, mut closing) = (false, false);
    let mut moved = Instant::now();
    loop {
        if moved.elapsed() > QUIET_WITHIN { return Err("nothing moved in a copy for too long".into()) }
        // What came from Mail goes to the command first; only then is more taken from Mail.
        while !waiting.is_empty() {
            let Some(input) = &ends.input else { waiting.clear(); break };
            let front = waiting.as_slices().0;
            let written = unsafe { libc::write(input.as_raw_fd(), front.as_ptr().cast(), front.len()) };
            if written > 0 { waiting.drain(..written as usize); moved = Instant::now(); continue }
            let error = std::io::Error::last_os_error();
            match error.kind() {
                std::io::ErrorKind::WouldBlock => break,
                std::io::ErrorKind::Interrupted => continue,
                // The command takes no more. What it still writes says why, and so does its exit code.
                _ => { ends.input = None; waiting.clear() }
            }
        }
        if waiting.is_empty() && closing { if let Some(input) = ends.input.take() { unsafe { libc::shutdown(input.as_raw_fd(), libc::SHUT_WR); } } }
        // To Mail: sent as far as the connection takes it.
        while stream.conn.wants_write() {
            match stream.conn.write_tls(&mut stream.sock.socket) {
                Ok(0) => return Err("the connection ended".into()),
                Ok(_) => moved = Instant::now(),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(wrong(&error)),
            }
        }
        let full = stream.conn.wants_write();
        if finished && !full { break }
        if !finished && !full {
            let read = unsafe { libc::read(ends.output.as_raw_fd(), chunk.as_mut_ptr().cast(), chunk.len()) };
            if read >= 0 {
                let piece = if read == 0 { finished = true; wire::Piece::Closed } else { wire::Piece::Data(chunk[..read as usize].to_vec()) };
                stream.conn.writer().write_all(&piece.framed()).map_err(|e| wrong(&e))?;
                moved = Instant::now();
                continue
            }
            let error = std::io::Error::last_os_error();
            if !matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted) { return Err(wrong(&error)) }
        }
        if waiting.is_empty() && !closing {
            loop {
                match stream.conn.reader().read(&mut chunk) {
                    Ok(0) => return Err("Mail ended the connection".into()),
                    Ok(read) => { pieces.push(&chunk[..read]); moved = Instant::now(); }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(error) => return Err(wrong(&error)),
                }
            }
            while let Some(piece) = pieces.next().map_err(|_| "a piece beyond the protocol")? {
                match piece { wire::Piece::Data(data) if !closing => waiting.extend(data), wire::Piece::Closed if !closing => closing = true, _ => return Err("a piece beyond the protocol".into()) }
            }
            if !waiting.is_empty() || closing { continue }
        }
        let mut polled = [libc::pollfd { fd: socket, events: if full { libc::POLLOUT } else { 0 } | if waiting.is_empty() { libc::POLLIN } else { 0 }, revents: 0 },
            libc::pollfd { fd: if finished || full { -1 } else { ends.output.as_raw_fd() }, events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: ends.input.as_ref().filter(|_| !waiting.is_empty()).map_or(-1, |input| input.as_raw_fd()), events: libc::POLLOUT, revents: 0 }];
        unsafe { libc::poll(polled.as_mut_ptr(), polled.len() as libc::nfds_t, 1_000); }
        if polled[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 && waiting.is_empty() {
            match stream.conn.read_tls(&mut stream.sock.socket) {
                Ok(0) => return Err("Mail ended the connection".into()),
                Ok(_) => { stream.conn.process_new_packets().map_err(|e| wrong(&e))?; }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(wrong(&error)),
            }
        }
    }
    let flags = unsafe { libc::fcntl(socket, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(socket, libc::F_SETFL, flags & !libc::O_NONBLOCK) } != 0 { return Err("the connection could not be used on".into()) }
    Ok(())
}

// ---------------------------------------------------------------- the reading

/// Everything of one mailbox that a comparison needs. An answer that can not be read exactly is none.
pub fn contents(mailbox: &str) -> Result<wire::Contents, Why> {
    let _place = Place::take(&COPIES, COPIES_MOST).ok_or(Why::Failed)?;
    let user = user(mailbox);
    let asked = |command: &[&str]| ran(command, (USER, &user)).filter(|ran| ran.code == Some(0)).map(|ran| ran.output).ok_or(Why::Failed);
    let names = listed(&asked(FOLDERS)?).ok_or(Why::Failed)?;
    let subscribed: BTreeSet<String> = listed(&asked(SUBSCRIBED)?).ok_or(Why::Failed)?.into_iter().collect();
    let status = statuses(&asked(STATUS)?).ok_or(Why::Failed)?;
    let mut folders = Vec::new();
    // A subscription can name a folder that does not exist. It is carried and compared like the others.
    let every: BTreeSet<String> = names.iter().chain(&subscribed).chain(status.keys()).cloned().collect();
    for name in &every {
        let mut command: Vec<&str> = SPECIAL_USE.to_vec();
        command.extend([name.as_str(), SPECIAL_USE_OF]);
        let special = if status.contains_key(name) { String::from_utf8(asked(&command)?).map_err(|_| Why::Failed)?.trim_end_matches('\n').to_owned() } else { String::new() };
        if special.contains('\n') { return Err(Why::Failed) }
        folders.push(wire::Folder { name: name.clone(), subscribed: subscribed.contains(name), special_use: special.split_whitespace().map(str::to_owned).collect(), status: status.get(name).copied() });
    }
    let mut running = started(&arguments(MESSAGES, &user), Stdio::null(), Stdio::piped())?;
    let output = running.child.stdout.take().ok_or(Why::Failed)?;
    let messages = messages(std::io::BufReader::with_capacity(CHUNK, Watched { output, pid: running.child.id() }), &every)?;
    if running.code(Duration::from_secs(20)) != Some(0) { return Err(Why::Failed) }
    Ok(wire::Contents { folders, messages })
}

/// The output of a command that is given up on when it writes nothing for `QUIET_WITHIN`.
struct Watched { output: std::process::ChildStdout, pid: u32 }
impl Read for Watched {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let mut polled = libc::pollfd { fd: self.output.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        if unsafe { libc::poll(&mut polled, 1, QUIET_WITHIN.as_millis() as libc::c_int) } == 0 {
            unsafe { libc::kill(self.pid as libc::pid_t, libc::SIGKILL); }
            return Err(std::io::ErrorKind::TimedOut.into())
        }
        self.output.read(buffer)
    }
}

/// The names in `doveadm -f json mailbox list`: a list of objects with the one key `mailbox`.
fn listed(output: &[u8]) -> Option<Vec<String>> {
    let rows: Vec<BTreeMap<String, String>> = if output.iter().all(u8::is_ascii_whitespace) { Vec::new() } else { serde_json::from_slice(output).ok()? };
    rows.into_iter().map(|mut row| row.remove("mailbox").filter(|_| row.is_empty())).collect()
}

/// UIDVALIDITY, UIDNEXT and the number of messages of each folder that can hold messages.
fn statuses(output: &[u8]) -> Option<BTreeMap<String, wire::Status>> {
    let rows: Vec<BTreeMap<String, String>> = serde_json::from_slice(output).ok()?;
    rows.into_iter().map(|row| {
        let number = |name: &str| row.get(name)?.parse::<u32>().ok();
        Some((row.get("mailbox")?.clone(), wire::Status { validity: number("uidvalidity")?, next: number("uidnext")?, count: number("messages")? }))
    }).collect()
}

/// The messages in what `MESSAGES` prints: a line for each field, and after `text:` exactly as many bytes as the size
/// says, whatever they hold. Between two messages is a form feed.
pub fn messages(mut output: impl std::io::BufRead, folders: &BTreeSet<String>) -> Result<Vec<wire::Message>, Why> {
    let index: BTreeMap<&str, u32> = folders.iter().enumerate().map(|(at, name)| (name.as_str(), at as u32)).collect();
    let mut found = Vec::new();
    let mut line = Vec::new();
    let mut field = |mut output: &mut dyn std::io::BufRead, name: &str| -> Result<Option<String>, Why> {
        line.clear();
        std::io::BufRead::read_until(&mut std::io::Read::take(&mut output, 64 * 1024), b'\n', &mut line).map_err(|_| Why::Failed)?;
        if line.is_empty() { return Ok(None) }
        let text = std::str::from_utf8(&line).map_err(|_| Why::Failed)?.strip_suffix('\n').ok_or(Why::Failed)?;
        text.strip_prefix(name).and_then(|rest| rest.strip_prefix(':')).map(|rest| Some(rest.strip_prefix(' ').unwrap_or(rest).to_owned())).ok_or(Why::Failed)
    };
    loop {
        let Some(folder) = field(&mut output, "mailbox")? else {
            return if found.is_empty() { Ok(found) } else { Err(Why::Failed) }
        };
        let mut next = |name: &str| field(&mut output, name)?.ok_or(Why::Failed);
        let (uid, flags, received, size, text) = (next("uid")?, next("flags")?, next("date.received.unixtime")?, next("size.physical")?, next("text")?);
        let folder = *index.get(folder.as_str()).ok_or(Why::Failed)?;
        let size: u64 = size.parse().map_err(|_| Why::Failed)?;
        if !text.is_empty() { return Err(Why::Failed) }
        let mut hash = sha2::Sha256::default();
        let mut left = size;
        while left > 0 {
            let part = output.fill_buf().map_err(|_| Why::Failed)?;
            if part.is_empty() { return Err(Why::Failed) }
            let some = part.len().min(usize::try_from(left).unwrap_or(usize::MAX));
            sha2::Digest::update(&mut hash, &part[..some]);
            output.consume(some);
            left -= some as u64;
        }
        let content = sha2::Digest::finalize(hash).iter().map(|byte| format!("{byte:02x}")).collect();
        found.push(wire::Message { folder, uid: uid.parse().map_err(|_| Why::Failed)?, flags: flags.split_whitespace().filter(|flag| *flag != r"\Recent").map(str::to_owned).collect(),
            received: received.parse().map_err(|_| Why::Failed)?, size, content });
        // Nothing more, or at once a form feed and the next message: the store adds no line end of its own.
        if output.fill_buf().map_err(|_| Why::Failed)?.is_empty() { return Ok(found) }
        let mut feed = [0u8; 2];
        output.read_exact(&mut feed).map_err(|_| Why::Failed)?;
        if feed != *b"\x0c\n" { return Err(Why::Failed) }
    }
}
