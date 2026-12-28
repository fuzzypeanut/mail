//! What waits in the transport's queue, for a domain that is moved to another installation (PRD 0093, "Moving a
//! domain between engines", steps 3 and 6), and the delivery of one waiting message to the store of the target.
//!
//! The queue is read, held and thinned by the transport's own commands. A delivery whose answer was lost may have
//! happened, and the transport says so only in the reason it gives for the last attempt, which the next attempt
//! writes over. So such recipients are noted here, in the agent's volume, before the transport is made to read a
//! revision that closes a domain and as long as work from before it goes on. What was being delivered when the
//! transport ended without being asked to is noted when it is started again. A noted recipient stays noted until its
//! message has left the queue.

use super::*;
use std::{collections::BTreeSet, io::{BufRead, BufReader}};

/// Followed by the queue identifier.
pub const MESSAGE: &[&str] = &["postcat", "-c", "/revision/current/postfix", "-bh", "-q"];
pub const HOLD_ONE: &[&str] = &["postsuper", "-c", "/revision/current/postfix", "-h"];
pub const REMOVE_ONE: &[&str] = &["postsuper", "-c", "/revision/current/postfix", "-d"];
/// What the pinned transport adds to its reason when a delivery it got no answer for may have been taken.
const MAY_HAVE: &str = "message may be sent more than once";
/// The file in the agent's volume: `QUEUE-ID HASH` for a recipient, `QUEUE-ID *` for every recipient of a message.
const UNCERTAIN: &str = "uncertain";
const ACTIVE: &str = "/var/spool/postfix/active";
/// The message size the renderer allows at most is larger than a frame can hold in base64; one that does not fit stays.
const MESSAGE_BYTES_MOST: usize = 60 * 1024 * 1024;

fn hash(recipient: &str) -> String { sha2::Digest::finalize(<sha2::Sha256 as sha2::Digest>::new_with_prefix(recipient)).iter().map(|byte| format!("{byte:02x}")).collect() }
type Noted = BTreeSet<(String, String)>;
/// Held from before the queue is read until the notes are written: a connection and the agent both do this, and a list
/// from before another one's notes would drop them.
static NOTING: std::sync::Mutex<()> = std::sync::Mutex::new(());

impl Volume {
    fn noted(&self) -> Option<Noted> {
        match fs::read_to_string(self.root.join(UNCERTAIN)) {
            Ok(text) => text.lines().map(|line| line.split_once(' ').map(|(id, of)| (id.to_owned(), of.to_owned()))).collect(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(Noted::new()),
            Err(_) => None,
        }
    }
    fn note(&self, noted: &Noted) -> Option<()> {
        if self.noted().as_ref() == Some(noted) { return Some(()) }
        let next = self.root.join(".uncertain");
        let mut file = fs::File::create(&next).ok()?;
        for (id, of) in noted { writeln!(file, "{id} {of}").ok()?; }
        file.sync_all().ok()?;
        fs::rename(&next, self.root.join(UNCERTAIN)).ok()?;
        fs::File::open(&self.root).ok()?.sync_all().ok()
    }

    /// Before the transport is started: what is in its queue of deliveries under way was interrupted, and nothing says
    /// how far each delivery came. False: it could not be noted.
    pub fn interrupted(&self) -> bool {
        if self.program.name != "postfix" { return true }
        fn ids(directory: &Path, found: &mut Vec<String>) -> std::io::Result<()> {
            for entry in fs::read_dir(directory)? {
                let entry = entry?;
                if entry.file_type()?.is_dir() { ids(&entry.path(), found)? } else { found.push(entry.file_name().to_string_lossy().into_owned()) }
            }
            Ok(())
        }
        let _one = NOTING.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut found = Vec::new();
        match ids(Path::new(ACTIVE), &mut found) { Err(error) if error.kind() != std::io::ErrorKind::NotFound => return false, _ => {} }
        if found.is_empty() { return true }
        self.noted().is_some_and(|mut noted| { noted.extend(found.into_iter().filter(|id| wire::is_message(id)).map(|id| (id, "*".to_owned()))); self.note(&noted).is_some() })
    }

    /// Everything in the queue, with what is uncertain noted first.
    pub fn queued(&self) -> Option<Vec<wire::Queued>> {
        let _one = NOTING.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let output = fixed(QUEUE, ("", ""), false).filter(|(done, _)| *done)?.1;
        let mut found = queued_in(&output)?;
        let there: BTreeSet<&str> = found.iter().map(|one| one.message.as_str()).collect();
        let mut noted = self.noted()?;
        noted.retain(|(id, _)| there.contains(id.as_str()));
        for one in &found { for recipient in one.recipients.iter().filter(|recipient| !recipient.certain) { noted.insert((one.message.clone(), hash(&recipient.address))); } }
        self.note(&noted)?;
        for one in &mut found {
            let whole = noted.contains(&(one.message.clone(), "*".to_owned()));
            for recipient in &mut one.recipients { recipient.certain = !whole && !noted.contains(&(one.message.clone(), hash(&recipient.address))); }
        }
        Some(found)
    }
}

/// The messages in what `postqueue -j` prints, one JSON object for each. None: a line can not be read.
fn queued_in(output: &[u8]) -> Option<Vec<wire::Queued>> {
    std::str::from_utf8(output).ok()?.lines().map(|line| {
        let message: serde_json::Value = serde_json::from_str(line).ok()?;
        let recipients = message["recipients"].as_array()?.iter().map(|one| Some(wire::Outstanding { address: one["address"].as_str()?.to_owned(),
            certain: !one["delay_reason"].as_str().unwrap_or_default().contains(MAY_HAVE) })).collect::<Option<Vec<_>>>()?;
        let id = message["queue_id"].as_str().filter(|id| wire::is_message(id))?;
        Some(wire::Queued { message: id.to_owned(), on_hold: message["queue_name"].as_str()? == "hold", arrived: message["arrival_time"].as_i64()?, sender: message["sender"].as_str()?.to_owned(), recipients })
    }).collect()
}

fn one(command: &[&str], message: &str) -> Option<Vec<u8>> {
    let mut whole = command.to_vec();
    whole.push(message);
    fixed(&whole, ("", ""), false).filter(|(done, _)| *done).map(|(_, output)| output)
}
/// The message as the transport would send it, with network line ends.
pub fn message(id: &str) -> Result<String, Why> {
    let text = one(MESSAGE, id).filter(|text| !text.is_empty()).ok_or(Why::Failed)?;
    if text.len() > MESSAGE_BYTES_MOST { return Err(Why::Unsafe) }
    let mut network = Vec::with_capacity(text.len() + text.len() / 32);
    for line in text.split_inclusive(|byte| *byte == b'\n') {
        let bare = line.strip_suffix(b"\n").unwrap_or(line);
        network.extend_from_slice(bare.strip_suffix(b"\r").unwrap_or(bare));
        network.extend_from_slice(b"\r\n");
    }
    Ok(STANDARD.encode(network))
}
impl Volume {
    /// On hold: no attempt is made and it does not expire. The same message by its identifier and its arrival, because
    /// the transport can use an identifier again. One that is not there any more is not held.
    pub fn hold(&self, id: &str, arrived: i64) -> Result<(), Why> {
        let there = |found: Vec<wire::Queued>| found.into_iter().find(|one| one.message == id && one.arrived == arrived);
        let found = self.queued().and_then(there).ok_or(Why::NotStaged)?;
        if found.on_hold { return Ok(()) }
        one(HOLD_ONE, id).ok_or(Why::Failed)?;
        if self.queued().and_then(there).is_some_and(|one| one.on_hold) { Ok(()) } else { Err(Why::Failed) }
    }
    pub fn remove(&self, id: &str, arrived: i64) -> Result<(), Why> {
        let there = |found: &[wire::Queued]| found.iter().any(|one| one.message == id && one.arrived == arrived);
        if !there(&self.queued().ok_or(Why::Failed)?) { return Ok(()) }
        one(REMOVE_ONE, id).ok_or(Why::Failed)?;
        if there(&self.queued().ok_or(Why::Failed)?) { Err(Why::Failed) } else { Ok(()) }
    }
}

// ---------------------------------------------------------------- the store of the target

/// One message to one mailbox of this store, as its transport delivers it: LMTP on the store's own port. `No`: the
/// store certainly has not taken it. `Unknown`: the message was sent whole and no answer came.
pub fn deliver(mailbox: &str, sender: &str, content: &str) -> Result<wire::Delivered, Why> {
    let message = STANDARD.decode(content).map_err(|_| Why::Malformed)?;
    if !wire::is_mailbox(mailbox) || !wire::is_sender(sender) || !message.ends_with(b"\r\n") { return Err(Why::Malformed) }
    let Ok(stream) = TcpStream::connect_timeout(&([127, 0, 0, 1], DOVECOT_LMTP).into(), Duration::from_secs(10)) else { return Ok(wire::Delivered::No) };
    let limited = |seconds| stream.set_read_timeout(Some(Duration::from_secs(seconds))).and_then(|_| stream.set_write_timeout(Some(Duration::from_secs(seconds)))).map_err(|_| Why::Failed);
    limited(30)?;
    let mut lines = BufReader::new(stream.try_clone().map_err(|_| Why::Failed)?);
    let mut answer = || -> Option<u16> {
        loop {
            let mut line = String::new();
            if lines.by_ref().take(4096).read_line(&mut line).ok()? == 0 { return None }
            let code = line.get(..3)?.parse().ok()?;
            if line.as_bytes().get(3) != Some(&b'-') { return Some(code) }
        }
    };
    let mut out = &stream;
    if answer() != Some(220) { return Ok(wire::Delivered::No) }
    for (command, expected) in [("LHLO localhost\r\n".to_owned(), 250), (format!("MAIL FROM:<{sender}>\r\n"), 250), (format!("RCPT TO:<{mailbox}@{}>\r\n", wire::INTERNAL_DOMAIN), 250), ("DATA\r\n".to_owned(), 354)] {
        if out.write_all(command.as_bytes()).is_err() || answer() != Some(expected) { return Ok(wire::Delivered::No) }
    }
    let mut body = Vec::with_capacity(message.len() + 64);
    for line in message.split_inclusive(|byte| *byte == b'\n') {
        if line.first() == Some(&b'.') { body.push(b'.') }
        body.extend_from_slice(line);
    }
    // Until the last line is sent the store can not have taken it.
    if out.write_all(&body).is_err() { return Ok(wire::Delivered::No) }
    limited(120)?;
    if out.write_all(b".\r\n").is_err() { return Ok(wire::Delivered::Unknown) }
    Ok(match answer() { Some(code) if (200..300).contains(&code) => wire::Delivered::Accepted, Some(_) => wire::Delivered::No, None => wire::Delivered::Unknown })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_recipient_whose_delivery_may_have_happened_is_read_as_uncertain_and_a_strange_line_is_not_left_out() {
        let line = |reason: &str| format!("{{\"queue_name\": \"deferred\", \"queue_id\": \"4bXq\", \"arrival_time\": 1798384362, \"message_size\": 313, \"forced_expire\": false, \"sender\": \"a@b.test\", \"recipients\": [{{\"address\": \"p@x.test\", \"delay_reason\": \"{reason}\"}}, {{\"address\": \"q@x.test\"}}]}}\n");
        let found = queued_in(line("lost connection with peer.test[192.0.2.25] while sending end of data -- message may be sent more than once").as_bytes()).expect("one message");
        assert_eq!((found[0].recipients[0].certain, found[0].recipients[1].certain, found[0].on_hold, found[0].arrived), (false, true, false, 1_798_384_362));
        assert!(queued_in(line("Connection refused").as_bytes()).expect("one message")[0].recipients[0].certain);
        assert_eq!(queued_in(b""), Some(Vec::new()));
        for strange in ["postqueue: warning\n", "{}\n", "{\"queue_name\": \"active\", \"queue_id\": \"../x\", \"arrival_time\": 1, \"sender\": \"\", \"recipients\": []}\n"] { assert_eq!(queued_in(strange.as_bytes()), None, "{strange}"); }
    }
}
