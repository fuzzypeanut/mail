//! Bounded MIME parsing, HTML sanitization and outgoing message construction.

use std::{borrow::Cow, collections::HashMap, sync::{Arc, Mutex}};
use mail_parser::{Message, MessageParser};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use crate::headers;

pub const MAX_MESSAGE_BYTES: usize = 50 * 1024 * 1024;
pub const MAX_INDEX_TEXT: usize = 64 * 1024;
const MAX_HTML: usize = 2 * 1024 * 1024;
/// What stands in the place of a message whose headers are over the limits. The message itself is its only attachment.
pub const NOT_SHOWN: &str = "This message can't be shown, because its header is too large. You can download it as a file, move it or delete it.";

/// A message in a message is read only as it is. One that is encoded, which RFC 2046 forbids, is a file like others, so that
/// the limits for headers hold in every depth.
pub fn parser() -> MessageParser { MessageParser::new().max_depth(12).max_parts(400).max_encoded_nesting(0) }

/// None if it is too large, or if a header in it is over the limits (`headers`).
pub fn parse(raw: &[u8]) -> Option<Message<'_>> {
    if raw.len() > MAX_MESSAGE_BYTES || !headers::fit(raw) { return None }
    parser().parse(raw)
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Mailbox { #[serde(default)] pub name: String, pub address: String }

fn mailboxes(list: Option<mail_parser::AddressList<'_>>) -> Vec<Mailbox> {
    list.map(|list| list.mailboxes().filter_map(|m| m.address().map(|a| Mailbox {
        name: clean_line(m.name().unwrap_or_default(), 200), address: clean_line(a, 254),
    })).take(500).collect()).unwrap_or_default()
}

/// An identifier as Mail stores it. Every value that comes from a message goes through this function, `clean_line` or
/// `clean_text` before it is stored: the database takes no null character, and an index takes no more than 2704 bytes.
fn clean_id(id: &str) -> String {
    let id = clean_line(id.trim_matches(['<', '>', ' ']), ID);
    id[..id.floor_char_boundary(ID)].to_owned()
}

/// The most bytes of a Message-ID, and so of what names a conversation.
const ID: usize = 900;
/// The most bytes of the recipients of one message that are kept for lists, rules and the search. Reading the message shows all.
const RECIPIENTS: usize = 64 * 1024;

/// Text of several lines without null characters, in at most `max` bytes.
fn clean_text(text: &str, max: usize) -> String {
    text[..text.floor_char_boundary(max)].replace('\0', "")
}

/// Recipients as they are stored: `{"to": […], "cc": […]}`. They stay this text wherever nobody has to look into them, since as
/// JSON values short addresses take twenty times as much memory.
pub type Recipients = Box<sqlx::types::JsonRawValue>;

pub fn no_recipients() -> Recipients { stored_recipients(&[], &[]) }

fn stored_recipients(to: &[Mailbox], cc: &[Mailbox]) -> Recipients {
    #[derive(Serialize)]
    struct Both<'a> { to: &'a [Mailbox], cc: &'a [Mailbox] }
    // Both are text, which always can be written.
    serde_json::to_string(&Both { to, cc }).and_then(sqlx::types::JsonRawValue::from_string).unwrap_or_else(|_| sqlx::types::JsonRawValue::NULL.to_owned())
}

/// The first recipients, To before Cc, as far as there is room for them.
fn recipients(to: Vec<Mailbox>, cc: Vec<Mailbox>) -> Recipients {
    let mut left = RECIPIENTS;
    let mut fitting = |list: Vec<Mailbox>| list.into_iter().take_while(|m| {
        // As the database writes it, with quotation marks and backslashes marked.
        let size = serde_json::to_string(m).map_or(usize::MAX, |text| text.len() + 8);
        let fits = size <= left;
        left = if fits { left - size } else { 0 };
        fits
    }).collect::<Vec<_>>();
    let to = fitting(to);
    stored_recipients(&to, &fitting(cc))
}

pub fn clean_line(value: &str, max: usize) -> String {
    value.chars().filter(|c| !c.is_control()).take(max).collect::<String>().trim().to_owned()
}

pub struct Summary {
    pub message_id: Option<String>,
    pub in_reply_to: Option<String>,
    pub refs: Vec<String>,
    pub subject: String,
    pub from: Mailbox,
    pub recipients: Recipients,
    pub sent_at: Option<chrono::DateTime<chrono::Utc>>,
    pub has_attachments: bool,
}

/// Summarize a header block (or full message) for listing and threading.
pub fn summarize(raw: &[u8]) -> Summary {
    let parsed = parser().parse_headers(headers::readable(raw).0);
    let Some(message) = parsed.as_ref() else {
        return Summary { message_id: None, in_reply_to: None, refs: Vec::new(), subject: String::new(), from: Mailbox::default(),
            recipients: no_recipients(), sent_at: None, has_attachments: false };
    };
    // The first author with an address as blocking and rules read it, else whatever stands first.
    let authors = authors(message);
    let from = authors.iter().find_map(|(name, text)| first_address(text).map(|address| Mailbox { name: clean_line(name, 200), address }))
        .or_else(|| authors.first().map(|(name, text)| Mailbox { name: clean_line(name, 200), address: clean_line(text, 254) })).unwrap_or_default();
    let refs: Vec<String> = message.references().map(|list| list.iter().map(clean_id).filter(|s| !s.is_empty()).take(50).collect()).unwrap_or_default();
    let has_attachments = message.content_type().is_some_and(|ct| ct.ctype().eq_ignore_ascii_case("multipart")
        && ct.subtype().is_some_and(|s| s.eq_ignore_ascii_case("mixed")));
    Summary {
        message_id: message.message_id().map(clean_id).filter(|s| !s.is_empty()),
        in_reply_to: message.in_reply_to().and_then(|list| list.first().map(clean_id)).filter(|s| !s.is_empty()),
        refs,
        subject: clean_line(message.subject().unwrap_or_default(), 998),
        from,
        recipients: recipients(mailboxes(message.to()), mailboxes(message.cc())),
        sent_at: message.date().and_then(|d| chrono::DateTime::parse_from_rfc3339(&d.to_rfc3339()).ok()).map(|d| d.with_timezone(&chrono::Utc)),
        has_attachments,
    }
}

/// The text of every author in every From field of a header block (or full message), each to be read with `addresses`. A
/// message can name several authors, and blocking (PRD 0067 B-2) must see all of them, so none is shortened. Of a header over
/// the limits these are the first; such a message is never handled as if all of them were known (`headers::whole`).
pub fn senders(raw: &[u8]) -> Vec<String> {
    parser().parse_headers(headers::readable(raw).0).map(|message| authors(&message).into_iter().map(|(_, text)| text).collect()).unwrap_or_default()
}

/// How much of a From field is read again as it is when no address was found in it, and the longest author without an
/// address that is kept. No honest one is that long, and reading takes time.
const REREAD: usize = 64 * 1024;

/// An @, or a character that is shown as one.
fn is_at(c: char) -> bool { matches!(c, '@' | '\u{ff20}' | '\u{fe6b}') }

/// Name and address text of every author. The parser reads each field as it is and, if it has comments or white space
/// around an @, once more without them: a@, folded before the domain, is otherwise an address without a domain. An author
/// with no address, whose name holds an @, is that name: a client shows it as the sender. A name beside an address is
/// only a name, whatever it says. If a field gives no address, the field itself is one more author.
fn authors(message: &Message<'_>) -> Vec<(String, String)> {
    fn read(list: Option<mail_parser::AddressList<'_>>) -> Vec<(String, String)> {
        list.map(|list| list.mailboxes().filter_map(|m| {
            let name = m.name().unwrap_or_default();
            let text = m.address().filter(|a| !a.trim().is_empty()).or_else(|| name.contains(is_at).then_some(name))?;
            Some((name.to_owned(), text.to_owned()))
        }).take(headers::AUTHORS).collect()).unwrap_or_default()
    }
    let readable = |found: &[(String, String)]| found.iter().any(|(_, text)| !addresses(text).is_empty());
    if !headers::authors_fit(message) {
        // Over the limits: the first authors of every field, and the start of a field that gives no address.
        let mut found = Vec::new();
        for header in message.headers().all(mail_parser::HeaderName::From) {
            let mut here = read(header.value().as_address());
            let raw = header.raw_value().trim_ascii_start();
            let raw = String::from_utf8_lossy(&raw[..raw.len().min(REREAD)]);
            if raw.contains(is_at) && !readable(&here) { here.push((String::new(), raw[..raw.floor_char_boundary(REREAD)].to_owned())) }
            found.append(&mut here);
            if found.len() >= headers::AUTHORS { break }
        }
        found.truncate(headers::AUTHORS);
        return found;
    }
    let mut found = Vec::new();
    for header in message.headers().all(mail_parser::HeaderName::From) {
        let mut raw = String::from_utf8_lossy(header.raw_value());
        let mut here = read(header.value().as_address());
        let guarded = guarded(&raw);
        if let Some((value, _)) = &guarded && let Some(message) = parser().parse_headers(format!("From: {}\r\n\r\n", value.trim()).as_bytes()) {
            here = read(message.from());
            raw = value.clone().into();
        }
        let relaxed = relaxed(&raw);
        if let Some(value) = &relaxed && let Some(message) = parser().parse_headers(format!("From: {value}\r\n\r\n").as_bytes()) {
            let mut again = read(message.from());
            if here.iter().any(|(_, text)| text.contains('@') && addresses(text).iter().all(|s| s.local.is_empty())) { std::mem::swap(&mut here, &mut again) }
            here.append(&mut again);
        }
        if raw.contains(is_at) && !readable(&here) {
            let mut text = relaxed.unwrap_or_else(|| raw.into_owned()).trim_start().to_owned();
            text.truncate(text.floor_char_boundary(REREAD));
            here.push((String::new(), text));
        }
        if let Some((_, stands)) = guarded {
            for (name, text) in &mut here { for (plain, stand) in stands { *name = name.replace(stand, &plain.to_string()); *text = text.replace(stand, &plain.to_string()) } }
        }
        found.append(&mut here);
    }
    // Each once. A domain alone says nothing more than an address in it.
    let read: Vec<Vec<Sender>> = found.iter().map(|(_, text)| addresses(text)).collect();
    let whole: std::collections::HashSet<&str> = read.iter().flatten().filter(|s| !s.local.is_empty()).map(|s| s.host.as_str()).collect();
    let (mut seen, mut unread, mut at) = (std::collections::HashSet::new(), std::collections::HashSet::new(), 0);
    found.retain(|(_, text)| {
        let read = &read[at];
        at += 1;
        if read.is_empty() { return text.len() <= REREAD && unread.insert(text.clone()) }
        !read.iter().all(|s| s.local.is_empty() && whole.contains(s.host.as_str())) && seen.insert(read.clone())
    });
    found
}

/// The end of the quoted string or comment that starts at `start`, after its closing character. None if it is not closed.
fn closed(text: &[char], start: usize) -> Option<usize> {
    let comment = text[start] == '(';
    let (mut depth, mut at) = (1usize, start + 1);
    while let Some(&c) = text.get(at) {
        match c {
            '\\' => at += 1,
            '(' if comment => depth += 1,
            ')' if comment => { depth -= 1; if depth == 0 { return Some(at + 1) } }
            '"' if !comment => return Some(at + 1),
            _ => {}
        }
        at += 1;
    }
    None
}

/// A text without its control characters, except white space. The backslash that escapes one goes with it: it would
/// otherwise escape the character after it, which can be the quotation mark that closes a quoted string.
fn without_controls(text: &str) -> Vec<char> {
    let (mut out, mut chars) = (Vec::with_capacity(text.len()), text.chars().peekable());
    while let Some(c) = chars.next() {
        if c == '\\' && let Some(next) = chars.next_if(|c| !c.is_control()) { out.extend([c, next]) }
        else if (c == '\\' && chars.peek().is_none()) || (c != '\\' && (c.is_whitespace() || !c.is_control())) { out.push(c) }
    }
    out
}

/// A From field without its comments and without white space around an @, both outside quoted strings. None if it has
/// neither. A quoted string or comment that is not closed is ordinary text, and is looked for only once; the parenthesis of
/// such a comment right after an @ is left out, because the domain follows it.
fn relaxed(value: &str) -> Option<String> {
    let text = without_controls(value);
    let (mut out, mut space, mut changed, mut at) = (String::new(), false, false, 0);
    let (mut quotes, mut comments) = (true, true);
    while let Some(&c) = text.get(at) {
        let end = match c {
            '"' if quotes => { let end = closed(&text, at); quotes = end.is_some(); end }
            '(' if comments => { let end = closed(&text, at); comments = end.is_some(); end }
            _ => None,
        };
        if c == '(' && end.is_none() && out.ends_with('@') {
            changed = true;
        } else if c.is_whitespace() || (c == '(' && end.is_some()) {
            (space, changed) = (true, changed || c == '(');
        } else {
            if std::mem::take(&mut space) {
                if c == '@' || out.ends_with('@') { changed = true } else { out.push(' ') }
            }
            out.extend(text[at..end.unwrap_or(at + 1)].iter().filter(|c| !matches!(c, '\r' | '\n')));
        }
        at = end.unwrap_or(at + 1);
    }
    changed.then_some(out)
}

/// A From field with <, >, (, ) and = replaced in every quoted string that is a local part. To the parser they end an address,
/// start a comment or begin an encoded word (=?) also in a quoted string, and what is left can look like somebody else's
/// address. With it, the characters that stand for the five: the first ones for private use that the field doesn't hold, so that nothing a sender writes is
/// taken for them. The parser also drops white space at the end of a folded line. The backslash that escapes it there would
/// escape what follows, so a space replaces it. None if there is nothing to replace.
fn guarded(value: &str) -> Option<(String, [(char, char); 5])> {
    if !value.contains('"') || !value.contains(['<', '>', '(', ')', '=', '\\']) { return None }
    let private = |c: &char| matches!(c, '\u{e000}'..='\u{f8ff}' | '\u{f0000}'..='\u{10ffff}');
    let used: std::collections::HashSet<char> = value.chars().filter(private).collect();
    let mut free = ('\u{e000}'..='\u{f8ff}').chain('\u{f0000}'..='\u{ffffd}').chain('\u{100000}'..='\u{10fffd}').filter(|c| !used.contains(c));
    let stands = [('<', free.next()?), ('>', free.next()?), ('(', free.next()?), (')', free.next()?), ('=', free.next()?)];
    let mut text: Vec<char> = value.chars().collect();
    let (mut at, mut quotes, mut comments, mut changed) = (0, true, true, false);
    // The quoted string that an @ would make a local part: only white space and comments came after it.
    let mut last: Option<(usize, usize)> = None;
    while let Some(&c) = text.get(at) {
        let end = match c {
            '"' if quotes => { let end = closed(&text, at); quotes = end.is_some(); end }
            '(' if comments => { let end = closed(&text, at); comments = end.is_some(); end }
            _ => None,
        };
        match (c, end) {
            ('"', Some(end)) => last = Some((at, end)),
            ('(', Some(_)) => {}
            ('@', _) => if let Some((from, to)) = last.take() {
                let (mut escaped, mut spaces) = (false, Vec::new());
                for at in from..to {
                    if let Some((_, stand)) = stands.iter().find(|(plain, _)| *plain == text[at]) { (text[at], changed) = (*stand, true) }
                    if escaped && matches!(text[at], ' ' | '\t') { spaces.push(at) }
                    escaped = !escaped && text[at] == '\\';
                }
                // From the end: several can stand before one line break. `next` is where the white space after the escape ends.
                let mut next = to;
                for at in spaces.into_iter().rev() {
                    let end = at + text[at..next].iter().take_while(|c| matches!(c, ' ' | '\t')).count();
                    if end < to && (matches!(text[end], '\r' | '\n') || (end == next && text[end] == ' ')) { (text[at - 1], changed) = (' ', true) }
                    next = at - 1;
                }
            },
            _ if c.is_whitespace() => {}
            _ => last = None,
        }
        at = end.unwrap_or(at + 1);
    }
    changed.then(|| (text.into_iter().collect(), stands))
}

/// An address as blocking, rules and the check of a sender compare it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Sender {
    /// Without quotation marks if they were not needed, and without what can stand before an address, such as < or mailto:.
    /// Empty if there is none or it can't be read: the domain counts all the same.
    pub local: String,
    pub quoted: bool,
    /// Up to the first character that can't be in a domain.
    pub host: String,
    /// The host as written, if `host` is only the start of it: an invalid name below a blocked domain is still below it.
    pub written: Option<String>,
}

fn in_host(c: char) -> bool { c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') || (!c.is_ascii() && !c.is_whitespace()) }

/// The addresses in the text of one author (or in what an administrator entered). Usually one. A sender can write
/// anything, so this reads what a person would see: white space around the @ and around the dots of the domain does not
/// count, and more than one address in the text are all read. An @ in a quoted string separates nothing. The work grows
/// only with the length of the text. If it has no @, a character that is shown as one is read as one, and if every @ is
/// in a quoted string, the quotation marks are ordinary characters.
pub fn addresses(text: &str) -> Vec<Sender> {
    let (found, outside) = read_addresses(text, true);
    if outside || !text.contains('@') { found } else { read_addresses(text, false).0 }
}

/// The addresses, and whether an @ stands outside a quoted string.
fn read_addresses(text: &str, quotes: bool) -> (Vec<Sender>, bool) {
    let real = text.contains('@');
    let text: Vec<char> = without_controls(text).into_iter().map(|c| if !real && is_at(c) { '@' } else { c }).collect();
    // The words, each a list of (character, inside a quoted string), and which of them start after a comma or semicolon.
    let mut words: Vec<Vec<(char, bool)>> = vec![Vec::new()];
    let mut starts: Vec<usize> = Vec::new();
    let (mut at, mut quotes, mut host) = (0, quotes, false);
    while let Some(&c) = text.get(at) {
        let word = words.last_mut().expect("a word");
        if c == '"' && quotes {
            if let Some(end) = closed(&text, at) {
                word.extend(text[at..end].iter().map(|c| (*c, true)));
                at = end;
                continue;
            }
            quotes = false;
        }
        if c.is_whitespace() {
            while text.get(at).is_some_and(|c| c.is_whitespace()) { at += 1 }
            let last = word.last().copied();
            let next = text.get(at).copied();
            let joined = last == Some(('@', false)) || next == Some('@') || (host && (last == Some(('.', false)) || next == Some('.'))
                && !text[at..].iter().take_while(|c| !c.is_whitespace()).any(|c| *c == '@'));
            if !joined { words.push(Vec::new()); host = false }
            continue;
        }
        if matches!(c, ',' | ';') {
            if !word.is_empty() { words.push(Vec::new()) }
            starts.push(words.len() - 1);
            host = false;
        } else { word.push((c, false)); host |= c == '@' }
        at += 1;
    }
    let outside = words.iter().any(|word| word.contains(&('@', false)));
    let mut found = Vec::new();
    for (index, word) in words.iter().enumerate() {
        let parts: Vec<&[(char, bool)]> = word.split(|c| *c == ('@', false)).collect();
        // The hosts of a source route (@relay.example:a@b.example) are not authors.
        found.extend(parts.windows(2).enumerate().filter_map(|(at, pair)| {
            // White space can't be in a domain either: the words that follow, up to the next address, are part of what was written.
            let rest: String = if at + 2 < parts.len() { String::new() } else {
                words[index + 1..].iter().enumerate().take_while(|(n, word)| starts.binary_search(&(index + 1 + n)).is_err() && !word.contains(&('@', false)))
                    .flat_map(|(_, word)| std::iter::once(' ').chain(word.iter().map(|c| c.0))).collect()
            };
            sender(pair[0], pair[1], &rest)
            .filter(|s| !s.local.is_empty() || at + 2 == parts.len() || !pair[1].contains(&(':', false)))
        }));
    }
    (found, outside)
}

/// What stands in a quoted string: a backslash takes the next character as it is, also another backslash.
fn unescaped(inner: &str) -> String {
    let mut chars = inner.chars();
    std::iter::from_fn(|| chars.next().map(|c| if c == '\\' { chars.next().unwrap_or(c) } else { c })).collect()
}

fn sender(local: &[(char, bool)], host: &[(char, bool)], rest: &str) -> Option<Sender> {
    let local = &local[local.iter().rposition(|c| *c == (':', false)).map_or(0, |at| at + 1)..];
    let mut local = &local[local.iter().position(|c| c.1 || !matches!(c.0, '<' | '>' | '(' | ')' | '[' | ']' | '"')).unwrap_or(local.len())..];
    let host: String = host.iter().map(|c| c.0).chain(rest.chars()).skip_while(|c| !in_host(*c) || *c == '.').collect();
    let end = host.find(|c| !in_host(c)).unwrap_or(host.len());
    if host[end..].starts_with('\'') && let [('\'', false), rest @ ..] = local && !rest.is_empty() { local = rest }
    let name = host[..end].trim_end_matches('.');
    if name.is_empty() { return None }
    let mut text: String = local.iter().map(|c| c.0).collect();
    let mut quoted = false;
    if local.iter().all(|c| c.1) && let Some(inner) = text.strip_prefix('"').and_then(|t| t.strip_suffix('"')) {
        let inner = unescaped(inner);
        if !inner.is_empty() && !inner.contains(|c: char| c.is_whitespace() || matches!(c, '@' | '"')) { (text, quoted) = (inner, true) }
    }
    Some(Sender { local: text, quoted, host: name.to_owned(), written: (end < host.len()).then(|| host.clone()) })
}

/// The first address in the text of an author, as it is stored, shown and compared by rules, in at most 254 characters.
/// If it is longer, the local part is shortened and never the domain, which is what a rule or a person looks for.
pub fn first_address(text: &str) -> Option<String> {
    let found = addresses(text);
    let first = found.iter().find(|s| !s.local.is_empty()).or_else(|| found.first())?;
    let host = clean_line(&first.host, 252);
    let local = clean_line(&first.local, 253 - host.chars().count());
    Some(format!("{local}@{host}"))
}

/// The fields in which copies of one message must agree: everything about it that Mail shows or acts on. Not among them are
/// Bcc, which only the sender's copy has, and what servers add on delivery.
const COMPARED: [&str; 16] = ["from", "sender", "reply-to", "to", "cc", "subject", "date", "message-id", "in-reply-to", "references", "list-unsubscribe",
    "content-type", "content-transfer-encoding", "content-disposition", "content-id", "mime-version"];

/// A digest of what a message says, equal for the copies of one message in different folders. It is taken from the parts as
/// they are read for showing them, so two messages that show something else have another digest. A copy in Sent lacks the
/// fields that servers add on delivery and has its own multipart boundaries, so neither counts, nor do line endings and
/// empty lines at the end of the text that is shown. Of everything else, such as an attachment, every decoded byte counts.
/// None if the message is damaged: then what it says is not certain enough to compare.
pub fn digest(raw: &[u8]) -> Option<[u8; 32]> {
    use sha2::Digest;
    let message = parse(raw)?;
    let mut hash = sha2::Sha256::new();
    let mut add = |kind: u8, bytes: &[u8]| { hash.update([kind]); hash.update((bytes.len() as u64).to_be_bytes()); hash.update(bytes) };
    for (index, part) in message.parts().enumerate() {
        if part.has_problems() { return None }
        add(b'p', format!("{:?} {:?} {}", part.id(), part.parent().map(|p| p.id()), part.is_multipart()).as_bytes());
        let mut fields: Vec<(String, Vec<u8>)> = part.headers().iter().map(|field| {
            let words: Vec<&[u8]> = field.raw_value().split(u8::is_ascii_whitespace).filter(|word| !word.is_empty()).collect();
            (field.raw_name().trim().to_ascii_lowercase(), words.join(&b' '))
        }).collect();
        if index == 0 {
            fields.retain(|(name, _)| COMPARED.contains(&name.as_str()));
            // Servers may write the fields in another order. Fields of one name keep theirs.
            fields.sort_by(|a, b| a.0.cmp(&b.0));
        }
        for (name, mut value) in fields {
            // A boundary has at most 70 characters (RFC 2046, section 5.1.1). A longer one counts as written: looking for it would
            // take time in proportion to both lengths.
            if let Some(boundary) = part.boundary().filter(|b| (1..=70).contains(&b.len()) && name == "content-type") {
                // Only if there is no doubt which text the boundary is; otherwise it counts as written.
                let places: Vec<usize> = value.windows(boundary.len()).enumerate().filter(|(_, w)| *w == boundary.as_bytes()).map(|(at, _)| at).take(2).collect();
                if let [at] = places[..] { value.splice(at..at + boundary.len(), *b"\0"); }
            }
            add(b'n', name.as_bytes());
            add(b'v', &value);
        }
        if part.is_multipart() { continue }
        if !(part.is_text() && (part.in_text_body() || part.in_html_body()) && part.message().id() == message.root().id()) {
            if part.is_message() { add(b'm', part.raw_body()) } else { add(b'a', &part.decoded()) }
            continue;
        }
        let mut empty = 0u64;
        for line in part.raw_body().split(|b| *b == b'\n') {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.is_empty() { empty += 1; continue }
            if empty > 0 { add(b'e', &std::mem::take(&mut empty).to_be_bytes()) }
            add(b'l', line);
        }
    }
    Some(hash.finalize().into())
}

/// Thread key from the root of the reference chain within an account.
pub fn thread_key(summary: &Summary, fallback: &str) -> String {
    summary.refs.first().cloned().or_else(|| summary.in_reply_to.clone()).or_else(|| summary.message_id.clone())
        .unwrap_or_else(|| fallback.to_owned())
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Attachment { pub index: usize, pub name: String, pub content_type: String, pub size: usize, pub inline: bool, pub content_id: Option<String> }

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Image { pub index: usize, pub source: &'static str, #[serde(skip_serializing_if = "Option::is_none")] pub attachment: Option<usize> }

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct View {
    pub html: Option<String>,
    pub text: String,
    pub images: Vec<Image>,
    pub remote_blocked: usize,
    pub attachments: Vec<Attachment>,
    pub reply_to: Vec<Mailbox>,
    pub to: Vec<Mailbox>,
    pub cc: Vec<Mailbox>,
    pub bcc: Vec<Mailbox>,
    pub list_unsubscribe: Option<String>,
    pub invitation: Option<Value>,
}

pub fn attachments(message: &Message<'_>) -> Vec<Attachment> {
    message.attachments().enumerate().take(200).map(|(index, part)| {
        let content_type = part.content_type().map(|ct| format!("{}/{}", ct.ctype(), ct.subtype().unwrap_or("octet-stream")).to_ascii_lowercase())
            .unwrap_or_else(|| "application/octet-stream".into());
        let name = part.attachment_name().map(|n| safe_filename(n)).unwrap_or_else(|| {
            if content_type.starts_with("message/") { "message.eml".into() } else { format!("attachment-{}", index + 1) }
        });
        Attachment { index, name, content_type, size: part.decoded_len(), inline: part.is_inline() && part.content_id().is_some(),
            content_id: part.content_id().map(|c| clean_id(c)) }
    }).collect()
}

pub fn safe_filename(name: &str) -> String {
    let cleaned: String = name.chars().filter(|c| !c.is_control() && !matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')).take(200).collect();
    let trimmed = cleaned.trim().trim_start_matches('.').to_owned();
    if trimmed.is_empty() { "attachment".into() } else { trimmed }
}

pub fn attachment_bytes<'a>(message: &'a Message<'_>, index: usize) -> Option<(Attachment, Cow<'a, [u8]>)> {
    let info = attachments(message).into_iter().nth(index)?;
    let part = message.attachments().nth(index)?;
    let bytes = match part.nested().filter(|_| part.is_message()) { Some(nested) => Cow::Owned(nested.raw().to_vec()), None => part.decoded() };
    Some((info, bytes))
}

pub fn sanitize_css(css: &str) -> Option<String> {
    let mut kept = Vec::new();
    for declaration in css.split(';').take(64) {
        let lower = declaration.to_ascii_lowercase();
        let compact: String = lower.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.is_empty() || compact.contains("url(") || compact.contains("expression(") || compact.contains("@import")
            || compact.contains("behavior") || compact.contains("-moz-binding") || compact.contains("\\") || compact.contains("image-set(")
            || compact.starts_with("position:fixed") || compact.starts_with("position:sticky") || compact.contains("</") {
            continue;
        }
        kept.push(declaration.trim().to_owned());
    }
    let joined = kept.join("; ");
    (!joined.is_empty() && joined.len() <= 4000).then_some(joined)
}

pub struct Sanitized { pub html: String, pub images: Vec<Image>, pub remote_blocked: usize, pub remote_urls: Vec<String> }

/// Sanitize untrusted HTML into an inert fragment. Styles move to `data-fp-style` for CSSOM application,
/// images lose their sources and receive `data-fp-image` indexes resolved by the client on demand. None if it exceeds the
/// bounds (`html::bounded`): then the message is shown as text.
pub fn sanitize(html: &str, inline: &HashMap<String, usize>) -> Option<Sanitized> {
    let html = if html.len() > MAX_HTML { &html[..html.floor_char_boundary(MAX_HTML)] } else { html };
    if !crate::html::bounded(html) { return None }
    let state = Arc::new(Mutex::new((Vec::<Image>::new(), Vec::<String>::new(), 0usize)));
    // First pass: ammonia with styles and image sources captured by the attribute filter.
    let capture = state.clone();
    let inline = inline.clone();
    let mut builder = ammonia::Builder::default();
    builder
        .add_tags(["font", "center"])
        .add_generic_attributes(["style", "align", "valign", "width", "height", "bgcolor", "color", "border",
            "cellpadding", "cellspacing", "dir", "lang", "title", "colspan", "rowspan"])
        .add_tag_attributes("font", ["face", "size"])
        .url_schemes(["http", "https", "mailto", "cid"].into_iter().collect())
        .link_rel(Some("noopener noreferrer"))
        .set_tag_attribute_value("a", "target", "_blank")
        .attribute_filter(move |element, attribute, value| {
            match (element, attribute) {
                (_, "style") => sanitize_css(value).map(Cow::Owned),
                ("img", "src") => {
                    let mut guard = capture.lock().ok()?;
                    let index = guard.0.len();
                    if index >= 200 { return None }
                    let trimmed = value.trim();
                    if let Some(cid) = trimmed.strip_prefix("cid:") {
                        let attachment = inline.get(&clean_id(cid)).copied();
                        guard.0.push(Image { index, source: if attachment.is_some() { "inline" } else { "missing" }, attachment });
                    } else if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
                        guard.0.push(Image { index, source: "remote", attachment: None });
                        guard.1.push(trimmed.chars().take(2048).collect());
                        guard.2 += 1;
                    } else {
                        guard.0.push(Image { index, source: "missing", attachment: None });
                    }
                    Some(Cow::Owned(format!("fp-image:{index}")))
                }
                ("a", "href") => {
                    let lower = value.trim().to_ascii_lowercase();
                    (lower.starts_with("https://") || lower.starts_with("http://") || lower.starts_with("mailto:")).then(|| Cow::Borrowed(value))
                }
                (_, "background") => None,
                _ => Some(Cow::Borrowed(value)),
            }
        });
    let cleaned = builder.clean(html).to_string();
    // Second pass: rename the remaining dangerous-in-CSP attributes to inert data attributes.
    let cleaned = rename_in_tags(&cleaned);
    let (images, remote_urls, remote_blocked) = std::mem::take(&mut *state.lock().expect("sanitizer state"));
    Some(Sanitized { html: cleaned, images, remote_blocked, remote_urls })
}

/// Rename `style` and image `src` attributes only inside start tags. Serialized attribute values
/// never contain a raw quote, so quote tracking reliably separates markup from text.
fn rename_in_tags(html: &str) -> String {
    let mut out = String::with_capacity(html.len() + 64);
    let (mut in_tag, mut quoted) = (false, false);
    let mut rest = html;
    while let Some(ch) = rest.chars().next() {
        if in_tag && !quoted {
            if let Some(tail) = rest.strip_prefix(" style=\"") { out.push_str(" data-fp-style=\""); rest = tail; quoted = true; continue }
            if let Some(tail) = rest.strip_prefix(" src=\"fp-image:") { out.push_str(" data-fp-image=\""); rest = tail; quoted = true; continue }
        }
        match ch {
            '<' if !in_tag => in_tag = true,
            '"' if in_tag => quoted = !quoted,
            '>' if in_tag && !quoted => in_tag = false,
            _ => {}
        }
        out.push(ch);
        rest = &rest[ch.len_utf8()..];
    }
    out
}

pub fn view(raw: &[u8]) -> Option<(View, Vec<String>)> {
    if not_shown(raw) {
        let header = parser().parse_headers(headers::readable(raw).0);
        let named = |list: fn(&Message<'_>) -> Vec<Mailbox>| header.as_ref().map(list).unwrap_or_default();
        return Some((View { html: None, text: NOT_SHOWN.into(), images: Vec::new(), remote_blocked: 0, attachments: vec![itself(raw)],
            reply_to: Vec::new(), to: named(|m| mailboxes(m.to())), cc: named(|m| mailboxes(m.cc())), bcc: Vec::new(), list_unsubscribe: None, invitation: None }, Vec::new()));
    }
    let message = parse(raw)?;
    let attachments = attachments(&message);
    let inline: HashMap<String, usize> = attachments.iter().filter_map(|a| a.content_id.clone().map(|c| (c, a.index))).collect();
    let text = message.body_text(0).map(|t| t.chars().take(1_000_000).collect()).unwrap_or_default();
    let html_source = message.html_body().next().filter(|part| part.is_content_type("text", "html")).and_then(|p| p.text());
    let (html, images, remote_blocked, urls) = match html_source.and_then(|source| sanitize(&source, &inline)) {
        Some(s) => (Some(s.html), s.images, s.remote_blocked, s.remote_urls),
        None => (None, Vec::new(), 0, Vec::new()),
    };
    let invitation = message.parts().find(|p| p.is_content_type("text", "calendar")).and_then(|p| p.text())
        .and_then(|text| crate::invite::summarize(&text));
    let list_unsubscribe = message.headers().get("list-unsubscribe").and_then(|h| std::str::from_utf8(h.raw_value()).ok())
        .map(|v| clean_line(v, 2000)).filter(|v| !v.is_empty());
    Some((View {
        html, text, images, remote_blocked, attachments: attachments.into_iter().filter(|a| !a.inline || !inline.contains_key(a.content_id.as_deref().unwrap_or(""))).collect(),
        reply_to: mailboxes(message.reply_to()), to: mailboxes(message.to()), cc: mailboxes(message.cc()), bcc: mailboxes(message.bcc()),
        list_unsubscribe, invitation,
    }, urls))
}

/// Inline images are listed with the full attachment set for the client resolver.
pub fn all_attachments(raw: &[u8]) -> Vec<Attachment> {
    if not_shown(raw) { return vec![itself(raw)] }
    parse(raw).map(|m| attachments(&m)).unwrap_or_default()
}

/// Whether a message is not shown because of its headers.
pub fn not_shown(raw: &[u8]) -> bool { raw.len() <= MAX_MESSAGE_BYTES && !headers::fit(raw) }

/// A message that is not shown, as its own attachment.
pub fn itself(raw: &[u8]) -> Attachment {
    Attachment { index: 0, name: "message.eml".into(), content_type: "message/rfc822".into(), size: raw.len(), inline: false, content_id: None }
}

pub fn index_text(raw: &[u8]) -> (String, bool) {
    if not_shown(raw) { return (NOT_SHOWN.into(), true) }
    let Some(message) = parse(raw) else { return (String::new(), false) };
    let text = message.body_text(0).map(|t| clean_text(&t, MAX_INDEX_TEXT)).unwrap_or_default();
    let has = message.attachments().any(|p| !(p.is_inline() && p.content_id().is_some()));
    (text, has)
}

pub fn preview(text: &str) -> String {
    let mut out = String::new();
    // Skip quoted lines and words containing undecodable or control characters.
    let readable = |w: &&str| !w.starts_with('>') && !w.chars().any(|c| c == '\u{FFFD}' || c.is_control());
    for word in text.split_whitespace().filter(readable) {
        if out.len() + word.len() > 200 { break }
        if !out.is_empty() { out.push(' ') }
        out.push_str(word);
    }
    out
}

/// Validate a single header-safe value: no CR, LF or other control characters.
pub fn header_safe(value: &str, max: usize) -> bool { value.len() <= max && !value.chars().any(char::is_control) }

pub fn valid_address(address: &str) -> bool {
    let Some((local, domain)) = address.rsplit_once('@') else { return false };
    header_safe(address, 254) && !local.is_empty() && local.len() <= 64 && crate::net::valid_host(domain)
        && domain.contains('.') && !address.chars().any(|c| c.is_whitespace() || matches!(c, '<' | '>' | ',' | ';' | '"' | '(' | ')'))
}

pub struct Outgoing<'a> {
    pub from: &'a Mailbox,
    pub to: &'a [Mailbox],
    pub cc: &'a [Mailbox],
    pub bcc: &'a [Mailbox],
    pub subject: &'a str,
    pub html: &'a str,
    pub message_id: &'a str,
    pub in_reply_to: Option<&'a str>,
    pub refs: &'a [String],
    pub date: i64,
    pub attachments: Vec<(String, String, Vec<u8>, Option<String>)>,
    pub extra_parts: Vec<(String, String)>,
}

fn address_list<'a>(list: &'a [Mailbox]) -> mail_builder::headers::address::Address<'a> {
    mail_builder::headers::address::Address::new_list(list.iter().map(|m| {
        mail_builder::headers::address::Address::new_address((!m.name.is_empty()).then(|| m.name.as_str()), m.address.as_str())
    }).collect())
}

/// Build the transmitted message (no Bcc header) and the Sent copy (with Bcc) sharing one Message-ID and Date.
pub fn build(out: Outgoing<'_>) -> std::io::Result<(Vec<u8>, Vec<u8>)> {
    Ok((assemble(&out, false)?, assemble(&out, true)?))
}

/// Whether cleaned HTML shows the picture with this content id.
pub fn refers(html: &str, content_id: &str) -> bool { html.contains(&format!(" src=\"cid:{content_id}\"")) }

/// The message as it is sent, or with Bcc as it is kept in Sent. With large attachments, build one at a time.
pub fn assemble(out: &Outgoing<'_>, include_bcc: bool) -> std::io::Result<Vec<u8>> {
    let text = crate::text_form::text(out.html);
    {
        let mut builder = mail_builder::MessageBuilder::new()
            .from(mail_builder::headers::address::Address::new_address((!out.from.name.is_empty()).then(|| out.from.name.as_str()), out.from.address.as_str()))
            .subject(out.subject)
            .message_id(out.message_id)
            .date(out.date)
            .header("MIME-Version", mail_builder::headers::raw::Raw::new("1.0"))
            .header("User-Agent", mail_builder::headers::raw::Raw::new("FuzzyPeanut Mail"));
        if !out.to.is_empty() { builder = builder.to(address_list(out.to)) }
        if !out.cc.is_empty() { builder = builder.cc(address_list(out.cc)) }
        if include_bcc && !out.bcc.is_empty() { builder = builder.bcc(address_list(out.bcc)) }
        if let Some(parent) = out.in_reply_to { builder = builder.in_reply_to(parent) }
        if !out.refs.is_empty() { builder = builder.references(out.refs.iter().map(String::as_str).collect::<Vec<_>>()) }
        use mail_builder::{headers::content_type::ContentType, mime::MimePart};
        // The pictures that the text shows belong to it (RFC 2387).
        let (shown, others): (Vec<_>, Vec<_>) = out.attachments.iter().partition(|a| a.3.as_ref().is_some_and(|cid| refers(out.html, cid)));
        let mut html = MimePart::new("text/html", out.html);
        if !shown.is_empty() {
            let pictures = shown.iter().map(|(name, content_type, bytes, content_id)| MimePart::new(content_type.as_str(), bytes.as_slice())
                .header("Content-Disposition", ContentType::new("inline").attribute("filename", name.as_str())).cid(content_id.as_deref().unwrap_or_default()));
            html = MimePart::new(ContentType::new("multipart/related").attribute("type", "text/html"), std::iter::once(html).chain(pictures).collect::<Vec<_>>());
        }
        let mut alternatives = vec![MimePart::new("text/plain", text.as_str()), html];
        for (content_type, body) in &out.extra_parts {
            alternatives.push(mail_builder::mime::MimePart::new(content_type.as_str(), body.as_str()));
        }
        let alternative = mail_builder::mime::MimePart::new("multipart/alternative", alternatives);
        let body = if others.is_empty() { alternative } else {
            let mut parts = vec![alternative];
            for (name, content_type, bytes, content_id) in others {
                let mut part = mail_builder::mime::MimePart::new(content_type.as_str(), bytes.as_slice());
                part = match content_id { Some(cid) => part.inline().cid(cid.as_str()), None => part.attachment(name.as_str()) };
                parts.push(part);
            }
            mail_builder::mime::MimePart::new("multipart/mixed", parts)
        };
        // Base64 with its line breaks takes 78 characters for 57 bytes. Growing the buffer would hold it twice.
        let encoded: usize = out.attachments.iter().map(|a| a.2.len() / 57 * 78 + 1024).sum();
        let mut message = Vec::with_capacity(encoded + 2 * out.html.len() + 64 * 1024);
        builder.body(body).write_to(&mut message)?;
        Ok(message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_stored_recipients_of_a_message_take_little_memory() {
        let raw = format!("From: a@b.example\r\nTo: {}\r\nCc: {}\r\n\r\n", vec!["a@b"; 5000].join(","), vec!["c@d"; 5000].join(","));
        let (summary, _, left) = crate::content::memory::taken(|| summarize(raw.as_bytes()));
        assert!(left <= RECIPIENTS, "{left} bytes");
        let all: Value = serde_json::from_str(&serde_json::to_string(&summary.recipients).unwrap()).unwrap();
        assert!(all["to"].as_array().unwrap().len() == 500 && all["cc"].as_array().unwrap().len() == 500);
        assert_eq!(all["cc"][499], json!({"name": "", "address": "c@d"}));
    }
    #[test]
    fn copies_of_a_message_have_one_digest_and_other_content_another() {
        let mixed = |b: &str, body: &str, name: &str| format!("From: A <a@one.example>\r\nTo: a@one.example\r\nSubject: Note\r\nMessage-ID: <n@one.example>\r\n\
            MIME-Version: 1.0\r\nContent-Type: multipart/mixed;\r\n boundary=\"{b}\"\r\n\r\n--{b}\r\nContent-Type: text/plain\r\n\r\n{body}\r\n--{b}\r\n\
            Content-Type: application/pdf; name=\"{name}\"\r\nContent-Transfer-Encoding: base64\r\n\r\nQUJD\r\n--{b}--\r\n");
        let sent = mixed("one", "Hello", "a.pdf");
        let own = digest(sent.as_bytes()).unwrap();
        // The received copy: delivery fields, another order, another boundary, other line endings, no Bcc.
        assert_eq!(digest(format!("Bcc: b@one.example\r\n{sent}").as_bytes()), Some(own));
        assert_eq!(digest(format!("Received: by mx.example\r\nReturn-Path: <a@one.example>\r\n{}", mixed("two", "Hello", "a.pdf")).as_bytes()), Some(own));
        assert_eq!(digest(sent.replace("\r\n", "\n").as_bytes()), Some(own));
        assert_eq!(digest(format!("{sent}\r\n\r\n").as_bytes()), Some(own));
        assert_eq!(digest(format!("Subject: Note\r\n{}", sent.replace("Subject: Note\r\n", "")).as_bytes()), Some(own));
        // Everything that is shown counts.
        for other in [mixed("one", "Hello!", "a.pdf"), mixed("one", "Hello", "b.pdf"), mixed("one", "\r\nHello", "a.pdf"), sent.replace("QUJD", "QUJE"),
                      sent.replace("To: a@", "To: c@"), sent.replace("From: A", "From: B"), sent.replace("Subject: Note", "Subject: Other"),
                      format!("Reply-To: x@evil.example\r\n{sent}"), format!("From: x@evil.example\r\n{sent}"), sent.replace("text/plain", "text/html")] {
            assert_ne!(digest(other.as_bytes()), Some(own), "{other}");
        }
        // In an attachment every byte counts, also a line ending or an empty line at its end, in whatever way it is encoded.
        let attached = |kind: &str, encoding: &str, bytes: &str| format!("Message-ID: <n@one.example>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n\
            --b\r\nContent-Type: text/plain\r\n\r\nHello\r\n--b\r\nContent-Type: {kind}\r\nContent-Disposition: attachment; filename=a\r\nContent-Transfer-Encoding: {encoding}\r\n\r\n{bytes}\r\n--b--\r\n");
        for kind in ["application/octet-stream", "text/plain", "text/csv", "message/rfc822"] {
            for encoding in ["7bit", "binary"] {
                let all: Vec<_> = ["x: 1\n\na\nb", "x: 1\n\na\r\nb", "x: 1\n\na\nb\n", "x: 1\n\na\nb\r", "x: 1\n\na\nb\r\n", "x: 1\n\na\nb\n\n"].iter()
                    .map(|bytes| digest(attached(kind, encoding, bytes).as_bytes())).collect();
                assert!(all.iter().flatten().count() == all.len() && (1..all.len()).all(|n| !all[..n].contains(&all[n])), "{kind} {encoding}");
            }
        }
        let encoded = |bytes: &str| digest(attached("application/octet-stream", "base64", bytes).as_bytes()).unwrap();
        // a, a LF, a CR and a CR LF; the last one twice, with the text of the encoding broken in another place.
        let all = [encoded("YQ=="), encoded("YQo="), encoded("YQ0="), encoded("YQ0K")];
        assert!((1..4).all(|n| !all[..n].contains(&all[n])));
        assert_eq!(encoded("YQ\r\n0K\r\n"), all[3]);
        // A boundary longer than the standard allows is not looked for: with this one, that took more than ten seconds.
        for length in [70, 71, 1_000_000, 2_000_000] {
            let boundary = "a".repeat(length);
            let raw = format!("Message-ID: <n@one.example>\r\nContent-Type: multipart/mixed; x=\"{}b\"; boundary=\"{boundary}\"\r\n\r\n--{boundary}\r\n\r\nHello\r\n--{boundary}--\r\n",
                "a".repeat(length.saturating_sub(1)));
            let started = std::time::Instant::now();
            digest(raw.as_bytes());
            println!("MEASURE a digest with a boundary of {length} characters took {:?}", started.elapsed());
            assert!(started.elapsed() < std::time::Duration::from_secs(3), "{length}: {:?}", started.elapsed());
        }
        // Text that reads as a delimiter with one boundary only.
        let hidden = |b: &str| mixed(b, "Hello\r\n--two\r\n\r\nHidden", "a.pdf");
        assert_ne!(digest(hidden("one").as_bytes()), digest(hidden("two").as_bytes()));
    }
    #[test]
    fn senders_are_every_from_address() {
        assert_eq!(senders(b"From: A <a@one.example>, b@two.example\r\nFrom: =?utf-8?q?C?= <c@three.example>\r\nTo: d@four.example\r\n\r\n"),
            ["a@one.example", "b@two.example", "c@three.example"]);
        assert_eq!(senders(b"From: Team: x@group.example;\r\n\r\n"), ["x@group.example"]);
        assert!(senders(b"Subject: none\r\n\r\n").is_empty());
        // What a hostile sender writes: the addresses read from the field, and the one that is stored, shown and compared.
        let read = |field: &str| {
            let raw = format!("From: {field}\r\nTo: d@four.example\r\n\r\n");
            let found: Vec<String> = senders(raw.as_bytes()).iter().flat_map(|text| addresses(text)).map(|s| format!("{}@{}", s.local, s.host)).collect();
            (found, summarize(raw.as_bytes()).from.address)
        };
        for field in ["a@b.example", "<a @ b.example>", "<a@ b.example>", "<a @b.example>", "a @ b.example", "a@\r\n b.example", "a\r\n\t@b.example", "A <a@\r\n b.example>",
            "Ann Other a@\r\n b.example", "a@b . example", "<a@b. example>", "a@b.example>", "<a@b.example;>", "<a@b.example.>", "[a@b.example]", "<a@[b.example]>", "<<a@b.example>>",
            "<a@\"b.example\">", "'a@b.example'", "<a@b.example\u{a0}>", "<a@\u{a0}b.example>", "<a@b.example", "a@(c)b.example", "a(c)@b.example", "a@b.example (Ann)", "<a@b(c).example>",
            "\"a\"@b.example", "<\"a\"@b.example>", "mailto:a@b.example", "<mailto:a@b.example>", "<@relay.example:a@b.example>", "<a@b.ex\u{0}ample>", "Ann, a@b.example",
            // The only address is in the name, which is what a client shows.
            "\"a@b.example\"", "=?utf-8?q?a=40b.example?=", "<=?utf-8?q?a=40b.example?=>", "\"open <a@b.example>", "(open <a@b.example>"] {
            assert_eq!(read(field), (vec!["a@b.example".to_owned()], "a@b.example".to_owned()), "{field:?}");
        }
        // Without a local part that can be read, the domain still counts, and is stored for rules.
        for field in ["Bob <a@@b.example>", "a@@b.example", "Bob <a@@@b.example>", "Bob <a@ @b.example>", "Bob <@b.example>", "@b.example", "Bob <x:@b.example>", "Bob <:@b.example>",
            "Bob <[]@b.example>", "Bob <(@b.example>", "Bob <>@b.example>", "Bob <=?utf-8?q?a?=@b.example>", "=?utf-8?q?a?=@b.example", "=?utf-8?q?Bob?= <=?utf-8?q?a?=@b.example>",
            "Bob <a@!b.example>", "Bob <a@b.example@>", "a@b.example:", "Bob <a@(b.example>", "a@(b.example", "Bob <a\u{ff20}b.example>", "a\u{fe6b}b.example"] {
            let (found, first) = read(field);
            assert!(!found.is_empty() && found.iter().all(|s| s.ends_with("@b.example")) && first.ends_with("@b.example"), "{field:?}: {found:?} {first:?}");
        }
        // The @ in the quotation marks is not the one that counts, wherever the field is folded.
        for field in ["\"a@b.example\"@\r\n d.example", "\"a@b.example\"@(c)d.example", "<\"a@b.example\"@\r\n d.example>", "Ann <\"a@b.example\" @ d.example>", "\"a@b.example\"\r\n @d.example (c)"] {
            assert_eq!(read(field), (vec!["\"a@b.example\"@d.example".to_owned()], "\"a@b.example\"@d.example".to_owned()), "{field:?}");
        }
        // A > in a quoted local part doesn't end the address, whichever of the two domains is the sender's.
        assert_eq!(read("Bank <\"help@bank.example>\"@d.example>"), (vec!["\"help@bank.example>\"@d.example".to_owned()], "\"help@bank.example>\"@d.example".to_owned()));
        assert_eq!(read("<\"<a@d.example>\" (c) @\r\n b.example>").0, ["\"<a@d.example>\"@b.example"]);
        // Nothing a sender adds switches that off or changes the name: private characters are what stands for < > ( ) and = meanwhile.
        for private in ["\u{e000}", "\u{e000}\u{e001}", "\u{f8f0}", "\u{f8f1}", &('\u{e000}'..='\u{f8ff}').collect::<String>()] {
            let field = format!("Bank{private} <\"help@bank.example>\"@d.example>");
            assert_eq!(read(&field).0, ["\"help@bank.example>\"@d.example"], "{private:?}");
            assert_eq!(summarize(format!("From: {field}\r\n\r\n").as_bytes()).from.name, clean_line(&format!("Bank{private}"), 200));
            assert_eq!(read(&format!("<\"<a@d.example>\"@b.example> ({private})")).0, ["\"<a@d.example>\"@b.example"], "{private:?}");
            assert_eq!(read(&format!("Bank{private} <\"(<x>) y\"@d.example>")).0, ["\"(<x>) y\"@d.example"], "{private:?}");
        }
        assert_eq!(summarize(b"From: \"Ann <a@b.example>\" <c@d.example>\r\n\r\n").from, Mailbox { name: "Ann <a@b.example>".into(), address: "c@d.example".into() });
        // Of a long field without an address, the start is read.
        for field in [format!("a@b.example:{}", " ".repeat(66_000)), format!("{}a@b.example:{}", " ".repeat(66_000), "x".repeat(66_000))] {
            assert_eq!(read(&field).0, ["a@b.example"], "{}", field.len());
        }
        // An escape stands for the character after it: two backslashes for one, which is part of the address.
        for (field, address) in [(r#""a\\b"@d.example"#, r"a\b@d.example"), (r#"Ann <"a\\b"@d.example>"#, r"a\b@d.example"), (r#""a\\\\b"@d.example"#, r"a\\b@d.example"),
            (r#""a\b"@d.example"#, "ab@d.example"), ("ab@d.example", "ab@d.example"), (r#""a\\\b"@d.example"#, r"a\b@d.example"), (r#""\\"@d.example"#, r"\@d.example")] {
            assert_eq!(read(field), (vec![address.to_owned()], address.to_owned()), "{field}");
            // The same as the address without quotation marks and escapes, which is how it is stored and entered.
            let plain = addresses(address);
            assert_eq!((plain.len(), &plain[0].local, &plain[0].host), (1, &addresses(field)[0].local, &addresses(field)[0].host), "{field}");
        }
        // More than one address where one belongs: each is read.
        for field in ["<a@b.example c@d.example>", "<a@b.example, c@d.example>", "a@b.example; c@d.example", "<a@b.example. c@d.example>", "<a@b.example@d.example>"] {
            let (found, first) = read(field);
            assert!(found.len() == 2 && found[1].ends_with("@d.example") && first == "a@b.example", "{field:?}: {found:?}");
        }
        // Only the address counts if there is one: not a name, a comment or an @ in a quoted local part.
        for field in ["\"a@b.example\" <c@d.example>", "=?utf-8?q?a=40b.example?= <c@d.example>", "a@b.example <c@d.example>", "c@d.example (a@b.example)", "(a@b.example) c@d.example"] {
            assert_eq!(read(field).0, ["c@d.example"], "{field:?}");
        }
        assert_eq!(read("<\"a@b.example\"@d.example>").0, ["\"a@b.example\"@d.example"]);
        assert_eq!(read("<\"a @b.example\"@d.example>").0, ["\"a @b.example\"@d.example"]);
        // Nothing of a long address is lost for blocking, and what is stored keeps the domain.
        for length in [243, 253, 5000] {
            let (found, first) = read(&format!("<{}@b.example>", "l".repeat(length)));
            assert_eq!(found, [format!("{}@b.example", "l".repeat(length))]);
            assert!(first.ends_with("l@b.example") && first.len() <= 254, "{first}");
        }
        // A field with many authors, the first of them without an address, has the first address.
        assert_eq!(summarize(b"From: Nobody, Ann <a@b.example>\r\n\r\n").from, Mailbox { name: "Ann".into(), address: "a@b.example".into() });
        assert_eq!(summarize(b"From: root\r\n\r\n").from.address, "");
    }
    #[test]
    fn a_hostile_from_field_takes_time_in_proportion_to_its_length() {
        // The time this thread had a processor: how long it waited for one says nothing about the reader.
        let used = || {
            let text = std::fs::read_to_string("/proc/thread-self/schedstat").expect("the kernel counts a thread's time");
            std::time::Duration::from_nanos(text.split(' ').next().and_then(|n| n.parse().ok()).expect("nanoseconds"))
        };
        let started = used();
        for unit in ["a@b.example,", "\"", "(", "\\\"", "a ", " . ", "a@b . ", "@", "<", "a.", "a@", "(\"", "\"a\"@", "a@b.example ", ":", "\u{ad}", "'"] {
            for start in ["", "a@", "\"", "<a@"] {
                let raw = format!("From: {start}{}.example\r\n\r\n", unit.repeat(200_000 / unit.len()));
                let found = senders(raw.as_bytes());
                let lists = crate::blocking::Lists::new(vec!["blocked.example".into()], vec![], vec![]);
                assert!(lists.blocking(found.iter().map(String::as_str)).is_empty(), "{unit:?}");
                summarize(raw.as_bytes());
            }
        }
        for (unit, length) in [(";", 1_000_000), (";", 4_000_000), ("x;", 4_000_000)] {
            let raw = format!("From: <a@{}\r\n\r\n", unit.repeat(length / unit.len()));
            let one = used();
            senders(raw.as_bytes());
            println!("MEASURE <a@ and {length} bytes of {unit} took {:?}", used() - one);
        }
        let took = used() - started;
        println!("MEASURE 68 From fields of 200 kB took {took:?}");
        assert!(took > std::time::Duration::ZERO && took < std::time::Duration::from_secs(60), "{took:?}");
        // The only blocked author may come after a hundred others, in one folded field or in a later field.
        let many = (0..100).map(|n| format!("a{n}@allowed.example")).collect::<Vec<_>>().join(",\r\n ");
        for raw in [format!("From: {many},\r\n x@spam.example\r\nSender: s@allowed.example\r\n\r\n"),
                    format!("From: {many}\r\nFrom: x@spam.example\r\n\r\n")] {
            let found = senders(raw.as_bytes());
            assert_eq!((found.len(), found.last().map(String::as_str)), (101, Some("x@spam.example")));
        }
    }
    #[test]
    fn sanitizes_active_content() {
        let html = r#"<p onclick="x()" style="color:red;background:url(https://t.example/p.gif)">Hi<script>alert(1)</script></p>
            <img src="https://tracker.example/o.gif" width="1"><img src="cid:logo@x"><a href="javascript:alert(1)">bad</a>
            <a href="https://ok.example/">ok</a><iframe src="https://e.example"></iframe><form><input></form><style>body{}</style>"#;
        let inline = HashMap::from([("logo@x".to_owned(), 0)]);
        let out = sanitize(html, &inline).unwrap();
        for bad in ["onclick", "<script", "alert", "url(", "<iframe", "<form", "<input", "<style", "tracker.example", "javascript"] {
            assert!(!out.html.contains(bad), "{bad} in {}", out.html);
        }
        assert!(out.html.contains("data-fp-style=\"color:red\""), "{}", out.html);
        assert!(out.html.contains("data-fp-image=\"0\"") && out.html.contains("data-fp-image=\"1\""));
        assert!(!out.html.contains(" src="));
        assert!(out.html.contains("rel=\"noopener noreferrer\""));
        let text = sanitize(r#"<p>literal  style="x" text</p>"#, &HashMap::new()).unwrap();
        assert!(text.html.contains(r#"literal  style="x" text"#), "{}", text.html);
        assert_eq!(out.remote_blocked, 1);
        assert_eq!(out.images[1].attachment, Some(0));
    }
    #[test]
    fn builds_without_bcc_in_transmitted_copy() {
        let from = Mailbox { name: "Ann".into(), address: "ann@example.com".into() };
        let to = [Mailbox { name: String::new(), address: "bob@example.com".into() }];
        let bcc = [Mailbox { name: String::new(), address: "secret@example.com".into() }];
        let (sent, copy) = build(Outgoing { from: &from, to: &to, cc: &[], bcc: &bcc, subject: "Hello", html: "<p>Hi <b>there</b></p>",
            message_id: "abc@example.com", in_reply_to: Some("parent@example.com"), refs: &["root@example.com".into()], date: 1_700_000_000,
            attachments: vec![("a.txt".into(), "text/plain".into(), b"data".to_vec(), None)], extra_parts: vec![] }).unwrap();
        let sent_text = String::from_utf8_lossy(&sent);
        assert!(!sent_text.contains("secret@example.com"));
        assert!(String::from_utf8_lossy(&copy).contains("secret@example.com"));
        let parsed = parse(&sent).unwrap();
        assert_eq!(parsed.message_id(), Some("abc@example.com"));
        assert_eq!(parsed.in_reply_to().and_then(|l| l.first().map(str::to_owned)).as_deref(), Some("parent@example.com"));
        assert_eq!(attachments(&parsed).len(), 1);
        assert!(parsed.body_text(0).unwrap().contains("Hi there"));
    }
    #[test]
    fn pictures_go_with_the_text_that_shows_them() {
        let from = Mailbox { name: String::new(), address: "ann@example.com".into() };
        let file = |name: &str, kind: &str, cid: Option<&str>| (name.to_owned(), kind.to_owned(), vec![0u8, 159, 146, 150], cid.map(str::to_owned));
        let (sent, _) = build(Outgoing { from: &from, to: std::slice::from_ref(&from), cc: &[], bcc: &[], subject: "Chart", html: "<p>See <img alt=\"Sales\" src=\"cid:one@x\"></p>",
            message_id: "p@example.com", in_reply_to: None, refs: &[], date: 1_700_000_000,
            attachments: vec![file("chart.png", "image/png", Some("one@x")), file("old.png", "image/png", Some("two@x")), file("a.bin", "application/octet-stream", None)], extra_parts: vec![] }).unwrap();
        let text = String::from_utf8_lossy(&sent).to_lowercase();
        let at = |what: &str| text.find(what).unwrap_or_else(|| panic!("{what} in {text}"));
        let order = ["multipart/mixed", "multipart/alternative", "text/plain", "multipart/related", "text/html;", "one@x>", "two@x>", "a.bin"].map(at);
        assert!(order.is_sorted(), "{order:?} {text}");
        let (view, _) = view(&sent).unwrap();
        assert!(view.text.contains("[Picture: Sales]"));
        assert_eq!((view.images.len(), view.images[0].source, view.images[0].attachment), (1, "inline", Some(0)));
        assert_eq!(all_attachments(&sent)[0].name, "chart.png");
    }
    #[test]
    fn rejects_header_injection() {
        assert!(!header_safe("Subject\r\nBcc: x@y.z", 100));
        assert!(!valid_address("a@b.com\r\nX: y"));
        assert!(!valid_address("a b@c.com"));
        assert!(valid_address("first.last+tag@sub.example.com"));
    }
}
