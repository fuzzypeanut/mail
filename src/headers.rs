//! Limits for the header blocks of a message, checked before anything else reads them: a parsed header takes many times the
//! memory of its text, and a sender can write anything.

use mail_parser::Message;

/// The most bytes of one header block: of the message, of a part or of an enclosed message. Ordinary headers have less than 20
/// KiB, and many mail servers take at most 100 to 256. A thousand recipients with long names in another script need a little
/// more, so this is twice that; the memory is bounded by the numbers below much more than by this.
pub const BYTES: usize = 512 * 1024;
/// The most lines that can start a field, in one block. Ordinary headers have less than 200.
const FIELDS: usize = 2_000;
/// The most commas and semicolons, and the most <, in one block, which bound its addresses, identifiers and parameters.
const ENTRIES: usize = 10_000;
/// All blocks of a message together may have so many times as much.
const ALL: usize = 8;
/// The most comparisons with a boundary, so that the time is bounded too.
const WORK: usize = 200_000_000;

/// The bytes, fields and entries of a block or of several.
#[derive(Clone, Copy, Default)]
struct Extent { bytes: usize, fields: usize, commas: usize, angles: usize }

impl Extent {
    fn within(&self, times: usize) -> bool {
        self.bytes <= times * BYTES && self.fields <= times * FIELDS && self.commas <= times * ENTRIES && self.angles <= times * ENTRIES
    }
    fn add(&mut self, other: Extent) {
        self.bytes += other.bytes;
        self.fields += other.fields;
        self.commas += other.commas;
        self.angles += other.angles;
    }
}

/// The block at the start, up to and with its empty line, and what it has. If it is over a limit, only its lines before that.
fn block(raw: &[u8]) -> (&[u8], Extent, bool) {
    let mut had = Extent::default();
    while had.bytes < raw.len() {
        let rest = &raw[had.bytes..];
        let length = rest.iter().position(|b| *b == b'\n').map_or(rest.len(), |end| end + 1);
        // One line may be longer than a block.
        let line = &rest[..length.min(BYTES + 1)];
        let count = |of: &[u8]| line.iter().filter(|b| of.contains(b)).count();
        let mut next = had;
        // An indented line can start a field too, after one that is none.
        let field = !matches!(line[0], b' ' | b'\t') || line.contains(&b':');
        next.add(Extent { bytes: line.len(), fields: usize::from(field), commas: count(b",;"), angles: count(b"<") });
        if !next.within(1) { return (&raw[..had.bytes], had, false) }
        had = next;
        if matches!(line, b"\n" | b"\r\n") { break }
    }
    (&raw[..had.bytes], had, true)
}

/// The header block at the start of a message, or its first lines if it is over a limit, and whether it is all.
pub fn readable(raw: &[u8]) -> (&[u8], bool) {
    let (block, _, all) = block(raw);
    (block, all)
}

/// Whether every header block of a message is within the limits. It finds at least every block that the parser finds: at the
/// start, after a boundary that any block names, wherever that stands, and as the content of a message in a message. What is
/// encoded is not looked into, by the parser neither (`mime::parser`).
pub fn fit(raw: &[u8]) -> bool { count(&mut Found::default(), raw) }

fn count(found: &mut Found, raw: &[u8]) -> bool {
    if !found.open(raw, 0) { return false }
    let (mut at, mut work) = (0, 0);
    while !found.boundaries.is_empty() && let Some(dash) = raw[at..].iter().position(|b| *b == b'-') {
        let start = at + dash;
        at = start + 1;
        if raw.get(at) != Some(&b'-') { continue }
        work += found.boundaries.len();
        if work > WORK { return false }
        let ends: Vec<usize> = found.boundaries.iter().filter(|b| raw[start + 2..].starts_with(b)).map(|b| start + 2 + b.len()).collect();
        for end in ends {
            // The last boundary of a part is followed by no header.
            if raw[end..].starts_with(b"--") { continue }
            let next = raw[end..].iter().position(|b| *b == b'\n').map_or(raw.len(), |line| end + line + 1);
            if !found.open(raw, next) { return false }
        }
    }
    true
}

#[derive(Default)]
struct Found { all: Extent, boundaries: Vec<Vec<u8>>, digest: bool }

impl Found {
    /// Count the block at `start`, and that of the message which it encloses, if it does. False if one is over a limit.
    fn open(&mut self, raw: &[u8], mut start: usize) -> bool {
        loop {
            let (block, extent, all) = block(&raw[start..]);
            self.all.add(extent);
            if !all || !self.all.within(ALL) { return false }
            let Some(message) = crate::mime::parser().parse_headers(block) else { return true };
            let part = message.root_part();
            if let Some(boundary) = part.boundary() && !self.boundaries.iter().any(|b| b == boundary.as_bytes()) { self.boundaries.push(boundary.into()) }
            let encloses = match part.content_type() {
                Some(kind) => {
                    self.digest |= kind.subtype().is_some_and(|s| s.eq_ignore_ascii_case("digest"));
                    kind.ctype().eq_ignore_ascii_case("message")
                }
                // In a digest, what names no type is a message.
                None => self.digest,
            };
            let content = part.offset_body() as usize;
            if !encloses || content == 0 { return true }
            start += content;
        }
    }
}

/// The longest From fields of a message together, and the most commas and semicolons in them. A message can have several
/// authors, and blocking has to see all of them, but no honest one has so many.
const FROM: usize = 64 * 1024;
pub const AUTHORS: usize = 1_000;

pub fn authors_fit(message: &Message<'_>) -> bool {
    let (mut bytes, mut commas) = (0, 0);
    for header in message.headers().all(mail_parser::HeaderName::From) {
        bytes += header.raw_value().len();
        commas += header.raw_value().iter().filter(|b| matches!(b, b',' | b';')).count();
    }
    bytes <= FROM && commas < AUTHORS
}

/// Whether the header at the start of a message can be read as a whole. If it can't, the message is listed with what can be
/// read, and nothing is done on its own because of what its header says.
pub fn whole(raw: &[u8]) -> bool {
    let (block, all) = readable(raw);
    all && crate::mime::parser().parse_headers(block).is_none_or(|message| authors_fit(&message))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{content::memory::taken, mime};

    fn long() -> Vec<(&'static str, String)> {
        let fill = |text: &str| text.repeat(2 * 1024 * 1024 / text.len());
        vec![("short fields", fill("a:\r\n")), ("fields without a name", fill(":\n")), ("recipients", format!("To: {}\r\n", fill("a@b,"))),
            ("folded recipients", format!("To: {}\r\n", fill("a@b,\r\n "))), ("fields of recipients", fill("Cc: a@b,c@d\r\n")),
            ("authors", format!("From: {}\r\n", fill("a@b,"))), ("From fields", fill("From: a@b\r\n")), ("groups", format!("From: {}\r\n", fill("a:;"))),
            ("identifiers", format!("References: {}\r\n", fill("<a>"))), ("parameters", format!("Content-Type: a/b{}\r\n", fill(";a=b"))),
            ("keywords", format!("Keywords: {}\r\n", fill("a,"))), ("one line", format!("Subject: {}\r\n", fill("a")))]
    }

    #[test]
    fn a_message_with_a_header_over_the_limits_takes_little_memory_and_is_not_shown() {
        for (name, header) in long() {
            for (place, raw) in [
                ("message", format!("Subject: Long\r\n{header}\r\nText\r\n")),
                ("part", format!("Subject: Long\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n{header}\r\nText\r\n--b--\r\n")),
                ("boundary in a line", format!("Subject: Long\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\ntext--b\r\n{header}\r\nText\r\n--b--\r\n")),
                ("enclosed message", format!("Subject: Long\r\nContent-Type: message/rfc822\r\n\r\nContent-Type: message/global\r\n\r\n{header}\r\nText\r\n")),
                ("digest", format!("Subject: Long\r\nContent-Type: multipart/digest; boundary=\"b c\"\r\n\r\n--b c\r\n\r\n{header}\r\nText\r\n--b c--\r\n")),
            ] {
                let raw = raw.as_bytes();
                let (_, most, _) = taken(|| {
                    assert!(mime::parse(raw).is_none(), "{name} in the {place}");
                    let (view, _) = mime::view(raw).unwrap();
                    assert!(view.html.is_none() && view.text == mime::NOT_SHOWN, "{name} in the {place}");
                    assert_eq!(mime::all_attachments(raw).len(), 1);
                    assert_eq!(mime::index_text(raw).0, mime::NOT_SHOWN);
                    assert_eq!(mime::summarize(raw).subject, "Long");
                    mime::senders(raw);
                    assert_eq!(whole(raw), place != "message", "{name} in the {place}");
                });
                println!("{name} in the {place}: {} KiB", most / 1024);
                assert!(most < 6 * 1024 * 1024, "{name} in the {place}: {} KiB", most / 1024);
            }
        }
    }

    /// Everything within the limits, but as much as possible.
    #[test]
    fn the_largest_headers_that_are_read_take_little_memory() {
        let recipients = |count: usize| vec!["a@b"; count].join(",");
        for (name, raw) in [
            ("fields", format!("{}\r\n", "a:\r\n".repeat(FIELDS - 1))), ("recipients", format!("To: {}\r\n\r\n", recipients(ENTRIES))),
            ("authors", format!("From: {}\r\n\r\n", recipients(AUTHORS))), ("groups", format!("From: {}\r\n\r\n", "a:;".repeat(AUTHORS - 1))),
            ("identifiers", format!("References: {}\r\n\r\n", "<a>".repeat(ENTRIES))), ("parameters", format!("Content-Type: a/b{}\r\n\r\n", ";a=b".repeat(ENTRIES))),
            ("parts", format!("Content-Type: multipart/mixed; boundary=b\r\n\r\n{}", format!("--b\r\nTo: {}\r\n{}\r\n", recipients(ENTRIES - 10), "a:\r\n".repeat(FIELDS - 10)).repeat(ALL - 1))),
        ] {
            let raw = raw.as_bytes();
            let (_, most, _) = taken(|| {
                assert!(mime::parse(raw).is_some(), "{name}");
                (mime::view(raw), mime::summarize(raw), mime::senders(raw))
            });
            println!("{name}: {} KiB for {} KiB", most / 1024, raw.len() / 1024);
            assert!(whole(raw) && most < 8 * 1024 * 1024, "{name}: {} KiB", most / 1024);
        }
    }

    /// The parser finds no header that was not counted, whatever a message is made of.
    #[test]
    fn every_header_that_the_parser_finds_is_counted() {
        const PIECES: [&str; 26] = ["a: b\r\n", "a:\n", "\r\n", "\n", " \r\n", "\t\n", "\r\r\n", "text\r\n", " a: b\r\n", "--b\r\n", "--b--\r\n", "--c d\n", "text--b\n", "--b text\n",
            "--bc\n", "Content-Type: multipart/mixed; boundary=b\r\n", "Content-Type: multipart/digest;\r\n boundary=\"c d\"\r\n", "Content-Type: multipart/mixed; boundary*0=b; boundary*1=c\n",
            "Content-Type: message/rfc822\r\n", "Content-Type: message/global\n", "Content-Type: message/delivery-status\n", "Content-Transfer-Encoding: base64\r\n", "Content-Type: text/plain\n",
            "Content-Type:\n multipart/alternative; boundary=b\n", "Content-Type: multipart/mixed\n", "YTogYgo=\n"];
        let mut random = 7u64;
        let mut next = |below: usize| { random ^= random << 13; random ^= random >> 7; random ^= random << 17; (random % below as u64) as usize };
        let mut most = 0;
        for _ in 0..200_000 {
            let raw: String = (0..2 + next(24)).map(|_| PIECES[next(PIECES.len())]).collect();
            let raw = raw.as_bytes();
            let mut found = Found::default();
            assert!(count(&mut found, raw));
            let parsed = mime::parser().parse(raw).map_or(0, |message| message.header_count());
            most = most.max(parsed);
            assert!(parsed <= found.all.fields, "{parsed} of {}: {:?}", found.all.fields, String::from_utf8_lossy(raw));
        }
        assert!(most > 10, "{most}");
    }

    #[test]
    fn ordinary_messages_fit() {
        let lines = "key: value, value; value <value>\r\n".repeat(60_000);
        let many = (0..5_000).map(|n| format!("Person {n} <person{n}@example.test>")).collect::<Vec<_>>().join(",\r\n ");
        for raw in [
            format!("Subject: Log\r\n\r\n{lines}"),
            format!("Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n\r\n{lines}--b\r\nContent-Type: text/html\r\n\r\n<!--\r\n-->\r\n{lines}--b--\r\n{lines}"),
            format!("Content-Type: message/rfc822\r\n\r\nSubject: Log\r\n\r\n{lines}"),
            format!("To: {many}\r\n\r\nText"),
            format!("To: {}\r\n\r\nText", vec![format!("\"{}\" <{}@example.test>", "名".repeat(60), "a".repeat(60)); 1_000].join(", ")),
        ] {
            assert!(fit(raw.as_bytes()) && whole(raw.as_bytes()), "{:.80}", raw);
        }
    }
}
