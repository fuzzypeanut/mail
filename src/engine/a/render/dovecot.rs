//! Dovecot: dovecot.conf, the two user files and the generated Sieve scripts, read from `/revision/current/dovecot/`.
//!
//! - One IMAP listener, inside TLS. The IMAP listener without TLS is closed, and sign-in without TLS is refused
//!   anyway. The only sign-in method is the one Mail's own client uses; nothing D-6 excludes is offered.
//! - `users` names every hosted mailbox with its directory, which is made of the organization's and the mailbox's
//!   identifiers and never of the address. `passwd` holds a salted hash for each mailbox that may sign in, and no
//!   line at all for one that may not.
//! - `users` names each mailbox twice: by its address, for the session of a member who signed in, and by its
//!   internal address (`INTERNAL_DOMAIN`), which is the only form the transport delivers under (PRD 0093, piece
//!   8c-21). The second line gives the address back as the user's name (`userdb_user`), so the scripts, which are
//!   named by address and domain, run for a delivery as before; without it the pinned store finds no script and files
//!   a blocked sender's mail in the inbox (seen on 2026-12-27). Neither form is written into a stored message
//!   (`lmtp_hdr_delivery_address = none`): the transport's own Received line names the address a message came for.
//! - Blocked senders are three scripts that run in order for each recipient: the server's list, the list of the
//!   organization that hosts the recipient's domain (one file for each domain), and the member's own list. Each
//!   marks a message whose sender is on its list with the keyword of its level and files nothing, so the next one
//!   still runs. The member's script, the last, files a marked message as junk once, with every keyword it was given
//!   (PRD 0067 B-8: the reader shows every level that blocks a sender). The scripts run for one recipient at a time,
//!   so a message to recipients in two organizations is marked and filed for each by that recipient's lists only.
//! - No script includes another. The pinned Pigeonhole stops with a memory fault when it loads the saved binary of a
//!   script that includes one (seen on 2026-12-24 with 2.4.5), so the include extension is not loaded at all.
//! - A script uses three extensions and no other is loaded: none can run a program, send mail or read a file.
//! - Three services are started through the image's dynamic loader (`LOADED`). In the pinned image those three
//!   program files carry the file capability `cap_sys_chroot`, and a workload that has dropped every capability may
//!   not execute a file that asks for one. Started through the loader the file's capability is not consulted, and
//!   Dovecot runs with no capability at all, which is stricter than a listed `SYS_CHROOT` exception (measured by the
//!   harness of piece 8d). The two paths are fixed text of the template for the pinned AMD64 image; no value reaches
//!   them, and the check of the rendered configuration refuses any other executable.

use std::{collections::BTreeMap, sync::OnceLock};
use super::{Plan, Program, RenderError, SCRIPT_BYTES, STORE_USER, Tree, paths, ports, rspamd::SPAM_HEADER};

/// The keyword each level leaves on a message it filed, and the one the spam verdict leaves.
pub(super) const KEYWORDS: [&str; 3] = ["$fp_blocked_server", "$fp_blocked_organization", "$fp_blocked_personal"];
pub(super) const SPAM_KEYWORD: &str = "$fp_spam";

/// The dynamic loader of the pinned Dovecot image (Linux AMD64) and the directory of its service programs.
pub(super) const LOADER: &str = "/lib64/ld-linux-x86-64.so.2";
pub(super) const SERVICE_PROGRAMS: &str = "/dovecot/libexec/dovecot";
/// The services whose program file carries a file capability in the pinned image.
pub(super) const LOADED: [&str; 3] = ["anvil", "imap-login", "lmtp"];

/// A field of a user file: an address, an identifier or a hash. A colon or a line end would start another field.
fn field(value: &str) -> Result<&str, RenderError> {
    let plain = !value.is_empty() && value.len() <= 512 && value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-' | b'@' | b'/' | b'$' | b'=' | b',' | b'{' | b'}'));
    plain.then_some(value).ok_or(RenderError::Invalid("dovecot value"))
}

/// A Sieve string. Inside the quotes only the quote and the backslash mean anything, and both are escaped. A control
/// character can not be written in a script at all, so it is refused. Everything else, in whatever alphabet, is text.
pub(super) fn sieve_string(value: &str) -> Result<String, RenderError> {
    if value.is_empty() || value.chars().any(|c| c.is_control() || c.is_whitespace() || matches!(c, '\u{2028}' | '\u{2029}' | '\u{feff}')) { return Err(RenderError::Invalid("blocked sender")) }
    let mut text = String::with_capacity(value.len() + 2);
    text.push('"');
    for c in value.chars() {
        if matches!(c, '"' | '\\') { text.push('\\') }
        text.push(c);
    }
    text.push('"');
    Ok(text)
}

/// The full stops other than the ASCII one that IDNA reads as a full stop.
const MAPPED_STOPS: [&str; 3] = ["\u{3002}", "\u{ff0e}", "\u{ff61}"];
/// White space outside ASCII, which the store leaves where it is (it takes the ASCII kind out). A domain with one of them is compared with no entry.
const UNREAD: [&str; 18] = ["\u{a0}", "\u{1680}", "\u{2000}", "\u{2001}", "\u{2002}", "\u{2003}", "\u{2004}", "\u{2005}", "\u{2006}", "\u{2007}", "\u{2008}",
    "\u{2009}", "\u{200a}", "\u{2028}", "\u{2029}", "\u{202f}", "\u{205f}", "\u{3000}"];
/// Signs that are not seen and that no domain has: marks of the writing direction and other format signs. Mail leaves them
/// out before it compares (`blocking::ascii`). The store leaves them where they are when they make its conversion fail, so
/// that a name that looks like an entry is another text, wherever in the name the sign stands. So every list that is not
/// empty takes such a sender as blocked, one of another domain too: nobody can answer at such an address. A sign that the
/// conversion takes out is gone before the comparison and files nothing. The variation selectors above U+E0100 are not listed.
const UNSEEN: [&str; 48] = ["\u{ad}", "\u{34f}", "\u{180b}", "\u{180c}", "\u{180d}", "\u{180e}", "\u{180f}", "\u{200b}", "\u{200e}", "\u{200f}",
    "\u{202a}", "\u{202b}", "\u{202c}", "\u{202d}", "\u{202e}", "\u{2060}", "\u{2061}", "\u{2062}", "\u{2063}", "\u{2064}", "\u{2065}", "\u{2066}",
    "\u{2067}", "\u{2068}", "\u{2069}", "\u{206a}", "\u{206b}", "\u{206c}", "\u{206d}", "\u{206e}", "\u{206f}", "\u{feff}", "\u{fe00}", "\u{fe01}",
    "\u{fe02}", "\u{fe03}", "\u{fe04}", "\u{fe05}", "\u{fe06}", "\u{fe07}", "\u{fe08}", "\u{fe09}", "\u{fe0a}", "\u{fe0b}", "\u{fe0c}", "\u{fe0d}", "\u{fe0e}", "\u{fe0f}"];
/// The two joiners are not seen either, but some valid names in other alphabets hold them: both after a virama, a sign of
/// the Indic scripts, and U+200C also between two letters of a joined script such as Arabic (RFC 5892, appendix A). So a
/// domain with one is compared as text, which finds an entry with a joiner after it. At the start of a domain or directly after an ASCII sign
/// (`BEFORE_JOINER`) a joiner is never valid: such a domain is compared with no entry, as one with a sign of `UNSEEN`.
/// A joiner after a sign outside ASCII is not told apart from a valid one, so a blocked domain written with one is missed,
/// an entry in plain ASCII included (provisional, PRD 0093).
const JOINERS: [char; 2] = ['\u{200c}', '\u{200d}'];
const BEFORE_JOINER: &str = "abcdefghijklmnopqrstuvwxyz0123456789.-";
/// What a domain does not end in. The underscore and the hyphen may stand inside a name; Mail leaves them out at its end.
const NO_END: &str = r#""*_", "*-""#;
/// Every printable ASCII sign that is in no domain a sender can have, the underscore and the hyphen left out.
const NO_DOMAIN: &str = " !\"#$%&'()*+,/:;<=>?@[]^`{|}~";
/// A From header that may name more than one author. Some of them the store may not have read: an address it can not
/// parse beside one it can, or one after the 256th, where the pinned store stops reading (measured 2026-12-28). The
/// first four hold what stands between two authors; the last is asked only when the header holds no "<".
const SEVERAL: [&str; 4] = ["*,*", "*;*", "*<*<*", "*>*@*"];
const TWO_ADDRESSES: &str = "*@*@*";
/// A backslash after the @ of an address, in a header with brackets and in one without, each as the script writes it.
/// Mail reads it as an escape and takes it out; the store ends the domain there and finds another one.
const ESCAPED: [&str; 2] = [r"*<*@*\\\\*", r"*@*\\\\*"];
/// The most spellings of one name before the @ that are written out one by one. A name with more is written as one
/// test for each of its letters instead (`Spelled::Places`).
const SPELLINGS_MOST: usize = 16;
/// The most spellings of one domain's letters outside ASCII that are written out. A domain with more is written in
/// lower case and with all of them as capitals.
const DOMAIN_SPELLINGS_MOST: usize = 4;

/// For a letter, every other character outside ASCII that Mail's comparison lowers to it (`str::to_lowercase`, as
/// `blocking` uses it): its capital, and signs such as the Kelvin sign for k. The store's comparison ignores case
/// for the ASCII letters only, so these are the spellings a script has to name itself.
fn lowered_to(letter: char) -> &'static [char] {
    static TABLE: OnceLock<BTreeMap<char, Vec<char>>> = OnceLock::new();
    let table = TABLE.get_or_init(|| {
        let mut table: BTreeMap<char, Vec<char>> = BTreeMap::new();
        for other in '\u{80}'..=char::MAX {
            let mut lower = other.to_lowercase();
            if let (Some(first), None) = (lower.next(), lower.next()) { if first != other { table.entry(first).or_default().push(other) } }
        }
        table
    });
    table.get(&letter).map_or(&[], Vec::as_slice)
}

/// One place of a name: the text the entry holds there, then every other text Mail lowers to it.
fn places(text: &str, ascii: bool) -> Vec<Vec<String>> {
    let (mut places, mut letters) = (Vec::new(), text.chars().peekable());
    while let Some(letter) = letters.next() {
        // The one capital that lowers to two characters: the dotted capital I, to i and a combining dot.
        if ascii && letter == 'i' && letters.peek() == Some(&'\u{307}') {
            letters.next();
            places.push(vec!["i\u{307}".to_owned(), "\u{130}".to_owned()]);
            continue;
        }
        let mut spellings = vec![letter.to_string()];
        if ascii || !letter.is_ascii() { spellings.extend(lowered_to(letter).iter().map(char::to_string)) }
        // A capital sigma at the end of a word is lowered to the final form, which is no capital's own lower case.
        if letter == '\u{3c2}' { spellings.push("\u{3a3}".to_owned()) }
        places.push(spellings);
    }
    places
}

/// Every combination of the places' spellings, the entry's own first, or None when there are more than `most`.
fn combinations(places: &[Vec<String>], most: usize) -> Option<Vec<String>> {
    let count = places.iter().try_fold(1usize, |count, place| count.checked_mul(place.len()).filter(|count| *count <= most))?;
    Some((0..count).map(|mut index| places.iter().map(|place| { let chosen = &place[index % place.len()]; index /= place.len(); chosen.as_str() }).collect()).collect())
}

/// The spellings of an entry's domain that the store compares. Mail stores a domain in its ASCII form
/// (`blocking::entry`). The pinned store reads the domain of a From address through IDNA into its Unicode form, in
/// lower case and with mapped letters and full stops replaced, and it keeps the domain as it was written when that
/// conversion fails. So both forms are written: the Unicode form for a domain the store could convert, the ASCII form
/// for one it could not. A domain without an international label has one spelling.
///
/// The second list is for a domain the store kept as written, where a capital outside ASCII is still a capital: the
/// Unicode form with those letters as capitals, in every mixture for up to `DOMAIN_SPELLINGS_MOST` spellings and
/// beyond that with all of them as capitals. Each is a spelling that IDNA converts to the entry.
fn domain_spellings(domain: &str) -> Result<(Vec<String>, Vec<String>), RenderError> {
    // Letters, digits, hyphens and dots, so a pattern made of it holds exactly the wildcard the template writes.
    if !domain.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-')) { return Err(RenderError::Invalid("blocked sender")) }
    let mut spellings = vec![domain.to_owned()];
    let (unicode, converted) = idna::domain_to_unicode(domain);
    // The Unicode form is letters of other alphabets and the same ASCII characters. Anything else is not written.
    let plain = |text: &str| text.chars().all(|c| if c.is_ascii() { c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '-') } else { !c.is_control() && !c.is_whitespace() });
    if converted.is_err() || !plain(&unicode) || unicode == domain { return Ok((spellings, Vec::new())) }
    let places = places(&unicode, false);
    let written = combinations(&places, DOMAIN_SPELLINGS_MOST).unwrap_or_else(|| vec![unicode.clone(), places.iter().map(|place| place.get(1).unwrap_or(&place[0]).as_str()).collect()]);
    let capitals = written.into_iter().filter(|spelling| *spelling != unicode && plain(spelling) && idna::domain_to_ascii(spelling).is_ok_and(|ascii| ascii == domain)).collect();
    spellings.push(unicode);
    Ok((spellings, capitals))
}

/// How the name before the @ is written.
enum Spelled {
    /// Every spelling Mail lowers to the entry, each compared whole.
    Each(Vec<String>),
    /// Too many for that. `shape` is the name as a pattern in which each letter that has several spellings of the same
    /// length is any bytes of that length; `pins` gives, for each such letter, a pattern for each spelling that holds
    /// it at its place and any byte at every other place of the name. A name matches all of them exactly when it is one of the
    /// spellings. `both` is the name in lower case and with every such letter as a capital, for a header the store
    /// finds no address in.
    Places { shape: String, pins: Vec<Vec<String>>, both: Vec<String> },
}

/// A text as a pattern that matches only itself.
fn literal(text: &str) -> String {
    let mut pattern = String::with_capacity(text.len());
    for c in text.chars() {
        if matches!(c, '*' | '?' | '\\') { pattern.push('\\') }
        pattern.push(c);
    }
    pattern
}

/// The spellings of the name before the @. Mail compares it in lower case, in every alphabet (`blocking`). The
/// store's comparison ignores case for ASCII letters only, so every other character Mail lowers to a letter of the
/// name is written too: all combinations while they are at most `SPELLINGS_MOST`, each kept only if Mail does lower
/// it to the entry. Beyond that the name is written place by place, which needs spellings of one length: a spelling
/// of another length (the Kelvin sign for k, the dotted capital I) is then not written. A spelling is written at a
/// place only if Mail lowers it to the entry there (the capital sigma, which has two lower forms).
fn local_spellings(local: &str) -> Spelled {
    let places = places(local, true);
    if let Some(spellings) = combinations(&places, SPELLINGS_MOST) {
        return Spelled::Each(spellings.into_iter().filter(|spelling| spelling == local || spelling.to_lowercase() == local).collect())
    }
    let (mut shape, mut pins, mut offset) = (String::new(), Vec::new(), 0);
    let (mut lower, mut capitals) = (String::new(), String::new());
    for (index, place) in places.iter().enumerate() {
        let own = &place[0];
        // A spelling is one only where Mail lowers it to the entry at this place. That depends on the place for one
        // letter: a capital sigma is lowered to the final form at the end of a word and to the other form elsewhere,
        // so it spells a final sigma only at the end of a word, and the other sigma only elsewhere. Whether a place
        // is the end of a word is the same in every spelling: the letters around it are letters in each of theirs.
        let lowered = |spelling: &String| {
            let name: String = places.iter().enumerate().map(|(other, place)| if other == index { spelling.as_str() } else { place[0].as_str() }).collect();
            name.to_lowercase() == local
        };
        let same: Vec<&String> = place.iter().enumerate().filter(|(number, spelling)| spelling.len() == own.len() && (*number == 0 || lowered(spelling))).map(|(_, spelling)| spelling).collect();
        lower.push_str(own);
        capitals.push_str(same.get(1).copied().unwrap_or(own));
        if same.len() > 1 {
            shape.push_str(&"?".repeat(own.len()));
            // Without a "*": the pinned store does not compare text that stands between a "?" and a "*" ("??b*"
            // matches "aaaa"; measured, review of pull request 53), so each pattern is the whole name in bytes.
            pins.push(same.iter().map(|spelling| format!("{}{}{}", "?".repeat(offset), literal(spelling), "?".repeat(local.len() - offset - own.len()))).collect());
        } else {
            shape.push_str(&literal(own));
        }
        offset += own.len();
    }
    Spelled::Places { shape, pins, both: vec![lower, capitals] }
}

#[cfg(test)]
mod spelled {
    use super::*;

    /// A pattern of `Spelled::Places` against a name, byte by byte as the store compares: `?` is one byte, a backslash takes the next byte as itself.
    fn matches(pattern: &str, name: &str) -> bool {
        let (mut pattern, mut name) = (pattern.bytes(), name.bytes());
        loop {
            match pattern.next() {
                None => return name.next().is_none(),
                Some(b'*') => panic!("{pattern:?}: the pinned store does not compare text before a star as written"),
                Some(b'?') => { if name.next().is_none() { return false } }
                Some(byte) => { let byte = if byte == b'\\' { pattern.next().expect("an escaped byte") } else { byte }; if name.next() != Some(byte) { return false } }
            }
        }
    }

    /// A name with more spellings than are written out is blocked exactly when Mail lowers it to the entry, in every
    /// mixture of the spellings of its places: among them the capital sigma, which Mail lowers to the final form at
    /// the end of a word and to the other form elsewhere (review of pull request 53).
    #[test]
    fn a_long_name_is_matched_in_exactly_the_spellings_mail_lowers_to_it() {
        for local in ["αααασ", "αααας", "σαααα", "ςαααα", "αασαασ", "αασαας", "σσσσσ", "ςςςςς", "αα.σσ-σα", "αααααk", "o'σαααα", "ΐαααασ"] {
            let places = places(local, true);
            let Spelled::Places { shape, pins, both } = local_spellings(local) else { panic!("{local} has few spellings") };
            let every: Vec<Vec<&String>> = places.iter().map(|place| place.iter().filter(|spelling| spelling.len() == place[0].len()).collect()).collect();
            let count: usize = every.iter().map(Vec::len).product();
            assert!(count > SPELLINGS_MOST && count < 100_000, "{local}: {count}");
            let (mut blocked, mut lowered) = (0, 0);
            for mut index in 0..count {
                let name: String = every.iter().map(|place| { let chosen = place[index % place.len()]; index /= place.len(); chosen.as_str() }).collect();
                assert!(shape.len() >= name.len() && pins.iter().flatten().all(|pattern| pattern.len() >= name.len()));
                let engine = matches(&shape, &name) && pins.iter().all(|pin| pin.iter().any(|pattern| matches(pattern, &name)));
                let mail = name.to_lowercase() == local;
                assert_eq!(engine, mail, "{local}: {name} (Mail lowers it to {})", name.to_lowercase());
                blocked += usize::from(engine); lowered += usize::from(mail);
            }
            assert!(blocked == lowered && blocked >= 2, "{local}");
            for name in &both { assert_eq!(name.to_lowercase(), local, "{local}: {name}") }
        }
    }
}

/// The test of one list: an address entry matches that sender, a domain entry matches the domain and every name below
/// it, as Mail's own matching does (`blocking`, PRD 0067 B-1; the table of tests/engine/render-fixtures/blocked-matching
/// is run against both).
///
/// A From header that the store may not have read as Mail does is compared as text. It is one in which the store finds
/// no address, such as one whose domain ends in the root dot; one with a sign after or in the domain that no domain has, a
/// joiner in it, or an underscore or a hyphen at its end;
/// or one that may name several authors (`SEVERAL`). It is blocked when it holds an entry's address, or an entry's
/// domain anywhere after an @. One pattern for each
/// spelling is all a list of the longest entries has room for within the script limit, so the text is not held to
/// where a name begins or ends. A header
/// with no address that names no entry is not blocked.
///
/// Where the store leaves a domain unconverted that still holds a mapped full stop, which its conversion would have
/// replaced had it succeeded, or a sign of `UNREAD` or `UNSEEN`, or a joiner where none is valid, or where an address holds a
/// backslash (`ESCAPED`), the script can not compare, and a list that is not empty takes the sender as blocked.
/// That is the more restrictive reading (PRD 0093 files such mail in Junk and loses nothing).
fn listed(entries: &[&str]) -> Result<Option<String>, RenderError> {
    if entries.is_empty() { return Ok(None) }
    let (mut addresses, mut domains, mut below, mut named, mut placed) = (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for entry in entries {
        match entry.rsplit_once('@') {
            Some((local, domain)) => {
                let (spellings, capitals) = domain_spellings(domain)?;
                match local_spellings(local) {
                    Spelled::Each(locals) => {
                        for domain in &spellings {
                            for local in &locals { addresses.push(sieve_string(&format!("{local}@{domain}"))?) }
                        }
                        for domain in spellings.iter().chain(&capitals) {
                            for local in &locals { named.push(sieve_string(&format!("*{}@{domain}*", literal(local)))?) }
                        }
                    }
                    Spelled::Places { shape, pins, both } => {
                        let mut tests = vec![format!("address :matches :all \"from\" [{}]", spellings.iter().map(|domain| sieve_string(&format!("{shape}@{domain}"))).collect::<Result<Vec<_>, _>>()?.join(", "))];
                        for pin in pins { tests.push(format!("address :matches :localpart \"from\" [{}]", pin.iter().map(|pattern| sieve_string(pattern)).collect::<Result<Vec<_>, _>>()?.join(", "))) }
                        placed.push(format!(" allof (\n  {}\n )", tests.join(",\n  ")));
                        for domain in spellings.iter().chain(&capitals) {
                            for local in &both { named.push(sieve_string(&format!("*{}@{domain}*", literal(local)))?) }
                        }
                    }
                }
            }
            None => {
                let (spellings, capitals) = domain_spellings(entry)?;
                for domain in &spellings { domains.push(sieve_string(domain)?) }
                for domain in spellings.iter().chain(&capitals) {
                    below.push(sieve_string(&format!("*.{domain}"))?);
                    named.push(sieve_string(&format!("*@*{domain}*"))?);
                }
            }
        }
    }
    let list = |strings: &[String]| format!("[\n  {}\n ]", strings.join(",\n  "));
    let mut tests: Vec<String> = [("address :is :all \"from\"", &addresses), ("address :is :domain \"from\"", &domains), ("address :matches :domain \"from\"", &below)].into_iter()
        .filter(|(_, strings)| !strings.is_empty()).map(|(test, strings)| format!(" {test} {}", list(strings))).collect();
    tests.extend(placed);
    let signs = NO_DOMAIN.chars().map(|sign| if sign == '"' { r#""\"""#.to_owned() } else { format!("\"{sign}\"") }).chain(JOINERS.map(|sign| format!("\"{sign}\""))).collect::<Vec<_>>().join(", ");
    let several = SEVERAL.map(|pattern| format!("\"{pattern}\"")).join(", ");
    tests.push(format!(" allof (exists \"from\", anyof (\n  not address :matches :domain \"from\" \"*\",\n  address :contains :domain \"from\" [{signs}],\n  address :matches :domain \"from\" [{NO_END}],\n  header :matches \"from\" [{several}],
  allof (header :matches \"from\" [\"{TWO_ADDRESSES}\"], not header :matches \"from\" [\"*<*\"])\n ), header :matches \"from\" {})", list(&named)));
    tests.push(format!(" address :contains :domain \"from\" [{}]", MAPPED_STOPS.iter().chain(&UNREAD).chain(&UNSEEN).map(|sign| format!("\"{sign}\""))
        .chain(JOINERS.iter().flat_map(|sign| BEFORE_JOINER.chars().map(move |before| format!("\"{before}{sign}\"")))).collect::<Vec<_>>().join(", ")));
    tests.push(format!(" address :matches :domain \"from\" [{}]", JOINERS.map(|sign| format!("\"{sign}*\"")).join(", ")));
    tests.push(format!(" header :matches \"from\" [\"{}\"]", ESCAPED[0]));
    tests.push(format!(" allof (header :matches \"from\" [\"{}\"], not header :matches \"from\" [\"*<*\"])", ESCAPED[1]));
    Ok(Some(format!("anyof (\n{}\n)", tests.join(",\n"))))
}

fn script(tree: &mut Tree, path: &str, text: String) -> Result<(), RenderError> {
    if text.len() > SCRIPT_BYTES { return Err(RenderError::TooLarge("script")) }
    tree.put(Program::Dovecot, path, text)
}

const REQUIRE: &str = "require [\"fileinto\", \"mailbox\", \"imap4flags\"];\n";

/// One list: a sender on it is marked with the keyword of its level. Nothing is filed here and the run goes on, so
/// that the levels after this one mark the message too. The store keeps the marks from one script to the next.
fn level(entries: &[&str], keyword: &str) -> Result<String, RenderError> {
    Ok(match listed(entries)? {
        Some(test) => format!("if {test} {{\n addflag \"{keyword}\";\n}}\n"),
        None => String::new(),
    })
}

/// The end of the member's script, which every mailbox has: a message that any level marked is filed as junk, once,
/// with all its marks, and nothing after it runs.
fn filed() -> String {
    format!("if hasflag :is [{}] {{\n fileinto :create \"Junk\";\n stop;\n}}\n", KEYWORDS.map(|keyword| format!("\"{keyword}\"")).join(", "))
}

pub(super) fn render(plan: &Plan, tree: &mut Tree) -> Result<(), RenderError> {
    let settings = plan.settings;
    let limits = &settings.limits.0;
    let hostname = field(settings.deployment.hostname.as_str())?;
    let revision = format!("{}/dovecot", paths::REVISION);
    tree.put(Program::Dovecot, "dovecot.conf", format!(
"dovecot_config_version = 2.4.5
dovecot_storage_version = 2.4.5
base_dir = /run/dovecot
state_dir = /run/dovecot
log_path = /dev/stderr
default_internal_user = vmail
default_internal_group = vmail
default_login_user = vmail
hostname = {hostname}
postmaster_address = postmaster@{hostname}
protocols = imap lmtp
lmtp_hdr_delivery_address = none
ssl = required
ssl_min_protocol = TLSv1.2
ssl_server_cert_file = {certificate}
ssl_server_key_file = {key}
auth_mechanisms = plain
auth_allow_cleartext = no
auth_username_format = %{{user | lower}}
auth_failure_delay = {delay} secs
passdb passwd-file {{
  driver = passwd-file
  passwd_file_path = {revision}/passwd
}}
userdb passwd-file {{
  driver = passwd-file
  passwd_file_path = {revision}/users
}}
mail_driver = maildir
mail_path = ~/mail
mail_uid = {user}
mail_gid = {user}
mail_max_userip_connections = {connections}
namespace inbox {{
  inbox = yes
  mailbox Drafts {{
    auto = subscribe
    special_use = \\Drafts
  }}
  mailbox Junk {{
    auto = subscribe
    special_use = \\Junk
  }}
  mailbox Sent {{
    auto = subscribe
    special_use = \\Sent
  }}
  mailbox Trash {{
    auto = subscribe
    special_use = \\Trash
  }}
}}
service anvil {{
  chroot =
  executable = {loader} {programs}/anvil
}}
service imap-login {{
  chroot =
  executable = {loader} {programs}/imap-login
  inet_listener imap {{
    port = 0
  }}
  inet_listener imaps {{
    port = {imaps}
    ssl = yes
  }}
}}
service lmtp {{
  executable = {loader} {programs}/lmtp
  inet_listener lmtp {{
    port = {delivery}
  }}
}}
service auth {{
  inet_listener sign-in {{
    port = {sign_in}
  }}
}}
protocol lmtp {{
  mail_plugins {{
    sieve = yes
  }}
}}
sieve_plugins =
sieve_extensions = fileinto mailbox imap4flags
sieve_max_script_size = {script} B
sieve_script level1-server {{
  type = before
  path = {revision}/sieve/server.sieve
  bin_path = ~/sieve-bin
}}
sieve_script level2-organization {{
  type = before
  path = {revision}/sieve/domain/%{{user | domain}}.sieve
  bin_path = ~/sieve-bin
}}
sieve_script level3-mailbox {{
  type = before
  path = {revision}/sieve/mailbox/%{{user}}.sieve
  bin_path = ~/sieve-bin
}}
", loader = LOADER, programs = SERVICE_PROGRAMS, certificate = paths::TLS_CERTIFICATE, key = paths::TLS_KEY, delay = limits.sign_in_delay_seconds, user = STORE_USER, connections = limits.connections_per_mailbox,
        imaps = ports::IMAPS, delivery = ports::DELIVERY, sign_in = ports::SIGN_IN, script = SCRIPT_BYTES))?;

    let (mut users, mut delivered, mut passwd) = (String::new(), Vec::new(), String::new());
    for slot in &plan.slots {
        let (address, organization) = (field(slot.address)?, field(slot.organization)?);
        let home = format!("{}/{organization}/{}", paths::MAIL, slot.id.as_hyphenated());
        users.push_str(&format!("{address}::{STORE_USER}:{STORE_USER}::{home}\n"));
        delivered.push(format!("{}::{STORE_USER}:{STORE_USER}::{home}::userdb_user={address}\n", slot.internal()));
        if let Some(hash) = slot.credential { passwd.push_str(&format!("{address}:{}\n", field(hash)?)) }
    }
    // The lines a member's session is found by, then the lines a delivery is found by, each in its own order.
    delivered.sort_unstable();
    users.push_str(&delivered.concat());
    tree.put(Program::Dovecot, "users", users)?;
    tree.put(Program::Dovecot, "passwd", passwd)?;
    // The mailboxes whose mail the agent of the store may replace with another installation's: those of a closed
    // domain and no other. The store itself reads no such file.
    let mut closed: Vec<String> = plan.slots.iter().filter(|slot| slot.closed).map(|slot| format!("{}\n", slot.id.as_hyphenated())).collect();
    closed.sort_unstable();
    if !closed.is_empty() { tree.put(Program::Dovecot, "closed", closed.concat())?; }

    script(tree, "sieve/server.sieve", format!("{REQUIRE}{}", level(&plan.blocked, KEYWORDS[0])?))?;
    // One file for each domain that has a mailbox, holding the list of the organization that hosts the domain.
    let mut domains = std::collections::BTreeMap::new();
    for slot in &plan.slots {
        let domain = slot.address.rsplit_once('@').map(|(_, domain)| domain).ok_or(RenderError::Invalid("address"))?;
        domains.insert(field(domain)?, slot.organization);
    }
    for (domain, organization) in domains {
        let entries = plan.organizations.iter().find(|(name, _)| *name == organization).map(|(_, entries)| entries.as_slice()).ok_or(RenderError::Invalid("organization"))?;
        script(tree, &format!("sieve/domain/{domain}.sieve"), format!("{REQUIRE}{}", level(entries, KEYWORDS[1])?))?;
    }
    for slot in &plan.slots {
        let mut text = format!("{REQUIRE}{}{}", level(&slot.blocked, KEYWORDS[2])?, filed());
        // Blocked senders are filed before the spam verdict is looked at, and before any rule of the member's own. The
        // header is the filter's: the transport took out every copy the sender wrote before the filter saw the message.
        text.push_str(&format!("if header :is \"{SPAM_HEADER}\" \"Yes\" {{\n addflag \"{SPAM_KEYWORD}\";\n fileinto :create \"Junk\";\n stop;\n}}\n"));
        script(tree, &format!("sieve/mailbox/{}.sieve", field(slot.address)?), text)?;
    }
    Ok(())
}
