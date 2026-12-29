//! Blocked senders (PRD 0067): what an entry matches, which lists apply to a mailbox, and which levels block an address.
//! All three levels are stored (`settings`). The server and organization lists apply only to a mailbox whose address is
//! in the mail domains set at those levels (B-4); the personal list applies to every mailbox its owner has.

use std::collections::BTreeSet;
use fuzzypeanut_sdk::settings::Layers;
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level { Server, Organization, Personal }

impl Level {
    /// The level as the settings contract and the database name it.
    pub fn name(self) -> &'static str { match self { Level::Server => "server", Level::Organization => "organization", Level::Personal => "personal" } }
}

/// The domain in its ASCII form, lower case. None if it can't be a mail domain.
pub fn domain(value: &str) -> Option<String> {
    // IDNA maps other full stops, such as the ideographic one, so the root dot can appear only afterwards.
    let ascii = idna::domain_to_ascii(value.trim()).ok()?;
    let ascii = ascii.trim_end_matches('.').to_owned();
    // A single label is a whole top-level domain or a typing error, never one sender's domain.
    (ascii.contains('.') && crate::net::valid_host(&ascii)).then_some(ascii)
}

/// An entry as it is stored and compared: `person@example.com` or `example.com`. None if it is neither.
pub fn entry(value: &str) -> Option<String> {
    let value = value.trim();
    match value.rsplit_once('@') {
        None => domain(value),
        Some((local, host)) => {
            let local = local.to_lowercase();
            if local.is_empty() || local.len() > 64 || local.contains('@') || local.chars().any(|c| c.is_whitespace() || c.is_control()) { return None }
            Some(format!("{local}@{}", domain(host)?))
        }
    }
}

/// The longest name an entry can have, and how much of a longer one is looked at: its end, where the parent domains are.
const LONGEST: usize = 253;
const TAIL: usize = 1024;

/// A sender's domain in the form of an entry, or the end of one that is too long to be a domain (false).
fn ascii(host: &str) -> Option<(String, bool)> {
    // Characters that IDNA drops, or refuses and nobody sees. Without them the end of the name can't be pushed out of the
    // part that is looked at.
    let mut host: Vec<char> = host.chars().filter(|c| !matches!(c, '\u{ad}' | '\u{34f}' | '\u{180b}'..='\u{180f}' | '\u{200b}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
        | '\u{fe00}'..='\u{fe0f}' | '\u{e0100}'..='\u{e01ef}')).collect();
    const DOTS: [char; 4] = ['.', '\u{3002}', '\u{ff0e}', '\u{ff61}'];
    // The two joiners are part of some valid names, so they only go if the name isn't valid.
    const JOINERS: [char; 2] = ['\u{200c}', '\u{200d}'];
    if host.len() > TAIL { host.retain(|c| !JOINERS.contains(c)) }
    let (host, whole) = if host.len() <= TAIL { (host.iter().collect::<String>(), true) } else {
        let tail = &host[host.len() - TAIL..];
        (tail[tail.iter().position(|c| DOTS.contains(c))? + 1..].iter().collect(), false)
    };
    // A sender can write anything in From. If the domain as a whole is not valid, its labels are converted one by one, so
    // that an invalid name below a blocked domain still belongs to it.
    let host = idna::domain_to_ascii(&host).unwrap_or_else(|_| host.split(DOTS)
        .map(|label| idna::domain_to_ascii(label).or_else(|_| idna::domain_to_ascii(&label.replace(JOINERS, ""))).unwrap_or_else(|_| label.to_lowercase())).collect::<Vec<_>>().join("."));
    // IDNA also maps full-width forms of characters that can't be in a domain.
    Some((host.trim_end_matches(|c: char| c.is_ascii() && !c.is_ascii_alphanumeric()).to_owned(), whole))
}

/// Calls `with` with every entry that would block a sender: for each address in the text (`mime::addresses`), the address,
/// its domain and every parent domain. Nothing is collected, because a sender decides how many there are.
fn candidates(text: &str, mut with: impl FnMut(&str)) {
    for sender in crate::mime::addresses(text) {
        let trimmed = sender.host.trim_end_matches(|c: char| !c.is_alphanumeric());
        let hosts = [Some(sender.host.as_str()), (trimmed != sender.host).then_some(trimmed), sender.written.as_deref()];
        for (host, whole) in hosts.into_iter().flatten().filter_map(ascii) {
            // An entry's local part has at most 64 bytes in lower case.
            if whole && host.len() <= LONGEST && sender.local.len() <= 256 {
                let local = sender.local.to_lowercase();
                with(&format!("{local}@{host}"));
                if sender.quoted { with(&format!("\"{}\"@{host}", local.replace('\\', r"\\"))) }
            }
            let mut rest = host.as_str();
            loop {
                if rest.len() <= LONGEST && !rest.is_empty() { with(rest) }
                match rest.split_once('.') { Some((_, parent)) => rest = parent, None => break }
            }
        }
    }
}

/// The member's personal list in an organization, in the member's order. None if the member has not set it.
pub async fn personal<'e>(db: impl sqlx::PgExecutor<'e>, organization: &str, member: Uuid) -> Result<Option<Vec<String>>, sqlx::Error> {
    let row: Option<(bool, Vec<String>)> = sqlx::query_as("SELECT s.blocked_senders_set,
            coalesce(array_agg(b.entry ORDER BY b.position) FILTER (WHERE b.entry IS NOT NULL), '{}')
        FROM personal_setting s LEFT JOIN personal_blocked_sender b ON b.organization=s.organization AND b.actor=s.actor
        WHERE s.organization=$1 AND s.actor=$2 GROUP BY s.blocked_senders_set")
        .bind(organization).bind(member).fetch_optional(db).await?;
    Ok(row.and_then(|(set, entries)| set.then_some(entries)))
}

/// Whether a mailbox address is in one of the mail domains: the domain itself or a name below it, as for an entry (B-1).
pub fn in_domains<'a>(domains: impl IntoIterator<Item = &'a String>, address: &str) -> bool {
    let domains: BTreeSet<&str> = domains.into_iter().map(String::as_str).collect();
    let mut found = false;
    candidates(address, |name| found |= domains.contains(name));
    found
}

/// The stored lists of every level that apply to the mailbox `address`, which `owner` owns in `organization`. In a shared
/// mailbox the personal list is the owner's, never a delegate's (B-5). The server's and the organization's lists apply only
/// if the address is in the mail domains of either level; without a domain they have no effect (B-4). Another
/// organization's rows are never read. The levels are read in one consistent view (`settings::consistent`).
pub async fn levels(db: &sqlx::PgPool, organization: &str, owner: Uuid, address: &str) -> Result<Layers<Vec<String>>, sqlx::Error> {
    // All three levels as they were at one moment. Reading them one after the other could pair a server list from before
    // a change with an organization's domains from after it, and move mail that no committed settings ever blocked.
    let mut tx = crate::settings::consistent(db).await?;
    let levels = levels_in(&mut tx, organization, owner, address).await?;
    // The view ends here, before the caller talks to the mail server.
    tx.commit().await?;
    Ok(levels)
}

/// `levels` inside the caller's transaction, which must give one consistent view (`settings::consistent`, or
/// `REPEATABLE READ`). Live mail and the administrator's check of a sender (B-9) both decide with this.
pub async fn levels_in(tx: &mut sqlx::PgConnection, organization: &str, owner: Uuid, address: &str) -> Result<Layers<Vec<String>>, sqlx::Error> {
    use crate::settings::{Upper, stored};
    let server = stored(&mut *tx, Upper::Server, "", "").await?;
    let own = stored(&mut *tx, Upper::Organization, organization, "").await?;
    let personal = personal(&mut *tx, organization, owner).await?;
    let covered = in_domains(server.domains.iter().flatten().chain(own.domains.iter().flatten()), address);
    Ok(Layers { server: server.blocked.filter(|_| covered), organization: own.blocked.filter(|_| covered), personal })
}

/// When each of the entries that block a sender was added to its list, for the administrator's check (B-9). `found` is
/// what `Lists::blocking` returned for the lists of `levels_in`, read in the same transaction: only those entries are
/// reported, so a list that does not apply to the mailbox contributes nothing. In the order server, organization,
/// personal, and by entry within a level. Every entry of `found` is in the result: one without a stored time has None.
pub async fn added(tx: &mut sqlx::PgConnection, organization: &str, owner: Uuid, found: &[(Level, String)])
    -> Result<Vec<(Level, String, Option<chrono::DateTime<chrono::Utc>>)>, sqlx::Error>
{
    if found.is_empty() { return Ok(Vec::new()) }
    let entries: Vec<&str> = found.iter().map(|(_, entry)| entry.as_str()).collect();
    let rows: Vec<(String, String, chrono::DateTime<chrono::Utc>)> = sqlx::query_as("SELECT 'personal', entry, added_at FROM personal_blocked_sender
            WHERE organization=$1 AND actor=$2 AND entry = ANY($3)
        UNION ALL SELECT level, entry, added_at FROM level_entry WHERE list='blocked' AND entry = ANY($3)
            AND ((level='server' AND organization='') OR (level='organization' AND organization=$1))")
        .bind(organization).bind(owner).bind(&entries).fetch_all(&mut *tx).await?;
    Ok(dated(found, &rows))
}

/// Each found entry with the time its row (level, entry, time) has.
fn dated(found: &[(Level, String)], rows: &[(String, String, chrono::DateTime<chrono::Utc>)]) -> Vec<(Level, String, Option<chrono::DateTime<chrono::Utc>>)> {
    let mut result = Vec::new();
    for level in [Level::Server, Level::Organization, Level::Personal] {
        let mut at: Vec<_> = found.iter().filter(|(of, _)| *of == level)
            .map(|(_, entry)| (level, entry.clone(), rows.iter().find(|row| row.0 == level.name() && &row.1 == entry).map(|row| row.2))).collect();
        at.sort_by(|a, b| a.1.cmp(&b.1));
        result.extend(at);
    }
    result
}

/// The lists that apply to a mailbox, one for each level.
#[derive(Default)]
pub struct Lists { server: BTreeSet<String>, organization: BTreeSet<String>, personal: BTreeSet<String> }

impl Lists {
    /// Entries as `entry` returned them.
    pub fn new(server: Vec<String>, organization: Vec<String>, personal: Vec<String>) -> Lists {
        Lists { server: server.into_iter().collect(), organization: organization.into_iter().collect(), personal: personal.into_iter().collect() }
    }

    pub fn from_levels(levels: Layers<Vec<String>>) -> Lists {
        Lists::new(levels.server.unwrap_or_default(), levels.organization.unwrap_or_default(), levels.personal.unwrap_or_default())
    }

    pub fn is_empty(&self) -> bool { self.server.is_empty() && self.organization.is_empty() && self.personal.is_empty() }

    /// Every entry that blocks one of the From addresses, with its level. All levels add together.
    pub fn blocking<'a>(&self, from: impl IntoIterator<Item = &'a str>) -> Vec<(Level, String)> {
        let levels = [(Level::Server, &self.server), (Level::Organization, &self.organization), (Level::Personal, &self.personal)];
        let mut matched = BTreeSet::new();
        for text in from {
            candidates(text, |candidate| if levels.iter().any(|(_, list)| list.contains(candidate)) { matched.insert(candidate.to_owned()); });
        }
        matched.into_iter().flat_map(|entry| levels.iter().filter(|(_, list)| list.contains(&entry)).map(|(level, _)| (*level, entry.clone())).collect::<Vec<_>>()).collect()
    }
}

/// What the reader of a message in Junk is told (B-8): the levels that block it now, and nothing else about the lists
/// of the server and the organization. The personal list is the mailbox owner's (B-5): only the owner is told that it
/// blocks the message, with the owner's own entries that do. Another reader of a shared mailbox learns nothing about it.
pub fn shown(found: &[(Level, String)], owner: bool) -> serde_json::Value {
    let has = |level| found.iter().any(|(at, _)| *at == level);
    let mut levels = Vec::new();
    if has(Level::Server) { levels.push("server") }
    if has(Level::Organization) { levels.push("organization") }
    if owner && has(Level::Personal) { levels.push("personal") }
    let entries: Vec<&str> = found.iter().filter(|(level, _)| owner && *level == Level::Personal).map(|(_, entry)| entry.as_str()).collect();
    serde_json::json!({"levels": levels, "entries": entries})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_entry_without_a_stored_time_is_still_reported() {
        let at = chrono::DateTime::UNIX_EPOCH;
        let found = [(Level::Personal, "b.test".to_owned()), (Level::Personal, "a.test".to_owned()), (Level::Server, "a.test".to_owned())];
        assert_eq!(dated(&found, &[("personal".into(), "a.test".into(), at)]),
            [(Level::Server, "a.test".into(), None), (Level::Personal, "a.test".into(), Some(at)), (Level::Personal, "b.test".into(), None)]);
    }

    /// B-8: the answer names levels; of the entries it holds only the owner's own.
    #[test]
    fn a_reader_is_told_the_levels_and_only_the_owners_own_entries() {
        let lists = Lists::new(vec!["server.example".into(), "both.example".into()], vec!["organization.example".into(), "both.example".into()],
            vec!["x@server.example".into(), "mine.example".into()]);
        let all = lists.blocking(["x@server.example", "y@mail.organization.example", "z@mine.example"]);
        assert_eq!(shown(&all, true), serde_json::json!({"levels": ["server", "organization", "personal"], "entries": ["mine.example", "x@server.example"]}));
        // A delegate of a shared mailbox: the owner's personal list is not theirs to see.
        assert_eq!(shown(&all, false), serde_json::json!({"levels": ["server", "organization"], "entries": []}));
        assert_eq!(shown(&lists.blocking(["z@mine.example"]), false), serde_json::json!({"levels": [], "entries": []}));
        assert_eq!(shown(&lists.blocking(["q@both.example"]), true), serde_json::json!({"levels": ["server", "organization"], "entries": []}));
        assert_eq!(shown(&lists.blocking(["q@other.example"]), true), serde_json::json!({"levels": [], "entries": []}));
    }

    /// B-13: the check itself, for 500 new messages against 10,000 server, 10,000 organization and 1,000 personal entries.
    /// A synchronization builds the lists once and then looks every From address up in them.
    #[test]
    fn checking_500_messages_against_21000_entries_takes_far_less_than_a_second() {
        let list = |level: &str, entries: usize| (0..entries).map(|n| format!("{level}{n}.blocked.example")).collect::<Vec<_>>();
        let levels = Layers { server: Some(list("server", 10_000)), organization: Some(list("organization", 10_000)), personal: Some(list("personal", 1_000)) };
        // Two From addresses each, with names several labels deep; every 50th message is from a blocked domain.
        let messages: Vec<[String; 2]> = (0..500).map(|m| [format!("sender{m}@mail.news.sender{}.example", m % 97),
            if m % 50 == 0 { format!("x@deep.organization{m}.blocked.example") } else { format!("second{m}@other{m}.example") }]).collect();
        let started = std::time::Instant::now();
        let lists = Lists::from_levels(levels);
        let blocked = messages.iter().filter(|from| !lists.blocking(from.iter().map(String::as_str)).is_empty()).count();
        let elapsed = started.elapsed();
        assert_eq!(blocked, 10);
        println!("MEASURE checking 500 messages against 21,000 entries took {elapsed:?}");
        assert!(elapsed < std::time::Duration::from_secs(1), "checking 500 messages against 21,000 entries took {elapsed:?}");
    }

    fn blocks(value: &str, sender: &str) -> bool {
        !Lists::new(vec![], vec![], vec![entry(value).expect(value)]).blocking([sender]).is_empty()
    }

    #[test]
    fn entries_match_addresses_and_domains_with_their_subdomains() {
        for (value, sender) in [
            ("spammer.com", "a@spammer.com"), ("spammer.com", "a@mail.spammer.com"), ("spammer.com", "a@x.y.spammer.com"),
            ("Spammer.COM.", "A@MAIL.spammer.com"), ("mail.spammer.com", "a@mail.spammer.com"),
            ("Bad.Person@Example.com", "bad.person@EXAMPLE.com"), ("bad+tag@example.com", "bad+tag@example.com"),
            // International domains, in either form and any case, and with the full-width dot that IDNA maps.
            ("bücher.example", "a@xn--bcher-kva.example"), ("xn--bcher-kva.example", "a@BÜCHER.example"), ("bücher.example", "a@news。bücher.example"),
            ("jürgen@example.com", "JÜRGEN@example.com"),
            // An invalid name below a blocked domain is still below it.
            ("spammer.com", "a@under_score.spammer.com"), ("spammer.com", "a@-odd-.spammer.com"), ("spammer.com", "a@xn--a.spammer.com"),
            ("spammer.com", "\"x@y\"@spammer.com"), ("spammer.com", "a@spammer.com."),
            // Every full stop that IDNA knows, also as the root dot, in the sender and in the entry.
            ("spammer.com", "a@spammer.com\u{3002}"), ("spammer.com", "a@mail\u{ff0e}spammer\u{ff61}com\u{ff0e}"), ("spammer.com\u{3002}", "a@spammer.com"),
            ("bücher.example", "a@xn--a.bücher.example"), ("bücher.example", "a@xn--a\u{3002}BÜCHER.example\u{3002}"), ("xn--bcher-kva.example", "a@xn--a.xn--bcher-kva.example"),
            // White space, and characters that can't be in a domain.
            ("spammer.com", "a @ spammer.com"), ("spammer.com", "a@ spammer.com"), ("a@spammer.com", "a @spammer.com"), ("spammer.com", "a@spammer . com"),
            ("spammer.com", "a@spammer.com>"), ("spammer.com", "a@spammer.com;"), ("a@spammer.com", "[a@spammer.com]"), ("spammer.com", "a@spammer.com> x"),
            ("spammer.com", "a@spammer.com\u{bb}"), ("spammer.com", "a@spammer.com\u{ff1e}"), ("spammer.com", "a@bad!name.spammer.com"), ("spammer.com", "a@spam\u{ad}mer.com"),
            ("a@spammer.com", "\"a\"@spammer.com"), ("\"a\"@spammer.com", "\"a\"@spammer.com"), ("spammer.com", "a@spammer.com b@example.com"),
            // Characters that nobody sees in the domain, or that look like an @.
            ("spammer.com", "a@spam\u{200c}mer.com"), ("spammer.com", "a@\u{200d}spammer.com"), ("spammer.com", "a@spam\u{202e}mer.com"), ("spammer.com", "a@spammer.com\u{200f}"),
            ("a@spammer.com", "a\u{ff20}spammer.com"), ("spammer.com", "@spammer.com"), ("spammer.com", "a@b c.spammer.com"), ("spammer.com", "\"a\\\"@\"mail.spammer.com"), ("spammer.com", "a@example.com x.spammer.com"), ("spammer.com", "a@@spammer.com"), ("spammer.com", "x:@spammer.com"),
            // Two backslashes in quotation marks are one, and the entry can be written either way.
            (r"a\b@spammer.com", r#""a\\b"@spammer.com"#), (r"a\b@spammer.com", r"a\b@spammer.com"), (r#""a\\b"@spammer.com"#, r#""a\\b"@spammer.com"#), ("ab@spammer.com", r#""a\b"@spammer.com"#),
        ] { assert!(blocks(value, sender), "{value} must match {sender}") }
        for (value, sender) in [
            ("spammer.com", "a@notspammer.com"), ("spammer.com", "a@spammer.com.example"), ("spammer.com", "spammer.com@example.com"),
            ("spammer.com", "a@spammer.co"), ("mail.spammer.com", "a@spammer.com"), ("bad@example.com", "worse@example.com"),
            ("bad@example.com", "bad@mail.example.com"), ("bad@example.com", "notbad@example.com"), ("bad@example.com", "bad+tag@example.com"),
            ("bücher.example", "a@bucher.example"), ("bücher.example", "a@xn--a.notbücher.example"), ("spammer.com", "a@xn--a.spammer.com\u{3002}example"),
            // An @ or a name in a quoted local part belongs to somebody at another domain.
            ("spammer.com", "\"a@spammer.com\"@example.com"), ("a@spammer.com", "\"a@spammer.com\"@example.com"), ("a@spammer.com", "\"b a\"@spammer.com"),
            ("spammer.com", "a@spammer.computer"), ("spammer.com", "a@not spammer.com"), ("spammer.com", "a\u{ff20}spammer.com@example.com"), ("a@spammer.com", "b.a@spammer.com"),
            ("spammer.com", "a@notspammer\u{3002}com"), ("spammer.com", "spammer.com"), ("spammer.com", ""), ("spammer.com", "a@"),
            ("ab@spammer.com", r#""a\\b"@spammer.com"#), ("ab@spammer.com", r"a\b@spammer.com"), (r"a\b@spammer.com", "ab@spammer.com"), (r"a\b@spammer.com", r#""a\b"@spammer.com"#),
        ] { assert!(!blocks(value, sender), "{value} must not match {sender}") }
    }

    #[test]
    fn no_length_hides_a_blocked_domain() {
        let long = |n: usize, unit: &str| unit.repeat(n);
        for sender in [format!("{}@spammer.com", long(5_000, "l")), format!("a@{}spammer.com", long(5_000, "x.")), format!("a@spam{}mer.com", long(5_000, "\u{ad}")),
            format!("a@{}.spammer.com", long(5_000, "x")), format!("a@{}spammer.com", long(5_000, "é."))] {
            assert!(blocks("spammer.com", &sender), "{}", sender.len());
        }
        assert!(!blocks("spammer.com", &format!("a@{}notspammer.com", long(5_000, "x."))));
    }

    /// How senders were read before (623837d): the address of every author, up to 254 characters, from its last @.
    fn blocked_before(raw: &[u8], domain: &str) -> bool {
        let Some(message) = crate::mime::parser().parse_headers(raw) else { return false };
        message.headers().all(mail_parser::HeaderName::From).filter_map(|header| header.value().as_address())
            .flat_map(|list| list.mailboxes().filter_map(|m| m.address().map(|a| crate::mime::clean_line(a, 254))).collect::<Vec<_>>())
            .any(|address| address.rsplit_once('@').is_some_and(|(_, host)| {
                let host = idna::domain_to_ascii(host).unwrap_or_else(|_| host.split(['.', '\u{3002}', '\u{ff0e}', '\u{ff61}'])
                    .map(|label| idna::domain_to_ascii(label).unwrap_or_else(|_| label.to_lowercase())).collect::<Vec<_>>().join("."));
                let host = host.trim_end_matches('.');
                host == domain || host.ends_with(&format!(".{domain}"))
            }))
    }

    /// Reading more forms of an address must not lose one that was blocked before. This holds for the forms generated here;
    /// VERIFICATION.md names others that are missed.
    #[test]
    fn generated_senders_that_were_blocked_before_are_blocked() {
        let names = ["", "Bob ", "\"Bob\" ", "=?utf-8?q?Bob?= ", "\"b@example.com\" ", "Bob, ", "(c) ", "Team: ", "a@example.com, ", "a@example.com ", "\"open ", "(open "];
        let opens = ["", "<", "<<", "<("];
        let locals = ["a", "", "a@", "a@ ", "@", "a@b", "x:", ":", "[]", "\"\"", "\"a b\"", "\"a@b.example\"", "\"a\\\"", "=?utf-8?q?a?=", "=?utf-8?q?a=40b?=", "é", "a(c)", "(", ")", ">", "'", "a,", "a;", "a b", ".", "\\",
            "@r.example:a", "@spammer.com:a", "a\u{ff20}b.example", "a@b.example@"];
        let ats = ["@", " @", "@ ", "@\r\n ", "@(c)", "@(", "@.", "@!", "@[", "@\"", "@@", "@\u{200d}"];
        let hosts = ["spammer.com", "SPAMMER.com.", "mail.spammer.com", "bad!x.spammer.com", "x_y.spammer\u{3002}com", "b c.spammer.com"];
        let ends = ["", ">", ">>", ";>", " >", "@>", "]", ":", " x>", "> x", "> (c)", ", b@example.com", "(", "\"", "'"];
        let lists = Lists::new(vec!["spammer.com".into()], vec![], vec![]);
        let (mut before, mut lost) = (0, Vec::new());
        for name in names { for open in opens { for local in locals { for at in ats { for host in hosts { for end in ends {
            let raw = format!("From: {name}{open}{local}{at}{host}{end}\r\nTo: d@example.com\r\n\r\n");
            if !blocked_before(raw.as_bytes(), "spammer.com") { continue }
            before += 1;
            let found = crate::mime::senders(raw.as_bytes());
            let stored = crate::mime::summarize(raw.as_bytes()).from.address;
            if lists.blocking(found.iter().map(String::as_str)).is_empty() || !stored.contains('@') { lost.push(format!("{raw:?} {found:?} {stored:?}")) }
        } } } } } }
        println!("MEASURE {before} generated senders were blocked before, {} of them are not now", lost.len());
        assert!(before > 50_000 && lost.is_empty(), "{before} {} {:#?}", lost.len(), lost.iter().step_by(lost.len() / 60 + 1).collect::<Vec<_>>());
    }

    /// The other direction, which matters more: a valid address at another domain never matches, whatever its quoted local
    /// part, its comments and its name say.
    #[test]
    fn generated_valid_senders_at_another_domain_are_not_blocked() {
        let names = ["", "Bob ", "\"a@spammer.com\" ", "\"<a@spammer.com>\" ", "\"a@spammer.com, b\" ", "=?utf-8?q?a=40spammer.com?= ", "(a@spammer.com) ", "b@example.com, "];
        let locals = ["\"a@spammer.com\"", "\"a@spammer.com \"", "\" @spammer.com\"", "\"a @spammer.com\"", "\"a @spammer.com>\"", "\"<a@spammer.com>\"", "\"a@spammer.com> <b\"", "\"b,a@spammer.com\"", "\"b;a@spammer.com\"", "\"<a@spammer.com\"",
            "\"\\\"a@spammer.com\"", "\"\\\"a@spammer.com\\\"\"", "\"x:a@spammer.com\"", "\"@@spammer.com\"", "\"@\"", "\"(a@spammer.com\"", "\"a\u{ff20}spammer.com\"", "a\u{ff20}spammer.com", "a", "spammer.com", "\"a b\""];
        let ats = ["@", " @", "@ ", "@\r\n ", "\r\n @", " @\r\n\t", "@(c)", "(c)@", "@(c) ", " (c) @ (c) ", "@(a@spammer.com)", "(a@spammer.com)@", "@\r\n (a@spammer.com)\r\n "];
        let hosts = ["example.com", "example.com.", "spammer.com.example.com", "notspammer.com", "x\u{3002}example.com"];
        let ends = ["", " ", " (c)", " (a@spammer.com)", ", b@example.com", ", \"a@spammer.com\"@example.com"];
        let lists = Lists::new(vec!["spammer.com".into()], vec![], vec!["a@spammer.com".into()]);
        let (mut count, mut wrong) = (0, Vec::new());
        for name in names { for local in locals { for at in ats { for host in hosts { for end in ends { for angle in [false, true] {
            // A name needs the angle brackets.
            if !angle && !matches!(name, "" | "(a@spammer.com) " | "b@example.com, ") { continue }
            let address = if angle { format!("<{local}{at}{host}>") } else { format!("{local}{at}{host}") };
            let raw = format!("From: {name}{address}{end}\r\nTo: d@example.com\r\n\r\n");
            count += 1;
            let found = crate::mime::senders(raw.as_bytes());
            let stored = crate::mime::summarize(raw.as_bytes()).from.address;
            if !lists.blocking(found.iter().map(String::as_str)).is_empty() || !lists.blocking([stored.as_str()]).is_empty() { wrong.push(format!("{raw:?} {found:?} {stored:?}")) }
        } } } } } }
        println!("MEASURE {count} generated valid senders at another domain, {} of them are blocked", wrong.len());
        assert!(count > 50_000 && wrong.is_empty(), "{count} {} {:#?}", wrong.len(), wrong.iter().step_by(wrong.len() / 40 + 1).collect::<Vec<_>>());
    }

    /// Every character that RFC 5322 and RFC 6532 allow in a quoted string, in both directions: a sender is at the domain
    /// after the quoted local part, whatever address stands in it, and at no other. First each character by itself around
    /// the address in it, then a fixed sequence of random strings, also as the display name.
    #[test]
    fn generated_quoted_local_parts_do_not_change_the_domain_of_the_sender() {
        // qtext and what can be escaped, with the obsolete control characters; folded white space; and characters beyond
        // ASCII: of two to four bytes, full stops and @ of other widths, invisible ones and private ones.
        let mut pieces: Vec<String> = (1..=127u8).map(char::from).filter(|c| !matches!(c, '"' | '\\' | '\r' | '\n' | '\t')).map(String::from).collect();
        pieces.extend((1..=127u8).map(char::from).filter(|c| !matches!(c, '\r' | '\n')).map(|c| format!("\\{c}")));
        pieces.extend(["\t", "\r\n ", " \r\n\t", "\\ \r\n ", "\\\t\r\n ", "\\ \t \r\n\t", "é", "\u{a0}", "\u{ad}", "\u{200b}", "\u{202e}", "\u{3002}", "\u{ff0e}", "\u{ff20}", "\u{fe6b}", "\u{ff1c}", "\u{ff1e}", "\u{ff08}", "\u{e000}", "\u{e001}",
            "\u{e002}", "\u{e003}", "\u{e004}", "\u{f8ff}", "\u{1f600}", "\u{10fffd}"].map(String::from));
        // What looks like an encoded word is none in a quoted string: alone, and after white space, escaped or not.
        for word in ["=?utf-8?q?ADDRESS?=", "=?utf-8?q?a=40spammer.com?=", "=?utf-8?q?a=40example.com?=", "=?utf-8?b?YUBzcGFtbWVyLmNvbQ==?=", "=?utf-8?b?YUBleGFtcGxlLmNvbQ==?=", "=?utf-8?q?=22=3E?="] {
            pieces.extend(["", " ", "\t", "\\ ", "\\\t", "\\ \t", "\\ \r\n "].map(|before| format!("{before}{word}")));
        }
        let blocked = Lists::new(vec!["spammer.com".into()], vec![], vec![]);
        let (mut count, mut wrong) = (0, Vec::new());
        let mut check = |name: &str, local: &str, at: &str, angle: bool, from_blocked: bool, end: &str| {
            let (inner, host) = if from_blocked { ("a@example.com", "spammer.com") } else { ("a@spammer.com", "example.com") };
            let (name, local) = (name.replace("ADDRESS", inner), local.replace("ADDRESS", inner));
            let address = format!("\"{local}\"{at}{host}");
            let raw = if angle { format!("From: {name}<{address}>{end}\r\nTo: d@other.example\r\n\r\n") } else { format!("From: {address}{end}\r\nTo: d@other.example\r\n\r\n") };
            count += 1;
            let found = crate::mime::senders(raw.as_bytes());
            let stored = crate::mime::summarize(raw.as_bytes()).from.address;
            let hosts: Vec<String> = found.iter().flat_map(|text| crate::mime::addresses(text)).map(|s| s.host).collect();
            if hosts.is_empty() || hosts.iter().any(|h| h != host) || !stored.ends_with(&format!("@{host}"))
                || blocked.blocking(found.iter().map(String::as_str)).is_empty() == from_blocked || blocked.blocking([stored.as_str()]).is_empty() == from_blocked {
                wrong.push(format!("{raw:?} {found:?} {stored:?}"));
            }
        };
        let ats = ["@", " @ ", "@\r\n ", "(c)@", "@(c)"];
        for piece in &pieces { for form in ["PADDRESS", "ADDRESSP", "PADDRESSP", "xPyADDRESS", "ADDRESSxPy", "ADDRESSP b", "P ADDRESS", "ADDRESSPADDRESS", "PPADDRESSPP", "P\\\"ADDRESS", "ADDRESSP\\\"", "P\\\\ADDRESS"] {
            let local = form.replace("ADDRESS", "\0").replace('P', piece).replace('\0', "ADDRESS");
            for from_blocked in [false, true] { check(&format!("\"{local}\" "), "x", "@", true, from_blocked, "") }
            for at in ats { for angle in [false, true] { for from_blocked in [false, true] { check("Bob ", &local, at, angle, from_blocked, "") } } }
        } }
        // xorshift with a fixed start: the same strings in every run.
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = |below: usize| { state ^= state << 13; state ^= state >> 7; state ^= state << 17; (state % below as u64) as usize };
        for _ in 0..200_000 {
            let text = |next: &mut dyn FnMut(usize) -> usize| {
                let mut text: Vec<&str> = (0..next(8)).map(|_| if next(3) == 0 { ["(", ")", "<", ">", ",", ";", ":", "\\\"", "\\\\", "@", " "][next(11)] } else { pieces[next(pieces.len())].as_str() }).collect();
                for _ in 0..=next(2) { text.insert(next(text.len() + 1), "ADDRESS") }
                text.concat()
            };
            let local = text(&mut next);
            let name = match next(4) { 0 => String::new(), 1 => "Bob ".into(), 2 => "(c) ".into(), _ => format!("\"{}\" ", text(&mut next)) };
            let (at, angle, from_blocked, end) = (ats[next(ats.len())], next(3) > 0, next(2) == 0, ["", " ", " (c)"][next(3)]);
            check(&name, &local, at, angle, from_blocked, end);
        }
        println!("MEASURE {count} generated quoted local parts, {} of them with a wrong sender", wrong.len());
        assert!(count > 200_000 && wrong.is_empty(), "{count} {} {:#?}", wrong.len(), wrong.iter().step_by(wrong.len() / 40 + 1).collect::<Vec<_>>());
    }

    #[test]
    fn a_mailbox_is_in_a_mail_domain_or_below_it_and_nowhere_else() {
        let domains = vec!["example.test".to_owned(), "xn--bcher-kva.example".into()];
        for address in ["a@example.test", "A@Mail.Example.TEST", "a@bücher.example", "a@example.test."] {
            assert!(in_domains(&domains, address), "{address}");
        }
        for address in ["a@notexample.test", "a@example.test.other", "example.test", "a@test", "", "example.test@private.test"] {
            assert!(!in_domains(&domains, address), "{address}");
        }
        assert!(!in_domains(&Vec::new(), "a@example.test"), "no domain is set");
    }

    #[test]
    fn entries_that_are_neither_an_address_nor_a_domain_are_refused() {
        for value in ["", "  ", "com", "@example.com", "a b@example.com", "a@", "a@com", "a@b@example.com", "exa mple.com", "*.example.com", "https://example.com/", "a@example..com"] {
            assert_eq!(entry(value), None, "{value:?}");
        }
        assert_eq!(entry("a@Spammer.com\u{3002}").as_deref(), Some("a@spammer.com"));
        assert_eq!(entry(" Bücher.Example. ").as_deref(), Some("xn--bcher-kva.example"));
    }

    /// The module asks before it blocks a widely used provider's domain (B-7), and asks about the stored form of what
    /// the member chose. That holds only if every spelling of a domain has one stored form, and if the service stores
    /// that form as it is when the module sends it.
    #[test]
    fn every_spelling_of_a_domain_has_one_stored_form_which_is_stored_as_it_is() {
        for spelled in ["gmail.com", "GMAIL.COM", " Gmail.Com. ", "\u{ff47}\u{ff4d}\u{ff41}\u{ff49}\u{ff4c}.com", "\u{ff27}\u{ff2d}\u{ff21}\u{ff29}\u{ff2c}\u{3002}\u{ff43}\u{ff4f}\u{ff4d}",
            "gmail\u{3002}com", "gmail\u{ff0e}com", "gmail\u{ff61}com", "g\u{ad}mail.com"] {
            assert_eq!(entry(spelled).as_deref(), Some("gmail.com"), "{spelled:?}");
        }
        assert_eq!(entry("test@\u{ff47}\u{ff4d}\u{ff41}\u{ff49}\u{ff4c}.com").as_deref(), Some("test@gmail.com"));
        assert_eq!(entry("Test@gmail\u{3002}com").as_deref(), Some("test@gmail.com"));
        for stored in ["gmail.com", "mail.gmail.com", "mail.bulkmail.test", "a-b.c-d.example", "163.com", "t-online.de", "xn--bcher-kva.example"] {
            assert_eq!(entry(stored).as_deref(), Some(stored));
        }
        // A Punycode label is not another way to write an ASCII name.
        assert_eq!(entry("xn--gmail-.com"), None);
    }

    #[test]
    fn every_level_and_every_from_address_counts() {
        let lists = Lists::new(vec!["spammer.com".into()], vec!["mail.spammer.com".into()], vec!["me@example.org".into(), "spammer.com".into()]);
        assert_eq!(lists.blocking(["a@mail.spammer.com"]),
            [(Level::Organization, "mail.spammer.com".to_owned()), (Level::Server, "spammer.com".into()), (Level::Personal, "spammer.com".into())]);
        assert_eq!(lists.blocking(["friend@example.com", "ME@example.org"]), [(Level::Personal, "me@example.org".to_owned())]);
        assert!(lists.blocking(["friend@example.com"]).is_empty() && Lists::default().blocking(["a@spammer.com"]).is_empty());
    }

    #[test]
    fn large_lists_are_checked_quickly() {
        let many = |prefix: &str, n: usize| (0..n).map(|i| format!("{prefix}{i}.example")).collect::<Vec<_>>();
        let lists = Lists::new(many("s", 10_000), many("o", 10_000), many("p", 1_000));
        let started = std::time::Instant::now();
        for i in 0..500 { assert_eq!(lists.blocking([format!("a@x.y.s{}.example", i * 7).as_str()]).len(), 1) }
        assert!(started.elapsed().as_millis() < 500, "{:?}", started.elapsed());
    }
}
