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

/// The entries that would block a sender: the address, its domain and every parent domain.
fn candidates(address: &str) -> Vec<String> {
    let Some((local, host)) = address.trim().rsplit_once('@') else { return Vec::new() };
    // A sender can write anything in From. If the domain as a whole is not valid, its labels are converted one by one, so
    // that an invalid name below a blocked domain still belongs to it.
    let host = idna::domain_to_ascii(host).unwrap_or_else(|_| host.split(['.', '\u{3002}', '\u{ff0e}', '\u{ff61}'])
        .map(|label| idna::domain_to_ascii(label).unwrap_or_else(|_| label.to_lowercase())).collect::<Vec<_>>().join("."));
    let host = host.trim_end_matches('.').to_owned();
    let mut found = vec![format!("{}@{host}", local.to_lowercase())];
    let mut rest = host.as_str();
    loop {
        found.push(rest.to_owned());
        match rest.split_once('.') { Some((_, parent)) => rest = parent, None => return found }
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
    candidates(address).iter().skip(1).any(|name| domains.contains(name.as_str()))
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
        let mut found = Vec::new();
        for candidate in from.into_iter().flat_map(candidates).collect::<BTreeSet<_>>() {
            for (level, list) in [(Level::Server, &self.server), (Level::Organization, &self.organization), (Level::Personal, &self.personal)] {
                if list.contains(&candidate) { found.push((level, candidate.clone())) }
            }
        }
        found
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

    /// B-8: the answer names levels; of the entries it holds only the owner's own.
    #[test]
    fn an_entry_without_a_stored_time_is_still_reported() {
        let at = chrono::DateTime::UNIX_EPOCH;
        let found = [(Level::Personal, "b.test".to_owned()), (Level::Personal, "a.test".to_owned()), (Level::Server, "a.test".to_owned())];
        assert_eq!(dated(&found, &[("personal".into(), "a.test".into(), at)]),
            [(Level::Server, "a.test".into(), None), (Level::Personal, "a.test".into(), Some(at)), (Level::Personal, "b.test".into(), None)]);
    }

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
        ] { assert!(blocks(value, sender), "{value} must match {sender}") }
        for (value, sender) in [
            ("spammer.com", "a@notspammer.com"), ("spammer.com", "a@spammer.com.example"), ("spammer.com", "spammer.com@example.com"),
            ("spammer.com", "a@spammer.co"), ("mail.spammer.com", "a@spammer.com"), ("bad@example.com", "worse@example.com"),
            ("bad@example.com", "bad@mail.example.com"), ("bad@example.com", "notbad@example.com"), ("bad@example.com", "bad+tag@example.com"),
            ("bücher.example", "a@bucher.example"), ("bücher.example", "a@xn--a.notbücher.example"), ("spammer.com", "a@xn--a.spammer.com\u{3002}example"),
            ("spammer.com", "a@notspammer\u{3002}com"), ("spammer.com", "spammer.com"), ("spammer.com", ""), ("spammer.com", "a@"),
        ] { assert!(!blocks(value, sender), "{value} must not match {sender}") }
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
