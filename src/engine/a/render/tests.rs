//! The renderer against its fixtures (tests/engine/render-fixtures), in any order of its values, with hostile values
//! and with planted secrets. Only these tests read or write a file; the renderer does not.

use std::{collections::BTreeMap, fs, path::{Path, PathBuf}};
use serde::Deserialize;
use super::*;
use crate::engine::Refusal;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawSettings { deployment: RawDeployment, limits: RawLimits, sensitivity: Sensitivity, blocked: Vec<String>, organizations: Vec<RawOrganization> }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDeployment { hostname: String, transport: String, store: String, filter: String, resolver: String, #[serde(default)] mail: Option<String> }
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawLimits { message_bytes: u64, connections_per_minute: u32, messages_per_minute: u32, recipients_per_minute: u32, sign_ins_per_minute: u32,
    recipients_per_message: u32, connections_per_mailbox: u32, sign_in_delay_seconds: u32 }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOrganization { id: String, domains: Vec<RawDomain>, blocked: Vec<String>, mailboxes: Vec<RawMailbox> }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDomain { domain: String, state: String, dkim: Option<String> }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMailbox { id: Uuid, address: String, enabled: bool, credential: Option<String>, blocked: Vec<String> }

fn invalid(_: Refusal) -> RenderError { RenderError::Invalid("fixture value") }
fn listed(entries: &[String]) -> Result<Vec<Entry>, RenderError> { entries.iter().map(|entry| Entry::parse(entry).map_err(invalid)).collect() }

/// What the Engine A adapter will do with rows of Mail's tables: every value through its constructor, or nothing.
fn typed(raw: RawSettings) -> Result<Settings, RenderError> {
    let deployment = Deployment { hostname: Domain::parse(&raw.deployment.hostname).map_err(invalid)?, transport: Host::parse(&raw.deployment.transport)?,
        store: Host::parse(&raw.deployment.store)?, filter: Host::parse(&raw.deployment.filter)?, resolver: raw.deployment.resolver.parse().map_err(|_| RenderError::Invalid("resolver"))?,
        mail: raw.deployment.mail.as_deref().map(str::parse).transpose().map_err(|_| RenderError::Invalid("the address of Mail"))? };
    let limits = Limits::new(LimitValues { message_bytes: raw.limits.message_bytes, connections_per_minute: raw.limits.connections_per_minute, messages_per_minute: raw.limits.messages_per_minute,
        recipients_per_minute: raw.limits.recipients_per_minute, sign_ins_per_minute: raw.limits.sign_ins_per_minute, recipients_per_message: raw.limits.recipients_per_message,
        connections_per_mailbox: raw.limits.connections_per_mailbox, sign_in_delay_seconds: raw.limits.sign_in_delay_seconds })?;
    let mut organizations = Vec::new();
    for organization in raw.organizations {
        let (mut domains, mut mailboxes) = (Vec::new(), Vec::new());
        for domain in organization.domains {
            let state = match domain.state.as_str() { "unverified" => DomainState::Unverified, "active" => DomainState::Active, "disabled" => DomainState::Disabled, "closed" => DomainState::Closed, _ => return Err(RenderError::Invalid("state")) };
            domains.push(HostedDomain { domain: Domain::parse(&domain.domain).map_err(invalid)?, state, dkim: domain.dkim.map(|key| KeyReference::parse(&key).map_err(invalid)).transpose()? });
        }
        for mailbox in organization.mailboxes {
            mailboxes.push(HostedMailbox { id: MailboxId(mailbox.id), address: Address::parse(&mailbox.address).map_err(invalid)?, enabled: mailbox.enabled,
                credential: mailbox.credential.map(|hash| CredentialHash::parse(&hash)).transpose()?, blocked: listed(&mailbox.blocked)? });
        }
        organizations.push(Organization { id: OrganizationId::parse(&organization.id)?, domains, mailboxes, blocked: listed(&organization.blocked)? });
    }
    Ok(Settings { deployment, limits, sensitivity: raw.sensitivity, blocked: listed(&raw.blocked)?, organizations })
}

fn fixtures() -> PathBuf { Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/engine/render-fixtures") }
fn fixture(name: &str) -> Settings {
    typed(serde_json::from_slice(&fs::read(fixtures().join(name).join("settings.json")).expect("a settings fixture")).expect("settings.json")).expect("typed settings")
}
fn names() -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(fixtures()).expect("the fixtures").map(|entry| entry.expect("a fixture"))
        .filter(|entry| entry.path().join("settings.json").is_file()).map(|entry| entry.file_name().into_string().expect("a name")).collect();
    names.sort();
    names
}
fn read_tree(root: &Path, below: &Path, found: &mut BTreeMap<String, Vec<u8>>) {
    for entry in fs::read_dir(below).expect("a directory") {
        let path = entry.expect("an entry").path();
        if path.is_dir() { read_tree(root, &path, found) } else {
            found.insert(path.strip_prefix(root).expect("below the root").to_str().expect("a path").to_owned(), fs::read(&path).expect("a file"));
        }
    }
}
fn text<'a>(revision: &'a Revision, path: &str) -> &'a str { std::str::from_utf8(revision.files().get(path).unwrap_or_else(|| panic!("{path} is not rendered"))).expect("text") }

/// A script as its strings and everything else, with each string replaced by one mark.
fn sieve_tokens(script: &str) -> (String, Vec<String>) {
    let (mut shape, mut strings, mut chars) = (String::new(), Vec::new(), script.chars());
    while let Some(c) = chars.next() {
        if c != '"' { shape.push(c); continue }
        let mut string = String::new();
        loop {
            match chars.next().expect("a string ends") {
                '"' => break,
                '\\' => string.push(chars.next().expect("an escaped character")),
                other => string.push(other),
            }
        }
        strings.push(string);
        shape.push('S');
    }
    (shape, strings)
}

#[test]
fn every_fixture_renders_to_its_expected_tree() {
    let names = names();
    assert_eq!(names, ["address-reused", "empty", "hosted-name", "moving", "postmaster-mailbox", "states", "two-organizations"], "the fixtures");
    // MAIL_RENDER_FIXTURES=write replaces the expected trees (tools/engine-render-fixtures.sh). Otherwise they are compared.
    let write = std::env::var("MAIL_RENDER_FIXTURES").is_ok_and(|mode| mode == "write");
    for name in names {
        let rendered = render(&fixture(&name)).expect("a fixture renders");
        let expected = fixtures().join(&name).join("expected");
        if write {
            let _ = fs::remove_dir_all(&expected);
            for (path, bytes) in rendered.files() {
                let file = expected.join(path);
                fs::create_dir_all(file.parent().expect("a directory")).expect("a directory is made");
                fs::write(file, bytes).expect("a file is written");
            }
            fs::write(expected.join("revision.sha256"), format!("{}\n", rendered.hash())).expect("the hash is written");
        }
        let mut found = BTreeMap::new();
        read_tree(&expected, &expected, &mut found);
        assert_eq!(found.remove("revision.sha256").map(|hash| String::from_utf8(hash).expect("text")), Some(format!("{}\n", rendered.hash())), "{name}: the revision hash");
        assert_eq!(found.keys().collect::<Vec<_>>(), rendered.files().keys().collect::<Vec<_>>(), "{name}: the files");
        for (path, bytes) in rendered.files() {
            assert!(found[path] == *bytes, "{name}: {path} differs from the expected file. bash tools/engine-render-fixtures.sh writes the trees again.");
        }
        // The paths the deployment definitions start each program from.
        for path in ["postfix/main.cf", "postfix/master.cf", "dovecot/dovecot.conf", "rspamd/rspamd.conf"] { assert!(rendered.files().contains_key(path), "{name}: {path}") }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
/// `sender` is an address, written as `From: <sender>`. `header` is the text of the From header itself, for what a sender
/// can write there that is no address, and Mail's answer is then for the authors its own reader finds in it (`mime`).
/// `right` and `disposition` are the disposition of a difference against PRD 0067 B-1: which side is right, and why
/// the difference stands. Every one is provisional until the owner has answered.
struct MatchCase { entry: String, #[serde(default)] sender: String, header: Option<String>, engine: Option<String>, why: Option<String>, right: Option<String>, disposition: Option<String> }

/// The match table of blocked senders (tests/engine/render-fixtures/blocked-matching): for every case of cases.json,
/// what Mail's own matching (src/blocking.rs) answers, and the script the renderer writes for a mailbox whose own list
/// holds that entry and nothing else. tests/engine-render.sh gives each message to that script in the pinned store and
/// compares. A case where Engine A may differ from Mail says so itself, with the reason, and PRD 0093 lists it.
#[test]
fn the_match_table_holds_mails_answer_and_the_rendered_script_for_every_case() {
    let directory = fixtures().join("blocked-matching");
    let cases: Vec<MatchCase> = serde_json::from_slice(&fs::read(directory.join("cases.json")).expect("the cases")).expect("cases.json");
    assert!(cases.len() >= 60, "the table");
    let (mut files, mut entries, mut table, mut differences) = (BTreeMap::new(), Vec::new(), String::new(), Vec::new());
    for (number, case) in cases.iter().enumerate() {
        let stored = crate::blocking::entry(&case.entry).unwrap_or_else(|| panic!("{:?} is no entry", case.entry));
        let from = case.header.clone().unwrap_or_else(|| format!("<{}>", case.sender));
        let senders = match &case.header {
            Some(header) => crate::mime::senders(format!("From: {header}\r\n\r\n").as_bytes()),
            None => vec![case.sender.clone()],
        };
        let blocks = !crate::blocking::Lists::new(Vec::new(), Vec::new(), vec![stored.clone()]).blocking(senders.iter().map(String::as_str)).is_empty();
        let script = entries.iter().position(|known| *known == stored).unwrap_or_else(|| {
            let mut settings = fixture("two-organizations");
            settings.blocked.clear();
            for organization in &mut settings.organizations {
                organization.blocked.clear();
                for mailbox in &mut organization.mailboxes { mailbox.blocked.clear() }
            }
            settings.organizations[0].mailboxes[0].blocked = vec![Entry::parse(&stored).expect("an entry as Mail stores it")];
            let rendered = render(&settings).expect("rendered");
            files.insert(format!("scripts/{:03}.sieve", entries.len()), text(&rendered, "dovecot/sieve/mailbox/olivia@example.test.sieve").as_bytes().to_vec());
            entries.push(stored.clone());
            entries.len() - 1
        });
        // Engine A files the message exactly when Mail says the entry blocks the sender, unless the case names a difference.
        let files_it = match (case.engine.as_deref(), blocks) {
            (None, answer) => answer,
            (Some("files"), false) => true,
            (Some("misses"), true) => false,
            (other, _) => panic!("case {number}: {other:?} is not a difference from Mail's answer ({blocks})"),
        };
        assert_eq!(case.engine.is_some(), case.why.as_deref().is_some_and(|why| !why.is_empty()), "case {number}: a difference has a reason, and only a difference");
        // A difference that stands has a disposition against PRD 0067: which side is right, why, and that the owner has not answered.
        assert_eq!(case.engine.is_some(), case.right.is_some() && case.disposition.is_some(), "case {number}: a difference has a disposition, and only a difference");
        if let (Some(right), Some(disposition)) = (&case.right, &case.disposition) {
            assert!(right == "mail" || right == "engine", "case {number}: {right:?} is neither side");
            assert!(disposition.starts_with("Provisional, awaiting the owner. ") && disposition.len() > 80, "case {number}: the disposition");
        }
        if let Some(difference) = &case.engine { differences.push((number, difference.as_str())) }
        // A header is folded only where a header can be: its next line begins with white space.
        assert!(!from.replace("\n ", "").chars().any(|c| c.is_control() && c != '\t'), "case {number}");
        table.push_str(&format!("{number:03} {script:03} {} {}\n", if blocks { "blocks" } else { "passes" }, if files_it { "junk" } else { "inbox" }));
        files.insert(format!("messages/{number:03}.eml"), format!("From: {from}\nTo: olivia@example.test\nSubject: match {number:03}\n\nSynthetic.\n").into_bytes());
    }
    files.insert("table.txt".to_owned(), table.into_bytes());
    // Every difference is one PRD 0093 lists (Order, step 8, "Reviewed"): the store files more than Mail, or misses.
    assert_eq!(differences.iter().filter(|(_, kind)| *kind == "misses").count(), MATCH_MISSES, "{differences:?}");
    assert_eq!(differences.iter().filter(|(_, kind)| *kind == "files").count(), MATCH_FILES, "{differences:?}");
    let expected = directory.join("rendered");
    if std::env::var("MAIL_RENDER_FIXTURES").is_ok_and(|mode| mode == "write") {
        let _ = fs::remove_dir_all(&expected);
        for (path, bytes) in &files {
            let file = expected.join(path);
            fs::create_dir_all(file.parent().expect("a directory")).expect("a directory is made");
            fs::write(file, bytes).expect("a file is written");
        }
    }
    let mut found = BTreeMap::new();
    read_tree(&expected, &expected, &mut found);
    assert_eq!(found.keys().collect::<Vec<_>>(), files.keys().collect::<Vec<_>>(), "the files of the match table");
    for (path, bytes) in &files {
        assert!(found[path] == *bytes, "blocked-matching/rendered/{path} differs from what Mail and the renderer give. bash tools/engine-render-fixtures.sh writes it again.");
    }
}
/// The cases of the match table where Engine A delivers what Mail blocks, and where it files what Mail does not block.
const MATCH_MISSES: usize = 4;
const MATCH_FILES: usize = 15;

#[test]
fn the_same_values_give_the_same_bytes_in_any_order() {
    for name in names() {
        let settings = fixture(&name);
        let first = render(&settings).unwrap();
        assert_eq!(first, render(&settings).unwrap(), "{name}: rendered twice");
        // The same values handed over backwards, with every blocked sender named twice.
        let mut turned = settings.clone();
        turned.blocked.reverse();
        turned.blocked.extend(settings.blocked.iter().cloned());
        turned.organizations.reverse();
        for organization in &mut turned.organizations {
            organization.domains.reverse();
            organization.mailboxes.reverse();
            organization.blocked.reverse();
            organization.blocked.extend(organization.blocked.clone());
            for mailbox in &mut organization.mailboxes { mailbox.blocked.reverse(); mailbox.blocked.extend(mailbox.blocked.clone()) }
        }
        let second = render(&turned).unwrap();
        assert_eq!(first, second, "{name}: another order");
        assert_eq!(first.hash(), second.hash());
        assert_eq!(first.hash().len(), 64);
        for program in Program::ALL {
            assert_eq!(first.hash_of(program), second.hash_of(program));
            assert!(first.of(program).count() > 0, "{name}: {program:?} has files");
        }
        assert_eq!(Program::ALL.iter().map(|program| first.of(*program).count()).sum::<usize>(), first.files().len(), "{name}: every file belongs to a program");
    }
    // One changed value changes the hash, and only the hash of the programs that hold it.
    let settings = fixture("two-organizations");
    let (before, mut changed) = (render(&settings).unwrap(), settings.clone());
    changed.sensitivity = Sensitivity::High;
    let after = render(&changed).unwrap();
    assert_ne!(before.hash(), after.hash());
    assert_ne!(before.hash_of(Program::Rspamd), after.hash_of(Program::Rspamd));
    assert_eq!(before.hash_of(Program::Postfix), after.hash_of(Program::Postfix));
    assert_eq!(before.hash_of(Program::Dovecot), after.hash_of(Program::Dovecot));
}

#[test]
fn a_value_that_is_not_of_its_type_is_refused_before_rendering() {
    // Each line is one way to write configuration where a value belongs: a line end, a quote, a brace, a comment, a
    // separator of a table or a list, a variable of one of the three programs, a path, a letter that only looks right.
    let hostile = ["example.test\nmydestination = *", "example.test\r\n", "example.test\0", "example.test # comment", "example.test;", "example.test, other.test",
        "example.test other.test", "example.test\tother.test", "\"example.test\"", "'example.test'", "example.test\\", "{example.test}", "example.test }", "$myhostname",
        "${config_directory}.test", "$(hostname).test", "%{user}.test", "%d.test", "example.test:25", "[example.test]", "example.test/../../etc", "../example.test", "*.example.test",
        "example.test|command", "<example.test>", "example.test=x", "ex\u{430}mple.test", "exampl\u{0435}.test", "example\u{3002}test", "example.test\u{202e}", "example.test\u{200b}",
        "EXAMPLE.TEST", " example.test", "example.test ", ""];
    for value in hostile {
        assert_eq!(Domain::parse(value), Err(Refusal::Invalid), "domain {value:?}");
        assert_eq!(Address::parse(&format!("olivia@{value}")), Err(Refusal::Invalid), "address in {value:?}");
        assert!(Host::parse(value).is_err(), "host {value:?}");
        assert!(OrganizationId::parse(value).is_err(), "organization {value:?}");
        assert_eq!(KeyReference::parse(value), Err(Refusal::Invalid), "key reference {value:?}");
        assert!(CredentialHash::parse(value).is_err(), "credential hash {value:?}");
        if !value.is_empty() {
            assert_eq!(Entry::parse(&format!("pest@{value}")), Err(Refusal::Invalid), "blocked sender at {value:?}");
            // A blocked sender is whatever PRD 0067 stores, and the name before the @ may hold any sign. A line end or a space never.
            if value.chars().any(|c| c.is_whitespace() || c.is_control()) { assert_eq!(Entry::parse(&format!("{value}@blocked.test")), Err(Refusal::Invalid), "blocked sender {value:?}") }
        }
    }
    for local in ["olivia\nroot", "olivia root", "\"olivia\"", "olivia\\", "olivia#", "olivia:x", "olivia,liam", "olivia;", "olivia{", "olivia}", "olivia$x", "olivia%example.test", "olivia!x",
        "olivia|x", "olivia/..", "olivia*", "Olivia", "oliv\u{456}a", "\u{43e}livia", "olivia\u{200d}", ""] {
        assert_eq!(Address::parse(&format!("{local}@example.test")), Err(Refusal::Invalid), "local part {local:?}");
    }
    for value in ["postfix", "mail-engine-a-postfix", "postfix.mail-engine-a.svc.cluster.local"] { assert!(Host::parse(value).is_ok(), "{value}") }
    for value in ["192.0.2.1", "2001:db8::1", "-postfix", "postfix-", "post_fix", "postfix..engine", &"p".repeat(64)] { assert!(Host::parse(value).is_err(), "{value}") }
    for value in ["org-first", "0a0b", "7f3c2d1e-0000-4000-8000-000000000001"] { assert!(OrganizationId::parse(value).is_ok(), "{value}") }
    for value in ["org.first", "org/first", "org_first", "..", ".", "-org", "org-", &"o".repeat(64)] { assert!(OrganizationId::parse(value).is_err(), "{value}") }

    let hash = "{ARGON2ID}$argon2id$v=19$m=65536,t=3,p=1$c3ludGhldGljc2FsdHN5bnRo$c3ludGhldGljIGhhc2ggb2YgYSBzeW50aGV0aWMgY3JlZGVudGlhbA";
    assert!(CredentialHash::parse(hash).is_ok());
    for value in [&hash[10..], &hash.replace("{ARGON2ID}", "{PLAIN}"), &hash.replace("{ARGON2ID}", "{CLEARTEXT}"), &hash.replace("{ARGON2ID}", ""), &hash.replace("argon2id", "argon2i"),
        &hash.replace("v=19", "v=16"), &hash.replace("m=65536", "m=0"), &hash.replace("m=65536", "m=065536"), &hash.replace("t=3", "t=0"), &hash.replace("p=1", "p=99"),
        &hash.replace("p=1$", "p=1,x=1$"), &format!("{hash}$extra"), &format!("{hash}:0:0::/:/bin/sh"), &format!("{hash}\nroot:{hash}"), &format!("{hash} "), &hash[..hash.len() - 30],
        &hash.replace("c3ludGhldGljc2FsdHN5bnRo", "short"), &hash.replace("c3ludGhldGljc2FsdHN5bnRo", "c3ludGhldGljc2FsdHN5bnR="), "synthetic-credential", "{ARGON2ID}", ""] {
        assert!(CredentialHash::parse(value).is_err(), "{value:?}");
    }

    let sound = LimitValues { message_bytes: 26_214_400, connections_per_minute: 60, messages_per_minute: 120, recipients_per_minute: 600, sign_ins_per_minute: 12,
        recipients_per_message: 100, connections_per_mailbox: 10, sign_in_delay_seconds: 2 };
    assert!(Limits::new(sound).is_ok());
    // Zero would mean "no limit" to the programs, and a number beyond its range is no setting.
    for values in [LimitValues { message_bytes: 0, ..sound }, LimitValues { message_bytes: 65_535, ..sound }, LimitValues { message_bytes: 157_286_401, ..sound },
        LimitValues { message_bytes: u64::MAX, ..sound }, LimitValues { connections_per_minute: 0, ..sound }, LimitValues { connections_per_minute: 10_001, ..sound },
        LimitValues { messages_per_minute: 0, ..sound }, LimitValues { messages_per_minute: u32::MAX, ..sound }, LimitValues { recipients_per_minute: 0, ..sound },
        LimitValues { recipients_per_minute: 100_001, ..sound }, LimitValues { sign_ins_per_minute: 0, ..sound }, LimitValues { sign_ins_per_minute: 10_001, ..sound },
        LimitValues { recipients_per_message: 0, ..sound }, LimitValues { recipients_per_message: 1_001, ..sound }, LimitValues { connections_per_mailbox: 0, ..sound },
        LimitValues { connections_per_mailbox: 1_001, ..sound }, LimitValues { sign_in_delay_seconds: 0, ..sound }, LimitValues { sign_in_delay_seconds: 31, ..sound }] {
        assert_eq!(Limits::new(values), Err(RenderError::Invalid("limit")), "{values:?}");
    }
}

#[test]
fn a_value_that_passed_no_constructor_is_refused_by_the_renderer() {
    // The types can be built without their constructors inside this crate. The renderer checks every value again and
    // each program's module refuses what its files can not hold, so nothing is written.
    let sound = fixture("two-organizations");
    let injected = "example.test\nmydestination = *";
    let changes: [(&str, fn(&mut Settings, &str)); 12] = [
        ("hostname", |settings, value| settings.deployment.hostname = Domain(value.to_owned())),
        ("transport", |settings, value| settings.deployment.transport = Host(value.to_owned())),
        ("store", |settings, value| settings.deployment.store = Host(value.to_owned())),
        ("filter", |settings, value| settings.deployment.filter = Host(value.to_owned())),
        ("organization", |settings, value| settings.organizations[0].id = OrganizationId(value.to_owned())),
        ("domain", |settings, value| settings.organizations[0].domains[0].domain = Domain(value.to_owned())),
        ("key reference", |settings, value| settings.organizations[0].domains[0].dkim = Some(KeyReference(value.to_owned()))),
        ("address", |settings, value| settings.organizations[0].mailboxes[0].address = Address(format!("olivia@{value}"))),
        ("credential hash", |settings, value| settings.organizations[0].mailboxes[0].credential = Some(CredentialHash(value.to_owned()))),
        ("server blocked sender", |settings, value| settings.blocked.push(Entry(value.to_owned()))),
        ("organization blocked sender", |settings, value| settings.organizations[1].blocked.push(Entry(value.to_owned()))),
        ("personal blocked sender", |settings, value| settings.organizations[1].mailboxes[0].blocked.push(Entry(value.to_owned()))),
    ];
    for (what, change) in changes {
        for value in [injected, "x\" ; } worker \"controller\" { password = \"q1\"; } #", "a b", "${config_directory}", "%{user}", "olivia@example.test:{PLAIN}secret", "../../etc/passwd", ""] {
            let mut settings = sound.clone();
            change(&mut settings, value);
            assert!(matches!(render(&settings), Err(RenderError::Invalid(_) | RenderError::Conflict(_))), "{what} as {value:?} was rendered");
        }
    }
    let mut settings = sound.clone();
    settings.limits = Limits(LimitValues { message_bytes: 0, ..settings.limits.0 });
    assert_eq!(render(&settings), Err(RenderError::Invalid("limit")));
    // The encoders themselves, without the checks before them.
    for value in ["a\nb@x.test", "a\rb@x.test", "a\0b@x.test", "a b@x.test", "a\tb@x.test", "a\u{2028}b@x.test", "a\u{85}b@x.test", "\u{feff}a@x.test", ""] {
        assert_eq!(dovecot::sieve_string(value), Err(RenderError::Invalid("blocked sender")), "{value:?}");
    }
}

#[test]
fn a_blocked_sender_with_signs_of_a_script_stays_a_string() {
    // PRD 0067 stores these: the name before the @ may hold any sign but a space or a control character.
    let hostile = ["\"@blocked.test", "\\@blocked.test", "a\"b\\c@blocked.test", "\\\"@blocked.test", "\"];stop;#@blocked.test", "\"]{discard;}#@blocked.test", "a#b@blocked.test",
        "/*a*/@blocked.test", "a;b@blocked.test", "{a}@blocked.test", "[a]@blocked.test", "a,b@blocked.test", "a:b@blocked.test", "text:@blocked.test", "${hex:22}@blocked.test",
        "${unicode:0022}@blocked.test", "*@blocked.test", "?@blocked.test", "a*b?c@blocked.test", "$fp_blocked_server@blocked.test", "%{user}@blocked.test", "$config_directory@blocked.test",
        "\u{430}dmin@blocked.test", "\u{ff02}@blocked.test", "a\u{200b}b@blocked.test", "a\u{202e}b@blocked.test", "\u{1f4e7}@blocked.test", "pest@xn--bcher-kva.test", "'--@blocked.test"];
    let benign: Vec<String> = (0..hostile.len()).map(|index| format!("pest{index}@blocked.test")).collect();
    let with = |entries: &[String]| {
        let mut settings = fixture("two-organizations");
        let listed = listed(entries).expect("PRD 0067 stores these entries");
        settings.blocked = listed.clone();
        settings.organizations[0].blocked = listed.clone();
        settings.organizations[0].mailboxes[0].blocked = listed;
        render(&settings).expect("rendered")
    };
    let (plain, signs) = (with(&benign), with(&hostile.map(str::to_owned)));
    assert_eq!(plain.files().keys().collect::<Vec<_>>(), signs.files().keys().collect::<Vec<_>>(), "the same files");
    let mut scripts = 0;
    for (path, bytes) in signs.files() {
        if !path.ends_with(".sieve") {
            // A blocked sender reaches no other file of any program.
            assert_eq!(bytes, &plain.files()[path], "{path} changed with the blocked senders");
            continue;
        }
        let (shape, strings) = sieve_tokens(std::str::from_utf8(bytes).unwrap());
        let (plain_shape, plain_strings) = sieve_tokens(text(&plain, path));
        // Outside its strings the script is the one the harmless entries give: no entry became a command, a test, a list end or a comment.
        // An entry may be written in more than one spelling, so a list may be longer; nothing else differs.
        let lists = |shape: &str| { let mut shape = shape.to_owned(); while shape.contains("  S,\n  S") { shape = shape.replace("  S,\n  S", "  S") } shape };
        assert_eq!(lists(&shape), lists(&plain_shape), "{path}");
        assert!(strings.len() >= plain_strings.len(), "{path}");
        if ["dovecot/sieve/server.sieve", "dovecot/sieve/domain/example.test.sieve", "dovecot/sieve/mailbox/olivia@example.test.sieve"].contains(&path.as_str()) {
            scripts += 1;
            for entry in hostile { assert_eq!(strings.iter().filter(|string| *string == entry).count(), 1, "{path}: {entry:?} is one whole string") }
        } else {
            assert_eq!(strings, plain_strings, "{path}: another organization's or mailbox's script holds none of them");
        }
        for string in &strings { assert!(!string.chars().any(|c| c.is_control()), "{path}") }
    }
    assert_eq!(scripts, 3);
    // An address entry is compared as a whole and never as a pattern; only a domain entry gets the one wildcard the template writes.
    let server = text(&signs, "dovecot/sieve/server.sieve");
    // The other two patterns on a domain are fixed lines, for what a domain does not end in and does not begin with. They hold no entry.
    let mut others = server.to_owned();
    for fixed in [" address :matches :domain \"from\" [\"*_\", \"*-\"],", " address :matches :domain \"from\" [\"\u{200c}*\", \"\u{200d}*\"],"] {
        assert_eq!(others.matches(fixed).count(), 1, "{server}");
        others = others.replacen(fixed, "", 1);
    }
    assert!(server.contains("address :is :all \"from\" [") && !others.contains(":matches :domain \"from\" ["), "{server}");
}

#[test]
fn every_level_marks_a_blocked_sender_and_only_the_members_script_files_it_once() {
    // PRD 0067 B-8: the reader shows every level that blocks a sender. The server's and the organization's script only
    // mark, so the scripts after them still run; the member's script, which every mailbox has, files a marked message.
    let filing = "if hasflag :is [\"$fp_blocked_server\", \"$fp_blocked_organization\", \"$fp_blocked_personal\"] {\n fileinto :create \"Junk\";\n stop;\n}\n";
    for name in names() {
        let rendered = render(&fixture(&name)).unwrap();
        // By address: the name a delivery runs under, whichever line of the file found the mailbox.
        let users: Vec<&str> = text(&rendered, "dovecot/users").lines().map(|line| line.split(':').next().unwrap()).filter(|user| !user.ends_with(INTERNAL_DOMAIN)).collect();
        for user in &users {
            // The three scripts the store runs for this mailbox, in the order of dovecot.conf.
            let domain = user.rsplit_once('@').unwrap().1;
            let server = text(&rendered, "dovecot/sieve/server.sieve");
            let organization = text(&rendered, &format!("dovecot/sieve/domain/{domain}.sieve"));
            let member = text(&rendered, &format!("dovecot/sieve/mailbox/{user}.sieve"));
            for (script, keyword) in [(server, "$fp_blocked_server"), (organization, "$fp_blocked_organization")] {
                assert!(!script.contains("fileinto :") && !script.contains("stop;") && !script.contains("hasflag"), "{name}: a level above the member files or ends the run");
                for other in dovecot::KEYWORDS.iter().filter(|other| **other != keyword).chain([&dovecot::SPAM_KEYWORD]) { assert!(!script.contains(other), "{name}: {other}") }
                assert_eq!(script.matches("addflag").count(), usize::from(script.contains(keyword)), "{name}");
            }
            assert_eq!(member.matches(filing).count(), 1, "{name}: {user}");
            assert_eq!(member.matches("fileinto :create \"Junk\";").count(), 2, "{name}: {user}: once for a blocked sender, once for spam");
            // The member's own mark comes before the filing, and the spam verdict after it.
            let at = member.find(filing).unwrap();
            assert!(member[..at].matches("addflag").count() <= 1 && !member[..at].contains("fileinto :") && member[at + filing.len()..].contains("\"$fp_spam\""), "{name}: {user}");
            assert!(!member.contains("$fp_blocked_server\";") && !member.contains("$fp_blocked_organization\";"), "{name}: {user}");
        }
        let scripts = rendered.files().keys().filter(|path| path.starts_with("dovecot/sieve/mailbox/")).count();
        assert_eq!(scripts, users.len(), "{name}: every mailbox has the script that files");
    }
    let rendered = render(&fixture("two-organizations")).unwrap();
    let order: Vec<&str> = text(&rendered, "dovecot/dovecot.conf").lines().filter_map(|line| line.strip_prefix("sieve_script ")).collect();
    assert_eq!(order, ["level1-server {", "level2-organization {", "level3-mailbox {"]);
}

#[test]
fn the_spam_header_is_the_filters_alone() {
    // The store's script trusts one header. The filter writes it, and the transport takes out every copy a sender wrote
    // before the filter sees the message, so a sender can neither have mail filed as spam nor keep it from being filed.
    for name in names() {
        let rendered = render(&fixture(&name)).unwrap();
        assert!(text(&rendered, "postfix/main.cf").lines().any(|line| line == "header_checks = regexp:$config_directory/header_checks"), "{name}");
        // One fixed pattern: the header by its whole name, whatever its case and the space before the colon. No value reaches it.
        // The two after it refuse a message whose header names an internal address (piece 8c-31).
        let checks: Vec<&str> = text(&rendered, "postfix/header_checks").lines().collect();
        assert!(checks.len() == 3 && checks[0] == "/^X-Spam[[:space:]]*:/ IGNORE" && checks[1].contains("|Sender|To)[[:space:]]*:[^@%]*[@%].*m(") && checks[1].ends_with(")*d/ REJECT 5.7.1 No such address") && checks[2].contains("|Sender|To)[[:space:]]*:.*m(") && checks[2].ends_with(")*d.*!/ REJECT 5.7.1 No such address"), "{name}: {checks:?}");
        assert!(text(&rendered, "rspamd/rspamd.conf").contains("  spam_header = \"X-Spam\";\n"), "{name}");
        // Nothing lets a header that the filter adds go through the same table.
        assert!(!text(&rendered, "postfix/main.cf").contains("milter_header_checks"), "{name}");
        for (path, bytes) in rendered.files() {
            let Some(user) = path.strip_prefix("dovecot/sieve/mailbox/") else { continue };
            let script = std::str::from_utf8(bytes).unwrap();
            // The one header whose value decides is the filter's. A blocked-senders test may read the From header as text,
            // for a header the store finds no address in, and no other.
            assert_eq!(script.matches("header :is \"X-Spam\"").count(), 1, "{name}: {user}: the filter's header is read once");
            assert_eq!(script.matches("header ").count(), 1 + script.matches("header :matches \"from\" [").count(), "{name}: {user}: no other header is read");
            assert!(script.ends_with("if header :is \"X-Spam\" \"Yes\" {\n addflag \"$fp_spam\";\n fileinto :create \"Junk\";\n stop;\n}\n"), "{name}: {user}");
        }
        // The scripts above the member's read no header but From.
        for (path, bytes) in rendered.files() {
            if path.ends_with(".sieve") && !path.starts_with("dovecot/sieve/mailbox/") {
                let script = std::str::from_utf8(bytes).unwrap();
                assert!(!script.contains("X-Spam") && script.matches("header ").count() == script.matches("header :matches \"from\" [").count(), "{name}: {path}");
            }
        }
    }
}

#[test]
fn no_rendered_file_holds_a_credential_or_a_key() {
    // The credentials these hashes were made from, in the pinned Dovecot, and what a key file starts with. Synthetic.
    let planted = ["synthetic-credential-olivia", "synthetic-credential-noah", "synthetic-credential-amara", "PRIVATE KEY", "BEGIN ", "{PLAIN}", "{CLEARTEXT}"];
    for name in names() {
        let settings = fixture(&name);
        let rendered = render(&settings).unwrap();
        let hashes: Vec<&str> = settings.organizations.iter().flat_map(|organization| &organization.mailboxes).filter_map(|mailbox| mailbox.credential.as_ref()).map(|hash| hash.0.as_str()).collect();
        for (path, bytes) in rendered.files() {
            let file = std::str::from_utf8(bytes).expect("every rendered file is text");
            for secret in planted { assert!(!file.contains(secret), "{name}: {path} holds {secret:?}") }
            // A salted hash is in the store's sign-in file and nowhere else, and only for a mailbox that may sign in.
            for hash in &hashes { assert!(path == "dovecot/passwd" || !file.contains(hash), "{name}: {path} holds a credential hash") }
            if path != "dovecot/passwd" { assert!(!file.contains("$argon2"), "{name}: {path}") }
        }
        // A key is named, never held: the filter is told a path below the operator's secrets and the name of the key.
        let filter = text(&rendered, "rspamd/rspamd.conf");
        for line in filter.lines().filter(|line| line.trim_start().starts_with("path = ") && line.contains(".key")) { assert!(line.contains("\"/secrets/dkim/"), "{name}: {line}") }
        assert!(!format!("{settings:?}").contains("$argon2"), "{name}: the hash is printed with the settings");
    }
}

#[test]
fn only_what_is_hosted_and_open_is_rendered() {
    let rendered = render(&fixture("two-organizations")).unwrap();
    assert_eq!(text(&rendered, "postfix/virtual_domains"), "example.test hosted\nsecond.test hosted\n");
    assert_eq!(text(&rendered, "postfix/virtual_aliases"), "emma@example.test 0a000000-0000-4000-8000-000000000003@mailbox.invalid\nliam@example.test 0a000000-0000-4000-8000-000000000002@mailbox.invalid\n\
noah@second.test 0b000000-0000-4000-8000-000000000001@mailbox.invalid\nolivia@example.test 0a000000-0000-4000-8000-000000000001@mailbox.invalid\n\
0a000000-0000-4000-8000-000000000001@sender.mailbox.invalid 0a000000-0000-4000-8000-000000000001@mailbox.invalid\n0a000000-0000-4000-8000-000000000002@sender.mailbox.invalid 0a000000-0000-4000-8000-000000000002@mailbox.invalid\n\
0a000000-0000-4000-8000-000000000003@sender.mailbox.invalid 0a000000-0000-4000-8000-000000000003@mailbox.invalid\n0b000000-0000-4000-8000-000000000001@sender.mailbox.invalid 0b000000-0000-4000-8000-000000000001@mailbox.invalid\n");
    assert_eq!(text(&rendered, "postfix/virtual_mailboxes"), "0a000000-0000-4000-8000-000000000001@mailbox.invalid hosted\n0a000000-0000-4000-8000-000000000002@mailbox.invalid hosted\n\
0a000000-0000-4000-8000-000000000003@mailbox.invalid hosted\n0b000000-0000-4000-8000-000000000001@mailbox.invalid hosted\n");
    // A disabled mailbox gets no new mail and no sign-in. A mailbox without a credential gets mail and no sign-in.
    assert_eq!(text(&rendered, "postfix/held_recipients"), "emma@example.test 450 4.2.1 Mail for this mailbox is deferred\n");
    assert_eq!(text(&rendered, "postfix/sender_logins"), "noah@second.test noah@second.test\nolivia@example.test olivia@example.test\n");
    let passwd: Vec<&str> = text(&rendered, "dovecot/passwd").lines().map(|line| line.split(':').next().unwrap()).collect();
    assert_eq!(passwd, ["noah@second.test", "olivia@example.test"]);
    // The directory is the organization's and the mailbox's identifier, never the address.
    assert_eq!(text(&rendered, "dovecot/users").lines().collect::<Vec<_>>(), [
        "emma@example.test::1000:1000::/srv/vmail/org-first/0a000000-0000-4000-8000-000000000003",
        "liam@example.test::1000:1000::/srv/vmail/org-first/0a000000-0000-4000-8000-000000000002",
        "noah@second.test::1000:1000::/srv/vmail/org-second/0b000000-0000-4000-8000-000000000001",
        "olivia@example.test::1000:1000::/srv/vmail/org-first/0a000000-0000-4000-8000-000000000001",
        "0a000000-0000-4000-8000-000000000001@mailbox.invalid::1000:1000::/srv/vmail/org-first/0a000000-0000-4000-8000-000000000001::userdb_user=olivia@example.test",
        "0a000000-0000-4000-8000-000000000002@mailbox.invalid::1000:1000::/srv/vmail/org-first/0a000000-0000-4000-8000-000000000002::userdb_user=liam@example.test",
        "0a000000-0000-4000-8000-000000000003@mailbox.invalid::1000:1000::/srv/vmail/org-first/0a000000-0000-4000-8000-000000000003::userdb_user=emma@example.test",
        "0b000000-0000-4000-8000-000000000001@mailbox.invalid::1000:1000::/srv/vmail/org-second/0b000000-0000-4000-8000-000000000001::userdb_user=noah@second.test"]);
    // Each domain's script holds the list of the organization that hosts it and no other; no script includes another.
    let (first, second) = (text(&rendered, "dovecot/sieve/domain/example.test.sieve"), text(&rendered, "dovecot/sieve/domain/second.test.sieve"));
    assert!(first.contains("\"blocked-organization.test\"") && !first.contains("blocked-second.test") && first.contains("$fp_blocked_organization"));
    assert!(second.contains("\"blocked-second.test\"") && !second.contains("blocked-organization.test"));
    let (olivia, noah) = (text(&rendered, "dovecot/sieve/mailbox/olivia@example.test.sieve"), text(&rendered, "dovecot/sieve/mailbox/noah@second.test.sieve"));
    for (path, bytes) in rendered.files() {
        if path.ends_with(".sieve") { assert!(!std::str::from_utf8(bytes).unwrap().contains("include"), "{path}") }
    }
    assert!(olivia.contains("\"pest@personal.test\"") && !noah.contains("pest@personal.test"));
    let filter = text(&rendered, "rspamd/rspamd.conf");
    assert!(filter.contains("\"example.test\" {") && !filter.contains("second.test"), "only a domain with a key is signed for");

    // A closed domain: as a disabled one, and what waits in the queue for its mailboxes and from its members stays there.
    let (open, moving) = (render(&fixture("two-organizations")).unwrap(), render(&fixture("moving")).unwrap());
    let changed: Vec<&str> = moving.files().iter().filter(|(path, bytes)| open.files().get(*path) != Some(*bytes)).map(|(path, _)| path.as_str()).collect();
    assert_eq!(changed, ["dovecot/closed", "dovecot/passwd", "postfix/held_recipients", "postfix/own_addresses", "postfix/sender_logins", "postfix/sender_routes"]);
    let noah = "0b000000-0000-4000-8000-000000000001";
    assert_eq!(text(&moving, "dovecot/closed"), format!("{noah}\n"));
    assert_eq!(text(&moving, "dovecot/users"), text(&open, "dovecot/users"), "the store still knows a mailbox that is copied");
    assert!(!text(&moving, "dovecot/passwd").contains("@second.test:") && text(&moving, "dovecot/passwd").contains("@example.test:"));
    assert_eq!(text(&moving, "postfix/sender_routes"), text(&open, "postfix/sender_routes").replace(&format!("{noah}@sender.mailbox.invalid DUNNO"), &format!("{noah}@sender.mailbox.invalid retry:4.2.1 mail of this domain waits while the domain is moved")));
    assert!(text(&moving, "postfix/own_addresses").contains(&format!("{noah}@mailbox.invalid retry:4.2.1 mail of this domain waits while the domain is moved\n")));
    assert!(text(&moving, "postfix/held_recipients").contains("second.test 450 4.2.1 Mail for this domain is deferred\n"));

    let rendered = render(&fixture("states")).unwrap();
    // An unverified domain is not hosted, whatever is below it. A disabled domain is deferred as a whole.
    assert_eq!(text(&rendered, "postfix/virtual_domains"), "example.test hosted\nhosted.second.test hosted\n");
    let aliases: Vec<&str> = text(&rendered, "postfix/virtual_aliases").lines().map(|line| line.split(' ').next().unwrap()).filter(|left| !left.ends_with(SENDER_DOMAIN)).collect();
    assert_eq!(aliases, ["amara@hosted.second.test", "olivia@example.test"]);
    assert_eq!(text(&rendered, "postfix/held_recipients"), "example.test 450 4.2.1 Mail for this domain is deferred\nolivia@example.test 450 4.2.1 Mail for this mailbox is deferred\n");
    assert_eq!(text(&rendered, "postfix/sender_logins"), "amara@hosted.second.test amara@hosted.second.test\n");
    assert!(text(&rendered, "dovecot/passwd").starts_with("amara@hosted.second.test:{ARGON2ID}$") && text(&rendered, "dovecot/passwd").lines().count() == 1);
    assert!(!rendered.files().keys().any(|path| path.contains("noah")), "a mailbox of an unverified domain has no file");
    let filter = text(&rendered, "rspamd/rspamd.conf");
    assert!(filter.contains("\"hosted.second.test\" {") && !filter.contains("\"example.test\"") && !filter.contains("\"second.test\""), "a disabled or unverified domain is not signed for");

    let rendered = render(&fixture("empty")).unwrap();
    for path in ["postfix/virtual_domains", "postfix/virtual_aliases", "postfix/virtual_mailboxes", "postfix/held_recipients", "postfix/sender_logins", "dovecot/users", "dovecot/passwd"] { assert_eq!(text(&rendered, path), "", "{path}") }
    assert!(!text(&rendered, "rspamd/rspamd.conf").contains("dkim_signing"));
}

/// PRD 0093, piece 8c-21 (review of pull request 56): what the transport holds and what the store is handed names the
/// mailbox, never the address. The pinned programs are shown the same in tests/engine-render.sh.
#[test]
fn a_message_is_bound_to_the_mailbox_it_was_taken_for_and_the_internal_form_is_closed() {
    let closed = "check_sender_access texthash:$config_directory/closed_addresses, check_recipient_access texthash:$config_directory/closed_addresses, ";
    for name in names() {
        let rendered = render(&fixture(&name)).unwrap();
        let main = text(&rendered, "postfix/main.cf");
        // A hosted domain only renames; the one domain that is delivered is the internal one, written as fixed text.
        for line in ["virtual_alias_domains = sender.mailbox.invalid, texthash:$config_directory/virtual_domains", "virtual_alias_maps = texthash:$config_directory/virtual_aliases",
            "virtual_mailbox_domains = mailbox.invalid", "virtual_mailbox_maps = texthash:$config_directory/virtual_mailboxes"] { assert!(main.lines().any(|found| found == line), "{name}: {line}") }
        // On both listeners the refusal of the internal form is the first rule, before anything permits.
        let rules: Vec<&str> = main.lines().chain(text(&rendered, "postfix/master.cf").lines()).filter_map(|line| line.split_once("smtpd_recipient_restrictions = ").map(|(_, rules)| rules)).collect();
        assert_eq!(rules.len(), 2, "{name}");
        for rules in rules { assert!(rules.starts_with(closed), "{name}: {rules}") }
        assert_eq!(text(&rendered, "postfix/closed_addresses"), "mailbox.invalid 550 5.1.1 No such address\nsender.mailbox.invalid 550 5.1.1 No such address\n", "{name}");
        let (returns, aliases): (Vec<(&str, &str)>, Vec<_>) = text(&rendered, "postfix/virtual_aliases").lines().map(|line| line.split_once(' ').unwrap()).filter(|(_, to)| *to != "discarded@mailbox.invalid").partition(|(from, _)| from.ends_with(SENDER_DOMAIN));
        let mut delivered: Vec<String> = aliases.iter().map(|(_, internal)| format!("{internal} hosted\n")).collect();
        delivered.sort();
        assert_eq!(text(&rendered, "postfix/virtual_mailboxes"), delivered.concat(), "{name}: what is delivered is what an address is renamed to");
        // A member's message belongs to the mailbox that sent it, by the same renaming, on the envelope only; it leaves
        // under the address again, and not at all to another server when the mailbox is gone (piece 8c-31).
        for line in ["sender_canonical_classes = envelope_sender", "sender_canonical_maps = texthash:$config_directory/sender_identities", "smtp_generic_maps = texthash:$config_directory/internal_senders",
            "lmtp_generic_maps = texthash:$config_directory/internal_senders", "sender_dependent_default_transport_maps = texthash:$config_directory/sender_routes"] { assert!(main.lines().any(|found| found == line), "{name}: {line}") }
        let sender = |internal: &str| internal.replace(INTERNAL_DOMAIN, SENDER_DOMAIN);
        assert_eq!(text(&rendered, "postfix/sender_identities"), aliases.iter().map(|(address, internal)| format!("{address} {}\n", sender(internal))).collect::<String>(), "{name}");
        // A return goes to the mailbox itself. The table that is asked for recipients and headers too has no recipient's name in it.
        let mut expected: Vec<(String, &str)> = aliases.iter().map(|(_, internal)| (sender(internal), *internal)).collect();
        expected.sort();
        assert_eq!(returns.iter().map(|(from, to)| ((*from).to_owned(), *to)).collect::<Vec<_>>(), expected, "{name}");
        assert!(!text(&rendered, "postfix/internal_senders").contains("@mailbox.invalid"), "{name}");
        let mut senders: Vec<String> = aliases.iter().map(|(address, internal)| format!("{} {address}\n", sender(internal))).collect();
        senders.sort();
        assert_eq!(text(&rendered, "postfix/internal_senders"), senders.concat(), "{name}");
        let mut routes: Vec<String> = aliases.iter().map(|(address, internal)| {
            // The members of a closed domain: what they submitted waits, as what waits for them does.
            let closed = name == "moving" && address.ends_with("@second.test");
            format!("{} {}\n", sender(internal), if closed { "retry:4.2.1 mail of this domain waits while the domain is moved" } else { "DUNNO" })
        }).collect();
        routes.sort();
        assert_eq!(text(&rendered, "postfix/sender_routes"), format!("{}@sender.mailbox.invalid error:5.1.8 the mailbox that sent this message no longer exists\n", routes.concat()), "{name}");
        let users = text(&rendered, "dovecot/users");
        for (address, internal) in &aliases {
            // The mailbox's identifier and nothing of the address.
            let id = internal.strip_suffix("@mailbox.invalid").unwrap_or_else(|| panic!("{name}: {internal}"));
            assert!(Uuid::parse_str(id).is_ok_and(|parsed| parsed.as_hyphenated().to_string() == id), "{name}: {internal}");
            assert_eq!(aliases.iter().filter(|(_, other)| other == internal).count(), 1, "{name}: {internal} is two addresses");
            // The store finds the same directory by either name, and a delivery runs under the address.
            let home = |user: &str| users.lines().find(|line| line.split(':').next() == Some(user)).map(|line| line.split(':').nth(5).unwrap().to_owned());
            let found = home(address).unwrap_or_else(|| panic!("{name}: {address}"));
            assert!(found.ends_with(&format!("/{id}")) && home(internal).as_deref() == Some(found.as_str()), "{name}: {address}");
            assert!(users.lines().any(|line| line.starts_with(&format!("{internal}:")) && line.ends_with(&format!("::userdb_user={address}"))), "{name}: {internal}");
        }
        assert_eq!(users.lines().count(), 2 * aliases.len(), "{name}");
        // The internal form opens nothing and names no file: no sign-in, no sender, no script, no held line.
        for path in ["postfix/sender_logins", "postfix/held_recipients", "postfix/virtual_domains", "dovecot/passwd"] { assert!(!text(&rendered, path).contains(INTERNAL_DOMAIN), "{name}: {path}") }
        assert!(!rendered.files().keys().any(|path| path.contains(INTERNAL_DOMAIN)), "{name}");
        assert!(text(&rendered, "dovecot/dovecot.conf").lines().any(|line| line == "lmtp_hdr_delivery_address = none"), "{name}");
    }
    // The same address, held by a mailbox of another organization afterwards: another internal address, and the one
    // before is in no file. A message the transport took for the first mailbox names an identifier nothing knows.
    let (before, after) = (render(&fixture("two-organizations")).unwrap(), render(&fixture("address-reused")).unwrap());
    let renamed = |revision: &Revision| text(revision, "postfix/virtual_aliases").lines().find_map(|line| line.strip_prefix("olivia@example.test ")).expect("the address is hosted").to_owned();
    let (first, second) = (renamed(&before), renamed(&after));
    assert_ne!(first, second);
    assert!(text(&after, "dovecot/users").contains("/srv/vmail/org-second/") && !text(&after, "dovecot/users").contains("org-first"));
    for (path, bytes) in after.files() { assert!(!String::from_utf8_lossy(bytes).contains(first.strip_suffix("@mailbox.invalid").unwrap()), "{path} still names the mailbox that was removed") }

    // Nothing is hosted at or below the internal domain, and the server is not named there.
    for taken in ["mailbox.invalid", "sub.mailbox.invalid"] {
        let mut settings = fixture("two-organizations");
        settings.organizations[0].domains.push(HostedDomain { domain: Domain::parse(taken).expect("a domain"), state: DomainState::Active, dkim: None });
        assert_eq!(render(&settings).err(), Some(RenderError::Invalid("domain")), "{taken}");
        let mut settings = fixture("two-organizations");
        settings.deployment.hostname = Domain::parse(taken).expect("a domain");
        assert_eq!(render(&settings).err(), Some(RenderError::Invalid("host")), "{taken}");
    }
    let mut settings = fixture("two-organizations");
    settings.organizations[0].domains.push(HostedDomain { domain: Domain::parse("notmailbox.invalid").expect("a domain"), state: DomainState::Active, dkim: None });
    assert!(render(&settings).is_ok(), "a name that only ends like the internal domain is not it");
}

#[test]
fn values_that_must_differ_and_lists_beyond_their_limit_are_refused() {
    let sound = fixture("two-organizations");
    let refused = |change: fn(&mut Settings)| { let mut settings = sound.clone(); change(&mut settings); render(&settings) };
    // A domain belongs to one organization, and so does every name above or below it.
    assert_eq!(refused(|s| s.organizations[1].domains.push(HostedDomain { domain: Domain::parse("example.test").unwrap(), state: DomainState::Active, dkim: None })), Err(RenderError::Conflict("domain")));
    assert_eq!(refused(|s| s.organizations[1].domains.push(HostedDomain { domain: Domain::parse("mail.example.test").unwrap(), state: DomainState::Unverified, dkim: None })), Err(RenderError::Conflict("domain")));
    assert_eq!(refused(|s| s.organizations[0].domains.push(HostedDomain { domain: Domain::parse("test.second.test").unwrap(), state: DomainState::Disabled, dkim: None })), Err(RenderError::Conflict("domain")));
    assert_eq!(refused(|s| { let domain = s.organizations[0].domains[0].clone(); s.organizations[0].domains.push(domain) }), Err(RenderError::Conflict("domain")));
    assert!(refused(|s| s.organizations[0].domains.push(HostedDomain { domain: Domain::parse("mail.example.test").unwrap(), state: DomainState::Active, dkim: None })).is_ok(), "one organization may host a name below its own");
    // A mailbox is in a domain of its own organization.
    assert_eq!(refused(|s| s.organizations[0].mailboxes[0].address = Address::parse("olivia@second.test").unwrap()), Err(RenderError::Conflict("mailbox domain")));
    assert_eq!(refused(|s| s.organizations[0].mailboxes[0].address = Address::parse("olivia@elsewhere.test").unwrap()), Err(RenderError::Conflict("mailbox domain")));
    assert_eq!(refused(|s| s.organizations[0].mailboxes[1].address = s.organizations[0].mailboxes[0].address.clone()), Err(RenderError::Conflict("address")));
    assert_eq!(refused(|s| s.organizations[1].mailboxes[0].id = s.organizations[0].mailboxes[0].id), Err(RenderError::Conflict("mailbox")));
    assert_eq!(refused(|s| s.organizations[1].id = s.organizations[0].id.clone()), Err(RenderError::Conflict("organization")));
    // PRD 0067 B-13.
    let many = |count: usize| (0..count).map(|index| Entry::parse(&format!("pest{index}@blocked.test")).unwrap()).collect::<Vec<_>>();
    let mut settings = sound.clone();
    settings.blocked = many(SHARED_ENTRIES + 1);
    assert_eq!(render(&settings), Err(RenderError::TooLarge("blocked senders")));
    settings.blocked = Vec::new();
    settings.organizations[0].blocked = many(SHARED_ENTRIES + 1);
    assert_eq!(render(&settings), Err(RenderError::TooLarge("blocked senders")));
    settings.organizations[0].blocked = Vec::new();
    settings.organizations[0].mailboxes[0].blocked = many(PERSONAL_ENTRIES + 1);
    assert_eq!(render(&settings), Err(RenderError::TooLarge("blocked senders")));
    // At the limits, with the longest entries PRD 0067 stores, every script is below the size the store accepts.
    let longest = |count: usize| (0..count).map(|index| Entry::parse(&format!("{}{index:05}.{}.{}.{}.test", "d".repeat(50), "e".repeat(63), "f".repeat(63), "g".repeat(63))).unwrap()).collect::<Vec<_>>();
    settings.blocked = longest(SHARED_ENTRIES);
    settings.organizations[0].blocked = longest(SHARED_ENTRIES);
    settings.organizations[0].mailboxes[0].blocked = longest(PERSONAL_ENTRIES);
    let rendered = render(&settings).unwrap();
    let largest = rendered.files().iter().filter(|(path, _)| path.ends_with(".sieve")).map(|(_, bytes)| bytes.len()).max().unwrap();
    assert!(largest > 5_000_000 && largest <= SCRIPT_BYTES, "{largest}");
}

/// PRD 0093 piece 8c-18. The transport's limits by client address count every client but the one address the
/// operator states for Mail's own client: never a network, and nothing when no address is stated.
#[test]
fn only_mails_own_address_is_outside_the_limits_by_client_address() {
    let exempt = |settings: &Settings| text(&render(settings).unwrap(), "postfix/main.cf").lines().find_map(|line| line.strip_prefix("smtpd_client_event_limit_exceptions =")).expect("the parameter").trim().to_owned();
    let mut settings = fixture("two-organizations");
    assert_eq!(exempt(&settings), "192.0.2.40");
    settings.deployment.mail = None;
    assert_eq!(exempt(&settings), "");
    assert_eq!(exempt(&fixture("states")), "");
    settings.deployment.mail = Some("2001:db8::40".parse().unwrap());
    assert_eq!(exempt(&settings), "[2001:db8::40]");
    for address in ["0.0.0.0", "::", "224.0.0.1"] {
        settings.deployment.mail = Some(address.parse().unwrap());
        assert!(render(&settings).is_err(), "{address}");
    }
    // The limits themselves are rendered whatever the address.
    let main = text(&render(&fixture("two-organizations")).unwrap(), "postfix/main.cf").to_owned();
    for limit in ["smtpd_client_auth_rate_limit = 12", "smtpd_client_connection_rate_limit = 60", "smtpd_client_message_rate_limit = 120", "smtpd_client_recipient_rate_limit = 600"] { assert!(main.lines().any(|line| line == limit), "{limit}") }
}

/// PRD 0093 E-18 (piece 8c-12). Postfix takes an address literal of its own interfaces for a local address and takes
/// `postmaster` without a domain before any rule: the first is refused through the local class's transport, the
/// server's names through the table, and the postmaster of its name is discarded. Nothing Mail hosts is in the table.
#[test]
fn nothing_is_addressed_to_the_server_itself() {
    let (refused, discarded) = (postfix::NO_LOCAL, postfix::DISCARDED);
    assert!(refused.starts_with("error:5.") && discarded.starts_with("discard:"));
    for name in names() {
        let rendered = render(&fixture(&name)).unwrap();
        let master = text(&rendered, "postfix/master.cf");
        for service in ["error unix - - n - - error", "discard unix - - n - - discard"] { assert!(master.lines().any(|line| line == service), "{name}: {service}") }
        assert!(!master.lines().any(|line| line.ends_with(" local") || line.ends_with(" pipe") || line.ends_with(" virtual")), "{name}: a program that delivers on the host");
        let hosted: Vec<&str> = [text(&rendered, "postfix/virtual_domains"), text(&rendered, "postfix/virtual_mailboxes"), text(&rendered, "postfix/virtual_aliases")].iter().flat_map(|table| table.lines()).map(|line| line.split(' ').next().unwrap()).collect();
        for line in text(&rendered, "postfix/own_addresses").lines() {
            let (key, to) = line.split_once(' ').unwrap();
            // The mail of a closed domain waits: the one use of this table for a mailbox, seen above.
            if to == postfix::MOVING { assert!(name == "moving" && key == "0b000000-0000-4000-8000-000000000001@mailbox.invalid", "{line}"); continue }
            assert!(to == refused && !key.contains('@') || to == discarded && (key.starts_with("postmaster@") || key == "discarded@mailbox.invalid"), "{name}: {line}");
            // Postfix does not ask this table for an address of a hosted domain, so a line for one would be dead.
            assert!(!hosted.contains(&key) && !hosted.contains(&key.rsplit('@').next().unwrap()), "{name}: {key} is hosted");
        }
    }
    let sound = fixture("two-organizations");
    let own = |settings: &Settings| text(&render(settings).unwrap(), "postfix/own_addresses").to_owned();
    assert_eq!(own(&sound), format!("localhost {refused}\nmail.example.test {refused}\npostmaster@mail.example.test {discarded}\n"));
    // The server's name is a domain Mail hosts: its mail follows the rules for hosted mail, and only the postmaster
    // that is no mailbox is renamed to nobody, which is discarded, so that mail for it is never returned. Written
    // with the domain it is refused at RCPT.
    let mut settings = sound.clone();
    settings.deployment.hostname = Domain::parse("example.test").unwrap();
    let nobody = |settings: &Settings| { let rendered = render(settings).unwrap(); let has = |table: &str, line: &str| text(&rendered, table).lines().filter(|found| *found == line).count();
        (has("postfix/virtual_aliases", "postmaster@example.test discarded@mailbox.invalid"), has("postfix/held_recipients", "postmaster@example.test 550 5.1.1 No such address"), text(&rendered, "postfix/virtual_mailboxes").contains("discarded")) };
    assert_eq!(own(&settings), format!("discarded@mailbox.invalid {discarded}\nlocalhost {refused}\n"));
    assert_eq!((nobody(&settings), nobody(&sound)), ((1, 1, false), (0, 0, false)));
    assert_eq!(own(&fixture("hosted-name")), own(&settings));
    // That postmaster is a mailbox: it is delivered like any other.
    settings.organizations[0].mailboxes[0].address = Address::parse("postmaster@example.test").unwrap();
    let mailbox = |settings: &Settings| { let rendered = render(settings).unwrap(); let to = text(&rendered, "postfix/virtual_aliases").lines().find_map(|line| line.strip_prefix("postmaster@example.test ")).map(str::to_owned);
        to.is_some_and(|to| text(&rendered, "postfix/virtual_mailboxes").lines().any(|line| line == format!("{to} hosted"))) };
    assert!(mailbox(&settings));
    assert_eq!(nobody(&settings), (0, 0, false));
    assert_eq!(own(&settings), format!("localhost {refused}\n"));
    // Both cases as fixtures the pinned programs are given (tests/engine-render.sh) and the transcript runs against
    // (tests/engine-a/relay.py): no mailbox for the postmaster, and one. With one, nothing names it but the tables
    // of hosted mail, the store knows it, and no line of the revision discards anything.
    let hosted = render(&fixture("postmaster-mailbox")).unwrap();
    assert_eq!(text(&hosted, "postfix/own_addresses"), format!("localhost {refused}\n"));
    assert!(mailbox(&fixture("postmaster-mailbox")));
    assert!(text(&hosted, "dovecot/users").lines().any(|line| line.starts_with("postmaster@example.test:")));
    assert!(!hosted.files().iter().any(|(_, bytes)| String::from_utf8_lossy(bytes).contains("discard:")), "a revision whose postmaster is a mailbox discards something");
    assert!(text(&render(&sound).unwrap(), "postfix/virtual_aliases").lines().all(|line| !line.starts_with("postmaster@")));
    // An unverified domain is not hosted yet, so the server's name under it is still refused.
    let states = fixture("states");
    assert!(own(&states).contains(&format!("{} {refused}\n", states.deployment.hostname.as_str())));
}

#[test]
fn every_listener_is_above_1023_and_none_is_for_the_public() {
    for port in [ports::INBOUND, ports::SUBMISSION, ports::IMAPS, ports::DELIVERY, ports::SIGN_IN, ports::FILTER, ports::SCANNER] { assert!(port > 1023, "{port}") }
    for name in names() {
        let rendered = render(&fixture(&name)).unwrap();
        // Postfix: two network services, by number. Every other service is a socket in its own directory.
        let listeners: Vec<&str> = text(&rendered, "postfix/master.cf").lines().filter(|line| line.split(' ').nth(1) == Some("inet")).map(|line| line.split(' ').next().unwrap()).collect();
        assert_eq!(listeners, ["2525", "2587"], "{name}");
        let main = text(&rendered, "postfix/main.cf");
        // Nothing is relayed for a network or another domain, the filter is never skipped, and sign-in needs TLS.
        for line in ["mydestination =", "relay_domains =", "mynetworks = 127.0.0.1/32", "smtpd_relay_restrictions = reject_unauth_destination", "milter_default_action = tempfail",
            "milter_connect_timeout = 5s", "milter_command_timeout = 10s", "milter_content_timeout = 15s",
            "smtpd_tls_auth_only = yes", "smtpd_sasl_auth_enable = no", "smtpd_reject_unlisted_recipient = yes", "disable_vrfy_command = yes",
            "local_transport = error:5.1.1 this server has no local mailboxes", "transport_maps = texthash:$config_directory/own_addresses"] {
            assert!(main.lines().any(|found| found == line), "{name}: {line}");
        }
        assert!(!main.contains("permit_mynetworks") && !text(&rendered, "postfix/master.cf").contains("permit_mynetworks"), "{name}");
        let master = text(&rendered, "postfix/master.cf");
        for line in ["  -o { smtpd_tls_security_level = encrypt }", "  -o { smtpd_relay_restrictions = permit_sasl_authenticated, reject }"] { assert!(master.lines().any(|found| found == line), "{name}: {line}") }
        // Signed in, the first rules are still the refusal of the internal form (piece 8c-21); then the sender must be the member's own.
        assert!(master.contains("smtpd_recipient_restrictions = check_sender_access texthash:$config_directory/closed_addresses, check_recipient_access texthash:$config_directory/closed_addresses, reject_sender_login_mismatch, "), "{name}");
        // Dovecot: IMAP only inside TLS, and the three ports.
        let store = text(&rendered, "dovecot/dovecot.conf");
        let ports: Vec<&str> = store.lines().filter_map(|line| line.trim().strip_prefix("port = ")).collect();
        assert_eq!(ports, ["0", "10993", "2424", "12345"], "{name}");
        for line in ["ssl = required", "auth_allow_cleartext = no", "auth_mechanisms = plain", "protocols = imap lmtp", "sieve_plugins =", "sieve_extensions = fileinto mailbox imap4flags"] {
            assert!(store.lines().any(|found| found == line), "{name}: {line}");
        }
        // Rspamd: the filter for Postfix, the scanner on the loopback address, and no controller.
        let filter = text(&rendered, "rspamd/rspamd.conf");
        let sockets: Vec<&str> = filter.lines().filter_map(|line| line.trim().strip_prefix("bind_socket = ")).collect();
        assert_eq!(sockets, ["\"127.0.0.1:11333\";", "\"*:11332\";"], "{name}");
        assert!(!filter.contains("controller") && !filter.contains("password") && !filter.contains("include") && !filter.contains("lua"), "{name}");
        // Nothing is refused or delayed by score: the one action marks the message.
        let actions: Vec<&str> = filter.lines().skip_while(|line| *line != "actions {").skip(1).take_while(|line| *line != "}").collect();
        assert!(actions.len() == 1 && actions[0].starts_with("  add_header = "), "{name}: {actions:?}");
        // The one refusal is of a member's own message with another address in its From field, once for each mailbox.
        let mailboxes = text(&rendered, "postfix/virtual_mailboxes").lines().count();
        assert_eq!((filter.matches("reject = 0;").count(), filter.matches("reject =").count(), filter.matches("  \"fp-from-").count()), (mailboxes, mailboxes, mailboxes), "{name}");
        assert_eq!(filter.matches("allow_file_and_shm_inputs = false;").count(), 2, "{name}");
    }
}

/// The one content rule is the contract's spam pattern, letter for letter, and spam at every sensitivity.
#[test]
fn the_test_patterns_rule_is_the_contracts_pattern_and_nothing_else() {
    let exact: String = crate::engine::double::SPAM_PATTERN.chars().map(|c| if matches!(c, '*' | '.') { format!("[{c}]") } else { c.to_string() }).collect();
    assert!(crate::engine::double::SPAM_PATTERN.chars().all(|c| c.is_ascii_alphanumeric() || "*.-".contains(c)));
    assert_eq!(rspamd::TEST_RULE, format!("regexp {{\n  \"FP_TEST_PATTERN\" {{\n    re = \"/{exact}/{{mime}}\";\n    score = {};\n  }}\n}}\n", rspamd::threshold(Sensitivity::Low)));
    assert_eq!(rspamd::TEST_RULE.lines().collect::<Vec<_>>(), crate::engine::a::allowed::TEST_RULE);
}

/// The rule on the From field: the renderer and the reader of a revision hold the same text, what stands for a pattern
/// in an address is written out, and a credential that comes or goes does not change the filter's part.
#[test]
fn the_rule_on_the_from_field_is_one_for_each_mailbox_whatever_its_credential() {
    for address in ["olivia@example.test", "o.livia+x_y-z@mail-1.example.test"] {
        assert_eq!(rspamd::from_rule("an-id", address).lines().collect::<Vec<_>>(), crate::engine::a::allowed::from_rule("an-id", address), "{address}");
    }
    assert!(rspamd::from_rule("an-id", "a.b+c@d.test").contains(r#"user = "/^a[.]b[+]c@d[.]test$/i";"#));
    let mut settings = fixture("two-organizations");
    let before = render(&settings).unwrap();
    for organization in &mut settings.organizations { for mailbox in &mut organization.mailboxes { mailbox.credential = None } }
    let after = render(&settings).unwrap();
    assert_ne!(before.hash_of(Program::Postfix), after.hash_of(Program::Postfix));
    assert_eq!(before.hash_of(Program::Rspamd), after.hash_of(Program::Rspamd), "a credential changes the filter's part");
}

#[test]
fn the_filter_counts_only_mails_own_scores_for_spf_dkim_and_dmarc() {
    let table = rspamd::SCORES;
    // Sorted, each symbol once, each a result of one of the three checks, each weight a small whole number.
    assert!(table.windows(2).all(|pair| pair[0].0 < pair[1].0), "sorted and without a repeat");
    for (symbol, weight) in table {
        assert!(["R_SPF_", "R_DKIM_", "DMARC_"].iter().any(|check| symbol.starts_with(check)) || symbol == rspamd::DMARC_UNDECIDED, "{symbol}");
        assert!(symbol.bytes().all(|b| b.is_ascii_uppercase() || b == b'_') && weight <= 8, "{symbol} {weight}");
    }
    let weight = |symbol: &str| table.iter().find(|(name, _)| *name == symbol).unwrap_or_else(|| panic!("{symbol} is not scored")).1;
    let (low, medium, high) = (rspamd::threshold(Sensitivity::Low), rspamd::threshold(Sensitivity::Medium), rspamd::threshold(Sensitivity::High));
    assert!(high < medium && medium < low);
    // What the table is meant to decide. A pass earns nothing; a hard SPF failure alone is junk at no setting; a failed
    // DMARC check under a reject or quarantine policy is junk at medium by itself; and with the worst of everything
    // else a message whose domain only asks for reports (softfail) is junk at the high setting alone.
    for pass in ["R_SPF_ALLOW", "R_DKIM_ALLOW", "R_DKIM_ALIGNED", "DMARC_POLICY_ALLOW", "DMARC_NA", "R_SPF_NA", "R_DKIM_NA", "R_SPF_NEUTRAL"] { assert_eq!(weight(pass), 0, "{pass}") }
    assert!(weight("R_SPF_FAIL") < high && weight("R_SPF_FAIL") + weight("R_DKIM_REJECT") <= high);
    assert!(weight("DMARC_POLICY_REJECT") >= medium && weight("DMARC_POLICY_QUARANTINE") >= medium && weight("DMARC_POLICY_QUARANTINE") <= weight("DMARC_POLICY_REJECT"));
    assert!(weight("DMARC_POLICY_REJECT") < low && weight("DMARC_POLICY_REJECT") + weight("R_SPF_FAIL") >= low);
    let softfail = weight("DMARC_POLICY_SOFTFAIL") + weight("R_SPF_FAIL") + weight("R_DKIM_REJECT");
    assert!(softfail >= high && softfail < medium);
    // A lookup that fails is never better for the sender than the worst answer it could have brought: no weight of
    // nothing for it, and the same weight as that answer. A domain whose name servers answer nothing at all is junk
    // at every setting, as a domain is that publishes "nobody sends for us" and a reject policy.
    assert_eq!(weight("R_SPF_DNSFAIL"), weight("R_SPF_FAIL"));
    assert_eq!(weight("R_DKIM_TEMPFAIL"), weight("R_DKIM_REJECT"));
    assert_eq!(weight(rspamd::DMARC_UNDECIDED), weight("DMARC_POLICY_REJECT"));
    for failed in ["R_SPF_DNSFAIL", "R_DKIM_TEMPFAIL", rspamd::DMARC_UNDECIDED] { assert!(weight(failed) > 0, "{failed}") }
    assert!(weight("R_SPF_DNSFAIL") + weight(rspamd::DMARC_UNDECIDED) >= low);
    for name in names() {
        let rendered = render(&fixture(&name)).unwrap();
        let filter = text(&rendered, "rspamd/rspamd.conf");
        // The whole table, once, in one group, and no other weight anywhere in the file.
        let written: Vec<(&str, u32)> = filter.lines().collect::<Vec<_>>().windows(2).filter_map(|pair| {
            let symbol = pair[0].strip_prefix("    \"")?.strip_suffix("\" {")?;
            Some((symbol, pair[1].strip_prefix("      weight = ")?.strip_suffix(';')?.parse().ok()?))
        }).collect();
        assert_eq!(written, table, "{name}");
        assert_eq!(filter.matches("weight = ").count(), table.len(), "{name}");
        assert_eq!(filter.matches("group \"").count(), 1, "{name}");
        assert!(filter.contains("group \"policies\" {\n  symbols {\n"), "{name}");
        // The checks that are on, and nothing that sends a report or loads the program's bundled rules.
        assert!(filter.contains("  filters = \"dkim,regexp\";\n  gtube_patterns = \"disable\";\n") && filter.contains("spf {\n  enabled = true;\n}\n") && filter.contains("dmarc {\n  reporting {\n    enabled = false;\n  }\n  symbols {\n    dnsfail = \"ARC_DNSFAIL\";\n  }\n}\n"), "{name}");
        // One content rule, the test pattern's, and the module that runs it is named nowhere else.
        assert_eq!((filter.matches(rspamd::TEST_RULE).count(), filter.matches("regexp").count(), filter.matches("    re = ").count(), filter.matches("score = ").count()), (1, 2, 1, 1), "{name}");
        // The DMARC check's undecided result is the one result that is renamed, and no check that owns that name is on.
        assert_eq!(filter.matches("\"ARC_").count(), 2, "{name}");
        assert!(!filter.contains("\narc {"), "{name}");
        for absent in ["lua", "RULESDIR", "rbl", "fuzzy", "gpt", "url_redirector", "external_services", "history", "multimap", "redis", "unknown_weight"] { assert!(!filter.contains(absent), "{name}: {absent}") }
        // A lookup the resolver does not answer defers the message: the filter gives up before the program would take
        // the lookup as failed (five seconds, its packaged value, which the template leaves alone) and answers with a
        // temporary error. Neither of the program's two lookup timings is set, here or under their older names.
        assert_eq!(filter.matches("  soft_reject_on_timeout = true;\n  task_timeout = 4;\n").count(), 1, "{name}");
        assert!(rspamd::LOOKUP_SECONDS == 4 && rspamd::LOOKUP_SECONDS < 5, "below the five seconds after which a lookup counts as failed");
        assert_eq!(filter.matches("timeout").count(), 2, "{name}: no other timing is set");
        assert!(!filter.contains("retransmits") && !filter.contains("soft_reject =") && !filter.contains("force_actions"), "{name}");
    }
    // The setting moves the threshold and nothing else.
    let mut settings = fixture("two-organizations");
    let mut seen = Vec::new();
    for sensitivity in [Sensitivity::Low, Sensitivity::Medium, Sensitivity::High] {
        settings.sensitivity = sensitivity;
        let rendered = render(&settings).unwrap();
        let filter = text(&rendered, "rspamd/rspamd.conf");
        assert!(filter.contains(&format!("actions {{\n  add_header = {};\n}}\n", rspamd::threshold(sensitivity))));
        seen.push(filter.replace(&format!("  add_header = {};\n", rspamd::threshold(sensitivity)), ""));
    }
    assert!(seen[0] == seen[1] && seen[1] == seen[2]);
}

#[test]
fn keys_are_read_from_the_operator_secrets_the_definitions_mount_and_never_from_the_revision() {
    // The mounts themselves are in the hardening profile, which the definitions are generated from. The self-tests
    // of the definitions (tools/engine/test_definitions.py) hold that profile to the constants below, read from
    // this module's source: the build of Mail itself names nothing of the engine's deployment files.
    for path in [paths::TLS_KEY, paths::TLS_CERTIFICATE] { assert_eq!(Path::new(path).parent().unwrap().to_str().unwrap(), "/secrets/tls", "{path}") }
    assert_eq!(paths::DKIM_KEYS, "/secrets/dkim");
    for path in [paths::TLS_KEY, paths::TLS_CERTIFICATE, paths::DKIM_KEYS] { assert!(path.starts_with("/secrets/") && !path.starts_with("/revision"), "{path}") }
    for name in names() {
        let rendered = render(&fixture(&name)).unwrap();
        for (path, bytes) in rendered.files() {
            let file = std::str::from_utf8(bytes).unwrap();
            assert!(!file.contains("/revision/secrets") && !file.contains("/revision/current/secrets"), "{name}: {path} reads a key from the revision");
            // Whatever is read from /secrets is one of the three places, and only in the file of a program that mounts it.
            for (at, _) in file.match_indices("/secrets/") {
                let rest = &file[at..];
                let known = if path.starts_with("rspamd/") { rest.starts_with("/secrets/dkim/") } else { rest.starts_with(paths::TLS_KEY) || rest.starts_with(paths::TLS_CERTIFICATE) };
                assert!(known && (path == "postfix/main.cf" || path == "dovecot/dovecot.conf" || path == "rspamd/rspamd.conf"), "{name}: {path}: {}", &rest[..rest.len().min(40)]);
            }
        }
    }
    // No setting asks for a larger message than the one the profile's queue volume is declared for (the same self-tests).
    assert_eq!(MESSAGE_BYTES_MOST, 150 * 1_048_576);
    assert!(Limits::new(LimitValues { message_bytes: MESSAGE_BYTES_MOST + 1, connections_per_minute: 1, messages_per_minute: 1, recipients_per_minute: 1, sign_ins_per_minute: 1,
        recipients_per_message: 1, connections_per_mailbox: 1, sign_in_delay_seconds: 1 }).is_err());
}

#[test]
fn the_store_runs_without_a_capability_by_starting_three_services_through_the_loader() {
    for name in names() {
        let rendered = render(&fixture(&name)).unwrap();
        let store = text(&rendered, "dovecot/dovecot.conf");
        let lines: Vec<&str> = store.lines().collect();
        let mut loaded = Vec::new();
        for (index, line) in lines.iter().enumerate() {
            let Some(value) = line.trim().strip_prefix("executable = ") else { continue };
            // The line belongs to the service whose section it is in, and names that service's own program and no other.
            let service = lines[..index].iter().rev().find_map(|line| line.strip_prefix("service ")?.strip_suffix(" {")).expect("inside a service");
            assert_eq!(value, format!("/lib64/ld-linux-x86-64.so.2 /dovecot/libexec/dovecot/{service}"), "{name}");
            loaded.push(service);
        }
        assert_eq!(loaded, dovecot::LOADED, "{name}");
        assert!(!store.lines().any(|line| line.trim().starts_with("chroot = ") ), "{name}: a chroot is asked for");
    }
}

/// Not a check: the entry point tests/engine-a.sh uses to get a revision directory from the renderer. The renderer
/// itself writes no file; this writes what it returns, with the modes of `staging`.
///   MAIL_RENDER_OUT=DIRECTORY [MAIL_RENDER_FIXTURE=two-organizations] cargo test -- --ignored write_a_fixture_revision
#[test]
#[ignore = "writes a revision directory for the Engine A harness; needs MAIL_RENDER_OUT"]
fn write_a_fixture_revision() {
    let out = PathBuf::from(std::env::var("MAIL_RENDER_OUT").expect("MAIL_RENDER_OUT names the directory to write"));
    let name = std::env::var("MAIL_RENDER_FIXTURE").unwrap_or_else(|_| "two-organizations".to_owned());
    assert!(names().contains(&name), "{name} is not a settings fixture");
    assert!(!out.exists() || fs::read_dir(&out).expect("a directory").next().is_none(), "{} is not empty", out.display());
    write_tree(&render(&fixture(&name)).expect("the fixture renders"), &out);
    println!("WROTE {name} to {}", out.display());
}

/// Not a check: the entry point tests/engine-a/provider.py uses while Mail's service suite runs with Engine A as the
/// provider (PRD 0093, E-11). The settings come from a file in the form of a fixture's settings.json.
///   MAIL_RENDER_SETTINGS=FILE MAIL_RENDER_OUT=DIRECTORY
#[test]
#[ignore = "writes a revision directory for the service suite with Engine A; needs MAIL_RENDER_SETTINGS and MAIL_RENDER_OUT"]
fn write_a_settings_revision() {
    let named = |name: &str| PathBuf::from(std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set")));
    let settings = typed(serde_json::from_slice(&fs::read(named("MAIL_RENDER_SETTINGS")).expect("the settings file")).expect("settings")).expect("typed settings");
    write_tree(&render(&settings).expect("the settings render"), &named("MAIL_RENDER_OUT"));
}

/// A revision as a directory, with the modes of `staging` and its hash beside it.
fn write_tree(rendered: &Revision, out: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mode = |path: &Path, mode: u32| fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("a mode is set");
    for program in Program::ALL {
        for (path, bytes) in rendered.of(program) {
            let file = out.join(program.directory()).join(path);
            fs::create_dir_all(file.parent().expect("a directory")).expect("a directory is made");
            fs::write(&file, bytes).expect("a file is written");
            mode(&file, staging::file_mode(program));
            let mut directory = file.parent();
            while let Some(found) = directory.filter(|found| found.starts_with(out) && *found != out) {
                mode(found, staging::DIRECTORY_MODE);
                directory = found.parent();
            }
        }
    }
    fs::write(out.join("revision.sha256"), format!("{}\n", rendered.hash())).expect("the hash is written");
}

/// The agents build the name of a mailbox in the store from this domain (`wire`), which is compiled into both.
#[test]
fn the_agents_and_the_renderer_name_mailboxes_the_same_way() { assert_eq!(INTERNAL_DOMAIN, crate::engine::a::wire::INTERNAL_DOMAIN); }
