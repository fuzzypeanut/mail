//! PRD 0093 E-2, the second sentence: what Mail answers about hosting has one shape whichever engine is selected, and
//! only the status names the engine. The four routes under `/accounts/hosted` answer with a part of what the layer
//! answers, and there is no screen or settings declaration for hosting, so what is held to that here is the layer.
//!
//! `answers.json` declares the shape of every answer of the layer that an administrator or a member asks for. `walk`
//! asks each of them once, in one fixed order, of whatever engine it is given, and holds every answer to its declared
//! shape exactly: every field, no other field, each of its type. The same walk runs against the test double with
//! PostgreSQL (here, in the service suite) and against Engine A (`engine::a::live`, in the harness), and a later
//! Engine B is walked the same way. Test code only.

use std::{future::Future, pin::Pin};
use serde_json::{Value, json};
use super::*;
use crate::{engine::{Inbound, contract}, net::Policy};

pub const ANSWERS: &str = include_str!("answers.json");

/// What the walk needs of the bench around an engine, because the layer keeps a credential sealed and does not read mail.
pub trait Stand: Sync {
    /// A credential was issued: its secret, as Mail's own client would open it.
    fn issued(&self, mailbox: MailboxId, secret: Credential);
    /// Waits until the engine has filed a delivery in the mailbox. False: it did not.
    fn filed<'a>(&'a self, address: &'a str, mailbox: MailboxId, delivery: DeliveryId) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>>;
}

/// The answers of one walk, in order: the call, then the answer written out. And what was not as declared.
#[derive(Debug, Default)]
pub struct Walked { pub answers: Vec<(String, Value)>, pub wrong: Vec<String> }
impl Walked {
    /// The call and whether it was answered or refused, and how: what must be the same for every engine.
    pub fn outline(&self) -> Vec<(String, String)> {
        self.answers.iter().map(|(call, answer)| (call.clone(), answer.get("refused").and_then(Value::as_str).map_or("answered".to_owned(), |code| format!("refused: {code}")))).collect()
    }
    /// Everything that was answered, as text, without what the status says of the engine.
    pub fn without_the_engine(&self) -> String {
        self.answers.iter().map(|(call, answer)| { let mut answer = answer.clone(); if call == "status.read" { answer.as_object_mut().expect("a status").remove("engine"); } format!("{call} {answer}\n") }).collect()
    }
}

fn code(refused: Refused) -> String {
    match refused {
        Refused::NoEngine => "no_engine".into(),
        Refused::Because(refusal) => serde_json::to_value(refusal).expect("a refusal").as_str().expect("a code").to_owned(),
        Refused::Denied(refusal) => format!("denied {refusal:?}"),
    }
}
fn changed(change: Changed) -> Value { json!({"revision": change.revision, "state": change.state}) }
fn added(id: Uuid, change: Changed) -> Value { json!({"id": id, "revision": change.revision, "state": change.state}) }
fn entries(list: Vec<String>) -> Value { json!({"entries": list}) }
fn revisions(found: Revisions) -> Value {
    let number = |revision: &Option<Revision>| revision.as_ref().map(|revision| revision.revision);
    let hash = |revision: &Option<Revision>| revision.as_ref().map(|revision| revision.hash.clone());
    json!({"targetRevision": number(&found.target), "targetHash": hash(&found.target), "pendingRevision": number(&found.pending), "pendingHash": hash(&found.pending),
        "activeRevision": number(&found.active), "activeHash": hash(&found.active)})
}

/// The declared shape of a call's answer.
fn declared<'v>(answers: &'v Value, definition: &'v Value, call: &str) -> &'v Value {
    let named = answers["calls"].as_array().expect("calls").iter().find(|declared| declared["call"] == call).unwrap_or_else(|| panic!("answers.json declares no {call}"))["answer"].as_str().expect("an answer");
    let shape = match named.strip_prefix("engine.") { Some(name) => &definition["shapes"][name], None => &answers["shapes"][named] };
    assert!(!shape.is_null(), "{call}: no shape {named}");
    shape
}

struct Walk<'v> { answers: &'v Value, definition: &'v Value, walked: Walked }
impl Walk<'_> {
    /// One answer of the layer: written out, held to what the walk expects (an answer, or this refusal) and to its shape.
    fn took<T>(&mut self, call: &str, expected: Option<Refusal>, result: Result<T, Refused>, write: impl FnOnce(&T) -> Value) -> Option<T> {
        let shape = declared(self.answers, self.definition, call);
        let (written, answer) = match result { Ok(answer) => (write(&answer), Some(answer)), Err(refused) => (json!({"refused": code(refused)}), None) };
        let at = format!("{call} ({} of the walk)", self.walked.answers.len() + 1);
        match (&answer, expected) {
            (Some(_), None) => { if let Err(error) = contract::conforms(&written, shape, &at) { self.walked.wrong.push(error) } }
            (None, Some(refusal)) if written["refused"] == json!(refusal) => {}
            (_, expected) => self.walked.wrong.push(format!("{at}: expected {}, found {written}", expected.map_or("an answer".to_owned(), |refusal| format!("the refusal {refusal:?}")))),
        }
        self.walked.answers.push((call.to_owned(), written));
        answer
    }
}

/// Asks every call of the hosting layer that `answers.json` declares, for an organization that hosts nothing yet and a
/// domain nobody has. Values of the server that the walk changes are put back. Nothing here depends on the engine: an
/// engine for which a step comes out otherwise is reported in `Walked::wrong`, and the walk goes on.
pub async fn walk<'a>(hosting: &Hosting<'a>, engine: &dyn Engine, stand: &dyn Stand, sealer: &Sealer, who: &'a Admitted, server: &'a AdmittedServer, account: Uuid, domain: &str, policy: &Policy) -> Walked {
    let (answers, definition): (Value, Value) = (serde_json::from_str(ANSWERS).expect("answers.json"), contract::definition());
    let mut walk = Walk { answers: &answers, definition: &definition, walked: Walked::default() };
    let address = format!("olivia@{domain}");
    let organization = who.proof().organization().to_owned();
    let list = |entries: &[&str]| entries.iter().map(|entry| (*entry).to_owned()).collect::<Vec<String>>();

    // A domain and a mailbox.
    walk.took("domain.add", None, hosting.domain_add(who, domain).await, |(id, change)| added(*id, *change));
    walk.took("domain.add", Some(Refusal::Conflict), hosting.domain_add(who, domain).await, |(id, change)| added(*id, *change));
    walk.took("domain.add", Some(Refusal::Invalid), hosting.domain_add(who, "Shape.TEST").await, |(id, change)| added(*id, *change));
    walk.took("domain.verify", None, hosting.domain_verify(who, &DnsProof::synthetic(domain)).await, |change| changed(*change));
    walk.took("domain.list", None, hosting.domains(who).await, |found| json!({"domains": found.iter().map(|domain| json!({"id": domain.id, "name": domain.name, "verified": domain.verified, "disabled": domain.disabled})).collect::<Vec<_>>()}));
    let Some((mailbox, _)) = walk.took("mailbox.create", None, hosting.mailbox_create(who, &address, account).await, |(id, change)| added(id.0, *change)) else { return walk.walked };
    walk.took("mailbox.create", Some(Refusal::Conflict), hosting.mailbox_create(who, &address, account).await, |(id, change)| added(id.0, *change));
    walk.took("mailbox.list", None, hosting.mailboxes(who).await, |found| json!({"mailboxes": found.iter().map(|mailbox| json!({"id": mailbox.id, "address": mailbox.address, "account": mailbox.account, "disabled": mailbox.disabled})).collect::<Vec<_>>()}));

    // A credential. The sealed secret is not written out: only that there is one.
    let Some(issued) = walk.took("credential.issue", None, hosting.credential_issue(who, mailbox.0).await, |issued| json!({"credential": issued.credential, "sealedBytes": issued.sealed.len(), "revision": issued.change.revision, "state": issued.change.state})) else { return walk.walked };
    match sealer.open(&issued.sealed, &organization, account, mailbox.0) { Some(secret) => stand.issued(mailbox, secret), None => walk.walked.wrong.push("credential.issue: the sealed credential does not open".into()) }
    walk.took("credential.check", None, hosting.credential_check(who, mailbox.0, issued.credential.0, &issued.sealed).await, |answer| json!(answer));
    walk.took("credential.check", Some(Refusal::NotFound), hosting.credential_check(who, mailbox.0, Uuid::new_v4(), &issued.sealed).await, |answer| json!(answer));
    let credentials = |found: &Vec<HostedCredential>| json!({"credentials": found.iter().map(|credential| json!({"id": credential.id, "revoked": credential.revoked})).collect::<Vec<_>>()});
    walk.took("credential.list", None, hosting.credentials(who, mailbox.0).await, credentials);

    // The organization's and the member's lists, and the name of a key.
    walk.took("blocked.organization.set", None, hosting.blocked_organization_set(who, &list(&["pest@blocked-organization.test", "blocked-organization.test"])).await, |change| changed(*change));
    walk.took("blocked.organization.set", Some(Refusal::Invalid), hosting.blocked_organization_set(who, &list(&["Pest@Blocked.test"])).await, |change| changed(*change));
    walk.took("blocked.organization.read", None, hosting.blocked_organization(who).await, |found| entries(found.clone()));
    walk.took("blocked.personal.set", None, hosting.blocked_personal_set(who, mailbox.0, &list(&["pest@personal.test"])).await, |change| changed(*change));
    walk.took("blocked.personal.read", None, hosting.blocked_personal(who, mailbox.0).await, |found| entries(found.clone()));
    walk.took("blocked.personal.read", Some(Refusal::NotFound), hosting.blocked_personal(who, Uuid::new_v4()).await, |found| entries(found.clone()));
    walk.took("dkim.read", None, hosting.dkim(who, domain).await, |key| json!({"key": key}));
    // A key signs only for the domain it was granted to, and a grant that is used is not taken back.
    let key = "example-test-2026";
    walk.took("dkim.set", Some(Refusal::NotFound), hosting.dkim_set(who, domain, Some(key)).await, |change| changed(*change));
    walk.took("dkim.grant", None, hosting.dkim_grant(server, &organization, domain, key).await, |()| json!({}));
    walk.took("dkim.set", None, hosting.dkim_set(who, domain, Some(key)).await, |change| changed(*change));
    walk.took("dkim.grant.withdraw", Some(Refusal::Conflict), hosting.dkim_grant_withdraw(server, &organization, domain, key).await, |()| json!({}));
    walk.took("dkim.read", None, hosting.dkim(who, domain).await, |key| json!({"key": key}));
    walk.took("dkim.set", None, hosting.dkim_set(who, domain, None).await, |change| changed(*change));
    walk.took("dkim.grant.withdraw", None, hosting.dkim_grant_withdraw(server, &organization, domain, key).await, |()| json!({}));

    // The server's two values, each changed and put back.
    if let Some(held) = walk.took("sensitivity.read", None, hosting.sensitivity(server).await, |sensitivity| json!({"sensitivity": sensitivity})) {
        let other = if held == Sensitivity::Low { Sensitivity::High } else { Sensitivity::Low };
        walk.took("sensitivity.set", None, hosting.sensitivity_set(server, other).await, |change| changed(*change));
        walk.took("sensitivity.set", None, hosting.sensitivity_set(server, held).await, |change| changed(*change));
    }
    if let Some(held) = walk.took("blocked.server.read", None, hosting.blocked_server(server).await, |found| entries(found.clone())) {
        let mut longer = held.clone();
        longer.push("shape-blocked-server.test".into());
        walk.took("blocked.server.set", None, hosting.blocked_server_set(server, &longer).await, |change| changed(*change));
        walk.took("blocked.server.set", None, hosting.blocked_server_set(server, &held).await, |change| changed(*change));
    }

    // Revisions and status.
    walk.took("revision.read", None, hosting.revisions(who).await, |found| revisions(found.clone()));
    walk.took("revision.confirm", None, hosting.revisions_confirm(who).await, |found| revisions(found.clone()));
    walk.took("status.read", None, hosting.status(who).await, |status| json!(status));

    // One delivery, and why it was filed where it is.
    let mail = Inbound { sender: Some("peer@peer.test".into()), recipients: vec![address.clone()],
        message: format!("From: peer@peer.test\r\nTo: undisclosed-recipients:;\r\nSubject: One shape\r\nMessage-ID: <{}@shape.test>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nA synthetic message.\r\n", Uuid::new_v4()).into_bytes() };
    match engine.receive(&mail).await.ok().and_then(|receipt| receipt.recipients.first().and_then(|recipient| recipient.deliveries.first().copied())) {
        Some(delivery) => {
            if !stand.filed(&address, mailbox, delivery).await { walk.walked.wrong.push("the engine did not file the delivery".into()) }
            if let Err(refused) = hosting.delivery_record(mailbox, delivery, None).await { walk.walked.wrong.push(format!("the delivery was not recorded: {refused:?}")) }
            walk.took("status.diagnose", None, hosting.diagnose(who, delivery.0).await, |diagnosis| json!(diagnosis));
        }
        None => walk.walked.wrong.push("the engine did not accept mail for the mailbox".into()),
    }
    walk.took("status.diagnose", Some(Refusal::NotFound), hosting.diagnose(who, Uuid::new_v4()).await, |diagnosis| json!(diagnosis));

    // Access is taken away, and everything is removed again.
    walk.took("mailbox.disable", None, hosting.mailbox_disable(who, mailbox.0).await, |change| changed(*change));
    walk.took("mailbox.restore", None, hosting.mailbox_restore(who, mailbox.0).await, |change| changed(*change));
    let revoked = walk.took("credential.revoke", None, hosting.credential_revoke(who, mailbox.0, issued.credential.0).await, |revoked| json!({"confirmed": revoked.confirmed, "revision": revoked.revision}));
    // A revocation the engine has not confirmed yet is asked for again; that is not another answer of the walk.
    let mut confirmed = revoked.is_some_and(|revoked| revoked.confirmed);
    for _ in 0..60 {
        if confirmed { break }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        confirmed = match hosting.credential_revoke(who, mailbox.0, issued.credential.0).await { Ok(revoked) => revoked.confirmed, Err(refused) => refused == Refused::Because(Refusal::Conflict) };
    }
    if !confirmed { walk.walked.wrong.push("the engine did not confirm the revocation within a minute".into()) }
    walk.took("credential.list", None, hosting.credentials(who, mailbox.0).await, credentials);

    // Mail's own client is connected to the mailbox with a credential of its own, and loses its access again.
    let connected = hosting.account_connect(who, mailbox.0, policy).await.map_err(|refused| match refused {
        client::NotConnected::Refused(refused) => refused,
        client::NotConnected::NotApproved => { walk.walked.wrong.push("account.connect: the bench approved no such destination".into()); Refused::Because(Refusal::Invalid) }
    });
    walk.took("account.connect", None, connected, |connected| json!({"account": connected.account, "member": connected.member, "credential": connected.credential, "revision": connected.change.revision, "state": connected.change.state}));
    let revoked = walk.took("access.revoke", None, hosting.access_revoke(who, mailbox.0).await, |revoked| json!({"confirmed": revoked.confirmed, "revision": revoked.revision}));
    let mut confirmed = revoked.is_some_and(|revoked| revoked.confirmed);
    for _ in 0..60 {
        if confirmed { break }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        confirmed = match hosting.access_revoke(who, mailbox.0).await { Ok(revoked) => revoked.confirmed, Err(refused) => refused == Refused::Because(Refusal::Conflict) };
    }
    if !confirmed { walk.walked.wrong.push("the engine did not confirm the second revocation within a minute".into()) }
    walk.took("access.revoke", Some(Refusal::Conflict), hosting.access_revoke(who, mailbox.0).await, |revoked| json!({"confirmed": revoked.confirmed, "revision": revoked.revision}));
    walk.took("domain.remove", Some(Refusal::Conflict), hosting.domain_remove(who, domain).await, |change| changed(*change));
    walk.took("mailbox.remove", None, hosting.mailbox_remove(who, mailbox.0).await, |change| changed(*change));
    walk.took("mailbox.remove", Some(Refusal::NotFound), hosting.mailbox_remove(who, mailbox.0).await, |change| changed(*change));
    walk.took("domain.disable", None, hosting.domain_disable(who, domain).await, |change| changed(*change));
    walk.took("domain.remove", None, hosting.domain_remove(who, domain).await, |change| changed(*change));
    walk.took("domain.list", None, hosting.domains(who).await, |found| json!({"domains": found.iter().map(|domain| json!({"id": domain.id, "name": domain.name, "verified": domain.verified, "disabled": domain.disabled})).collect::<Vec<_>>()}));

    // Every declared call was asked, and answered at least once.
    for declared in answers["calls"].as_array().expect("calls") {
        let call = declared["call"].as_str().expect("a call");
        if !walk.walked.answers.iter().any(|(asked, answer)| asked == call && answer.get("refused").is_none()) { walk.walked.wrong.push(format!("{call} was never answered")) }
    }
    walk.walked
}

/// The outline every engine's walk must have: each call in order, and whether Mail answers or refuses it, and how.
pub fn outline() -> Vec<(String, String)> {
    serde_json::from_str::<Vec<(String, String)>>(include_str!("walk.json")).expect("walk.json")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{Description, double::Double};
    use super::super::tests::{database, member, sealer, server_turn, tag};

    /// Rust source without its comments and without the content of its string and character literals, so that a brace
    /// or a word in one of them is not read as code. Lifetimes stay.
    fn code(source: &str) -> String {
        let text: Vec<char> = source.chars().collect();
        let (mut out, mut at) = (String::new(), 0);
        while at < text.len() {
            let rest = &text[at..];
            if rest.starts_with(&['/', '/']) { while at < text.len() && text[at] != '\n' { at += 1 } continue }
            if rest.starts_with(&['/', '*']) {
                let mut depth = 0;
                loop {
                    if text[at..].starts_with(&['/', '*']) { depth += 1; at += 2 } else if text[at..].starts_with(&['*', '/']) { depth -= 1; at += 2 } else { at += 1 }
                    if depth == 0 || at >= text.len() { break }
                }
                out.push(' ');
                continue;
            }
            // r"…", r#"…"#, br#"…"#: to the quote that the same number of hashes follows.
            let word = at == 0 || !(text[at - 1].is_alphanumeric() || text[at - 1] == '_');
            let raw = if word && rest[0] == 'r' { Some(1) } else if word && rest.starts_with(&['b', 'r']) { Some(2) } else { None };
            if let Some(skip) = raw {
                let hashes = rest[skip..].iter().take_while(|c| **c == '#').count();
                if rest.get(skip + hashes) == Some(&'"') {
                    at += skip + hashes + 1;
                    while at < text.len() && !(text[at] == '"' && text[at + 1..].iter().take(hashes).filter(|c| **c == '#').count() == hashes) { at += 1 }
                    at += 1 + hashes;
                    out.push_str("\"\"");
                    continue;
                }
            }
            if rest[0] == '"' {
                at += 1;
                while at < text.len() && text[at] != '"' { at += if text[at] == '\\' { 2 } else { 1 } }
                at += 1;
                out.push_str("\"\"");
                continue;
            }
            if rest[0] == '\'' {
                // A character: an escape, or one character and the closing quote. Anything else is a lifetime.
                if rest.get(1) == Some(&'\\') {
                    at += 3;
                    while at < text.len() && text[at] != '\'' { at += 1 }
                    at += 1;
                    out.push_str("' '");
                    continue;
                }
                if rest.get(2) == Some(&'\'') { at += 3; out.push_str("' '"); continue }
            }
            out.push(rest[0]);
            at += 1;
        }
        out
    }

    /// The names of the methods anyone outside the layer can call (`pub fn`, `pub async fn`), of every inherent
    /// `impl` of `Hosting` in the source: however many there are, wherever they stand and however they are indented.
    fn inherent(source: &str) -> Vec<String> {
        let code = code(source);
        let bytes = code.as_bytes();
        let words: Vec<(usize, &str)> = {
            let (mut words, mut start) = (Vec::new(), None);
            for (at, c) in code.char_indices().chain([(code.len(), ' ')]) {
                match (c.is_alphanumeric() || c == '_', start) {
                    (true, None) => start = Some(at),
                    (false, Some(from)) => { words.push((from, &code[from..at])); start = None }
                    _ => {}
                }
            }
            words
        };
        let mut found = Vec::new();
        for (at, _) in words.iter().filter(|(_, word)| *word == "impl") {
            let Some(open) = code[*at..].find(['{', ';']).map(|offset| at + offset).filter(|open| bytes[*open] == b'{') else { continue };
            // The header: "impl", generics, then the type. A trait's impl ("for") is not the layer's own.
            let mut header = code[at + 4..open].trim();
            if header.starts_with('<') {
                let mut depth = 0;
                let end = header.char_indices().find(|(_, c)| { match c { '<' => depth += 1, '>' => depth -= 1, _ => {} } depth == 0 }).map_or(header.len(), |(end, _)| end + 1);
                header = header[end..].trim();
            }
            if header.split(|c: char| !(c.is_alphanumeric() || c == '_')).any(|word| word == "for") { continue }
            let named = header.split(['<', ' ', '\n']).next().unwrap_or("").rsplit("::").next().unwrap_or("");
            if named != "Hosting" { continue }
            let mut depth = 0;
            let mut end = open;
            for (offset, byte) in bytes[open..].iter().enumerate() {
                match byte { b'{' => depth += 1, b'}' => depth -= 1, _ => {} }
                if depth == 0 { end = open + offset; break }
            }
            assert!(end > open, "an impl of Hosting that does not end");
            // Its own methods: "pub", then "fn" or "async fn", where one brace is open.
            let mut depth = 0;
            let mut next = words.iter().skip_while(|(start, _)| *start < open).take_while(|(start, _)| *start < end).peekable();
            let mut read = open;
            while let Some((start, word)) = next.next() {
                for byte in &bytes[read..*start] { match byte { b'{' => depth += 1, b'}' => depth -= 1, _ => {} } }
                read = *start;
                if depth != 1 || *word != "pub" || bytes[start + 3] == b'(' { continue }
                let mut name = next.peek().map(|(_, word)| *word);
                if name == Some("async") { next.next(); name = next.peek().map(|(_, word)| *word) }
                if name != Some("fn") { continue }
                next.next();
                found.push(next.peek().expect("a method's name").1.to_owned());
            }
        }
        found
    }

    /// Every file of Rust under `src/hosting`, read where the tests are built. Not a list kept here: a file that is
    /// added is read without anyone remembering to add it.
    fn sources() -> Vec<(String, String)> {
        fn read(directory: &std::path::Path, into: &mut Vec<(String, String)>) {
            let mut entries: Vec<_> = std::fs::read_dir(directory).unwrap_or_else(|error| panic!("{}: {error}: this test reads the layer's source", directory.display())).map(|entry| entry.unwrap().path()).collect();
            entries.sort();
            for path in entries {
                if path.is_dir() { read(&path, into) } else if path.extension().is_some_and(|extension| extension == "rs") { into.push((path.display().to_string(), std::fs::read_to_string(&path).unwrap())) }
            }
        }
        let mut found = Vec::new();
        read(&std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/hosting"), &mut found);
        found
    }

    /// What the layer can be asked: every public method of every `impl` of `Hosting` in every file under
    /// `src/hosting`, but the three that make a layer and answer nothing.
    fn layer() -> Vec<String> {
        let sources = sources();
        assert!(sources.iter().any(|(path, _)| path.ends_with("src/hosting/mod.rs")) && sources.len() >= 3, "{:?}", sources.iter().map(|(path, _)| path).collect::<Vec<_>>());
        let all: Vec<String> = sources.iter().flat_map(|(_, source)| inherent(source)).collect();
        for made in ["of", "new", "breaking"] { assert_eq!(all.iter().filter(|name| *name == made).count(), 1, "{made}") }
        all.into_iter().filter(|name| !["of", "new", "breaking"].contains(&name.as_str())).collect()
    }

    /// The guard reads every impl of the layer, not the first one of one file (found in review of pull request 64: a
    /// second `impl Hosting` in another file, as `src/hosting/client.rs` of piece E-11 is, was not read, so a call
    /// without a declared shape would have passed).
    #[test]
    fn a_method_of_a_second_impl_of_the_layer_in_another_file_is_found() {
        let first = "pub struct Hosting<'a> { db: &'a str }\nimpl<'a> Hosting<'a> {\n    pub fn new() -> Self { let brace = \"}\"; let c = '}'; Hosting { db: brace } }\n    pub async fn one(&self) -> u8 { if true { 1 } else { 2 } }\n}\n";
        let second = r##"
            use super::*;
            // impl Hosting<'_> { pub async fn in_a_comment(&self) {} }
            /* impl Hosting<'_> { pub async fn in_a_block_comment(&self) {} } */
            const TEXT: &str = "impl Hosting<'_> { pub async fn in_a_string(&self) {} }";
            const RAW: &str = r#"impl Hosting<'_> { pub async fn in_a_raw_string(&self) {} } "quoted" "#;
            impl From<u8> for Hosting<'_> { fn from(_: u8) -> Self { todo!() } }
            impl Other { pub async fn of_another_type(&self) {} }
            mod inner {
                impl<'a> super::Hosting<'a>
                {
                    /// Indented, its brace on a line of its own, and after a closing brace of its own.
                    pub(super) async fn followed(&self) { match 1 { _ => {} } }
                    async fn private(&self) {}
                    pub async fn access_revoke(&self, who: &'a str) -> Result<(), ()> { let closure = || { pub_fn() }; Ok(()) }
                    pub
                    async
                    fn account_connect<T>(&self) {}
                    pub fn plain(&self) { fn nested() {} struct Inner; impl Inner { pub fn of_an_inner_type(&self) {} } }
                }
            }
            impl crate::hosting::Hosting<'_> { pub async fn by_its_path(&self) {} }
        "##;
        assert_eq!(inherent(first), ["new", "one"]);
        assert_eq!(inherent(second), ["access_revoke", "account_connect", "plain", "by_its_path"]);
        // What the guard was before: the first impl of one file, to its first closing brace at the start of a line.
        let before = &first[first.find("impl<'a> Hosting<'a> {").unwrap()..];
        let before = &before[..before.find("\n}\n").unwrap()];
        assert!(before.contains("one") && !before.contains("access_revoke"));
        // And of this repository: the methods of mod.rs and of client.rs are found, and the tests' files have none.
        let own = inherent(include_str!("mod.rs"));
        assert!(own.len() >= 35 && own.contains(&"reconcile".to_owned()) && own.contains(&"delivery_record".to_owned()), "{own:?}");
        assert_eq!(inherent(include_str!("client.rs")), ["access_revoke", "account_connect"]);
        assert!(inherent(include_str!("shape.rs")).is_empty() && inherent(include_str!("tests.rs")).is_empty());
    }

    /// Every call of the layer is declared with a shape, or named as one nobody asks; and nothing else is declared.
    #[test]
    fn every_answer_of_the_hosting_layer_has_a_declared_shape() {
        let (answers, definition): (Value, Value) = (serde_json::from_str(ANSWERS).unwrap(), contract::definition());
        let methods = layer();
        let methods: Vec<&str> = methods.iter().map(String::as_str).collect();
        assert!(methods.len() >= 32, "{methods:?}");
        let calls = answers["calls"].as_array().unwrap();
        let unasked = answers["unasked"].as_object().unwrap();
        for method in &methods {
            let asked = calls.iter().filter(|call| call["method"] == *method).count();
            assert_eq!(asked + usize::from(unasked.contains_key(*method)), 1, "{method} is declared once, as asked or as not asked");
        }
        assert_eq!(calls.len() + unasked.len(), methods.len(), "answers.json declares a call the layer does not have");
        let mut names: Vec<&str> = calls.iter().map(|call| call["call"].as_str().unwrap()).collect();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), calls.len());
        for call in calls { declared(&answers, &definition, call["call"].as_str().unwrap()); }
        // No declared shape has a field for an engine. The status is the engine interface's own, and names it once.
        let text = serde_json::to_string(&answers["shapes"]).unwrap().to_lowercase();
        for word in ["engine", "postfix", "dovecot", "rspamd", "program", "agent"] { assert!(!text.contains(word), "{word}") }
        assert!(definition["shapes"]["status"]["engine"].is_object());
        let others = definition["shapes"].as_object().unwrap().iter().filter(|(name, _)| *name != "status").map(|(_, shape)| shape.to_string().to_lowercase()).collect::<String>();
        assert!(!others.contains("engine"));
        // The outline is of declared calls only.
        for (call, outcome) in outline() { declared(&answers, &definition, &call); assert!(outcome == "answered" || outcome.starts_with("refused: "), "{outcome}"); }
    }

    /// The test double under another name and version: a second engine, for what may differ between two.
    struct Renamed(Double);
    macro_rules! same { ($($name:ident($($argument:ident: $kind:ty),*) -> $answer:ty;)*) => { $(fn $name<'a>(&'a self, $($argument: $kind),*) -> crate::engine::Asked<'a, $answer> { self.0.$name($($argument),*) })* } }
    impl Engine for Renamed {
        fn describe(&self) -> Description { Description { name: "second-double".into(), version: "9.9.9-second".into() } }
        fn unsupported(&self) -> Vec<crate::engine::Operation> { self.0.unsupported() }
        fn status<'a>(&'a self, reach: Reach<'a>) -> crate::engine::Asked<'a, Status> {
            let (asked, described) = (self.0.status(reach), self.describe());
            Box::pin(async move { asked.await.map(|status| Status { engine: described, ..status }) })
        }
        same! {
            domain_add(who: &'a Checked, domain: &'a Domain) -> Change; domain_verify(who: &'a Checked, domain: &'a Domain) -> Change;
            domain_disable(who: &'a Checked, domain: &'a Domain) -> Change; domain_remove(who: &'a Checked, domain: &'a Domain) -> Change;
            mailbox_create(who: &'a Checked, mailbox: &'a Mailbox) -> Change; mailbox_disable(who: &'a Checked, mailbox: MailboxId) -> Change;
            mailbox_restore(who: &'a Checked, mailbox: MailboxId) -> Change; mailbox_remove(who: &'a Checked, mailbox: MailboxId) -> Change;
            alias_set(who: &'a Checked, address: &'a Address, mailboxes: &'a [MailboxId]) -> Change; alias_remove(who: &'a Checked, address: &'a Address) -> Change;
            credential_issue(who: &'a Checked, mailbox: MailboxId, credential: CredentialId, secret: &'a Credential) -> Change;
            credential_check(who: &'a Checked, mailbox: MailboxId, secret: &'a Credential) -> SignIn;
            credential_revoke(who: &'a Checked, mailbox: MailboxId, credential: CredentialId) -> crate::engine::Revocation;
            quota_set(who: &'a Checked, mailbox: MailboxId, limit_bytes: u64) -> Change; quota_read(who: &'a Checked, mailbox: MailboxId) -> crate::engine::Quota;
            receive(mail: &'a Inbound) -> crate::engine::Receipt; submit(who: &'a Checked, mail: &'a crate::engine::Outbound) -> crate::engine::Receipt;
            imap_access(who: &'a Checked, mailbox: MailboxId) -> crate::engine::Access;
            spam_sensitivity_set(who: &'a ServerChecked, sensitivity: Sensitivity) -> Change;
            blocked_senders_set(list: Blocked<'a>, entries: &'a [Entry]) -> Change;
            dkim_set(who: &'a Checked, domain: &'a Domain, key: Option<&'a KeyReference>) -> Change;
            diagnose(who: &'a Checked, delivery: DeliveryId) -> Diagnosis;
        }
    }
    struct DoubleStand<'d>(&'d Double);
    impl Stand for DoubleStand<'_> {
        fn issued(&self, _mailbox: MailboxId, _secret: Credential) {}
        fn filed<'a>(&'a self, _address: &'a str, mailbox: MailboxId, delivery: DeliveryId) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
            Box::pin(std::future::ready(self.0.stored(mailbox, delivery).is_some()))
        }
    }

    /// E-2, second sentence, as far as there is anything to compare: two engines, the test double and the same double
    /// under another name and version, each walked through every answer of the hosting layer with PostgreSQL. Every
    /// answer has its declared shape, both walks have the committed outline, and nothing that Mail answers names an
    /// engine or differs between the two but what the status says of the engine: its name and its version.
    #[tokio::test]
    #[ignore = "needs the PostgreSQL of tests/run.sh"]
    async fn mails_answers_have_one_shape_whichever_engine_is_selected_and_only_the_status_names_it() {
        let (db, sealer) = (database().await, sealer());
        let _turn = server_turn(&db).await;
        let (first, second) = (Double::new(), Renamed(Double::new()));
        let mut walks = Vec::new();
        for (engine, double, name) in [(&first as &dyn Engine, &first, "test-double"), (&second as &dyn Engine, &second.0, "second-double")] {
            // Each engine is a server of its own: what the one before acknowledged for the server is nothing this one runs.
            for table in ["hosting_server_intent_before", "hosting_server_intent", "hosting_server_revision", "hosting_server_blocked", "hosting_server"] {
                sqlx::query(&format!("DELETE FROM {table}")).execute(&db).await.expect("the server's rows removed");
            }
            let organization = format!("org-hosting-shape-{}", tag());
            let (who, server) = (Admitted::synthetic(&organization, Uuid::new_v4()), AdmittedServer::synthetic(&format!("{organization}-server"), Uuid::new_v4()));
            let account = member(&db, &organization).await;
            let hosting = Hosting::new(&db, Some(engine), &sealer);
            let walked = walk(&hosting, engine, &DoubleStand(double), &sealer, &who, &server, account, &format!("shape-{}.example.test", tag()), &super::super::tests::approved(993)).await;
            assert!(walked.wrong.is_empty(), "{name}: {:#?}", walked.wrong);
            assert_eq!(walked.outline(), outline(), "{name}");
            let status = walked.answers.iter().find(|(call, _)| call == "status.read").map(|(_, status)| status.clone()).expect("a status");
            assert_eq!(status["engine"]["name"], name);
            walks.push((walked, status, organization));
        }
        let ((one, one_status, one_organization), (two, two_status, two_organization)) = (&walks[0], &walks[1]);
        // The engine's name and version are in the status and nowhere else in anything Mail answered.
        for (walked, own) in [(one, "test-double"), (two, "second-double")] {
            let rest = walked.without_the_engine();
            for word in ["test-double", "second-double", "9.9.9-second", "double"] { assert!(!rest.contains(word), "{own}: an answer other than the status's engine holds {word:?}") }
        }
        assert_eq!((&one_status["engine"], &two_status["engine"]), (&json!({"name": "test-double", "version": "1"}), &json!({"name": "second-double", "version": "9.9.9-second"})));
        // Apart from that the two statuses are the same, value for value.
        let rest = |status: &Value| { let mut status = status.clone(); status.as_object_mut().unwrap().remove("engine"); status };
        assert_eq!(rest(one_status), rest(two_status));
        // And so is everything else, once the identifiers Mail made up for each walk are taken out: the kinds of the
        // values, and which of them are absent.
        fn kinds(value: &Value) -> Value {
            match value {
                Value::Object(fields) => Value::Object(fields.iter().map(|(name, field)| (name.clone(), if matches!(field, Value::String(_) | Value::Number(_)) && !["state", "sensitivity", "folder", "cause", "key", "refused"].contains(&name.as_str()) { json!(if field.is_string() { "text" } else { "number" }) } else { kinds(field) })).collect()),
                Value::Array(items) => items.iter().map(kinds).collect(),
                other => other.clone(),
            }
        }
        let comparable = |walked: &Walked, organization: &str| walked.answers.iter().map(|(call, answer)| (call.clone(), serde_json::from_str::<Value>(&kinds(&if call == "status.read" { rest(answer) } else { answer.clone() }).to_string().replace(organization, "org")).unwrap())).collect::<Vec<_>>();
        assert_eq!(comparable(one, one_organization), comparable(two, two_organization));
    }
}
