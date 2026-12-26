//! The contract fixtures of the engine interface (PRD 0093 E-2): one runner and one fixture file for every engine.
//! `run` takes any `Engine` and a `Witness`, so the same fixtures run unchanged against the test double now, against
//! Engine A in order step 8 and against each native part later.
//!
//! After every step the runner also checks what no single step names: the answer has exactly the shape the definition
//! gives it, no answer holds a planted credential, a refusal changed nothing, an active change is in force, and status
//! shows one revision in one shape to the server and to every organization.

use std::{collections::BTreeMap, time::Duration};
use serde::Serialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use super::{*, double::{Double, Fault, SPAM_PATTERN}};

pub const FIXTURES: &str = include_str!("fixtures.json");
/// Each published version of the definition with the SHA-256 of `contract.json`. An entry is never edited: a change
/// to the definition is a new version and a new line.
/// 1.1.0 (provisional, 2026-12-26): the tenth refusal, `too_large`, for values that are each valid and together more
/// than an engine can hold. Nothing else changed.
const LOCKED: [(&str, &str); 2] = [("1.0.0", "7d129f346b974697caa6835e5b985638eab961215c01941eaaedf7c4792d9fdf"), ("1.1.0", "9f681989ecd3dfa6951a9f49b7b38019c5d109ea36aa8cadcccd1dd3af6f1edc")];

/// What the fixtures observe without asking the engine's own opinion: the mailbox itself and the server mail left for.
/// For Engine A this is an IMAP read of the mailbox and the synthetic peer.
pub trait Witness: Send + Sync {
    /// The folder that holds a delivery in a mailbox.
    fn filed<'a>(&'a self, mailbox: MailboxId, delivery: DeliveryId) -> Pin<Box<dyn Future<Output = Option<Folder>> + Send + 'a>>;
    /// The recipient of a delivery that left for another server, and the domain whose DKIM signature it carried.
    fn left<'a>(&'a self, delivery: DeliveryId) -> Pin<Box<dyn Future<Output = Option<(String, Option<String>)>> + Send + 'a>>;
}

impl Witness for Double {
    fn filed<'a>(&'a self, mailbox: MailboxId, delivery: DeliveryId) -> Pin<Box<dyn Future<Output = Option<Folder>> + Send + 'a>> {
        Box::pin(std::future::ready(self.stored(mailbox, delivery)))
    }
    fn left<'a>(&'a self, delivery: DeliveryId) -> Pin<Box<dyn Future<Output = Option<(String, Option<String>)>> + Send + 'a>> {
        Box::pin(std::future::ready(self.departed(delivery).map(|(recipient, signed)| (recipient, signed.map(|domain| domain.as_str().to_owned())))))
    }
}

#[derive(Debug, Default)]
pub struct Report {
    /// Scenarios whose every step answered as the fixtures say.
    pub passed: Vec<String>,
    /// Scenarios that need an operation the engine does not have: each call of it was refused as unsupported.
    pub refused: Vec<String>,
    /// Scenarios in which a step answered otherwise, with the first such step. The steps after it did not run.
    pub failed: Vec<(String, String)>,
    pub steps: usize,
}

struct Actors { organizations: BTreeMap<String, Checked>, server: ServerChecked }

fn definition() -> Value { serde_json::from_str(DEFINITION).expect("contract.json") }
fn fixtures() -> Value { serde_json::from_str(FIXTURES).expect("fixtures.json") }
fn value<T: Serialize>(answer: Result<T, Refusal>) -> Result<Value, Refusal> { answer.map(|answer| serde_json::to_value(answer).expect("an answer")) }
fn code(refusal: Refusal) -> String { serde_json::to_value(refusal).expect("a refusal").as_str().expect("a code").to_owned() }
fn text<'v>(with: &'v Value, key: &str) -> Result<&'v str, Refusal> { with.get(key).and_then(Value::as_str).ok_or(Refusal::Invalid) }
fn id(with: &Value, key: &str) -> Result<Uuid, Refusal> { text(with, key)?.parse().map_err(|_| Refusal::Invalid) }
fn mailbox(with: &Value) -> Result<MailboxId, Refusal> { id(with, "mailbox").map(MailboxId) }
fn texts(with: &Value, key: &str) -> Result<Vec<String>, Refusal> {
    with.get(key).and_then(Value::as_array).ok_or(Refusal::Invalid)?.iter().map(|item| item.as_str().map(str::to_owned).ok_or(Refusal::Invalid)).collect()
}
/// The operation a call belongs to.
fn operation_of(definition: &Value, call: &str) -> Option<Operation> {
    definition["operations"].as_array()?.iter().find(|operation| operation["calls"].as_array().is_some_and(|calls| calls.iter().any(|name| name == call)))
        .and_then(|operation| serde_json::from_value(operation["id"].clone()).ok())
}

/// A synthetic message from the fixture's description of it.
fn message(with: &Value) -> Vec<u8> {
    let described = &with["message"];
    let from = described["from"].as_array().expect("message.from").iter().map(|address| address.as_str().expect("an address")).collect::<Vec<_>>().join(", ");
    format!("From: {from}\r\nTo: undisclosed-recipients:;\r\nSubject: {}\r\nMessage-ID: <{}@fixture.test>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{}\r\n",
        described["subject"].as_str().expect("message.subject"), Uuid::new_v4(), described["body"].as_str().expect("message.body")).into_bytes()
}

/// One call of the definition, with typed values made from the fixture's input the way Mail makes them from a request.
async fn ask(engine: &dyn Engine, witness: &dyn Witness, actors: &Actors, actor: Option<&str>, call: &str, with: &Value) -> Result<Value, Refusal> {
    let who = || actors.organizations.get(actor.expect("a step of this call names its actor")).expect("an organization's actor");
    let server = || { assert_eq!(actor, Some("server"), "{call} is asked for the server"); &actors.server };
    match call {
        "domain.add" => value(engine.domain_add(who(), &Domain::parse(text(with, "domain")?)?).await),
        "domain.verify" => value(engine.domain_verify(who(), &Domain::parse(text(with, "domain")?)?).await),
        "domain.disable" => value(engine.domain_disable(who(), &Domain::parse(text(with, "domain")?)?).await),
        "domain.remove" => value(engine.domain_remove(who(), &Domain::parse(text(with, "domain")?)?).await),
        "mailbox.create" => {
            let new = Mailbox { id: mailbox(with)?, address: Address::parse(text(with, "address")?)?, account: id(with, "account")? };
            value(engine.mailbox_create(who(), &new).await)
        }
        "mailbox.disable" => value(engine.mailbox_disable(who(), mailbox(with)?).await),
        "mailbox.restore" => value(engine.mailbox_restore(who(), mailbox(with)?).await),
        "mailbox.remove" => value(engine.mailbox_remove(who(), mailbox(with)?).await),
        "alias.set" => {
            let targets = texts(with, "mailboxes")?.iter().map(|target| target.parse().map(MailboxId).map_err(|_| Refusal::Invalid)).collect::<Result<Vec<_>, _>>()?;
            value(engine.alias_set(who(), &Address::parse(text(with, "address")?)?, &targets).await)
        }
        "alias.remove" => value(engine.alias_remove(who(), &Address::parse(text(with, "address")?)?).await),
        "credential.issue" => value(engine.credential_issue(who(), mailbox(with)?, CredentialId(id(with, "credential")?), &Credential::from(text(with, "secret")?)).await),
        "credential.check" => value(engine.credential_check(who(), mailbox(with)?, &Credential::from(text(with, "secret")?)).await),
        "credential.revoke" => value(engine.credential_revoke(who(), mailbox(with)?, CredentialId(id(with, "credential")?)).await),
        "quota.set" => value(engine.quota_set(who(), mailbox(with)?, with.get("limitBytes").and_then(Value::as_u64).ok_or(Refusal::Invalid)?).await),
        "quota.read" => value(engine.quota_read(who(), mailbox(with)?).await),
        "mail.receive" => {
            let mail = Inbound { sender: with["sender"].as_str().map(str::to_owned), recipients: texts(with, "recipients")?, message: message(with) };
            value(engine.receive(&mail).await)
        }
        "mail.submit" => {
            let recipients = texts(with, "recipients")?.iter().map(|recipient| Address::parse(recipient)).collect::<Result<Vec<_>, _>>()?;
            let mail = Outbound { mailbox: mailbox(with)?, sender: Address::parse(text(with, "sender")?)?, recipients, message: message(with) };
            value(engine.submit(who(), &mail).await)
        }
        "imap.access" => value(engine.imap_access(who(), mailbox(with)?).await),
        "spam.sensitivity.set" => {
            let sensitivity = serde_json::from_value(with["sensitivity"].clone()).map_err(|_| Refusal::Invalid)?;
            value(engine.spam_sensitivity_set(server(), sensitivity).await)
        }
        "blocked.set" => {
            let entries = texts(with, "entries")?.iter().map(|entry| Entry::parse(entry)).collect::<Result<Vec<_>, _>>()?;
            let list = match text(with, "level")? {
                "server" => Blocked::Server(server()),
                "organization" => Blocked::Organization(who()),
                "personal" => Blocked::Personal(who(), mailbox(with)?),
                _ => return Err(Refusal::Invalid),
            };
            value(engine.blocked_senders_set(list, &entries).await)
        }
        "dkim.set" => {
            let key = match &with["key"] { Value::Null => None, key => Some(KeyReference::parse(key.as_str().ok_or(Refusal::Invalid)?)?) };
            value(engine.dkim_set(who(), &Domain::parse(text(with, "domain")?)?, key.as_ref()).await)
        }
        "status.read" => value(engine.status(if actor == Some("server") { Reach::Server(&actors.server) } else { Reach::Organization(who()) }).await),
        "status.diagnose" => value(engine.diagnose(who(), DeliveryId(id(with, "delivery")?)).await),
        "witness.filed" => witness.filed(mailbox(with)?, DeliveryId(id(with, "delivery")?)).await.map(|folder| json!({"folder": folder})).ok_or(Refusal::NotFound),
        "witness.left" => witness.left(DeliveryId(id(with, "delivery")?)).await
            .map(|(recipient, signed)| json!({"recipient": recipient, "signedBy": signed})).ok_or(Refusal::NotFound),
        _ => panic!("the fixtures name a call the definition does not have: {call}"),
    }
}

/// Whether an answer holds everything a step expects. "$positive" is any number above zero.
fn matches(expected: &Value, found: &Value) -> bool {
    match expected {
        Value::Object(fields) => fields.iter().all(|(key, expected)| found.get(key).is_some_and(|found| matches(expected, found))),
        Value::Array(items) => found.as_array().is_some_and(|found| found.len() == items.len() && items.iter().zip(found).all(|(expected, found)| matches(expected, found))),
        Value::String(text) if text == "$positive" => found.as_u64().is_some_and(|number| number > 0),
        _ => expected == found,
    }
}

/// Whether a value has exactly the shape the definition gives: every field, no other field, each of its type.
fn conforms(found: &Value, shape: &Value, at: &str) -> Result<(), String> {
    let wrong = || Err(format!("{at}: {found} is not {shape}"));
    match shape {
        Value::String(name) => {
            let (name, nullable) = name.strip_suffix('?').map_or((name.as_str(), false), |name| (name, true));
            if found.is_null() { return if nullable { Ok(()) } else { wrong() } }
            let fits = match name {
                "string" => found.is_string(),
                "number" => found.is_u64(),
                "boolean" => found.is_boolean(),
                "uuid" => found.as_str().is_some_and(|text| text.parse::<Uuid>().is_ok()),
                "hex64" => found.as_str().is_some_and(|text| text.len() == 64 && text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))),
                _ => panic!("contract.json names an unknown type: {name}"),
            };
            if fits { Ok(()) } else { wrong() }
        }
        Value::Object(choice) if choice.contains_key("enum") => {
            if found.is_null() && choice.get("nullable") == Some(&Value::Bool(true)) { return Ok(()) }
            if choice["enum"].as_array().is_some_and(|choices| found.is_string() && choices.contains(found)) { Ok(()) } else { wrong() }
        }
        Value::Object(fields) => {
            let Some(object) = found.as_object() else { return wrong() };
            if object.keys().ne(fields.keys()) { return wrong() }
            fields.iter().try_for_each(|(key, shape)| conforms(&object[key], shape, &format!("{at}.{key}")))
        }
        Value::Array(item) => {
            let Some(items) = found.as_array() else { return wrong() };
            items.iter().enumerate().try_for_each(|(index, found)| conforms(found, &item[0], &format!("{at}[{index}]")))
        }
        _ => panic!("contract.json holds a shape that is not a shape: {shape}"),
    }
}

/// The step's input with every "$name" replaced by the value an earlier step kept.
fn resolved(with: &Value, kept: &BTreeMap<String, Value>) -> Value {
    match with {
        Value::String(text) => text.strip_prefix('$').and_then(|name| kept.get(name)).cloned().unwrap_or_else(|| with.clone()),
        Value::Array(items) => items.iter().map(|item| resolved(item, kept)).collect(),
        Value::Object(fields) => Value::Object(fields.iter().map(|(key, field)| (key.clone(), resolved(field, kept))).collect::<Map<_, _>>()),
        _ => with.clone(),
    }
}

/// Status as the server and as every organization sees it: one shape, one engine, one revision in force. Returns the
/// active revision.
async fn inspect(engine: &dyn Engine, actors: &Actors, definition: &Value, secrets: &[String], at_least: u64) -> Result<u64, String> {
    let described = engine.describe();
    let mut reaches = vec![("the server".to_owned(), Reach::Server(&actors.server))];
    reaches.extend(actors.organizations.values().map(|who| (who.organization().to_owned(), Reach::Organization(who))));
    let mut active = None;
    for (name, reach) in reaches {
        let status = value(engine.status(reach).await).map_err(|refusal| format!("status for {name} was refused: {refusal:?}"))?;
        conforms(&status, &definition["shapes"]["status"], "status")?;
        clean(&status, secrets)?;
        let (revision, pending) = (status["activeRevision"].as_u64().unwrap_or_default(), status["pendingRevision"].as_u64());
        if status["interface"] != VERSION { return Err(format!("status for {name} names interface {}", status["interface"])) }
        if status["engine"] != json!(described) { return Err(format!("status for {name} names another engine than the engine describes")) }
        if pending.is_some_and(|pending| pending <= revision) { return Err(format!("status for {name} reports pending revision {pending:?} at or below the active {revision}")) }
        let parts = status["parts"].as_array().map(Vec::as_slice).unwrap_or_default();
        if parts.iter().map(|part| part["part"].as_str().unwrap_or_default()).collect::<Vec<_>>() != ["transport", "store", "filter"] {
            return Err(format!("status for {name} does not report the transport, the store and the filter once each"));
        }
        if pending.is_none() && parts.iter().any(|part| part["revision"] != revision || part["hash"] != parts[0]["hash"]) {
            return Err(format!("status for {name} reports nothing pending while its parts run different revisions"));
        }
        if revision < at_least { return Err(format!("the active revision went back from {at_least} to {revision}")) }
        if *active.get_or_insert(revision) != revision { return Err(format!("status for {name} reports another active revision than the server's")) }
    }
    Ok(active.unwrap_or_default())
}

/// No answer holds a credential the fixtures planted.
fn clean(answer: &Value, secrets: &[String]) -> Result<(), String> {
    let text = answer.to_string();
    match secrets.iter().find(|secret| text.contains(secret.as_str())) { Some(_) => Err("an answer holds a credential".into()), None => Ok(()) }
}

/// Runs every scenario of `fixtures.json` in order against one fresh engine. The first scenario that fails is the error.
pub async fn run(engine: &dyn Engine, witness: &dyn Witness) -> Result<Report, String> {
    let report = run_all(engine, witness).await?;
    match report.failed.first() { Some((_, error)) => Err(error.clone()), None => Ok(report) }
}

/// The same, to the end: a scenario that fails is reported and the next one runs. An error is a run that could not start.
pub async fn run_all(engine: &dyn Engine, witness: &dyn Witness) -> Result<Report, String> {
    let (definition, fixtures) = (definition(), fixtures());
    if fixtures["contract"] != definition["version"] || definition["version"] != VERSION { return Err("the fixtures, the definition and the interface are of different versions".into()) }
    let unsupported = engine.unsupported();
    let required: Vec<Operation> = serde_json::from_value(definition["required"].clone()).expect("required operations");
    if let Some(missing) = required.iter().find(|operation| unsupported.contains(operation)) { return Err(format!("the engine does not support {missing:?}, which every engine must")) }
    let mut actors = Actors { organizations: BTreeMap::new(), server: ServerChecked::synthetic(Uuid::nil()) };
    for (name, actor) in fixtures["actors"].as_object().expect("actors") {
        let id = actor["actor"].as_str().and_then(|id| id.parse().ok()).expect("an actor's identifier");
        match actor["organization"].as_str() {
            Some(organization) => { actors.organizations.insert(name.clone(), Checked::synthetic(organization, id)); }
            None => actors.server = ServerChecked::synthetic(id),
        }
    }
    let secrets: Vec<String> = serde_json::from_value(fixtures["secrets"].clone()).expect("secrets");
    clean(&json!(engine.describe()), &secrets)?;
    let mut kept = BTreeMap::from([("spam".to_owned(), json!(SPAM_PATTERN))]);
    let mut report = Report::default();
    let mut active = inspect(engine, &actors, &definition, &secrets, 0).await?;
    for scenario in fixtures["scenarios"].as_array().expect("scenarios") {
        let name = scenario["name"].as_str().expect("a scenario's name");
        let steps = scenario["steps"].as_array().expect("steps");
        let lacks = |step: &Value| operation_of(&definition, step["call"].as_str().unwrap_or_default()).is_some_and(|operation| unsupported.contains(&operation));
        // A scenario that needs an operation the engine does not have: only the calls of that operation are made, and
        // each must be refused as unsupported. Nothing else of the scenario runs, so nothing is half done.
        let refused = steps.iter().any(lacks);
        let outcome: Result<(), String> = async {
        for (index, step) in steps.iter().enumerate() {
            if refused && !lacks(step) { continue }
            let call = step["call"].as_str().expect("a step's call");
            let at = format!("{name}, step {} ({call})", index + 1);
            let with = resolved(&step["with"], &kept);
            let answer = ask(engine, witness, &actors, step["as"].as_str(), call, &with).await;
            report.steps += 1;
            if let Ok(answer) = &answer {
                clean(answer, &secrets).map_err(|error| format!("{at}: {error}"))?;
                if let Some(shape) = definition["answers"].get(call) { conforms(answer, &definition["shapes"][shape.as_str().expect("a shape's name")], &at)?; }
            }
            if refused {
                // A value Mail itself refuses never reaches the engine, whatever the engine supports.
                let typed = answer == Err(Refusal::Invalid) && step["refuses"] == "invalid";
                if answer != Err(Refusal::Unsupported) && !typed { return Err(format!("{at}: an engine without this operation answered {answer:?}, not unsupported")) }
            } else {
                match (&answer, step["refuses"].as_str()) {
                    (Err(refusal), Some(expected)) if code(*refusal) == expected => {}
                    (Ok(answer), None) => {
                        if let Some(expected) = step.get("gives") { if !matches(expected, answer) { return Err(format!("{at}: expected {expected}, found {answer}")) } }
                        for (keep, pointer) in step.get("keep").and_then(Value::as_object).into_iter().flatten() {
                            let found = answer.pointer(pointer.as_str().expect("a pointer")).ok_or_else(|| format!("{at}: nothing at {pointer} in {answer}"))?;
                            kept.insert(keep.clone(), found.clone());
                        }
                    }
                    (found, expected) => return Err(format!("{at}: expected {}, found {found:?}", expected.map_or("an answer".to_owned(), |code| format!("the refusal {code}")))),
                }
            }
            // A change counts once it is in force. A pending one has 5 seconds to become active (the 5-second rule).
            let mut needed = active;
            if let Ok(answer) = &answer { if definition["answers"][call] == "change" {
                needed = answer["revision"].as_u64().unwrap_or_default();
                if needed < active { return Err(format!("{at}: the change made revision {needed}, below the active {active}")) }
                if answer["state"] == "pending" {
                    let mut waited = Duration::ZERO;
                    while inspect(engine, &actors, &definition, &secrets, active).await? < needed {
                        if waited >= Duration::from_secs(5) { return Err(format!("{at}: revision {needed} was not in force within 5 seconds")) }
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        waited += Duration::from_millis(100);
                    }
                }
            } }
            let now = inspect(engine, &actors, &definition, &secrets, active).await.map_err(|error| format!("{at}: {error}"))?;
            if now < needed { return Err(format!("{at}: the change was answered as active at revision {needed}, and status reports {now} in force")) }
            if answer.is_err() && now != active { return Err(format!("{at}: a refusal changed the revision from {active} to {now}")) }
            active = now;
        }
        Ok(()) }.await;
        match outcome {
            Ok(()) if refused => report.refused.push(name.to_owned()),
            Ok(()) => report.passed.push(name.to_owned()),
            Err(error) => {
                report.failed.push((name.to_owned(), error));
                // The scenarios after a failed one start from what the engine reports now.
                if let Ok(now) = inspect(engine, &actors, &definition, &secrets, 0).await { active = now }
            }
        }
    }
    Ok(report)
}

#[test]
fn the_definition_is_one_versioned_file_that_matches_the_interface() {
    let definition = definition();
    assert_eq!(definition["interface"], INTERFACE);
    assert_eq!(definition["version"], VERSION);
    let digest = Sha256::digest(DEFINITION.as_bytes()).iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    assert_eq!(LOCKED.iter().find(|(version, _)| *version == VERSION).map(|(_, digest)| *digest), Some(digest.as_str()),
        "contract.json changed: give the interface a new version and add its line to LOCKED");
    // The twelve operations of the PRD's table, in its order.
    let operations = definition["operations"].as_array().unwrap();
    assert_eq!(operations.iter().map(|operation| operation["id"].clone()).collect::<Vec<_>>(), Operation::ALL.iter().map(|operation| json!(operation)).collect::<Vec<_>>());
    assert_eq!(operations.len(), 12);
    // Every call has an answer with a shape, and every answer belongs to a call.
    let calls: Vec<&str> = operations.iter().flat_map(|operation| operation["calls"].as_array().unwrap()).map(|call| call.as_str().unwrap()).collect();
    let answers = definition["answers"].as_object().unwrap();
    assert_eq!(calls.len(), answers.len());
    for call in &calls { assert!(definition["shapes"].get(answers[*call].as_str().unwrap()).is_some(), "{call}") }
    let all = [Refusal::Unsupported, Refusal::Invalid, Refusal::NotFound, Refusal::Conflict, Refusal::Disabled, Refusal::UnknownRecipient, Refusal::SenderNotOwned,
        Refusal::Deferred, Refusal::Unavailable, Refusal::TooLarge];
    assert_eq!(definition["refusals"], json!(all));
    for refusal in all { assert!(!refusal.message().is_empty()) }
}

#[test]
fn the_fixtures_cover_every_call_of_every_operation_with_synthetic_names_only() {
    let (definition, fixtures) = (definition(), fixtures());
    let scenarios = fixtures["scenarios"].as_array().unwrap();
    let steps: Vec<&Value> = scenarios.iter().flat_map(|scenario| scenario["steps"].as_array().unwrap()).collect();
    for operation in definition["operations"].as_array().unwrap() {
        let scenario = scenarios.iter().find(|scenario| scenario["operation"] == operation["id"]).unwrap_or_else(|| panic!("no scenario for {}", operation["id"]));
        for call in operation["calls"].as_array().unwrap() {
            assert!(scenario["steps"].as_array().unwrap().iter().any(|step| &step["call"] == call), "{call} is not in the scenario of its operation");
            assert!(steps.iter().any(|step| &step["call"] == call && step.get("refuses").is_none()), "{call} is never answered");
        }
    }
    // Every refusal an engine can be brought to on purpose. Unsupported has its own test; unavailable needs a broken engine.
    let text = FIXTURES;
    for refusal in ["invalid", "not_found", "conflict", "disabled", "unknown_recipient", "sender_not_owned", "deferred"] {
        assert!(text.contains(&format!("\"{refusal}\"")), "{refusal} is never expected");
    }
    // PRD 0093 E-27: names under the reserved .test top-level domain only.
    fn names(value: &Value, found: &mut Vec<String>) {
        match value {
            Value::String(text) => found.push(text.clone()),
            Value::Array(items) => items.iter().for_each(|item| names(item, found)),
            Value::Object(fields) => fields.values().for_each(|field| names(field, found)),
            _ => {}
        }
    }
    let host = |text: &str| text.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-').collect::<String>().to_lowercase();
    let mut checked = 0;
    for step in steps {
        let mut found = Vec::new();
        names(&step["with"], &mut found);
        for text in found.iter().filter(|text| text.contains('@')) {
            for part in text.split('@').skip(1) { assert!(host(part).ends_with(".test"), "{text}"); checked += 1; }
        }
        for key in ["domain"] { if let Some(text) = step["with"][key].as_str() { let host = host(text); assert!(host.is_empty() || host.ends_with(".test"), "{text}"); checked += 1; } }
        for entry in step["with"]["entries"].as_array().into_iter().flatten() {
            let text = entry.as_str().unwrap();
            if !text.contains('@') { assert!(host(text).ends_with(".test"), "{text}"); checked += 1; }
        }
    }
    assert!(checked > 100, "{checked}");
}

#[tokio::test]
async fn the_test_double_passes_the_contract() {
    let double = Double::new();
    let report = run(&double, &double).await.unwrap();
    assert_eq!((report.passed.len(), report.refused.len()), (12, 0), "{report:?}");
    let steps: usize = fixtures()["scenarios"].as_array().unwrap().iter().map(|scenario| scenario["steps"].as_array().unwrap().len()).sum();
    assert_eq!((report.steps, steps), (148, 148), "{report:?}");
}

#[tokio::test]
async fn an_engine_without_an_operation_refuses_it_and_passes_the_rest() {
    // Engine A's first slice has neither aliases nor quotas (PRD 0093, "Later slices").
    let double = Double::without(&[Operation::Aliases, Operation::Quotas]);
    let report = run(&double, &double).await.unwrap();
    assert_eq!(report.refused, ["An alias delivers to mailboxes of its own organization until it is removed", "A storage limit is set and read with the usage"]);
    assert_eq!(report.passed.len(), 10, "{report:?}");
    // Every operation that is not required can be absent, one at a time.
    let required: Vec<Operation> = serde_json::from_value(definition()["required"].clone()).unwrap();
    for operation in Operation::ALL {
        let double = Double::without(&[operation]);
        let outcome = run(&double, &double).await;
        if required.contains(&operation) { assert!(outcome.unwrap_err().contains("every engine must"), "{operation:?}") }
        else { let report = outcome.unwrap_or_else(|error| panic!("{operation:?}: {error}")); assert!(!report.refused.is_empty() && report.passed.len() + report.refused.len() == 12, "{operation:?}: {report:?}") }
    }
}

#[tokio::test]
async fn the_fixtures_catch_an_engine_that_breaks_the_contract() {
    for (fault, without, caught) in [
        (Fault::AcceptsUnsupported, vec![Operation::Aliases], "An alias delivers"),
        (Fault::AcceptsUnknownRecipient, vec![], "Mail from another server is accepted for existing hosted addresses only"),
        (Fault::CrossesOrganizations, vec![], "expected the refusal not_found"),
        (Fault::KeepsRevokedCredential, vec![], "A credential signs in until it is revoked"),
        (Fault::ReportsPendingAsActive, vec![], "was answered as active"),
        (Fault::LeaksSecret, vec![], "an answer holds a credential"),
        (Fault::AppliesAnotherOrganizationsList, vec![], "Blocked senders are filed in Junk"),
    ] {
        let double = Double::with(&without, Some(fault));
        let error = run(&double, &double).await.expect_err(&format!("{fault:?} passed the contract"));
        assert!(error.contains(caught), "{fault:?}: {error}");
    }
}

#[test]
fn a_shape_is_exact() {
    let shape = json!({"revision": "number", "state": {"enum": ["active", "pending"]}, "note": "string?", "parts": [{"hash": "hex64"}]});
    let good = json!({"revision": 3, "state": "active", "note": null, "parts": [{"hash": "0".repeat(64)}]});
    assert_eq!(conforms(&good, &shape, "x"), Ok(()));
    for (pointer, wrong) in [("/revision", json!("3")), ("/revision", json!(-1)), ("/state", json!("done")), ("/state", Value::Null), ("/note", json!(1)),
        ("/parts/0/hash", json!("0".repeat(63))), ("/parts/0/hash", json!("G".repeat(64))), ("/parts/0", json!({"hash": "0".repeat(64), "program": "postfix"})), ("/parts", json!({}))] {
        let mut bad = good.clone();
        *bad.pointer_mut(pointer).unwrap() = wrong;
        assert!(conforms(&bad, &shape, "x").is_err(), "{bad}");
    }
    let mut extra = good.clone();
    extra["engine"] = json!("a");
    assert!(conforms(&extra, &shape, "x").is_err());
    let mut missing = good.clone();
    missing.as_object_mut().unwrap().remove("note");
    assert!(conforms(&missing, &shape, "x").is_err());
}
