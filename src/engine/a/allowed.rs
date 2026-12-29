//! PRD 0093 E-4, in Mail itself: a rendered revision is not staged if it sets or names an identifier outside the
//! rendering allow-list (parity/engine-a-allow-list.json, read into the program when it is built).
//!
//! The reader knows only the shapes the Engine A template writes, in each program's own syntax; a line, a file or a
//! value it can not read exactly is an error, never skipped. It also refuses, in the rendered text itself: a listener
//! at or below port 1023, a Postfix service in a chroot, a script word or an include no generated script uses, a
//! section for a module the list keeps off, a key or certificate read from anywhere but the operator secrets (never
//! from the revision), and a Dovecot service started by anything but the image's loader and its own program.
//!
//! tools/parity/engine_rendered.py is a second reader, written apart from this one and run in CI over the fixture
//! trees and over every revision the harness stages. The two are held together by tests/engine/allow-list-cases.json:
//! both must pass the fixture trees and refuse every planted case there. One known difference: where a Dovecot or
//! Rspamd setting could be one of two identifiers, the Python reader takes the first that the source inventory holds
//! and this one the first that the allow-list holds, because Mail does not carry the inventory.
use super::render::Revision;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

const LIST: &str = include_str!("../../../parity/engine-a-allow-list.json");
const EXECUTABLE: &str = "/lib64/ld-linux-x86-64.so.2 /dovecot/libexec/dovecot/";

/// (product, kind, id) and whether the list keeps it off.
fn list() -> &'static BTreeMap<(String, String, String), bool> {
    static PARSED: OnceLock<BTreeMap<(String, String, String), bool>> = OnceLock::new();
    PARSED.get_or_init(|| {
        let document: serde_json::Value = serde_json::from_str(LIST).expect("the allow-list is JSON");
        document["identifiers"].as_array().expect("identifiers").iter().map(|entry| {
            let text = |key: &str| entry[key].as_str().expect("a string").to_owned();
            ((text("product"), text("kind"), text("id")), text("use") == "disable-module")
        }).collect()
    })
}
fn listed(product: &str, kind: &str, id: &str) -> Option<bool> { list().get(&(product.to_owned(), kind.to_owned(), id.to_owned())).copied() }

#[derive(Default)]
struct Found { errors: Vec<String> }
impl Found {
    fn error(&mut self, place: &str, message: String) { self.errors.push(format!("{place}: {message}")); }
    fn uses(&mut self, product: &str, kind: &str, id: &str, place: &str) {
        match listed(product, kind, id) {
            Some(false) => {}
            Some(true) => self.error(place, format!("uses {product}:{kind}:{id}, which the allow-list keeps off")),
            None => self.error(place, format!("sets or names {product}:{kind}:{id}, which is not on the allow-list")),
        }
    }
    /// The first of the candidates that the list holds.
    fn first(&mut self, product: &str, candidates: &[(&str, String)], place: &str) -> Option<(String, String)> {
        for (kind, id) in candidates {
            if listed(product, kind, id).is_some() { self.uses(product, kind, id, place); return Some(((*kind).to_owned(), id.clone())) }
        }
        let names: Vec<String> = candidates.iter().map(|(kind, id)| format!("{product}:{kind}:{id}")).collect();
        self.error(place, format!("sets {}, which is not on the allow-list", names.join(" or ")));
        None
    }
}

// ---------------------------------------------------------------- shapes

fn all(text: &str, of: impl Fn(char) -> bool) -> bool { text.chars().all(of) }
fn some(text: &str, of: impl Fn(char) -> bool) -> bool { !text.is_empty() && all(text, of) }
fn lower(c: char) -> bool { c.is_ascii_lowercase() }
fn digit(c: char) -> bool { c.is_ascii_digit() }
fn alnum(c: char) -> bool { c.is_ascii_lowercase() || c.is_ascii_digit() }
fn name(text: &str) -> bool { some(text, |c| alnum(c) || c == '_') }
fn label(text: &str) -> bool { some(text, |c| alnum(c) || c == '-') && !text.starts_with('-') && !text.ends_with('-') }
fn host(text: &str) -> bool { text.split('.').all(label) }
fn domain(text: &str) -> bool { text.contains('.') && host(text) }
fn address(text: &str) -> bool { text.split_once('@').is_some_and(|(local, rest)| some(local, |c| alnum(c) || "._+-".contains(c)) && domain(rest)) }
fn key(text: &str) -> bool { some(text, |c| alnum(c) || "._+@-".contains(c)) }
fn port(text: &str) -> Option<u32> { if some(text, digit) { text.parse().ok() } else { None } }
fn word(c: char) -> bool { c.is_alphanumeric() || c == '_' }
/// "NAME =" or "NAME = VALUE", the value starting with something that is not a space.
fn setting(text: &str) -> Option<(&str, &str)> {
    let (left, value) = match text.split_once(" = ") { Some((left, value)) => (left, value), None => (text.strip_suffix(" =")?, "") };
    if text.contains(" = ") && value.chars().next().is_none_or(char::is_whitespace) { return None }
    name(left).then_some((left, value))
}
/// The lines of a file the template wrote: text, a line end after the last line, no carriage return, no NUL.
fn lines<'a>(bytes: &'a [u8], found: &mut Found, place: &str) -> Vec<&'a str> {
    let Ok(text) = std::str::from_utf8(bytes) else { found.error(place, "is not UTF-8 text".into()); return Vec::new() };
    if !text.is_empty() && !text.ends_with('\n') { found.error(place, "does not end with a line end".into()); }
    if text.contains(['\r', '\0']) { found.error(place, "holds a carriage return or a NUL".into()); }
    let mut lines: Vec<&str> = text.split('\n').collect();
    lines.pop();
    lines
}
/// Whether the needle is in the text and what follows it is not a letter, a digit or an underscore.
fn ends_word(text: &str, needle: &str) -> bool {
    text.match_indices(needle).any(|(at, _)| text[at + needle.len()..].chars().next().is_none_or(|c| !word(c)))
}
/// True when the setting is one that names a key. Any other setting that mentions a key path is an error.
fn secret(found: &mut Found, product: &str, name: &str, value: &str, place: &str) -> bool {
    let good = match (product, name) {
        ("postfix", "smtpd_tls_chain_files") => value == "/secrets/tls/key.pem, /secrets/tls/cert.pem",
        ("dovecot", "ssl_server_key_file") => value == "/secrets/tls/key.pem",
        ("dovecot", "ssl_server_cert_file") => value == "/secrets/tls/cert.pem",
        ("rspamd", "dkim_signing.path") => value.strip_prefix("\"/secrets/dkim/").and_then(|rest| rest.strip_suffix(".key\"")).is_some_and(label),
        _ => {
            let beside = value.match_indices("/revision/").any(|(at, found)| !value[at + found.len()..].starts_with("current/"));
            if ends_word(value, "/secrets") || ends_word(value, ".pem") || ends_word(value, ".key") || beside {
                found.error(place, format!("{name} names a key or a path beside the revision: {value:?}"));
            }
            return false
        }
    };
    if !good { found.error(place, format!("{name} reads a key from {value:?}, which is not the operator secret the definitions mount")); }
    true
}
/// The variables of a value: the sign, one character of `first`, and as many of `rest` as follow.
fn variables(value: &str, sign: char, first: impl Fn(char) -> bool, rest: impl Fn(char) -> bool) -> Vec<&str> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(at) = value[from..].find(sign).map(|at| at + from) {
        let mut end = at + sign.len_utf8();
        let mut chars = value[end..].chars();
        match chars.next() {
            Some(c) if first(c) => { end += c.len_utf8(); for c in chars { if rest(c) { end += c.len_utf8() } else { break } } out.push(&value[at..end]); }
            _ => {}
        }
        from = end;
    }
    out
}

// ---------------------------------------------------------------- Postfix

/// What a file beside main.cf and master.cf is: a table of keys and values, a table of keys and replies, or the header table.
#[derive(Clone, Copy, PartialEq)]
enum Table { Plain, Access, Headers, Returns, Replies, Domains, Aliases, Mailboxes, Closed, Own, Identities, Senders, Routes }

/// The two ends the template gives mail for the server itself, with the program of each (src/engine/a/render/postfix.rs).
const NO_LOCAL: (&str, &str) = ("error:5.1.1 this server has no local mailboxes", "error");
const DISCARDED: (&str, &str) = ("discard:mail for the postmaster of this server has no mailbox yet and is discarded", "discard");
/// The end of what waits for a mailbox or from a sender of a closed domain: it stays in the queue. The service is
/// `retry`, whose program is the one of `error`.
const MOVING: (&str, &str) = ("retry:4.2.1 mail of this domain waits while the domain is moved", "retry");
/// Mail to another server whose sender's mailbox is gone, and the program of that end.
const NO_SENDER: (&str, &str) = ("error:5.1.8 the mailbox that sent this message no longer exists", "error");
/// What the postmaster of the server's name is renamed to when that name is hosted and has no such mailbox: no mailbox, and discarded.
const NOBODY: &str = "discarded@mailbox.invalid";

/// The address a mailbox is delivered under (PRD 0093, piece 8c-21): its identifier at the domain that is nobody's.
const INTERNAL_DOMAIN: &str = super::render::INTERNAL_DOMAIN;
/// The first rules of every list a recipient is judged by: the internal form is nobody's sender and nobody's recipient.
const CLOSED_FIRST: &str = "check_sender_access texthash:$config_directory/closed_addresses, check_recipient_access texthash:$config_directory/closed_addresses, ";
/// The two lines of the table that closes the internal form of an address.
const CLOSED_ADDRESSES: [&str; 2] = ["mailbox.invalid 550 5.1.1 No such address", "sender.mailbox.invalid 550 5.1.1 No such address"];
/// A mailbox's internal address: a hyphenated identifier in lower case at the internal domain.
fn internal_address(text: &str) -> bool { identifier_at(text, INTERNAL_DOMAIN) }
/// The domain of a mailbox as a sender, and an address there.
const SENDER_DOMAIN: &str = super::render::SENDER_DOMAIN;
fn sender_address(text: &str) -> bool { identifier_at(text, SENDER_DOMAIN) }
fn identifier_at(text: &str, domain: &str) -> bool {
    text.strip_suffix(domain).and_then(|rest| rest.strip_suffix('@')).is_some_and(|id| id.len() == 36
        && id.char_indices().all(|(at, c)| if [8, 13, 18, 23].contains(&at) { c == '-' } else { digit(c) || ('a'..='f').contains(&c) }))
}
/// At or below the internal domain, or an address there.
fn internal(name: &str) -> bool { name == INTERNAL_DOMAIN || name.strip_suffix(INTERNAL_DOMAIN).is_some_and(|rest| rest.ends_with(['.', '@'])) }

/// The first line of the header table: every copy of the filter's spam header that a sender wrote is taken out. The two
/// after it refuse a message whose header names an internal address; they are written out here, not taken from the renderer.
const HEADER_CHECK: &str = "/^X-Spam[[:space:]]*:/ IGNORE";
fn header_closed() -> [String; 2] {
    let signs: Vec<String> = INTERNAL_DOMAIN.chars().map(|sign| if sign == '.' { "[.]".into() } else { sign.to_string() }).collect();
    let headers = "Apparently-To|Cc|Disposition-Notification-To|Errors-To|From|Mail-Followup-To|Reply-To|Resent-(Cc|From|Reply-To|Sender|To)|Return-Receipt-To|Sender|To";
    let name = signs.join(r#"([\\"[:space:]]|\(.*\))*"#);
    [format!("/^({headers})[[:space:]]*:[^@%]*[@%].*{name}/ REJECT 5.7.1 No such address"), format!("/^({headers})[[:space:]]*:.*{name}.*!/ REJECT 5.7.1 No such address")]
}

/// The transport's own notices go through a cleanup service of their own, which takes the identifiers of mailboxes out. The
/// one service that Postfix does not ship, the overrides of the services concerned, each exactly so, and the two tables;
/// all written out here, not taken from the renderer.
const RETURNS: &str = "returns unix n - n - 0 cleanup";
const NOTICES: &[&str] = &["  -o { internal_mail_filter_classes = bounce }", "  -o { cleanup_service_name = returns }"];
const NOTICE_SERVICES: [(&str, &[&str]); 4] = [("bounce", NOTICES), ("defer", NOTICES), ("trace", NOTICES),
    ("returns", &["  -o { header_checks = }", "  -o { non_smtpd_milters = }", "  -o { body_checks = regexp:$config_directory/return_checks }"])];
const RETURN_CHECKS: [&str; 6] = ["if /[0-9a-f-]{36}@(sender[.])?mailbox[.]invalid/", "/^[[:space:]]/ IGNORE",
    "/[0-9a-f-]{36}@(sender[.])?mailbox[.]invalid.*[0-9a-f-]{36}@(sender[.])?mailbox[.]invalid.*[0-9a-f-]{36}@(sender[.])?mailbox[.]invalid/ IGNORE",
    "/^(.*)[0-9a-f-]{36}(@(sender[.])?mailbox[.]invalid.*)[0-9a-f-]{36}(@(sender[.])?mailbox[.]invalid.*)$/ REPLACE ${1}mailbox${2}mailbox${4}",
    "/^(.*)[0-9a-f-]{36}(@(sender[.])?mailbox[.]invalid.*)$/ REPLACE ${1}mailbox${2}", "endif"];
const STORE_REPLIES: [&str; 2] = ["/^(.*)[0-9a-f-]{36}(@(sender[.])?mailbox[.]invalid.*)[0-9a-f-]{36}(@(sender[.])?mailbox[.]invalid.*)$/ ${1}mailbox${2}mailbox${4}",
    "/^(.*)[0-9a-f-]{36}(@(sender[.])?mailbox[.]invalid.*)$/ ${1}mailbox${2}"];

/// The kind of table a parameter of main.cf names.
fn table_of(parameter: &str) -> Option<Table> {
    Some(match parameter {
        "virtual_alias_domains" => Table::Domains, "virtual_alias_maps" => Table::Aliases, "virtual_mailbox_maps" => Table::Mailboxes, "smtpd_sender_login_maps" => Table::Plain,
        "sender_canonical_maps" => Table::Identities, "smtp_generic_maps" | "lmtp_generic_maps" => Table::Senders, "sender_dependent_default_transport_maps" => Table::Routes,
        _ => return None,
    })
}

fn postfix_value(found: &mut Found, name: &str, value: &str, place: &str, tables: &mut BTreeMap<String, Table>) {
    for variable in variables(value, '$', |c| c.is_ascii_alphabetic() || "_{(".contains(c), |c| c.is_ascii_alphanumeric() || "_})".contains(c)) {
        if variable == "$config_directory" { found.uses("postfix", "parameter", "config_directory", place) } else { found.error(place, format!("{name} uses the variable {variable}")) }
    }
    let mut table = |found: &mut Found, spec: &str, access: Table| {
        match spec.split_once(":$config_directory/") {
            Some((kind, file)) if some(kind, lower) && some(file, |c| lower(c) || c == '_') => {
                found.uses("postfix", "lookup-table-type", kind, place);
                // The closed table is never also a table of deferrals.
                let access = match access { Table::Access if file == "closed_addresses" => Table::Closed, other => other };
                if tables.insert(file.to_owned(), access).is_some_and(|before| before != access) && [Table::Access, Table::Closed, Table::Aliases, Table::Identities, Table::Senders, Table::Routes].contains(&access) {
                    found.error(place, format!("{name} reads the table {file} as two kinds of table"));
                }
            }
            _ => found.error(place, format!("{name} names a table the reader does not know: {spec:?}")),
        }
    };
    let inet = |text: &str| text.strip_prefix("inet:").and_then(|rest| rest.rsplit_once(':')).filter(|(at, _)| host(at)).and_then(|(_, number)| port(number));
    if secret(found, "postfix", name, value, place) {
    } else if let Some(kind) = table_of(name) {
        if place.starts_with("postfix/master.cf") { found.error(place, format!("{name} is set for one service: what an address is renamed to is the same for all")); }
        // The hosted domains, and before them the one of the senders, which is never in the table.
        let value = if name == "virtual_alias_domains" {
            value.strip_prefix(SENDER_DOMAIN).and_then(|rest| rest.strip_prefix(", ")).unwrap_or_else(|| { found.error(place, format!("{name} does not begin with the domain of the senders: {value:?}")); value })
        } else { value };
        table(found, value, kind);
    } else if name == "virtual_mailbox_domains" {
        // Fixed text: the one domain that is delivered to the store is the internal one, which Mail never hosts.
        if value != INTERNAL_DOMAIN { found.error(place, format!("{name} is not the internal domain the template writes: {value:?}")); }
    } else if name == "sender_canonical_classes" {
        // The envelope only: what a member wrote in the message is not rewritten.
        if value != "envelope_sender" { found.error(place, format!("{name} is not the envelope sender alone: {value:?}")); }
    } else if name == "header_checks" {
        table(found, value, Table::Headers);
    } else if name == "nested_header_checks" {
        // Nothing: the header table is for the message's own headers, never another table for those inside it.
        if !value.is_empty() { found.error(place, format!("{name} is not empty: {value:?}")); }
    } else if ["body_checks", "cleanup_service_name", "internal_mail_filter_classes"].contains(&name) {
        // Read with the services of the transport's own notices (`NOTICE_SERVICES`), and set nowhere else: no other message is changed.
        found.error(place, format!("{name} is set for other mail than the transport's own notices"));
    } else if name == "lmtp_reply_filter" {
        table(found, value, Table::Replies);
    } else if name == "transport_maps" {
        table(found, value, Table::Own);
    } else if name == "smtpd_client_event_limit_exceptions" {
        // Nothing, or the one address of Mail's own client: never a network, a name, a table or a variable.
        let one = value.strip_prefix('[').and_then(|rest| rest.strip_suffix(']')).map_or_else(|| value.parse::<std::net::Ipv4Addr>().is_ok(), |inner| inner.parse::<std::net::Ipv6Addr>().is_ok());
        if !(value.is_empty() || one) { found.error(place, format!("{name} is not empty or one address: {value:?}")) }
    } else if name == "lmtp_destination_concurrency_limit" {
        // More, and the store defers a burst for one mailbox (its own limit is 10 for a user); none is no limit.
        if !matches!(value.as_bytes(), [b'1'..=b'9']) { found.error(place, format!("{name} is not under the store's limit of 10: {value:?}")) }
    } else if name == "local_transport" {
        // One fixed refusal: a setting can not turn the local class into a way out.
        if value == NO_LOCAL.0 { found.uses("postfix", "daemon-program", NO_LOCAL.1, place) } else { found.error(place, format!("{name} is not the refusal the template writes: {value:?}")) }
    } else if name.ends_with("_restrictions") {
        if name == "smtpd_recipient_restrictions" && !value.starts_with(CLOSED_FIRST) { found.error(place, format!("{name} does not begin by refusing the internal form of an address")); }
        for element in value.split(',').map(str::trim) {
            let words: Vec<&str> = element.split(' ').collect();
            found.uses("postfix", "restriction-name", words[0], place);
            let access = words[0].strip_prefix("check_").and_then(|rest| rest.strip_suffix("_access")).is_some_and(|middle| some(middle, |c| lower(c) || c == '_'));
            if access && words.len() == 2 { table(found, words[1], Table::Access) } else if words.len() != 1 { found.error(place, format!("{name} holds a restriction the reader does not know: {element:?}")) }
        }
    } else if name == "virtual_transport" {
        match value.split_once(":inet:").filter(|(program, rest)| some(program, lower) && inet(&format!("inet:{rest}")).is_some()) {
            Some((program, _)) => found.uses("postfix", "daemon-program", program, place),
            None => found.error(place, format!("{name} is not a delivery program and a host: {value:?}")),
        }
    } else if ["smtpd_milters", "non_smtpd_milters", "smtpd_sasl_path"].contains(&name) {
        if !inet(value).is_some_and(|port| port > 1023) { found.error(place, format!("{name} is not a host and a port above 1023: {value:?}")); }
    } else if ["milter_connect_timeout", "milter_command_timeout", "milter_content_timeout"].contains(&name) {
        // Longer, and a filter that does not answer keeps a session past the time Mail waits for the transport.
        if !value.strip_suffix('s').and_then(|seconds| seconds.parse::<u32>().ok().filter(|_| seconds.len() <= 2)).is_some_and(|seconds| (1..=30).contains(&seconds)) {
            found.error(place, format!("{name} is not a time of 1 to 30 seconds: {value:?}"));
        }
    } else if name == "smtpd_sasl_type" {
        found.uses("postfix", "sasl-server-type", value, place);
    } else if !all(value, |c| c.is_ascii_alphanumeric() || " ,./:=>?_-".contains(c)) {
        found.error(place, format!("{name} has a value the reader does not know: {value:?}"));
    }
}

/// Returns what each address is renamed to, and the identifiers of the mailboxes whose mail stays in the queue.
fn postfix(files: &BTreeMap<&str, &[u8]>, found: &mut Found) -> (BTreeMap<String, String>, BTreeSet<String>) {
    if files.keys().any(|name| name.contains('/')) { found.error("postfix", "holds something that is not a file".into()); return Default::default() }
    for required in ["main.cf", "master.cf"] { if !files.contains_key(required) { found.error("postfix", format!("has no {required}")); return Default::default() } }
    let mut tables = BTreeMap::new();
    let mut parameters = BTreeSet::new();
    for (number, line) in lines(files["main.cf"], found, "postfix/main.cf").into_iter().enumerate() {
        let place = format!("postfix/main.cf:{}", number + 1);
        let Some((parameter, value)) = setting(line).filter(|_| line == line.trim_end()) else { found.error(&place, format!("is not one parameter and its value: {line:?}")); continue };
        if !parameters.insert(parameter) { found.error(&place, format!("sets {parameter} a second time")); }
        found.uses("postfix", "parameter", parameter, &place);
        postfix_value(found, parameter, value, &place, &mut tables);
    }
    let (mut service, mut services, mut overrides): (Option<(String, String)>, BTreeSet<String>, BTreeSet<(Option<(String, String)>, String)>) = (None, BTreeSet::new(), BTreeSet::new());
    let mut notices: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for (number, line) in lines(files["master.cf"], found, "postfix/master.cf").into_iter().enumerate() {
        let place = format!("postfix/master.cf:{}", number + 1);
        if let Some(named) = service.as_ref().map(|(named, _)| named).filter(|named| NOTICE_SERVICES.iter().any(|(service, own)| service == named && own.contains(&line))) {
            found.uses("postfix", "parameter", line.trim_start_matches("  -o { ").split(' ').next().unwrap_or(""), &place);
            if line.contains(" body_checks ") {
                found.uses("postfix", "lookup-table-type", "regexp", &place);
                found.uses("postfix", "parameter", "config_directory", &place);
                if tables.insert("return_checks".into(), Table::Returns).is_some() { found.error(&place, "body_checks reads the table return_checks as two kinds of table".into()); }
            }
            notices.entry(named.clone()).or_default().push(line);
            continue
        }
        if let Some((parameter, value)) = line.strip_prefix("  -o { ").and_then(|rest| rest.strip_suffix(" }")).and_then(|inner| inner.split_once(" = "))
            .filter(|(parameter, value)| name(parameter) && value.chars().next().is_some_and(|c| !c.is_whitespace())) {
            if service.as_ref().is_none_or(|(_, kind)| kind != "inet") { found.error(&place, "an override that belongs to no network service".into()); }
            else if overrides.contains(&(service.clone(), parameter.to_owned())) { found.error(&place, format!("sets {parameter} a second time for one service")); }
            overrides.insert((service.clone(), parameter.to_owned()));
            found.uses("postfix", "parameter", parameter, &place);
            postfix_value(found, parameter, value, &place, &mut tables);
            continue
        }
        let fields: Vec<&str> = line.split(' ').collect();
        let [named, kind, private, unprivileged, chroot, wakeup, limit, program] = fields[..] else { found.error(&place, format!("is not a service of eight fields: {line:?}")); continue };
        if fields.iter().any(|field| field.is_empty()) { found.error(&place, format!("is not a service of eight fields: {line:?}")); continue }
        service = Some((named.to_owned(), kind.to_owned()));
        if !services.insert(named.to_owned()) { found.error(&place, format!("service {named} is there a second time")); }
        found.uses("postfix", "master-service-type", kind, &place);
        found.uses("postfix", "daemon-program", program, &place);
        if chroot != "n" { found.error(&place, format!("service {named} runs in a chroot or leaves it to the default")); }
        let woken = wakeup == "-" || some(wakeup.strip_suffix('?').unwrap_or(wakeup), digit);
        if !(["n", "-"].contains(&private) && unprivileged == "-" && woken && (limit == "-" || some(limit, digit))) { found.error(&place, format!("service {named} has a field the reader does not know")); }
        if kind == "inet" {
            // A network service is named by the port the template chose. A name could carry an address to listen on.
            if !port(named).is_some_and(|port| port > 1023) { found.error(&place, format!("network service {named:?} is not a port above 1023")); }
        } else {
            // The one service of the template's own, or one that Postfix ships.
            if line != RETURNS { found.uses("postfix", "master-service", &format!("{named}/{kind}"), &place); }
        }
    }
    for (named, own) in NOTICE_SERVICES {
        if notices.get(named).map(Vec::as_slice) != Some(own) { found.error("postfix/master.cf", format!("does not take the identifiers out of the transport's own notices at the service {named}")); }
    }
    if !services.contains("lmtp") { found.error("postfix/master.cf", "has no service lmtp, which virtual_transport delivers through".into()); }
    if parameters.contains("local_transport") && !services.contains(NO_LOCAL.1) { found.error("postfix/master.cf", "has no service error, which local_transport refuses through".into()); }
    // A message is bound to its mailbox (piece 8c-21): every part of the renaming is there, or nothing may be staged.
    for required in ["virtual_alias_domains", "virtual_alias_maps", "virtual_mailbox_domains", "virtual_mailbox_maps", "smtpd_recipient_restrictions",
        "sender_canonical_classes", "sender_canonical_maps", "smtp_generic_maps", "lmtp_generic_maps", "sender_dependent_default_transport_maps", "lmtp_reply_filter"] {
        if !parameters.contains(required) { found.error("postfix/main.cf", format!("does not set {required}")); }
    }
    let hosted: BTreeSet<&str> = files.iter().filter(|(file, _)| tables.get(**file) == Some(&Table::Domains))
        .flat_map(|(_, bytes)| std::str::from_utf8(bytes).unwrap_or("").split('\n')).filter(|line| !line.is_empty()).map(|line| line.split(' ').next().unwrap_or("")).collect();
    let (mut renamed, mut delivered): (BTreeMap<String, String>, BTreeSet<String>) = Default::default();
    // What each address is renamed to as a sender, where a return to that goes, what it is written as when a message leaves, the senders that have a way out, and the end of every other.
    let (mut sent_as, mut returned, mut written_as, mut routed, mut ended): (BTreeMap<String, String>, BTreeMap<String, String>, BTreeMap<String, String>, BTreeSet<String>, bool) = Default::default();
    // The postmaster that is nobody: the address that is renamed so, whether that form is discarded, and what is refused for good.
    // The senders and the mailboxes of closed domains, whose mail stays in the queue, and the domains deferred at RCPT.
    let (mut kept, mut waiting, mut deferred): (BTreeSet<String>, BTreeSet<String>, BTreeSet<String>) = Default::default();
    let (mut unowned, mut discarded, mut refused): (Option<String>, bool, BTreeSet<String>) = Default::default();
    for (file, bytes) in files.iter().filter(|(file, _)| !["main.cf", "master.cf"].contains(*file)) {
        let place = format!("postfix/{file}");
        let Some(table) = tables.get(*file).copied() else { found.error(&place, "is a file no parameter names as a table".into()); continue };
        if table == Table::Headers {
            // Patterns, not keys: held to the closed text the template writes, so that no setting can reach them.
            let written = lines(bytes, found, &place);
            let [address, route] = header_closed();
            if written != [HEADER_CHECK, address.as_str(), route.as_str()] { found.error(&place, "is not the header table the template writes".into()); }
            continue
        }
        if table == Table::Returns || table == Table::Replies {
            let fixed: &[&str] = if table == Table::Returns { &RETURN_CHECKS } else { &STORE_REPLIES };
            if lines(bytes, found, &place) != fixed { found.error(&place, "is not the table that takes the identifiers out of the transport's own notices".into()); }
            continue
        }
        if table == Table::Closed {
            if lines(bytes, found, &place) != CLOSED_ADDRESSES { found.error(&place, "is not the table that closes the internal form of an address".into()); }
            continue
        }
        for (number, line) in lines(bytes, found, &place).into_iter().enumerate() {
            let (left, value) = line.split_once(' ').unwrap_or((line, ""));
            if table == Table::Own {
                // A name of the server is refused and the postmaster of one is discarded: two fixed texts and no other end.
                let place = format!("{place}:{}", number + 1);
                let postmaster = left.strip_prefix("postmaster@").filter(|name| host(name) && !internal(name));
                let end = if value == NO_LOCAL.0 && host(left) { Some(NO_LOCAL.1) } else if value == DISCARDED.0 && (postmaster.is_some() || left == NOBODY) { Some(DISCARDED.1) }
                    else if value == MOVING.0 && internal_address(left) && waiting.insert(left[..36].to_owned()) { Some(MOVING.1) } else { None };
                discarded |= left == NOBODY;
                match end {
                    None => found.error(&place, "is not a line of the table of the server's own names".into()),
                    Some(program) => {
                        found.uses("postfix", "daemon-program", if program == MOVING.1 { NO_LOCAL.1 } else { program }, &place);
                        if !services.contains(program) { found.error(&place, format!("delivers through the service {program}, which master.cf does not have")); }
                        if hosted.contains(postmaster.unwrap_or(left)) { found.error(&place, format!("names {left}, which is hosted: its mail would not reach the store")); }
                    }
                }
                continue
            }
            let reply = || {
                let parts: Vec<&str> = value.splitn(3, ' ').collect();
                let [code, status, text] = parts[..] else { return false };
                let (code, status) = (code.as_bytes(), status.as_bytes());
                code.len() == 3 && b"45".contains(&code[0]) && code[1..].iter().all(u8::is_ascii_digit)
                    && status.len() == 5 && b"245".contains(&status[0]) && status[1] == b'.' && status[2].is_ascii_digit() && status[3] == b'.' && status[4].is_ascii_digit()
                    && some(text, |c| c.is_ascii_alphabetic() || c == ' ')
            };
            let good = match table {
                Table::Access => {
                    if Some(value) == CLOSED_ADDRESSES[0].split_once(' ').map(|(_, reply)| reply) { refused.insert(left.to_owned()); }
                    if value.starts_with("450 4.2.1 ") { deferred.insert(left.to_owned()); }
                    key(left) && reply() && !internal(left)
                }
                Table::Domains => domain(left) && value == "hosted" && !internal(left),
                // The postmaster of the server's name, when it is hosted and has no such mailbox: one line at most.
                Table::Aliases if value == NOBODY => {
                    let good = left.strip_prefix("postmaster@").is_some_and(|domain| hosted.contains(domain)) && unowned.is_none();
                    if good { unowned = Some(left.to_owned()); }
                    good
                }
                // A return to a sender: from the one name of a mailbox to the other.
                Table::Aliases if sender_address(left) => internal_address(value) && returned.insert(left.to_owned(), value.to_owned()).is_none(),
                Table::Identities => address(left) && !internal(left) && sender_address(value) && sent_as.insert(left.to_owned(), value.to_owned()).is_none(),
                // An address of a hosted domain, renamed to one mailbox's internal address. No other renaming exists:
                // none to an address outside, none to a second address, none of a whole domain.
                Table::Aliases => {
                    let good = address(left) && left.split_once('@').is_some_and(|(_, domain)| hosted.contains(domain)) && internal_address(value) && !renamed.values().any(|other| other == value);
                    if good { renamed.insert(left.to_owned(), value.to_owned()); }
                    good
                }
                Table::Senders => sender_address(left) && address(value) && !internal(value) && written_as.insert(left.to_owned(), value.to_owned()).is_none(),
                Table::Routes if left.strip_prefix('@') == Some(SENDER_DOMAIN) => {
                    found.uses("postfix", "daemon-program", NO_SENDER.1, &format!("{place}:{}", number + 1));
                    value == NO_SENDER.0 && !std::mem::replace(&mut ended, true)
                }
                // The mailbox of a closed domain: what its member submitted stays in the queue, and goes nowhere else.
                Table::Routes if value == MOVING.0 => {
                    found.uses("postfix", "daemon-program", NO_LOCAL.1, &format!("{place}:{}", number + 1));
                    services.contains(MOVING.1) && sender_address(left) && kept.insert(left[..36].to_owned()) && routed.insert(left.to_owned())
                }
                Table::Routes => sender_address(left) && value == "DUNNO" && routed.insert(left.to_owned()),
                Table::Mailboxes => internal_address(left) && value == "hosted" && delivered.insert(left.to_owned()),
                _ => key(left) && key(value) && !internal(left) && !internal(value),
            };
            if !good { found.error(&format!("{place}:{}", number + 1), "is not a key and a value of this table".into()); }
        }
    }
    if renamed.values().cloned().collect::<BTreeSet<String>>() != delivered { found.error("postfix", "does not deliver exactly the mailboxes that its addresses are renamed to".into()); }
    // A sender is the mailbox while the transport holds the message and the address outside: the same renaming with the
    // other domain, back again as the message leaves, a return to the mailbox itself, and no way out for the sender of a
    // mailbox that is gone. The table that is asked for recipients and headers too holds no name a recipient can have.
    let sender = |internal: &String| internal.replace(INTERNAL_DOMAIN, SENDER_DOMAIN);
    if sent_as != renamed.iter().map(|(address, internal)| (address.clone(), sender(internal))).collect::<BTreeMap<String, String>>() { found.error("postfix", "does not hold each sender as the mailbox that its address is renamed to".into()); }
    if returned != delivered.iter().map(|internal| (sender(internal), internal.clone())).collect::<BTreeMap<String, String>>() { found.error("postfix", "does not return a message to the mailbox that sent it".into()); }
    if written_as != renamed.iter().map(|(address, internal)| (sender(internal), address.clone())).collect::<BTreeMap<String, String>>() { found.error("postfix", "does not write each mailbox's identifier as the address that is renamed to it".into()); }
    if !ended || routed != delivered.iter().map(sender).collect::<BTreeSet<String>>() { found.error("postfix", "does not keep the mail of exactly the mailboxes that are gone from other servers".into()); }
    // A closed domain is closed in every way or in none: its mailboxes are the ones whose mail waits, all of them, what
    // their members submitted waits too, and the domain is deferred at RCPT.
    let of = |address: &str| address.split_once('@').map(|(_, domain)| domain.to_owned()).unwrap_or_default();
    let closed: BTreeSet<String> = renamed.iter().filter(|(_, to)| waiting.contains(&to[..36])).map(|(address, _)| of(address)).collect();
    let within: BTreeSet<String> = renamed.iter().filter(|(address, _)| closed.contains(&of(address))).map(|(_, to)| to[..36].to_owned()).collect();
    if waiting != within || kept != waiting || !closed.is_subset(&deferred) { found.error("postfix", "does not keep in the queue exactly the mail of the domains that are closed".into()); }
    // Renamed to nobody and not discarded, its mail would be returned to a sender anyone can claim to be; discarded
    // and not refused at RCPT, mail that a sender addressed to it would be lost without a word.
    if unowned.is_some() != discarded || unowned.is_some_and(|address| !refused.contains(&address) || renamed.contains_key(&address)) {
        found.error("postfix", "does not refuse and discard exactly the one postmaster that is no mailbox".into());
    }
    for table in tables.keys() { if !files.contains_key(table.as_str()) { found.error("postfix", format!("names the table {table}, which is not rendered")); } }
    (renamed, waiting)
}

// ---------------------------------------------------------------- Dovecot

/// The extension that brings a word of a generated script; None for core Sieve. Words that are not here are refused.
fn sieve_word(word: &str) -> Option<Option<&'static str>> {
    match word {
        "require" | "if" | "anyof" | "allof" | "not" | "stop" | "address" | "header" | "exists" | ":is" | ":matches" | ":contains" | ":all" | ":domain" | ":localpart" => Some(None),
        "fileinto" => Some(Some("fileinto")),
        ":create" => Some(Some("mailbox")),
        "addflag" | "hasflag" => Some(Some("imap4flags")),
        _ => None,
    }
}

#[derive(PartialEq)]
enum Token<'a> { Text(&'a str), Word(&'a str), Sign(char) }

/// A generated script: its extensions, and every word outside a string against the closed set.
fn sieve(bytes: &[u8], found: &mut Found, place: &str, loaded: &BTreeSet<&str>) {
    let Ok(text) = std::str::from_utf8(bytes) else { return found.error(place, "is not UTF-8 text".into()) };
    let (mut tokens, mut at) = (Vec::new(), 0);
    let stray = |found: &mut Found, at: usize| found.error(place, format!("holds text that is no part of a generated script, at byte {at}"));
    while let Some(c) = text[at..].chars().next() {
        if c.is_whitespace() { at += c.len_utf8(); continue }
        if c == '"' {
            let (mut end, mut closed) = (at + 1, false);
            let mut chars = text[end..].chars();
            while let Some(c) = chars.next() {
                end += c.len_utf8();
                match c {
                    '"' => { closed = true; break }
                    '\\' => match chars.next() { Some(escaped @ ('"' | '\\')) => end += escaped.len_utf8(), _ => return stray(found, at) },
                    c if (c as u32) < 0x20 => return stray(found, at),
                    _ => {}
                }
            }
            if !closed { return stray(found, at) }
            tokens.push(Token::Text(&text[at + 1..end - 1]));
            at = end;
        } else if "[](){},;".contains(c) {
            tokens.push(Token::Sign(c));
            at += 1;
        } else {
            let start = at + usize::from(c == ':');
            if !text[start..].chars().next().is_some_and(lower) { return stray(found, at) }
            let end = start + text[start..].find(|c: char| !(alnum(c) || c == '_')).unwrap_or(text.len() - start);
            tokens.push(Token::Word(&text[at..end]));
            at = end;
        }
    }
    let (mut required, mut index) = (BTreeSet::new(), 0);
    while index < tokens.len() {
        match &tokens[index] {
            Token::Word("require") => {
                index += 1;
                if tokens.get(index) != Some(&Token::Sign('[')) { return found.error(place, "has a require that is not a list".into()) }
                index += 1;
                while index < tokens.len() && tokens[index] != Token::Sign(']') {
                    match &tokens[index] {
                        Token::Text(extension) => { required.insert(*extension); found.uses("dovecot", "sieve-extension", extension, place); }
                        Token::Sign(',') => {}
                        _ => return found.error(place, "has a require that is not a list of names".into()),
                    }
                    index += 1;
                }
            }
            Token::Word(word) => match sieve_word(word) {
                None => found.error(place, format!("uses {word:?}, which no generated script uses")),
                Some(Some(extension)) if !required.contains(extension) => found.error(place, format!("uses {word:?} without requiring {extension}")),
                Some(_) => {}
            },
            _ => {}
        }
        index += 1;
    }
    let beyond: Vec<&&str> = required.iter().filter(|extension| !loaded.contains(**extension)).collect();
    if !beyond.is_empty() { found.error(place, format!("requires {beyond:?}, which sieve_extensions does not load")); }
}

/// What the indentation of a line of a sectioned file must be, and the line without it. None: not as the template writes it.
fn indented(line: &str, depth: usize) -> Option<&str> {
    let text = line.trim();
    let lead = &line[..line.len() - line.trim_start().len()];
    (line == line.trim_end() && !text.is_empty() && lead == "  ".repeat(depth.saturating_sub(usize::from(text == "}")))).then_some(text)
}

fn dovecot_value_kind(setting: &str) -> Option<&'static str> {
    Some(match setting {
        "passdb_driver" => "passdb-driver", "userdb_driver" => "userdb-driver", "mail_driver" => "mail-storage-driver", "auth_mechanisms" => "sasl-mechanism",
        "protocols" => "program", "sieve_extensions" => "sieve-extension", "sieve_plugins" | "mail_plugins" => "plugin",
        _ => return None,
    })
}

/// Returns the internal address the store knows each address's mailbox by, and the mailboxes of closed domains.
fn dovecot(files: &BTreeMap<&str, &[u8]>, found: &mut Found) -> (BTreeMap<String, String>, BTreeSet<String>) {
    let Some(conf) = files.get("dovecot.conf") else { found.error("dovecot", "has no dovecot.conf".into()); return Default::default() };
    type Stack = Vec<(String, Option<String>)>;
    let (mut stack, mut settings, mut referenced, mut placed, mut opened): (Stack, BTreeMap<String, Vec<String>>, BTreeSet<(String, &str)>, BTreeSet<(Stack, String)>, BTreeSet<Stack>) = Default::default();
    for (number, line) in lines(conf, found, "dovecot/dovecot.conf").into_iter().enumerate() {
        let place = format!("dovecot/dovecot.conf:{}", number + 1);
        let Some(text) = indented(line, stack.len()) else { found.error(&place, format!("is not indented as the template writes it: {line:?}")); continue };
        if text == "}" { if stack.pop().is_none() { found.error(&place, "closes a section that is not open".into()); } continue }
        let in_list = stack.last().is_some_and(|(word, _)| word == "list");
        if let Some(inner) = text.strip_suffix(" {") {
            let (word, label) = match inner.split_once(' ') { Some((word, label)) => (word, Some(label)), None => (inner, None) };
            if some(word, |c| lower(c) || c == '_') && label.is_none_or(|label| some(label, |c| c.is_ascii_alphanumeric() || c == '-')) {
                if label.is_none() && listed("dovecot", "setting", word).is_some() && !in_list {
                    // A setting that is a list of names, written as a block: each line below is one name.
                    found.uses("dovecot", "setting", word, &place);
                    stack.push(("list".into(), Some(word.to_owned())));
                    if !opened.insert(stack.clone()) { found.error(&place, format!("section {word} is there a second time")); }
                    continue
                }
                found.uses("dovecot", "config-filter", word, &place);
                match label {
                    None => found.error(&place, format!("section {word} has no name")),
                    Some(label) => {
                        if listed("dovecot", "setting", &format!("{word}_name")).is_some() { found.uses("dovecot", "setting", &format!("{word}_name"), &place); }
                        if ["service", "protocol"].contains(&word) { found.uses("dovecot", "program", label, &place); }
                    }
                }
                stack.push((word.to_owned(), label.map(str::to_owned)));
                if !opened.insert(stack.clone()) { found.error(&place, format!("section {word} {} is there a second time", label.unwrap_or(""))); }
                continue
            }
        }
        let Some((key, value)) = setting(text) else { found.error(&place, format!("is not a setting, a section or its end: {line:?}")); continue };
        if in_list {
            let list = stack.last().and_then(|(_, word)| word.clone()).unwrap_or_default();
            if value != "yes" || placed.contains(&(stack.clone(), key.to_owned())) { found.error(&place, format!("{list} holds something else than a name that is on, once")); }
            placed.insert((stack.clone(), key.to_owned()));
            found.uses("dovecot", dovecot_value_kind(&list).unwrap_or("setting"), key, &place);
            continue
        }
        let mut candidates = Vec::new();
        if let Some((filter, _)) = stack.iter().rev().find(|(word, _)| word != "list") { candidates.push(("setting", format!("{filter}_{key}"))); }
        candidates.push(("setting", key.to_owned()));
        let Some((_, name)) = found.first("dovecot", &candidates, &place) else { continue };
        if !placed.insert((stack.clone(), name.clone())) { found.error(&place, format!("sets {name} a second time in one section")); }
        settings.entry(name.clone()).or_default().push(value.to_owned());
        let mut used: Vec<&str> = Vec::new();
        let mut from = 0;
        while let Some(at) = value[from..].find(['%', '$']).map(|at| at + from) {
            let rest = &value[at..];
            let length = if rest.starts_with("%{") { rest.find('}').map(|end| end + 1) }
                else if rest.starts_with('%') { rest[1..].chars().next().filter(char::is_ascii_alphabetic).map(|_| 2) }
                else { Some(1 + rest[1..].find(|c: char| !(c.is_ascii_alphabetic() || c == '_' || c == '{')).unwrap_or(rest.len() - 1)).filter(|length| *length > 1) };
            match length { Some(length) => { used.push(&rest[..length]); from = at + length } None => from = at + 1 }
        }
        for variable in used { if !["%{user | lower}", "%{user}", "%{user | domain}"].contains(&variable) { found.error(&place, format!("{name} uses the variable {variable}")); } }
        if secret(found, "dovecot", &name, value, &place) {
        } else if name == "service_executable" {
            let own = stack.last().filter(|(word, _)| word == "service").and_then(|(_, label)| label.as_deref());
            if !own.is_some_and(|own| value == format!("{EXECUTABLE}{own}") && listed("dovecot", "program", own).is_some()) {
                found.error(&place, format!("a service started by {value:?}, which is not the image's loader and that service's own program"));
            }
        } else if let Some(kind) = dovecot_value_kind(&name) {
            for word in value.split_whitespace() { found.uses("dovecot", kind, &if name == "auth_mechanisms" { word.to_uppercase() } else { word.to_owned() }, &place); }
        } else if name == "service_chroot" {
            if !value.is_empty() { found.error(&place, "a service in a chroot, which needs a capability the workload does not have".into()); }
        } else if name == "inet_listener_port" {
            if !port(value).is_some_and(|port| port == 0 || port > 1023) { found.error(&place, format!("a listener on port {value}, which is not above 1023")); }
        } else if name == "lmtp_hdr_delivery_address" {
            // Neither the internal address nor a recipient a sender could name is written into a stored message.
            if value != "none" { found.error(&place, format!("{name} writes a delivery address into the message: {value:?}")); }
        } else if name == "passwd_file_path" || name == "sieve_script_path" {
            let read = value.strip_prefix("/revision/current/dovecot/").map(|rest| {
                [("/%{user}.sieve", "mailbox"), ("/%{user | domain}.sieve", "domain"), (".sieve", "script")].into_iter()
                    .find_map(|(suffix, kind)| rest.strip_suffix(suffix).map(|stem| (stem, kind))).unwrap_or((rest, "file"))
            }).filter(|(stem, kind)| some(stem, |c| lower(c) || c == '/') && (name == "passwd_file_path") == (*kind == "file"));
            match read { Some((stem, kind)) => { referenced.insert((stem.to_owned(), kind)); } None => found.error(&place, format!("{name} is outside the revision: {value:?}")) }
        } else if !(all(value, |c| c.is_ascii_alphanumeric() || " ./:@~\\_-".contains(c)) || value == "%{user | lower}") {
            found.error(&place, format!("{name} has a value the reader does not know: {value:?}"));
        }
    }
    if !stack.is_empty() { found.error("dovecot/dovecot.conf", "ends inside a section".into()); }
    if settings.get("lmtp_hdr_delivery_address").map(Vec::as_slice) != Some(&["none".to_owned()]) {
        found.error("dovecot/dovecot.conf", "does not keep the delivery address out of a stored message (lmtp_hdr_delivery_address)".into());
    }
    let loaded: BTreeSet<&str> = settings.get("sieve_extensions").into_iter().flatten().flat_map(|value| value.split_whitespace()).collect();
    let (mut homes, mut delivered): (BTreeMap<&str, &str>, BTreeMap<&str, (&str, &str)>) = Default::default();
    for (file, bytes) in files.iter().filter(|(file, _)| **file != "dovecot.conf") {
        let place = format!("dovecot/{file}");
        // The mailboxes of closed domains, for the agent: the store reads no such file, so no setting names it.
        if *file == "closed" { continue }
        if *file == "passwd" || *file == "users" {
            if !referenced.contains(&((*file).to_owned(), "file")) { found.error(&place, "is a user file no setting names".into()); }
            for (number, line) in lines(bytes, found, &place).into_iter().enumerate() {
                let (place, fields) = (format!("{place}:{}", number + 1), line.split(':').collect::<Vec<&str>>());
                if *file == "passwd" {
                    let scheme = (fields.len() == 2 && address(fields[0]) && !internal(fields[0])).then(|| fields[1].strip_prefix('{').and_then(|rest| rest.split_once('}'))).flatten()
                        .filter(|(scheme, hash)| some(scheme, |c| c.is_ascii_uppercase() || digit(c) || c == '-') && hash.len() > 1 && hash.starts_with('$') && all(hash, |c| c.is_ascii_alphanumeric() || "+/=,$".contains(c)));
                    match scheme { Some((scheme, _)) => found.uses("dovecot", "password-scheme", scheme, &place), None => found.error(&place, "is not an address and one salted hash".into()) }
                } else {
                    let home = || fields[5].strip_prefix("/srv/vmail/").and_then(|rest| rest.split_once('/'))
                        .is_some_and(|(organization, mailbox)| some(organization, |c| alnum(c) || c == '-') && mailbox.len() == 36 && all(mailbox, |c| digit(c) || ('a'..='f').contains(&c) || c == '-'));
                    let shaped = [6, 8].contains(&fields.len()) && fields[1].is_empty() && some(fields[2], digit) && some(fields[3], digit) && fields[4].is_empty() && home();
                    // The line a member's session is found by, or the line a delivery is found by: the mailbox's
                    // identifier, its own directory, and the address the delivery then runs under.
                    let good = shaped && if fields.len() == 6 {
                        address(fields[0]) && !internal(fields[0]) && homes.insert(fields[0], fields[5]).is_none()
                    } else {
                        let named = fields[7].strip_prefix("userdb_user=").filter(|named| address(named));
                        internal_address(fields[0]) && fields[5].rsplit_once('/').is_some_and(|(_, id)| fields[0].strip_suffix(INTERNAL_DOMAIN) == Some(&format!("{id}@")[..]))
                            && fields[6].is_empty() && named.is_some_and(|named| delivered.insert(fields[0], (named, fields[5])).is_none())
                    };
                    if !good { found.error(&place, "is not an address, a user, a group and a directory below the mail volume".into()); }
                }
            }
            if *file == "users" {
                let mut named: Vec<&str> = delivered.values().map(|(address, _)| *address).collect();
                named.sort_unstable();
                if named != homes.keys().copied().collect::<Vec<_>>() || delivered.values().any(|(address, home)| homes.get(address) != Some(home)) {
                    found.error(&place, "does not name every mailbox once by its address and once by its internal address, with one directory".into());
                }
            }
            continue
        }
        let (directory, script) = file.rsplit_once('/').unwrap_or(("", file));
        let named = |kind: &'static str| referenced.contains(&(directory.to_owned(), kind));
        let Some(stem) = script.strip_suffix(".sieve").filter(|_| referenced.contains(&(file[..file.len().saturating_sub(6)].to_owned(), "script")) || named("mailbox") || named("domain")) else {
            found.error(&place, "is a file no setting names".into());
            continue
        };
        if named("mailbox") && !address(stem) { found.error(&place, "is a script of no mailbox".into()); }
        if named("domain") && !(some(stem, |c| alnum(c) || ".-".contains(c)) && stem.starts_with(alnum) && stem.ends_with(alnum)) { found.error(&place, "is a script of no domain".into()); }
        sieve(bytes, found, &place, &loaded);
    }
    let mut closed = BTreeSet::new();
    if let Some(bytes) = files.get("closed") {
        let written = lines(bytes, found, "dovecot/closed");
        for (number, line) in written.iter().enumerate() {
            let place = format!("dovecot/closed:{}", number + 1);
            match delivered.get(format!("{line}@{INTERNAL_DOMAIN}").as_str()) {
                // Nobody signs in to a mailbox that is being copied.
                Some((address, _)) if closed.insert((*line).to_owned()) => {
                    let signs_in = files.get("passwd").is_some_and(|bytes| String::from_utf8_lossy(bytes).lines().any(|line| line.split(':').next() == Some(*address)));
                    if signs_in { found.error(&place, "names a mailbox that has a sign-in".into()); }
                }
                _ => found.error(&place, "is not the identifier of a mailbox of the store, once".into()),
            }
        }
        if written.is_empty() { found.error("dovecot/closed", "names no mailbox".into()); }
    }
    (delivered.into_iter().map(|(internal, (address, _))| (address.to_owned(), internal.to_owned())).collect(), closed)
}

// ---------------------------------------------------------------- Rspamd

/// A section of the one file: its name, its label, and whether the name was written in quotes.
type Section = (String, Option<String>, bool);

/// The one content rule a revision may hold, as the template writes it (`render::rspamd::TEST_RULE`; a unit test
/// holds the two equal). Its name is Mail's own, so the inventory of the program can not list it.
pub(super) const TEST_RULE: [&str; 6] = ["regexp {", "  \"FP_TEST_PATTERN\" {",
    "    re = \"/XJS[*]C4JDBQADN1[.]NSBN3[*]2IDNEN[*]GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL[*]C[.]34X/{mime}\";",
    "    score = 10;", "  }", "}"];

/// The rule that keeps a member to the mailbox's own address in the From field, as the template writes it
/// (`render::rspamd::from_rule`; a unit test holds the two equal).
pub(super) fn from_rule(id: &str, address: &str) -> Vec<String> {
    let exact = address.replace('.', "[.]").replace('+', "[+]");
    vec![format!("  \"fp-from-{id}\" {{"), format!("    user = \"/^{exact}$/i\";"), "    header {".into(),
        format!(r#"      "From" = "/^(?!\\s*(?:(?:\"(?:[^\"\\\\]|\\\\.)*\"|[^<>@]*)\\s*<{exact}>|{exact})\\s*$)/is";"#), "    }".into(), "    apply {".into(), "      actions {".into(),
        "        reject = 0;".into(), "      }".into(), "      messages {".into(), "        smtp_message = \"The From address is not the address of the signed-in mailbox\";".into(), "      }".into(), "    }".into(), "  }".into()]
}
/// The whole section: one rule for each mailbox the transport knows, in the order of their addresses, and nothing else.
fn from_rules(renamed: &BTreeMap<String, String>) -> Vec<String> {
    if renamed.is_empty() { return Vec::new() }
    let rules = renamed.iter().flat_map(|(address, internal)| from_rule(internal.split('@').next().unwrap_or_default(), address));
    std::iter::once("settings {".to_owned()).chain(rules).chain(std::iter::once("}".to_owned())).collect()
}

fn quoted(text: &str) -> Option<&str> { text.strip_prefix('"')?.strip_suffix('"').filter(|inner| !inner.contains(['"', '\\']) && all(inner, |c| (c as u32) >= 0x20)) }
fn rspamd_value(text: &str) -> bool {
    text == "true" || text == "false" || some(text, digit) || quoted(text).is_some()
        || text.strip_prefix('[').and_then(|rest| rest.strip_suffix(']')).is_some_and(|inner| inner.split(", ").all(|one| quoted(one).is_some()))
}

/// `renamed`: the mailboxes the transport knows, each address with its internal one.
fn rspamd(files: &BTreeMap<&str, &[u8]>, renamed: &BTreeMap<String, String>, found: &mut Found) {
    if files.keys().copied().collect::<Vec<&str>>() != ["rspamd.conf"] { return found.error("rspamd", format!("holds more than its one file: {:?}", files.keys())) }
    let (mut stack, mut placed, mut opened, mut leaves): (Vec<Section>, BTreeSet<(Vec<Section>, String)>, BTreeSet<Vec<Section>>, Vec<(Vec<Section>, String, String, String)>) = Default::default();
    let read = lines(files["rspamd.conf"], found, "rspamd/rspamd.conf");
    // The rule is taken as a whole, once. A second one, another one or a changed one is read like any other section,
    // and nothing on the list allows it.
    let rule = read.windows(TEST_RULE.len()).position(|part| part == TEST_RULE);
    if let Some(at) = rule { found.uses("rspamd", "module", "regexp", &format!("rspamd/rspamd.conf:{}", at + 1)); opened.insert(vec![("regexp".to_owned(), None, false)]); }
    // The rules on the From field are taken the same way: exactly those of the mailboxes, all of them. A mailbox
    // without its rule could write in another's name and be signed, so a revision that lacks one is refused.
    let own = from_rules(renamed);
    let ruled = if own.is_empty() { None } else { read.windows(own.len()).position(|part| part.iter().zip(&own).all(|(line, rule)| line == rule)) };
    if let Some(at) = ruled { found.uses("rspamd", "module", "settings", &format!("rspamd/rspamd.conf:{}", at + 1)); opened.insert(vec![("settings".to_owned(), None, false)]); }
    else if !own.is_empty() { found.error("rspamd/rspamd.conf", "does not hold the rule on the From field for exactly the mailboxes the transport knows".into()); }
    for (number, line) in read.into_iter().enumerate() {
        if ruled.is_some_and(|at| (at..at + own.len()).contains(&number)) {
            if !stack.is_empty() { found.error(&format!("rspamd/rspamd.conf:{}", number + 1), "the rules on the From field inside another section".into()); }
            continue
        }
        if rule.is_some_and(|at| (at..at + TEST_RULE.len()).contains(&number)) {
            if !stack.is_empty() { found.error(&format!("rspamd/rspamd.conf:{}", number + 1), "the test pattern's rule inside another section".into()); }
            continue
        }
        let place = format!("rspamd/rspamd.conf:{}", number + 1);
        let Some(text) = indented(line, stack.len()) else { found.error(&place, format!("is not indented as the template writes it: {line:?}")); continue };
        if text == "}" { if stack.pop().is_none() { found.error(&place, "closes a section that is not open".into()); } continue }
        if let Some(inner) = text.strip_suffix(" {") {
            let (head, label) = match inner.split_once(' ') { Some((head, label)) => (head, Some(label)), None => (inner, None) };
            let plain = some(head, |c| lower(c) || c == '_');
            let in_quotes = quoted(head).filter(|inner| some(inner, |c| c.is_ascii_alphanumeric() || "_.-".contains(c)));
            let label = label.map(|label| quoted(label).filter(|inner| some(inner, |c| lower(c) || c == '_')));
            if (plain || in_quotes.is_some()) && label != Some(None) {
                stack.push((in_quotes.unwrap_or(head).to_owned(), label.flatten().map(str::to_owned), in_quotes.is_some()));
                if !opened.insert(stack.clone()) { found.error(&place, "a section that is there a second time".into()); }
                continue
            }
        }
        let read = text.strip_suffix(';').and_then(|inner| inner.split_once(" = ")).filter(|(key, value)| some(key, |c| lower(c) || c == '_') && rspamd_value(value));
        let Some((key, value)) = read else { found.error(&place, format!("is not a setting, a section or its end: {line:?}")); continue };
        if !placed.insert((stack.clone(), key.to_owned())) { found.error(&place, format!("sets {key} a second time in one section")); }
        leaves.push((stack.clone(), key.to_owned(), value.to_owned(), place));
    }
    if !stack.is_empty() { found.error("rspamd/rspamd.conf", "ends inside a section".into()); }
    for (sections, key, value, place) in &leaves {
        for variable in variables(value, '$', |c| c.is_ascii_alphabetic() || "_{".contains(c), |c| c.is_ascii_alphanumeric() || "_}/.".contains(c)) {
            if variable != "$PLUGINSDIR" { found.error(place, format!("{key} uses the variable {variable}")); }
        }
        let top = sections.first().map_or(key.as_str(), |(name, _, _)| name.as_str());
        let mut path: Vec<&str> = sections.iter().flat_map(|(name, label, _)| std::iter::once(name.as_str()).chain(label.as_deref())).collect();
        path.push(key);
        if top == "worker" {
            let Some(kind) = sections[0].1.as_deref() else { found.error(place, "a worker without a type".into()); continue };
            found.uses("rspamd", "worker-type", kind, place);
            let rest: Vec<&str> = sections[1..].iter().flat_map(|(name, label, _)| std::iter::once(name.as_str()).chain(label.as_deref())).chain([key.as_str()]).collect();
            found.first("rspamd", &[("option", format!("workers.{kind}.{}", rest.join("."))), ("packaged-config-key", format!("worker.{kind}.{}", rest.join(".")))], place);
            if key == "bind_socket" && !quoted(value).and_then(|inner| inner.rsplit_once(':')).filter(|(at, _)| ["*", "127.0.0.1"].contains(at)).and_then(|(_, number)| port(number)).is_some_and(|port| port > 1023) {
                found.error(place, format!("a listener that is not on a port above 1023: {value}"));
            }
            continue
        }
        if top == "group" {
            // One weight of the score table: group "NAME" { symbols { "SYMBOL" { weight = N; } } }, and nothing else.
            let symbol = |name: &str| name.starts_with(|c: char| c.is_ascii_uppercase()) && all(name, |c| c.is_ascii_uppercase() || digit(c) || c == '_');
            let shaped = sections.len() == 3 && sections[0].1.is_some() && sections[1] == ("symbols".to_owned(), None, false) && sections[2].1.is_none() && sections[2].2
                && symbol(&sections[2].0) && key == "weight" && some(value, digit) && value.len() <= 2;
            if !shaped { found.error(place, "a group that holds something else than the weight of a symbol, a whole number below 100".into()); continue }
            let (group, symbol) = (sections[0].1.as_deref().unwrap_or_default(), sections[2].0.as_str());
            found.uses("rspamd", "symbol-group", group, place);
            found.uses("rspamd", "symbol", symbol, place);
            found.uses("rspamd", "packaged-config-key", &format!("group.{group}.symbols.{symbol}.weight"), place);
            continue
        }
        if sections.iter().any(|(_, label, _)| label.is_some()) { found.error(place, "a named section outside a worker".into()); continue }
        if listed("rspamd", "module", top).is_some() && !["options", "actions", "modules", "lua", "logging"].contains(&top) {
            found.uses("rspamd", "module", top, place);
            let in_quotes: Vec<usize> = sections.iter().enumerate().filter(|(_, section)| section.2).map(|(index, _)| index).collect();
            if !in_quotes.is_empty() {
                // A table keyed by a domain: the key is a value, and each entry holds options of the module itself.
                if in_quotes != [2] || sections.len() != 3 || !domain(&sections[2].0) { found.error(place, "a quoted section that is not one domain in a table of the module".into()); continue }
                found.uses("rspamd", "module-option", &path[..2].join("."), place);
                found.uses("rspamd", "module-option", &format!("{top}.{key}"), place);
                secret(found, "rspamd", &format!("{top}.{key}"), value, place);
            } else {
                found.uses("rspamd", "module-option", &path.join("."), place);
                secret(found, "rspamd", &path.join("."), value, place);
            }
            continue
        }
        if sections.iter().any(|section| section.2) { found.error(place, "a quoted section outside a module".into()); continue }
        secret(found, "rspamd", &path.join("."), value, place);
        let resolved = found.first("rspamd", &[("option", path.join(".")), ("packaged-config-key", path.join("."))], place);
        if resolved == Some(("option".to_owned(), "options.filters".to_owned())) {
            for module in value.trim_matches('"').split(',') { found.uses("rspamd", "module", module, place); }
            // The module without the rule would run whatever else gives it rules.
            if value.trim_matches('"').split(',').any(|module| module == "regexp") != rule.is_some() { found.error(place, "the module regexp and the test pattern's rule are there only together".into()); }
        }
        if path == ["options", "gtube_patterns"] && value != "\"disable\"" { found.error(place, format!("{key} is not what the template writes: {value}")); }
    }
}

/// Why this revision may not be staged: every line, file and value that could not be read exactly, and everything it
/// sets or names outside the allow-list. Empty for a revision that may be staged.
pub fn outside(revision: &Revision) -> Vec<String> {
    let mut found = Found::default();
    let mut programs: BTreeMap<&str, BTreeMap<&str, &[u8]>> = ["postfix", "dovecot", "rspamd"].into_iter().map(|program| (program, BTreeMap::new())).collect();
    for (path, bytes) in revision.files() {
        match path.split_once('/').and_then(|(program, rest)| programs.get_mut(program).map(|files| (files, rest))) {
            Some((files, rest)) => { files.insert(rest, bytes.as_slice()); }
            None => found.error(path, "is not a file of one of the three programs".into()),
        }
    }
    if programs.values().any(BTreeMap::is_empty) { found.error("revision", "is not a revision of the three programs".into()); return found.errors }
    let (renamed, waiting) = postfix(&programs["postfix"], &mut found);
    let (delivered, closed) = dovecot(&programs["dovecot"], &mut found);
    // The transport and the store agree on every mailbox: what an address is renamed to is what the store finds it by.
    if found.errors.is_empty() && renamed != delivered { found.error("postfix/virtual_aliases", "does not rename each address to the internal address the store knows its mailbox by".into()); }
    if found.errors.is_empty() && waiting != closed { found.error("dovecot/closed", "does not name the mailboxes whose mail the transport keeps in the queue".into()); }
    rspamd(&programs["rspamd"], &renamed, &mut found);
    found.errors
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn tree(below: &Path, prefix: &str, into: &mut Revision) {
        for entry in std::fs::read_dir(below).expect("a directory").map(|entry| entry.expect("an entry")) {
            let name = format!("{prefix}{}", entry.file_name().to_str().expect("a name"));
            if name == "revision.sha256" { continue } // the tree's own hash, written beside the revision's files
            if entry.path().is_dir() { tree(&entry.path(), &format!("{name}/"), into) } else { *into = into.clone().with(&name, &std::fs::read(entry.path()).expect("a file")); }
        }
    }
    fn fixture(name: &str) -> Revision {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/engine/render-fixtures").join(name).join("expected");
        let mut revision = Revision::empty();
        tree(&root, "", &mut revision);
        revision
    }

    /// What the live case of a checker's refusal plants is not refused here, so it reaches the program's checker.
    #[test]
    fn the_text_a_checker_refuses_in_the_live_case_passes_the_allow_list() {
        let (path, from, to) = super::super::CHECKER_REFUSES;
        for name in ["address-reused", "empty", "states", "two-organizations"] {
            let good = fixture(name);
            let text = String::from_utf8(good.files()[path].clone()).expect("text");
            assert_eq!(text.matches(from).count(), 1, "{name}");
            assert_eq!(outside(&good.clone().with(path, text.replace(from, to).as_bytes())), Vec::<String>::new(), "{name}");
        }
    }

    /// PRD 0093 E-4. The fixture trees may be staged, and every planted case of tests/engine/allow-list-cases.json is
    /// refused. tools/parity/test_engine_allow_list.py holds the Python reader to the same file, so the two agree on it.
    #[test]
    fn the_fixture_trees_may_be_staged_and_every_planted_case_is_refused() {
        for name in ["address-reused", "empty", "moving", "states", "two-organizations"] { assert_eq!(outside(&fixture(name)), Vec::<String>::new(), "{name}"); }
        let cases: serde_json::Value = serde_json::from_slice(&std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/engine/allow-list-cases.json")).expect("the cases")).expect("JSON");
        let common = cases["fixture"].as_str().expect("a fixture").to_owned();
        let cases = cases["cases"].as_array().expect("cases");
        let (mut kinds, mut passed) = (BTreeSet::new(), Vec::new());
        for case in cases {
            let text = |key: &str| case[key].as_str();
            // A case names its own fixture when the common one has not what it changes.
            let good = fixture(text("fixture").unwrap_or(&common));
            let (what, path) = (text("what").expect("what"), text("path").expect("a path"));
            let before = good.files().get(path).map(|bytes| String::from_utf8(bytes.clone()).expect("text")).unwrap_or_default();
            let after = match (text("find"), text("replace"), text("append")) {
                (Some(find), Some(replace), None) => { if before.matches(find).count() != 1 { passed.push(format!("{what}: {find:?} is not once in {path}")); } before.replacen(find, replace, 1) }
                (None, None, Some(append)) => format!("{before}{append}"),
                _ => panic!("{what}: a case replaces one text or appends one"),
            };
            let errors = outside(&good.clone().with(path, after.as_bytes()));
            if errors.is_empty() { passed.push(format!("{what}: {path} was not refused")); }
            kinds.insert(text("kind").expect("a kind").to_owned());
        }
        assert_eq!(passed, Vec::<String>::new());
        assert!(cases.len() >= 60, "{} cases", cases.len());
        for kind in ["unlisted identifier", "low port", "include", "chroot", "key from the revision"] { assert!(kinds.contains(kind), "no case plants: {kind}"); }
    }
}
