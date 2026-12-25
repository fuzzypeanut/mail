//! Dovecot: dovecot.conf, the two user files and the generated Sieve scripts, read from `/revision/current/dovecot/`.
//!
//! - One IMAP listener, inside TLS. The IMAP listener without TLS is closed, and sign-in without TLS is refused
//!   anyway. The only sign-in method is the one Mail's own client uses; nothing D-6 excludes is offered.
//! - `users` names every hosted mailbox with its directory, which is made of the organization's and the mailbox's
//!   identifiers and never of the address. `passwd` holds a salted hash for each mailbox that may sign in, and no
//!   line at all for one that may not.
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
/// The most places of a name before the @ whose letter is written in both cases, in every combination.
const CASED_PLACES: usize = 4;

/// The spellings of an entry's domain that the store compares. Mail stores a domain in its ASCII form
/// (`blocking::entry`). The pinned store reads the domain of a From address through IDNA into its Unicode form, in
/// lower case and with mapped letters and full stops replaced, and it keeps the domain as it was written when that
/// conversion fails. So both forms are written: the Unicode form for a domain the store could convert, the ASCII form
/// for one it could not. A domain without an international label has one spelling.
fn domain_spellings(domain: &str) -> Result<Vec<String>, RenderError> {
    // Letters, digits, hyphens and dots, so a pattern made of it holds exactly the wildcard the template writes.
    if !domain.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-')) { return Err(RenderError::Invalid("blocked sender")) }
    let mut spellings = vec![domain.to_owned()];
    let (unicode, converted) = idna::domain_to_unicode(domain);
    // The Unicode form is letters of other alphabets and the same ASCII characters. Anything else is not written.
    let plain = unicode.chars().all(|c| if c.is_ascii() { c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '-') } else { !c.is_control() && !c.is_whitespace() });
    if converted.is_ok() && plain && unicode != domain { spellings.push(unicode) }
    Ok(spellings)
}

/// The spellings of the name before the @. Mail compares it in lower case, in every alphabet. The store's comparison
/// ignores case for ASCII letters only, so each other letter that has one capital is written in both cases: every
/// combination for up to `CASED_PLACES` such letters, and beyond that the name in lower case and with all of them
/// as capitals.
fn local_spellings(local: &str) -> Vec<String> {
    let capital = |c: char| {
        if c.is_ascii() { return None }
        let mut upper = c.to_uppercase();
        let (first, more) = (upper.next()?, upper.next());
        let mut back = first.to_lowercase();
        (more.is_none() && first != c && back.next() == Some(c) && back.next().is_none()).then_some(first)
    };
    let letters: Vec<(char, Option<char>)> = local.chars().map(|c| (c, capital(c))).collect();
    let places = letters.iter().filter(|(_, capital)| capital.is_some()).count();
    let spelled = |choose: &dyn Fn(usize) -> bool| {
        let mut place = 0;
        letters.iter().map(|(c, capital)| match capital {
            Some(capital) => { place += 1; if choose(place - 1) { *capital } else { *c } }
            None => *c,
        }).collect::<String>()
    };
    if places > CASED_PLACES { return vec![spelled(&|_| false), spelled(&|_| true)] }
    (0..1usize << places).map(|bits| spelled(&|place| bits >> place & 1 == 1)).collect()
}

/// The test of one list: an address entry matches that sender, a domain entry matches the domain and every name below
/// it, as Mail's own matching does (`blocking`, PRD 0067 B-1; the table of tests/engine/render-fixtures/blocked-matching
/// is run against both).
///
/// Where the store can not read a sender as Mail does, a list that is not empty takes the sender as blocked, which is
/// the more restrictive reading (PRD 0093 files such mail in Junk and loses nothing): a From header in which the store
/// finds no address, such as one whose domain ends in the root dot, and a domain that still holds a mapped full stop,
/// which the store's conversion would have replaced had it succeeded.
fn listed(entries: &[&str]) -> Result<Option<String>, RenderError> {
    if entries.is_empty() { return Ok(None) }
    let (mut addresses, mut domains, mut below) = (Vec::new(), Vec::new(), Vec::new());
    for entry in entries {
        match entry.rsplit_once('@') {
            Some((local, domain)) => {
                for domain in domain_spellings(domain)? {
                    for local in local_spellings(local) { addresses.push(sieve_string(&format!("{local}@{domain}"))?) }
                }
            }
            None => {
                for domain in domain_spellings(entry)? {
                    below.push(sieve_string(&format!("*.{domain}"))?);
                    domains.push(sieve_string(&domain)?);
                }
            }
        }
    }
    let mut tests: Vec<String> = [("address :is :all \"from\"", addresses), ("address :is :domain \"from\"", domains), ("address :matches :domain \"from\"", below)].into_iter()
        .filter(|(_, strings)| !strings.is_empty()).map(|(test, strings)| format!(" {test} [\n  {}\n ]", strings.join(",\n  "))).collect();
    tests.push(" allof (exists \"from\", not address :matches :domain \"from\" \"*\")".to_owned());
    tests.push(format!(" address :contains :domain \"from\" [{}]", MAPPED_STOPS.map(|stop| format!("\"{stop}\"")).join(", ")));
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

    let (mut users, mut passwd) = (String::new(), String::new());
    for slot in &plan.slots {
        let (address, organization) = (field(slot.address)?, field(slot.organization)?);
        users.push_str(&format!("{address}::{STORE_USER}:{STORE_USER}::{}/{organization}/{}\n", paths::MAIL, slot.id.as_hyphenated()));
        if let Some(hash) = slot.credential { passwd.push_str(&format!("{address}:{}\n", field(hash)?)) }
    }
    tree.put(Program::Dovecot, "users", users)?;
    tree.put(Program::Dovecot, "passwd", passwd)?;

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
