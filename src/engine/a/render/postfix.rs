//! Postfix: main.cf, master.cf, the header table and five lookup tables, read from `/revision/current/postfix/`.
//!
//! - Two listeners, both above 1023. `INBOUND` takes mail from other servers for hosted addresses that exist and
//!   relays nothing. `SUBMISSION` takes mail only after STARTTLS and sign-in, and only from an address that the
//!   signed-in mailbox owns. No listener is published and no network may relay.
//! - Every message goes through the filter, and is deferred when the filter does not answer.
//! - The header the filter marks spam with is taken out of every message as it arrives (`header_checks`), so the only
//!   copy the store's script can see is one the filter added. Postfix applies these checks to the headers a client
//!   sent and never to a header the filter adds (seen with the pinned programs, PRD 0093). The pattern is fixed text.
//! - Nothing is addressed to the server itself (PRD 0093 E-18, piece 8c-12). Postfix takes an address literal of one
//!   of its own interfaces for a local address whatever `mydestination` says, so the local class is given a transport
//!   that refuses (`local_transport`), and the recipient is refused at RCPT, signed in or not. The server's own name
//!   and `localhost` are refused the same way through `own_addresses` (`transport_maps`), unless Mail hosts that name.
//!   Postfix takes `postmaster` without a domain before any rule is asked (RFC 5321, 4.5.1) and rewrites it to the
//!   postmaster of its own name: that one address is discarded with a line in the log, so that it never leaves by
//!   SMTP and never comes back as a bounce. Where it should go instead is an owner question.
//! - The tables are plain text read at start (`texthash`), so the revision needs no compiled file. A key is a
//!   domain or an address, which hold no space, and a value is fixed text or the same address.

use super::{Plan, Program, RenderError, Tree, paths, ports, rspamd::SPAM_HEADER};

/// A value written bare into main.cf or a table: host names, domains and addresses in the form Mail stores.
fn bare(value: &str) -> Result<&str, RenderError> {
    let plain = !value.is_empty() && value.len() <= 320 && value.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'+' | b'-' | b'@'));
    plain.then_some(value).ok_or(RenderError::Invalid("postfix value"))
}

/// The refusal of a recipient at the server itself: no mailbox is local to it.
pub(super) const NO_LOCAL: &str = "error:5.1.1 this server has no local mailboxes";
/// Where mail for the postmaster of the server's own name goes until the owner names a mailbox: nowhere, with this in the log.
pub(super) const DISCARDED: &str = "discard:mail for the postmaster of this server has no mailbox yet and is discarded";

/// The services of master.cf besides the two listeners: name, type, private, wake-up time, process limit and program.
/// Nothing runs in a chroot.
const SERVICES: [(&str, &str, &str, &str, &str, &str); 16] = [
    ("cleanup", "unix", "n", "-", "0", "cleanup"),
    ("qmgr", "unix", "n", "300", "1", "qmgr"),
    ("tlsmgr", "unix", "-", "1000?", "1", "tlsmgr"),
    ("rewrite", "unix", "-", "-", "-", "trivial-rewrite"),
    ("bounce", "unix", "-", "-", "0", "bounce"),
    ("defer", "unix", "-", "-", "0", "bounce"),
    ("trace", "unix", "-", "-", "0", "bounce"),
    ("smtp", "unix", "-", "-", "-", "smtp"),
    ("showq", "unix", "n", "-", "-", "showq"),
    ("error", "unix", "-", "-", "-", "error"),
    ("retry", "unix", "-", "-", "-", "error"),
    ("discard", "unix", "-", "-", "-", "discard"),
    ("lmtp", "unix", "-", "-", "-", "lmtp"),
    ("anvil", "unix", "-", "-", "1", "anvil"),
    ("scache", "unix", "-", "-", "1", "scache"),
    ("postlog", "unix-dgram", "n", "-", "1", "postlogd"),
];

pub(super) fn render(plan: &Plan, tree: &mut Tree) -> Result<(), RenderError> {
    let deployment = &plan.settings.deployment;
    let limits = &plan.settings.limits.0;
    let (hostname, store, filter) = (bare(deployment.hostname.as_str())?, bare(deployment.store.as_str())?, bare(deployment.filter.as_str())?);
    let held = "check_recipient_access texthash:$config_directory/held_recipients";
    let exempt = match deployment.mail {
        None => String::new(),
        Some(address) if address.is_unspecified() || address.is_multicast() => return Err(RenderError::Invalid("the address of Mail")),
        Some(std::net::IpAddr::V4(address)) => address.to_string(),
        Some(std::net::IpAddr::V6(address)) => format!("[{address}]"),
    };
    let mut main = String::new();
    for (name, value) in [
        ("compatibility_level", "3.11".to_owned()),
        ("maillog_file", "/dev/stdout".to_owned()),
        ("myhostname", hostname.to_owned()),
        // Nothing is delivered to system accounts and nothing is relayed for another domain.
        ("mydestination", String::new()),
        ("relay_domains", String::new()),
        ("local_recipient_maps", String::new()),
        // The local class is never empty for Postfix: an address literal of one of its own interfaces is in it. This
        // refuses such a recipient at RCPT, before anything is queued.
        ("local_transport", NO_LOCAL.to_owned()),
        ("transport_maps", "texthash:$config_directory/own_addresses".to_owned()),
        // No rule below asks for it, so this gives no host a right to relay.
        ("mynetworks", "127.0.0.1/32".to_owned()),
        ("virtual_mailbox_domains", "texthash:$config_directory/virtual_domains".to_owned()),
        ("virtual_mailbox_maps", "texthash:$config_directory/virtual_mailboxes".to_owned()),
        ("virtual_transport", format!("lmtp:inet:{store}:{}", ports::DELIVERY)),
        // The store is found the way the filter and the sign-in service are: by the host's own name table, where the
        // deployment puts the workloads' names. The delivery client would otherwise ask a resolver for it, and no
        // resolver may be asked for a name of the engine.
        ("lmtp_host_lookup", "native".to_owned()),
        ("smtpd_reject_unlisted_recipient", "yes".to_owned()),
        ("message_size_limit", limits.message_bytes.to_string()),
        ("smtpd_milters", format!("inet:{filter}:{}", ports::FILTER)),
        ("non_smtpd_milters", format!("inet:{filter}:{}", ports::FILTER)),
        ("milter_protocol", "6".to_owned()),
        ("milter_default_action", "tempfail".to_owned()),
        // A sender's own copy of the filter's header never reaches the store.
        ("header_checks", "regexp:$config_directory/header_checks".to_owned()),
        ("anvil_rate_time_unit", "60s".to_owned()),
        ("smtpd_client_connection_rate_limit", limits.connections_per_minute.to_string()),
        ("smtpd_client_message_rate_limit", limits.messages_per_minute.to_string()),
        ("smtpd_client_recipient_rate_limit", limits.recipients_per_minute.to_string()),
        ("smtpd_client_auth_rate_limit", limits.sign_ins_per_minute.to_string()),
        // The limits by client address count every client but Mail's own, which is one address for every member and
        // counts each account itself. The default would be $mynetworks; here it is that one address or nothing.
        ("smtpd_client_event_limit_exceptions", exempt),
        ("smtpd_recipient_limit", limits.recipients_per_message.to_string()),
        ("smtpd_relay_restrictions", "reject_unauth_destination".to_owned()),
        ("smtpd_recipient_restrictions", format!("reject_unauth_destination, {held}, reject_unlisted_recipient")),
        ("smtpd_sender_login_maps", "texthash:$config_directory/sender_logins".to_owned()),
        ("smtpd_tls_security_level", "may".to_owned()),
        ("smtpd_tls_auth_only", "yes".to_owned()),
        ("smtpd_tls_mandatory_protocols", ">=TLSv1.2".to_owned()),
        ("smtpd_tls_chain_files", format!("{}, {}", paths::TLS_KEY, paths::TLS_CERTIFICATE)),
        ("smtp_tls_security_level", "encrypt".to_owned()),
        ("smtpd_sasl_auth_enable", "no".to_owned()),
        ("smtpd_sasl_type", "dovecot".to_owned()),
        ("smtpd_sasl_path", format!("inet:{store}:{}", ports::SIGN_IN)),
        ("disable_vrfy_command", "yes".to_owned()),
        ("smtpd_helo_required", "yes".to_owned()),
        ("smtpd_forbid_bare_newline", "normalize".to_owned()),
        ("smtpd_forbid_unauth_pipelining", "yes".to_owned()),
    ] {
        main.push_str(name);
        main.push_str(if value.is_empty() { " =" } else { " = " });
        main.push_str(&value);
        main.push('\n');
    }
    tree.put(Program::Postfix, "main.cf", main)?;

    let mut master = format!("{} inet n - n - - smtpd\n{} inet n - n - - smtpd\n", ports::INBOUND, ports::SUBMISSION);
    for option in ["smtpd_sasl_auth_enable = yes", "smtpd_tls_security_level = encrypt", "smtpd_relay_restrictions = permit_sasl_authenticated, reject",
        &format!("smtpd_recipient_restrictions = reject_sender_login_mismatch, {held}, permit_sasl_authenticated, reject")] {
        master.push_str(&format!("  -o {{ {option} }}\n"));
    }
    for (name, kind, private, wake, limit, program) in SERVICES { master.push_str(&format!("{name} {kind} {private} - n {wake} {limit} {program}\n")) }
    tree.put(Program::Postfix, "master.cf", master)?;
    tree.put(Program::Postfix, "header_checks", format!("/^{SPAM_HEADER}[[:space:]]*:/ IGNORE\n"))?;

    let (mut domains, mut mailboxes, mut logins, mut deferred) = (String::new(), String::new(), String::new(), String::new());
    for domain in &plan.domains { domains.push_str(&format!("{} hosted\n", bare(domain)?)) }
    for domain in &plan.held { deferred.push_str(&format!("{} 450 4.2.1 Mail for this domain is deferred\n", bare(domain)?)) }
    for slot in &plan.slots {
        let address = bare(slot.address)?;
        mailboxes.push_str(&format!("{address} hosted\n"));
        if slot.held { deferred.push_str(&format!("{address} 450 4.2.1 Mail for this mailbox is deferred\n")) }
        // A mailbox sends from its own address only, and only while it may sign in.
        if slot.credential.is_some() { logins.push_str(&format!("{address} {address}\n")) }
    }
    // The server's own names. A name or an address that Mail hosts is left to the rules for hosted mail: a line here
    // would take its mail away from the store.
    let mut own = std::collections::BTreeMap::new();
    for name in [hostname, "localhost"] { if !plan.domains.contains(&name) { own.insert(name.to_owned(), NO_LOCAL); } }
    let postmaster = format!("postmaster@{hostname}");
    if !plan.slots.iter().any(|slot| slot.address == postmaster) { own.insert(postmaster, DISCARDED); }
    let own: String = own.iter().map(|(key, to)| format!("{key} {to}\n")).collect();
    tree.put(Program::Postfix, "own_addresses", own)?;
    tree.put(Program::Postfix, "virtual_domains", domains)?;
    tree.put(Program::Postfix, "virtual_mailboxes", mailboxes)?;
    tree.put(Program::Postfix, "sender_logins", logins)?;
    tree.put(Program::Postfix, "held_recipients", deferred)
}
