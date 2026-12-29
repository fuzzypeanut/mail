//! Postfix: main.cf, master.cf, the header table and seven lookup tables, read from `/revision/current/postfix/`.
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
//!   SMTP and never comes back as a bounce. Where it should go instead is an owner question. When the server's name
//!   is a domain Mail hosts and `postmaster` is no mailbox of it, that address is in an alias domain, for which
//!   Postfix does not ask `transport_maps`, and the message would be returned to whoever its sender claims to be. So
//!   it is renamed to one fixed address at `INTERNAL_DOMAIN` that is no mailbox, and that address is discarded. The
//!   postmaster written with the domain stays an address that names no mailbox and is refused at RCPT.
//! - A message is bound to the mailbox it was taken for, not to the address (PRD 0093, piece 8c-21). Every hosted
//!   domain is an alias domain: `virtual_aliases` rewrites each address, as the message is taken, to the mailbox's
//!   identifier at `INTERNAL_DOMAIN`, and only that form is delivered to the store. So the queue names mailboxes. A
//!   message that waits while its mailbox is removed is refused by the store, which no longer knows the identifier,
//!   and goes back to its sender, whoever holds the address by then. A recipient of a hosted domain that was not
//!   rewritten has no delivery at all: Postfix returns it ("User unknown in virtual alias table"). Seen with the
//!   pinned programs; tests/engine-render.sh repeats it.
//! - So is a member's own message, to the mailbox that signed in (piece 8c-31). `sender_canonical_maps` renames the
//!   envelope sender as the message is taken, to the mailbox's identifier at `SENDER_DOMAIN`, so what the transport has
//!   to say of the message later (a return) is for that mailbox or nobody, whoever holds the address by then: a return
//!   is renamed once more, to the address the mailbox is delivered under, and has no delivery when the mailbox is gone.
//!   On its way out, to another server and to the store, that sender is written as the address again
//!   (`internal_senders`). Postfix asks this table (`smtp_generic_maps`, `lmtp_generic_maps`) for the envelope recipient
//!   and for the addresses in the headers too. A recipient has the other domain, so it is never in the table and the
//!   store is asked for the identifier. An address header that names either domain is refused as a message is taken
//!   (`header_closed`), so nobody can have a member's address written into a header after the filter has judged it.
//!   A message whose mailbox is gone has no address any more: it is not sent to another server under an address that
//!   may be somebody else's by then (`sender_routes`). The sender another server claims for its own message is renamed
//!   too when it is a hosted address, so its return is for whoever held the address when it was taken.
//! - The internal form is closed to everyone outside: `closed_addresses` refuses it as a sender and as a recipient,
//!   first of all rules, on both listeners, and no sign-in is made of it.
//! - A closed domain (`DomainState::Closed`, a domain that is moved) has no writer here. Besides the deferral at RCPT,
//!   each of its mailboxes has a line in `own_addresses` that keeps in the queue what was taken before
//!   (`transport_maps` is asked before the delivery to the store), and its line in `sender_routes` keeps in the queue
//!   what its member submitted before (asked for a recipient outside).
//! - The tables are plain text read at start (`texthash`), so the revision needs no compiled file. A key is a
//!   domain or an address, which hold no space, and a value is fixed text or the same address.

use super::{INTERNAL_DOMAIN, SENDER_DOMAIN, Plan, Program, RenderError, Tree, paths, ports, rspamd::SPAM_HEADER};

/// The refusal of the internal form of an address, as a sender and as a recipient.
pub(super) const CLOSED: &str = "550 5.1.1 No such address";
/// The headers whose addresses the transport writes anew as a message leaves. The pinned program was given a header of
/// each of the 10,851 words of its own files that can be a header's name, each with a sender's internal address: it
/// rewrote these and no other (2026-12-28). `Bcc` and `Return-Path` it takes out.
const ADDRESSED: &str = "Apparently-To|Cc|Disposition-Notification-To|Errors-To|From|Mail-Followup-To|Reply-To|Resent-(Cc|From|Reply-To|Sender|To)|Return-Receipt-To|Sender|To";
/// The lines of the header table that refuse a message with an internal address in such a header, in every way of writing one
/// that Postfix reads as that address: with quotes, backslashes, white space and comments between its signs, and with a
/// `%` or a `!` in place of the @ (each seen rewritten by the pinned program without these lines). The domain of a sender
/// holds the other one, so one name is for both. The patterns begin at the start of the header and hold no choice of
/// where to begin, so a long header costs milliseconds and not seconds. A subject, a reference or the name of an
/// attachment is nobody's address and is not judged: an outsider could otherwise make a member's reply be refused.
pub(super) fn header_closed() -> [String; 2] {
    const BETWEEN: &str = r#"([\\"[:space:]]|\(.*\))*"#;
    let name = INTERNAL_DOMAIN.chars().map(|sign| if sign == '.' { "[.]".to_owned() } else { sign.to_string() }).collect::<Vec<_>>().join(BETWEEN);
    [format!("/^({ADDRESSED})[[:space:]]*:[^@%]*[@%].*{name}/ REJECT 5.7.1 No such address"), format!("/^({ADDRESSED})[[:space:]]*:.*{name}.*!/ REJECT 5.7.1 No such address")]
}

/// What the transport itself writes about a message (a return, a notice of a delay, a report) names the recipient and the
/// sender by the internal address, and an outsider can ask for one. These notices, and nothing else, go through a cleanup
/// service of their own, whose table writes "mailbox" in place of each identifier. It has no header table and no filter,
/// as before. Its name is the template's: it is no service that Postfix ships.
const RETURNS: &str = "returns";
const RETURNS_BODY: &str = "return_checks";
/// The same for what the store answers about a recipient, which a notice repeats: the store names the mailbox twice.
const REPLIES: &str = "store_replies";
/// An identifier, and the internal domain of a recipient or a sender.
const ID: &str = "[0-9a-f-]{36}";
const AT_INTERNAL: &str = "@(sender[.])?mailbox[.]invalid";
/// A line that names one mailbox or two. The program takes white space off the front of what it puts in place of a line,
/// and a folded field would end there: so such a line that goes on from the one before is left out, and so is one with
/// more names, which only the returned message itself can hold.
fn return_checks() -> String {
    format!("if /{ID}{AT_INTERNAL}/\n/^[[:space:]]/ IGNORE\n/{ID}{AT_INTERNAL}.*{ID}{AT_INTERNAL}.*{ID}{AT_INTERNAL}/ IGNORE\n\
        /^(.*){ID}({AT_INTERNAL}.*){ID}({AT_INTERNAL}.*)$/ REPLACE ${{1}}mailbox${{2}}mailbox${{4}}\n/^(.*){ID}({AT_INTERNAL}.*)$/ REPLACE ${{1}}mailbox${{2}}\nendif\n")
}
fn store_replies() -> String {
    format!("/^(.*){ID}({AT_INTERNAL}.*){ID}({AT_INTERNAL}.*)$/ ${{1}}mailbox${{2}}mailbox${{4}}\n/^(.*){ID}({AT_INTERNAL}.*)$/ ${{1}}mailbox${{2}}\n")
}

/// A value written bare into main.cf or a table: host names, domains and addresses in the form Mail stores.
pub(super) fn bare(value: &str) -> Result<&str, RenderError> {
    let plain = !value.is_empty() && value.len() <= 320 && value.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'+' | b'-' | b'@'));
    plain.then_some(value).ok_or(RenderError::Invalid("postfix value"))
}

/// The refusal of a recipient at the server itself: no mailbox is local to it.
pub(super) const NO_LOCAL: &str = "error:5.1.1 this server has no local mailboxes";
/// Where mail for the postmaster of the server's own name goes until the owner names a mailbox: nowhere, with this in the log.
pub(super) const DISCARDED: &str = "discard:mail for the postmaster of this server has no mailbox yet and is discarded";

/// Where what waits for or from a closed domain goes: nowhere. It stays in the queue, deferred, with this in the log.
pub(super) const MOVING: &str = "retry:4.2.1 mail of this domain waits while the domain is moved";

/// What becomes of mail to another server when the mailbox that sent it is gone.
pub(super) const NO_SENDER: &str = "error:5.1.8 the mailbox that sent this message no longer exists";
/// What the postmaster of the server's own name is renamed to when that name is a hosted domain and has no such mailbox.
/// It has no form of an identifier, so no mailbox can have it, and `closed_addresses` refuses it like every other.
pub(super) const NOBODY: &str = "discarded";
/// The deliveries to the store at once: under the 10 for one user at which the store defers (its default, which the
/// revision does not change).
pub(super) const DELIVERIES: u32 = 8;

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
    // First of all rules, signed in or not: nobody sends from or to the internal form of an address.
    let closed = "check_sender_access texthash:$config_directory/closed_addresses, check_recipient_access texthash:$config_directory/closed_addresses";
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
        // A hosted domain only renames: each of its addresses becomes the internal address of its mailbox when a
        // message is taken, and an address that names no mailbox is refused, at RCPT and at delivery alike.
        // The domain of a sender is one too: a return to a mailbox that is gone names no address of it, and ends here.
        ("virtual_alias_domains", format!("{SENDER_DOMAIN}, texthash:$config_directory/virtual_domains")),
        ("virtual_alias_maps", "texthash:$config_directory/virtual_aliases".to_owned()),
        // The sender on the envelope, and only there, gets the mailbox's other name: a member's message belongs to the mailbox that sent it.
        ("sender_canonical_classes", "envelope_sender".to_owned()),
        ("sender_canonical_maps", "texthash:$config_directory/sender_identities".to_owned()),
        // As a message leaves, for another server or for the store, the sender's identifier is the address again. These
        // tables are asked for the recipient and the headers too, and hold no name a recipient or a header can have.
        ("smtp_generic_maps", "texthash:$config_directory/internal_senders".to_owned()),
        ("lmtp_generic_maps", "texthash:$config_directory/internal_senders".to_owned()),
        // A sender's mailbox that is gone has no address to send under: asked at every attempt.
        ("sender_dependent_default_transport_maps", "texthash:$config_directory/sender_routes".to_owned()),
        // What is delivered: the mailboxes by their identifiers, in the one domain that is nobody's.
        ("virtual_mailbox_domains", INTERNAL_DOMAIN.to_owned()),
        ("virtual_mailbox_maps", "texthash:$config_directory/virtual_mailboxes".to_owned()),
        ("virtual_transport", format!("lmtp:inet:{store}:{}", ports::DELIVERY)),
        // The store is found the way the filter and the sign-in service are: by the host's own name table, where the
        // deployment puts the workloads' names. The delivery client would otherwise ask a resolver for it, and no
        // resolver may be asked for a name of the engine.
        ("lmtp_host_lookup", "native".to_owned()),
        // The store answers 451 to more than 10 deliveries at once for one user, and the program's own limit is 20 at
        // once to one destination: a burst for one mailbox was deferred, and each deferred message waits minutes in
        // the queue. Under the store's limit nothing is deferred for that reason.
        ("lmtp_destination_concurrency_limit", DELIVERIES.to_string()),
        ("lmtp_reply_filter", format!("regexp:$config_directory/{REPLIES}")),
        ("smtpd_reject_unlisted_recipient", "yes".to_owned()),
        ("message_size_limit", limits.message_bytes.to_string()),
        ("smtpd_milters", format!("inet:{filter}:{}", ports::FILTER)),
        ("non_smtpd_milters", format!("inet:{filter}:{}", ports::FILTER)),
        ("milter_protocol", "6".to_owned()),
        ("milter_default_action", "tempfail".to_owned()),
        // A filter that takes the connection and does not answer is given up on in seconds, with the temporary
        // reply above: the program's own waits (30 s for the connection and for each command, 300 s for the
        // content) are longer than the minute Mail waits for the transport, so a session would end there with no
        // reply at all. The filter itself answers the content within its own limit (`LOOKUP_SECONDS`).
        ("milter_connect_timeout", "5s".to_owned()),
        ("milter_command_timeout", "10s".to_owned()),
        ("milter_content_timeout", "15s".to_owned()),
        // A sender's own copy of the filter's header never reaches the store.
        ("header_checks", "regexp:$config_directory/header_checks".to_owned()),
        // Not in a message inside the message: no table rewrites that, and a return that a member passes on as an
        // attachment names the member's mailbox by its identifier.
        ("nested_header_checks", String::new()),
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
        ("smtpd_recipient_restrictions", format!("{closed}, reject_unauth_destination, {held}, reject_unlisted_recipient")),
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
        &format!("smtpd_recipient_restrictions = {closed}, reject_sender_login_mismatch, {held}, permit_sasl_authenticated, reject")] {
        master.push_str(&format!("  -o {{ {option} }}\n"));
    }
    for (name, kind, private, wake, limit, program) in SERVICES {
        master.push_str(&format!("{name} {kind} {private} - n {wake} {limit} {program}\n"));
        if program == "bounce" { master.push_str(&format!("  -o {{ internal_mail_filter_classes = bounce }}\n  -o {{ cleanup_service_name = {RETURNS} }}\n")); }
    }
    master.push_str(&format!("{RETURNS} unix n - n - 0 cleanup\n  -o {{ header_checks = }}\n  -o {{ non_smtpd_milters = }}\n  -o {{ body_checks = regexp:$config_directory/{RETURNS_BODY} }}\n"));
    tree.put(Program::Postfix, "master.cf", master)?;
    tree.put(Program::Postfix, RETURNS_BODY, return_checks())?;
    tree.put(Program::Postfix, REPLIES, store_replies())?;
    tree.put(Program::Postfix, "header_checks", format!("/^{SPAM_HEADER}[[:space:]]*:/ IGNORE\n{}\n", header_closed().join("\n")))?;

    let (mut domains, mut aliases, mut mailboxes, mut logins, mut deferred) = (String::new(), String::new(), Vec::new(), String::new(), String::new());
    let (mut identities, mut returns, mut senders, mut routes) = (String::new(), Vec::new(), Vec::new(), Vec::new());
    for domain in &plan.domains { domains.push_str(&format!("{} hosted\n", bare(domain)?)) }
    for domain in &plan.held { deferred.push_str(&format!("{} 450 4.2.1 Mail for this domain is deferred\n", bare(domain)?)) }
    for slot in &plan.slots {
        let address = bare(slot.address)?;
        let internal = slot.internal();
        aliases.push_str(&format!("{address} {}\n", bare(&internal)?));
        mailboxes.push(format!("{internal} hosted\n"));
        let sender = slot.sender();
        identities.push_str(&format!("{address} {}\n", bare(&sender)?));
        returns.push(format!("{sender} {internal}\n"));
        senders.push(format!("{sender} {address}\n"));
        routes.push(format!("{sender} {}\n", if slot.closed { MOVING } else { "DUNNO" }));
        if slot.held { deferred.push_str(&format!("{address} 450 4.2.1 Mail for this mailbox is deferred\n")) }
        // A mailbox sends from its own address only, and only while it may sign in.
        if slot.credential.is_some() { logins.push_str(&format!("{address} {address}\n")) }
    }
    // The server's own names. A name or an address that Mail hosts is left to the rules for hosted mail: a line here
    // would take its mail away from the store.
    let mut own = std::collections::BTreeMap::new();
    for name in [hostname, "localhost"] { if !plan.domains.contains(&name) { own.insert(name.to_owned(), NO_LOCAL); } }
    for slot in plan.slots.iter().filter(|slot| slot.closed) { own.insert(slot.internal(), MOVING); }
    let postmaster = format!("postmaster@{hostname}");
    if !plan.slots.iter().any(|slot| slot.address == postmaster) {
        if plan.domains.contains(&hostname) {
            let nobody = format!("{NOBODY}@{INTERNAL_DOMAIN}");
            aliases.push_str(&format!("{postmaster} {nobody}\n"));
            // Only `postmaster` without a domain, which no rule is asked for, is renamed: this address is refused.
            deferred.push_str(&format!("{postmaster} {CLOSED}\n"));
            own.insert(nobody, DISCARDED);
        } else { own.insert(postmaster, DISCARDED); }
    }
    let own: String = own.iter().map(|(key, to)| format!("{key} {to}\n")).collect();
    tree.put(Program::Postfix, "own_addresses", own)?;
    tree.put(Program::Postfix, "virtual_domains", domains)?;
    mailboxes.sort_unstable();
    returns.sort_unstable();
    aliases.push_str(&returns.concat());
    tree.put(Program::Postfix, "virtual_aliases", aliases)?;
    tree.put(Program::Postfix, "sender_identities", identities)?;
    tree.put(Program::Postfix, "virtual_mailboxes", mailboxes.concat())?;
    senders.sort_unstable();
    tree.put(Program::Postfix, "internal_senders", senders.concat())?;
    routes.sort_unstable();
    tree.put(Program::Postfix, "sender_routes", format!("{}@{SENDER_DOMAIN} {NO_SENDER}\n", routes.concat()))?;
    tree.put(Program::Postfix, "closed_addresses", format!("{INTERNAL_DOMAIN} {CLOSED}\n{SENDER_DOMAIN} {CLOSED}\n"))?;
    tree.put(Program::Postfix, "sender_logins", logins)?;
    tree.put(Program::Postfix, "held_recipients", deferred)
}
