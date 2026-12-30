//! What the receiver of a route gets of a message (the platform's fp.mail.receiver-1.0.0.openapi.json), and its parts.
//!
//! Everything in it comes from outside: it is cleaned and cut to the limits of the contract, and nothing says who the sender is.

use chrono::{DateTime, SecondsFormat, Utc};
use mail_parser::Message;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use crate::mime::{self, Mailbox};

/// The platform carries 4 MiB in one request. The rest is room for what JSON adds.
const MOST: usize = 4 * 1024 * 1024 - 64 * 1024;
/// The most of one part that goes along. The receiver reads the rest (`part`).
const INLINE: usize = 1024 * 1024;
/// How often applications may have passed on a conversation without a person, as the contract counts it.
pub const HOPS: i32 = 25;

/// What Mail itself knows about a delivery.
pub struct Facts {
    pub delivery: Uuid, pub digest: Vec<u8>, pub message: Uuid, pub conversation: Option<Uuid>, pub route: Uuid, pub revision: i64,
    pub received: DateTime<Utc>, pub test: bool, pub address: String, pub attachments: bool,
    /// Hops of the earlier message of an application that this one answers.
    pub hops: i32,
}

struct Attachment<'a> { id: String, name: String, kind: String, bytes: std::borrow::Cow<'a, [u8]> }
struct Parts<'a> { text: String, html: Option<String>, attachments: Vec<Attachment<'a>> }

/// None if Mail can't read it, or not completely: then a person has to look at the message in the mailbox.
fn message(raw: &[u8]) -> Option<Message<'_>> { mime::parse(raw).filter(|message| message.parts().count() < mime::MAX_PARTS) }

fn parts<'a>(message: &'a Message<'_>, attachments: bool) -> Parts<'a> {
    let text = message.body_text(0).map(|text| text.replace('\0', "")).unwrap_or_default();
    let html = message.html_body().next().filter(|part| part.is_content_type("text", "html")).and_then(|part| part.text())
        .and_then(|source| mime::sanitize(&source, &Default::default())).map(|clean| clean.html.replace('\0', ""));
    let attachments = if attachments { mime::every_attachment(message).map(|(info, bytes)| Attachment { id: format!("a{}", info.index), name: info.name, kind: kind(&info.content_type), bytes }).collect() }
        else { Vec::new() };
    Parts { text, html, attachments }
}

/// A media type as the sender stated it, if it is one.
fn kind(stated: &str) -> String {
    let word = |w: &str| !w.is_empty() && w.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$&^_.+-".contains(&b));
    let valid = stated.len() <= 127 && stated.split_once('/').is_some_and(|(a, b)| word(a) && word(b));
    if valid { stated.to_owned() } else { "application/octet-stream".into() }
}

fn hex(bytes: &[u8]) -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() }

fn addresses(list: Vec<Mailbox>, most: usize) -> Vec<Value> {
    list.into_iter().filter(|m| mime::valid_address(&m.address)).take(most)
        .map(|m| if m.name.is_empty() { json!({"address": m.address}) } else { json!({"address": m.address, "name": m.name}) }).collect()
}

/// The first `most` bytes of a part, at a character boundary, and how long the whole is.
fn content(value: &str, most: usize) -> Value {
    if value.len() <= most { return json!({"value": value, "bytes": value.len()}) }
    json!({"value": value[..value.floor_char_boundary(most)], "truncated": true, "bytes": value.len()})
}

/// Whether a program sent this and no person did (RFC 3834). Anybody can write or leave out the field. It only makes loops end.
fn automatic(message: &Message<'_>) -> bool {
    message.headers().get("auto-submitted").is_some_and(|field| {
        let value = String::from_utf8_lossy(field.raw_value()).trim().to_ascii_lowercase();
        !value.is_empty() && value.split([';', ' ', '(']).next() != Some("no")
    })
}

/// The body of `deliver`. The same message gives the same one, as long as Mail is not updated; the receiver compares only the
/// digest and the IDs.
pub fn build(facts: &Facts, raw: &[u8]) -> Option<Vec<u8>> {
    let message = message(raw)?;
    let parts = parts(&message, facts.attachments);
    let summary = mime::summarize(raw);
    let mut headers = json!({"from": addresses(mime::mailboxes(message.from()), 10), "to": addresses(mime::mailboxes(message.to()), 100),
        "cc": addresses(mime::mailboxes(message.cc()), 100), "replyTo": addresses(mime::mailboxes(message.reply_to()), 10), "subject": summary.subject});
    if let Some(at) = summary.sent_at.filter(|at| (1970..=9999).contains(&chrono::Datelike::year(at))) { headers["date"] = json!(at.to_rfc3339_opts(SecondsFormat::Secs, true)) }
    if let Some(id) = &summary.message_id { headers["messageId"] = json!(id) }
    if let Some(id) = &summary.in_reply_to { headers["inReplyTo"] = json!([id]) }
    if !summary.refs.is_empty() { headers["references"] = json!(summary.refs) }
    let attachments: Vec<Value> = parts.attachments.iter().map(|a| json!({"attachmentId": a.id, "filename": a.name, "mediaType": a.kind, "size": a.bytes.len(),
        "sha256": hex(&Sha256::digest(&a.bytes)), "scanned": false})).collect();
    let mut body = json!({
        "deliveryId": facts.delivery, "contentDigest": hex(&facts.digest), "messageId": facts.message, "routeId": facts.route, "routeRevision": facts.revision,
        "receivedAt": facts.received.to_rfc3339_opts(SecondsFormat::Millis, true), "test": facts.test,
        "hops": if automatic(&message) { (facts.hops + 1).clamp(1, HOPS) } else { 0 },
        "envelope": {"routedAddress": facts.address}, "headers": headers,
        // Nobody has checked the sender: what the provider's server wrote into the message is not proven to be from it.
        "security": {"senderVerified": false, "checks": []},
        "attachments": attachments, "attachmentsOmitted": !facts.attachments,
    });
    if let Some(first) = facts.conversation { body["correlation"] = json!(first) }
    // JSON may need several bytes for one, so the parts are cut until the whole fits.
    let mut most = INLINE;
    loop {
        body["text"] = content(&parts.text, most);
        if let Some(html) = &parts.html { body["html"] = content(html, most) }
        let bytes = serde_json::to_vec(&body).ok()?;
        if bytes.len() <= MOST { return Some(bytes) }
        if most == 0 { return None }
        most = if most < 1024 { 0 } else { most / 2 };
    }
}

/// One part of the message, as `build` described it.
pub fn part(raw: &[u8], id: &str, attachments: bool) -> Option<Vec<u8>> {
    let message = message(raw)?;
    if !matches!(id, "text" | "html") {
        let index: usize = id.strip_prefix('a').filter(|_| attachments)?.parse().ok().filter(|index| format!("a{index}") == id)?;
        return mime::every_attachment(&message).nth(index).map(|(_, bytes)| bytes.into_owned());
    }
    let parts = parts(&message, false);
    if id == "text" { Some(parts.text.into_bytes()) } else { parts.html.map(String::into_bytes) }
}

/// A message that an administrator sends through a route to see whether it works.
pub fn synthetic(address: &str, id: Uuid, now: DateTime<Utc>) -> Vec<u8> {
    let domain = address.rsplit_once('@').map_or("localhost", |(_, domain)| domain);
    format!("From: Mail test <{address}>\r\nTo: {address}\r\nSubject: Test message from Mail\r\nMessage-ID: <{id}@{domain}>\r\nDate: {}\r\nMIME-Version: 1.0\r\n\
        Content-Type: text/plain; charset=utf-8\r\n\r\nAn administrator sent this message from Mail to check the connection. Nobody has to answer it.\r\n", now.to_rfc2822()).into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(attachments: bool) -> Facts {
        Facts { delivery: Uuid::new_v4(), digest: vec![1; 32], message: Uuid::new_v4(), conversation: None, route: Uuid::new_v4(), revision: 1, received: Utc::now(), test: false,
            address: "support@example.test".into(), attachments, hops: 0 }
    }
    fn built(raw: &str, attachments: bool) -> Value { serde_json::from_slice(&build(&facts(attachments), raw.as_bytes()).unwrap()).unwrap() }
    const MIXED: &str = "From: \"A \u{1}\u{202e}B\" <a@sender.test>\r\nTo: support@example.test, broken\r\nSubject: Hi\r\nMessage-ID: <m@sender.test>\r\nReferences: <x@y.test>\r\nMIME-Version: 1.0\r\n\
        Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/html\r\n\r\n<p onclick=x()>Hello</p><script>x()</script><img src=https://t.test/x.png>\r\n\
        --b\r\nContent-Type: Text/Csv; name=\"../../x.csv\"\r\nContent-Disposition: attachment\r\n\r\na,b\r\n--b--\r\n";

    #[test]
    fn a_message_is_cleaned_and_says_nothing_about_who_sent_it() {
        let body = built(MIXED, true);
        assert_eq!(body["headers"]["from"][0]["address"], "a@sender.test");
        assert_eq!(body["headers"]["to"].as_array().unwrap().len(), 1);
        assert_eq!((&body["security"]["senderVerified"], &body["hops"], &body["attachmentsOmitted"]), (&json!(false), &json!(0), &json!(false)));
        let html = body["html"]["value"].as_str().unwrap();
        assert!(html.contains("Hello") && !html.contains("script") && !html.contains("onclick") && !html.contains("t.test"), "{html}");
        let file = &body["attachments"][0];
        assert_eq!((file["attachmentId"].as_str(), file["mediaType"].as_str(), file["scanned"].as_bool()), (Some("a0"), Some("text/csv"), Some(false)));
        assert!(!file["filename"].as_str().unwrap().contains('/'));
        let bytes = part(MIXED.as_bytes(), "a0", true).unwrap();
        assert_eq!((file["size"].as_u64(), file["sha256"].as_str()), (Some(bytes.len() as u64), Some(hex(&Sha256::digest(&bytes)).as_str())));
        assert_eq!(part(MIXED.as_bytes(), "html", true).unwrap(), html.as_bytes());
    }

    #[test]
    fn attachments_that_are_left_out_can_not_be_read_either() {
        let body = built(MIXED, false);
        assert_eq!((&body["attachments"], &body["attachmentsOmitted"]), (&json!([]), &json!(true)));
        for id in ["a0", "a00", "a1", "a", "", "x"] { assert_eq!(part(MIXED.as_bytes(), id, false), None, "{id}"); }
        for id in ["a00", "a1", "a", "a+0", "attachment"] { assert_eq!(part(MIXED.as_bytes(), id, true), None, "{id}"); }
    }

    #[test]
    fn a_long_text_is_cut_at_a_character_and_the_whole_can_be_read() {
        // Control characters need six bytes in JSON, the others two.
        for unit in ["\u{e9}", "\u{1}", "\\"] {
            let text = unit.repeat(1_500_000 / unit.len());
            let raw = format!("From: a@sender.test\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n{text}");
            let bytes = build(&facts(true), raw.as_bytes()).unwrap();
            assert!(bytes.len() <= MOST);
            let body: Value = serde_json::from_slice(&bytes).unwrap();
            let whole = part(raw.as_bytes(), "text", true).unwrap();
            assert_eq!((body["text"]["truncated"].as_bool(), body["text"]["bytes"].as_u64()), (Some(true), Some(whole.len() as u64)));
            let shown = body["text"]["value"].as_str().unwrap();
            assert!(!shown.is_empty() && shown.len() <= INLINE && whole.starts_with(shown.as_bytes()));
        }
    }

    #[test]
    fn a_program_s_message_counts_as_a_hop() {
        let with = |field: &str| format!("From: a@sender.test\r\n{field}Subject: x\r\n\r\nx");
        for (field, hops) in [("", 0), ("Auto-Submitted: no\r\n", 0), ("Auto-Submitted: auto-replied\r\n", 1), ("auto-submitted: Auto-Generated; x=y\r\n", 1)] {
            assert_eq!(built(&with(field), true)["hops"], hops, "{field}");
        }
        let body: Value = serde_json::from_slice(&build(&Facts { hops: 40, ..facts(true) }, with("Auto-Submitted: auto-replied\r\n").as_bytes()).unwrap()).unwrap();
        assert_eq!(body["hops"], HOPS);
    }

    #[test]
    fn a_message_with_too_many_parts_is_not_delivered_in_part() {
        let raw = format!("From: a@sender.test\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n{}--b--\r\n", "--b\r\nContent-Type: text/csv\r\nContent-Disposition: attachment\r\n\r\nx\r\n".repeat(500));
        assert!(build(&facts(true), raw.as_bytes()).is_none());
    }

    #[test]
    fn the_test_message_can_be_read() {
        let raw = synthetic("support@example.test", Uuid::new_v4(), Utc::now());
        let body: Value = serde_json::from_slice(&build(&Facts { test: true, ..facts(true) }, &raw).unwrap()).unwrap();
        assert_eq!((&body["test"], body["headers"]["subject"].as_str()), (&json!(true), Some("Test message from Mail")));
        assert!(body["headers"]["date"].is_string() && body["headers"]["messageId"].is_string());
    }
}
