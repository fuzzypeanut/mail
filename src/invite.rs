//! Minimal iCalendar (RFC 5545) reading for meeting invitations and iTIP (RFC 5546) REPLY generation.

use serde_json::{Value, json};

fn unfold(text: &str) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for raw in text.split('\n').take(5000) {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if (line.starts_with(' ') || line.starts_with('\t')) && !lines.is_empty() {
            if let Some(last) = lines.last_mut() { if last.len() < 8192 { last.push_str(&line[1..]) } }
        } else {
            lines.push(line.to_owned());
        }
    }
    lines
}

fn unescape(value: &str) -> String {
    value.replace("\\n", "\n").replace("\\N", "\n").replace("\\,", ",").replace("\\;", ";").replace("\\\\", "\\")
        .chars().filter(|c| *c == '\n' || !c.is_control()).take(2000).collect()
}

/// Properties of the first VEVENT and the calendar METHOD.
pub struct Event { pub method: String, pub props: Vec<(String, String, String)> }

pub fn parse(text: &str) -> Option<Event> {
    let mut method = String::new();
    let mut props = Vec::new();
    let mut depth = 0;
    let mut in_event = false;
    for line in unfold(text) {
        let Some((head, value)) = line.split_once(':') else { continue };
        let (name, params) = head.split_once(';').unwrap_or((head, ""));
        let name = name.to_ascii_uppercase();
        match name.as_str() {
            "BEGIN" => { depth += 1; if value.eq_ignore_ascii_case("VEVENT") && !in_event && props.is_empty() { in_event = true } }
            "END" => { depth -= 1; if value.eq_ignore_ascii_case("VEVENT") && in_event { in_event = false; if !props.is_empty() { break } } }
            "METHOD" if depth == 1 => method = value.trim().to_ascii_uppercase(),
            _ if in_event && props.len() < 100 => props.push((name, params.to_owned(), value.to_owned())),
            _ => {}
        }
        if depth > 8 { return None }
    }
    (!props.is_empty()).then_some(Event { method, props })
}

impl Event {
    pub fn get(&self, name: &str) -> Option<&str> { self.props.iter().find(|p| p.0 == name).map(|p| p.2.as_str()) }
    fn param(&self, name: &str, key: &str) -> Option<String> {
        self.props.iter().find(|p| p.0 == name).and_then(|p| p.1.split(';').find_map(|kv| {
            kv.split_once('=').filter(|(k, _)| k.eq_ignore_ascii_case(key)).map(|(_, v)| v.trim_matches('"').to_owned())
        }))
    }
}

fn mailto(value: &str) -> String {
    let lower = value.trim();
    lower.strip_prefix("mailto:").or_else(|| lower.strip_prefix("MAILTO:")).unwrap_or(lower).to_owned()
}

pub fn summarize(text: &str) -> Option<Value> {
    let event = parse(text)?;
    let attendees: Vec<Value> = event.props.iter().filter(|p| p.0 == "ATTENDEE").take(100).map(|p| {
        let status = p.1.split(';').find_map(|kv| kv.split_once('=').filter(|(k, _)| k.eq_ignore_ascii_case("PARTSTAT")).map(|(_, v)| v.to_owned()));
        json!({"address": mailto(&p.2), "status": status})
    }).collect();
    Some(json!({
        "method": event.method,
        "uid": event.get("UID").map(unescape),
        "summary": event.get("SUMMARY").map(unescape).unwrap_or_default(),
        "location": event.get("LOCATION").map(unescape),
        "start": event.get("DTSTART"),
        "startZone": event.param("DTSTART", "TZID"),
        "end": event.get("DTEND"),
        "organizer": event.get("ORGANIZER").map(mailto),
        "attendees": attendees,
        "sequence": event.get("SEQUENCE").and_then(|s| s.trim().parse::<u32>().ok()).unwrap_or(0),
    }))
}

fn escape(value: &str) -> String {
    value.replace('\\', "\\\\").replace(';', "\\;").replace(',', "\\,").replace('\n', "\\n").chars().filter(|c| !c.is_control()).collect()
}

/// Build an iTIP REPLY for the attendee. Returns None unless the invitation is a REQUEST naming the attendee.
pub fn reply(text: &str, attendee: &str, partstat: &str, now: &str) -> Option<(String, String, String)> {
    let event = parse(text)?;
    if event.method != "REQUEST" { return None }
    let uid = event.get("UID")?;
    let organizer = event.props.iter().find(|p| p.0 == "ORGANIZER")?;
    let invited = event.props.iter().any(|p| p.0 == "ATTENDEE" && mailto(&p.2).eq_ignore_ascii_case(attendee));
    if !invited || !matches!(partstat, "ACCEPTED" | "TENTATIVE" | "DECLINED") { return None }
    let summary = event.get("SUMMARY").map(unescape).unwrap_or_default();
    let mut lines = vec!["BEGIN:VCALENDAR".to_owned(), "VERSION:2.0".into(), "PRODID:-//FuzzyPeanut//Mail//EN".into(),
        "METHOD:REPLY".into(), "BEGIN:VEVENT".into(), format!("UID:{uid}"),
        format!("ORGANIZER{}:{}", if organizer.1.is_empty() { String::new() } else { format!(";{}", organizer.1) }, organizer.2),
        format!("ATTENDEE;PARTSTAT={partstat}:mailto:{attendee}"), format!("DTSTAMP:{now}")];
    for name in ["DTSTART", "DTEND", "SEQUENCE", "RECURRENCE-ID"] {
        if let Some(p) = event.props.iter().find(|p| p.0 == name) {
            lines.push(format!("{}{}:{}", name, if p.1.is_empty() { String::new() } else { format!(";{}", p.1) }, p.2));
        }
    }
    lines.push(format!("SUMMARY:{}", escape(&summary)));
    lines.extend(["END:VEVENT".to_owned(), "END:VCALENDAR".into()]);
    if lines.iter().any(|l| l.contains('\r') || l.contains('\n')) { return None }
    Some((lines.join("\r\n") + "\r\n", mailto(&organizer.2), summary))
}

// ---- Strict bounded reader for the scheduling capability (prds/mail-calendar-delivery.md) ----

pub const INVALID_MESSAGE: &str = "INVALID_SCHEDULING_MESSAGE";
pub const SENDER_MISMATCH: &str = "SENDER_IDENTITY_MISMATCH";
pub const NOT_PARTICIPANT: &str = "RECIPIENT_NOT_PARTICIPANT";
pub const MAX_CALENDAR: usize = 262_144;
pub const MAX_INCOMING: usize = 65_536;

type Props = Vec<(String, String, String)>;

/// One iCalendar object: its METHOD and the direct properties of each VEVENT.
pub struct Object { pub method: String, pub events: Vec<Props> }

/// Parse exactly one VCALENDAR containing only VEVENT and VTIMEZONE (STANDARD, DAYLIGHT) components.
/// Any malformed line, other component, oversize input or excess count rejects the whole object.
pub fn object(text: &str, max_events: usize) -> Option<Object> {
    if text.len() > MAX_CALENDAR || text.chars().any(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n')) { return None }
    let mut lines: Vec<String> = Vec::new();
    for raw in text.split('\n') {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if line.starts_with(' ') || line.starts_with('\t') {
            let last = lines.last_mut()?;
            last.push_str(&line[1..]);
            if last.len() > 8192 { return None }
        } else {
            if lines.len() >= 5000 || line.len() > 8192 { return None }
            lines.push(line.to_owned());
        }
    }
    let (mut stack, mut calendars, mut method, mut events, mut current) = (Vec::<String>::new(), 0, None, Vec::new(), None::<Props>);
    for line in lines.iter().filter(|l| !l.is_empty()) {
        let (head, value) = line.split_once(':')?;
        let (name, params) = head.split_once(';').unwrap_or((head, ""));
        let name = name.to_ascii_uppercase();
        match name.as_str() {
            "BEGIN" => {
                let kind = value.trim().to_ascii_uppercase();
                let allowed = match (stack.last().map(String::as_str), kind.as_str()) {
                    (None, "VCALENDAR") => { calendars += 1; calendars == 1 }
                    (Some("VCALENDAR"), "VEVENT") => { current = Some(Vec::new()); events.len() < max_events }
                    (Some("VCALENDAR"), "VTIMEZONE") | (Some("VTIMEZONE"), "STANDARD" | "DAYLIGHT") => true,
                    _ => false,
                };
                if !allowed || stack.len() >= 8 { return None }
                stack.push(kind);
            }
            "END" => {
                let kind = stack.pop()?;
                if !value.trim().eq_ignore_ascii_case(&kind) { return None }
                if kind == "VEVENT" { events.push(current.take()?) }
            }
            _ => match stack.last().map(String::as_str) {
                Some("VCALENDAR") if name == "METHOD" => { if method.replace(value.trim().to_ascii_uppercase()).is_some() { return None } }
                Some("VEVENT") => {
                    let props = current.as_mut()?;
                    if props.len() >= 400 { return None }
                    props.push((name, params.to_owned(), value.to_owned()));
                }
                Some(_) => {}
                None => return None,
            },
        }
    }
    (stack.is_empty() && calendars == 1 && !events.is_empty()).then_some(())?;
    Some(Object { method: method?, events })
}

fn only<'a>(props: &'a Props, name: &str) -> Option<&'a (String, String, String)> {
    let mut found = props.iter().filter(|p| p.0 == name);
    let first = found.next()?;
    found.next().is_none().then_some(first)
}

fn parameter(params: &str, key: &str) -> Option<String> {
    params.split(';').find_map(|kv| kv.split_once('=').filter(|(k, _)| k.eq_ignore_ascii_case(key)).map(|(_, v)| v.trim_matches('"').to_owned()))
}

/// A `mailto:` calendar user address, lowercased and valid as a mail address.
fn address(value: &str) -> Option<String> {
    let value = value.trim();
    let address = value.get(..7).filter(|p| p.eq_ignore_ascii_case("mailto:")).map(|_| value[7..].to_ascii_lowercase())?;
    crate::mime::valid_address(&address).then_some(address)
}

fn utc_stamp(value: &str) -> bool {
    let b = value.trim().as_bytes();
    b.len() == 16 && b[8] == b'T' && b[15] == b'Z' && b.iter().enumerate().all(|(i, c)| matches!(i, 8 | 15) || c.is_ascii_digit())
}

/// RECURRENCE-ID as (value, TZID): a DATE or DATE-TIME.
fn recurrence(prop: &(String, String, String)) -> Option<(String, Option<String>)> {
    let value = prop.2.trim();
    let b = value.as_bytes();
    let date = |s: &[u8]| s.len() == 8 && s.iter().all(u8::is_ascii_digit);
    let valid = date(b) || (matches!(b.len(), 15 | 16) && date(&b[..8]) && b[8] == b'T' && b[9..15].iter().all(u8::is_ascii_digit)
        && (b.len() == 15 || b[15] == b'Z'));
    let zone = parameter(&prop.1, "TZID");
    (valid && zone.as_ref().is_none_or(|z| !z.is_empty() && z.len() <= 128)).then(|| (value.to_owned(), zone))
}

fn partstat(prop: &(String, String, String)) -> Option<&'static str> {
    match parameter(&prop.1, "PARTSTAT")?.to_ascii_uppercase().as_str() {
        "ACCEPTED" => Some("ACCEPTED"), "TENTATIVE" => Some("TENTATIVE"), "DECLINED" => Some("DECLINED"), _ => None,
    }
}

fn uid(props: &Props) -> Option<&str> { only(props, "UID").map(|p| p.2.trim()).filter(|u| !u.is_empty() && u.len() <= 255) }

/// Validate an outgoing scheduling message. `sender` and `recipients` are lowercased addresses.
pub fn validate(method: &str, text: &str, sender: &str, recipients: &[String]) -> Result<(), &'static str> {
    let object = object(text, 100).ok_or(INVALID_MESSAGE)?;
    if object.method != method { return Err(INVALID_MESSAGE) }
    let (mut first_uid, mut organizer, mut instances, mut attendees) = (None, None, std::collections::HashSet::new(), std::collections::HashSet::new());
    for event in &object.events {
        let this = uid(event).ok_or(INVALID_MESSAGE)?;
        if *first_uid.get_or_insert(this) != this { return Err(INVALID_MESSAGE) }
        if !only(event, "DTSTAMP").is_some_and(|p| utc_stamp(&p.2)) { return Err(INVALID_MESSAGE) }
        let instance = match event.iter().filter(|p| p.0 == "RECURRENCE-ID").count() {
            0 => None,
            1 => Some(recurrence(only(event, "RECURRENCE-ID").ok_or(INVALID_MESSAGE)?).ok_or(INVALID_MESSAGE)?),
            _ => return Err(INVALID_MESSAGE),
        };
        // At most one series component and no repeated occurrence.
        if !instances.insert(instance) { return Err(INVALID_MESSAGE) }
        let this_organizer = only(event, "ORGANIZER").and_then(|p| address(&p.2)).ok_or(INVALID_MESSAGE)?;
        if *organizer.get_or_insert_with(|| this_organizer.clone()) != this_organizer { return Err(INVALID_MESSAGE) }
        let listed = event.iter().filter(|p| p.0 == "ATTENDEE").map(|p| address(&p.2).map(|a| (a, p))).collect::<Option<Vec<_>>>().ok_or(INVALID_MESSAGE)?;
        if method == "REPLY" {
            let [(attendee, prop)] = listed.as_slice() else { return Err(INVALID_MESSAGE) };
            if attendee != sender { return Err(SENDER_MISMATCH) }
            partstat(prop).ok_or(INVALID_MESSAGE)?;
        }
        attendees.extend(listed.into_iter().map(|(a, _)| a));
    }
    let organizer = organizer.ok_or(INVALID_MESSAGE)?;
    if method == "REPLY" {
        if recipients != [organizer] { return Err(NOT_PARTICIPANT) }
    } else {
        if organizer != sender { return Err(SENDER_MISMATCH) }
        if recipients.iter().any(|r| r == sender || !attendees.contains(r)) { return Err(NOT_PARTICIPANT) }
    }
    Ok(())
}

/// One attendance claim from an incoming iTIP REPLY. Data only; an unverified email claim.
#[derive(Debug, PartialEq)]
pub struct Claim { pub component: i32, pub uid: String, pub recurrence: Option<(String, Option<String>)>, pub sequence: i32,
    pub dtstamp: String, pub attendee: String, pub partstat: &'static str }

/// Claims from a REPLY addressed to `organizer` whose single ATTENDEE is the message sender `from` (both lowercased).
pub fn claims(text: &str, from: &str, organizer: &str) -> Vec<Claim> {
    if text.len() > MAX_INCOMING { return Vec::new() }
    let Some(object) = object(text, 20).filter(|o| o.method == "REPLY") else { return Vec::new() };
    object.events.iter().enumerate().filter_map(|(index, event)| {
        let attendees: Vec<_> = event.iter().filter(|p| p.0 == "ATTENDEE").collect();
        let [attendee] = attendees.as_slice() else { return None };
        if address(&attendee.2)? != from || address(&only(event, "ORGANIZER")?.2)? != organizer { return None }
        let dtstamp = only(event, "DTSTAMP").map(|p| p.2.trim().to_owned()).filter(|s| utc_stamp(s))?;
        let sequence = match event.iter().filter(|p| p.0 == "SEQUENCE").count() {
            0 => 0,
            1 => only(event, "SEQUENCE")?.2.trim().parse::<i32>().ok().filter(|s| *s >= 0)?,
            _ => return None,
        };
        let recurrence = match event.iter().filter(|p| p.0 == "RECURRENCE-ID").count() {
            0 => None, 1 => Some(recurrence(only(event, "RECURRENCE-ID")?)?), _ => return None,
        };
        Some(Claim { component: index as i32, uid: uid(event)?.to_owned(), recurrence, sequence, dtstamp, attendee: from.to_owned(),
            partstat: partstat(attendee)? })
    }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    const REQUEST: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:REQUEST\r\nBEGIN:VTIMEZONE\r\nTZID:Europe/Paris\r\nBEGIN:STANDARD\r\nDTSTART:19701025T030000\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\nBEGIN:VEVENT\r\nUID:ev-1\r\nDTSTAMP:20261207T100000Z\r\nDTSTART;TZID=Europe/Paris:20261210T100000\r\nRRULE:FREQ=WEEKLY\r\nORGANIZER;CN=Ann:mailto:Ann@example.test\r\nATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:bob@example.test\r\nATTENDEE:mailto:carol@example.test\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:ev-1\r\nDTSTAMP:20261207T100000Z\r\nRECURRENCE-ID;TZID=Europe/Paris:20261217T100000\r\nORGANIZER:mailto:ann@example.test\r\nATTENDEE:mailto:bob@example.test\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    fn to(list: &[&str]) -> Vec<String> { list.iter().map(|s| s.to_string()).collect() }
    #[test]
    fn validates_outgoing_requests() {
        assert_eq!(validate("REQUEST", REQUEST, "ann@example.test", &to(&["bob@example.test", "carol@example.test"])), Ok(()));
        assert_eq!(validate("CANCEL", REQUEST, "ann@example.test", &to(&["bob@example.test"])), Err(INVALID_MESSAGE));
        assert_eq!(validate("REQUEST", REQUEST, "bob@example.test", &to(&["carol@example.test"])), Err(SENDER_MISMATCH));
        assert_eq!(validate("REQUEST", REQUEST, "ann@example.test", &to(&["eve@example.test"])), Err(NOT_PARTICIPANT));
        assert_eq!(validate("REQUEST", REQUEST, "ann@example.test", &to(&["ann@example.test"])), Err(NOT_PARTICIPANT));
        let broken = [
            REQUEST.replace("UID:ev-1\r\nDTSTAMP:20261207T100000Z\r\nRECURRENCE", "UID:ev-2\r\nDTSTAMP:20261207T100000Z\r\nRECURRENCE"),
            REQUEST.replace("RECURRENCE-ID;TZID=Europe/Paris:20261217T100000\r\n", ""),
            REQUEST.replace(":20261217T100000\r\n", ":2026-12-17\r\n"),
            REQUEST.replace("DTSTAMP:20261207T100000Z\r\nDTSTART", "DTSTAMP:20261207T100000\r\nDTSTART"),
            REQUEST.replace("ORGANIZER:mailto:ann@", "ORGANIZER:mailto:zed@"),
            REQUEST.replace("END:VEVENT\r\nEND:VCALENDAR", "BEGIN:VALARM\r\nTRIGGER:-PT5M\r\nEND:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR"),
            REQUEST.replace("END:VCALENDAR\r\n", "END:VCALENDAR\r\nBEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n"),
            REQUEST.replace("ATTENDEE:mailto:carol", "ATTENDEE:carol"),
            REQUEST.replace("UID:ev-1\r\nDTSTAMP:20261207T100000Z\r\nDTSTART", "UID:ev-1\r\nX-BAD\u{7}:x\r\nDTSTAMP:20261207T100000Z\r\nDTSTART"),
            REQUEST.replace("END:VCALENDAR\r\n", ""),
            format!("{}{}", REQUEST.replace("END:VCALENDAR\r\n", ""), "X-PAD:".to_owned() + &"a".repeat(MAX_CALENDAR)),
        ];
        for text in &broken {
            assert!(validate("REQUEST", text, "ann@example.test", &to(&["bob@example.test"])).is_err(), "{text:.200}");
        }
    }
    #[test]
    fn validates_replies_and_extracts_claims() {
        let reply = "BEGIN:VCALENDAR\r\nMETHOD:REPLY\r\nBEGIN:VEVENT\r\nUID:ev-1\r\nDTSTAMP:20261208T090000Z\r\nSEQUENCE:3\r\nRECURRENCE-ID:20261217T090000Z\r\nORGANIZER:mailto:ann@example.test\r\nATTENDEE;PARTSTAT=accepted:mailto:Bob@example.test\r\nSUMMARY:Ignored\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        assert_eq!(validate("REPLY", reply, "bob@example.test", &to(&["ann@example.test"])), Ok(()));
        assert_eq!(validate("REPLY", reply, "carol@example.test", &to(&["ann@example.test"])), Err(SENDER_MISMATCH));
        assert_eq!(validate("REPLY", reply, "bob@example.test", &to(&["carol@example.test"])), Err(NOT_PARTICIPANT));
        let claims_found = claims(reply, "bob@example.test", "ann@example.test");
        assert_eq!(claims_found, vec![Claim { component: 0, uid: "ev-1".into(), recurrence: Some(("20261217T090000Z".into(), None)),
            sequence: 3, dtstamp: "20261208T090000Z".into(), attendee: "bob@example.test".into(), partstat: "ACCEPTED" }]);
        assert!(claims(reply, "mallory@example.test", "ann@example.test").is_empty(), "forged attendee");
        assert!(claims(reply, "bob@example.test", "zed@example.test").is_empty(), "other organizer");
        assert!(claims(&reply.replace("METHOD:REPLY", "METHOD:REQUEST"), "bob@example.test", "ann@example.test").is_empty());
        assert!(claims(&reply.replace("PARTSTAT=accepted", "PARTSTAT=DELEGATED"), "bob@example.test", "ann@example.test").is_empty());
        let two = reply.replace("ATTENDEE;", "ATTENDEE:mailto:carol@example.test\r\nATTENDEE;");
        assert!(claims(&two, "bob@example.test", "ann@example.test").is_empty(), "a reply may not speak for other attendees");
        assert!(claims(&format!("{reply}{}", " ".repeat(MAX_INCOMING)), "bob@example.test", "ann@example.test").is_empty());
    }
    const SAMPLE: &str = "BEGIN:VCALENDAR\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\nUID:abc-1\r\nSUMMARY:Planning\\, Q3\r\nDTSTART;TZID=Europe/Paris:20261210T100000\r\nDTEND;TZID=Europe/Paris:20261210T110000\r\nORGANIZER;CN=Ann:mailto:ann@example.com\r\nATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:bob@example.com\r\nSEQUENCE:2\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    #[test]
    fn summarizes_and_replies() {
        let summary = summarize(SAMPLE).unwrap();
        assert_eq!(summary["summary"], "Planning, Q3");
        assert_eq!(summary["organizer"], "ann@example.com");
        let (body, to, _) = reply(SAMPLE, "bob@example.com", "ACCEPTED", "20261207T120000Z").unwrap();
        assert_eq!(to, "ann@example.com");
        assert!(body.contains("METHOD:REPLY") && body.contains("PARTSTAT=ACCEPTED:mailto:bob@example.com") && body.contains("SEQUENCE:2"));
        assert!(reply(SAMPLE, "eve@example.com", "ACCEPTED", "x").is_none());
        assert!(reply(SAMPLE, "bob@example.com", "MAYBE", "x").is_none());
    }
}
