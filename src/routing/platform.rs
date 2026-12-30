//! The calls between applications (the platform's contracts/services/v1.md), as far as Mail needs them: what a grant is for and
//! whether it is valid, a call to the receiver of a route, and who calls Mail.
//!
//! The Rust SDK asks and calls. What it says is put into Mail's own words here and nowhere else. Tests give the answers
//! themselves; `cfg(test)` keeps that out of the program.

use std::{collections::HashMap, time::Instant};
use fuzzypeanut_sdk::services::{self, Direction, Kind, ServiceCall, ServiceError, State};
use crate::App;
use super::authority::Refused;

/// The platform's interface for applications that receive mail, and its major version.
pub const RECEIVER: &str = "fp.mail.receiver";
pub const MAJOR: i32 = 1;

/// What a grant is for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target { pub consumer: String, pub provider: String, pub interface: String, pub major: i32, pub destination: String, pub directions: Vec<String> }

/// The state of a grant now, with what it is for. Nothing is said about an unknown one.
#[derive(Clone, Debug)]
pub struct Grant { pub refused: Option<Refused>, pub target: Option<Target> }

/// An answer of the platform in place of the receiver's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failed {
    /// The receiver did not get the request. Seconds to wait.
    Retry { after: Option<i64> },
    /// The receiver cannot take calls now and did not get the request.
    Unavailable { code: String },
    /// A decision. The same request will not pass.
    Refused { code: String },
    /// The receiver may have acted.
    Unknown,
}

/// An answer of the receiver itself.
#[derive(Clone, Debug)]
pub struct Answer { pub status: u16, pub body: Vec<u8> }

/// Who calls Mail with a grant, as the platform verified it.
#[derive(Clone, Debug)]
pub struct Caller { pub organization: String, pub plugin: String, pub interface: String, pub major: i32, pub grant: String, pub destination: String, pub direction: String,
    /// How long this may be relied on. After that a lasting effect needs another question.
    pub until: Instant }

fn denied() -> Failed { Failed::Refused { code: "CALL_DENIED".into() } }

fn direction(direction: Direction) -> String { match direction { Direction::Call => "call", Direction::Return => "return" }.into() }

/// None if the platform gives a reason that Mail does not know: nothing goes on then, and nothing is recorded.
fn granted(told: services::GrantState, active: bool) -> Option<Grant> {
    let refused = match told.state {
        State::Valid if active => None,
        State::Valid => Some(Refused::MailInactive),
        State::Requested => Some(Refused::Unconfirmed),
        State::Withdrawn => Some(Refused::Withdrawn),
        State::Unknown => Some(Refused::Unknown),
        State::Paused => Some(Refused::named(told.reason.as_deref()?)?),
    };
    let target = match told.target {
        Some(target) => Some(Target { consumer: target.consumer, provider: target.provider, interface: target.interface, major: i32::try_from(target.major).ok()?,
            destination: target.destination_id, directions: target.directions.into_iter().map(direction).collect() }),
        None => None,
    };
    Some(Grant { refused, target })
}

fn failed(error: ServiceError) -> Failed {
    match error.kind {
        Kind::Retry => Failed::Retry { after: error.retry_after.map(|pause| i64::try_from(pause.as_secs()).unwrap_or(i64::MAX).max(1)) },
        Kind::Unavailable => Failed::Unavailable { code: error.code },
        Kind::Refused => Failed::Refused { code: error.code },
        Kind::Unknown => Failed::Unknown,
    }
}

/// Only a call with a grant: nothing in Mail that other applications call acts for a member.
fn caller(call: ServiceCall) -> Result<Caller, Failed> {
    let services::Caller::Grant { grant_id, destination_id, direction: way, .. } = call.caller else { return Err(denied()) };
    Ok(Caller { organization: call.organization_id, plugin: call.caller_plugin_id, interface: call.interface, major: i32::try_from(call.major).map_err(|_| denied())?,
        grant: grant_id, destination: destination_id, direction: direction(way), until: call.valid_until })
}

/// The Authorization header for `verify`. Two of them are not none.
pub fn authorization(headers: &axum::http::HeaderMap) -> Option<&str> {
    headers.contains_key(axum::http::header::AUTHORIZATION).then(|| crate::single(headers, "authorization").unwrap_or_default())
}

/// The IDs that the SDK asks about, each once. With one that is not a grant's it would ask about none of the others.
fn askable(grants: &[(String, String)]) -> Vec<&str> {
    let mut ids: Vec<&str> = grants.iter().map(|(_, id)| id.as_str()).filter(|id| uuid::Uuid::parse_str(id).is_ok_and(|known| !known.is_nil() && known.to_string() == *id)).collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}

/// The state of up to 100 grants of Mail. None without an answer. The organization only tells the tests apart: the platform
/// takes it from Mail's key.
#[cfg(not(test))]
pub async fn states(app: &App, grants: &[(String, String)]) -> Option<HashMap<(String, String), Grant>> {
    let ids = askable(grants);
    if ids.is_empty() { return None }
    let told = app.services.grant_states(&ids).await.ok()?;
    if !told.current() { return None }
    let states: HashMap<String, Grant> = told.grants.into_iter().filter_map(|state| Some((state.grant_id.clone(), granted(state, told.application_active)?))).collect();
    Some(grants.iter().filter_map(|asked| Some((asked.clone(), states.get(&asked.1)?.clone()))).collect())
}

/// One request to the receiver of a grant. Never repeated here. If this is given up before it ends, the outcome is unknown.
#[cfg(not(test))]
pub async fn call(app: &App, _organization: &str, grant: &str, method: &str, operation: &str, body: Vec<u8>) -> Result<Answer, Failed> {
    let method = axum::http::Method::from_bytes(method.as_bytes()).map_err(|_| Failed::Refused { code: "INVALID_ARGUMENT".into() })?;
    let content_type = (!body.is_empty()).then_some("application/json");
    let answer = app.services.call(grant, services::Request { method, operation, body, content_type, ..Default::default() }).await.map_err(failed)?;
    Ok(Answer { status: answer.status, body: answer.body })
}

/// Who sent this request to Mail. Before anything is read. The token works once. `authorization` is the header of that name: a
/// call with a grant has none.
#[cfg(not(test))]
pub async fn verify(app: &App, token: &str, method: &str, operation: &str, body: &[u8], authorization: Option<&str>) -> Result<Caller, Failed> {
    let method = axum::http::Method::from_bytes(method.as_bytes()).map_err(|_| denied())?;
    app.services.verify(token, &method, operation, body, authorization).await.map_err(failed).and_then(caller)
}

#[cfg(test)]
pub use given::{call, states, verify};

/// What the tests say in place of the platform and of a receiver.
#[cfg(test)]
pub mod given {
    use std::{collections::BTreeMap, sync::{Arc, Mutex}};
    use super::*;

    pub type Receiver = Arc<dyn Fn(&str, &serde_json::Value) -> Result<Answer, Failed> + Send + Sync>;
    /// By organization and grant.
    pub static GRANTS: Mutex<BTreeMap<(String, String), Grant>> = Mutex::new(BTreeMap::new());
    /// By organization: gets the operation and the body.
    pub static RECEIVERS: Mutex<BTreeMap<String, Receiver>> = Mutex::new(BTreeMap::new());
    /// By token, with method and operation. Each works once.
    pub static CALLERS: Mutex<BTreeMap<String, (String, String, Caller)>> = Mutex::new(BTreeMap::new());

    pub async fn states(_app: &App, grants: &[(String, String)]) -> Option<HashMap<(String, String), Grant>> {
        assert!(grants.len() <= 100);
        let given = GRANTS.lock().unwrap();
        // One grant without an answer is no answer for all, as from the platform.
        let answered: HashMap<_, _> = grants.iter().filter_map(|asked| Some((asked.clone(), given.get(asked)?.clone()))).collect();
        (!answered.is_empty()).then_some(answered)
    }

    pub async fn call(_app: &App, organization: &str, _grant: &str, method: &str, operation: &str, body: Vec<u8>) -> Result<Answer, Failed> {
        let receiver = RECEIVERS.lock().unwrap().get(organization).cloned().ok_or(Failed::Retry { after: None })?;
        assert!(body.len() <= 4 * 1024 * 1024);
        let body = if body.is_empty() { serde_json::Value::Null } else { serde_json::from_slice(&body).unwrap() };
        let operation = format!("{method} {operation}");
        tokio::task::spawn_blocking(move || receiver(&operation, &body)).await.unwrap()
    }

    pub async fn verify(_app: &App, token: &str, method: &str, operation: &str, _body: &[u8], authorization: Option<&str>) -> Result<Caller, Failed> {
        let refused = Failed::Refused { code: "CALL_DENIED".into() };
        let (m, o, caller) = CALLERS.lock().unwrap().remove(token).ok_or(refused.clone())?;
        if authorization.is_some() { return Err(refused) }
        if (m.as_str(), o.as_str()) == (method, operation) { Ok(caller) } else { Err(refused) }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;
    use super::*;

    fn told(state: State, reason: Option<&str>) -> services::GrantState {
        services::GrantState { grant_id: "g".into(), state, reason: reason.map(Into::into), revision: Some(1), target: (state != State::Unknown).then(|| services::Target {
            consumer: "a".into(), provider: "b".into(), interface: RECEIVER.into(), major: 1, destination_id: "d".into(), directions: vec![Direction::Call, Direction::Return] }) }
    }

    #[test]
    fn only_a_valid_grant_of_an_active_mail_is_valid() {
        let refused = |state, reason, active| granted(told(state, reason), active).map(|grant| grant.refused);
        assert_eq!(refused(State::Valid, None, true), Some(None));
        assert_eq!(refused(State::Valid, None, false), Some(Some(Refused::MailInactive)));
        assert_eq!(refused(State::Requested, Some("NOT_CONFIRMED"), true), Some(Some(Refused::Unconfirmed)));
        assert_eq!(refused(State::Withdrawn, None, true), Some(Some(Refused::Withdrawn)));
        assert_eq!(refused(State::Paused, Some("SET_ASIDE"), true), Some(Some(Refused::SetAside)));
        // Something new, or nothing: no answer.
        assert_eq!((refused(State::Paused, Some("ANOTHER"), true), refused(State::Paused, None, true)), (None, None));
        let unknown = granted(told(State::Unknown, Some("GRANT_UNKNOWN")), true).unwrap();
        assert_eq!((unknown.refused, unknown.target), (Some(Refused::Unknown), None));
        assert_eq!(granted(told(State::Valid, None), true).unwrap().target.unwrap(), Target { consumer: "a".into(), provider: "b".into(), interface: RECEIVER.into(), major: 1,
            destination: "d".into(), directions: vec!["call".into(), "return".into()] });
    }

    #[test]
    fn one_wrong_id_stops_no_other_grant() {
        let (one, two) = ("10000000-0000-4000-8000-000000000001", "10000000-0000-4000-8000-00000000000a");
        let grants: Vec<(String, String)> = [two, "grant-1", one, "", "00000000-0000-0000-0000-000000000000", "10000000-0000-4000-8000-00000000000A", "1000000000004000800000000000000a", one]
            .iter().enumerate().map(|(at, id)| (format!("org-{at}"), id.to_string())).collect();
        assert_eq!(askable(&grants), [one, two]);
        assert!(askable(&grants[1..2]).is_empty());
    }

    #[test]
    fn an_error_keeps_what_may_be_done_after_it() {
        let error = |kind, pause| failed(ServiceError { kind, code: "CODE".into(), retry_after: pause });
        assert_eq!(error(Kind::Retry, Some(Duration::from_millis(200))), Failed::Retry { after: Some(1) });
        assert_eq!(error(Kind::Retry, None), Failed::Retry { after: None });
        assert_eq!(error(Kind::Unavailable, None), Failed::Unavailable { code: "CODE".into() });
        assert_eq!(error(Kind::Refused, None), Failed::Refused { code: "CODE".into() });
        assert_eq!(error(Kind::Unknown, None), Failed::Unknown);
    }

    #[test]
    fn a_member_is_no_caller_of_these_routes() {
        let call = |caller| ServiceCall { call_id: "c".into(), depth: 1, organization_id: "o".into(), caller_plugin_id: "p".into(), interface: RECEIVER.into(), major: 1, caller, valid_until: Instant::now() };
        assert_eq!(caller(call(services::Caller::Member("m".into()))).unwrap_err(), denied());
        let known = caller(call(services::Caller::Grant { grant_id: "g".into(), revision: 2, destination_id: "d".into(), direction: Direction::Return })).unwrap();
        assert_eq!((known.organization.as_str(), known.plugin.as_str(), known.grant.as_str(), known.destination.as_str(), known.direction.as_str()), ("o", "p", "g", "d", "return"));
    }
}
