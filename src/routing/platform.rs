//! The calls between applications (the platform's contracts/services/v1.md), as far as Mail needs them: what a grant is for and
//! whether it is valid, a call to the receiver of a route, and who calls Mail.
//!
//! The Rust SDK is to give these three functions (platform PRD 0100). It does not have them yet, so in the program there is no
//! answer, nobody is called and no caller is accepted. Tests give the answers themselves; `cfg(test)` keeps that out of the
//! program.

use std::{collections::HashMap, time::Instant};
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
#[cfg_attr(not(test), allow(dead_code, reason = "the SDK will give these answers"))]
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

/// The Authorization header for `verify`. Two of them are not none.
pub fn authorization(headers: &axum::http::HeaderMap) -> Option<&str> {
    headers.contains_key(axum::http::header::AUTHORIZATION).then(|| crate::single(headers, "authorization").unwrap_or_default())
}

/// The state of up to 100 grants of Mail. None without an answer. The organization only tells the tests apart: the platform
/// takes it from Mail's key.
#[cfg(not(test))]
pub async fn states(_app: &App, _grants: &[(String, String)]) -> Option<HashMap<(String, String), Grant>> { None }

/// One request to the receiver of a grant. Never repeated here.
#[cfg(not(test))]
pub async fn call(_app: &App, _organization: &str, _grant: &str, _method: &str, _operation: &str, _body: Vec<u8>) -> Result<Answer, Failed> {
    Err(Failed::Retry { after: None })
}

/// Who sent this request to Mail. Before anything is read. The token works once. `authorization` is the header of that name: a
/// call with a grant has none.
#[cfg(not(test))]
pub async fn verify(_app: &App, _token: &str, _method: &str, _operation: &str, _body: &[u8], _authorization: Option<&str>) -> Result<Caller, Failed> {
    Err(Failed::Retry { after: None })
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
        let (m, o, mut caller) = CALLERS.lock().unwrap().remove(token).ok_or(refused.clone())?;
        if authorization.is_some() { return Err(refused) }
        caller.until = Instant::now() + std::time::Duration::from_secs(4);
        if (m.as_str(), o.as_str()) == (method, operation) { Ok(caller) } else { Err(refused) }
    }
}
