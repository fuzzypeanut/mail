//! The receiver of a delivery reads its text, HTML and attachments (return operation readDeliveryPart of fp.mail.receiver).
//!
//! No member asks here. The platform says who calls and with which grant, and only a delivery that was sent under this very
//! grant is there for the caller. Everything else is unknown, without saying why.

use std::sync::Arc;
use axum::{body::Body, extract::{OriginalUri, Path, State}, http::{HeaderMap, StatusCode, header}, response::{IntoResponse, Response}};
use serde_json::json;
use uuid::Uuid;
use crate::{App, Fault, PREFIX, content, html, single};
use super::{authority, envelope, platform::{self, Failed, MAJOR, RECEIVER}};

/// The route that Mail's manifest names for return operations.
pub const ROUTE: &str = "/receiver";
const MOST: usize = 2 * 1024 * 1024;

fn problem(status: StatusCode, code: &str) -> Response { (status, axum::Json(json!({"code": code}))).into_response() }

/// `offset` and `length`, each once and nothing else.
fn range(query: &str) -> Option<(usize, usize)> {
    let mut found = [None; 2];
    for pair in query.split('&') {
        let (name, value) = pair.split_once('=')?;
        let at = ["offset", "length"].iter().position(|known| *known == name)?;
        if !value.bytes().all(|b| b.is_ascii_digit()) || found[at].replace(value.parse::<usize>().ok()?).is_some() { return None }
    }
    let [Some(offset), Some(length)] = found else { return None };
    (1..=MOST).contains(&length).then_some((offset, length))
}

pub async fn read(State(app): State<Arc<App>>, headers: HeaderMap, OriginalUri(uri): OriginalUri, Path((delivery, part)): Path<(String, String)>) -> Response {
    let unknown = || problem(StatusCode::NOT_FOUND, "PART_UNKNOWN");
    let Some(token) = single(&headers, "x-fp-service-call") else { return problem(StatusCode::FORBIDDEN, "CALL_DENIED") };
    let Some(operation) = uri.path_and_query().and_then(|all| all.as_str().strip_prefix(PREFIX)).and_then(|rest| rest.strip_prefix(ROUTE)) else { return unknown() };
    let caller = match platform::verify(&app, token, "GET", operation, b"", platform::authorization(&headers)).await {
        Ok(caller) => caller,
        Err(Failed::Refused { .. }) => return problem(StatusCode::FORBIDDEN, "CALL_DENIED"),
        Err(_) => return Fault::into_response(crate::UNAVAILABLE),
    };
    if (caller.interface.as_str(), caller.major, caller.direction.as_str()) != (RECEIVER, MAJOR, "return") { return problem(StatusCode::FORBIDDEN, "CALL_DENIED") }
    let Some((offset, length)) = range(uri.query().unwrap_or_default()) else { return problem(StatusCode::RANGE_NOT_SATISFIABLE, "RANGE_INVALID") };
    let Ok(delivery) = Uuid::parse_str(&delivery) else { return unknown() };
    // Sent at least once: `attempts` starts again when an administrator repeats a delivery, `tried` does not.
    let found: Result<Option<(Uuid, Uuid, bool, bool, i32)>, _> = sqlx::query_as("SELECT d.message, d.route_id, d.attachments, m.raw IS NOT NULL AND d.status<>'discarded', m.size
        FROM route_delivery d JOIN routed_message m ON m.organization=d.organization AND m.id=d.message
        WHERE d.organization=$1 AND d.id=$2 AND d.grant_id=$3 AND d.provider=$4 AND d.interface_major=$5 AND d.destination=$6 AND (d.tried OR d.attempts > 0)")
        .bind(&caller.organization).bind(delivery).bind(&caller.grant).bind(&caller.plugin).bind(caller.major).bind(&caller.destination).fetch_optional(&app.db).await;
    let (message, route, attachments, size) = match found {
        Ok(Some((message, route, attachments, true, size))) => (message, route, attachments, size.max(0) as usize),
        Ok(Some(_)) => return problem(StatusCode::GONE, "PART_REMOVED"),
        Ok(None) => return unknown(),
        Err(_) => return crate::UNAVAILABLE.into_response(),
    };
    let bytes = async {
        let space = content::reading(route, size).await?;
        let raw = content::read(&mut *app.db.acquire().await?, "routed_message", "raw", message).await?;
        let Some(raw) = raw else { return Ok(None) };
        let bytes = html::apart(route, move || { let _space = space; envelope::part(&raw, &part, attachments).map(|bytes| {
            let total = bytes.len();
            let end = total.min(offset.saturating_add(length));
            (bytes.get(offset..end).map(<[u8]>::to_vec), total)
        }) }).await?;
        Ok::<_, Fault>(Some(bytes))
    }.await;
    // Preparing the part can take longer than the answer about the caller may be relied on.
    if std::time::Instant::now() >= caller.until && !authority::still(&app, &caller).await { return Fault::into_response(crate::UNAVAILABLE) }
    match bytes {
        Err(fault) => fault.into_response(),
        Ok(None) => problem(StatusCode::GONE, "PART_REMOVED"),
        Ok(Some(None)) => unknown(),
        // An empty part has no byte that a range could name.
        Ok(Some(Some((Some(bytes), total)))) if !bytes.is_empty() => {
            let range = format!("bytes {offset}-{}/{total}", offset + bytes.len() - 1);
            (StatusCode::OK, [(header::CONTENT_TYPE, "application/octet-stream".to_owned()), (header::CONTENT_RANGE, range), (header::CACHE_CONTROL, "no-store".to_owned()),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_owned())], Body::from(bytes)).into_response()
        }
        Ok(Some(Some(_))) => problem(StatusCode::RANGE_NOT_SATISFIABLE, "RANGE_INVALID"),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_range_is_two_numbers() {
        use super::range;
        assert_eq!(range("offset=0&length=2097152"), Some((0, 2097152)));
        assert_eq!(range("length=1&offset=5"), Some((5, 1)));
        for wrong in ["", "offset=0", "offset=0&length=0", "offset=0&length=2097153", "offset=-1&length=1", "offset=+1&length=1", "offset=0&length=1&length=2", "offset=0&length=1&x=1", "offset=0&length=99999999999999999999999"] {
            assert_eq!(range(wrong), None, "{wrong}");
        }
    }
}
