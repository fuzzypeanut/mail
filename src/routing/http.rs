//! Routes and deliveries for an administrator. Every answer is metadata: no subject, address or content of a message.
//!
//! The grant for a route is requested in the administrator's browser, with their own right at the platform, and confirmed in the
//! Administrative Shell. Mail only learns its ID, and asks the platform what it is for.

use std::sync::Arc;
use axum::{Json, body::Bytes, extract::{Query, State}, http::{HeaderMap, StatusCode}, response::IntoResponse};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use uuid::Uuid;
use crate::{App, Fault, INVALID, MISSING, PLUGIN, Reply, UNAVAILABLE, accounts::{self, Account}, audit, body, if_match, ok};
use super::{administrator, authority::{self, Answer, Refused}, conflict, envelope, intake, mailbox::Target, platform, state::{self, Beginning, ROUTE, Route, Wanted}};

fn shown(route: &Route) -> Value {
    json!({"id": route.id, "revision": route.revision, "mailbox": route.account_id, "provider": route.provider, "interfaceMajor": route.interface_major,
        "destination": route.destination, "mailboxCopy": route.mailbox_copy, "attachments": route.attachments, "state": route.state,
        "blockedCode": route.blocked_code, "intakeCode": route.intake_code, "checkedAt": route.checked_at, "lastSuccessAt": route.last_success_at,
        "activatedAt": route.activated_at})
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Choice { provider: String, interface_major: i32, destination: String, mailbox_copy: bool, attachments: bool }

impl Choice {
    /// The platform checks receiver and destination when it makes the grant. This is only what they may look like.
    fn checked(self) -> Result<Wanted, Fault> {
        let provider = (3..=200).contains(&self.provider.len()) && self.provider.as_bytes()[0].is_ascii_alphanumeric() && self.provider != PLUGIN
            && self.provider.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b".-".contains(&b));
        let destination = (1..=128).contains(&self.destination.len()) && self.destination.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b));
        if !provider || !destination || self.interface_major != platform::MAJOR { return Err(INVALID) }
        Ok(Wanted { provider: self.provider, interface_major: self.interface_major, destination: self.destination, mailbox_copy: self.mailbox_copy, attachments: self.attachments })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct New { mailbox: Uuid, route: Choice }

/// The routes with the number of their deliveries in each state.
pub async fn routes(State(app): State<Arc<App>>, headers: HeaderMap) -> Reply {
    let who = administrator(&app, &headers).await?;
    let routes: Vec<Route> = sqlx::query_as(&format!("SELECT {ROUTE} FROM mail_route WHERE organization=$1 AND state<>'removed' ORDER BY created_at, id"))
        .bind(&who.organization).fetch_all(&app.db).await?;
    let counted: Vec<(Uuid, String, i64)> = sqlx::query_as("SELECT route_id, status, count(*) FROM route_delivery WHERE organization=$1 GROUP BY route_id, status")
        .bind(&who.organization).fetch_all(&app.db).await?;
    let items: Vec<Value> = routes.iter().map(|route| {
        let mut item = shown(route);
        item["deliveries"] = counted.iter().filter(|(of, ..)| *of == route.id).map(|(_, status, count)| (status.clone(), json!(count))).collect::<serde_json::Map<_, _>>().into();
        item
    }).collect();
    ok(json!({"items": items}))
}

pub async fn create(State(app): State<Arc<App>>, headers: HeaderMap, bytes: Bytes) -> Reply {
    let who = administrator(&app, &headers).await?;
    let new: New = body(&headers, &bytes)?;
    let wanted = new.route.checked()?;
    let mut tx = app.db.begin().await?;
    let mailbox: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM account WHERE organization=$1 AND id=$2 AND owner='organization')")
        .bind(&who.organization).bind(new.mailbox).fetch_one(&mut *tx).await?;
    if !mailbox { return Err(MISSING) }
    let route: Option<Route> = sqlx::query_as(&format!("INSERT INTO mail_route (organization,id,account_id,provider,interface_major,destination,mailbox_copy,attachments)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT (account_id) DO NOTHING RETURNING {ROUTE}"))
        .bind(&who.organization).bind(Uuid::new_v4()).bind(new.mailbox).bind(&wanted.provider).bind(wanted.interface_major).bind(&wanted.destination)
        .bind(wanted.mailbox_copy).bind(wanted.attachments).fetch_optional(&mut *tx).await?;
    let route = route.ok_or(conflict("ROUTE_EXISTS", "This mailbox already has a route."))?;
    audit(&mut *tx, &who, "route.create", Some(route.id), "success").await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(shown(&route))).into_response())
}

pub async fn update(State(app): State<Arc<App>>, headers: HeaderMap, Query(target): Query<Target>, bytes: Bytes) -> Reply {
    let who = administrator(&app, &headers).await?;
    let revision = if_match(&headers)?;
    let choice: Choice = body(&headers, &bytes)?;
    ok(shown(&state::change(&app.db, &who, target.id, revision, &choice.checked()?).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Removal { id: Uuid, #[serde(default)] discard: bool }

pub async fn remove(State(app): State<Arc<App>>, headers: HeaderMap, Query(removal): Query<Removal>) -> Reply {
    let who = administrator(&app, &headers).await?;
    state::remove(&app.db, &who, removal.id, if_match(&headers)?, removal.discard).await?;
    ok(json!({"deleted": true}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Activation { grant: Uuid }

/// Activate a route with a grant for exactly its receiver and destination. One that nobody has confirmed yet will do: the route
/// then waits for the confirmation. New mail counts from now on.
pub async fn activate(State(app): State<Arc<App>>, headers: HeaderMap, Query(target): Query<Target>, bytes: Bytes) -> Reply {
    let who = administrator(&app, &headers).await?;
    let (revision, activation): (i64, Activation) = (if_match(&headers)?, body(&headers, &bytes)?);
    let route = state::locked(&mut *app.db.begin().await?, &who, target.id, revision).await?;
    let grant = activation.grant.to_string();
    let asked = (who.organization.clone(), grant.clone());
    let states = tokio::time::timeout(std::time::Duration::from_secs(4), platform::states(&app, std::slice::from_ref(&asked))).await.ok().flatten().ok_or(UNAVAILABLE)?;
    let waits = match states.get(&asked).map_or(Answer::Unanswered, |state| authority::compare(state, &route.provider, route.interface_major, &route.destination)) {
        Answer::Valid => None,
        Answer::No(why @ Refused::Unconfirmed) => Some(why),
        Answer::No(Refused::Mismatch) => return Err(conflict("GRANT_MISMATCH", "This connection is for another application or destination.")),
        Answer::No(why) => return Err(conflict(why.code(), "This connection can't be used now.")),
        Answer::Unanswered => return Err(UNAVAILABLE),
    };
    let beginning = match (route.state.as_str(), route.from_uidvalidity, route.from_uid) {
        ("active" | "paused", Some(uidvalidity), Some(uid)) => Beginning { uidvalidity, uid },
        _ => {
            let account: Account = sqlx::query_as(&format!("SELECT {} FROM account WHERE organization=$1 AND id=$2", accounts::COLUMNS))
                .bind(&who.organization).bind(route.account_id).fetch_optional(&app.db).await?.ok_or(MISSING)?;
            let mut connection = accounts::connect_imap(&app, &account).await.map_err(Fault::server)?;
            intake::beginning(&mut connection).await.map_err(Fault::server)?
        }
    };
    // The revision was read before the questions. It is compared again with the change.
    let route = state::activate(&app.db, &who, target.id, revision, &grant, beginning, waits).await?;
    app.wake.notify_waiters();
    ok(shown(&route))
}

/// Send a synthetic message through an active route.
pub async fn test(State(app): State<Arc<App>>, headers: HeaderMap, Query(target): Query<Target>) -> Reply {
    let who = administrator(&app, &headers).await?;
    let delivery = state::test(&app.db, &who, target.id, envelope::synthetic).await?;
    app.wake.notify_waiters();
    ok(json!({"delivery": delivery}))
}

pub async fn pause(State(app): State<Arc<App>>, headers: HeaderMap, Query(target): Query<Target>) -> Reply {
    let who = administrator(&app, &headers).await?;
    ok(shown(&state::pause(&app.db, &who, target.id, if_match(&headers)?).await?))
}

pub async fn resume(State(app): State<Arc<App>>, headers: HeaderMap, Query(target): Query<Target>) -> Reply {
    let who = administrator(&app, &headers).await?;
    let route = state::resume(&app.db, &who, target.id, if_match(&headers)?).await?;
    app.wake.notify_waiters();
    ok(shown(&route))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listing { route: Uuid, #[serde(default)] status: Option<String>, #[serde(default)] before: Option<Uuid>, #[serde(default)] limit: Option<i64> }

/// The deliveries of a route, newest first. `before` is the last one of the page before.
pub async fn deliveries(State(app): State<Arc<App>>, headers: HeaderMap, Query(listing): Query<Listing>) -> Reply {
    let who = administrator(&app, &headers).await?;
    let limit = listing.limit.unwrap_or(50);
    if !(1..=100).contains(&limit) { return Err(INVALID) }
    if listing.status.as_deref().is_some_and(|s| !["held", "queued", "sending", "accepted", "failed", "discarded"].contains(&s)) { return Err(INVALID) }
    let mut rows = sqlx::query("SELECT d.id, d.status, d.hold_code, d.error_code, d.attempts, d.not_before, d.provider, d.destination, d.reference, d.replaces, d.created_at, d.updated_at,
            m.size, m.raw IS NOT NULL AS content, m.test
        FROM route_delivery d JOIN routed_message m ON m.organization=d.organization AND m.id=d.message
        WHERE d.organization=$1 AND d.route_id=$2 AND ($3::text IS NULL OR d.status=$3)
          AND ($4::uuid IS NULL OR (d.created_at, d.id) < (SELECT b.created_at, b.id FROM route_delivery b WHERE b.organization=$1 AND b.id=$4))
        ORDER BY d.created_at DESC, d.id DESC LIMIT $5")
        .bind(&who.organization).bind(listing.route).bind(&listing.status).bind(listing.before).bind(limit + 1).fetch_all(&app.db).await?;
    let more = rows.len() as i64 > limit;
    rows.truncate(limit as usize);
    type Time = chrono::DateTime<chrono::Utc>;
    let items: Vec<Value> = rows.iter().map(|row| json!({
        "id": row.get::<Uuid, _>("id"), "status": row.get::<String, _>("status"), "holdCode": row.get::<Option<String>, _>("hold_code"),
        "errorCode": row.get::<Option<String>, _>("error_code"), "attempts": row.get::<i32, _>("attempts"), "nextAttemptAt": row.get::<Time, _>("not_before"),
        "provider": row.get::<String, _>("provider"), "destination": row.get::<String, _>("destination"), "reference": row.get::<Option<String>, _>("reference"),
        "replaces": row.get::<Option<Uuid>, _>("replaces"), "size": row.get::<i32, _>("size"), "contentAvailable": row.get::<bool, _>("content"), "test": row.get::<bool, _>("test"),
        "takenAt": row.get::<Time, _>("created_at"), "changedAt": row.get::<Time, _>("updated_at")})).collect();
    let next = if more { rows.last().map(|row| row.get::<Uuid, _>("id")) } else { None };
    ok(json!({"items": items, "next": next}))
}

/// What an administrator decides about one delivery. `confirmDuplicate`: the application may get the message twice.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Decision { delivery: Uuid, #[serde(default)] confirm_duplicate: bool }

pub async fn repeat(State(app): State<Arc<App>>, headers: HeaderMap, bytes: Bytes) -> Reply {
    let who = administrator(&app, &headers).await?;
    let decision: Decision = body(&headers, &bytes)?;
    state::repeat(&app.db, &who, decision.delivery, decision.confirm_duplicate).await?;
    app.wake.notify_waiters();
    ok(json!({"delivery": decision.delivery}))
}

pub async fn reassign(State(app): State<Arc<App>>, headers: HeaderMap, bytes: Bytes) -> Reply {
    let who = administrator(&app, &headers).await?;
    let decision: Decision = body(&headers, &bytes)?;
    ok(json!({"delivery": state::reassign(&app.db, &who, decision.delivery, decision.confirm_duplicate).await?}))
}

pub async fn discard(State(app): State<Arc<App>>, headers: HeaderMap, bytes: Bytes) -> Reply {
    let who = administrator(&app, &headers).await?;
    let decision: Decision = body(&headers, &bytes)?;
    state::discard(&app.db, &who, decision.delivery).await?;
    ok(json!({"delivery": decision.delivery}))
}
