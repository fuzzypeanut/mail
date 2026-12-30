//! New mail of an organization's own mailbox goes to an installed application (PRD 0099).
//!
//! - `mailbox`: the mailbox that an administrator connects for the organization. No member owns it.
//! - `authority`: whether Mail may work for a route now. It is the platform's grant for one receiver and destination, never a
//!   member's access.
//! - `intake`: part of the synchronization. Mail's own copy of a message and its delivery are stored in one transaction.
//! - `state`: routes and deliveries, and every change between their states.
//! - `platform`: the calls between applications of the platform (PRD 0100). The only place that knows how they are made.
//! - `envelope`: what the receiver gets of a message. `deliver`: the worker that gives it. `parts`: the receiver reads the rest.
//! - `outbound`: an application sends from an organization's mailbox, through the queue of `send`.
//! - `http`: what an administrator sees and does. Metadata only, never the content of a message.
//!
//! All of it needs the platform's application services (PRD 0100). Where the platform gives Mail no address for them, no route can
//! be activated, and nothing is synchronized, taken, delivered or sent.

pub mod authority;
pub mod deliver;
pub mod envelope;
pub mod http;
pub mod intake;
pub mod mailbox;
pub mod outbound;
pub mod parts;
pub mod platform;
pub mod state;
#[cfg(test)]
mod tests;

use axum::http::{HeaderMap, StatusCode};
use fuzzypeanut_sdk::ResourceReference;
use uuid::Uuid;
use crate::{Actor, App, DENIED, Fault, PLUGIN, UNAVAILABLE, bearer, claimed};

/// The permission of the administrators of routes. It is separate from the one for using Mail.
pub const ACTION: &str = "org.fuzzypeanut.mail.routing";
/// Whose an organization's mailbox is: nobody's. The database lets no member have this ID.
pub const NOBODY: Uuid = Uuid::nil();

/// The administrator of a request. Authorization is asked about the route for administrators and its own permission, on every
/// request. It is no evidence that this person uses Mail, so nothing is recorded in `actor_access`.
pub async fn administrator(app: &App, headers: &HeaderMap) -> Result<Actor, Fault> { administrator_at(app, headers, "routing").await }

/// The same for a request that the Gateway carries on another route of the manifest: the delegation names that route.
pub async fn administrator_at(app: &App, headers: &HeaderMap, route: &str) -> Result<Actor, Fault> {
    let token = bearer(headers)?;
    let claims = claimed(token)?;
    let resource = ResourceReference { organization_id: claims.organization_id.clone(), owner: PLUGIN.into(), resource_type: "platform.route".into(),
        id: route.into(), capability_version: "1.0.0".into() };
    match app.authorization.authorization(ACTION, &resource, token).await {
        Ok(true) => Ok(Actor { organization: claims.organization_id, id: claims.sub, groups: Vec::new() }),
        Ok(false) | Err(fuzzypeanut_sdk::Error::Api { status: 401 | 403, .. }) => Err(DENIED),
        Err(_) => Err(UNAVAILABLE),
    }
}

/// An audit record of work that Mail did by itself.
pub async fn audit(db: impl sqlx::PgExecutor<'_>, organization: &str, action: &str, target: Uuid, outcome: &str) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO mail_audit (organization,actor,action,target,outcome) VALUES ($1,NULL,$2,$3,$4)")
        .bind(organization).bind(action).bind(target).bind(outcome).execute(db).await?;
    Ok(())
}

pub const fn conflict(code: &'static str, message: &'static str) -> Fault { Fault(StatusCode::CONFLICT, code, message) }
