//! Current group membership through the scoped Authorization contract
//! (`POST /api/v1/authorization/group-membership/check`).
//!
//! Mail asks only about group IDs that have grants on other members' accounts in this organization,
//! using the same Gateway route delegation that authorized the request. Matches apply to this request
//! only. Any failure leaves group-derived access unavailable while owner, organization and individual
//! access keep working.

use fuzzypeanut_sdk::{AuthorizationCheck, Error, ResourceReference};
use axum::http::Method;
use serde::Deserialize;
use serde_json::json;
use crate::{ACTION, App, Actor, Fault};

const PATH: &str = "/api/v1/authorization/group-membership/check";
/// The contract accepts at most 32 group IDs per check; Mail bounds grants per organization to match.
pub const MAX_GROUPS: i64 = 32;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Decision { matched_group_ids: Vec<String> }

pub enum Outcome { Matched(Vec<String>), NotAdmitted, Unavailable }

pub async fn check(app: &App, who: &Actor, resource: &ResourceReference, proof: &str, groups: &[String]) -> Outcome {
    let request = json!({"check": AuthorizationCheck {
        organization_id: who.organization.clone(), action: ACTION.into(), resource: resource.clone(),
    }, "groupIds": groups});
    match app.authorization.request::<Decision>(Method::POST, PATH, proof, Some(&request), None).await {
        Ok(decision) => Outcome::Matched(decision.matched_group_ids.into_iter().filter(|g| groups.contains(g)).collect()),
        Err(Error::Api { status: 403, .. }) => Outcome::NotAdmitted,
        Err(error) => {
            let status = match &error { Error::Api { status, .. } => *status, _ => 0 };
            eprintln!("group membership check unavailable (status {status})");
            Outcome::Unavailable
        }
    }
}

pub async fn current(app: &App, who: &Actor, resource: &ResourceReference, proof: &str) -> Result<Vec<String>, Fault> {
    let candidates: Vec<String> = sqlx::query_scalar("SELECT DISTINCT g.group_id FROM account_group_grant g
        JOIN account a ON a.id=g.account_id WHERE a.organization=$1 AND a.actor<>$2 ORDER BY 1 LIMIT $3")
        .bind(&who.organization).bind(who.id).bind(MAX_GROUPS).fetch_all(&app.db).await?;
    if candidates.is_empty() { return Ok(Vec::new()) }
    Ok(match check(app, who, resource, proof, &candidates).await { Outcome::Matched(groups) => groups, _ => Vec::new() })
}
