//! Whether Mail may work for a route now. A route has the platform's grant from Mail to one receiver and one destination.
//! It is asked about before a mailbox is synchronized, again before each lasting effect, and while long work runs, so work ends
//! within 5 seconds of a withdrawal. Without an answer Mail stops too, but records nothing.
//!
//! Every answer also says what the grant is for. If that is not what the route says, the grant counts as refused: a
//! confirmation for one destination never carries mail to another.

use std::{collections::{HashMap, HashSet}, time::Duration};
use uuid::Uuid;
use crate::{App, PLUGIN, accounts::Account, net::Failure};
use super::platform::{self, Grant, RECEIVER};

/// Why the platform says no, or Mail itself (`Mismatch`). A withdrawn or unknown grant never becomes valid again; the others can.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused { Unconfirmed, Withdrawn, Unknown, MailInactive, ReceiverInactive, InterfaceUnavailable, NotSelected, SetAside, Mismatch }

impl Refused {
    /// The platform's own names.
    pub const fn code(self) -> &'static str {
        match self {
            Refused::Unconfirmed => "NOT_CONFIRMED",
            Refused::Withdrawn => "GRANT_WITHDRAWN",
            Refused::Unknown => "GRANT_UNKNOWN",
            Refused::MailInactive => "CONSUMER_INACTIVE",
            Refused::ReceiverInactive => "PROVIDER_INACTIVE",
            Refused::InterfaceUnavailable => "INTERFACE_UNAVAILABLE",
            Refused::NotSelected => "PROVIDER_NOT_SELECTED",
            Refused::SetAside => "SET_ASIDE",
            Refused::Mismatch => "GRANT_MISMATCH",
        }
    }

    pub fn named(code: &str) -> Option<Refused> {
        use Refused::*;
        [Unconfirmed, Withdrawn, Unknown, MailInactive, ReceiverInactive, InterfaceUnavailable, NotSelected, SetAside].into_iter().find(|why| why.code() == code)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer { Valid, No(Refused), Unanswered }

/// How long one question may take, and how often it is asked while long work runs. With the statements to the database
/// (`LOOK`) less than 5 seconds.
const QUESTION: Duration = Duration::from_secs(2);
const EVERY: Duration = Duration::from_secs(2);
const LOOK: Duration = Duration::from_millis(2500);
/// Grants in one question, which is the platform's limit.
const TOGETHER: usize = 100;

/// What a route says about its grant.
#[derive(sqlx::FromRow, Clone, Debug)]
pub struct Asked { pub organization: String, pub id: Uuid, pub account_id: Option<Uuid>, pub grant_id: String, pub provider: String, pub interface_major: i32, pub destination: String }
const ASKED: &str = "organization, id, account_id, grant_id, provider, interface_major, destination";

/// Whether the grant is valid, and for exactly this. Mail also has to give the receiver the parts of a message, so both
/// directions are needed.
pub fn compare(grant: &Grant, provider: &str, major: i32, destination: &str) -> Answer {
    let fits = grant.target.as_ref().map(|t| t.consumer == PLUGIN && t.provider == provider && t.interface == RECEIVER && t.major == major && t.destination == destination
        && ["call", "return"].iter().all(|direction| t.directions.iter().any(|d| d == direction)));
    match (grant.refused, fits) {
        (Some(why @ (Refused::Unknown | Refused::Withdrawn)), _) => Answer::No(why),
        (_, Some(false)) => Answer::No(Refused::Mismatch),
        (Some(why), Some(true)) => Answer::No(why),
        (None, Some(true)) => Answer::Valid,
        // A grant whose purpose the platform does not say.
        (_, None) => Answer::Unanswered,
    }
}

/// Whether the routes may work now, in their order. What the platform said is shown on each route.
pub async fn allowed(app: &App, routes: &[Asked]) -> Result<Vec<Answer>, sqlx::Error> {
    let mut answers = Vec::with_capacity(routes.len());
    for some in routes.chunks(TOGETHER) {
        let grants: Vec<(String, String)> = some.iter().map(|r| (r.organization.clone(), r.grant_id.clone())).collect::<HashSet<_>>().into_iter().collect();
        let states: HashMap<(String, String), Grant> = tokio::time::timeout(QUESTION, platform::states(app, &grants)).await.ok().flatten().unwrap_or_default();
        for route in some {
            let answer = states.get(&(route.organization.clone(), route.grant_id.clone())).map_or(Answer::Unanswered, |grant| compare(grant, &route.provider, route.interface_major, &route.destination));
            record(app, route, answer).await?;
            answers.push(answer);
        }
    }
    Ok(answers)
}

async fn record(app: &App, route: &Asked, answer: Answer) -> Result<(), sqlx::Error> {
    let code = match answer { Answer::Valid => None, Answer::No(why) => Some(why.code()), Answer::Unanswered => return Ok(()) };
    // Only for the grant and the destination that were asked about: the route may have others meanwhile.
    sqlx::query("UPDATE mail_route SET blocked_code=$6, blocked_since=CASE WHEN $6::text IS NULL THEN NULL ELSE coalesce(blocked_since, clock_timestamp()) END
        WHERE organization=$1 AND id=$2 AND grant_id=$3 AND provider=$4 AND destination=$5 AND blocked_code IS DISTINCT FROM $6")
        .bind(&route.organization).bind(route.id).bind(&route.grant_id).bind(&route.provider).bind(&route.destination).bind(code).execute(&app.db).await?;
    if answer == Answer::Valid { super::state::release(&app.db, &route.organization, route.id, &route.grant_id).await?; }
    Ok(())
}

/// The organizations' mailboxes with due work that may be synchronized now. `due` is a condition on `account`.
pub async fn admit(app: &App, due: &str) -> Result<Vec<Uuid>, sqlx::Error> {
    // In no order, so that none is always behind others whose question has no answer.
    let routes: Vec<Asked> = sqlx::query_as(&format!("SELECT {ASKED} FROM mail_route
        WHERE state='active' AND account_id IN (SELECT id FROM account WHERE owner='organization' AND {due}) ORDER BY random() LIMIT {TOGETHER}")).fetch_all(&app.db).await?;
    let answers = allowed(app, &routes).await?;
    Ok(routes.iter().zip(answers).filter(|(_, answer)| *answer == Answer::Valid).filter_map(|(route, _)| route.account_id).collect())
}

/// Ask again about routes whose deliveries wait for authority.
pub async fn revive(app: &App) -> Result<(), sqlx::Error> {
    let routes: Vec<Asked> = sqlx::query_as(&format!("SELECT {ASKED} FROM mail_route WHERE state='active' AND blocked_code IS NOT NULL ORDER BY random() LIMIT {TOGETHER}")).fetch_all(&app.db).await?;
    allowed(app, &routes).await.map(drop)
}

/// Whether this mailbox of an organization may be used now: only for a route that is active and whose grant is valid.
pub async fn source(app: &App, account: &Account) -> bool {
    let route: Result<Option<Asked>, _> = sqlx::query_as(&format!("SELECT {ASKED} FROM mail_route WHERE organization=$1 AND account_id=$2 AND state='active'"))
        .bind(&account.organization).bind(account.id).fetch_optional(&app.db).await;
    let Ok(Some(route)) = route else { return false };
    allowed(app, &[route]).await.is_ok_and(|answers| answers == [Answer::Valid])
}

/// Long work for an organization's mailbox. It is dropped, with its connection, when the authority ends or nobody can say in
/// time whether it did.
pub async fn during<T>(app: &App, account: &Account, work: impl Future<Output = Result<T, Failure>>) -> Result<T, Failure> {
    if !source(app, account).await { return Err(Failure::Access) }
    let lost = async { loop { tokio::time::sleep(EVERY).await; if !tokio::time::timeout(LOOK, source(app, account)).await.unwrap_or(false) { return } } };
    tokio::select! { result = work => result, _ = lost => Err(Failure::Access) }
}
