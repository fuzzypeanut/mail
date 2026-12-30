//! Whether Mail may work for a route now. A route has the platform's grant from Mail to one receiver and one destination.
//! It is asked about before a mailbox is synchronized, again before each lasting effect, and while long work runs, so work ends
//! within 5 seconds of a withdrawal. Without an answer Mail stops too, but records nothing.
#![cfg_attr(not(test), allow(dead_code, reason = "the platform's grants of PRD 0100 will give these answers"))]

use std::time::Duration;
use uuid::Uuid;
use crate::{App, accounts::Account, net::Failure};

/// Why the platform says no. A withdrawn or unknown grant never becomes valid again; the others can.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused { Unconfirmed, Withdrawn, Unknown, MailInactive, ReceiverInactive, InterfaceUnavailable, SetAside }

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
            Refused::SetAside => "SET_ASIDE",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer { Valid, No(Refused), Unanswered }

/// How long one question may take, and how often it is asked while long work runs. Together less than 5 seconds.
const QUESTION: Duration = Duration::from_secs(2);
const EVERY: Duration = Duration::from_secs(2);
/// Questions at once when mailboxes are due.
const TOGETHER: usize = 8;

/// What the platform says about a grant of this organization.
///
/// The platform has no such question yet (PRD 0100), so the answer is always missing and no route works. Tests give the
/// answers themselves; `cfg(test)` keeps that out of the program.
#[cfg(not(test))]
async fn ask(_app: &App, _organization: &str, _grant: &str) -> Answer { Answer::Unanswered }

#[cfg(test)]
pub static GIVEN: std::sync::Mutex<std::collections::BTreeMap<(String, String), Answer>> = std::sync::Mutex::new(std::collections::BTreeMap::new());
#[cfg(test)]
async fn ask(_app: &App, organization: &str, grant: &str) -> Answer {
    GIVEN.lock().unwrap().get(&(organization.to_owned(), grant.to_owned())).copied().unwrap_or(Answer::Unanswered)
}

/// Whether the route may work now. What the platform said is shown on the route.
pub async fn allowed(app: &App, organization: &str, route: Uuid, grant: &str) -> Result<Answer, sqlx::Error> {
    let answer = tokio::time::timeout(QUESTION, ask(app, organization, grant)).await.unwrap_or(Answer::Unanswered);
    let code = match answer { Answer::Valid => None, Answer::No(why) => Some(why.code()), Answer::Unanswered => return Ok(answer) };
    // Only for the grant that was asked about: the route may have another one meanwhile.
    sqlx::query("UPDATE mail_route SET blocked_code=$4, blocked_since=CASE WHEN $4::text IS NULL THEN NULL ELSE coalesce(blocked_since, clock_timestamp()) END
        WHERE organization=$1 AND id=$2 AND grant_id=$3 AND blocked_code IS DISTINCT FROM $4")
        .bind(organization).bind(route).bind(grant).bind(code).execute(&app.db).await?;
    if answer == Answer::Valid { super::state::release(&app.db, organization, route, grant).await?; }
    Ok(answer)
}

/// The organizations' mailboxes with due work that may be synchronized now. `due` is a condition on `account`.
pub async fn admit(app: &App, due: &str) -> Result<Vec<Uuid>, sqlx::Error> {
    use futures::StreamExt;
    // In no order, so that none is always behind others whose question has no answer.
    let candidates: Vec<(Uuid, String, Uuid, String)> = sqlx::query_as(&format!("SELECT account_id, organization, id, grant_id FROM mail_route
        WHERE state='active' AND account_id IN (SELECT id FROM account WHERE owner='organization' AND {due}) ORDER BY random()")).fetch_all(&app.db).await?;
    let mut answers = std::pin::pin!(futures::stream::iter(candidates).map(|(account, organization, route, grant)| async move {
        (account, allowed(app, &organization, route, &grant).await)
    }).buffer_unordered(TOGETHER));
    // Members' mailboxes wait for this. What has no answer in time is asked about in the next pass.
    let until = tokio::time::Instant::now() + QUESTION;
    let mut admitted = Vec::new();
    while let Ok(Some((account, answer))) = tokio::time::timeout_at(until, answers.next()).await {
        if answer? == Answer::Valid { admitted.push(account) }
    }
    Ok(admitted)
}

/// Whether this mailbox of an organization may be used now: only for a route that is active and whose grant is valid.
pub async fn source(app: &App, account: &Account) -> bool {
    let route: Result<Option<(Uuid, String)>, _> = sqlx::query_as("SELECT id, grant_id FROM mail_route WHERE organization=$1 AND account_id=$2 AND state='active'")
        .bind(&account.organization).bind(account.id).fetch_optional(&app.db).await;
    let Ok(Some((route, grant))) = route else { return false };
    allowed(app, &account.organization, route, &grant).await.is_ok_and(|answer| answer == Answer::Valid)
}

/// Long work for an organization's mailbox. It is dropped, with its connection, when the authority ends.
pub async fn during<T>(app: &App, account: &Account, work: impl Future<Output = Result<T, Failure>>) -> Result<T, Failure> {
    if !source(app, account).await { return Err(Failure::Access) }
    let lost = async { loop { tokio::time::sleep(EVERY).await; if !source(app, account).await { return } } };
    tokio::select! { result = work => result, _ = lost => Err(Failure::Access) }
}
