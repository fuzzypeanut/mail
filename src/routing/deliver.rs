//! The worker that gives deliveries to their receivers.
//!
//! The platform repeats nothing and neither does this in one attempt: every attempt is a claim of its own, asks again whether
//! the grant is valid and for this receiver and destination, and uses the same delivery ID. The receiver makes one effect of
//! an ID, so an attempt whose answer was lost may be repeated.

use std::{sync::Arc, time::Duration};
use serde::Deserialize;
use tokio::{task::JoinSet, time::Instant};
use uuid::Uuid;
use crate::{App, content, html};
use super::{authority::{self, Answer, Asked, Refused}, envelope::{self, Facts}, platform::{self, Failed}, state::{self, Job, Outcome}};

/// Attempts at the same time in this process. The platform has 6 places for one application, also for its other calls.
const PLACES: usize = 4;
/// The platform ends a call after 20 seconds. This is a little more, so that its answer arrives.
const CALL: Duration = Duration::from_secs(25);
/// Preparing the message and the call. Another worker takes the delivery only after that.
const LEASE: Duration = Duration::from_secs(180);
const PREPARE: Duration = Duration::from_secs(120);
/// How often blocked routes are asked about.
const REVIVE: Duration = Duration::from_secs(30);

pub fn spawn(app: Arc<App>) {
    tokio::spawn(async move {
        let (mut running, mut revived) = (JoinSet::new(), Instant::now());
        loop {
            // As in the synchronization: listen first, so that no wake is missed.
            let woken = app.wake.notified();
            tokio::pin!(woken);
            woken.as_mut().enable();
            if revived.elapsed() >= REVIVE {
                revived = Instant::now();
                if let Err(error) = authority::revive(&app).await { eprintln!("mail routing: {error}") }
            }
            if let Err(error) = pass(&app, PLACES.saturating_sub(running.len()), &mut running).await { eprintln!("mail routing: {error}") }
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                _ = &mut woken => {}
                Some(_) = running.join_next() => {}
            }
        }
    });
}

/// Claim what is due, as far as there are places, and begin with it.
pub async fn pass(app: &Arc<App>, free: usize, running: &mut JoinSet<()>) -> Result<(), sqlx::Error> {
    if free == 0 { return Ok(()) }
    let jobs = state::claim(&app.db, free as i64, LEASE).await?;
    if jobs.is_empty() { return Ok(()) }
    // About each delivery and not only its route: the route may have another destination since.
    let asked: Vec<Asked> = jobs.iter().map(|job| Asked { organization: job.organization.clone(), id: job.route_id, account_id: None, grant_id: job.grant_id.clone(),
        provider: job.provider.clone(), interface_major: job.interface_major, destination: job.destination.clone() }).collect();
    let answers = authority::allowed(app, &asked).await?;
    for (job, answer) in jobs.into_iter().zip(answers) {
        let app = app.clone();
        running.spawn(async move {
            let outcome = match answer {
                Answer::Valid => attempt(&app, &job).await,
                Answer::No(why) => Ok(Outcome::Refused(why)),
                Answer::Unanswered => Ok(Outcome::Unanswered { after: None }),
            };
            // Without the database the claim expires, and the delivery is tried again.
            let settled = match outcome { Ok(outcome) => state::settle(&app.db, &job, &outcome).await.map(drop), Err(error) => Err(error) };
            if let Err(error) = settled { eprintln!("mail routing: a delivery was not recorded: {error}") }
        });
    }
    Ok(())
}

#[derive(sqlx::FromRow)]
struct Stored { size: i32, content: bool, content_digest: Option<Vec<u8>>, route_revision: i64, attachments: bool, taken_at: chrono::DateTime<chrono::Utc>, test: bool, conversation: Option<Uuid>, hops: i32, email: Option<String> }

async fn attempt(app: &App, job: &Job) -> Result<Outcome, sqlx::Error> {
    let stored: Stored = sqlx::query_as("SELECT m.size, m.raw IS NOT NULL AS content, d.content_digest, d.route_revision, d.attachments, m.taken_at, m.test, m.conversation, m.hops, a.email
        FROM route_delivery d JOIN routed_message m ON m.organization=d.organization AND m.id=d.message JOIN mail_route r ON r.organization=d.organization AND r.id=d.route_id
            LEFT JOIN account a ON a.organization=r.organization AND a.id=r.account_id
        WHERE d.organization=$1 AND d.id=$2").bind(&job.organization).bind(job.id).fetch_one(&app.db).await?;
    let (true, Some(digest), Some(address)) = (stored.content, stored.content_digest, stored.email) else { return Ok(Outcome::Held { code: state::UNREADABLE }) };
    let facts = Facts { delivery: job.id, digest, message: job.message, conversation: stored.conversation, route: job.route_id, revision: stored.route_revision, received: stored.taken_at,
        test: stored.test, address, attachments: stored.attachments, hops: stored.hops };
    let prepared = tokio::time::timeout(PREPARE, async {
        // The message, its decoded content, and the body of the request.
        let space = content::fetching(2 * stored.size.max(0) as usize + 12 * 1024 * 1024).await;
        let raw = content::read(&mut *app.db.acquire().await?, "routed_message", "raw", job.message).await?;
        let Some(raw) = raw else { return Ok(None) };
        let body = html::apart(job.route_id, move || envelope::build(&facts, &raw)).await;
        Ok::<_, sqlx::Error>(Some((body, space)))
    }).await;
    let (body, _space) = match prepared {
        Ok(Ok(Some((Ok(Some(body)), space)))) => (body, space),
        // No room now, or no thread.
        Err(_) | Ok(Ok(Some((Err(_), _)))) => return Ok(Outcome::Unanswered { after: None }),
        Ok(Ok(_)) => return Ok(Outcome::Held { code: state::UNREADABLE }),
        Ok(Err(error)) => return Err(error),
    };
    let answered = tokio::time::timeout(CALL, platform::call(app, &job.organization, &job.grant_id, "POST", "/deliveries", body)).await.unwrap_or(Err(Failed::Unknown));
    Ok(meaning(job.id, answered))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Receipt { delivery_id: Uuid, disposition: String, #[serde(default)] reference: Option<String> }
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct Problem { code: String, retry_after_seconds: Option<i64> }

const UNKNOWN: Outcome = Outcome::Again { code: "OUTCOME_UNKNOWN", after: None, reached: true };
/// Why a receiver refuses a message for good. Another code of its own is not shown.
const REJECTED: [&str; 4] = ["MESSAGE_REJECTED", "ATTACHMENTS_REJECTED", "MESSAGE_TOO_LARGE", "LOOP_DETECTED"];

/// What an answer means for the delivery. Only what the contract says ends it; anything else is no proof of either.
fn meaning(delivery: Uuid, answered: Result<platform::Answer, Failed>) -> Outcome {
    let answer = match answered {
        Ok(answer) => answer,
        Err(Failed::Retry { after }) => return Outcome::Unanswered { after },
        Err(Failed::Unknown) => return UNKNOWN,
        Err(Failed::Unavailable { code } | Failed::Refused { code }) => return match (Refused::named(&code), code.as_str()) {
            (Some(why), _) => Outcome::Refused(why),
            (None, "PROVIDER_UNAVAILABLE") => Outcome::Again { code: "PROVIDER_UNAVAILABLE", after: None, reached: false },
            // A fault of Mail or of the installation. A person has to see it, and it does not pass by itself.
            (None, _) => { eprintln!("mail routing: the platform refused a call: {code}"); Outcome::Held { code: "CALL_REFUSED" } }
        },
    };
    let problem: Problem = serde_json::from_slice(&answer.body).unwrap_or_default();
    match (answer.status, problem.code.as_str()) {
        (200, _) => match serde_json::from_slice::<Receipt>(&answer.body) {
            Ok(receipt) if receipt.delivery_id == delivery && ["accepted", "already-accepted"].contains(&receipt.disposition.as_str()) =>
                Outcome::Accepted { reference: receipt.reference.filter(|r| (1..=200).contains(&r.len()) && r.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))) },
            _ => UNKNOWN,
        },
        (404, "DESTINATION_GONE") => Outcome::Held { code: state::DESTINATION_GONE },
        (409, "DELIVERY_CONFLICT") => Outcome::Rejected { code: "DELIVERY_CONFLICT" },
        (422, code) => Outcome::Rejected { code: REJECTED.into_iter().find(|known| *known == code).unwrap_or("MESSAGE_REJECTED") },
        (503, "DESTINATION_UNAVAILABLE") => Outcome::Again { code: "DESTINATION_UNAVAILABLE", after: problem.retry_after_seconds, reached: false },
        (503, "RECEIVER_BUSY") => Outcome::Again { code: "RECEIVER_BUSY", after: problem.retry_after_seconds, reached: false },
        _ => UNKNOWN,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_a_receipt_for_this_delivery_accepts_it() {
        let id = Uuid::new_v4();
        let answer = |status: u16, body: serde_json::Value| meaning(id, Ok(platform::Answer { status, body: serde_json::to_vec(&body).unwrap() }));
        for disposition in ["accepted", "already-accepted"] {
            assert_eq!(answer(200, json!({"deliveryId": id, "disposition": disposition, "reference": "T-1", "more": 1})), Outcome::Accepted { reference: Some("T-1".into()) });
        }
        assert_eq!(answer(200, json!({"deliveryId": id, "disposition": "accepted", "reference": "<b>"})), Outcome::Accepted { reference: None });
        for wrong in [json!({}), json!({"deliveryId": Uuid::new_v4(), "disposition": "accepted"}), json!({"deliveryId": id, "disposition": "queued"}), json!("accepted")] {
            assert_eq!(answer(200, wrong.clone()), UNKNOWN, "{wrong}");
        }
        for (status, body) in [(201, json!({"deliveryId": id, "disposition": "accepted"})), (500, json!({})), (404, json!({"code": "NOT_FOUND"})), (409, json!({"code": "X"})), (503, json!({})), (302, json!({}))] {
            assert_eq!(answer(status, body), UNKNOWN, "{status}");
        }
        assert_eq!(answer(422, json!({"code": "secret text"})), Outcome::Rejected { code: "MESSAGE_REJECTED" });
        assert_eq!(answer(422, json!({"code": "LOOP_DETECTED"})), Outcome::Rejected { code: "LOOP_DETECTED" });
        assert_eq!(answer(404, json!({"code": "DESTINATION_GONE"})), Outcome::Held { code: "DESTINATION_GONE" });
        assert_eq!(answer(503, json!({"code": "RECEIVER_BUSY", "retryAfterSeconds": 9})), Outcome::Again { code: "RECEIVER_BUSY", after: Some(9), reached: false });
    }

    #[test]
    fn an_answer_of_the_platform_is_never_one_of_the_receiver() {
        let id = Uuid::new_v4();
        assert_eq!(meaning(id, Err(Failed::Retry { after: Some(3) })), Outcome::Unanswered { after: Some(3) });
        assert_eq!(meaning(id, Err(Failed::Unknown)), UNKNOWN);
        assert_eq!(meaning(id, Err(Failed::Refused { code: "GRANT_WITHDRAWN".into() })), Outcome::Refused(Refused::Withdrawn));
        assert_eq!(meaning(id, Err(Failed::Unavailable { code: "PROVIDER_INACTIVE".into() })), Outcome::Refused(Refused::ReceiverInactive));
        assert_eq!(meaning(id, Err(Failed::Refused { code: "REQUEST_TOO_LARGE".into() })), Outcome::Held { code: "CALL_REFUSED" });
    }
}
