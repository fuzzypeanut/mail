//! Routes and deliveries, and every change between their states.
//!
//! A delivery is `held` (waits for a person or for authority), `queued`, `sending` (one worker has it), `accepted`, `failed`, or
//! `discarded`. Its ID stays the same for every attempt, and the receiver makes one effect of it. So an attempt that ended
//! without an answer goes back into the queue, unlike a message that may have been sent by SMTP.

use std::time::Duration;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;
use crate::{Actor, Fault, MISSING, STALE, audit};
use super::{authority::Refused, conflict};

/// Deliveries that wait or failed, of one route.
pub const WAITING: i64 = 1000;
/// The content that Mail keeps for the routes of one organization.
pub const BYTES: i64 = 2 << 30;
/// About a day of attempts with `wait`.
pub const ATTEMPTS: i32 = 30;
/// Attempts at the same time for one receiver of one organization, across all replicas.
const PER_RECEIVER: i64 = 2;
/// Mail keeps its copy so long after the receiver accepted it, and the record of it so long.
const CONTENT: &str = "7 days";
const RECORD: &str = "180 days";

/// Holds that end when the grant is valid again, or when the route gets a new one.
const AUTHORITY: [&str; 9] = [Refused::Mismatch.code(), Refused::NotSelected.code(), Refused::Unconfirmed.code(), Refused::Withdrawn.code(), Refused::Unknown.code(), Refused::MailInactive.code(), Refused::ReceiverInactive.code(),
    Refused::InterfaceUnavailable.code(), Refused::SetAside.code()];
/// Holds that a person ends, who confirms that the receiver may get the message twice.
pub const POSSIBLE_DUPLICATE: &str = "POSSIBLE_DUPLICATE";
pub const RENUMBERED: &str = "SOURCE_RENUMBERED";
const DUPLICATES: [&str; 2] = [POSSIBLE_DUPLICATE, RENUMBERED];
/// Holds of a message that Mail has no copy of.
pub const UNREADABLE: &str = "MESSAGE_UNREADABLE";
pub const TOO_LARGE: &str = "MESSAGE_TOO_LARGE";
pub const DESTINATION_CHANGED: &str = "DESTINATION_CHANGED";
pub const ROUTE_PAUSED: &str = "ROUTE_PAUSED";
/// It was in the mailbox before the route got its present destination, and was never sent anywhere.
pub const WAITED: &str = "WAITED_FOR_EARLIER_DESTINATION";
/// The receiver says that the destination does not exist now.
pub const DESTINATION_GONE: &str = "DESTINATION_GONE";

#[derive(sqlx::FromRow, Clone, Debug)]
pub struct Route {
    pub organization: String, pub id: Uuid, pub revision: i64, pub account_id: Option<Uuid>, pub provider: String, pub interface_major: i32,
    pub destination: String, pub grant_id: Option<String>, pub mailbox_copy: bool, pub attachments: bool, pub state: String, pub blocked_code: Option<String>,
    pub from_uidvalidity: Option<i64>, pub from_uid: Option<i64>, pub from_at: Option<chrono::DateTime<chrono::Utc>>, pub waited_uid: Option<i64>, pub checked_at: Option<chrono::DateTime<chrono::Utc>>, pub intake_code: Option<String>,
    pub last_success_at: Option<chrono::DateTime<chrono::Utc>>, pub activated_at: Option<chrono::DateTime<chrono::Utc>>,
}
pub const ROUTE: &str = "organization,id,revision,account_id,provider,interface_major,destination,grant_id,mailbox_copy,attachments,state,blocked_code,
    from_uidvalidity,from_uid,from_at,waited_uid,checked_at,intake_code,last_success_at,activated_at";

/// The route of this administrator's organization, locked for a change. Others are not found.
pub async fn locked(tx: &mut PgConnection, who: &Actor, id: Uuid, revision: i64) -> Result<Route, Fault> {
    let route: Route = sqlx::query_as(&format!("SELECT {ROUTE} FROM mail_route WHERE organization=$1 AND id=$2 AND state<>'removed' FOR UPDATE"))
        .bind(&who.organization).bind(id).fetch_optional(tx).await?.ok_or(MISSING)?;
    if route.revision == revision { Ok(route) } else { Err(STALE) }
}

/// Where a route may begin: the UIDVALIDITY of the Inbox, and the last UID that was given before.
#[derive(Clone, Copy, Debug)]
pub struct Beginning { pub uidvalidity: i64, pub uid: i64 }

/// Activate a route with the grant that the platform made for it (`waits`: which an administrator has not confirmed yet), or give it a new grant in place of one that was withdrawn.
/// Mail that was there before never goes to the application. A route that was active before goes on where it was: what
/// arrived meanwhile waited in the mailbox. If the route has another destination since, that mail is taken but held, as
/// what had been taken for the earlier destination is.
pub async fn activate(db: &PgPool, who: &Actor, id: Uuid, revision: i64, grant: &str, beginning: Beginning, waits: Option<Refused>) -> Result<Route, Fault> {
    let mut tx = db.begin().await?;
    let route = locked(&mut tx, who, id, revision).await?;
    if route.state == "active" && route.blocked_code.is_none() { return Err(conflict("ROUTE_ACTIVE", "This route is active already.")) }
    let route: Route = sqlx::query_as(&format!("UPDATE mail_route SET state='active', grant_id=$3, revision=revision+1, activated_at=clock_timestamp(), updated_at=clock_timestamp(),
            blocked_code=$6, blocked_since=CASE WHEN $6::text IS NOT NULL THEN clock_timestamp() END, checked_at=coalesce(checked_at, clock_timestamp()),
            waited_uid=CASE WHEN state='draft' AND from_uidvalidity=$4 THEN greatest($5, waited_uid) WHEN from_uidvalidity=$4 THEN waited_uid END,
            from_uidvalidity=coalesce(from_uidvalidity, $4), from_uid=coalesce(from_uid, $5), from_at=coalesce(from_at, clock_timestamp()) WHERE organization=$1 AND id=$2 RETURNING {ROUTE}"))
        .bind(&route.organization).bind(id).bind(grant).bind(beginning.uidvalidity).bind(beginning.uid).bind(waits.map(Refused::code)).fetch_one(&mut *tx).await.map_err(|error| match error.as_database_error() {
            Some(e) if e.is_unique_violation() => conflict("GRANT_IN_USE", "Another route has this connection already. Each route needs its own."),
            _ => Fault::from(error),
        })?;
    due_again(&mut tx, &route, &[ROUTE_PAUSED]).await?;
    due_again(&mut tx, &route, &AUTHORITY).await?;
    audit(&mut *tx, who, "route.activate", Some(id), "success").await?;
    tx.commit().await?;
    synchronize(db, &route).await?;
    Ok(route)
}

/// Look for new mail now. After the route's own change and never within it: the intake locks the mailbox first and then the
/// route.
async fn synchronize(db: &PgPool, route: &Route) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE account SET sync_requested=true WHERE organization=$1 AND id=$2").bind(&route.organization).bind(route.account_id).execute(db).await?;
    Ok(())
}

/// Stop taking and delivering mail. An attempt that runs now still ends as it does.
pub async fn pause(db: &PgPool, who: &Actor, id: Uuid, revision: i64) -> Result<Route, Fault> {
    let mut tx = db.begin().await?;
    if locked(&mut tx, who, id, revision).await?.state != "active" { return Err(NOT_ACTIVE) }
    let route: Route = sqlx::query_as(&format!("UPDATE mail_route SET state='paused', revision=revision+1, updated_at=clock_timestamp() WHERE organization=$1 AND id=$2 RETURNING {ROUTE}"))
        .bind(&who.organization).bind(id).fetch_one(&mut *tx).await?;
    sqlx::query("UPDATE route_delivery SET status='held', hold_code=$3, updated_at=clock_timestamp() WHERE organization=$1 AND route_id=$2 AND status='queued'")
        .bind(&route.organization).bind(route.id).bind(ROUTE_PAUSED).execute(&mut *tx).await?;
    audit(&mut *tx, who, "route.pause", Some(id), "success").await?;
    tx.commit().await?;
    Ok(route)
}

/// Go on after a pause, with the same grant and destination.
pub async fn resume(db: &PgPool, who: &Actor, id: Uuid, revision: i64) -> Result<Route, Fault> {
    let mut tx = db.begin().await?;
    if locked(&mut tx, who, id, revision).await?.state != "paused" { return Err(conflict("ROUTE_NOT_PAUSED", "This route is not paused.")) }
    let route: Route = sqlx::query_as(&format!("UPDATE mail_route SET state='active', revision=revision+1, updated_at=clock_timestamp() WHERE organization=$1 AND id=$2 RETURNING {ROUTE}"))
        .bind(&who.organization).bind(id).fetch_one(&mut *tx).await?;
    due_again(&mut tx, &route, &[ROUTE_PAUSED]).await?;
    audit(&mut *tx, who, "route.resume", Some(id), "success").await?;
    tx.commit().await?;
    synchronize(db, &route).await?;
    Ok(route)
}

/// Deliveries that are held for one of these reasons are due again, with the route's grant. One for another destination than
/// the route's stays held for that.
async fn due_again(tx: &mut PgConnection, route: &Route, codes: &[&str]) -> Result<(), sqlx::Error> {
    let same = "(provider, interface_major, destination) = ($3, $4, $5)";
    sqlx::query(&format!("UPDATE route_delivery SET status=CASE WHEN {same} THEN 'queued' ELSE 'held' END, hold_code=CASE WHEN {same} THEN NULL ELSE '{DESTINATION_CHANGED}' END,
            grant_id=CASE WHEN {same} THEN $6 ELSE grant_id END, not_before=clock_timestamp(), updated_at=clock_timestamp()
        WHERE organization=$1 AND route_id=$2 AND hold_code = ANY($7)"))
        .bind(&route.organization).bind(route.id).bind(&route.provider).bind(route.interface_major).bind(&route.destination).bind(&route.grant_id).bind(codes).execute(tx).await?;
    Ok(())
}

/// The grant is valid: what was held for want of it is due again.
pub async fn release(db: &PgPool, organization: &str, route: Uuid, grant: &str) -> Result<(), sqlx::Error> {
    // An administrator's change that has them locked now decides itself what becomes of them.
    sqlx::query("WITH free AS MATERIALIZED (SELECT d.id FROM route_delivery d JOIN mail_route r ON r.organization=d.organization AND r.id=d.route_id
            WHERE r.organization=$1 AND r.id=$2 AND r.state='active' AND r.grant_id=$3 AND d.grant_id=$3 AND d.status='held' AND d.hold_code = ANY($4) FOR UPDATE OF d SKIP LOCKED)
        UPDATE route_delivery SET status='queued', hold_code=NULL, not_before=clock_timestamp(), updated_at=clock_timestamp() WHERE id IN (SELECT id FROM free)")
        .bind(organization).bind(route).bind(grant).bind(&AUTHORITY[..]).execute(db).await?;
    Ok(())
}

/// What an administrator chooses for a route.
pub struct Wanted { pub provider: String, pub interface_major: i32, pub destination: String, pub mailbox_copy: bool, pub attachments: bool }

/// Change a route. Whether attachments go along also counts for what waits and was never sent. A new receiver or destination needs a new grant, so the route is a draft again, and the deliveries that wait
/// stay with the old one until an administrator decides.
pub async fn change(db: &PgPool, who: &Actor, id: Uuid, revision: i64, wanted: &Wanted) -> Result<Route, Fault> {
    let mut tx = db.begin().await?;
    let before = locked(&mut tx, who, id, revision).await?;
    let elsewhere = (&before.provider, before.interface_major, &before.destination) != (&wanted.provider, wanted.interface_major, &wanted.destination);
    let route: Route = sqlx::query_as(&format!("UPDATE mail_route SET provider=$3, interface_major=$4, destination=$5, mailbox_copy=$6, attachments=$7, revision=revision+1,
            state=CASE WHEN $8 THEN 'draft' ELSE state END, grant_id=CASE WHEN $8 THEN NULL ELSE grant_id END,
            blocked_code=CASE WHEN $8 THEN NULL ELSE blocked_code END, blocked_since=CASE WHEN $8 THEN NULL ELSE blocked_since END, updated_at=clock_timestamp()
        WHERE organization=$1 AND id=$2 RETURNING {ROUTE}"))
        .bind(&who.organization).bind(id).bind(&wanted.provider).bind(wanted.interface_major).bind(&wanted.destination).bind(wanted.mailbox_copy)
        .bind(wanted.attachments).bind(elsewhere).fetch_one(&mut *tx).await?;
    if before.attachments != wanted.attachments {
        // What the receiver may have seen keeps its digest and so its choice.
        sqlx::query(&format!("UPDATE route_delivery d SET attachments=$3, content_digest={}, updated_at=clock_timestamp() FROM routed_message m
            WHERE d.organization=$1 AND d.route_id=$2 AND d.status IN ('held','queued','failed') AND NOT d.tried AND m.organization=d.organization AND m.id=d.message", digest("$3")))
            .bind(&who.organization).bind(id).bind(wanted.attachments).execute(&mut *tx).await?;
    }
    if elsewhere {
        sqlx::query("UPDATE route_delivery SET status='held', hold_code=$3, updated_at=clock_timestamp()
            WHERE organization=$1 AND route_id=$2 AND (status='queued' OR hold_code=$4 OR hold_code = ANY($5))")
            .bind(&who.organization).bind(id).bind(DESTINATION_CHANGED).bind(ROUTE_PAUSED).bind(&AUTHORITY[..]).execute(&mut *tx).await?;
    }
    audit(&mut *tx, who, "route.update", Some(id), if elsewhere { "destination-changed" } else { "success" }).await?;
    tx.commit().await?;
    Ok(route)
}

/// Remove a route. Its records stay for their time. Nothing in the mailbox changes. Deliveries that wait or failed are
/// discarded only if the administrator says so.
pub async fn remove(db: &PgPool, who: &Actor, id: Uuid, revision: i64, discard: bool) -> Result<(), Fault> {
    let mut tx = db.begin().await?;
    locked(&mut tx, who, id, revision).await?;
    // One that runs now may be accepted. Its answer decides, not the removal.
    let (running, waiting): (i64, i64) = sqlx::query_as("SELECT count(*) FILTER (WHERE status='sending'), count(*) FILTER (WHERE status IN ('held','queued','failed'))
        FROM route_delivery WHERE organization=$1 AND route_id=$2").bind(&who.organization).bind(id).fetch_one(&mut *tx).await?;
    if running > 0 { return Err(conflict("DELIVERY_RUNNING", "A message is being delivered now. Try again shortly.")) }
    if waiting > 0 && !discard { return Err(conflict("DELIVERIES_WAITING", "Messages of this route still wait or could not be delivered. Decide about them, or confirm that they are discarded.")) }
    let gone: Vec<Uuid> = sqlx::query_scalar("UPDATE route_delivery SET status='discarded', hold_code=NULL, updated_at=clock_timestamp()
        WHERE organization=$1 AND route_id=$2 AND status IN ('held','queued','failed') RETURNING message").bind(&who.organization).bind(id).fetch_all(&mut *tx).await?;
    forget_content(&mut tx, &who.organization, &gone).await?;
    sqlx::query("UPDATE mail_route SET state='removed', account_id=NULL, grant_id=NULL, blocked_code=NULL, blocked_since=NULL, revision=revision+1, updated_at=clock_timestamp()
        WHERE organization=$1 AND id=$2").bind(&who.organization).bind(id).execute(&mut *tx).await?;
    audit(&mut *tx, who, "route.remove", Some(id), if waiting > 0 { "discarded" } else { "success" }).await?;
    tx.commit().await?;
    Ok(())
}

async fn forget_content(tx: &mut PgConnection, organization: &str, messages: &[Uuid]) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE routed_message SET raw=NULL WHERE organization=$1 AND id = ANY($2)").bind(organization).bind(messages).execute(tx).await?;
    Ok(())
}

// ---- Deliveries ----

/// Whoever stores content for an organization's routes waits for the others, so that together they can't pass a limit that each
/// of them saw as free. Until the transaction ends.
pub async fn alone(tx: &mut PgConnection, organization: &str) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('mail routing ' || $1, 0))").bind(organization).execute(tx).await?;
    Ok(())
}

/// Why the route can take no message of this size now.
pub async fn full(tx: &mut PgConnection, organization: &str, route: Uuid, bytes: i64) -> Result<Option<&'static str>, sqlx::Error> {
    let waiting: i64 = sqlx::query_scalar("SELECT count(*) FROM route_delivery WHERE organization=$1 AND route_id=$2 AND status IN ('held','queued','sending','failed')")
        .bind(organization).bind(route).fetch_one(&mut *tx).await?;
    if waiting >= WAITING { return Ok(Some("QUEUE_FULL")) }
    let stored: i64 = sqlx::query_scalar("SELECT coalesce(sum(size), 0)::int8 FROM routed_message WHERE organization=$1 AND raw IS NOT NULL").bind(organization).fetch_one(tx).await?;
    Ok((stored + bytes > BYTES).then_some("STORAGE_FULL"))
}

/// SQL: the digest of a delivery of message `m`: the message, and whether its attachments go along.
fn digest(attachments: &str) -> String { format!("sha256(m.raw_digest || convert_to(CASE WHEN {attachments} THEN 'attachments' ELSE 'no attachments' END, 'UTF8'))") }

/// Add the delivery of a stored message to its route.
pub async fn add(tx: &mut PgConnection, route: &Route, message: Uuid, hold: Option<&str>) -> Result<Uuid, sqlx::Error> {
    let id = Uuid::new_v4();
    sqlx::query(&format!("INSERT INTO route_delivery (organization,id,route_id,route_revision,message,provider,interface_major,destination,grant_id,status,hold_code,attachments,content_digest)
        SELECT $1,$2,$3,$4,m.id,$6,$7,$8,$9,CASE WHEN $10::text IS NULL THEN 'queued' ELSE 'held' END,$10,$11,{}
        FROM routed_message m WHERE m.organization=$1 AND m.id=$5", digest("$11")))
        .bind(&route.organization).bind(id).bind(route.id).bind(route.revision).bind(message).bind(&route.provider).bind(route.interface_major)
        .bind(&route.destination).bind(&route.grant_id).bind(hold).bind(route.attachments).execute(&mut *tx).await?;
    super::audit(tx, &route.organization, "route.taken", id, if hold.is_some() { "held" } else { "queued" }).await?;
    Ok(id)
}

/// A synthetic message with a delivery of its own. One at a time, so that nobody fills a receiver with them.
pub async fn test(db: &PgPool, who: &Actor, id: Uuid, made: fn(&str, Uuid, chrono::DateTime<chrono::Utc>) -> Vec<u8>) -> Result<Uuid, Fault> {
    let mut tx = db.begin().await?;
    alone(&mut tx, &who.organization).await?;
    let route: Route = sqlx::query_as(&format!("SELECT {ROUTE} FROM mail_route WHERE organization=$1 AND id=$2 AND state<>'removed' FOR UPDATE"))
        .bind(&who.organization).bind(id).fetch_optional(&mut *tx).await?.ok_or(MISSING)?;
    if route.state != "active" { return Err(NOT_ACTIVE) }
    let (address, waits): (String, bool) = sqlx::query_as("SELECT email, EXISTS (SELECT FROM route_delivery d JOIN routed_message m ON m.organization=d.organization AND m.id=d.message
            WHERE d.organization=$1 AND d.route_id=$3 AND m.test AND d.status IN ('held','queued','sending')) FROM account WHERE organization=$1 AND id=$2")
        .bind(&who.organization).bind(route.account_id).bind(id).fetch_one(&mut *tx).await?;
    if waits { return Err(conflict("TEST_RUNNING", "The last test message still waits.")) }
    let (message, raw) = (Uuid::new_v4(), made(&address, Uuid::new_v4(), chrono::Utc::now()));
    if full(&mut tx, &who.organization, id, raw.len() as i64).await?.is_some() { return Err(conflict("QUEUE_FULL", "Too many messages wait for this route.")) }
    sqlx::query("INSERT INTO routed_message (organization,id,route_id,raw_digest,size,raw,test) VALUES ($1,$2,$3,sha256($4),length($4),$4,true)")
        .bind(&who.organization).bind(message).bind(id).bind(&raw).execute(&mut *tx).await?;
    let delivery = add(&mut tx, &route, message, None).await?;
    audit(&mut *tx, who, "route.test", Some(delivery), "success").await?;
    tx.commit().await?;
    Ok(delivery)
}

/// A delivery that one worker has claimed.
#[derive(sqlx::FromRow, Clone, Debug)]
pub struct Job { pub organization: String, pub id: Uuid, pub claim: Uuid, pub route_id: Uuid, pub message: Uuid, pub provider: String, pub interface_major: i32,
    pub destination: String, pub grant_id: String, pub attempts: i32 }

/// How an attempt ended.
#[derive(Clone, Debug, PartialEq)]
pub enum Outcome {
    /// The receiver has committed, now or in an earlier attempt.
    Accepted { reference: Option<String> },
    /// Nobody knows whether the receiver has it, or it asked for another attempt. Seconds that it asked to wait, and whether
    /// it may have got the message.
    Again { code: &'static str, after: Option<i64>, reached: bool },
    /// The receiver refuses the message for good.
    Rejected { code: &'static str },
    /// The platform says that Mail may not deliver. The attempt does not count.
    Refused(Refused),
    /// A person has to look at it.
    Held { code: &'static str },
    /// The platform does not answer, or asks to wait so many seconds. The attempt does not count.
    Unanswered { after: Option<i64> },
}

/// Seconds until the next attempt: 1 minute, doubling to 1 hour.
fn wait(attempts: i32) -> i64 { (60i64 << (attempts - 1).clamp(0, 6)).min(60 * 60) }

/// Claim due deliveries of active routes, after expired claims have gone back into the queue. Each receiver of an organization
/// has a few places, so that a slow one does not hold up the others, and the routes of one receiver take turns.
pub async fn claim(db: &PgPool, free: i64, lease: Duration) -> Result<Vec<Job>, sqlx::Error> {
    let mut tx = db.begin().await?;
    // One replica claims at a time, so that together they keep the limit for a receiver.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('mail route claims'))").execute(&mut *tx).await?;
    // The receiver makes one effect of a delivery, so it is safe to repeat an attempt that nobody finished. It counts and waits as
    // others do: the message itself may be what ended the process.
    let expired = "d.id IN (SELECT id FROM route_delivery WHERE status='sending' AND lease_until < clock_timestamp() FOR UPDATE SKIP LOCKED)";
    sqlx::query(&format!("UPDATE route_delivery d SET status='failed', claim=NULL, lease_until=NULL, error_code='OUTCOME_UNKNOWN', tried=true, updated_at=clock_timestamp()
        WHERE d.attempts >= {ATTEMPTS} AND {expired}")).execute(&mut *tx).await?;
    sqlx::query(&format!("UPDATE route_delivery d SET {}, error_code='OUTCOME_UNKNOWN', tried=true FROM mail_route r
        WHERE r.organization=d.organization AND r.id=d.route_id AND {expired}", back("least(3600, 60 * power(2, least(d.attempts - 1, 6)))"))).execute(&mut *tx).await?;
    // One whose claim expired while the route got another destination was not among those that this change held.
    let same = "(r.provider, r.interface_major, r.destination) = (d.provider, d.interface_major, d.destination)";
    sqlx::query(&format!("UPDATE route_delivery d SET status='held', hold_code='{DESTINATION_CHANGED}', updated_at=clock_timestamp() WHERE d.id IN (SELECT d.id FROM route_delivery d
        JOIN mail_route r ON r.organization=d.organization AND r.id=d.route_id WHERE d.status='queued' AND d.not_before <= clock_timestamp() AND NOT {same} FOR UPDATE OF d SKIP LOCKED)")).execute(&mut *tx).await?;
    // Whoever changes a route has its deliveries locked. They are left out here and not waited for.
    let jobs = sqlx::query_as(&format!("WITH free AS MATERIALIZED (SELECT id FROM route_delivery WHERE status='queued' AND id IN (SELECT id FROM (
            SELECT id, organization, provider, not_before, row_number() OVER (PARTITION BY organization, provider ORDER BY turn, not_before, id) AS place FROM (
                SELECT d.id, d.organization, d.provider, d.not_before, row_number() OVER (PARTITION BY d.route_id ORDER BY d.not_before, d.created_at, d.id) AS turn
                FROM route_delivery d JOIN mail_route r ON r.organization=d.organization AND r.id=d.route_id
                WHERE d.status='queued' AND d.not_before <= clock_timestamp() AND r.state='active' AND {same}) due) candidate
            WHERE place + (SELECT count(*) FROM route_delivery b WHERE b.status='sending' AND b.organization=candidate.organization AND b.provider=candidate.provider) <= $3
            ORDER BY place, not_before, id LIMIT $1) FOR UPDATE SKIP LOCKED)
        UPDATE route_delivery SET status='sending', attempts=attempts+1, claim=gen_random_uuid(),
            lease_until=clock_timestamp() + make_interval(secs => $2), updated_at=clock_timestamp()
        WHERE id IN (SELECT id FROM free)
        RETURNING organization,id,claim,route_id,message,provider,interface_major,destination,grant_id,attempts"))
        .bind(free).bind(lease.as_secs_f64()).bind(PER_RECEIVER).fetch_all(&mut *tx).await?;
    tx.commit().await?;
    Ok(jobs)
}

/// SQL: a claimed delivery `d` goes back: into the queue, or on hold if its route `r` was paused or has another destination
/// now. After `seconds`.
fn back(seconds: &str) -> String {
    let reason = format!("CASE WHEN (r.provider, r.interface_major, r.destination) <> (d.provider, d.interface_major, d.destination) OR r.state IN ('draft','removed') THEN '{DESTINATION_CHANGED}'
        WHEN r.state <> 'active' THEN '{ROUTE_PAUSED}' END");
    // The route may have a new grant for the same destination.
    format!("grant_id=CASE WHEN {reason} IS NULL THEN r.grant_id ELSE d.grant_id END, status=CASE WHEN {reason} IS NULL THEN 'queued' ELSE 'held' END, hold_code={reason}, claim=NULL, lease_until=NULL,
        not_before=clock_timestamp() + make_interval(secs => {seconds}), updated_at=clock_timestamp()")
}

/// Record how an attempt ended. False if the claim was lost: then a late answer changes nothing.
pub async fn settle(db: &PgPool, job: &Job, outcome: &Outcome) -> Result<bool, sqlx::Error> {
    let mut tx = db.begin().await?;
    // The route first, as every change of a route does.
    let renewed: bool = sqlx::query_scalar("SELECT state='active' AND grant_id<>$3 AND (provider, interface_major, destination) = ($4, $5, $6) FROM mail_route WHERE organization=$1 AND id=$2 FOR UPDATE")
        .bind(&job.organization).bind(job.route_id).bind(&job.grant_id).bind(&job.provider).bind(job.interface_major).bind(&job.destination).fetch_optional(&mut *tx).await?.flatten().unwrap_or(false);
    let done = |set: &str| format!("UPDATE route_delivery d SET {set} FROM mail_route r
        WHERE d.organization=$1 AND d.id=$2 AND d.claim=$3 AND d.status='sending' AND r.organization=d.organization AND r.id=d.route_id");
    let ended = "claim=NULL, lease_until=NULL, updated_at=clock_timestamp()";
    let last = job.attempts >= ATTEMPTS;
    let (statement, recorded) = match outcome {
        Outcome::Accepted { .. } => (done(&format!("status='accepted', tried=true, error_code=NULL, reference=$4, {ended}")), Some("accepted")),
        Outcome::Rejected { .. } => (done(&format!("status='failed', tried=true, error_code=$4, {ended}")), Some("failed")),
        Outcome::Held { .. } => (done(&format!("status='held', hold_code=$4, {ended}")), Some("held")),
        Outcome::Again { .. } if last => (done(&format!("status='failed', tried=tried OR $5, error_code=$4, {ended}")), Some("failed")),
        Outcome::Again { .. } => (done(&format!("error_code=$4, tried=tried OR $6, unanswered=0, {}", back("$5::int8"))), None),
        // The refusal is about the grant of the attempt. If the route has a new one for the same destination, that one counts.
        Outcome::Refused(_) if renewed => (done(&format!("attempts=attempts-1, {}", back("0"))), None),
        Outcome::Refused(_) => (done(&format!("status='held', hold_code=$4, attempts=attempts-1, {ended}")), Some("held")),
        Outcome::Unanswered { .. } => (done(&format!("attempts=attempts-1, unanswered=unanswered+1, {}", back("greatest($4::int8, 30 * power(2, least(unanswered, 6)))"))), None),
    };
    let query = sqlx::query(&statement).bind(&job.organization).bind(job.id).bind(job.claim);
    let settled = match outcome {
        Outcome::Accepted { reference } => query.bind(reference),
        Outcome::Rejected { code } => query.bind(*code),
        Outcome::Held { code } => query.bind(*code),
        Outcome::Again { code, reached, .. } if last => query.bind(*code).bind(*reached),
        // The receiver may ask for more time than Mail would wait, within a day.
        Outcome::Again { code, after, reached } => query.bind(*code).bind(after.unwrap_or(0).clamp(wait(job.attempts), 24 * 60 * 60)).bind(*reached),
        Outcome::Refused(_) if renewed => query,
        Outcome::Refused(why) => query.bind(why.code()),
        Outcome::Unanswered { after } => query.bind(after.unwrap_or(0).clamp(0, 60 * 60)),
    }.execute(&mut *tx).await?.rows_affected() == 1;
    if !settled { tx.rollback().await?; return Ok(false) }
    if recorded == Some("accepted") {
        sqlx::query("UPDATE mail_route SET last_success_at=clock_timestamp() WHERE organization=$1 AND id=$2").bind(&job.organization).bind(job.route_id).execute(&mut *tx).await?;
    }
    if let Some(recorded) = recorded { super::audit(&mut *tx, &job.organization, "route.delivery", job.id, recorded).await?; }
    tx.commit().await?;
    Ok(true)
}

#[derive(sqlx::FromRow)]
struct Decided { again: bool, route_id: Uuid, status: String, hold_code: Option<String>, tried: bool, message: Uuid, content: bool, elsewhere: bool, active: bool }

impl Decided {
    /// Whether some receiver may already have the message under another delivery ID.
    fn doubtful(&self) -> bool { self.hold_code.as_deref().is_some_and(|code| DUPLICATES.contains(&code)) }
}

/// The delivery an administrator decides about, locked after its route.
async fn decided(tx: &mut PgConnection, who: &Actor, id: Uuid) -> Result<Decided, Fault> {
    let route: Uuid = sqlx::query_scalar("SELECT route_id FROM route_delivery WHERE organization=$1 AND id=$2").bind(&who.organization).bind(id).fetch_optional(&mut *tx).await?.ok_or(MISSING)?;
    sqlx::query("SELECT FROM mail_route WHERE organization=$1 AND id=$2 FOR UPDATE").bind(&who.organization).bind(route).execute(&mut *tx).await?;
    // `again`: the intake would take it once more if there were no record of it.
    sqlx::query_as("SELECT coalesce(m.account_id=r.account_id AND m.uidvalidity=r.from_uidvalidity AND m.uid > r.from_uid, false) AS again, d.route_id, d.status, d.hold_code, d.tried, d.message, m.raw IS NOT NULL AS content, r.state='active' AS active,
            (r.provider, r.interface_major, r.destination) <> (d.provider, d.interface_major, d.destination) AS elsewhere
        FROM route_delivery d JOIN mail_route r ON r.organization=d.organization AND r.id=d.route_id JOIN routed_message m ON m.organization=d.organization AND m.id=d.message
        WHERE d.organization=$1 AND d.id=$2 FOR UPDATE OF d").bind(&who.organization).bind(id).fetch_optional(tx).await?.ok_or(MISSING)
}

const NOT_WAITING: Fault = conflict("DELIVERY_NOT_WAITING", "Only a message that waits or has failed can be changed.");
const NO_CONTENT: Fault = conflict("CONTENT_UNAVAILABLE", "Mail has no copy of this message. Look for it in the mailbox.");
const NOT_ACTIVE: Fault = conflict("ROUTE_NOT_ACTIVE", "This route is not active.");
const UNCONFIRMED: Fault = conflict("DUPLICATE_RISK_UNCONFIRMED", "An application may already have this message. Confirm the possible duplicate before sending it.");

/// Deliver a held or failed message again, with the same delivery ID. One that the receiver may already have under another ID
/// needs a confirmation.
pub async fn repeat(db: &PgPool, who: &Actor, id: Uuid, confirmed: bool) -> Result<(), Fault> {
    let mut tx = db.begin().await?;
    let delivery = decided(&mut tx, who, id).await?;
    if !matches!(delivery.status.as_str(), "held" | "failed") { return Err(NOT_WAITING) }
    if delivery.elsewhere { return Err(conflict(DESTINATION_CHANGED, "The route has another destination now. Send the message there instead, or discard it.")) }
    if !delivery.active { return Err(NOT_ACTIVE) }
    if !delivery.content {
        if delivery.hold_code.as_deref() != Some(UNREADABLE) || !delivery.again { return Err(NO_CONTENT) }
        // Take it from the mailbox again, as if it were new. It was never sent anywhere.
        sqlx::query("DELETE FROM route_delivery WHERE organization=$1 AND id=$2").bind(&who.organization).bind(id).execute(&mut *tx).await?;
        sqlx::query("DELETE FROM routed_message WHERE organization=$1 AND id=$2").bind(&who.organization).bind(delivery.message).execute(&mut *tx).await?;
        audit(&mut *tx, who, "route.repeat", Some(id), "taken-again").await?;
        tx.commit().await?;
        sqlx::query("UPDATE account SET sync_requested=true WHERE id=(SELECT account_id FROM mail_route WHERE organization=$1 AND id=$2)")
            .bind(&who.organization).bind(delivery.route_id).execute(db).await?;
        return Ok(());
    }
    if delivery.doubtful() && !confirmed { return Err(UNCONFIRMED) }
    sqlx::query("UPDATE route_delivery d SET status='queued', hold_code=NULL, error_code=NULL, attempts=0, not_before=clock_timestamp(), updated_at=clock_timestamp(), grant_id=r.grant_id
        FROM mail_route r WHERE r.organization=$1 AND r.id=d.route_id AND d.organization=$1 AND d.id=$2").bind(&who.organization).bind(id).execute(&mut *tx).await?;
    audit(&mut *tx, who, "route.repeat", Some(id), if confirmed { "confirmed" } else { "success" }).await?;
    tx.commit().await?;
    Ok(())
}

/// Never deliver this message. Mail's copy goes; the message in the mailbox stays.
pub async fn discard(db: &PgPool, who: &Actor, id: Uuid) -> Result<(), Fault> {
    let mut tx = db.begin().await?;
    let delivery = decided(&mut tx, who, id).await?;
    if !matches!(delivery.status.as_str(), "held" | "queued" | "failed") { return Err(NOT_WAITING) }
    sqlx::query("UPDATE route_delivery SET status='discarded', hold_code=NULL, updated_at=clock_timestamp() WHERE organization=$1 AND id=$2").bind(&who.organization).bind(id).execute(&mut *tx).await?;
    forget_content(&mut tx, &who.organization, &[delivery.message]).await?;
    audit(&mut *tx, who, "route.discard", Some(id), "success").await?;
    tx.commit().await?;
    Ok(())
}

/// Send a waiting message to the route's present destination, as a new delivery. The old one ends, and a late answer to it
/// changes nothing. The old receiver may have made something of it, so this needs a confirmation if it was ever tried.
pub async fn reassign(db: &PgPool, who: &Actor, id: Uuid, confirmed: bool) -> Result<Uuid, Fault> {
    let mut tx = db.begin().await?;
    let delivery = decided(&mut tx, who, id).await?;
    if !matches!(delivery.status.as_str(), "held" | "failed") { return Err(NOT_WAITING) }
    if !delivery.elsewhere { return Err(conflict("SAME_DESTINATION", "The route still has the destination of this message.")) }
    if !delivery.content { return Err(NO_CONTENT) }
    if !delivery.active { return Err(NOT_ACTIVE) }
    if (delivery.tried || delivery.doubtful()) && !confirmed { return Err(UNCONFIRMED) }
    sqlx::query("UPDATE route_delivery SET status='discarded', hold_code=NULL, updated_at=clock_timestamp() WHERE organization=$1 AND id=$2").bind(&who.organization).bind(id).execute(&mut *tx).await?;
    let route: Route = sqlx::query_as(&format!("SELECT {ROUTE} FROM mail_route WHERE organization=$1 AND id=$2")).bind(&who.organization).bind(delivery.route_id).fetch_one(&mut *tx).await?;
    let new = add(&mut tx, &route, delivery.message, None).await?;
    // The confirmation is for this destination. The next one has to be confirmed again, the first one too if the route returns.
    sqlx::query("UPDATE route_delivery SET replaces=$3, tried=$4 WHERE organization=$1 AND id=$2").bind(&who.organization).bind(new).bind(id).bind(delivery.tried || delivery.doubtful()).execute(&mut *tx).await?;
    audit(&mut *tx, who, "route.reassign", Some(new), if confirmed { "confirmed" } else { "success" }).await?;
    tx.commit().await?;
    Ok(new)
}

/// Remove the content of what was accepted some days ago, and old records. That a message was taken stays known as long as the
/// route has this mailbox with this numbering, because without it the message would be taken again. Whether the cache lists
/// it says nothing: the cache may just be made anew. What is held or failed stays until an administrator decides.
pub async fn forget(db: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query(&format!("UPDATE routed_message SET raw=NULL WHERE id IN (SELECT m.id FROM route_delivery d JOIN routed_message m ON m.organization=d.organization AND m.id=d.message
        WHERE d.status='accepted' AND d.updated_at < clock_timestamp() - interval '{CONTENT}' AND m.raw IS NOT NULL ORDER BY d.updated_at LIMIT 50)")).execute(db).await?;
    let kept = "EXISTS (SELECT FROM mail_route r WHERE r.organization=m.organization AND r.id=m.route_id AND r.account_id=m.account_id AND r.from_uidvalidity=m.uidvalidity)";
    let old: Vec<Uuid> = sqlx::query_scalar(&format!("SELECT m.id FROM routed_message m WHERE m.raw IS NULL AND m.taken_at < clock_timestamp() - interval '{RECORD}'
          AND NOT EXISTS (SELECT FROM route_delivery d WHERE d.message=m.id AND (d.status NOT IN ('accepted','discarded') OR d.updated_at >= clock_timestamp() - interval '{RECORD}'))
          AND (NOT {kept} OR EXISTS (SELECT FROM route_delivery d WHERE d.message=m.id))
        LIMIT 500")).fetch_all(db).await?;
    if old.is_empty() { return Ok(()) }
    let mut tx = db.begin().await?;
    sqlx::query("DELETE FROM route_delivery WHERE message = ANY($1)").bind(&old).execute(&mut *tx).await?;
    sqlx::query(&format!("DELETE FROM routed_message m WHERE id = ANY($1) AND NOT {kept}")).bind(&old).execute(&mut *tx).await?;
    sqlx::query("UPDATE routed_message SET message_id=NULL, digest=NULL, raw_digest=NULL WHERE id = ANY($1)").bind(&old).execute(&mut *tx).await?;
    tx.commit().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attempts_go_on_for_about_a_day() {
        assert_eq!((1..=8).map(wait).collect::<Vec<_>>(), [60, 120, 240, 480, 960, 1920, 3600, 3600]);
        let all: i64 = (1..ATTEMPTS).map(wait).sum();
        assert!((20 * 3600..36 * 3600).contains(&all), "{all}");
    }
}
