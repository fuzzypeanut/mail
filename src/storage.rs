//! What one member may store in Mail's database, which every organization shares. The limits are far above ordinary use. What
//! is stored already stays readable and can be deleted; only adding more is refused.

use std::sync::OnceLock;
use axum::http::StatusCode;
use uuid::Uuid;
use crate::{Actor, Fault};

const DRAFTS: i64 = 1000;
const ATTACHMENTS: i64 = 100;
/// Messages whose content Mail keeps: they wait, or could not be sent, or nobody knows whether they were.
const MESSAGES: i64 = 2000;
/// Attachments of drafts and the content of those messages, together.
const BYTES: i64 = 4 << 30;
/// Answers to settings writes, kept for a repeated request.
const ANSWERS: i64 = 100;
/// Downloaded mail of all the member's mailboxes. Older messages are read from the mail server when somebody opens them.
const CACHE: i64 = 5 << 30;

const FULL: Fault = Fault(StatusCode::CONFLICT, "STORAGE_FULL", "Your drafts, waiting messages and messages that could not be sent take all the space they may have. Delete drafts, cancel messages that wait, or send failed ones again.");

/// Requests of one member that add something wait for each other until the transaction ends, so that together they can't
/// pass a limit that each of them saw as free. A transaction that also locks a draft locks it first.
async fn alone(tx: &mut sqlx::PgConnection, who: &Actor) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('mail storage ' || $1 || ' ' || $2::text, 0))").bind(&who.organization).bind(who.id).execute(tx).await?;
    Ok(())
}

/// Room for one more draft.
pub async fn draft(tx: &mut sqlx::PgConnection, who: &Actor) -> Result<(), Fault> {
    alone(tx, who).await?;
    let drafts: i64 = sqlx::query_scalar("SELECT count(*) FROM draft WHERE organization=$1 AND actor=$2").bind(&who.organization).bind(who.id).fetch_one(tx).await?;
    if drafts >= DRAFTS { Err(Fault(StatusCode::CONFLICT, "TOO_MANY_DRAFTS", "You have 1,000 drafts. Delete some of them first.")) } else { Ok(()) }
}

/// Room for one more attachment of this draft, with so many bytes.
pub async fn attachment(tx: &mut sqlx::PgConnection, who: &Actor, draft: Uuid, bytes: i64) -> Result<(), Fault> {
    alone(tx, who).await?;
    let attached: i64 = sqlx::query_scalar("SELECT count(*) FROM draft_attachment WHERE draft_id=$1").bind(draft).fetch_one(&mut *tx).await?;
    if attached >= ATTACHMENTS { return Err(Fault(StatusCode::CONFLICT, "TOO_MANY_ATTACHMENTS", "A message can have at most 100 attachments.")) }
    if stored(tx, who).await?.1 + bytes > BYTES { Err(FULL) } else { Ok(()) }
}

/// Room for one more message to send. Its content is not in the table yet.
pub async fn message(tx: &mut sqlx::PgConnection, who: &Actor, bytes: i64) -> Result<(), Fault> {
    alone(tx, who).await?;
    let (messages, used) = stored(tx, who).await?;
    if messages >= MESSAGES { return Err(Fault(StatusCode::CONFLICT, "TOO_MANY_WAITING", "2,000 of your messages wait to be sent or could not be sent. Cancel some that wait, or send failed ones again.")) }
    if used + bytes > BYTES { Err(FULL) } else { Ok(()) }
}

/// What one application may keep of the space that all applications of an organization share, so that none of them can use it up.
pub const APPLICATION_MESSAGES: i64 = 500;
pub const APPLICATION_BYTES: i64 = 1 << 30;

/// Whether an application has room for one more message in its own share. The caller lets its requests wait for each other.
pub async fn application(tx: &mut sqlx::PgConnection, organization: &str, application: &str, bytes: i64) -> Result<bool, sqlx::Error> {
    let (messages, used): (i64, i64) = sqlx::query_as("SELECT count(*), coalesce(sum(octet_length(raw)::int8 + coalesce(octet_length(copy), 0)), 0)::int8
        FROM submission WHERE organization=$1 AND actor=$2 AND application=$3 AND raw IS NOT NULL")
        .bind(organization).bind(crate::routing::NOBODY).bind(application).fetch_one(tx).await?;
    Ok(messages < APPLICATION_MESSAGES && used + bytes <= APPLICATION_BYTES)
}

/// The number of messages with content, and the bytes of all content and attachments. An attachment counts with the size
/// that was announced for it.
async fn stored(tx: &mut sqlx::PgConnection, who: &Actor) -> Result<(i64, i64), sqlx::Error> {
    sqlx::query_as("SELECT m.count, m.bytes + a.bytes
        FROM (SELECT count(*) AS count, coalesce(sum(octet_length(raw)::int8 + coalesce(octet_length(copy), 0)), 0)::int8 AS bytes
                FROM submission WHERE organization=$1 AND actor=$2 AND raw IS NOT NULL) m,
            (SELECT coalesce(sum(a.size), 0)::int8 AS bytes FROM draft_attachment a JOIN draft d ON d.id=a.draft_id WHERE d.organization=$1 AND d.actor=$2) a")
        .bind(&who.organization).bind(who.id).fetch_one(tx).await
}

/// Forget the oldest answers beyond the limit. A repeated request that old is checked against the revision alone.
/// `organization` is the one the answers are stored for: none for the server's settings.
pub async fn forget_answers(tx: &mut sqlx::PgConnection, organization: &str, actor: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM setting_request WHERE (organization, actor, route, request_id) IN (SELECT organization, actor, route, request_id FROM setting_request
            WHERE organization=$1 AND actor=$2 ORDER BY created_at DESC OFFSET $3)")
        .bind(organization).bind(actor).bind(ANSWERS).execute(tx).await?;
    Ok(())
}

/// Tests may make the space for downloaded mail smaller; nothing can make it larger.
fn cache() -> i64 {
    static LIMIT: OnceLock<i64> = OnceLock::new();
    *LIMIT.get_or_init(|| std::env::var("FP_MAIL_TEST_CACHE_BYTES").ok().and_then(|v| v.parse().ok()).unwrap_or(CACHE).clamp(1, CACHE))
}

/// Cached mail is removed so many messages at a time, each time in a transaction of its own: the removal of everything
/// together can take longer than any time limit, and would then start from the beginning for ever.
pub const REMOVED_TOGETHER: usize = 100;

/// These messages lose their content. They stay listed, and are read from the mail server when somebody opens them.
/// REMOVED_TOGETHER at most.
pub async fn expire(tx: &mut sqlx::PgConnection, messages: &[Uuid]) -> Result<(), sqlx::Error> {
    crate::pool::brief(tx).await?;
    sqlx::query(&format!("WITH removed AS (DELETE FROM message_body WHERE message_id = ANY($1) RETURNING message_id)
        UPDATE message SET body_state='expired', body_text=NULL, search={}
        WHERE id = ANY($1) AND (body_state='pending' OR id IN (SELECT message_id FROM removed))", crate::sync::SEARCH))
        .bind(messages).execute(tx).await?;
    Ok(())
}

/// Before more mail is downloaded: the member's newest messages keep, or get, their content, as many as there is room for.
/// These are the others, to be treated as after the retention period (`expire`).
pub async fn beyond_cache(db: &sqlx::PgPool, organization: &str, member: Uuid) -> Result<Vec<Uuid>, sqlx::Error> {
    let mut tx = crate::pool::patient(db).await?;
    sqlx::query_scalar("SELECT id FROM (
            SELECT m.id, sum(coalesce(octet_length(b.raw), m.size)::int8) OVER (ORDER BY m.sent_at DESC, m.id) AS bytes
            FROM message m JOIN account a ON a.id=m.account_id LEFT JOIN message_body b ON b.message_id=m.id
            WHERE a.organization=$1 AND a.actor=$2 AND m.body_state IN ('pending','cached')) ranked WHERE bytes > $3")
        .bind(organization).bind(member).bind(cache()).fetch_all(&mut *tx).await
}

/// Records of messages that were sent or cancelled, and the content of those that failed or may have been sent, go after 90
/// days without a change. A message that Calendar asked for keeps its record, which Calendar can still ask about. A failed
/// message's draft stays.
pub async fn forget_messages(db: &sqlx::PgPool) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM submission WHERE id IN (SELECT id FROM submission s WHERE s.status IN ('relayed','cancelled') AND s.updated_at < clock_timestamp() - interval '90 days'
            AND (s.status='cancelled' OR s.sent_copy NOT IN ('pending','appended')) AND NOT EXISTS (SELECT FROM scheduling_operation o WHERE o.submission_id=s.id)
            ORDER BY s.updated_at LIMIT 1000)").execute(db).await?;
    sqlx::query("UPDATE submission SET raw=NULL, copy=NULL WHERE id IN (SELECT id FROM submission WHERE status IN ('failed','unknown') AND raw IS NOT NULL
            AND updated_at < clock_timestamp() - interval '90 days' ORDER BY updated_at LIMIT 10 FOR UPDATE SKIP LOCKED)
            AND status IN ('failed','unknown') AND updated_at < clock_timestamp() - interval '90 days'").execute(db).await?;
    Ok(())
}
