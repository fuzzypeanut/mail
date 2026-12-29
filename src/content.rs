//! Large values are read from and written to the database in parts. The database client holds a whole value several times
//! over (in the arguments, in the connection's buffer, which it keeps, and as the value), and Mail has little memory.

use std::{collections::BTreeMap, ops::Deref, sync::{Arc, Mutex}, time::Duration};
use sqlx::PgConnection;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, SemaphorePermit};
use uuid::Uuid;
use crate::{Fault, UNAVAILABLE};

const PART: usize = 1024 * 1024;

/// What reading messages and putting them together may take of Mail's memory (256 MiB) at the same time, in KiB. Small messages
/// have a part of their own, so that opening one doesn't wait for a large one that a slow server sends. What is on its way out
/// has 64 MiB beside this (`send::Limits`), and the bounds of `html` keep two cleanings to a few MiB each.
static SMALL: Semaphore = Semaphore::const_new(SMALL_KIB);
static LARGE: Semaphore = Semaphore::const_new(LARGE_KIB);
const SMALL_KIB: usize = 32 * 1024;
const LARGE_KIB: usize = 104 * 1024;
/// Up to this size a reservation counts as small.
const SMALL_MOST: usize = 8 * 1024 * 1024;
/// How long a request waits for its turn, within the 30 seconds that the Gateway waits for the answer, and longer than
/// anybody may take for a download (`messages::DOWNLOAD`).
const WAIT: Duration = Duration::from_secs(25);

/// What one member may have of something that all members share, so that nobody can keep the others from it.
pub struct Shares { each: usize, members: Mutex<BTreeMap<Uuid, Arc<Semaphore>>> }

/// One member's share, until this is dropped.
pub struct Share { _permit: Option<OwnedSemaphorePermit> }

impl Shares {
    pub const fn new(each: usize) -> Shares { Shares { each, members: Mutex::new(BTreeMap::new()) } }

    /// Wait until this member has one of their own shares free.
    pub async fn take(&self, member: Uuid) -> Share {
        let own = {
            let mut members = self.members.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            // Those who hold and those who wait have a reference of their own.
            if members.len() >= 1000 { members.retain(|_, own| Arc::strong_count(own) > 1) }
            members.entry(member).or_insert_with(|| Arc::new(Semaphore::new(self.each))).clone()
        };
        Share { _permit: own.acquire_owned().await.ok() }
    }
}

/// Of the reservations of requests, one member has at most two small ones and one large one at a time. Two small ones are at
/// most half of what there is for them.
static SMALL_SHARES: Shares = Shares::new(2);
static LARGE_SHARES: Shares = Shares::new(1);

/// Memory that is reserved until this is dropped.
pub struct Space { _permit: Option<SemaphorePermit<'static>>, _share: Option<Share> }

fn part(bytes: usize) -> (&'static Semaphore, u32) {
    let (pool, most) = if bytes <= SMALL_MOST { (&SMALL, SMALL_KIB) } else { (&LARGE, LARGE_KIB) };
    (pool, bytes.div_ceil(1024).clamp(1, most) as u32)
}

/// Reserve room for this many bytes, and wait until there is. More than there is altogether counts as all of it. Never ask
/// for a second reservation while holding one: two that do so can wait for each other for ever.
pub async fn reserve(bytes: usize) -> Space {
    let (pool, kib) = part(bytes);
    Space { _permit: pool.acquire_many(kib).await.ok(), _share: None }
}

/// The same without waiting. None if there is no room now.
#[allow(dead_code)]
pub fn try_reserve(bytes: usize) -> Option<Space> {
    let (pool, kib) = part(bytes);
    pool.try_acquire_many(kib).ok().map(|permit| Space { _permit: Some(permit), _share: None })
}

/// Room to read a message of this size for a member's request: the message, and its decoded content beside it.
pub async fn reading(member: Uuid, size: usize) -> Result<Space, Fault> {
    let bytes = 2 * size + 64 * 1024;
    tokio::time::timeout(WAIT, async {
        // First the member's own share: who waits for that holds nothing that others wait for.
        let share = if bytes <= SMALL_MOST { &SMALL_SHARES } else { &LARGE_SHARES }.take(member).await;
        Space { _share: Some(share), ..reserve(bytes).await }
    }).await.map_err(|_| UNAVAILABLE)
}

/// A message with the memory that is reserved for it.
pub struct Raw { bytes: Vec<u8>, _space: Space }

impl Raw { pub fn new(bytes: Vec<u8>, space: Space) -> Raw { Raw { bytes, _space: space } } }
impl Deref for Raw { type Target = [u8]; fn deref(&self) -> &[u8] { &self.bytes } }

/// Read a stored value: `raw` or `copy` of a submission, `data` of a draft attachment, or `raw` of a message. None when there
/// is none, also when it is removed meanwhile.
pub async fn read(db: &mut PgConnection, table: &'static str, column: &'static str, id: Uuid) -> Result<Option<Vec<u8>>, sqlx::Error> {
    let key = if table == "message_body" { "message_id" } else { "id" };
    let size: Option<Option<i32>> = sqlx::query_scalar(&format!("SELECT octet_length({column}) FROM {table} WHERE {key}=$1")).bind(id).fetch_optional(&mut *db).await?;
    let Some(Some(size)) = size else { return Ok(None) };
    let statement = format!("SELECT substring({column} FROM $2 FOR $3) FROM {table} WHERE {key}=$1");
    let mut value = Vec::with_capacity(size as usize);
    while value.len() < size as usize {
        let part: Option<Option<Vec<u8>>> = sqlx::query_scalar(&statement).bind(id).bind(value.len() as i32 + 1).bind(PART as i32).fetch_optional(&mut *db).await?;
        match part { Some(Some(part)) if !part.is_empty() => value.extend_from_slice(&part), _ => return Ok(None) }
    }
    Ok(Some(value))
}

/// Store `raw` or `copy` of a submission. Call it in a transaction, as the two below.
pub async fn write(db: &mut PgConnection, submission: Uuid, column: &'static str, value: &[u8]) -> Result<(), sqlx::Error> {
    store(db, submission, &format!("UPDATE submission SET {column}={{}} WHERE id=$1"), value).await
}

/// Store the data of a draft attachment.
pub async fn write_attachment(db: &mut PgConnection, attachment: Uuid, value: &[u8]) -> Result<(), sqlx::Error> {
    store(db, attachment, "UPDATE draft_attachment SET data={} WHERE id=$1", value).await
}

/// Store the content of a received message.
pub async fn write_message(db: &mut PgConnection, message: Uuid, raw: &[u8]) -> Result<(), sqlx::Error> {
    store(db, message, "INSERT INTO message_body (message_id,raw) VALUES ($1,{}) ON CONFLICT (message_id) DO UPDATE SET raw=excluded.raw, cached_at=clock_timestamp()", raw).await
}

/// Run the statement for a row ($1) with the value in place of {}, which is sent in parts if it is large.
async fn store(db: &mut PgConnection, id: Uuid, statement: &str, value: &[u8]) -> Result<(), sqlx::Error> {
    if value.len() <= PART {
        sqlx::query(&statement.replace("{}", "$2")).bind(id).bind(value).execute(db).await?;
        return Ok(());
    }
    for (place, part) in value.chunks(PART).enumerate() {
        sqlx::query("INSERT INTO content_part (submission_id,place,data) VALUES ($1,$2,$3)").bind(id).bind(place as i32).bind(part).execute(&mut *db).await?;
    }
    sqlx::query(&statement.replace("{}", "(SELECT string_agg(data, ''::bytea ORDER BY place) FROM content_part WHERE submission_id=$1)")).bind(id).execute(&mut *db).await?;
    sqlx::query("DELETE FROM content_part WHERE submission_id=$1").bind(id).execute(&mut *db).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn one_member_has_one_large_reservation_and_leaves_room_for_others() {
        let soon = |member, size| tokio::time::timeout(Duration::from_millis(200), reading(member, size));
        let (one, other) = (Uuid::new_v4(), Uuid::new_v4());
        let large = 12 * 1024 * 1024;
        let held = soon(one, large).await.unwrap();
        assert!(soon(one, large).await.is_err(), "a second large one of the same member");
        assert!(soon(other, large).await.is_ok());
        let small = (soon(one, 1).await.unwrap(), soon(one, 1).await.unwrap());
        assert!(soon(one, 1).await.is_err(), "a third small one of the same member");
        assert!(soon(other, 1).await.is_ok());
        drop((held, small));
        // Two of the largest small ones leave room for another member too.
        let largest = (SMALL_MOST - 64 * 1024) / 2;
        let both = (soon(one, largest).await.unwrap(), soon(one, largest).await.unwrap());
        assert_eq!(LARGE.available_permits(), LARGE_KIB, "they count as small");
        assert!(soon(other, largest).await.is_ok());
        drop(both);
        assert!(soon(one, large).await.is_ok() && soon(one, 1).await.is_ok());
    }
}