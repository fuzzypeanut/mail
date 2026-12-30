//! Large values are read from and written to the database in parts. The database client holds a whole value several times
//! over (in the arguments, in the connection's buffer, which it keeps, and as the value), and Mail has little memory.

use std::{collections::BTreeMap, ops::Deref, pin::Pin, sync::{Arc, Mutex, atomic::{AtomicUsize, Ordering}}, task::{Context, Poll}, time::{Duration, Instant}};
use axum::{body::{Body, Bytes, HttpBody}, extract::Request, http::{Method, header}, middleware::Next, response::{IntoResponse, Response}};
use http_body_util::BodyExt;
use sqlx::PgConnection;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, SemaphorePermit};
use uuid::Uuid;
use crate::{Fault, Reply, TOO_LARGE, UNAVAILABLE};

const PART: usize = 1024 * 1024;

/// What reading messages and putting them together may take of Mail's memory (256 MiB) at the same time, in KiB. Small messages
/// have a part of their own, so that opening one doesn't wait for a large one that a slow server sends. What is on its way out
/// has 64 MiB beside this (`send::Limits`), and the bounds of `html` keep two cleanings to a few MiB each. The larger bodies
/// of requests and answers have a part too.
///
/// Who has room in `EXCHANGE` may ask for room in the other two, never the other way round.
static SMALL: Semaphore = Semaphore::const_new(SMALL_KIB);
static LARGE: Semaphore = Semaphore::const_new(LARGE_KIB);
const SMALL_KIB: usize = 32 * 1024;
const LARGE_KIB: usize = 104 * 1024;
static EXCHANGE: Semaphore = Semaphore::const_new(EXCHANGE_KIB);
const EXCHANGE_KIB: usize = 28 * 1024;
/// Two of this size leave room for an upload of another member. Longer answers have their room in the large part.
const EXCHANGE_MOST: usize = 10 * 1024 * 1024;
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
static EXCHANGE_SHARES: Shares = Shares::new(2);

/// How many wait for room now.
static WAITING: AtomicUsize = AtomicUsize::new(0);
struct Waiting;

impl Waiting { fn new() -> Waiting { WAITING.fetch_add(1, Ordering::Relaxed); Waiting } }
impl Drop for Waiting { fn drop(&mut self) { WAITING.fetch_sub(1, Ordering::Relaxed); } }

/// Memory that is reserved until this is dropped.
pub struct Space { _permit: Option<SemaphorePermit<'static>>, _share: Option<Share> }

impl Space {
    /// Give back what is more than this.
    fn keep(&mut self, bytes: usize) {
        let Some(permit) = &mut self._permit else { return };
        let more = permit.num_permits().saturating_sub(bytes.div_ceil(1024).max(1));
        drop(permit.split(more));
    }
}

fn part(bytes: usize) -> (&'static Semaphore, u32) {
    let (pool, most) = if bytes <= SMALL_MOST { (&SMALL, SMALL_KIB) } else { (&LARGE, LARGE_KIB) };
    (pool, bytes.div_ceil(1024).clamp(1, most) as u32)
}

/// Reserve room for this many bytes, and wait until there is. More than there is altogether counts as all of it. Never ask
/// for a second reservation while holding one: two that do so can wait for each other for ever.
pub async fn reserve(bytes: usize) -> Space {
    let (pool, kib) = part(bytes);
    let _waiting = Waiting::new();
    Space { _permit: pool.acquire_many(kib).await.ok(), _share: None }
}

/// Room for what synchronization fetches at once from a mail server that may be slow: in the large part, so that opening a
/// small message never waits for it.
pub async fn fetching(bytes: usize) -> Space {
    let _waiting = Waiting::new();
    Space { _permit: LARGE.acquire_many(bytes.div_ceil(1024).clamp(1, LARGE_KIB) as u32).await.ok(), _share: None }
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
    let _waiting = Waiting::new();
    tokio::time::timeout(WAIT, async {
        // First the member's own share: who waits for that holds nothing that others wait for.
        let share = if bytes <= SMALL_MOST { &SMALL_SHARES } else { &LARGE_SHARES }.take(member).await;
        Space { _share: Some(share), ..reserve(bytes).await }
    }).await.map_err(|_| UNAVAILABLE)
}

/// Bodies up to this size are not counted: they never wait.
pub const UNCOUNTED: usize = 64 * 1024;
/// The largest body of any route, which is also the most that the Gateway passes on.
const MOST: usize = 4 * 1024 * 1024;
/// A request waits for its turn only shortly before its body is read, because its proof is valid for a few seconds only.
const TURN: Duration = Duration::from_secs(2);
/// How long a client may take for an answer while others wait for room, in addition to the time that the answer needs at
/// SLOWEST bytes a second (about 256 kbit/s). A slow line gets all of it. A client that takes nothing for PATIENCE loses it.
/// While nobody waits, a client may be as slow as it likes.
const PATIENCE: Duration = Duration::from_secs(30);
const SLOWEST: usize = 32 * 1024;

async fn exchange(member: Uuid, bytes: usize, wait: Duration) -> Result<Space, Fault> {
    let (pool, shares, most) = if bytes <= EXCHANGE_MOST { (&EXCHANGE, &EXCHANGE_SHARES, EXCHANGE_KIB) } else { (&LARGE, &LARGE_SHARES, LARGE_KIB) };
    let _waiting = Waiting::new();
    tokio::time::timeout(wait, async {
        let share = shares.take(member).await;
        Space { _permit: pool.acquire_many(bytes.div_ceil(1024).clamp(1, most) as u32).await.ok(), _share: Some(share) }
    }).await.map_err(|_| UNAVAILABLE)
}

/// Answers up to this size are not counted: a page of 100 ordinary messages is smaller.
const UNCOUNTED_ANSWER: usize = 128 * 1024;
/// What a small object of JSON takes as a value beside its text: a map of its own, its keys and its place.
pub const OBJECT: usize = 900;
/// The same for a text in a list.
pub const TEXT: usize = 120;

/// What an answer takes whose values are this many bytes in the database, and `values` in number of EACH bytes. The bytes are
/// held as they come from there, taken apart, and as the answer, which grows by doubling.
fn needed(stored: i64, values: i64, each: usize) -> usize {
    (stored.max(0) as usize).saturating_mul(4).saturating_add((values.max(0) as usize).saturating_mul(each))
}

/// Room for such an answer. None for an ordinary one, which never waits. Not while holding a reservation of `reading`.
pub async fn answering(member: Uuid, stored: i64, values: i64, each: usize) -> Result<Option<Space>, Fault> {
    let bytes = needed(stored, values, each);
    if bytes <= 4 * UNCOUNTED { Ok(None) } else { exchange(member, bytes, WAIT).await.map(Some) }
}

/// The same for the answer to a request whose body has room already. It is always in the large part, which may be asked for
/// while the body is held.
pub async fn beside(member: Uuid, stored: i64, values: i64, each: usize) -> Result<Space, Fault> {
    let bytes = needed(stored, values, each);
    let _waiting = Waiting::new();
    tokio::time::timeout(WAIT, async {
        let share = LARGE_SHARES.take(member).await;
        Space { _permit: LARGE.acquire_many(bytes.div_ceil(1024).clamp(1, LARGE_KIB) as u32).await.ok(), _share: Some(share) }
    }).await.map_err(|_| UNAVAILABLE)
}

/// The most values in the body of a request: two full lists of settings, and more than every other body needs. The room for
/// a body is by its bytes, and a value can take many times its text.
pub const VALUES: usize = 40_000;

/// At least how many values a JSON text has: what begins a list or an object, and what separates values.
pub fn values(json: &[u8]) -> usize {
    let (mut count, mut text, mut marked) = (0, false, false);
    for byte in json {
        match byte {
            _ if marked => marked = false,
            b'\\' if text => marked = true,
            b'"' => text = !text,
            b',' | b'[' | b'{' if !text => count += 1,
            _ => {}
        }
    }
    count
}

/// The room that an answer has, for `counted`.
#[derive(Clone)]
struct Room(Arc<Mutex<Option<Space>>>);

/// Keep the room for an answer until it is sent.
pub fn answer(space: Option<Space>, reply: Reply) -> Reply {
    reply.map(|mut response| {
        if space.is_some() { response.extensions_mut().insert(Room(Arc::new(Mutex::new(space)))); }
        response
    })
}

/// Around every route: the larger bodies of requests and answers count in Mail's memory. A request has its room before its
/// body is read, and an answer until it is sent, because a client may read slowly.
pub async fn counted(request: Request, next: Next) -> Response {
    let length = match request.headers().get(header::CONTENT_LENGTH) {
        Some(length) => length.to_str().ok().and_then(|length| length.parse().ok()).unwrap_or(usize::MAX),
        None if request.body().is_end_stream() => 0,
        None => MOST,
    };
    // Whose share it is. All calls of applications have one together. Authorization checks the same proof before anything is done or answered.
    let member = if request.headers().contains_key("x-fp-service-call") { Ok(crate::routing::NOBODY) } else { crate::bearer(request.headers()).and_then(crate::claimed).map(|claims| claims.sub) };
    let reads = request.method() == Method::GET;
    let mut space = None;
    if length > UNCOUNTED {
        if length > MOST { return TOO_LARGE.into_response() }
        // The body, its values, and what goes to the database.
        match match member { Ok(member) => exchange(member, length * 5 / 2, TURN).await, Err(fault) => Err(fault) } {
            Ok(room) => space = Some(room),
            Err(fault) => {
                // Take the body from the connection and drop it: a client that is still sending would not see the answer.
                let mut body = request.into_body();
                let _ = tokio::time::timeout(TURN, async { while let Some(Ok(_)) = body.frame().await {} }).await;
                return fault.into_response();
            }
        }
    }
    let mut response = next.run(request).await;
    let size = response.body().size_hint().exact().unwrap_or(u64::MAX) as usize;
    if size <= UNCOUNTED_ANSWER { return response }
    let own = response.extensions_mut().remove::<Room>().and_then(|room| room.0.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).take());
    space = match (own, space, member) {
        (Some(own), _, _) => Some(own),
        (None, Some(space), _) => Some(space),
        // What was changed is changed: only the answer to a question can be refused.
        (None, None, Ok(member)) => match exchange(member, size, WAIT).await { Err(fault) if reads => return fault.into_response(), space => space.ok() },
        _ => None,
    };
    let (head, body) = response.into_parts();
    // Every answer is in one piece already.
    let Ok(body) = body.collect().await else { return UNAVAILABLE.into_response() };
    Response::from_parts(head, Body::new(sent(body.to_bytes(), space, PATIENCE)))
}

/// An answer that is sent in small copies, so that all of it can be dropped, with its room, when the client takes too long.
struct Sent { rest: Arc<Mutex<Option<Rest>>>, left: usize, timer: tokio::task::AbortHandle }

struct Rest { bytes: Bytes, moved: usize, since: Instant, last: Instant, _space: Option<Space> }

impl Rest {
    fn overdue(&self, patience: Duration) -> bool {
        self.last.elapsed() > patience || self.since.elapsed() > patience + Duration::from_secs_f64(self.moved as f64 / SLOWEST as f64)
    }
}

fn sent(bytes: Bytes, mut space: Option<Space>, patience: Duration) -> Sent {
    if let Some(space) = &mut space { space.keep(bytes.len()) }
    let (left, now) = (bytes.len(), Instant::now());
    let rest = Arc::new(Mutex::new(Some(Rest { bytes, moved: 0, since: now, last: now, _space: space })));
    let held = rest.clone();
    let timer = tokio::spawn(async move {
        loop {
            tokio::time::sleep(patience.min(Duration::from_millis(500))).await;
            let mut rest = held.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            if WAITING.load(Ordering::Relaxed) > 0 && rest.as_ref().is_none_or(|rest| rest.overdue(patience)) { *rest = None; return }
        }
    }).abort_handle();
    Sent { rest, left, timer }
}

impl HttpBody for Sent {
    type Data = Bytes;
    type Error = std::io::Error;
    fn poll_frame(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Result<hyper::body::Frame<Bytes>, std::io::Error>>> {
        if self.left == 0 { return Poll::Ready(None) }
        let part = {
            let mut rest = self.rest.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(rest) = rest.as_mut() else { return Poll::Ready(Some(Err(std::io::ErrorKind::TimedOut.into()))) };
            let part = rest.bytes.split_to(rest.bytes.len().min(UNCOUNTED));
            rest.moved += part.len();
            rest.last = Instant::now();
            Bytes::copy_from_slice(&part)
        };
        self.left -= part.len();
        Poll::Ready(Some(Ok(hyper::body::Frame::data(part))))
    }
    fn is_end_stream(&self) -> bool { self.left == 0 }
    fn size_hint(&self) -> hyper::body::SizeHint { hyper::body::SizeHint::with_exact(self.left as u64) }
}

impl Drop for Sent { fn drop(&mut self) { self.timer.abort() } }

/// A message with the memory that is reserved for it.
pub struct Raw { bytes: Vec<u8>, space: Space }

impl Raw {
    pub fn new(bytes: Vec<u8>, space: Space) -> Raw { Raw { bytes, space } }
    /// The message is not needed any more, and its room is for the answer.
    pub fn done(self) -> Space { self.space }
}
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

/// Store Mail's own copy of a message that goes to an application.
pub async fn write_routed(db: &mut PgConnection, message: Uuid, raw: &[u8]) -> Result<(), sqlx::Error> {
    store(db, message, "UPDATE routed_message SET raw={} WHERE id=$1", raw).await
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

/// What a test's own thread takes of the memory.
#[cfg(test)]
pub mod memory {
    use std::{alloc::{GlobalAlloc, Layout, System}, cell::Cell};

    struct Counted;
    #[global_allocator]
    static COUNTED: Counted = Counted;
    thread_local! { static NOW: Cell<isize> = const { Cell::new(0) }; static MOST: Cell<isize> = const { Cell::new(0) }; }

    fn add(bytes: isize) {
        let _ = NOW.try_with(|now| { now.set(now.get() + bytes); MOST.with(|most| most.set(most.get().max(now.get()))) });
    }
    // The system's allocator does all the work, with the arguments that it is meant to get.
    unsafe impl GlobalAlloc for Counted {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 { add(layout.size() as isize); unsafe { System.alloc(layout) } }
        unsafe fn dealloc(&self, at: *mut u8, layout: Layout) { add(-(layout.size() as isize)); unsafe { System.dealloc(at, layout) } }
        unsafe fn realloc(&self, at: *mut u8, layout: Layout, size: usize) -> *mut u8 {
            // Both exist while the content is copied.
            add(size as isize);
            add(-(layout.size() as isize));
            unsafe { System.realloc(at, layout, size) }
        }
    }

    /// What WORK takes at its worst moment, and what is left of it in its result, in bytes.
    pub fn taken<T>(work: impl FnOnce() -> T) -> (T, usize, usize) {
        let before = NOW.get();
        MOST.set(before);
        let result = work();
        (result, (MOST.get() - before).max(0) as usize, (NOW.get() - before).max(0) as usize)
    }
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

    fn bearer(member: Uuid) -> String {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        format!("Bearer x.{}.x", URL_SAFE_NO_PAD.encode(serde_json::json!({"sub": member, "organization_id": "one"}).to_string()))
    }

    fn head(member: Uuid, body: usize) -> String { format!("POST / HTTP/1.1\r\nhost: mail\r\nauthorization: {}\r\ncontent-length: {body}\r\n\r\n", bearer(member)) }

    /// One request on a connection of its own.
    async fn ask(to: std::net::SocketAddr, member: Uuid, method: Method, body: usize) -> hyper::Response<hyper::body::Incoming> {
        let request = Request::builder().method(method).uri("/").header("host", "mail").header("authorization", bearer(member))
            .body(http_body_util::Full::new(Bytes::from(vec![b'x'; body]))).unwrap();
        let stream = tokio::net::TcpStream::connect(to).await.unwrap();
        let (mut sender, connection) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream)).await.unwrap();
        tokio::spawn(connection);
        sender.send_request(request).await.unwrap()
    }

    #[tokio::test]
    async fn larger_bodies_and_answers_have_room_and_small_ones_never_wait() {
        const ANSWER: usize = EXCHANGE_MOST;
        let free = || EXCHANGE.available_permits();
        let given_back = async |kib: usize| {
            for _ in 0..200 { if free() == kib { return true } tokio::time::sleep(Duration::from_millis(10)).await }
            false
        };
        let seen = Arc::new(Mutex::new(Vec::new()));
        let noted = seen.clone();
        let app = axum::Router::new().route("/", axum::routing::get(|| async { "x".repeat(ANSWER) }).post(async move |body: Bytes| {
            noted.lock().unwrap().push(EXCHANGE.available_permits());
            body.len().to_string()
        })).layer(axum::extract::DefaultBodyLimit::max(MOST)).layer(axum::middleware::from_fn(counted));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await });
        let ask = |member, method, body| ask(to, member, method, body);
        let (one, other) = (Uuid::new_v4(), Uuid::new_v4());

        // A body has room while it is read, a small one takes none.
        assert_eq!(ask(one, Method::POST, 2 * 1024 * 1024).await.status(), 200);
        assert_eq!(ask(one, Method::POST, 100).await.status(), 200);
        assert_eq!(*seen.lock().unwrap(), [EXCHANGE_KIB - 5 * 1024, EXCHANGE_KIB]);
        assert!(given_back(EXCHANGE_KIB).await);

        // An answer has room until it is sent or dropped, and one member has two at most: a third request with a body is refused
        // without waiting long, one with a small body is answered, and so is another member.
        let (first, second) = (ask(one, Method::GET, 0).await, ask(one, Method::GET, 0).await);
        assert_eq!(free(), EXCHANGE_KIB - 2 * ANSWER / 1024);
        let refused = ask(one, Method::POST, 100_000).await;
        assert_eq!((refused.status().as_u16(), refused.headers().contains_key("retry-after")), (503, true));
        // A client that sends all of a large body before it reads anything gets that answer too.
        {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut stream = tokio::net::TcpStream::connect(to).await.unwrap();
            stream.write_all(head(one, MOST).as_bytes()).await.unwrap();
            stream.write_all(&vec![b'x'; MOST]).await.unwrap();
            let mut answer = [0; 12];
            stream.read_exact(&mut answer).await.unwrap();
            assert_eq!(&answer, b"HTTP/1.1 503");
        }
        assert_eq!(ask(one, Method::POST, 100).await.status(), 200);
        assert_eq!(ask(other, Method::POST, 2_800_000).await.status(), 200);
        assert_eq!(first.headers()["content-length"], ANSWER.to_string());
        assert_eq!(first.into_body().collect().await.unwrap().to_bytes().len(), ANSWER);
        drop(second);
        assert!(given_back(EXCHANGE_KIB).await);
        assert_eq!(ask(one, Method::POST, 100_000).await.status(), 200);

        // One that is not read is dropped after its time when somebody waits, also while the client does nothing.
        let short = Duration::from_millis(50);
        let mut slow = sent(Bytes::from(vec![0; ANSWER]), Some(exchange(one, ANSWER, WAIT).await.unwrap()), short);
        assert_eq!(slow.frame().await.unwrap().unwrap().into_data().unwrap().len(), UNCOUNTED);
        tokio::time::sleep(6 * short).await;
        assert_eq!(slow.frame().await.unwrap().unwrap().into_data().unwrap().len(), UNCOUNTED, "nobody waits");
        let waiting = Waiting::new();
        assert!(given_back(EXCHANGE_KIB).await);
        assert!(slow.frame().await.unwrap().is_err());
        drop(waiting);
    }

    #[test]
    fn a_slow_client_keeps_its_answer_and_one_that_stands_still_does_not() {
        let ago = |seconds| Instant::now() - Duration::from_secs(seconds);
        let rest = |moved, since, last| Rest { bytes: Bytes::new(), moved, since: ago(since), last: ago(last), _space: None }.overdue(PATIENCE);
        assert!(!rest(0, 29, 29) && rest(0, 31, 31));
        assert!(!rest(60 * SLOWEST, 80, 5), "slow, but it goes on");
        assert!(rest(60 * SLOWEST, 95, 5), "slower than that");
        assert!(rest(600 * SLOWEST, 80, 31), "it stands still after much progress");
    }
}
