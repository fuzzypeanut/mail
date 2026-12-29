//! Mail's connections to its PostgreSQL. Requests and workers are given up at any point: at a time limit, when a claim or
//! a member's access is lost, or because the client went away. What they leave on a connection must not reach the next user.

use std::time::Duration;
use sqlx::{PgPool, Postgres, Transaction, postgres::{PgConnectOptions, PgPoolOptions}};

/// A connection that was given up during a statement comes back only when the statement has ended. So a statement ends
/// after the time for which anybody waits for its request, and sooner when it only waits for somebody else's lock.
const STATEMENT_TIME: Duration = Duration::from_secs(30);
const LOCK_TIME: Duration = Duration::from_secs(10);
/// The same for the statements of a transaction from `patient`.
const PATIENT_STATEMENT_TIME: Duration = Duration::from_secs(300);
const PATIENT_LOCK_TIME: Duration = Duration::from_secs(60);

/// A transaction for work that takes as long as there is mail, or that nobody waits for: workers have few of them at a time.
pub async fn patient(db: &PgPool) -> Result<Transaction<'static, Postgres>, sqlx::Error> {
    let mut tx = db.begin().await?;
    sqlx::query("SELECT set_config('statement_timeout', $1, true), set_config('lock_timeout', $2, true)")
        .bind(PATIENT_STATEMENT_TIME.as_millis().to_string()).bind(PATIENT_LOCK_TIME.as_millis().to_string()).execute(&mut *tx).await?;
    Ok(tx)
}

/// The ordinary limit again, for one step of such work.
pub async fn brief(tx: &mut sqlx::PgConnection) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT set_config('statement_timeout', $1, true)").bind(STATEMENT_TIME.as_millis().to_string()).execute(tx).await?;
    Ok(())
}

pub fn pool(connections: u32) -> PgPoolOptions {
    PgPoolOptions::new().max_connections(connections).after_release(|connection, _| Box::pin(tidy(connection)))
}

pub fn limited(options: PgConnectOptions) -> PgConnectOptions {
    options.options([("statement_timeout", STATEMENT_TIME.as_millis().to_string()), ("lock_timeout", LOCK_TIME.as_millis().to_string())])
}

/// Prepares a connection for its next user when it comes back to the pool, also from a request that gave up at a time
/// limit or because its client went away. It covers two faults of sqlx 0.8.6, which 0.9.1 repairs, and a habit:
/// - A statement that fails after its request gave up leaves its error on the connection. sqlx then closes the
///   connection, which over TLS waits for PostgreSQL to say more and may never end, and the pool counts it as taken for
///   good. When every connection is lost, nothing is answered until a restart (issue 4449). So the error is read here.
/// - A `begin` that is given up leaves its transaction open. The next statement without a transaction of its own runs in
///   it, is answered as done and is never committed (issue 4393). So any open transaction is ended here. The pair does
///   nothing on a sound connection; `ROLLBACK` alone would put a warning into PostgreSQL's log each time. In a failed
///   transaction `BEGIN` is refused, and then only `ROLLBACK` helps.
/// - A connection keeps its buffers at the size of the largest content it has carried. So they shrink here; the last one
///   goes with the ping that the pool sends next.
async fn tidy(connection: &mut sqlx::PgConnection) -> std::result::Result<bool, sqlx::Error> {
    use sqlx::{Connection, Executor};
    let mut result = connection.execute("BEGIN; ROLLBACK").await;
    for _ in 0..3 {
        if !matches!(result, Err(sqlx::Error::Database(_))) { break; }
        result = connection.execute("ROLLBACK").await;
    }
    result?;
    connection.shrink_buffers();
    Ok(true)
}
