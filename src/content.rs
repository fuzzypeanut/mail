//! Large values are read from and written to the database in parts. The database client holds a whole value several times
//! over (in the arguments, in the connection's buffer, which it keeps, and as the value), and Mail has little memory.

use sqlx::PgConnection;
use uuid::Uuid;

const PART: usize = 1024 * 1024;

/// Read a stored value: `raw` or `copy` of a submission, or `data` of a draft attachment. None when there is none, also
/// when it is removed meanwhile.
pub async fn read(db: &mut PgConnection, table: &'static str, column: &'static str, id: Uuid) -> Result<Option<Vec<u8>>, sqlx::Error> {
    let size: Option<Option<i32>> = sqlx::query_scalar(&format!("SELECT octet_length({column}) FROM {table} WHERE id=$1")).bind(id).fetch_optional(&mut *db).await?;
    let Some(Some(size)) = size else { return Ok(None) };
    let statement = format!("SELECT substring({column} FROM $2 FOR $3) FROM {table} WHERE id=$1");
    let mut value = Vec::with_capacity(size as usize);
    while value.len() < size as usize {
        let part: Option<Option<Vec<u8>>> = sqlx::query_scalar(&statement).bind(id).bind(value.len() as i32 + 1).bind(PART as i32).fetch_optional(&mut *db).await?;
        match part { Some(Some(part)) if !part.is_empty() => value.extend_from_slice(&part), _ => return Ok(None) }
    }
    Ok(Some(value))
}

/// Store `raw` or `copy` of a submission. Call it in a transaction.
pub async fn write(db: &mut PgConnection, submission: Uuid, column: &'static str, value: &[u8]) -> Result<(), sqlx::Error> {
    if value.len() <= PART {
        sqlx::query(&format!("UPDATE submission SET {column}=$2 WHERE id=$1")).bind(submission).bind(value).execute(db).await?;
        return Ok(());
    }
    for (place, part) in value.chunks(PART).enumerate() {
        sqlx::query("INSERT INTO content_part (submission_id,place,data) VALUES ($1,$2,$3)").bind(submission).bind(place as i32).bind(part).execute(&mut *db).await?;
    }
    sqlx::query(&format!("UPDATE submission SET {column}=(SELECT string_agg(data, ''::bytea ORDER BY place) FROM content_part WHERE submission_id=$1) WHERE id=$1"))
        .bind(submission).execute(&mut *db).await?;
    sqlx::query("DELETE FROM content_part WHERE submission_id=$1").bind(submission).execute(&mut *db).await?;
    Ok(())
}
