//! Persistent drafts with optimistic revisions, reply/forward preparation and chunked attachments.

use std::sync::Arc;
use axum::{body::Bytes, extract::{Query, State}, http::{HeaderMap, StatusCode, header}, response::IntoResponse, Json};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::Row;
use uuid::Uuid;
use crate::{App, Actor, Fault, Reply, INVALID, MISSING, STALE, TOO_LARGE, actor, body, content::{OBJECT, answer, answering}, if_match, messages, mime::{self, Mailbox}, ok, storage};

pub const ATTACHMENT_LIMIT: i64 = 20 * 1024 * 1024;
pub const MESSAGE_LIMIT: i64 = 25 * 1024 * 1024;
const HTML_LIMIT: usize = 2 * 1024 * 1024;
pub const SUBMITTED: Fault = Fault(StatusCode::CONFLICT, "DRAFT_SUBMITTED", "This message is already being sent.");

#[derive(Deserialize, Serialize, Default, Clone)]
#[serde(deny_unknown_fields)]
pub struct Fields {
    #[serde(default)] pub to: Vec<Mailbox>,
    #[serde(default)] pub cc: Vec<Mailbox>,
    #[serde(default)] pub bcc: Vec<Mailbox>,
    #[serde(default)] pub subject: String,
    #[serde(default)] pub html: String,
    #[serde(default)] pub account: Option<Uuid>,
}

pub fn valid_mailboxes(list: &[Mailbox]) -> bool {
    list.len() <= 100 && list.iter().all(|m| mime::valid_address(&m.address) && mime::header_safe(&m.name, 200))
}

/// Strip active content from composed HTML; recipients get the same inert markup. None if it exceeds the bounds
/// (`html::bounded`).
pub fn clean_html(html: &str) -> Option<String> {
    if !crate::html::bounded(html) { return None }
    Some(ammonia::Builder::default().add_generic_attributes(["style"]).url_schemes(["http", "https", "mailto"].into_iter().collect())
        .link_rel(Some("noopener noreferrer")).clean(html).to_string())
}

impl Fields {
    async fn validate(mut self, member: Uuid) -> Result<Self, Fault> {
        if !valid_mailboxes(&self.to) || !valid_mailboxes(&self.cc) || !valid_mailboxes(&self.bcc)
            || !mime::header_safe(&self.subject, 998) || self.html.len() > HTML_LIMIT {
            return Err(INVALID);
        }
        for list in [&mut self.to, &mut self.cc, &mut self.bcc] {
            for m in list.iter_mut() { m.address = m.address.trim().to_owned(); m.name = m.name.trim().to_owned(); }
        }
        let html = std::mem::take(&mut self.html);
        self.html = crate::html::apart(member, move || clean_html(&html)).await?.ok_or(TOO_LARGE)?;
        Ok(self)
    }
}

#[derive(sqlx::FromRow)]
pub struct Draft {
    pub id: Uuid,
    pub account_id: Uuid,
    pub revision: i64,
    pub message_id: String,
    pub to_addresses: sqlx::types::Json<Vec<Mailbox>>,
    pub cc_addresses: sqlx::types::Json<Vec<Mailbox>>,
    pub bcc_addresses: sqlx::types::Json<Vec<Mailbox>>,
    pub subject: String,
    pub html: String,
    pub in_reply_to: Option<String>,
    pub refs: Vec<String>,
    pub source_mode: Option<String>,
    pub state: String,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

const COLUMNS: &str = "id,account_id,revision,message_id,to_addresses,cc_addresses,bcc_addresses,subject,html,in_reply_to,refs,source_mode,state,updated_at";

pub async fn owned(db: impl sqlx::PgExecutor<'_>, who: &Actor, id: Uuid, lock: bool) -> Result<Draft, Fault> {
    let statement = format!("SELECT {COLUMNS} FROM draft WHERE id=$1 AND organization=$2 AND actor=$3{}", if lock { " FOR UPDATE" } else { "" });
    sqlx::query_as(&statement).bind(id).bind(&who.organization).bind(who.id).fetch_optional(db).await?.ok_or(MISSING)
}

async fn attachments_json(app: &App, draft: Uuid) -> Result<Vec<Value>, Fault> {
    let rows = sqlx::query("SELECT id, filename, content_type, size, received FROM draft_attachment WHERE draft_id=$1 ORDER BY created_at, id")
        .bind(draft).fetch_all(&app.db).await?;
    Ok(rows.iter().map(|r| json!({"id": r.get::<Uuid,_>(0), "name": r.get::<String,_>(1), "contentType": r.get::<String,_>(2),
        "size": r.get::<i32,_>(3), "received": r.get::<i32,_>(4)})).collect())
}

async fn draft_json(app: &App, draft: &Draft) -> Result<Value, Fault> {
    Ok(json!({
        "id": draft.id, "accountId": draft.account_id, "revision": draft.revision, "to": draft.to_addresses.0, "cc": draft.cc_addresses.0,
        "bcc": draft.bcc_addresses.0, "subject": draft.subject, "html": draft.html, "inReplyTo": draft.in_reply_to,
        "mode": draft.source_mode, "state": draft.state, "updatedAt": draft.updated_at, "attachments": attachments_json(app, draft.id).await?,
    }))
}

pub async fn list(State(app): State<Arc<App>>, headers: HeaderMap) -> Reply {
    let who = actor(&app, &headers).await?;
    let size = sqlx::query_scalar("SELECT coalesce(sum(size),0)::int8 FROM (SELECT octet_length(to_addresses::text) AS size FROM draft
        WHERE organization=$1 AND actor=$2 AND state='editing' ORDER BY updated_at DESC LIMIT 200) d").bind(&who.organization).bind(who.id).fetch_one(&app.db).await?;
    let space = answering(who.id, size, 0, 0).await?;
    let rows = sqlx::query("SELECT id, account_id, revision, subject, to_addresses, updated_at, state FROM draft
        WHERE organization=$1 AND actor=$2 AND state='editing' ORDER BY updated_at DESC LIMIT 200")
        .bind(&who.organization).bind(who.id).fetch_all(&app.db).await?;
    #[derive(Serialize)]
    struct Item<'a> { #[serde(flatten)] head: Value, to: &'a sqlx::types::JsonRawValue }
    #[derive(Serialize)]
    struct Items<'a> { items: Vec<Item<'a>> }
    answer(space, ok(Items { items: rows.iter().map(|r| Item { to: r.get::<sqlx::types::Json<_>,_>(4).0, head: json!({"id": r.get::<Uuid,_>(0),
        "accountId": r.get::<Uuid,_>(1), "revision": r.get::<i64,_>(2), "subject": r.get::<String,_>(3),
        "updatedAt": r.get::<chrono::DateTime<chrono::Utc>,_>(5)}) }).collect() }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target { id: Uuid }

pub async fn read(State(app): State<Arc<App>>, headers: HeaderMap, Query(target): Query<Target>) -> Reply {
    let who = actor(&app, &headers).await?;
    let size: Option<(i64, i64)> = sqlx::query_as("SELECT octet_length(html)::int8 + octet_length(to_addresses::text) + octet_length(cc_addresses::text)
        + octet_length(bcc_addresses::text), (jsonb_array_length(to_addresses) + jsonb_array_length(cc_addresses) + jsonb_array_length(bcc_addresses))::int8 FROM draft WHERE id=$1 AND organization=$2 AND actor=$3").bind(target.id).bind(&who.organization).bind(who.id)
        .fetch_optional(&app.db).await?;
    let (size, mailboxes) = size.ok_or(MISSING)?;
    let space = answering(who.id, size, mailboxes, OBJECT).await?;
    let draft = owned(&app.db, &who, target.id, false).await?;
    let value = draft_json(&app, &draft).await?;
    answer(space, Ok(([(header::ETAG, format!("\"{}\"", draft.revision))], Json(value)).into_response()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Create {
    account: Uuid,
    mode: Option<String>,
    source: Option<Uuid>,
    #[serde(default)]
    fields: Option<Fields>,
}

fn escape(text: &str) -> String { text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;") }

fn prefixed(subject: &str, prefix: &str) -> String {
    let lower = subject.to_ascii_lowercase();
    if lower.starts_with(&prefix.to_ascii_lowercase()) { subject.to_owned() } else { format!("{prefix} {subject}") }
}

fn person(m: &Mailbox) -> String { if m.name.is_empty() { escape(&m.address) } else { format!("{} &lt;{}&gt;", escape(&m.name), escape(&m.address)) } }

pub fn new_message_id(account_email: &str) -> String {
    let domain = account_email.rsplit_once('@').map(|(_, d)| d).filter(|d| crate::net::valid_host(d)).unwrap_or("fuzzypeanut.invalid");
    format!("{}@{}", Uuid::new_v4().simple(), domain)
}

pub async fn create(State(app): State<Arc<App>>, headers: HeaderMap, bytes: Bytes) -> Reply {
    let who = actor(&app, &headers).await?;
    let request: Create = body(&headers, &bytes)?;
    let account = crate::access::account(&app, &who, request.account, crate::access::Level::Full).await?;
    let mut fields = request.fields.unwrap_or_default().validate(who.id).await?;
    let mut in_reply_to = None;
    let mut refs: Vec<String> = Vec::new();
    // The message, and later its room for the answer, which has its content too.
    let mut held: Option<crate::content::Raw> = None;
    let mode = request.mode.as_deref();
    if let Some(source) = request.source {
        let (_, raw) = messages::raw(&app, &who, source).await?;
        let (raw, summary, view, quoted) = crate::html::apart(who.id, move || {
            // The quotation goes inside of other elements, here and in the replies to this one.
            let fits = |quoted: &String| quoted.len() + 64 * 1024 <= HTML_LIMIT && crate::html::bounded(&format!("{}{quoted}", "<blockquote>".repeat(8)));
            let summary = mime::summarize(&raw);
            let (mut view, _) = mime::view(&raw)?;
            let quoted = view.html.take().and_then(|html| clean_html(&html.replace(" data-fp-style=\"", " style=\""))).filter(fits)
                .unwrap_or_else(|| format!("<pre>{}</pre>", escape(&view.text)));
            Some((raw, summary, view, quoted))
        }).await?.ok_or(INVALID)?;
        let date = summary.sent_at.map(|d| d.format("%a, %d %b %Y %H:%M UTC").to_string()).unwrap_or_default();
        let me = account.email.to_ascii_lowercase();
        match mode {
            Some(m @ ("reply" | "reply-all")) => {
                let primary = if view.reply_to.is_empty() { vec![summary.from.clone()] } else { view.reply_to.clone() };
                fields.to = primary;
                if m == "reply-all" {
                    let mut cc: Vec<Mailbox> = view.to.iter().chain(view.cc.iter()).cloned().collect();
                    cc.retain(|c| !c.address.eq_ignore_ascii_case(&me) && !fields.to.iter().any(|t| t.address.eq_ignore_ascii_case(&c.address)));
                    cc.dedup_by(|a, b| a.address.eq_ignore_ascii_case(&b.address));
                    cc.truncate(100);
                    fields.cc = cc;
                }
                fields.to.retain(|t| !t.address.eq_ignore_ascii_case(&me) || m == "reply");
                fields.subject = prefixed(&summary.subject, "Re:");
                fields.html = format!("<p></p><p>On {date}, {} wrote:</p><blockquote>{}</blockquote>", person(&summary.from), quoted);
                in_reply_to = summary.message_id.clone();
                refs = summary.refs.clone();
                if let Some(id) = &summary.message_id { refs.push(id.clone()) }
                refs.truncate(50);
            }
            Some("forward") => {
                fields.subject = prefixed(&summary.subject, "Fwd:");
                let to = view.to.iter().map(person).collect::<Vec<_>>().join(", ");
                fields.html = format!("<p></p><p>---------- Forwarded message ----------<br>From: {}<br>Date: {date}<br>Subject: {}<br>To: {to}</p>{}",
                    person(&summary.from), escape(&summary.subject), quoted);
            }
            _ => return Err(INVALID),
        }
        fields = fields.validate(who.id).await?;
        held = Some(raw);
    } else if mode.is_some() {
        return Err(INVALID);
    }
    let id = Uuid::new_v4();
    let mut tx = app.db.begin().await?;
    storage::draft(&mut tx, &who).await?;
    sqlx::query("INSERT INTO draft (organization,actor,id,account_id,message_id,to_addresses,cc_addresses,bcc_addresses,subject,html,
        in_reply_to,refs,source_message,source_mode) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)")
        .bind(&who.organization).bind(who.id).bind(id).bind(account.id).bind(new_message_id(&account.email))
        .bind(sqlx::types::Json(&fields.to)).bind(sqlx::types::Json(&fields.cc)).bind(sqlx::types::Json(&fields.bcc))
        .bind(&fields.subject).bind(&fields.html).bind(&in_reply_to).bind(&refs).bind(request.source).bind(mode)
        .execute(&mut *tx).await?;
    if let Some(raw) = held.as_ref().filter(|_| mode == Some("forward")) {
        // Forwarding includes the original attachments within the outgoing size limits.
        let message = mime::parse(raw).ok_or(INVALID)?;
        let mut total = 0i64;
        for info in mime::attachments(&message) {
            if let Some((info, bytes)) = mime::attachment_bytes(&message, info.index) {
                total += bytes.len() as i64;
                if bytes.len() as i64 > ATTACHMENT_LIMIT || total > MESSAGE_LIMIT { return Err(TOO_LARGE) }
                storage::attachment(&mut tx, &who, id, bytes.len() as i64).await?;
                let attachment = Uuid::new_v4();
                sqlx::query("INSERT INTO draft_attachment (draft_id,id,filename,content_type,size,received,content_id) VALUES ($1,$2,$3,$4,$5,$5,$6)")
                    .bind(id).bind(attachment).bind(&info.name).bind(&info.content_type).bind(bytes.len() as i32)
                    .bind(info.inline.then_some(info.content_id).flatten()).execute(&mut *tx).await?;
                crate::content::write_attachment(&mut tx, attachment, &bytes).await?;
            }
        }
    }
    tx.commit().await?;
    let draft = owned(&app.db, &who, id, false).await?;
    answer(held.map(|raw| raw.done()), Ok((StatusCode::CREATED, Json(draft_json(&app, &draft).await?)).into_response()))
}

/// Autosave. The If-Match revision must equal the stored revision.
pub async fn save(State(app): State<Arc<App>>, headers: HeaderMap, Query(target): Query<Target>, bytes: Bytes) -> Reply {
    let who = actor(&app, &headers).await?;
    let revision = if_match(&headers)?;
    let fields: Fields = body::<Fields>(&headers, &bytes)?.validate(who.id).await?;
    let mut tx = app.db.begin().await?;
    let draft = owned(&mut *tx, &who, target.id, true).await?;
    if draft.state != "editing" { return Err(SUBMITTED) }
    if draft.revision != revision {
        return Ok((StatusCode::PRECONDITION_FAILED, Json(json!({"code": STALE.1, "message": STALE.2, "revision": draft.revision}))).into_response());
    }
    let account = match fields.account { Some(account) => crate::access::account_in(&mut *tx, &who, account, crate::access::Level::Full).await?.id, None => draft.account_id };
    let next = revision + 1;
    sqlx::query("UPDATE draft SET to_addresses=$2, cc_addresses=$3, bcc_addresses=$4, subject=$5, html=$6, account_id=$7, revision=$8,
        updated_at=clock_timestamp() WHERE id=$1")
        .bind(draft.id).bind(sqlx::types::Json(&fields.to)).bind(sqlx::types::Json(&fields.cc)).bind(sqlx::types::Json(&fields.bcc))
        .bind(&fields.subject).bind(&fields.html).bind(account).bind(next).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(([(header::ETAG, format!("\"{next}\""))], Json(json!({"id": draft.id, "revision": next}))).into_response())
}

pub async fn discard(State(app): State<Arc<App>>, headers: HeaderMap, Query(target): Query<Target>) -> Reply {
    let who = actor(&app, &headers).await?;
    let revision = if_match(&headers)?;
    let deleted = sqlx::query("DELETE FROM draft WHERE id=$1 AND organization=$2 AND actor=$3 AND revision=$4 AND state='editing'")
        .bind(target.id).bind(&who.organization).bind(who.id).bind(revision).execute(&app.db).await?;
    if deleted.rows_affected() == 0 { owned(&app.db, &who, target.id, false).await?; return Err(STALE) }
    ok(json!({"deleted": true}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DraftTarget { draft: Uuid }

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Begin { name: String, content_type: String, size: i64 }

pub fn valid_content_type(value: &str) -> bool {
    let Some((kind, sub)) = value.split_once('/') else { return false };
    value.len() <= 100 && [kind, sub].iter().all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-' | '_')))
}

pub async fn begin_attachment(State(app): State<Arc<App>>, headers: HeaderMap, Query(target): Query<DraftTarget>, bytes: Bytes) -> Reply {
    let who = actor(&app, &headers).await?;
    let begin: Begin = body(&headers, &bytes)?;
    let content_type = begin.content_type.to_ascii_lowercase();
    if begin.size < 0 || !valid_content_type(&content_type) || begin.name.trim().is_empty() || begin.name.len() > 255 { return Err(INVALID) }
    if begin.size > ATTACHMENT_LIMIT { return Err(TOO_LARGE) }
    let mut tx = app.db.begin().await?;
    let draft = owned(&mut *tx, &who, target.draft, true).await?;
    if draft.state != "editing" { return Err(SUBMITTED) }
    let used: i64 = sqlx::query_scalar("SELECT coalesce(sum(size),0)::int8 FROM draft_attachment WHERE draft_id=$1").bind(draft.id).fetch_one(&mut *tx).await?;
    if used + begin.size > MESSAGE_LIMIT { return Err(TOO_LARGE) }
    storage::attachment(&mut tx, &who, draft.id, begin.size).await?;
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO draft_attachment (draft_id,id,filename,content_type,size) VALUES ($1,$2,$3,$4,$5)")
        .bind(draft.id).bind(id).bind(mime::safe_filename(&begin.name)).bind(&content_type).bind(begin.size as i32).execute(&mut *tx).await?;
    sqlx::query("UPDATE draft SET revision=revision+1, updated_at=clock_timestamp() WHERE id=$1").bind(draft.id).execute(&mut *tx).await?;
    tx.commit().await?;
    ok(json!({"id": id, "revision": draft.revision + 1}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Chunk { id: Uuid, offset: i64 }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkBody { data: String }

/// Lock an attachment with its draft, so a message can't start sending while its attachments change.
async fn owned_attachment(tx: &mut sqlx::PgConnection, who: &Actor, id: Uuid) -> Result<(Uuid, i32, i32), Fault> {
    let draft: Uuid = sqlx::query_scalar("SELECT draft_id FROM draft_attachment WHERE id=$1").bind(id).fetch_optional(&mut *tx).await?.ok_or(MISSING)?;
    if owned(&mut *tx, who, draft, true).await?.state != "editing" { return Err(SUBMITTED) }
    let row = sqlx::query("SELECT size, received FROM draft_attachment WHERE id=$1 FOR UPDATE").bind(id).fetch_optional(&mut *tx).await?.ok_or(MISSING)?;
    Ok((draft, row.get(0), row.get(1)))
}

/// Append one sequential chunk. Re-sending an already received chunk is acknowledged without change.
pub async fn upload_chunk(State(app): State<Arc<App>>, headers: HeaderMap, Query(chunk): Query<Chunk>, bytes: Bytes) -> Reply {
    let who = actor(&app, &headers).await?;
    let request: ChunkBody = body(&headers, &bytes)?;
    let data = STANDARD.decode(request.data.as_bytes()).map_err(|_| INVALID)?;
    if data.is_empty() || data.len() > messages::CHUNK { return Err(INVALID) }
    let mut tx = app.db.begin().await?;
    let (_, size, received) = owned_attachment(&mut tx, &who, chunk.id).await?;
    if chunk.offset + data.len() as i64 <= received as i64 { return ok(json!({"received": received})) }
    if chunk.offset != received as i64 || received as i64 + data.len() as i64 > size as i64 { return Err(Fault(StatusCode::CONFLICT, "OFFSET_MISMATCH", "Upload this attachment from the reported offset.")) }
    sqlx::query("UPDATE draft_attachment SET data=data||$2, received=received+$3 WHERE id=$1").bind(chunk.id).bind(&data).bind(data.len() as i32)
        .execute(&mut *tx).await?;
    tx.commit().await?;
    ok(json!({"received": received + data.len() as i32}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttachmentTarget { id: Uuid }

pub async fn remove_attachment(State(app): State<Arc<App>>, headers: HeaderMap, Query(target): Query<AttachmentTarget>) -> Reply {
    let who = actor(&app, &headers).await?;
    let mut tx = app.db.begin().await?;
    let (draft, _, _) = owned_attachment(&mut tx, &who, target.id).await?;
    sqlx::query("DELETE FROM draft_attachment WHERE id=$1").bind(target.id).execute(&mut *tx).await?;
    let revision: i64 = sqlx::query_scalar("UPDATE draft SET revision=revision+1, updated_at=clock_timestamp() WHERE id=$1 RETURNING revision")
        .bind(draft).fetch_one(&mut *tx).await?;
    tx.commit().await?;
    ok(json!({"deleted": true, "revision": revision}))
}
