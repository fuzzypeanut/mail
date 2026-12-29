//! Settings v1 for Mail (the platform's contracts/settings, PRD 0066 S-3) for PRD 0067: the server, organization and
//! personal levels, the member's own effective settings and the diagnosis of a member's settings. All are served on the
//! mailbox route. The personal and effective routes need only the member's own access to Mail in the delegated
//! organization. The server, organization and diagnosis routes need one of the platform's settings permissions as well,
//! which Authorization checks on every request (`permitted`).
//!
//! Four settings have a server and an organization level: blocked senders and mail domains (rule merge), the most days to
//! keep downloaded content (rule limit) and new-mail notifications (rule override, with a lock). The personal choice of
//! the last two stays where it always was: an account's retention period and the member's preferences.
//!
//! The personal route serves the settings that a generic editor can handle: blocked senders, and five values of the
//! member's preferences document (notifications, mark as read, next message after an action, undo time, keyboard
//! shortcuts). Those five are
//! stored only in that document (`preferences::Own`); this route and the preferences route read and write the same row.
//! The personal settings have one revision, which a change of any of the six advances, through either route. The
//! document has its own revision, which any change of the document advances, through either route. So a stale write is
//! refused on both. Settings that are private, a reference or kept for each account are not served here.

use std::{collections::BTreeMap, sync::Arc};
use axum::{body::Bytes, extract::{Path, State}, http::{HeaderMap, StatusCode}, response::IntoResponse, Json};
use fuzzypeanut_sdk::{AuthorizationCheck, Decision, DiagnosisGroupAccessCheck, SettingsPermission, SettingsPermissionCheck};
use fuzzypeanut_sdk::settings::{Bounds, Layers, LimitProposal, OverrideLayer, OverrideResult, affected_organizations, limit_conflict,
    merge_lists, resolve_limit, resolve_override};
use serde::{Deserialize, Deserializer, Serialize, de::{DeserializeSeed, Error, MapAccess, SeqAccess, Visitor}};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use crate::{ACTION, Actor, App, DENIED, Fault, INVALID, Reply, UNAVAILABLE, actor, audit, blocking, body, content::{OBJECT, Space, TEXT, UNCOUNTED, answer, answering, beside}, ok};
use crate::preferences::{self, Own};

/// The ID of the blocked senders. A settings declaration must give it the levels server, organization and personal, the
/// type list and the rule merge.
pub const BLOCKED_SENDERS: &str = "org.fuzzypeanut.mail.blocked-senders";
/// The mail domains ("our domains"): server and organization, type list, rule merge.
pub const DOMAINS: &str = "org.fuzzypeanut.mail.domains";
/// Days to keep downloaded content: all three levels, type number, rule limit, the personal value for each account.
pub const RETENTION: &str = "org.fuzzypeanut.mail.retention-days";
/// New-mail notifications: all three levels, type boolean, rule override.
pub const NOTIFICATIONS: &str = "org.fuzzypeanut.mail.notifications";
/// Personal only, type boolean, boolean, number and boolean: values of the member's preferences document.
pub const MARK_READ: &str = "org.fuzzypeanut.mail.mark-read";
pub const ADVANCE: &str = "org.fuzzypeanut.mail.advance-after-action";
pub const UNDO: &str = "org.fuzzypeanut.mail.undo-seconds";
pub const SHORTCUTS: &str = "org.fuzzypeanut.mail.keyboard-shortcuts";
/// Personal only and references to the member's own records, which are edited through Mail's API: the default account
/// (type text, an account ID) and, for each account, its rules in their order (type list, rule IDs).
pub const DEFAULT_ACCOUNT: &str = "org.fuzzypeanut.mail.default-account";
pub const RULES: &str = "org.fuzzypeanut.mail.rules";
/// Personal and private: diagnosis says only whether they are set.
pub const SIGNATURES: &str = "org.fuzzypeanut.mail.signatures";
pub const TEMPLATES: &str = "org.fuzzypeanut.mail.templates";
/// The same range as an account's own retention period.
const RETENTION_DAYS: std::ops::RangeInclusive<i64> = 7..=3650;
/// The most entries in one stored list (settings v1). PRD 0067 B-13 measures 1,000 personal entries.
pub const MAX_ENTRIES: usize = 10_000;
/// The longest entry before normalization: a 64-character local part, `@` and a 253-character domain, with some room.
const MAX_ENTRY: usize = 320;
const MAX_REVISION: i64 = 9_007_199_254_740_991;
/// The administrative Gateway asks for the server's values beside an organization's with this header, whose only value is
/// `server` (settings v1, "Inherited server values").
const INHERITED: &str = "x-fp-include-inherited";
/// Request IDs are scoped by route as well as by organization and member.
const PERSONAL: &str = "personal";

/// A settings conflict, in the contract's exact shape.
fn conflict(code: &'static str) -> Reply { Ok((StatusCode::CONFLICT, Json(json!({"code": code}))).into_response()) }

/// The explicitly stored values of the member's personal level: a setting without a choice of the member's is left out.
fn snapshot(revision: i64, blocked: Option<Vec<String>>, own: Own) -> Value {
    let mut values = Map::new();
    if let Some(entries) = blocked { values.insert(BLOCKED_SENDERS.into(), json!(entries)); }
    if let Some(value) = own.notifications { values.insert(NOTIFICATIONS.into(), json!({"value": value, "locked": false})); }
    if let Some(value) = own.mark_read { values.insert(MARK_READ.into(), json!(value)); }
    if let Some(value) = own.advance_after_action { values.insert(ADVANCE.into(), json!(value)); }
    if let Some(value) = own.undo_seconds { values.insert(UNDO.into(), json!(value)); }
    if let Some(value) = own.keyboard_shortcuts { values.insert(SHORTCUTS.into(), json!(value)); }
    json!({"revision": revision, "values": values})
}

/// The personal level as it is stored now.
async fn personal_snapshot(db: &mut sqlx::PgConnection, organization: &str, member: Uuid) -> Result<Value, sqlx::Error> {
    let revision: Option<i64> = sqlx::query_scalar("SELECT revision FROM personal_setting WHERE organization=$1 AND actor=$2")
        .bind(organization).bind(member).fetch_optional(&mut *db).await?;
    let blocked = blocking::personal(&mut *db, organization, member).await?;
    Ok(snapshot(revision.unwrap_or(0), blocked, preferences::own(db, organization, member).await?))
}

/// A personal on-or-off value: null clears the choice.
fn flag(value: &Value) -> Option<Option<bool>> {
    match value { Value::Null => Some(None), Value::Bool(on) => Some(Some(*on)), _ => None }
}

/// The personal undo time: null, or whole seconds up to the most the preferences allow.
fn seconds(value: &Value) -> Option<Option<u8>> {
    if value.is_null() { return Some(None) }
    value.as_u64().and_then(|seconds| u8::try_from(seconds).ok()).filter(|seconds| *seconds <= preferences::MAX_UNDO).map(Some)
}

/// The personal notification choice in the shape of the rule override: null, or a value that is not locked. Only a level
/// above the member can lock.
fn choice(value: &Value) -> Option<Option<bool>> {
    let Value::Object(layer) = value else { return value.is_null().then_some(None) };
    let known = layer.keys().all(|key| key == "value" || key == "locked");
    let unlocked = layer.get("locked").is_none_or(|locked| locked == &Value::Bool(false));
    layer.get("value").and_then(Value::as_bool).filter(|_| known && unlocked).map(Some)
}

/// The request ID in its canonical form: lower-case hexadecimal with hyphens.
fn request_id(value: &str) -> Option<Uuid> {
    let canonical = value.len() == 36 && value.bytes().enumerate()
        .all(|(i, b)| if matches!(i, 8 | 13 | 18 | 23) { b == b'-' } else { b.is_ascii_digit() || (b'a'..=b'f').contains(&b) });
    canonical.then(|| Uuid::parse_str(value).ok()).flatten()
}

/// A blocked-senders value of any level: null clears the list, an array of strings replaces it. Entries are normalized as
/// they are matched, and a repeated entry is kept once, where it first appears.
fn blocked_senders(value: &Value) -> Option<Option<Vec<String>>> { list(value, blocking::entry) }

/// A list value: null, or up to 10,000 strings that `normalize` accepts.
fn list(value: &Value, normalize: fn(&str) -> Option<String>) -> Option<Option<Vec<String>>> {
    let items = match value { Value::Null => return Some(None), Value::Array(items) if items.len() <= MAX_ENTRIES => items, _ => return None };
    let mut seen = std::collections::HashSet::new();
    let mut entries = Vec::new();
    for item in items {
        let entry = item.as_str().filter(|s| s.len() <= MAX_ENTRY).and_then(normalize)?;
        if seen.insert(entry.clone()) { entries.push(entry) }
    }
    Some(Some(entries))
}

/// One consistent view of the stored settings: a read-only transaction whose statements all see the database as it was
/// at the first of them. A level takes two statements and a decision usually takes several levels, so every reader of
/// settings reads inside one of these, and ends it before it does anything else, such as talking to a mail server.
/// Without it a reader could combine one level from before a change with another from after it: a policy that was never
/// in effect.
pub async fn consistent(db: &sqlx::PgPool) -> Result<sqlx::Transaction<'static, sqlx::Postgres>, sqlx::Error> {
    let mut tx = db.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY").execute(&mut *tx).await?;
    Ok(tx)
}

/// Room for the lists of the levels that an answer can have: the member's own, the organization's and the server's.
async fn room(app: &App, who: &Actor, member: Uuid) -> Result<Option<Space>, Fault> {
    let (size, entries) = entries(app, who, member).await?;
    // In effective settings each entry is an object with its source.
    answering(who.id, size, entries, OBJECT).await
}

/// How many bytes and entries those lists have.
async fn entries(app: &App, who: &Actor, member: Uuid) -> Result<(i64, i64), Fault> {
    Ok(sqlx::query_as("SELECT coalesce(sum(octet_length(entry)),0)::int8, count(*) FROM (
            SELECT entry FROM personal_blocked_sender WHERE organization=$1 AND actor=$2
            UNION ALL SELECT entry FROM level_entry WHERE (level='server' AND organization='') OR (level='organization' AND organization=$1)) e")
        .bind(&who.organization).bind(member).fetch_one(&app.db).await?)
}

/// The same for a write, whose answer has all entries of the level, also those of lists that it does not change. Beside the
/// body that is in memory, there are its entries as they were sent and as they are stored, and the answer.
async fn room_to_write(app: &App, who: &Actor, bytes: &[u8]) -> Result<Option<Space>, Fault> {
    if bytes.len() <= UNCOUNTED { return room(app, who, who.id).await }
    let (size, entries) = entries(app, who, who.id).await?;
    beside(who.id, size + bytes.len() as i64, entries + crate::content::values(bytes) as i64, 4 * TEXT).await.map(Some)
}

/// A setting as a request can have it: one value, a list of texts, or an object of a few single values. Anything else is
/// refused while it is read, because nested values take many times the memory of their text.
struct Setting(Value);

impl<'de> Deserialize<'de> for Setting {
    fn deserialize<D: Deserializer<'de>>(source: D) -> Result<Self, D::Error> { source.deserialize_any(Shape { nested: false }).map(Setting) }
}

/// Reads a setting, or a single value in one.
struct Shape { nested: bool }

impl<'de> DeserializeSeed<'de> for Shape {
    type Value = Value;
    fn deserialize<D: Deserializer<'de>>(self, source: D) -> Result<Value, D::Error> { source.deserialize_any(self) }
}

impl<'de> Visitor<'de> for Shape {
    type Value = Value;
    fn expecting(&self, to: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { to.write_str("the value of a setting") }
    fn visit_unit<E>(self) -> Result<Value, E> { Ok(Value::Null) }
    fn visit_bool<E>(self, value: bool) -> Result<Value, E> { Ok(value.into()) }
    fn visit_i64<E>(self, value: i64) -> Result<Value, E> { Ok(value.into()) }
    fn visit_u64<E>(self, value: u64) -> Result<Value, E> { Ok(value.into()) }
    fn visit_f64<E>(self, value: f64) -> Result<Value, E> { Ok(value.into()) }
    fn visit_str<E>(self, value: &str) -> Result<Value, E> { Ok(value.into()) }
    fn visit_string<E>(self, value: String) -> Result<Value, E> { Ok(value.into()) }

    fn visit_seq<A: SeqAccess<'de>>(self, mut source: A) -> Result<Value, A::Error> {
        if self.nested { return Err(Error::custom("a list in a value")) }
        let mut entries = Vec::new();
        while let Some(entry) = source.next_element::<String>()? {
            if entries.len() == MAX_ENTRIES { return Err(Error::custom("too many entries")) }
            entries.push(Value::String(entry));
        }
        Ok(Value::Array(entries))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut source: A) -> Result<Value, A::Error> {
        if self.nested { return Err(Error::custom("an object in a value")) }
        let mut fields = Map::new();
        while let Some(name) = source.next_key::<String>()? {
            if fields.len() == 4 { return Err(Error::custom("too many fields")) }
            fields.insert(name, source.next_value_seed(Shape { nested: true })?);
        }
        Ok(Value::Object(fields))
    }
}

/// The settings that a write names. No level has as many.
fn few_settings<'de, D: Deserializer<'de>>(source: D) -> Result<Map<String, Value>, D::Error> {
    struct Few;
    impl<'de> Visitor<'de> for Few {
        type Value = Map<String, Value>;
        fn expecting(&self, to: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { to.write_str("settings by their names") }
        fn visit_map<A: MapAccess<'de>>(self, mut source: A) -> Result<Self::Value, A::Error> {
            let mut settings = Map::new();
            while let Some(name) = source.next_key::<String>()? {
                if settings.len() == 32 { return Err(Error::custom("too many settings")) }
                settings.insert(name, source.next_value::<Setting>()?.0);
            }
            Ok(settings)
        }
    }
    source.deserialize_map(Few)
}

/// SHA-256 of a value's JSON, without a copy of it.
fn digest_of(value: &impl Serialize) -> Result<Vec<u8>, Fault> {
    struct Hashed(Sha256);
    impl std::io::Write for Hashed {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> { self.0.update(bytes); Ok(bytes.len()) }
        fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
    }
    let mut hashed = Hashed(Sha256::new());
    serde_json::to_writer(&mut hashed, value).map_err(|_| INVALID)?;
    Ok(hashed.0.finalize().to_vec())
}

/// What a retry has to repeat exactly. The fields are in the order of their names, as in the digests that are stored.
#[derive(Serialize)]
struct Payload<'a> { #[serde(skip_serializing_if = "Option::is_none")] confirmation: Option<&'a str>, revision: i64, values: &'a Map<String, Value> }

pub async fn personal(State(app): State<Arc<App>>, headers: HeaderMap) -> Reply {
    let who = actor(&app, &headers).await?;
    let space = room(&app, &who, who.id).await?;
    let mut tx = consistent(&app.db).await?;
    let stored = personal_snapshot(&mut tx, &who.organization, who.id).await?;
    tx.commit().await?;
    answer(space, ok(stored))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Write { revision: i64, request_id: String, #[serde(deserialize_with = "few_settings")] values: Map<String, Value>, #[serde(default)] confirmation: Option<String> }

/// Change the member's own personal settings. Only the named settings change, atomically; null clears the member's
/// choice. An exact retry under the same request ID returns the stored answer; a different payload under it is refused. A
/// write must name the current revision. A notification choice is refused while a level above locks the value, as is
/// clearing one: the stored choice stays as it is for the time after the lock.
pub async fn write_personal(State(app): State<Arc<App>>, headers: HeaderMap, bytes: Bytes) -> Reply {
    let who = actor(&app, &headers).await?;
    let space = room_to_write(&app, &who, &bytes).await?;
    let input: Write = body(&headers, &bytes)?;
    let id = request_id(&input.request_id).ok_or(INVALID)?;
    // A personal write never needs a confirmation: only a higher level's conflicting limit does.
    if !(0..=MAX_REVISION).contains(&input.revision) || input.confirmation.is_some() || input.values.is_empty() { return Err(INVALID) }
    let (mut blocked, mut notifications, mut mark_read, mut advance, mut undo, mut shortcuts) = (None, None, None, None, None, None);
    for (setting, value) in &input.values {
        match setting.as_str() {
            BLOCKED_SENDERS => blocked = Some(blocked_senders(value).ok_or(INVALID)?),
            NOTIFICATIONS => notifications = Some(choice(value).ok_or(INVALID)?),
            MARK_READ => mark_read = Some(flag(value).ok_or(INVALID)?),
            ADVANCE => advance = Some(flag(value).ok_or(INVALID)?),
            UNDO => undo = Some(seconds(value).ok_or(INVALID)?),
            SHORTCUTS => shortcuts = Some(flag(value).ok_or(INVALID)?),
            // Not served here: a setting of the levels above only, one kept for each account (days to keep content,
            // rules), a reference (default account) or a private one (signatures, templates), and anything unknown.
            _ => return Err(INVALID),
        }
    }
    let digest = digest_of(&Payload { confirmation: None, revision: input.revision, values: &input.values })?;

    let mut tx = app.db.begin().await?;
    // The member's row serializes their writes: the replay record, the revision and the update are checked and made together.
    sqlx::query("INSERT INTO personal_setting (organization,actor) VALUES ($1,$2) ON CONFLICT DO NOTHING")
        .bind(&who.organization).bind(who.id).execute(&mut *tx).await?;
    let current: i64 = sqlx::query_scalar("SELECT revision FROM personal_setting WHERE organization=$1 AND actor=$2 FOR UPDATE")
        .bind(&who.organization).bind(who.id).fetch_one(&mut *tx).await?;
    let replay: Option<(Vec<u8>, sqlx::types::Json<Value>)> = sqlx::query_as("SELECT digest, response FROM setting_request
        WHERE organization=$1 AND actor=$2 AND route=$3 AND request_id=$4")
        .bind(&who.organization).bind(who.id).bind(PERSONAL).bind(id).fetch_optional(&mut *tx).await?;
    if let Some((stored, response)) = replay {
        return if stored == digest { answer(space, ok(response.0)) } else { conflict("REQUEST_ID_REUSED") };
    }
    // A stale write changes nothing: the transaction is dropped.
    if input.revision != current { return conflict("STALE_REVISION") }
    let next = current + 1;
    match &blocked {
        None => {}
        Some(None) => {
            sqlx::query("DELETE FROM personal_blocked_sender WHERE organization=$1 AND actor=$2").bind(&who.organization).bind(who.id).execute(&mut *tx).await?;
        }
        Some(Some(entries)) => {
            // Entries that stay keep when they were added.
            sqlx::query("DELETE FROM personal_blocked_sender WHERE organization=$1 AND actor=$2 AND NOT (entry = ANY($3))")
                .bind(&who.organization).bind(who.id).bind(entries).execute(&mut *tx).await?;
            sqlx::query("INSERT INTO personal_blocked_sender (organization,actor,position,entry)
                    SELECT $1, $2, u.position::int, u.entry FROM UNNEST($3::text[]) WITH ORDINALITY AS u(entry, position)
                ON CONFLICT (organization,actor,entry) DO UPDATE SET position=excluded.position")
                .bind(&who.organization).bind(who.id).bind(entries).execute(&mut *tx).await?;
        }
    }
    sqlx::query("UPDATE personal_setting SET revision=$3, blocked_senders_set=coalesce($4, blocked_senders_set) WHERE organization=$1 AND actor=$2")
        .bind(&who.organization).bind(who.id).bind(next).bind(blocked.as_ref().map(Option::is_some)).execute(&mut *tx).await?;
    if notifications.is_some() || mark_read.is_some() || advance.is_some() || undo.is_some() || shortcuts.is_some() {
        if notifications.is_some() {
            // Both levels stay as they are until this write is complete: a lock can't appear beside it.
            let (server, own) = held(&mut tx, &who.organization).await?;
            if notifications_of(&server, &own, None).is_some_and(|resolved| resolved.locked) { return Err(INVALID) }
        }
        let mut own = preferences::own(&mut tx, &who.organization, who.id).await?;
        if let Some(value) = notifications { own.notifications = value }
        if let Some(value) = mark_read { own.mark_read = value }
        if let Some(value) = advance { own.advance_after_action = value }
        if let Some(value) = undo { own.undo_seconds = value }
        if let Some(value) = shortcuts { own.keyboard_shortcuts = value }
        preferences::set_own(&mut tx, &who.organization, who.id, own).await?;
    }
    let response = personal_snapshot(&mut tx, &who.organization, who.id).await?;
    sqlx::query("INSERT INTO setting_request (organization,actor,route,request_id,digest,response) VALUES ($1,$2,$3,$4,$5,$6)")
        .bind(&who.organization).bind(who.id).bind(PERSONAL).bind(id).bind(&digest).bind(sqlx::types::Json(&response)).execute(&mut *tx).await?;
    crate::storage::forget_answers(&mut tx, &who.organization, who.id).await?;
    // Content-free, like the rest of Mail's audit: neither the entries nor their number.
    audit(&mut *tx, &who, "settings.personal.update", None, "success").await?;
    tx.commit().await?;
    answer(space, ok(response))
}

/// The member's own effective settings: every level combined by the SDK's rules, each value with the level it comes from.
pub async fn effective(State(app): State<Arc<App>>, headers: HeaderMap) -> Reply {
    let who = actor(&app, &headers).await?;
    let space = room(&app, &who, who.id).await?;
    let mut tx = consistent(&app.db).await?;
    let (server, organization, member) = levels(&mut tx, &who.organization, who.id, &who.groups).await?;
    tx.commit().await?;
    answer(space, ok(json!({"values": resolve(&server, &organization, &member)})))
}

/// The actor of a request that needs one of the platform's settings permissions: managing the server's or the
/// organization's settings, or diagnosing `member`. Authorization checks the route delegation, the separate permission
/// and, for a diagnosis, that the member belongs to the delegated organization, together and for this request only. It is
/// asked on every request, also for a retry that would only repeat a stored answer, and its answer is never kept. Only an
/// explicit allow continues: a denial, an error and an unavailable Authorization are all refusals. Nothing is logged.
pub(crate) async fn permitted(app: &App, headers: &HeaderMap, permission: SettingsPermission, member: Option<Uuid>) -> Result<Actor, Fault> {
    let token = crate::bearer(headers)?;
    let claims = crate::claimed(token)?;
    let check = SettingsPermissionCheck {
        check: AuthorizationCheck { organization_id: claims.organization_id.clone(), action: ACTION.into(),
            resource: crate::route_resource(&claims.organization_id) },
        permission, member_id: member.map(|id| id.to_string()),
    };
    match app.authorization.check_settings_permission(&check, token).await {
        Ok(answer) if answer.decision == Decision::Allow => Ok(Actor { organization: claims.organization_id, id: claims.sub, groups: Vec::new() }),
        Ok(_) | Err(fuzzypeanut_sdk::Error::Api { status: 400..=499, .. }) => Err(DENIED),
        Err(_) => Err(UNAVAILABLE),
    }
}

/// A level above the personal one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Upper { Server, Organization }

impl Upper {
    /// The level in the database and the route that request IDs are scoped by.
    fn name(self) -> &'static str { match self { Upper::Server => "server", Upper::Organization => "organization" } }
    fn permission(self) -> SettingsPermission { match self { Upper::Server => SettingsPermission::Server, Upper::Organization => SettingsPermission::Organization } }
    fn audited(self) -> &'static str { match self { Upper::Server => "settings.server.update", Upper::Organization => "settings.organization.update" } }
    /// The server's settings belong to no organization.
    fn scope(self, who: &Actor) -> &str { match self { Upper::Server => "", Upper::Organization => &who.organization } }
}

/// The explicitly stored values of the server or of one organization.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Stored {
    pub revision: i64,
    pub blocked: Option<Vec<String>>,
    pub domains: Option<Vec<String>>,
    pub retention_max: Option<i32>,
    /// The value and whether it is locked.
    pub notifications: Option<(bool, bool)>,
}

impl Stored {
    fn snapshot(&self) -> Value {
        let mut values = Map::new();
        if let Some(entries) = &self.blocked { values.insert(BLOCKED_SENDERS.into(), json!(entries)); }
        if let Some(entries) = &self.domains { values.insert(DOMAINS.into(), json!(entries)); }
        if let Some(max) = self.retention_max { values.insert(RETENTION.into(), json!({"max": max})); }
        if let Some((value, locked)) = self.notifications { values.insert(NOTIFICATIONS.into(), json!({"value": value, "locked": locked})); }
        json!({"revision": self.revision, "values": values})
    }
    fn bounds(&self) -> Option<Bounds> { self.retention_max.map(|max| Bounds { min: None, max: Some(max.into()) }) }
    fn layer(&self) -> Option<OverrideLayer> { self.notifications.map(|(value, locked)| OverrideLayer { value: json!(value), locked }) }
}

/// The stored values of one level, in two statements: call it inside `consistent`, or with the row lock a write takes
/// (` FOR UPDATE`, ` FOR SHARE`), which keeps the level's writers out until the caller's transaction ends.
pub async fn stored(db: &mut sqlx::PgConnection, level: Upper, organization: &str, lock: &'static str) -> Result<Stored, sqlx::Error> {
    let row: Option<(i64, bool, bool, Option<i32>, Option<bool>, bool)> = sqlx::query_as(&format!("SELECT revision, blocked_senders_set, domains_set,
        retention_max, notifications, notifications_locked FROM level_setting WHERE level=$1 AND organization=$2{lock}"))
        .bind(level.name()).bind(organization).fetch_optional(&mut *db).await?;
    let Some((revision, blocked_set, domains_set, retention_max, notifications, locked)) = row else { return Ok(Stored::default()) };
    let entries: Vec<(String, String)> = sqlx::query_as("SELECT list, entry FROM level_entry WHERE level=$1 AND organization=$2 ORDER BY list, position")
        .bind(level.name()).bind(organization).fetch_all(&mut *db).await?;
    let of = |list: &str| entries.iter().filter(|(kind, _)| kind == list).map(|(_, entry)| entry.clone()).collect::<Vec<_>>();
    Ok(Stored { revision, blocked: blocked_set.then(|| of("blocked")), domains: domains_set.then(|| of("domain")), retention_max,
        notifications: notifications.map(|value| (value, locked)) })
}

/// Both levels above a member, held as they are until the caller's transaction ends, for a member's write that depends
/// on them. The locks and their order are those of the level writes: the server's row first, then the organization's.
/// - A server write takes the server's row `FOR UPDATE`: it waits for this transaction, or this one waits for it.
/// - An organization write takes its own row `FOR UPDATE`: the same.
/// - An organization without a row yet gets one here, empty, exactly as its first write makes it (`ON CONFLICT DO
///   NOTHING`, which waits for another transaction that is inserting the same row). So there is always a row to hold, and
///   a first organization write that runs beside this transaction waits for it or is waited for like any later one. An
///   empty row is what an organization without settings reads as anyway: revision 0 and no values.
pub async fn held(tx: &mut sqlx::PgConnection, organization: &str) -> Result<(Stored, Stored), sqlx::Error> {
    let server = stored(&mut *tx, Upper::Server, "", " FOR SHARE").await?;
    sqlx::query("INSERT INTO level_setting (level,organization) VALUES ('organization',$1) ON CONFLICT DO NOTHING").bind(organization).execute(&mut *tx).await?;
    let own = stored(&mut *tx, Upper::Organization, organization, " FOR SHARE").await?;
    Ok((server, own))
}

/// One validated change to a server or organization setting. None clears the level's value.
#[derive(Debug, PartialEq)]
enum Change { Blocked(Option<Vec<String>>), Domains(Option<Vec<String>>), Retention(Option<i32>), Notifications(Option<(bool, bool)>) }

/// A limit on the days to keep downloaded content: null, or exactly `{"max": days}` with whole days. A level sets only a
/// maximum (PRD 0067): a minimum would keep content for longer than its owner chose.
fn retention(value: &Value) -> Option<Option<i32>> {
    let fields = match value { Value::Null => return Some(None), Value::Object(fields) if fields.len() == 1 => fields, _ => return None };
    let days = fields.get("max")?.as_i64().filter(|days| RETENTION_DAYS.contains(days))?;
    Some(Some(days as i32))
}

/// An override value of a level above the personal one: null, or `{"value": bool}` with an optional lock.
fn notifications(value: &Value) -> Option<Option<(bool, bool)>> {
    let fields = match value { Value::Null => return Some(None), Value::Object(fields) => fields, _ => return None };
    if fields.keys().any(|key| key != "value" && key != "locked") { return None }
    let locked = match fields.get("locked") { None => false, Some(locked) => locked.as_bool()? };
    Some(Some((fields.get("value")?.as_bool()?, locked)))
}

/// The change a server or organization write asks for. None for a setting without those levels, such as a personal one,
/// and for a value of the wrong shape for the setting's rule.
fn change(setting: &str, value: &Value) -> Option<Change> {
    Some(match setting {
        BLOCKED_SENDERS => Change::Blocked(blocked_senders(value)?),
        // A mail domain is a domain, never one address.
        DOMAINS => Change::Domains(list(value, blocking::domain)?),
        RETENTION => Change::Retention(retention(value)?),
        NOTIFICATIONS => Change::Notifications(notifications(value)?),
        _ => return None,
    })
}

/// The confirmation of a server limit that overrides organizations' stored limits: a digest that fits only this change.
/// It binds what settings v1 names: the actor (the administrator and the organization they act from), the scope (this
/// application's server level), the proposed values, the revisions (the server's, which the write names, and that of
/// each affected organization's settings) and the impact (the affected organizations). It does not bind the request
/// ID: the confirming write is a new request with a fresh one. `secret` is the server row's challenge value, which
/// stays in the database and is replaced by every write. So a confirmation can't be made up, and it does not fit
/// another administrator, other values, a later revision, or a set of affected organizations that changed in any way
/// (also one that changed and changed back).
fn challenge(secret: Uuid, who: &Actor, revision: i64, values: &Map<String, Value>, impact: &BTreeMap<&str, i64>) -> String {
    let bound = json!(["org.fuzzypeanut.mail/settings/server/limit-confirmation/v1", secret, who.id, who.organization, revision, values, impact]);
    Sha256::digest(bound.to_string().as_bytes()).iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The organization's snapshot with the server's values that apply to it, beside its own (platform PRD 0066 S-14). Every
/// setting that the server level stores is also declared at the organization level, is not private and is no reference, so
/// all of them belong here. Not the server's revision, and nothing of another organization.
fn with_inherited(organization: &Stored, server: &Stored) -> Value {
    let mut view = organization.snapshot();
    view["inherited"] = server.snapshot()["values"].take();
    view
}

async fn read_upper(app: &App, headers: &HeaderMap, level: Upper) -> Reply {
    let who = permitted(app, headers, level.permission(), None).await?;
    let space = room(app, &who, who.id).await?;
    let asked = level == Upper::Organization && headers.get(INHERITED).is_some_and(|value| value == "server");
    // One view of both levels: the values shown together were in effect together.
    let mut tx = consistent(&app.db).await?;
    let current = stored(&mut tx, level, level.scope(&who), "").await?;
    let server = if asked { Some(stored(&mut tx, Upper::Server, "", "").await?) } else { None };
    tx.commit().await?;
    answer(space, ok(server.map_or_else(|| current.snapshot(), |server| with_inherited(&current, &server))))
}

pub async fn server(State(app): State<Arc<App>>, headers: HeaderMap) -> Reply { read_upper(&app, &headers, Upper::Server).await }
pub async fn organization(State(app): State<Arc<App>>, headers: HeaderMap) -> Reply { read_upper(&app, &headers, Upper::Organization).await }
pub async fn write_server(State(app): State<Arc<App>>, headers: HeaderMap, bytes: Bytes) -> Reply { write_upper(&app, &headers, &bytes, Upper::Server).await }
pub async fn write_organization(State(app): State<Arc<App>>, headers: HeaderMap, bytes: Bytes) -> Reply { write_upper(&app, &headers, &bytes, Upper::Organization).await }

/// Replace one list of a level. Entries that stay keep when they were added.
async fn save_list(db: &mut sqlx::PgConnection, level: Upper, scope: &str, list: &str, entries: &Option<Vec<String>>) -> Result<(), sqlx::Error> {
    let kept: &[String] = entries.as_deref().unwrap_or_default();
    sqlx::query("DELETE FROM level_entry WHERE level=$1 AND organization=$2 AND list=$3 AND NOT (entry = ANY($4))")
        .bind(level.name()).bind(scope).bind(list).bind(kept).execute(&mut *db).await?;
    sqlx::query("INSERT INTO level_entry (level,organization,list,position,entry)
            SELECT $1, $2, $3, u.position::int, u.entry FROM UNNEST($4::text[]) WITH ORDINALITY AS u(entry, position)
        ON CONFLICT (level,organization,list,entry) DO UPDATE SET position=excluded.position")
        .bind(level.name()).bind(scope).bind(list).bind(kept).execute(&mut *db).await?;
    Ok(())
}

/// Change the server's settings or the delegated organization's. The permission is checked first, on every request. Then,
/// as for a personal write: only the named settings change, atomically; an exact retry under the same request ID gets the
/// stored answer; a different payload under it is refused; a write must name the current revision. The organization comes
/// from the verified delegation, never from the request.
async fn write_upper(app: &App, headers: &HeaderMap, bytes: &[u8], level: Upper) -> Reply {
    let who = permitted(app, headers, level.permission(), None).await?;
    let space = room_to_write(app, &who, bytes).await?;
    let input: Write = body(headers, bytes)?;
    let id = request_id(&input.request_id).ok_or(INVALID)?;
    if !(0..=MAX_REVISION).contains(&input.revision) || input.values.is_empty() { return Err(INVALID) }
    // Only a server write can carry a confirmation: only the server's limit can need one.
    let confirmation = match (&input.confirmation, level) {
        (None, _) => None,
        (Some(text), Upper::Server) if !text.is_empty() && text.len() <= 128 => Some(text.as_str()),
        _ => return Err(INVALID),
    };
    let changes: Vec<Change> = input.values.iter().map(|(setting, value)| change(setting, value)).collect::<Option<_>>().ok_or(INVALID)?;
    // The confirmation is part of the payload: a retry is exact only with the same one.
    let digest = digest_of(&Payload { confirmation, revision: input.revision, values: &input.values })?;
    let scope = level.scope(&who);

    let mut tx = app.db.begin().await?;
    // The server's row is locked first at both levels: a server write waits for the organization writes that read it, and
    // they wait for it. So a limit and a lock are checked against the other level as it is when this write commits.
    let server = stored(&mut tx, Upper::Server, "", if level == Upper::Server { " FOR UPDATE" } else { " FOR SHARE" }).await?;
    let current = match level {
        Upper::Server => server.clone(),
        Upper::Organization => {
            sqlx::query("INSERT INTO level_setting (level,organization) VALUES ('organization',$1) ON CONFLICT DO NOTHING").bind(scope).execute(&mut *tx).await?;
            stored(&mut tx, level, scope, " FOR UPDATE").await?
        }
    };
    let replay: Option<(Vec<u8>, sqlx::types::Json<Value>)> = sqlx::query_as("SELECT digest, response FROM setting_request
        WHERE organization=$1 AND actor=$2 AND route=$3 AND request_id=$4")
        .bind(scope).bind(who.id).bind(level.name()).bind(id).fetch_optional(&mut *tx).await?;
    if let Some((stored, response)) = replay {
        return if stored == digest { answer(space, ok(response.0)) } else { conflict("REQUEST_ID_REUSED") };
    }
    // A stale or refused write changes nothing: the transaction is dropped.
    if input.revision != current.revision { return conflict("STALE_REVISION") }
    let mut next = Stored { revision: current.revision + 1, ..current.clone() };
    let mut confirmed = false;
    for change in changes {
        match change {
            Change::Blocked(entries) => { save_list(&mut tx, level, scope, "blocked", &entries).await?; next.blocked = entries }
            Change::Domains(entries) => { save_list(&mut tx, level, scope, "domain", &entries).await?; next.domains = entries }
            Change::Retention(max) => {
                let proposed = Bounds { min: None, max: max.map(f64::from) };
                match level {
                    // An organization may tighten the server's limit, never widen it. The refusal names only the range.
                    Upper::Organization => {
                        let inherited = server.bounds().unwrap_or(Bounds { min: None, max: None });
                        let proposal = max.map(|_| LimitProposal::Range(proposed));
                        if let Some(refusal) = limit_conflict(&inherited, proposal.as_ref()).map_err(|_| INVALID)? {
                            return Ok((StatusCode::CONFLICT, Json(json!(refusal))).into_response());
                        }
                    }
                    // A server limit below an organization's stored one overrides that organization's choice. The server
                    // administrator is shown which organizations (the owner's decision of 2026-12-24), never their limits,
                    // and has to confirm exactly this change, in a new request with the confirmation. Their stored limits can't move meanwhile: an organization write waits for the
                    // server's row, which this transaction holds. The impact is computed and the write applied here, in
                    // one transaction, so what was confirmed is what is in effect when it commits.
                    Upper::Server => {
                        let limits: Vec<(String, i32, i64)> = sqlx::query_as("SELECT organization, retention_max, revision FROM level_setting
                            WHERE level='organization' AND retention_max IS NOT NULL").fetch_all(&mut *tx).await?;
                        let bounds: BTreeMap<String, Bounds> = limits.iter()
                            .map(|(organization, max, _)| (organization.clone(), Bounds { min: None, max: Some((*max).into()) })).collect();
                        let affected = affected_organizations(&proposed, &bounds).map_err(|_| INVALID)?;
                        if !affected.is_empty() {
                            let impact: BTreeMap<&str, i64> = limits.iter().filter(|(organization, ..)| affected.contains(organization.as_str()))
                                .map(|(organization, _, revision)| (organization.as_str(), *revision)).collect();
                            let secret: Uuid = sqlx::query_scalar("SELECT challenge FROM level_setting WHERE level='server' AND organization=''")
                                .fetch_one(&mut *tx).await?;
                            let expected = challenge(secret, &who, input.revision, &input.values, &impact);
                            if confirmation != Some(expected.as_str()) {
                                // Exactly the contract's shape. Nothing is changed or recorded: the transaction is dropped.
                                return Ok((StatusCode::CONFLICT, Json(json!({"code": "LIMIT_CONFIRMATION_REQUIRED", "confirmation": expected,
                                    "organizations": affected}))).into_response());
                            }
                            confirmed = true;
                        }
                    }
                }
                next.retention_max = max;
            }
            Change::Notifications(value) => {
                // Only a level above can lock a value: an organization can't set one that the server has locked.
                if level == Upper::Organization && value.is_some() && server.notifications.is_some_and(|(_, locked)| locked) { return Err(INVALID) }
                next.notifications = value;
            }
        }
    }
    // A confirmation that this write did not need confirms something else: it is never accepted.
    if confirmation.is_some() && !confirmed { return Err(INVALID) }
    // Every write replaces the row's challenge value, so no earlier confirmation fits afterwards.
    sqlx::query("UPDATE level_setting SET revision=$3, blocked_senders_set=$4, domains_set=$5, retention_max=$6, notifications=$7,
        notifications_locked=$8, challenge=gen_random_uuid() WHERE level=$1 AND organization=$2")
        .bind(level.name()).bind(scope).bind(next.revision).bind(next.blocked.is_some()).bind(next.domains.is_some()).bind(next.retention_max)
        .bind(next.notifications.map(|(value, _)| value)).bind(next.notifications.is_some_and(|(_, locked)| locked)).execute(&mut *tx).await?;
    let response = next.snapshot();
    sqlx::query("INSERT INTO setting_request (organization,actor,route,request_id,digest,response) VALUES ($1,$2,$3,$4,$5,$6)")
        .bind(scope).bind(who.id).bind(level.name()).bind(id).bind(&digest).bind(sqlx::types::Json(&response)).execute(&mut *tx).await?;
    crate::storage::forget_answers(&mut tx, scope, who.id).await?;
    // Content-free: who changed which level, never a value.
    audit(&mut *tx, &who, level.audited(), None, "success").await?;
    tx.commit().await?;
    answer(space, ok(response))
}

/// What a member has chosen, for the settings that have levels above, and whether the private settings are set.
#[derive(Debug, Default)]
pub struct Member {
    blocked: Option<Vec<String>>,
    notifications: Option<bool>,
    /// The member's own accounts in the organization: ID, address and chosen retention period.
    accounts: Vec<(Uuid, String, Option<i32>)>,
    signatures: bool,
    templates: bool,
    /// The choices kept in the preferences document.
    own: Own,
    /// The default account, if the stored reference is to an account that the member can use now.
    default_account: Option<Uuid>,
    /// The IDs of the rules of each of the member's accounts that has a stored rule list, in their order.
    rules: BTreeMap<Uuid, Vec<String>>,
}

/// The server's and the organization's stored values and the member's own choices in that organization.
///
/// Every reference is resolved against what `member` can use in `organization` at this moment, never taken from the stored
/// document as it is:
/// - The default account is reported only while it is an account the member owns, one shared with the organization, or
///   one the member has a grant for, individually or through one of `groups`. A reference that does not resolve (the
///   account was removed, the access ended, or the ID never was one) is reported as no choice. The stored document is
///   not rewritten by a read.
/// - `groups` are the member's groups as Authorization matched them for this request. They are known only for the member
///   who asks; a diagnosis of oneself passes one's own. A diagnosis of another member passes the groups of the one
///   account that the member's default account names, and only after Authorization confirmed that the member is in one
///   of them (`reference_groups`); otherwise none, and a default account reached only through a group is not shown.
/// - Days to keep content and rules are listed for the accounts the member owns, which are read by owner here, and the
///   rules of an account are those stored for that account.
async fn levels(db: &mut sqlx::PgConnection, organization: &str, member: Uuid, groups: &[String]) -> Result<(Stored, Stored, Member), sqlx::Error> {
    let server = stored(&mut *db, Upper::Server, "", "").await?;
    let own_level = stored(&mut *db, Upper::Organization, organization, "").await?;
    let preference: Option<(Option<bool>, bool, bool)> = sqlx::query_as("SELECT (value->>'notifications')::boolean,
        coalesce(jsonb_array_length(value->'signatures'), 0) > 0, coalesce(jsonb_array_length(value->'templates'), 0) > 0
        FROM preference WHERE organization=$1 AND actor=$2").bind(organization).bind(member).fetch_optional(&mut *db).await?;
    let (notifications, signatures, templates) = preference.unwrap_or_default();
    let default_account = crate::access::default_account(&mut *db, organization, member, groups).await?;
    let rules: Vec<(Uuid, Vec<String>)> = sqlx::query_as("SELECT a.id, ARRAY(SELECT r.rule->>'id' FROM jsonb_array_elements(s.rules)
            WITH ORDINALITY AS r(rule, position) ORDER BY r.position)
        FROM account a JOIN rule_set s ON s.account_id=a.id WHERE a.organization=$1 AND a.actor=$2")
        .bind(organization).bind(member).fetch_all(&mut *db).await?;
    let rules = rules.into_iter().collect();
    let own = preferences::own(&mut *db, organization, member).await?;
    let accounts = sqlx::query_as("SELECT id, email, retention_days FROM account WHERE organization=$1 AND actor=$2 ORDER BY created_at, id")
        .bind(organization).bind(member).fetch_all(&mut *db).await?;
    let blocked = blocking::personal(&mut *db, organization, member).await?;
    Ok((server, own_level, Member { blocked, notifications, accounts, signatures, templates, own, default_account, rules }))
}

/// The effective notifications value: the lowest level that set one, unless a level above locked its own.
fn notifications_of(server: &Stored, organization: &Stored, personal: Option<bool>) -> Option<OverrideResult> {
    resolve_override(&Layers { server: server.layer(), organization: organization.layer(),
        personal: personal.map(|value| OverrideLayer { value: json!(value), locked: false }) })
}

/// The effective values of the settings with several levels, in the shapes of settings v1.
/// - Blocked senders: the lists of all levels add together (B-3). The server's and the organization's are part of it only
///   if one of the member's mailboxes is in the mail domains (B-4).
/// - Retention: for each of the member's accounts, the chosen days within the limits. Without a choice an account keeps
///   content for as long as the limits allow, and without a limit either there is no value.
fn resolve(server: &Stored, organization: &Stored, member: &Member) -> Map<String, Value> {
    let domains = Layers { server: server.domains.clone(), organization: organization.domains.clone(), personal: None };
    let covered = member.accounts.iter().any(|(_, address, _)| blocking::in_domains(domains.server.iter().flatten().chain(domains.organization.iter().flatten()), address));
    let blocked = Layers { server: server.blocked.clone().filter(|_| covered), organization: organization.blocked.clone().filter(|_| covered),
        personal: member.blocked.clone() };
    let limits = Layers { server: server.bounds(), organization: organization.bounds(), personal: None };
    let longest = [server.retention_max, organization.retention_max].into_iter().flatten().min();
    let by_account: Map<String, Value> = member.accounts.iter().map(|(id, _, chosen)| {
        let days = chosen.or(longest).and_then(|days| resolve_limit(&limits, days.into()).ok());
        (id.to_string(), json!(days))
    }).collect();
    let mut values = Map::new();
    values.insert(BLOCKED_SENDERS.into(), json!(merge_lists(&blocked)));
    values.insert(DOMAINS.into(), json!(merge_lists(&domains)));
    values.insert(RETENTION.into(), json!({"byResource": by_account}));
    values.insert(NOTIFICATIONS.into(), json!(notifications_of(server, organization, member.notifications)));
    // Settings of the personal level only: the member's choice, or null without one.
    let single = |value: Option<Value>| json!(value.map(|value| json!({"value": value, "source": "personal"})));
    values.insert(MARK_READ.into(), single(member.own.mark_read.map(Value::from)));
    values.insert(ADVANCE.into(), single(member.own.advance_after_action.map(Value::from)));
    values.insert(UNDO.into(), single(member.own.undo_seconds.map(Value::from)));
    values.insert(SHORTCUTS.into(), single(member.own.keyboard_shortcuts.map(Value::from)));
    // References to the member's own records: which account, and for each account which rules in which order. The
    // records themselves are read through Mail's API by those who have access to them.
    values.insert(DEFAULT_ACCOUNT.into(), single(member.default_account.map(|id| json!(id.to_string()))));
    let rules: Map<String, Value> = member.accounts.iter().map(|(id, _, _)| (id.to_string(), single(member.rules.get(id).map(|ids| json!(ids))))).collect();
    values.insert(RULES.into(), json!({"byResource": rules}));
    values
}

/// New-mail notifications for the preferences document: the effective value of a member whose own choice is `personal`,
/// and what would apply without a choice of their own. The caller's transaction decides what both are read against.
pub async fn notifications_in(db: &mut sqlx::PgConnection, organization: &str, personal: Option<bool>)
    -> Result<(Option<OverrideResult>, Option<OverrideResult>), sqlx::Error>
{
    let server = stored(&mut *db, Upper::Server, "", "").await?;
    let own = stored(&mut *db, Upper::Organization, organization, "").await?;
    Ok((notifications_of(&server, &own, personal), notifications_of(&server, &own, None)))
}

/// The answer to a choice of days to keep downloaded content that is above `longest`, the lower of the server's and the
/// organization's limits: settings v1's limit conflict with the permitted range and nothing else. None if it is allowed.
fn over_limit(longest: Option<i32>, days: Option<i32>) -> Option<axum::response::Response> {
    let (longest, days) = (longest?, days?);
    (days > longest).then(|| (StatusCode::CONFLICT, Json(json!({"code": "LIMIT_CONFLICT", "min": null, "max": longest}))).into_response())
}

/// An early refusal of a choice above the limits as they are now, before Mail spends a connection test on the request.
/// It decides nothing: the limits can change before the write, which checks them again with `retention_held`.
pub async fn retention_refused_now(db: &sqlx::PgPool, organization: &str, days: Option<i32>) -> Result<Option<axum::response::Response>, Fault> {
    if days.is_none() { return Ok(None) }
    let longest: Option<i32> = sqlx::query_scalar("SELECT min(retention_max) FROM level_setting
        WHERE (level='server' AND organization='') OR (level='organization' AND organization=$1)").bind(organization).fetch_one(db).await?;
    Ok(over_limit(longest, days))
}

/// The check that counts, inside the transaction that stores the choice: both levels are held (`held`) until that
/// transaction ends, so a limit cannot be lowered between this check and the write. A lower limit is either committed
/// before, and then refuses the choice here, or waits until the choice is stored. Call it after any network I/O.
pub async fn retention_held(tx: &mut sqlx::PgConnection, organization: &str, days: Option<i32>) -> Result<Option<axum::response::Response>, Fault> {
    if days.is_none() { return Ok(None) }
    let (server, own) = held(tx, organization).await?;
    Ok(over_limit([server.retention_max, own.retention_max].into_iter().flatten().min(), days))
}

/// What diagnosis may show of a member's settings: the effective values of the settings with several levels, and for a
/// private setting only whether it is set, never its value, its source or how much there is of it.
fn diagnosed(server: &Stored, organization: &Stored, member: &Member) -> Map<String, Value> {
    let mut values = resolve(server, organization, member);
    values.insert(SIGNATURES.into(), json!({"private": true, "set": member.signatures}));
    values.insert(TEMPLATES.into(), json!({"private": true, "set": member.templates}));
    values
}

/// For an authorized diagnosis of another member: the account that the member's stored default account names and the
/// groups that have a grant on it, if Authorization confirms that the member is in at least one of them (platform PRD
/// 0066 S-8, `POST /api/v1/authorization/settings/diagnosis/group-access`, with the proof of this request).
///
/// Authorization is asked only when the answer can matter: the reference names an account of this organization that
/// the member does not own, that is not shared with the organization and that the member has no grant of their own
/// for, and one to 32 groups have a grant on it. Only the groups of that one account are sent, never the
/// administrator's own. Only an explicit allow counts. A denial, a route that the operator has not admitted for
/// diagnosis, more than 32 groups, an error and an Authorization that does not answer all leave the reference hidden,
/// as it was before this check existed; none of them fails the diagnosis. The decision is used for this request only
/// and gives no access to the account.
async fn reference_groups(app: &App, who: &Actor, proof: &str, member: Uuid) -> Result<Option<(Uuid, Vec<String>)>, Fault> {
    let statement = format!("SELECT a.id, NOT {} , ARRAY(SELECT g.group_id FROM account_group_grant g WHERE g.account_id=a.id ORDER BY 1 LIMIT $4)
        FROM preference p JOIN account a ON a.id::text = p.value->>'defaultAccount'
        WHERE p.organization=$1 AND p.actor=$2 AND a.organization=$1", crate::access::predicate("a", "$1", "$2", "$3", crate::access::Level::Read));
    let found: Option<(Uuid, bool, Vec<String>)> = sqlx::query_as(&statement).bind(&who.organization).bind(member).bind(Vec::<String>::new())
        .bind(crate::groups::MAX_GROUPS + 1).fetch_optional(&app.db).await?;
    let Some((account, through_a_group_only, groups)) = found else { return Ok(None) };
    if !through_a_group_only || !asks_for(groups.len()) { return Ok(None) }
    let check = DiagnosisGroupAccessCheck {
        check: AuthorizationCheck { organization_id: who.organization.clone(), action: ACTION.into(), resource: crate::route_resource(&who.organization) },
        member_id: member.to_string(), group_ids: groups.clone(),
    };
    Ok(match app.authorization.check_diagnosis_group_access(&check, proof).await {
        Ok(answer) if answer.decision == Decision::Allow => Some((account, groups)),
        _ => None,
    })
}

/// Whether Authorization is asked about this many groups: it takes one to 32 in a check.
fn asks_for(groups: usize) -> bool { (1..=crate::groups::MAX_GROUPS as usize).contains(&groups) }

/// The settings of another member of the delegated organization, for an administrator with the diagnosis permission.
/// Authorization checks the permission and that the member belongs to the organization, on every request; every refusal
/// is the same, whoever the member is. Each diagnosis is audited with the member it looked at (B-10), before it answers.
pub async fn diagnosis(State(app): State<Arc<App>>, headers: HeaderMap, Path(member): Path<String>) -> Reply {
    // The same canonical form as a request ID.
    let member = request_id(&member).ok_or(INVALID)?;
    let who = permitted(&app, &headers, SettingsPermission::Diagnose, Some(member)).await?;
    // Whose groups: Authorization matches a member's groups only for the member who makes the request. Someone who
    // diagnoses themselves gets their own groups for this request, as their effective settings do, so both show the same.
    // For another member the asking administrator's own groups are never used in the member's place. Authorization is
    // asked instead whether the member is in one of the groups that the reference depends on (`reference_groups`).
    let (groups, reference) = if member == who.id {
        (crate::groups::current(&app, &who, &crate::route_resource(&who.organization), crate::bearer(&headers)?).await?, None)
    } else {
        match reference_groups(&app, &who, crate::bearer(&headers)?, member).await? {
            Some((account, groups)) => (groups, Some(account)),
            None => (Vec::new(), None),
        }
    };
    let space = room(&app, &who, member).await?;
    let mut tx = app.db.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ").execute(&mut *tx).await?;
    // What Authorization allowed is about one account and one set of groups, as they were when it was asked. It counts
    // only if, in the snapshot that is answered from, the member's reference is still that account and every one of
    // those groups still has its grant there; otherwise the reference stays hidden.
    let groups = match reference {
        None => groups,
        Some(account) => {
            let holds: Option<bool> = sqlx::query_scalar("SELECT p.value->>'defaultAccount' = ($3::uuid)::text
                    AND (SELECT count(*) FROM account_group_grant g WHERE g.account_id=$3::uuid AND g.group_id = ANY($4)) = cardinality($4)
                FROM preference p WHERE p.organization=$1 AND p.actor=$2")
                .bind(&who.organization).bind(member).bind(account).bind(&groups).fetch_optional(&mut *tx).await?.flatten();
            if holds == Some(true) { groups } else { Vec::new() }
        }
    };
    let (server, organization, target) = levels(&mut tx, &who.organization, member, &groups).await?;
    audit(&mut *tx, &who, DIAGNOSED, Some(member), "success").await?;
    tx.commit().await?;
    answer(space, ok(json!({"values": diagnosed(&server, &organization, &target)})))
}

/// The body of a diagnostic test (settings v1, "Diagnostic tests").
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Test { inputs: Lookup }

/// What an administrator enters to check a sender (PRD 0067, B-9): the inputs that the declaration names (`package.py`).
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Lookup { mailbox: String, sender: String, #[serde(default)] sender_name: Option<String> }

/// The sender's address as entered, in lower case. A sender can write anything in From, so only the shape is checked:
/// one line with a local part and a domain, and no white space.
fn sender_address(value: &str) -> Option<String> {
    let value = value.trim();
    let (local, host) = value.rsplit_once('@')?;
    (value.chars().count() <= MAX_ENTRY && !local.is_empty() && !host.is_empty() && !value.chars().any(|c| c.is_whitespace() || c.is_control()))
        .then(|| value.to_lowercase())
}

/// The sender's display name if one was entered: an empty one counts as not entered, so the check can't tell (B-9).
fn sender_name(value: Option<&str>) -> Option<Option<String>> {
    let Some(value) = value.map(str::trim).filter(|value| !value.is_empty()) else { return Some(None) };
    (value.chars().count() <= 200 && !value.chars().any(char::is_control)).then(|| Some(value.to_owned()))
}

/// The most details in the answer of a diagnostic test (settings v1).
const DETAILS: usize = 100;

/// A name that the member or the mail server chose, as part of one line of plain text.
fn plain(value: &str) -> String {
    let line: String = value.chars().map(|c| if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') { ' ' } else { c }).collect();
    if line.chars().count() <= 400 { line } else { line.chars().take(400).chain(['…']).collect() }
}

/// The answer to the check of a sender, in the shape of settings v1: one sentence, and details. If the sender is blocked,
/// each entry that matches, with its level and when it was added; rules don't run on such mail (B-2). Otherwise whether
/// the member's rules move the message, which `rules::check` decided.
fn test_answer(blocked: &[(blocking::Level, String, Option<chrono::DateTime<chrono::Utc>>)], rules: Option<&Value>) -> Value {
    if !blocked.is_empty() {
        // The last two places are for the note about the rules and the number of entries that did not fit.
        let shown = if blocked.len() < DETAILS { blocked.len() } else { DETAILS - 2 };
        let mut details: Vec<Value> = blocked[..shown].iter()
            .map(|(level, entry, added)| {
                let mut detail = json!({"text": format!("Blocked entry: {}", plain(entry)), "source": level.name()});
                if let Some(added) = added { detail["since"] = json!(added) }
                detail
            }).collect();
        if shown < blocked.len() { details.push(json!({"text": format!("{} more entries match.", blocked.len() - shown)})) }
        details.push(json!({"text": "The member's rules do not run on mail from a blocked sender."}));
        return json!({"result": "This sender is blocked: new mail is moved to Junk when it arrives. It is not refused.", "details": details});
    }
    let text = |value: &Value| plain(value.as_str().unwrap_or_default());
    let names = |value: &Value| value.as_array().map(|all| all.iter().map(text).collect::<Vec<_>>()).unwrap_or_default();
    let (result, details) = match rules.map(|answer| (answer["moves"].as_str(), answer)) {
        Some((Some("yes"), answer)) => {
            let folder = answer["folder"].as_str().map_or_else(|| "another folder".into(), |path| format!("the folder “{}”", plain(path)));
            let rules = names(&answer["rules"]);
            let each = |rule: &String| if rules.len() == 1 { format!("The rule “{rule}” moves it to {folder}.") }
                else { format!("The rule “{rule}” is one of those that can move it to {folder}.") };
            ("No blocked sender matches, and the member's rules move the message.", rules.iter().map(each).collect())
        }
        Some((Some("no"), _)) => ("No blocked sender matches, and the member's rules do not move the message.", Vec::new()),
        Some((Some("unknown"), answer)) => ("No blocked sender matches. Whether the member's rules move the message can't be told from what was entered.",
            vec![format!("It depends on the rule “{}” and on the {}.", text(&answer["rule"]), names(&answer["missing"]).join(" and the "))]),
        _ => ("No blocked sender matches. The member's rules were not checked.", Vec::new()),
    };
    json!({"result": result, "details": details.into_iter().map(|text| json!({"text": text})).collect::<Vec<_>>()})
}

/// "Where did the message from this sender go?" (PRD 0067, B-9), for an administrator with the diagnosis permission. The
/// administrator names the member, one of the member's own mailboxes, a sender's address and, optionally, the sender's
/// display name. The answer names each blocked entry that matches, its level and when it was added; if none does, it
/// says whether the mailbox's rules move a message from that sender: yes, no, or that it can't tell.
/// - The permission is the diagnosis permission, checked by Authorization for this request through the same `permitted`
///   as a diagnosis, together with the member's membership of the delegated organization, before anything is read,
///   including the request body. Every refusal is the same.
/// - The decision is made with the code of live mail: `blocking::levels_in` and `Lists::blocking` for the lists, so the
///   server's and the organization's count only for a mailbox in the mail domains, and `rules::moves` for the rules.
/// - The answer is plain text in the shape of the platform's settings v1 (`test_answer`). It does not repeat what was asked.
/// - Once the input is accepted, nothing that is stored about the member decides on a refusal: a refusal reaches the
///   administrator without a record in the platform's Audit (settings v1). An unknown mailbox, an entry without a time and
///   rules that can't be read are ordinary answers. What remains is a database that does not answer.
/// - It reads the member's account row, the settings and the account's rules and folders. It never reads a message, a
///   subject, a recipient or a list of messages, and the answer holds none.
/// - Only a mailbox the member owns in this organization: there the member's own list and rules apply. A mailbox that
///   someone shares with the member belongs to its owner, who is the member to check.
/// - Each authorized lookup is audited with the member it looked at (B-10), without the mailbox or the sender, in the
///   transaction that reads; one for a mailbox the member does not have is recorded as such, and the answer says so.
pub async fn test(State(app): State<Arc<App>>, headers: HeaderMap, Path((member, setting)): Path<(String, String)>, bytes: Bytes) -> Reply {
    let member = request_id(&member).ok_or(INVALID)?;
    let who = permitted(&app, &headers, SettingsPermission::Diagnose, Some(member)).await?;
    // The one setting that declares a test.
    if setting != BLOCKED_SENDERS { return Err(crate::MISSING) }
    let Test { inputs: input } = body(&headers, &bytes)?;
    // A mailbox address is stored as the accounts route normalizes it.
    let mailbox = input.mailbox.trim().to_ascii_lowercase();
    if !crate::mime::valid_address(&mailbox) { return Err(INVALID) }
    let sender = sender_address(&input.sender).ok_or(INVALID)?;
    let name = sender_name(input.sender_name.as_deref()).ok_or(INVALID)?;
    let mut tx = app.db.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ").execute(&mut *tx).await?;
    let account: Option<Uuid> = sqlx::query_scalar("SELECT id FROM account WHERE organization=$1 AND actor=$2 AND email=$3")
        .bind(&who.organization).bind(member).bind(&mailbox).fetch_optional(&mut *tx).await?;
    let Some(account) = account else {
        audit(&mut *tx, &who, LOOKED_UP, Some(member), "no-mailbox").await?;
        tx.commit().await?;
        return ok(json!({"result": "The member owns no mailbox with this address.",
            "details": [{"text": "A mailbox that is shared with the member is checked for its owner."}]}));
    };
    let lists = blocking::Lists::from_levels(blocking::levels_in(&mut tx, &who.organization, member, &mailbox).await?);
    let found = lists.blocking([sender.as_str()]);
    let blocked = blocking::added(&mut tx, &who.organization, member, &found).await?;
    let rules = if found.is_empty() { Some(crate::rules::check(&mut tx, account, &sender, name.as_deref()).await?) } else { None };
    audit(&mut *tx, &who, LOOKED_UP, Some(member), "success").await?;
    tx.commit().await?;
    ok(test_answer(&blocked, rules.as_ref()))
}

/// The audit actions that record an administrator looking at a member's settings: a diagnosis and a check of a sender.
const DIAGNOSED: &str = "settings.diagnosis.read";
const LOOKED_UP: &str = "settings.lookup.read";
/// The most records a member is shown, the newest first.
const VIEWS: i64 = 100;

/// Who looked at the member's own Mail settings in this organization, and when (B-10, platform PRD 0066 S-9): the
/// member's own view of the audit records of diagnoses and sender checks that name them as the target. It needs only
/// the member's own access to Mail. Each record holds the administrator's ID, the time and the kind of view, never a
/// value, a mailbox or a sender, which the audit does not hold either. The newest 100.
pub async fn viewed(State(app): State<Arc<App>>, headers: HeaderMap) -> Reply {
    let who = actor(&app, &headers).await?;
    let rows: Vec<(Uuid, String, chrono::DateTime<chrono::Utc>)> = sqlx::query_as("SELECT actor, action, occurred_at FROM mail_audit
        WHERE organization=$1 AND target=$2 AND action IN ('settings.diagnosis.read','settings.lookup.read') ORDER BY occurred_at DESC, id DESC LIMIT $3")
        .bind(&who.organization).bind(who.id).bind(VIEWS).fetch_all(&app.db).await?;
    let views: Vec<Value> = rows.iter().map(|(by, action, at)| json!({"by": by, "at": at, "kind": if action == LOOKED_UP { "sender" } else { "settings" }})).collect();
    ok(json!({"views": views}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_settings_write_takes_no_more_memory_than_its_body_has_room_for() {
        const LONGEST: usize = 4 * 1024 * 1024 - 1024;
        let headers = HeaderMap::from_iter([(axum::http::header::CONTENT_TYPE, axum::http::HeaderValue::from_static("application/json"))]);
        let write = |values: String, confirmation: &str| format!(r#"{{"revision":0,"requestId":"{}","values":{{{values}}}{confirmation}}}"#, Uuid::new_v4());
        let list = |one: &str| format!(r#""{BLOCKED_SENDERS}":[{}]"#, vec![one; (LONGEST - 200) / (one.len() + 1)].join(","));
        let deep = |open: &str, close: &str| open.repeat(100) + "0" + &close.repeat(100);
        let nested = [deep("[", "]"), deep(r#"{"":"#, "}"), r#"{"":0}"#.into(), "[]".into(), "0".into(), r#""""#.into(), r#""a""#.into()];
        let mut bodies: Vec<String> = nested.iter().map(|one| write(list(one), "")).collect();
        for one in &nested { bodies.push(write(format!(r#""{MARK_READ}":true"#), &format!(r#","confirmation":[{}]"#, vec![one.as_str(); (LONGEST - 300) / (one.len() + 1)].join(",")))) }
        bodies.push(write((0..LONGEST / 14).map(|n| format!(r#""{n:06}":{{}}"#)).collect::<Vec<_>>().join(","), ""));
        for bytes in bodies {
            let (read, most, _) = crate::content::memory::taken(|| body::<Write>(&headers, bytes.as_bytes()).is_ok());
            assert!(!read && most <= bytes.len() * 3 / 2, "{} MiB for {}…", most >> 20, &bytes[60..140]);
        }
        // Two full lists of the longest entries that fit are read.
        let entries = |of: &str| (0..MAX_ENTRIES).map(|n| format!(r#""{of}{n:05}{}.example""#, "x".repeat(165))).collect::<Vec<_>>().join(",");
        let full = write(format!(r#""{BLOCKED_SENDERS}":[{}],"{DOMAINS}":[{}]"#, entries("a"), entries("b")), "");
        assert!((LONGEST / 5 * 4..LONGEST).contains(&full.len()), "{}", full.len());
        let (read, most, _) = crate::content::memory::taken(|| body::<Write>(&headers, full.as_bytes()));
        let read = read.ok().unwrap();
        assert!(read.values.values().all(|list| list.as_array().unwrap().len() == MAX_ENTRIES) && most <= full.len() * 3 / 2, "{} MiB", most >> 20);
        // What a retry has to repeat is the same as before.
        let written = |confirmation: Option<&str>| digest_of(&Payload { confirmation, revision: 7, values: &read.values }).ok().unwrap();
        assert_eq!(written(None), Sha256::digest(json!({"revision": 7, "values": read.values}).to_string()).to_vec());
        assert_eq!(written(Some("x")), Sha256::digest(json!({"values": read.values, "revision": 7, "confirmation": "x"}).to_string()).to_vec());
    }

    #[test]
    fn a_setting_is_one_value_a_list_of_texts_or_a_few_fields() {
        let read = |text: &str| serde_json::from_str::<Setting>(text).ok().map(|setting| setting.0);
        for text in ["null", "true", "7", "-7", "1.5", r#""x""#, r#"["a","b"]"#, "[]", "{}", r#"{"value":true,"locked":false}"#, r#"{"min":null,"max":30}"#] {
            assert_eq!(read(text), serde_json::from_str(text).ok(), "{text}");
        }
        for text in ["[1]", "[[]]", r#"[{"a":1}]"#, r#"{"a":{}}"#, r#"{"a":["b"]}"#, r#"{"a":1,"b":1,"c":1,"d":1,"e":1}"#] { assert!(read(text).is_none(), "{text}") }
    }

    /// Authorization takes one to 32 groups in a check of a diagnosis; Mail asks about no other number, and then the
    /// reference stays hidden.
    #[test]
    fn a_diagnosis_asks_about_one_to_32_groups_and_no_other_number() {
        assert!(!asks_for(0) && asks_for(1) && asks_for(32) && !asks_for(33));
    }

    /// B-9: what is accepted as a sender and a name, and the shape of the answer.
    #[test]
    fn a_lookup_takes_an_address_and_an_optional_name() {
        assert_eq!(sender_address(" Alice@Example.TEST ").as_deref(), Some("alice@example.test"));
        assert_eq!(sender_address("a@bücher.example").as_deref(), Some("a@bücher.example"));
        let long = format!("{}@example.test", "a".repeat(320));
        for refused in ["", "alice", "@example.test", "alice@", "a b@example.test", "a@example.test\r\nX: y", long.as_str()] {
            assert_eq!(sender_address(refused), None, "{refused:?}");
        }
        assert_eq!(sender_name(None), Some(None));
        assert_eq!(sender_name(Some("  ")), Some(None));
        assert_eq!(sender_name(Some(" Alice ")), Some(Some("Alice".to_owned())));
        assert_eq!(sender_name(Some("Alice\nBcc: x")), None);
        assert_eq!(sender_name(Some(&"a".repeat(201))), None);
        // The declared lengths count characters, not bytes.
        assert_eq!(sender_name(Some(&"é".repeat(200))), Some(Some("é".repeat(200))));
        assert!(sender_address(&format!("{}@b.test", "é".repeat(313))).is_some());
    }

    #[test]
    fn a_check_of_a_sender_answers_in_bounded_lines_of_plain_text() {
        let at = chrono::DateTime::parse_from_rfc3339("2026-12-24T10:00:00.123Z").unwrap().with_timezone(&chrono::Utc);
        let entry = |level, name: &str| (level, name.to_owned(), Some(at));
        let not_run = json!({"text": "The member's rules do not run on mail from a blocked sender."});
        let blocked = test_answer(&[entry(blocking::Level::Server, "spammer.test"), entry(blocking::Level::Personal, "a@spammer.test")], None);
        assert_eq!(blocked, json!({"result": "This sender is blocked: new mail is moved to Junk when it arrives. It is not refused.", "details": [
            {"text": "Blocked entry: spammer.test", "source": "server", "since": "2026-12-24T10:00:00.123Z"},
            {"text": "Blocked entry: a@spammer.test", "source": "personal", "since": "2026-12-24T10:00:00.123Z"}, not_run]}));
        // Neither an entry without a time nor rules that can't be read is a refusal.
        assert_eq!(test_answer(&[(blocking::Level::Personal, "a.test".into(), None)], None)["details"][0], json!({"text": "Blocked entry: a.test", "source": "personal"}));
        let of = |rules: Value| test_answer(&[], Some(&rules));
        assert_eq!(of(json!({"moves": "unreadable"})), json!({"result": "No blocked sender matches. The member's rules were not checked.", "details": []}));
        assert_eq!(of(json!({"moves": "no"})), json!({"result": "No blocked sender matches, and the member's rules do not move the message.", "details": []}));
        assert_eq!(of(json!({"moves": "yes", "rules": ["A"], "folder": "Work"}))["details"], json!([{"text": "The rule “A” moves it to the folder “Work”."}]));
        assert_eq!(of(json!({"moves": "yes", "rules": ["A", "B"], "folder": null}))["details"], json!([
            {"text": "The rule “A” is one of those that can move it to another folder."}, {"text": "The rule “B” is one of those that can move it to another folder."}]));
        assert_eq!(of(json!({"moves": "unknown", "rule": "A", "missing": ["recipient", "subject"]}))["details"],
            json!([{"text": "It depends on the rule “A” and on the recipient and the subject."}]));
        // At most 100 details, each one line of at most 1,000 characters, whatever the lists and the folders hold.
        for (count, details) in [(99, 100), (100, 100), (380, 100)] {
            let many: Vec<_> = (0..count).map(|n| entry(blocking::Level::Organization, &format!("d{n}.test"))).collect();
            let answer = test_answer(&many, None);
            let listed = answer["details"].as_array().unwrap();
            assert_eq!((listed.len(), &listed[listed.len() - 1]), (details, &not_run));
            assert_eq!(listed.iter().filter(|detail| detail.get("source").is_some()).count(), if count == 99 { 99 } else { 98 });
            if count == 380 { assert_eq!(listed[98], json!({"text": "282 more entries match."})) }
        }
        let long = of(json!({"moves": "yes", "rules": vec!["é".repeat(80); 100], "folder": format!("a\nb\u{2028}c{}", "é".repeat(5000))}));
        let long = long["details"].as_array().unwrap();
        assert!(long.len() == 100 && long.iter().all(|detail| detail["text"].as_str()
            .is_some_and(|text| text.chars().count() <= 1000 && text.contains("a b c") && !text.chars().any(char::is_control))));
    }

    #[test]
    fn request_ids_must_be_canonical() {
        assert!(request_id("0f8fad5b-d9cb-469f-a165-70867728950e").is_some());
        for value in ["0F8FAD5B-D9CB-469F-A165-70867728950E", "0f8fad5bd9cb469fa16570867728950e", "{0f8fad5b-d9cb-469f-a165-70867728950e}", "", "x"] {
            assert!(request_id(value).is_none(), "{value}");
        }
    }

    #[test]
    fn blocked_senders_are_validated_normalized_and_deduplicated() {
        assert_eq!(blocked_senders(&Value::Null), Some(None));
        assert_eq!(blocked_senders(&json!([])), Some(Some(vec![])));
        assert_eq!(blocked_senders(&json!(["Spammer.COM.", "a@Bücher.example", "spammer.com"])),
            Some(Some(vec!["spammer.com".to_owned(), "a@xn--bcher-kva.example".into()])));
        for refused in [json!("spammer.com"), json!([1]), json!(["com"]), json!([null]), json!({"value": ["spammer.com"], "locked": true}),
                        json!(true), json!([format!("{}.example", "a".repeat(MAX_ENTRY))])] {
            assert_eq!(blocked_senders(&refused), None, "{refused}");
        }
        let most: Vec<String> = (0..MAX_ENTRIES).map(|n| format!("s{n}.example")).collect();
        assert_eq!(blocked_senders(&json!(most)).unwrap().unwrap().len(), MAX_ENTRIES);
        let more: Vec<String> = (0..=MAX_ENTRIES).map(|n| format!("s{n}.example")).collect();
        assert_eq!(blocked_senders(&json!(more)), None);
    }

    fn level(blocked: Option<&[&str]>, domains: Option<&[&str]>, retention_max: Option<i32>, notifications: Option<(bool, bool)>) -> Stored {
        let owned = |entries: &[&str]| entries.iter().map(|entry| entry.to_string()).collect::<Vec<_>>();
        Stored { revision: 1, blocked: blocked.map(owned), domains: domains.map(owned), retention_max, notifications }
    }

    #[test]
    fn a_limit_confirmation_fits_only_the_change_it_was_issued_for() {
        let who = |id: u128, organization: &str| Actor { organization: organization.into(), id: Uuid::from_u128(id), groups: Vec::new() };
        let values = |max: i64| json!({RETENTION: {"max": max}}).as_object().unwrap().clone();
        let impact = |entries: &[(&'static str, i64)]| entries.iter().copied().collect::<BTreeMap<&str, i64>>();
        let secret = Uuid::from_u128(7);
        let both = [("org-a", 2), ("org-b", 5)];
        let issued = challenge(secret, &who(1, "org-a"), 4, &values(14), &impact(&both));
        assert_eq!(issued.len(), 64);
        assert!(issued.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert_eq!(issued, challenge(secret, &who(1, "org-a"), 4, &values(14), &impact(&[("org-b", 5), ("org-a", 2)])));
        let others = [
            challenge(Uuid::from_u128(8), &who(1, "org-a"), 4, &values(14), &impact(&both)),
            challenge(secret, &who(2, "org-a"), 4, &values(14), &impact(&both)),
            challenge(secret, &who(1, "org-b"), 4, &values(14), &impact(&both)),
            challenge(secret, &who(1, "org-a"), 5, &values(14), &impact(&both)),
            challenge(secret, &who(1, "org-a"), 4, &values(15), &impact(&both)),
            challenge(secret, &who(1, "org-a"), 4, &values(14), &impact(&[("org-a", 2)])),
            challenge(secret, &who(1, "org-a"), 4, &values(14), &impact(&[("org-a", 3), ("org-b", 5)])),
            challenge(secret, &who(1, "org-a"), 4, &values(14), &impact(&[("org-a", 2), ("org-b", 5), ("org-c", 1)])),
        ];
        for (index, other) in others.iter().enumerate() {
            assert_ne!(&issued, other, "case {index}");
            assert!(others.iter().skip(index + 1).all(|later| later != other));
        }
    }

    #[test]
    fn personal_values_of_the_preferences() {
        assert_eq!(flag(&json!(null)), Some(None));
        assert_eq!(flag(&json!(true)), Some(Some(true)));
        for invalid in [json!("true"), json!(1), json!({"value": true})] { assert_eq!(flag(&invalid), None) }
        assert_eq!(seconds(&json!(null)), Some(None));
        assert_eq!(seconds(&json!(0)), Some(Some(0)));
        assert_eq!(seconds(&json!(30)), Some(Some(30)));
        for invalid in [json!(31), json!(-1), json!(2.5), json!("10"), json!(300), json!(true)] { assert_eq!(seconds(&invalid), None) }
        assert_eq!(choice(&json!(null)), Some(None));
        assert_eq!(choice(&json!({"value": false})), Some(Some(false)));
        assert_eq!(choice(&json!({"value": true, "locked": false})), Some(Some(true)));
        // A member can't lock, and a plain value is not the shape of the rule.
        for invalid in [json!(true), json!({"value": true, "locked": true}), json!({"locked": false}), json!({"value": "on"}),
            json!({"value": true, "source": "personal"})] { assert_eq!(choice(&invalid), None) }
    }

    #[test]
    fn personal_snapshot_and_effective_values_of_the_preferences() {
        let own = Own { mark_read: Some(false), advance_after_action: None, undo_seconds: Some(5), keyboard_shortcuts: Some(false), notifications: Some(true) };
        assert_eq!(snapshot(3, None, Own::default()), json!({"revision": 3, "values": {}}));
        assert_eq!(snapshot(4, Some(vec!["a@b.test".into()]), own), json!({"revision": 4, "values": {BLOCKED_SENDERS: ["a@b.test"],
            NOTIFICATIONS: {"value": true, "locked": false}, MARK_READ: false, UNDO: 5, SHORTCUTS: false}}));
        let values = resolve(&Stored::default(), &Stored::default(), &Member { own, notifications: own.notifications, ..Member::default() });
        assert_eq!(values[MARK_READ], json!({"value": false, "source": "personal"}));
        assert_eq!(values[ADVANCE], json!(null));
        assert_eq!(values[UNDO], json!({"value": 5, "source": "personal"}));
        assert_eq!(values[SHORTCUTS], json!({"value": false, "source": "personal"}));
        assert_eq!(values[NOTIFICATIONS]["source"], json!("personal"));
    }

    fn member(address: &str, chosen: Option<i32>) -> Member {
        Member { accounts: vec![(Uuid::nil(), address.to_owned(), chosen)], ..Member::default() }
    }

    #[test]
    fn server_and_organization_changes_are_validated_for_their_rule() {
        assert_eq!(change(BLOCKED_SENDERS, &json!(["Spammer.COM", "a@example.test"])), Some(Change::Blocked(Some(vec!["spammer.com".into(), "a@example.test".into()]))));
        assert_eq!(change(DOMAINS, &json!(["Example.TEST.", "example.test"])), Some(Change::Domains(Some(vec!["example.test".into()]))));
        assert_eq!(change(RETENTION, &json!({"max": 30})), Some(Change::Retention(Some(30))));
        assert_eq!(change(NOTIFICATIONS, &json!({"value": false})), Some(Change::Notifications(Some((false, false)))));
        assert_eq!(change(NOTIFICATIONS, &json!({"value": true, "locked": true})), Some(Change::Notifications(Some((true, true)))));
        for setting in [BLOCKED_SENDERS, DOMAINS, RETENTION, NOTIFICATIONS] {
            assert!(matches!(change(setting, &Value::Null), Some(Change::Blocked(None) | Change::Domains(None) | Change::Retention(None) | Change::Notifications(None))));
        }
        for (setting, refused) in [
            // A mail domain is never one address, and a list takes no lock.
            (DOMAINS, json!(["a@example.test"])), (DOMAINS, json!(["test"])), (DOMAINS, json!({"value": ["example.test"], "locked": true})),
            (BLOCKED_SENDERS, json!({"value": ["spammer.com"], "locked": true})),
            // Only a maximum, in whole days, within the range of an account's own period.
            (RETENTION, json!(30)), (RETENTION, json!({"min": 7})), (RETENTION, json!({"min": 7, "max": 30})), (RETENTION, json!({"max": 6})),
            (RETENTION, json!({"max": 3651})), (RETENTION, json!({"max": 30.5})), (RETENTION, json!({"max": "30"})), (RETENTION, json!({})),
            (RETENTION, json!({"value": 30, "locked": true})), (RETENTION, json!({"byResource": {"a": 30}})),
            // A value and lock object, nothing else.
            (NOTIFICATIONS, json!(true)), (NOTIFICATIONS, json!({"locked": true})), (NOTIFICATIONS, json!({"value": "yes"})),
            (NOTIFICATIONS, json!({"value": true, "locked": 1})), (NOTIFICATIONS, json!({"value": true, "other": 1})),
            // Personal settings and unknown ones have no server or organization level.
            (SIGNATURES, json!([])), (TEMPLATES, Value::Null), ("org.fuzzypeanut.mail.default-account", json!("x")), ("org.fuzzypeanut.mail.other", json!(true)),
        ] { assert_eq!(change(setting, &refused), None, "{setting} {refused}") }
    }

    #[test]
    fn a_snapshot_holds_only_what_the_level_stores() {
        assert_eq!(Stored::default().snapshot(), json!({"revision": 0, "values": {}}));
        assert_eq!(level(Some(&[]), Some(&["example.test"]), Some(30), Some((false, true))).snapshot(), json!({"revision": 1, "values": {
            BLOCKED_SENDERS: [], DOMAINS: ["example.test"], RETENTION: {"max": 30}, NOTIFICATIONS: {"value": false, "locked": true}}}));
    }

    #[test]
    fn the_inherited_values_are_the_servers_values_without_its_revision() {
        let server = Stored { revision: 7, ..level(Some(&["server.test"]), Some(&["example.test"]), Some(30), Some((false, true))) };
        let organization = level(Some(&["organization.test"]), None, None, None);
        assert_eq!(with_inherited(&organization, &server), json!({"revision": 1, "values": {BLOCKED_SENDERS: ["organization.test"]}, "inherited": {
            BLOCKED_SENDERS: ["server.test"], DOMAINS: ["example.test"], RETENTION: {"max": 30}, NOTIFICATIONS: {"value": false, "locked": true}}}));
        // An empty map says that the server has set nothing.
        assert_eq!(with_inherited(&organization, &Stored::default())["inherited"], json!({}));
    }

    #[test]
    fn lists_of_all_levels_add_together_only_for_a_mailbox_in_the_mail_domains() {
        let server = level(Some(&["server.test", "both.test"]), None, None, None);
        let organization = level(Some(&["organization.test", "both.test"]), Some(&["example.test"]), None, None);
        let mut inside = member("alice@mail.example.test", None);
        inside.blocked = Some(vec!["personal.test".into(), "server.test".into()]);
        let values = resolve(&server, &organization, &inside);
        // The highest level that names an entry is its source, and no lower level can take an entry out.
        assert_eq!(values[BLOCKED_SENDERS], json!([{"value": "server.test", "source": "server"}, {"value": "both.test", "source": "server"},
            {"value": "organization.test", "source": "organization"}, {"value": "personal.test", "source": "personal"}]));
        assert_eq!(values[DOMAINS], json!([{"value": "example.test", "source": "organization"}]));
        let mut outside = member("alice@private.test", None);
        outside.blocked = Some(vec!["personal.test".into()]);
        assert_eq!(resolve(&server, &organization, &outside)[BLOCKED_SENDERS], json!([{"value": "personal.test", "source": "personal"}]));
        // Without a mail domain the server's and the organization's lists have no effect.
        let nowhere = level(Some(&["organization.test"]), None, None, None);
        assert_eq!(resolve(&server, &nowhere, &inside)[BLOCKED_SENDERS], json!([{"value": "personal.test", "source": "personal"}, {"value": "server.test", "source": "personal"}]));
        assert_eq!(resolve(&Stored::default(), &Stored::default(), &Member::default())[BLOCKED_SENDERS], json!([]));
    }

    #[test]
    fn the_days_to_keep_content_stay_within_the_limits_of_the_levels_above() {
        let days = |server: Option<i32>, organization: Option<i32>, chosen: Option<i32>| {
            resolve(&level(None, None, server, None), &level(None, None, organization, None), &member("a@example.test", chosen))
                [RETENTION]["byResource"][Uuid::nil().to_string()].clone()
        };
        assert_eq!(days(None, None, None), Value::Null);
        assert_eq!(days(None, None, Some(90)), json!({"min": null, "max": null, "minSource": null, "maxSource": null, "value": 90.0}));
        assert_eq!(days(Some(30), None, Some(90)), json!({"min": null, "max": 30.0, "minSource": null, "maxSource": "server", "value": 30.0}));
        assert_eq!(days(Some(30), Some(14), Some(90))["value"], json!(14.0));
        assert_eq!(days(Some(30), Some(14), Some(90))["maxSource"], json!("organization"));
        assert_eq!(days(Some(30), Some(14), Some(7))["value"], json!(7.0));
        // An organization's stored limit above the server's never widens it.
        assert_eq!(days(Some(30), Some(60), Some(90)), json!({"min": null, "max": 30.0, "minSource": null, "maxSource": "server", "value": 30.0}));
        // Without a choice of its own an account keeps content for as long as the limits allow.
        assert_eq!(days(Some(30), Some(14), None)["value"], json!(14.0));
        assert_eq!(days(None, Some(21), None)["value"], json!(21.0));
        assert_eq!(resolve(&Stored::default(), &Stored::default(), &Member::default())[RETENTION], json!({"byResource": {}}));
    }

    #[test]
    fn the_lowest_level_decides_notifications_unless_a_level_above_locked_them() {
        let value = |server: Option<(bool, bool)>, organization: Option<(bool, bool)>, personal: Option<bool>| {
            let mut who = member("a@example.test", None);
            who.notifications = personal;
            resolve(&level(None, None, None, server), &level(None, None, None, organization), &who)[NOTIFICATIONS].clone()
        };
        assert_eq!(value(None, None, None), Value::Null);
        assert_eq!(value(Some((true, false)), None, None), json!({"value": true, "source": "server", "locked": false}));
        assert_eq!(value(Some((true, false)), Some((false, false)), None), json!({"value": false, "source": "organization", "locked": false}));
        assert_eq!(value(Some((true, false)), Some((false, false)), Some(true)), json!({"value": true, "source": "personal", "locked": false}));
        assert_eq!(value(Some((true, false)), Some((false, true)), Some(true)), json!({"value": false, "source": "organization", "locked": true}));
        assert_eq!(value(Some((false, true)), Some((true, true)), Some(true)), json!({"value": false, "source": "server", "locked": true}));
        // False is a value, not an absence.
        assert_eq!(value(None, None, Some(false)), json!({"value": false, "source": "personal", "locked": false}));
    }

    #[test]
    fn a_choice_above_the_limit_is_answered_with_the_permitted_range_only() {
        assert!(over_limit(None, Some(3650)).is_none() && over_limit(Some(20), None).is_none() && over_limit(Some(20), Some(20)).is_none());
        assert_eq!(over_limit(Some(20), Some(21)).map(|response| response.status()), Some(StatusCode::CONFLICT));
    }

    #[test]
    fn diagnosis_shows_of_a_private_setting_only_whether_it_is_set() {
        let mut who = member("a@example.test", None);
        assert_eq!(diagnosed(&Stored::default(), &Stored::default(), &who)[SIGNATURES], json!({"private": true, "set": false}));
        who.signatures = true;
        let values = diagnosed(&Stored::default(), &Stored::default(), &who);
        assert_eq!(values[SIGNATURES], json!({"private": true, "set": true}));
        assert_eq!(values[TEMPLATES], json!({"private": true, "set": false}));
        assert_eq!(values.keys().map(String::as_str).collect::<Vec<_>>(), [ADVANCE, BLOCKED_SENDERS, DEFAULT_ACCOUNT, DOMAINS, SHORTCUTS, MARK_READ, NOTIFICATIONS, RETENTION, RULES, SIGNATURES, TEMPLATES, UNDO]);
        // A reference is a value of the declared type with its source, and rules are listed for each account.
        who.default_account = Some(Uuid::nil());
        who.rules.insert(Uuid::nil(), vec!["rule-1".into(), "rule-2".into()]);
        let values = diagnosed(&Stored::default(), &Stored::default(), &who);
        assert_eq!(values[DEFAULT_ACCOUNT], json!({"value": Uuid::nil().to_string(), "source": "personal"}));
        assert_eq!(values[RULES], json!({"byResource": {Uuid::nil().to_string(): {"value": ["rule-1", "rule-2"], "source": "personal"}}}));
        who.rules.clear();
        assert_eq!(diagnosed(&Stored::default(), &Stored::default(), &who)[RULES], json!({"byResource": {Uuid::nil().to_string(): null}}));
    }
}
