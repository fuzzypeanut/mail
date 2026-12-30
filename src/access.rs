//! Account access: owners manage; organization sharing, individual grants and group grants allow
//! reading or full use. Group membership comes from the scoped Authorization contract per request.

use crate::{App, Actor, Fault, MISSING, accounts::{Account, COLUMNS}};
use axum::http::StatusCode;
use uuid::Uuid;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Level { Read, Full, Owner }

impl Level {
    fn levels(self) -> &'static str { match self { Level::Read => "'read','full'", _ => "'full'" } }
    pub fn name(self) -> &'static str { match self { Level::Read => "read", Level::Full => "full", Level::Owner => "owner" } }
}

/// SQL predicate selecting accounts in the current organization the actor may use at `need`.
/// `org`, `actor` and `groups` (text[] of the actor's currently matched group IDs) are placeholders such as `$1`.
pub fn predicate(alias: &str, org: &str, actor: &str, groups: &str, need: Level) -> String {
    // No member has a mailbox of the organization, whatever the other tables say.
    let owner = format!("{alias}.organization={org} AND {alias}.owner='member' AND {alias}.actor={actor}");
    if need == Level::Owner { return format!("({owner})") }
    let levels = need.levels();
    format!("({alias}.organization={org} AND {alias}.owner='member' AND ({alias}.actor={actor} OR {alias}.shared IN ({levels})
        OR EXISTS (SELECT FROM account_grant g WHERE g.account_id={alias}.id AND g.actor={actor} AND g.access IN ({levels}))
        OR EXISTS (SELECT FROM account_group_grant gg WHERE gg.account_id={alias}.id AND gg.group_id = ANY({groups}) AND gg.access IN ({levels}))))")
}

/// The actor's effective level on an account they can see.
pub fn level_sql(alias: &str, actor: &str, groups: &str) -> String {
    format!("CASE WHEN {alias}.actor={actor} THEN 'owner'
        WHEN {alias}.shared='full' OR EXISTS (SELECT FROM account_grant g WHERE g.account_id={alias}.id AND g.actor={actor} AND g.access='full')
            OR EXISTS (SELECT FROM account_group_grant gg WHERE gg.account_id={alias}.id AND gg.group_id = ANY({groups}) AND gg.access='full') THEN 'full'
        ELSE 'read' END")
}

pub const SEND_NOT_PERMITTED: Fault =
    Fault(StatusCode::FORBIDDEN, "SEND_NOT_PERMITTED", "Ask the mailbox owner for individual full access to send from this address.");

/// The one definition of send permission, for requests and for the delivery worker. Sending as an address needs access the delivery worker can recheck without a live proof:
/// ownership, organization-wide full sharing or an individual full grant. Group grants do not qualify. No member sends from a
/// mailbox of the organization.
pub fn send_sql(alias: &str, org: &str, actor: &str) -> String {
    format!("({alias}.organization={org} AND {alias}.owner='member' AND ({alias}.actor={actor} OR {alias}.shared='full'
        OR EXISTS (SELECT FROM account_grant g WHERE g.account_id={alias}.id AND g.actor={actor} AND g.access='full')))")
}

pub async fn account(app: &App, who: &Actor, id: Uuid, need: Level) -> Result<Account, Fault> {
    account_in(&app.db, who, id, need).await
}

/// The same within the caller's transaction. A request that holds a connection must not wait for a second one: requests
/// that all do so hold every connection and wait for each other.
pub async fn account_in(db: impl sqlx::PgExecutor<'_>, who: &Actor, id: Uuid, need: Level) -> Result<Account, Fault> {
    let statement = format!("SELECT {COLUMNS} FROM account a WHERE a.id=$3 AND {}", predicate("a", "$1", "$2", "$4", need));
    sqlx::query_as(&statement).bind(&who.organization).bind(who.id).bind(id).bind(&who.groups)
        .fetch_optional(db).await?.ok_or(MISSING)
}

/// Whether `member` can use the account now, at any level: their own, one shared with the organization, or one they
/// have a grant for. The answer is the same for an account of another member, of another organization and for an ID
/// that is no account.
pub async fn usable(db: &mut sqlx::PgConnection, who: &Actor, id: Uuid) -> Result<bool, sqlx::Error> {
    let statement = format!("SELECT EXISTS (SELECT FROM account a WHERE a.id=$3 AND {})", predicate("a", "$1", "$2", "$4", Level::Read));
    sqlx::query_scalar(&statement).bind(&who.organization).bind(who.id).bind(id).bind(&who.groups).fetch_one(db).await
}

/// The default account stored in the member's preferences, if it is an account the member can use now (`usable`).
pub async fn default_account(db: &mut sqlx::PgConnection, organization: &str, member: Uuid, groups: &[String]) -> Result<Option<Uuid>, sqlx::Error> {
    let statement = format!("SELECT a.id FROM preference p JOIN account a ON a.id::text = p.value->>'defaultAccount'
        WHERE p.organization=$1 AND p.actor=$2 AND {}", predicate("a", "$1", "$2", "$3", Level::Read));
    sqlx::query_scalar(&statement).bind(organization).bind(member).bind(groups).fetch_optional(db).await
}

pub async fn require_send(db: impl sqlx::PgExecutor<'_>, who: &Actor, account: Uuid) -> Result<(), Fault> {
    let statement = format!("SELECT {} FROM account a WHERE a.id=$1", send_sql("a", "$2", "$3"));
    let allowed: Option<bool> = sqlx::query_scalar(&statement).bind(account).bind(&who.organization).bind(who.id).fetch_optional(db).await?;
    if allowed == Some(true) { Ok(()) } else { Err(SEND_NOT_PERMITTED) }
}
