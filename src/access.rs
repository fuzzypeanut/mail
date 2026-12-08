//! Account access: owners manage; organization sharing, individual grants and group grants allow
//! reading or full use. Group membership comes from the scoped Authorization contract per request.

use crate::{App, Actor, Fault, MISSING, accounts::{Account, COLUMNS}};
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
    let owner = format!("{alias}.organization={org} AND {alias}.actor={actor}");
    if need == Level::Owner { return format!("({owner})") }
    let levels = need.levels();
    format!("({alias}.organization={org} AND ({alias}.actor={actor} OR {alias}.shared IN ({levels})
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

/// Sending as an address needs access the delivery worker can recheck without a live proof:
/// ownership, organization-wide full sharing or an individual full grant. Group grants do not qualify.
pub fn send_sql(alias: &str, actor: &str) -> String {
    format!("({alias}.actor={actor} OR {alias}.shared='full'
        OR EXISTS (SELECT FROM account_grant g WHERE g.account_id={alias}.id AND g.actor={actor} AND g.access='full'))")
}

pub async fn account(app: &App, who: &Actor, id: Uuid, need: Level) -> Result<Account, Fault> {
    let statement = format!("SELECT {COLUMNS} FROM account a WHERE a.id=$3 AND {}", predicate("a", "$1", "$2", "$4", need));
    sqlx::query_as(&statement).bind(&who.organization).bind(who.id).bind(id).bind(&who.groups)
        .fetch_optional(&app.db).await?.ok_or(MISSING)
}

pub async fn can_send(app: &App, who: &Actor, account: Uuid) -> Result<bool, Fault> {
    let statement = format!("SELECT {} FROM account a WHERE a.id=$1", send_sql("a", "$2"));
    Ok(sqlx::query_scalar(&statement).bind(account).bind(who.id).fetch_optional(&app.db).await?.unwrap_or(false))
}
