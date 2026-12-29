//! Whether members may still use Mail, for work that no request of theirs starts (PRD 0098).
//!
//! The platform is asked with Mail's own key: before work is claimed, and again directly before each lasting effect. Only
//! its explicit "no" is recorded as a denial. Without an answer Mail stops too, but records nothing about the member.
//! Nothing is lost in either case: accounts, the cache and waiting messages stay for when access returns.

use std::{collections::{BTreeMap, HashMap}, sync::Arc, time::Duration};
use ring::signature::Ed25519KeyPair;
use fuzzypeanut_sdk::{Access, ApplicationAccess, Client, application_access::{Health, Route}};
use serde_json::{Value, json};
use uuid::Uuid;
use crate::{ACTION, App, BACKGROUND_AUTHORIZED, net::Failure};

/// What tests/run.sh looks for in the program of the image, and must not find there.
#[cfg(test)]
const EVERYONE_MAY_USE_MAIL: &str = "TEST BUILD ONLY: everyone may use Mail";

/// Who says whether a member may use Mail now: the platform. The other one exists only in the test build (`cfg(test)`), for
/// tests without an Authorization service. No setting selects it, and tests/run.sh checks that the image does not contain it.
pub enum Platform {
    Asked(ApplicationAccess),
    #[cfg(test)]
    AllowsEveryone,
}

impl Platform {
    /// Asks as this workload, with its own key.
    pub fn new(principal: &str, key: Arc<Ed25519KeyPair>) -> Platform {
        Platform::Asked(ApplicationAccess::new(principal, Route { action: ACTION.into(), route_id: "mailbox".into(), capability_version: "1.0.0".into() },
            move |message| key.sign(message).as_ref().to_vec()))
    }

    async fn check(&self, client: &Client, organization: &str, members: &[&str]) -> HashMap<String, Access> {
        match self {
            Platform::Asked(access) => access.check(client, organization, members).await,
            #[cfg(test)]
            Platform::AllowsEveryone => {
                std::hint::black_box(EVERYONE_MAY_USE_MAIL);
                members.iter().map(|id| ((*id).to_owned(), Access::Allowed)).collect()
            }
        }
    }

    async fn lost(&self, client: &Client, organization: &str, member: &str) {
        match self {
            Platform::Asked(access) => access.lost(client, organization, member).await,
            #[cfg(test)]
            Platform::AllowsEveryone => std::future::pending().await,
        }
    }

    async fn health(&self) -> Health {
        match self {
            Platform::Asked(access) => access.health().await,
            #[cfg(test)]
            Platform::AllowsEveryone => Health::default(),
        }
    }
}

/// Members by organization and account: two SQL arrays of the same length.
#[derive(Default)]
pub struct Members { pub organizations: Vec<String>, pub actors: Vec<Uuid> }

/// SQL: whether this member is in the `Members` bound as parameters `first` and `first + 1`.
pub fn among(organization: &str, actor: &str, first: usize) -> String {
    format!("({organization}, {actor}) IN (SELECT * FROM unnest(${first}::text[], ${}::uuid[]))", first + 1)
}

/// The members with due work who may use Mail now. `due` selects organization, actor and the time at which their work is
/// due. A denied member is asked about again once a minute, by one replica or another.
///
/// Everybody with due work is asked about, in batches. Whose work is next is the claim's decision, with its own order and
/// limits: a choice made here would keep the members it left out from ever being considered.
pub async fn admit(app: &App, due: &str) -> Result<Members, sqlx::Error> {
    let candidates: Vec<(String, Uuid)> = sqlx::query_as(&format!("SELECT x.organization, x.actor FROM actor_access x
        JOIN (SELECT organization, actor, min(at) AS at FROM ({due}) work GROUP BY organization, actor) work USING (organization, actor)
        WHERE x.authorized_at > clock_timestamp() - interval '30 days'
          AND (x.denied_at IS NULL OR greatest(x.denied_at, x.checked_at) < clock_timestamp() - interval '1 minute')
        ORDER BY work.at, x.actor")).fetch_all(&app.db).await?;
    let mut organizations: BTreeMap<String, Vec<Uuid>> = BTreeMap::new();
    for (organization, actor) in candidates { organizations.entry(organization).or_default().push(actor) }
    let mut admitted = Members::default();
    for (organization, actors) in organizations {
        let allowed = ask(app, &organization, &actors).await;
        // Access that has returned. A denial from the last seconds may be newer than this answer and stays.
        sqlx::query("UPDATE actor_access SET denied_at=NULL WHERE organization=$1 AND actor=ANY($2) AND denied_at IS NOT NULL
                AND greatest(denied_at, checked_at) < clock_timestamp() - interval '5 seconds'")
            .bind(&organization).bind(&allowed).execute(&app.db).await?;
        for actor in allowed { admitted.organizations.push(organization.clone()); admitted.actors.push(actor) }
    }
    Ok(admitted)
}

/// Those of the members who may use Mail now. A denial is recorded, which keeps every replica from claiming their work.
async fn ask(app: &App, organization: &str, actors: &[Uuid]) -> Vec<Uuid> {
    let ids: Vec<String> = actors.iter().map(Uuid::to_string).collect();
    let answers = app.access.check(&app.authorization, organization, &ids.iter().map(String::as_str).collect::<Vec<_>>()).await;
    let with = |access| actors.iter().zip(&ids).filter(|(_, id)| answers.get(*id) == Some(&access)).map(|(actor, _)| *actor).collect::<Vec<Uuid>>();
    let denied = with(Access::Denied);
    if !denied.is_empty() {
        let recorded = sqlx::query("UPDATE actor_access SET denied_at=coalesce(denied_at, clock_timestamp()), checked_at=clock_timestamp()
            WHERE organization=$1 AND actor=ANY($2)").bind(organization).bind(&denied).execute(&app.db).await;
        if let Err(error) = recorded { eprintln!("mail background access: a denial was not recorded: {error}") }
    }
    with(Access::Allowed)
}

/// Whether all of these members may use Mail now. Directly before a lasting effect.
pub async fn allowed(app: &App, organization: &str, actors: &[Uuid]) -> bool {
    ask(app, organization, actors).await.len() == actors.len()
}

/// Do long work for a member. It starts only if the member may use Mail now: the claim before it may have waited for the
/// database. It is dropped, with its connection, when access ends or can't be known any more, even while a question to the
/// platform is still open.
pub async fn during<T>(app: &App, organization: &str, actor: Uuid, work: impl Future<Output = Result<T, Failure>>) -> Result<T, Failure> {
    if !allowed(app, organization, &[actor]).await { return Err(Failure::Access) }
    let member = actor.to_string();
    tokio::select! {
        result = work => result,
        _ = app.access.lost(&app.authorization, organization, &member) => Err(Failure::Access),
    }
}

/// What an administrator needs to notice work that stands still. It names no member and no mailbox.
pub async fn state(app: &App) -> Result<Value, sqlx::Error> {
    let (paused, since): (i64, Option<chrono::DateTime<chrono::Utc>>) = sqlx::query_as(&format!("SELECT count(DISTINCT (account.organization, account.actor)),
            min(x.denied_at) FROM account LEFT JOIN actor_access x ON x.organization=account.organization AND x.actor=account.actor
        WHERE account.status <> 'disabled' AND NOT {BACKGROUND_AUTHORIZED}")).fetch_one(&app.db).await?;
    let platform = app.access.health().await;
    Ok(json!({"pausedMembers": paused, "deniedSince": since, "unansweredChecks": platform.failures, "lastCheckStatus": platform.status}))
}

/// One log line when members' work stops or starts again, and one an hour while it stands still.
#[derive(Default)]
pub struct Report { paused: i64, unanswered: bool, logged: Option<tokio::time::Instant> }

impl Report {
    pub async fn write(&mut self, app: &App) -> Result<(), sqlx::Error> {
        let state = state(app).await?;
        let paused = state["pausedMembers"].as_i64().unwrap_or(0);
        // One failed check passes unnoticed; repeated ones mean that no background work runs in the organization with the
        // most failures. Others may have their answers.
        let unanswered = state["unansweredChecks"].as_u64().unwrap_or(0) > 3;
        let changed = (paused, unanswered) != (self.paused, self.unanswered);
        if changed || ((paused > 0 || unanswered) && self.logged.is_none_or(|at| at.elapsed() >= Duration::from_secs(3600))) {
            if unanswered {
                eprintln!("mail background access: the platform does not say who may use Mail in at least one organization (last status {}), so synchronization and sending stand still there{}",
                    state["lastCheckStatus"], if state["lastCheckStatus"] == 404 { ". This platform is older than this Mail: update the platform" } else { "" });
            }
            eprintln!("mail background access: synchronization and sending are paused for {paused} member(s) who may not use Mail now or have not used it for 30 days; first denial {}",
                state["deniedSince"].as_str().unwrap_or("none"));
            self.logged = Some(tokio::time::Instant::now());
        }
        (self.paused, self.unanswered) = (paused, unanswered);
        Ok(())
    }
}
