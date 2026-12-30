//! Whether members may still use Mail, for work that no request of theirs starts (PRD 0098).
//!
//! The platform is asked with Mail's own key: before work is claimed, and again directly before each lasting effect. Only
//! its explicit "no" is recorded as a denial. Without an answer Mail stops too, but records nothing about the member.
//! Nothing is lost in either case: accounts, the cache and waiting messages stay for when access returns.

use std::{collections::{BTreeMap, HashMap, HashSet}, sync::{Arc, MutexGuard, PoisonError}, time::Duration};
use chrono::{DateTime, Utc};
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

/// How many members one question to the platform names, at most. The SDK would divide a longer list itself, but gives its
/// answers only with the last of them, when the first are too old to be used.
const QUESTION: usize = 100;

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
/// Everybody with due work is asked about, one question after the other, whoever has waited longest first. Each answer is
/// used when it arrives, so a slow platform delays the pass but keeps nobody out of it. It may be older when the work is
/// claimed: `during` and `allowed` ask again before anything is done. Whose work is next is the claim's decision, with its
/// own order and limits: a choice made here would keep the members it left out from ever being considered.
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
        for question in actors.chunks(QUESTION) {
            let allowed = ask(app, &organization, question).await;
            // A denial from the last seconds may be newer than this answer and stays.
            let back: Vec<(Uuid, DateTime<Utc>)> = sqlx::query_as("SELECT actor, clock_timestamp() - interval '5 seconds' FROM actor_access WHERE organization=$1 AND actor=ANY($2)
                    AND denied_at IS NOT NULL AND greatest(denied_at, checked_at) < clock_timestamp() - interval '5 seconds'")
                .bind(&organization).bind(&allowed).fetch_all(&app.db).await?;
            if let Some((_, before)) = back.first() {
                returned(app, &organization, &back.iter().map(|(actor, _)| *actor).collect::<Vec<_>>(), *before, false).await?;
            }
            for actor in allowed { admitted.organizations.push(organization.clone()); admitted.actors.push(actor) }
        }
    }
    Ok(admitted)
}

/// These members may use Mail again: the platform allowed them after a denial, or allowed a request of their own
/// (`requested`), which may also be the first in 30 days.
///
/// First every message that waited for too long meanwhile goes back to its sender (`send::refuse_late`): once the denial is
/// forgotten nothing tells them from messages that are merely due. So the denial ends only when none is left. If one is, it
/// stays, and the workers try again. With it ends, in one statement, the time during which nobody looked for the Sent copies:
/// that search starts anew, as if the messages had just been sent.
///
/// All this may take minutes. A denial that was recorded, or confirmed, after `before` may be newer than the platform's
/// answer and stays.
async fn returned(app: &App, organization: &str, actors: &[Uuid], before: DateTime<Utc>, requested: bool) -> Result<(), sqlx::Error> {
    if requested {
        // The workers ask about members with a recent request only. While the denial stands, this alone allows no work.
        sqlx::query("UPDATE actor_access SET authorized_at=clock_timestamp() WHERE organization=$1 AND actor=ANY($2) AND denied_at IS NOT NULL")
            .bind(organization).bind(actors).execute(&app.db).await?;
    }
    crate::send::refuse_late(app, Some((organization, actors))).await?;
    sqlx::query(&format!("WITH back AS (UPDATE actor_access x SET denied_at=NULL, authorized_at=CASE WHEN $3 THEN clock_timestamp() ELSE x.authorized_at END
            WHERE x.organization=$1 AND x.actor=ANY($2) AND {} AND (x.denied_at IS NULL OR greatest(x.denied_at, x.checked_at) <= $4)
            RETURNING x.actor)
        UPDATE submission s SET reconcile_since=clock_timestamp(), reconcile_next=clock_timestamp(), reconcile_failures=0
        FROM account a WHERE a.id=s.account_id AND a.organization=$1 AND a.actor IN (SELECT actor FROM back)
            AND s.status IN ('relayed','unknown') AND s.sent_copy IN ('pending','appended')", crate::send::NONE_LATE))
        .bind(organization).bind(actors).bind(requested).bind(before).execute(&app.db).await?;
    Ok(())
}

/// The members whose own request ends a denial just now, in this process.
#[derive(Default)]
pub struct Returning(std::sync::Mutex<HashSet<(String, Uuid)>>);

impl Returning {
    fn members(&self) -> MutexGuard<'_, HashSet<(String, Uuid)>> { self.0.lock().unwrap_or_else(PoisonError::into_inner) }
}

/// One entry in `Returning`. It is removed however its task ends, by a panic too.
struct Entry { app: Arc<App>, member: (String, Uuid) }

impl Drop for Entry {
    fn drop(&mut self) { self.app.returning.members().remove(&self.member); }
}

/// The platform allowed a request of a member whose background work stands still. `before` is the database's time then.
/// Their late messages may be thousands, so this is a task of its own: the request waits for it for 2 seconds at most, and
/// it goes on when the request is dropped.
pub async fn requested(app: &Arc<App>, organization: &str, actor: Uuid, before: DateTime<Utc>) {
    let member = (organization.to_owned(), actor);
    if !app.returning.members().insert(member.clone()) { return }
    let entry = Entry { app: app.clone(), member };
    let task = tokio::spawn(async move {
        if let Err(error) = returned(&entry.app, &entry.member.0, &[entry.member.1], before, true).await {
            eprintln!("mail background access: access that returned was not recorded: {error}");
        }
    });
    let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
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

/// How many members' work stands still, and since when the first of them is denied, as `Report` last counted them. None
/// until the first count, right after the start.
#[derive(Default)]
pub struct Paused(std::sync::Mutex<Option<Counted>>);
type Counted = (i64, Option<DateTime<Utc>>);

/// What an administrator needs to notice work that stands still. It names no member and no mailbox. It asks neither the
/// database nor the platform, because the check whether Mail is alive reads it every few seconds and must not wait.
pub async fn state(app: &App) -> Value {
    let counted = *app.paused.0.lock().unwrap_or_else(PoisonError::into_inner);
    let platform = app.access.health().await;
    json!({"pausedMembers": counted.map(|(paused, _)| paused), "deniedSince": counted.and_then(|(_, since)| since),
        "unansweredChecks": platform.failures, "lastCheckStatus": platform.status})
}

/// Counts the members whose work stands still, for `state`. One log line when their work stops or starts again, and one an
/// hour while it stands still.
#[derive(Default)]
pub struct Report { paused: i64, unanswered: bool, logged: Option<tokio::time::Instant> }

impl Report {
    pub async fn write(&mut self, app: &App) -> Result<(), sqlx::Error> {
        let counted: Counted = sqlx::query_as(&format!("SELECT count(DISTINCT (account.organization, account.actor)),
                min(x.denied_at) FROM account LEFT JOIN actor_access x ON x.organization=account.organization AND x.actor=account.actor
            WHERE account.owner='member' AND account.status <> 'disabled' AND NOT {BACKGROUND_AUTHORIZED}")).fetch_one(&app.db).await?;
        *app.paused.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(counted);
        let (state, paused) = (state(app).await, counted.0);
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
