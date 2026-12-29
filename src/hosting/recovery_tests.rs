//! The review of pull request 56 (PRD 0093, piece 8c-20): a withdrawal of access against the turn at the engine, and
//! the recovery after a restart. The engine is Engine A's own adapter over stand-ins for the three agents
//! (`engine::a::standin`): Mail's side of the lease and of the revision protocol is the real one, no program runs.
//! The same cases against the real programs are live cases (`engine::a::live`).

use std::{sync::{Arc, atomic::AtomicUsize}, time::Instant};
use super::*;
use crate::engine::a::{EngineA, lease, render::Program, standin::Agents};

async fn until(what: &str, within: Duration, mut reached: impl FnMut() -> bool) {
    let began = Instant::now();
    while !reached() {
        assert!(began.elapsed() < within, "{what}: not within {within:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
fn renewed(engine: &EngineA) -> bool { let leases = engine.leases(); [leases.transport, leases.store, leases.filter] == [lease::Held::Renewed; 3] }
/// The requests of one kind that the agents did after a moment.
fn done_since(agents: &Agents, verb: &str, since: Instant) -> usize {
    Program::ALL.into_iter().map(|program| agents.asked(program).iter().filter(|asked| asked.verb == verb && asked.done && asked.at > since).count()).sum()
}

/// A withdrawal waits only for the question that is being asked, whoever waited before it.
#[tokio::test]
async fn a_withdrawal_takes_the_turn_before_every_change_that_waited_before_it() {
    let turn: &'static Turn = Box::leak(Box::new(Turn::new()));
    let order = Arc::new(std::sync::Mutex::new(Vec::new()));
    let asking = turn.lock().await;
    let mut waiting = Vec::new();
    for change in ["first change", "second change", "third change"] {
        let order = order.clone();
        waiting.push(tokio::spawn(async move { let _turn = turn.lock().await; order.lock().unwrap().push(change); }));
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    let order_of = order.clone();
    waiting.push(tokio::spawn(async move { let _turn = turn.first().await; order_of.lock().unwrap().push("withdrawal"); tokio::time::sleep(Duration::from_millis(30)).await; }));
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(order.lock().unwrap().is_empty(), "a question was asked beside the one that has the turn");
    drop(asking);
    for task in waiting { task.await.expect("a turn") }
    assert_eq!(*order.lock().unwrap(), ["withdrawal", "first change", "second change", "third change"]);
    // With no withdrawal waiting the turn is an ordinary one again.
    drop(turn.lock().await);
}

/// The turn of a withdrawal that is ordered after an older change is waited for no longer than its bound, and is
/// taken when it is free.
#[tokio::test]
async fn an_ordinary_turn_is_waited_for_no_longer_than_its_bound() {
    let turn: &'static Turn = Box::leak(Box::new(Turn::new()));
    let asking = turn.lock().await;
    let began = Instant::now();
    assert!(turn.lock_within(Duration::from_millis(200)).await.is_none(), "a turn was taken beside the one that is held");
    assert!(began.elapsed() >= Duration::from_millis(200) && began.elapsed() < Duration::from_secs(2), "{:?}", began.elapsed());
    drop(asking);
    assert!(turn.lock_within(Duration::from_millis(200)).await.is_some(), "a free turn was not taken");
    // Giving up left nothing behind: the turn is free again.
    assert!(turn.lock_within(Duration::from_millis(200)).await.is_some());
    assert!(ORDERED_WAIT <= Duration::from_secs(5));
}

/// The pauses of the recovery grow to their bound and begin again after a pass that left nothing.
#[test]
fn the_recovery_waits_longer_each_time_up_to_a_bound() {
    let pauses = Pauses { first: Duration::from_secs(1), most: Duration::from_secs(30), idle: Duration::from_secs(15) };
    let (mut next, mut waited) = (pauses.first, Vec::new());
    for _ in 0..8 { let (pause, after) = pauses.after(false, next); waited.push(pause.as_secs()); next = after; }
    assert_eq!(waited, [1, 2, 4, 8, 16, 30, 30, 30]);
    assert_eq!(pauses.after(true, next), (Duration::from_secs(15), Duration::from_secs(1)));
    assert_eq!(PAUSES.after(false, PAUSES.first).0, PAUSES.first);
    assert!(PAUSES.first <= PAUSES.most && PAUSES.most <= Duration::from_secs(60));
}

/// The adapter reads Mail's tables again while the removal of a domain is committed and not settled, because the number
/// of `hosting_fence` rose before it was asked (a move did that), or at Mail's start. The reading names the removal
/// as one the engine may have, so it must not hold the domain. Until 2026-12-29 it held it: the removal was answered as
/// done, the domain stayed in what the engine is configured from, and it could not be added again.
#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn a_domain_whose_removal_is_read_again_with_the_tables_is_gone_hosting() {
    let (db, sealer) = (database().await, sealer());
    let agents = Agents::new();
    let first = organization(&db, "example.test").await;
    let engine = agents.engine().confined(&[&first.name]);
    engine.attach(&db);
    let hosting = Hosting::new(&db, Some(&engine), &sealer);
    // A test of a move can raise the number too. Then a change stays pending, and the reconciler finishes it.
    let settled = async |what: &str| {
        let began = Instant::now();
        loop {
            let states = intents(&db, &first.name).await;
            assert!(states.iter().all(|(_, _, state, ..)| state != "refused"), "{what}: {states:?}");
            if states.iter().all(|(_, _, state, ..)| state == "acknowledged") { return }
            assert!(began.elapsed() < Duration::from_secs(30), "{what}: not settled: {states:?}");
            let _ = hosting.reconcile_of(&first.name).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    hosting.domain_add(&first.who, &first.domain).await.expect("a domain");
    settled("added").await;
    hosting.domain_verify(&first.who, &DnsProof::synthetic(&first.domain)).await.expect("a verified domain");
    settled("verified").await;
    sqlx::query("UPDATE hosting_fence SET fence=fence+1").execute(&db).await.expect("the number is raised");
    hosting.domain_remove(&first.who, &first.domain).await.expect("a removed domain");
    settled("removed").await;
    hosting.domain_add(&first.who, &first.domain).await.expect("the domain can be added again");
    settled("added again").await;
}

/// A move raises the number of `hosting_fence` while the adapter is in the middle of an organization's change: it has
/// found that the change is new, and has not made it yet. The adapter then reads Mail's tables again, which hold the
/// change already. It must not do so before the change is made: until 2026-12-29 it did, and answered the change with
/// a conflict, with itself, and Mail took it back. Seen in the merge queue, when a test of a move ran beside another.
#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn a_change_does_not_conflict_with_itself_when_a_move_raises_the_number_in_its_middle_hosting() {
    const CHANGES: [&str; 8] = ["a domain added", "a domain removed", "a domain verified", "a mailbox created", "a mailbox disabled", "a mailbox restored", "a credential issued", "a credential revoked"];
    let (db, sealer) = (database().await, sealer());
    // The tests of the moves raise the same number. One that does so just before a change makes the adapter read the
    // change with the tables, and it is not new to it then. So all is done again until each change had its number
    // raised in its middle.
    let mut reached = std::collections::BTreeSet::new();
    for _ in 0..40 {
        if reached.len() == CHANGES.len() { break }
        let agents = Agents::new();
        let first = organization(&db, "example.test").await;
        let engine = agents.engine().confined(&[&first.name]);
        engine.attach(&db);
        let hosting = Hosting::new(&db, Some(&engine), &sealer);
        // A change that the agents could not take under the old number stays pending, and the reconciler finishes it.
        // None is refused.
        let mut finished = async |change: usize| {
            let what = CHANGES[change];
            if engine.raised() { reached.insert(change); }
            let began = Instant::now();
            loop {
                let states = intents(&db, &first.name).await;
                assert!(states.iter().all(|(_, _, state, ..)| state != "refused"), "{what}: {states:?}");
                if states.iter().all(|(_, _, state, ..)| state == "acknowledged") { return }
                assert!(began.elapsed() < Duration::from_secs(30), "{what}: not settled: {states:?}");
                let _ = hosting.reconcile_of(&first.name).await;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        let address = format!("olivia@{}", first.domain);
        engine.raising().await;
        hosting.domain_add(&first.who, &first.domain).await.expect("a domain");
        finished(0).await;
        engine.raising().await;
        hosting.domain_remove(&first.who, &first.domain).await.expect("a removed domain");
        finished(1).await;
        hosting.domain_add(&first.who, &first.domain).await.expect("the domain again");
        engine.raising().await;
        hosting.domain_verify(&first.who, &DnsProof::synthetic(&first.domain)).await.expect("a verified domain");
        finished(2).await;
        engine.raising().await;
        let (mailbox, _) = hosting.mailbox_create(&first.who, &address, first.member).await.expect("a mailbox");
        finished(3).await;
        engine.raising().await;
        hosting.mailbox_disable(&first.who, mailbox.0).await.expect("a disabled mailbox");
        finished(4).await;
        engine.raising().await;
        hosting.mailbox_restore(&first.who, mailbox.0).await.expect("a restored mailbox");
        finished(5).await;
        engine.raising().await;
        let issued = hosting.credential_issue(&first.who, mailbox.0).await.expect("a credential");
        finished(6).await;
        assert!(agents.signs_in(&address), "the store takes no credential");
        engine.raising().await;
        let _ = hosting.credential_revoke(&first.who, mailbox.0, issued.credential.0).await.expect("the revocation is recorded");
        finished(7).await;
        assert!(!agents.signs_in(&address), "the store still takes the revoked credential");
    }
    assert_eq!(reached.len(), CHANGES.len(), "the number was raised in the middle of these changes only: {reached:?}");
}

/// "Revocation does not preempt actual hosting calls." A settings update that the engine is slow to take (12 seconds
/// before it is staged) has the turn, asked through the hosting layer, and two more changes wait behind it. A
/// revocation is then asked through the hosting layer too, with two sessions of the member open and the credential
/// still taken by the store. It is owed at the engine at once, so nothing is renewed while it waits; the slow change
/// gives way; the revocation is asked before the changes that waited before it, and is confirmed by the engine inside
/// the 5 seconds of E-16.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn a_revocation_is_owed_at_the_engine_at_once_and_asked_before_the_changes_that_wait() {
    // Alone: it holds the turn, and a test of a move that raised the number just before the settings update would make the
    // adapter take that update from the tables, at once and without the delay (`EngineA::ready`).
    let alone = alone().await;
    let (db, sealer, agents) = (database().await, sealer(), Agents::new());
    let own = async || organization_alone(&db, "example.test", &alone).await;
    let (first, second, third, fourth) = (own().await, own().await, own().await, own().await);
    let engine = Arc::new(agents.engine().confined(&[&first.name, &second.name, &third.name, &fourth.name]));
    engine.attach(&db);
    let hosting = Hosting::new(&db, Some(&*engine), &sealer);
    let (_, mailbox, issued) = hosted(&hosting, &first, "olivia").await;
    let user = format!("olivia@{}", first.domain);
    let _ = hosted(&hosting, &second, "noah").await;
    tokio::spawn(EngineA::keeping(Arc::downgrade(&engine)));
    until("every lease is renewed", Duration::from_secs(10), || renewed(&engine)).await;
    agents.open(&user, 2);
    assert!(agents.signs_in(&user) && agents.sessions(&user) == 2);

    // Another organization's settings update, through the hosting layer: it has the turn and the adapter.
    engine.stalling(Duration::from_secs(12));
    let asks = |organization: &Organization| (db.clone(), engine.clone(), organization.name.clone(), organization.who.actor(), organization.domain.clone());
    let slow = { let (db, engine, name, actor, _) = asks(&second); tokio::spawn(async move {
        let (sealer, who) = (super::sealer(), Admitted::synthetic(&name, actor));
        Hosting::new(&db, Some(&*engine), &sealer).blocked_organization_set(&who, &["pest@blocked.test".to_owned()]).await
    }) };
    until("the slow change holds the adapter", Duration::from_secs(20), || engine.held()).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(engine.held() && !slow.is_finished(), "the settings update does not hold the adapter: it changed nothing the engine renders");
    // Two more changes, each of an organization of its own, wait for the turn behind it.
    let mut waiting = Vec::new();
    for organization in [&third, &fourth] {
        let (db, engine, name, actor, domain) = asks(organization);
        waiting.push(tokio::spawn(async move {
            let (sealer, who) = (super::sealer(), Admitted::synthetic(&name, actor));
            Hosting::new(&db, Some(&*engine), &sealer).domain_add(&who, &domain).await.map(|(_, changed)| changed)
        }));
    }
    for organization in [&third, &fourth] { let name = organization.name.clone(); let db = db.clone();
        let began = Instant::now();
        loop {
            let committed: i64 = sqlx::query_scalar("SELECT count(*) FROM hosting_intent WHERE organization=$1").bind(&name).fetch_one(&db).await.unwrap();
            if committed == 1 { break }
            assert!(began.elapsed() < Duration::from_secs(10), "a change that waits was not committed");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(waiting.iter().all(|task| !task.is_finished()), "a change did not wait for the turn");

    let before = engine.leases().revision.expect("a revision is renewed before the revocation");
    let asked = Instant::now();
    let revoked = hosting.credential_revoke(&first.who, mailbox.0, issued.credential.0).await.expect("the revocation is recorded");
    let confirmed = Instant::now();
    // The moment the lease itself recorded: from then on it renewed nothing.
    let owed = engine.withheld_at().filter(|owed| *owed >= asked).expect("the withdrawal was never owed at the engine");
    engine.stalling(Duration::ZERO);

    assert!(owed.duration_since(asked) < Duration::from_secs(1), "the engine was told that the withdrawal is owed {:?} after the request: it waited for the turn", owed.duration_since(asked));
    assert!(revoked.confirmed, "the revocation was not confirmed while a slow change had the turn");
    assert!(confirmed.duration_since(asked) < Duration::from_secs(5), "the revocation was confirmed {:?} after the request", confirmed.duration_since(asked));
    assert!(!agents.signs_in(&user), "the store still takes the revoked credential");
    assert_eq!(agents.sessions(&user), 0, "a session of the member is still open");
    // From the moment it was owed no agent was sent a renewal of the revision with the credential: it ran on no
    // longer than the lease it had. (What is renewed after the confirmation is the revision without it.)
    for program in Program::ALL {
        let later: Vec<_> = agents.asked(program).into_iter().filter(|asked| asked.verb == "renew" && asked.revision == before && asked.at > owed).collect();
        assert!(later.is_empty(), "{program:?} was sent a renewal of the revision with the credential after the withdrawal was owed: {later:?}");
        assert!(agents.asked(program).iter().any(|asked| asked.verb == "renew" && asked.revision == before && asked.done && asked.at <= owed), "{program:?} was never renewed before the revocation");
    }
    // The slow change gave way: recorded, not in force, to be asked again.
    assert_eq!(slow.await.expect("the slow change ends"), Ok(Changed { revision: 5, state: RevisionState::Pending }));
    // The changes that waited before the revocation were made after it: Mail settled each after it had the confirmation.
    // One of them can get the turn while the revocation is being committed: the slow change gives way as soon as the
    // withdrawal is owed, and the revocation takes its place in the line after its commit. The engine then defers that
    // change without asking an agent. It is pending, and made when it is asked again.
    let confirmed_at: chrono::DateTime<chrono::Utc> = sqlx::query_scalar("SELECT confirmed_at FROM hosted_credential WHERE id=$1").bind(issued.credential.0).fetch_one(&db).await.unwrap();
    for (task, organization) in waiting.into_iter().zip([&third, &fourth]) {
        let changed = task.await.expect("a change that waited ends").expect("a change that waited is not refused");
        assert_eq!(changed.revision, 1);
        let began = Instant::now();
        while changed.state != RevisionState::Active && hosting.reconcile_of(&organization.name).await != Ok(Reconciled { organizations: 1, remaining: 0 }) {
            assert!(began.elapsed() < Duration::from_secs(30), "a change that gave way to the revocation was not made afterwards");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let settled_at: chrono::DateTime<chrono::Utc> = sqlx::query_scalar("SELECT settled_at FROM hosting_intent WHERE organization=$1").bind(&organization.name).fetch_one(&db).await.unwrap();
        assert!(settled_at > confirmed_at, "a change that waited was settled before the revocation was confirmed");
    }
    // Nothing is owed any more, the leases are renewed again, and the change that gave way is made when it is asked again.
    assert_eq!(engine.leases().withdrawals_owed, 0);
    assert_eq!(hosting.reconcile_of(&second.name).await, Ok(Reconciled { organizations: 1, remaining: 0 }));
    let revisions = hosting.revisions_confirm(&second.who).await.unwrap();
    assert_eq!((revisions.target.map(|r| r.revision), revisions.active.map(|r| r.revision)), (Some(5), Some(5)));
    until("every lease is renewed again", Duration::from_secs(10), || renewed(&engine)).await;
    assert!(!agents.signs_in(&user) && agents.signs_in(&format!("noah@{}", second.domain)));
    engine.release_engine();
}

/// E-16 is about every withdrawal of access: a credential revoked, a mailbox disabled, a mailbox removed, a domain
/// disabled. Each is asked through the hosting layer while its own organization has an older change pending that the
/// engine has not heard of, and while another organization's slow settings update has the turn. Each is committed and
/// owed at the engine at once, nothing of the revision before is renewed from then on, the engine confirms it inside
/// the 5 seconds, and the older change is still pending then and is made when it is asked again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn every_withdrawal_of_access_is_owed_at_once_and_asked_before_the_older_change_of_its_organization() {
    // Alone, for the reason of the test before.
    let alone = alone().await;
    let (db, sealer, agents) = (database().await, sealer(), Agents::new());
    let kinds = ["a credential revoked", "a mailbox disabled", "a mailbox removed", "a domain disabled"];
    let mut organizations = Vec::new();
    for _ in 0..kinds.len() * 2 { organizations.push(organization_alone(&db, "example.test", &alone).await); }
    let engine = Arc::new(agents.engine().confined(&organizations.iter().map(|organization| organization.name.as_str()).collect::<Vec<_>>()));
    engine.attach(&db);
    let hosting = Hosting::new(&db, Some(&*engine), &sealer);
    tokio::spawn(EngineA::keeping(Arc::downgrade(&engine)));
    for (number, kind) in kinds.into_iter().enumerate() {
        let (own, other) = (&organizations[number * 2], &organizations[number * 2 + 1]);
        let (_, mailbox, issued) = hosted(&hosting, own, "olivia").await;
        let _ = hosted(&hosting, other, "noah").await;
        let user = format!("olivia@{}", own.domain);
        // A removal is of a mailbox whose credentials are revoked and confirmed: what it withdraws is the mailbox.
        if kind == "a mailbox removed" { assert!(hosting.credential_revoke(&own.who, mailbox.0, issued.credential.0).await.expect("a revocation").confirmed); }
        until("every lease is renewed", Duration::from_secs(15), || renewed(&engine)).await;
        if kind != "a mailbox removed" { agents.open(&user, 2); assert!(agents.signs_in(&user) && agents.sessions(&user) == 2, "{kind}"); }

        // An older change of the same organization, committed and not told to the engine: Mail stopped there.
        hosting.breaking(Some(Step::AfterIntent));
        assert!(hosting.blocked_organization_set(&own.who, &["pest@blocked.test".to_owned()]).await.is_err(), "{kind}");
        hosting.breaking(None);
        let pending = |db: PgPool, name: String| async move {
            sqlx::query_scalar::<_, String>("SELECT operation FROM hosting_intent WHERE organization=$1 AND state='pending' ORDER BY revision").bind(name).fetch_all(&db).await.unwrap()
        };
        assert_eq!(pending(db.clone(), own.name.clone()).await, ["hosting.blocked.organization.set"], "{kind}");
        // Another organization's settings update has the turn and the adapter, 12 seconds from being staged.
        engine.stalling(Duration::from_secs(12));
        let slow = { let (db, engine, name, actor) = (db.clone(), engine.clone(), other.name.clone(), other.who.actor()); tokio::spawn(async move {
            let (sealer, who) = (super::sealer(), Admitted::synthetic(&name, actor));
            Hosting::new(&db, Some(&*engine), &sealer).blocked_organization_set(&who, &["pest@blocked.test".to_owned()]).await
        }) };
        until("the slow change holds the adapter", Duration::from_secs(20), || engine.held()).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(engine.held() && !slow.is_finished(), "{kind}: the settings update does not hold the adapter");

        let before = engine.leases().revision.expect("a revision is renewed before the withdrawal");
        let asked = Instant::now();
        let answered = match kind {
            "a credential revoked" => hosting.credential_revoke(&own.who, mailbox.0, issued.credential.0).await.map(|revoked| revoked.confirmed),
            "a mailbox disabled" => hosting.mailbox_disable(&own.who, mailbox.0).await.map(|changed| changed.state == RevisionState::Active),
            "a mailbox removed" => hosting.mailbox_remove(&own.who, mailbox.0).await.map(|changed| changed.state == RevisionState::Active),
            _ => hosting.domain_disable(&own.who, &own.domain).await.map(|changed| changed.state == RevisionState::Active),
        };
        let confirmed = Instant::now();
        // The moment the lease itself recorded: from then on it renewed nothing.
        let owed = engine.withheld_at().filter(|owed| *owed >= asked).unwrap_or_else(|| panic!("{kind}: the withdrawal was never owed at the engine"));
        engine.stalling(Duration::ZERO);

        assert!(owed.duration_since(asked) < Duration::from_secs(1), "{kind}: the engine was told that the withdrawal is owed {:?} after the request: it waited", owed.duration_since(asked));
        assert_eq!(answered, Ok(true), "{kind}: the engine did not confirm the withdrawal while the organization had an older change pending and a slow change had the turn");
        assert!(confirmed.duration_since(asked) < Duration::from_secs(5), "{kind}: confirmed {:?} after the request", confirmed.duration_since(asked));
        assert!(!agents.signs_in(&user), "{kind}: the store still takes the member's sign-in");
        assert_eq!(agents.sessions(&user), 0, "{kind}: a session of the member is still open");
        for program in Program::ALL {
            let later: Vec<_> = agents.asked(program).into_iter().filter(|asked| asked.verb == "renew" && asked.revision == before && asked.at > owed).collect();
            assert!(later.is_empty(), "{kind}: {program:?} was sent a renewal of the revision before the withdrawal after it was owed: {later:?}");
        }
        // The older change was not told before the withdrawal, and is not lost: it is pending, and made when asked again.
        assert_eq!(pending(db.clone(), own.name.clone()).await, ["hosting.blocked.organization.set"], "{kind}: the older change");
        assert_eq!(slow.await.expect("the slow change ends").map(|changed| changed.state), Ok(RevisionState::Pending), "{kind}: the slow change gave way");
        assert_eq!(engine.leases().withdrawals_owed, 0, "{kind}");
        for organization in [own, other] {
            assert_eq!(hosting.reconcile_of(&organization.name).await, Ok(Reconciled { organizations: 1, remaining: 0 }), "{kind}");
            assert!(pending(db.clone(), organization.name.clone()).await.is_empty(), "{kind}");
            let revisions = hosting.revisions_confirm(&organization.who).await.unwrap();
            assert_eq!(revisions.active.map(|r| r.revision), revisions.target.map(|r| r.revision), "{kind}: a revision of Mail is not in force after the changes were made");
        }
        assert!(!agents.signs_in(&user) && agents.signs_in(&format!("noah@{}", other.domain)), "{kind}");
        match kind {
            "a mailbox disabled" => assert!(hosting.mailboxes(&own.who).await.unwrap()[0].disabled),
            "a mailbox removed" => assert!(hosting.mailboxes(&own.who).await.unwrap().is_empty()),
            "a domain disabled" => assert!(hosting.domains(&own.who).await.unwrap()[0].disabled),
            _ => {}
        }
    }
    engine.release_engine();
}

/// The one withdrawal that is ordered: the organization has an older change of the same mailbox pending (here its
/// restoration, which the engine has not heard of). Asked first, the engine would refuse the withdrawal (the mailbox
/// is disabled there), and the restoration replayed later would give the access back. The restoration is told first,
/// then the mailbox is disabled, and it stays disabled.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn a_withdrawal_after_a_pending_change_of_the_same_mailbox_is_told_after_it_and_holds() {
    let (db, sealer, agents) = (database().await, sealer(), Agents::new());
    let own = organization(&db, "example.test").await;
    let engine = Arc::new(agents.engine().confined(&[&own.name]));
    engine.attach(&db);
    let hosting = Hosting::new(&db, Some(&*engine), &sealer);
    let (_, mailbox, _) = hosted(&hosting, &own, "olivia").await;
    let user = format!("olivia@{}", own.domain);
    tokio::spawn(EngineA::keeping(Arc::downgrade(&engine)));
    assert_eq!(hosting.mailbox_disable(&own.who, mailbox.0).await.map(|changed| changed.state), Ok(RevisionState::Active));
    until("every lease is renewed", Duration::from_secs(15), || renewed(&engine)).await;
    assert!(!agents.signs_in(&user));
    hosting.breaking(Some(Step::AfterIntent));
    assert!(hosting.mailbox_restore(&own.who, mailbox.0).await.is_err());
    hosting.breaking(None);
    assert_eq!(hosting.mailbox_disable(&own.who, mailbox.0).await.map(|changed| changed.state), Ok(RevisionState::Active));
    let operations: Vec<(String, String)> = sqlx::query_as("SELECT operation, state FROM hosting_intent WHERE organization=$1 ORDER BY revision DESC LIMIT 2").bind(&own.name).fetch_all(&db).await.unwrap();
    assert_eq!(operations, [("hosting.mailbox.disable".to_owned(), "acknowledged".to_owned()), ("hosting.mailbox.restore".to_owned(), "acknowledged".to_owned())]);
    assert_eq!(hosting.reconcile_of(&own.name).await.map(|reconciled| reconciled.remaining), Ok(0));
    until("every lease is renewed again", Duration::from_secs(15), || renewed(&engine) && engine.leases().withdrawals_owed == 0).await;
    assert!(hosting.mailboxes(&own.who).await.unwrap()[0].disabled && !agents.signs_in(&user), "the mailbox is not disabled after its restoration and its disabling");
    engine.release_engine();
}

/// "One-shot recovery of pending withdrawals can freeze all mail." A revocation is recorded while the store's agent is
/// not reached, and Mail stops before it is confirmed. Mail starts again, with every agent answering and nobody
/// asking for anything: what its tables hold as not confirmed is owed before anything is renewed, so the engine does
/// not run on with the member's session open. Then the store's agent is out of reach again and the recovery runs: it
/// asks again and again, with pauses, and when the agent is back the revocation is confirmed and the engine takes
/// work again, without a request of anybody.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn a_withdrawal_that_was_not_confirmed_is_owed_at_the_start_and_asked_again_until_the_engine_confirms_it() {
    let (db, sealer, agents) = (database().await, sealer(), Agents::new());
    let first = organization(&db, "example.test").await;
    let user = format!("olivia@{}", first.domain);
    let confirmed_in_mail = || async { sqlx::query_scalar::<_, bool>("SELECT confirmed_at IS NOT NULL FROM hosted_credential WHERE organization=$1").bind(&first.name).fetch_one(&db).await.unwrap() };
    let (mailbox, credential) = {
        let engine = Arc::new(agents.engine().confined(&[&first.name]));
        engine.attach(&db);
        let hosting = Hosting::new(&db, Some(&*engine), &sealer);
        let (_, mailbox, issued) = hosted(&hosting, &first, "olivia").await;
        tokio::spawn(EngineA::keeping(Arc::downgrade(&engine)));
        until("every lease is renewed", Duration::from_secs(10), || renewed(&engine)).await;
        agents.open(&user, 1);
        assert!(agents.signs_in(&user));
        agents.down(Program::Dovecot, true);
        assert_eq!(hosting.credential_revoke(&first.who, mailbox.0, issued.credential.0).await, Ok(Revoked { confirmed: false, revision: 5 }));
        // Mail stops here, and the agent is reached again.
        engine.release_engine();
        agents.down(Program::Dovecot, false);
        (mailbox, issued.credential)
    };
    assert!(!confirmed_in_mail().await);
    assert_eq!(agents.sessions(&user), 1, "the member's session is the one the store held when Mail stopped");

    // Mail starts again. Only the adapter's own keeper runs; the recovery has not begun.
    let started = Instant::now();
    let engine = Arc::new(agents.engine().confined(&[&first.name]));
    engine.attach(&db);
    tokio::spawn(EngineA::keeping(Arc::downgrade(&engine)));
    until("the withdrawal that Mail's tables hold is owed", Duration::from_secs(5), || engine.leases().withdrawals_owed == 1).await;
    tokio::time::sleep(Duration::from_millis(crate::engine::a::wire::LEASE_MS + 600)).await;
    assert_eq!((done_since(&agents, "renew", started), done_since(&agents, "switch", started)), (0, 0), "a program was let run on with a withdrawal that is not confirmed");
    assert_eq!((engine.leases().withdrawals_owed, engine.leases().revision), (1, None));
    assert!(!agents.signs_in(&user) && agents.sessions(&user) == 0, "the store still serves the member after the lease it had");

    // The store's agent is out of reach, and the recovery runs: it asks again by itself.
    agents.down(Program::Dovecot, true);
    let (passes, stop) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicBool::new(false)));
    let recovery = { let (db, engine, name, passes, stop) = (db.clone(), engine.clone(), first.name.clone(), passes.clone(), stop.clone()); tokio::spawn(async move {
        let sealer = super::sealer();
        let pauses = Pauses { first: Duration::from_millis(200), most: Duration::from_secs(1), idle: Duration::from_secs(1) };
        Hosting::new(&db, Some(&*engine), &sealer).recovering_for(&name, pauses, |_| { passes.fetch_add(1, Ordering::SeqCst); stop.load(Ordering::SeqCst) }).await
    }) };
    until("the recovery asked three times", Duration::from_secs(60), || passes.load(Ordering::SeqCst) >= 3).await;
    assert!(!confirmed_in_mail().await && engine.leases().withdrawals_owed == 1);
    assert_eq!(done_since(&agents, "renew", started), 0);

    // The agent is back. Nobody asks for anything.
    let back = Instant::now();
    agents.down(Program::Dovecot, false);
    loop {
        if confirmed_in_mail().await { break }
        assert!(back.elapsed() < Duration::from_secs(30), "the revocation was not confirmed after the agent came back");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    until("the engine takes work again", Duration::from_secs(15), || renewed(&engine) && engine.leases().withdrawals_owed == 0).await;
    assert!(!agents.signs_in(&user), "the store takes the revoked credential");
    let hosting = Hosting::new(&db, Some(&*engine), &sealer);
    assert_eq!(hosting.credentials(&first.who, mailbox.0).await.unwrap(), [HostedCredential { id: credential, revoked: Some(true) }]);
    assert_eq!(intents(&db, &first.name).await.iter().filter(|intent| intent.2 == "pending").count(), 0);
    stop.store(true, Ordering::SeqCst);
    RECOVER.notify_one();
    recovery.await.expect("the recovery ends when it is told to");
    engine.release_engine();
}

/// The review of pull request 56 at `0d11766`, point 2: between the commit of a withdrawal of access and the engine's
/// hold nothing may be able to end the request. A request is dropped right after its commit, or the answer to its
/// commit is lost, while another change has the turn at the engine: the withdrawal is owed at the engine at that
/// moment, no program's lease is renewed any more, and the recovery confirms it with nobody asking. A request that
/// is dropped before its commit, or whose commit was refused, leaves nothing owed once Mail has read that there is no
/// such withdrawal, and the member keeps the access.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn a_withdrawal_interrupted_at_its_commit_is_owed_until_mail_knows_what_became_of_it() {
    let alone = alone().await;
    for kind in ["a credential revoked", "a mailbox disabled", "a mailbox removed", "a domain disabled"] {
        for (step, committed) in [(Step::Committed, true), (Step::CommitLost, true), (Step::Committing, false)] {
            let case = format!("{kind}, {step:?}");
            let (db, sealer, agents) = (database().await, sealer(), Agents::new());
            let own = organization_alone(&db, "example.test", &alone).await;
            let engine = Arc::new(agents.engine().confined(&[&own.name]));
            engine.attach(&db);
            let hosting = Hosting::new(&db, Some(&*engine), &sealer);
            let (_, mailbox, issued) = hosted(&hosting, &own, "olivia").await;
            let user = format!("olivia@{}", own.domain);
            tokio::spawn(EngineA::keeping(Arc::downgrade(&engine)));
            until("every lease is renewed", Duration::from_secs(15), || renewed(&engine)).await;
            // A mailbox is removed only when its credential is revoked: the member's sign-in is gone before.
            let removal = kind == "a mailbox removed";
            if removal {
                assert_eq!(hosting.credential_revoke(&own.who, mailbox.0, issued.credential.0).await.map(|revoked| revoked.confirmed), Ok(true));
                until("every lease is renewed after the revocation", Duration::from_secs(15), || renewed(&engine)).await;
            }
            agents.open(&user, 1);

            // Another change has the turn at the engine, for as long as the test wants.
            let turn = SETTLING.lock().await;
            hosting.breaking(Some(step));
            let request = async { match kind {
                "a credential revoked" => hosting.credential_revoke(&own.who, mailbox.0, issued.credential.0).await.map(|_| ()),
                "a mailbox disabled" => hosting.mailbox_disable(&own.who, mailbox.0).await.map(|_| ()),
                "a mailbox removed" => hosting.mailbox_remove(&own.who, mailbox.0).await.map(|_| ()),
                _ => hosting.domain_disable(&own.who, &own.domain).await.map(|_| ()),
            } };
            // The client goes away: the request is dropped where it stands.
            let answered = tokio::time::timeout(Duration::from_secs(2), request).await;
            let interrupted = Instant::now();
            hosting.breaking(None);
            match step { Step::CommitLost => assert_eq!(answered, Ok(Err(because(Refusal::Unavailable))), "{case}"), _ => assert!(answered.is_err(), "{case}: the request was not dropped") }
            assert_eq!(engine.leases().withdrawals_owed, 1, "{case}: the withdrawal is not owed at the engine when its request ends");

            // The turn is still not free: nothing is renewed, so the programs stop at the end of their leases.
            tokio::time::sleep(Duration::from_millis(crate::engine::a::wire::LEASE_MS + 600)).await;
            assert_eq!(done_since(&agents, "renew", interrupted), 0, "{case}: a lease was renewed while what became of the withdrawal was not known");
            assert!(!agents.signs_in(&user) && agents.sessions(&user) == 0, "{case}: the store serves the member after its lease");
            drop(turn);

            // Nobody asks for anything: the recovery reads what became of it.
            let pauses = Pauses { first: Duration::from_millis(200), most: Duration::from_secs(1), idle: Duration::from_secs(1) };
            let began = Instant::now();
            tokio::time::timeout(Duration::from_secs(30), hosting.recovering_for(&own.name, pauses, |_| engine.leases().withdrawals_owed == 0)).await.unwrap_or_else(|_| panic!("{case}: still owed after {:?}", began.elapsed()));
            until("the engine takes work again", Duration::from_secs(15), || renewed(&engine)).await;
            assert_eq!(agents.signs_in(&user), !committed && !removal, "{case}: whether the member still signs in");
            assert_eq!(hosting.mailboxes(&own.who).await.unwrap().is_empty(), committed && removal, "{case}: whether the mailbox is there");
            assert!(intents(&db, &own.name).await.iter().all(|intent| intent.2 != "pending"), "{case}");
            engine.release_engine();
        }
    }
}

/// The review of pull request 84. A restored queue is released only as it was reviewed, and never without a record of
/// the installation's: also when no sender and no recipient is anybody Mail knows. An organization is recorded for its
/// mailboxes, a removed one included, and never for an address that the queue names without a mailbox.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn a_restored_queue_is_released_as_reviewed_and_recorded_for_the_installation() {
    use crate::engine::a::{restored::NotReleased, wire::Waiting};
    let (db, sealer, agents) = (database().await, sealer(), Agents::new());
    let (first, second) = (organization(&db, "example.test").await, organization(&db, "example.test").await);
    let engine = Arc::new(agents.engine().confined(&[&first.name, &second.name]));
    engine.attach(&db);
    let hosting = Hosting::new(&db, Some(&*engine), &sealer);
    let (_, removed, issued) = hosted(&hosting, &first, "olivia").await;
    let _ = hosted(&hosting, &second, "noah").await;
    assert_eq!(hosting.credential_revoke(&first.who, removed.0, issued.credential.0).await.map(|revoked| revoked.confirmed), Ok(true));
    hosting.mailbox_remove(&first.who, removed.0).await.expect("the mailbox is removed");
    tokio::spawn(EngineA::keeping(Arc::downgrade(&engine)));
    until("every lease is renewed", Duration::from_secs(15), || renewed(&engine)).await;

    let one = |message: &str, arrived: i64, sender: &str| Waiting { message: message.into(), arrived, sender: sender.into(), recipients: vec!["someone@peer.test".into()] };
    let installation = |review: String| { let db = db.clone(); async move {
        sqlx::query_as::<_, (Uuid, i64, String)>("SELECT operation, messages, outcome FROM hosting_operator_audit WHERE review=$1 ORDER BY id").bind(review).fetch_all(&db).await.expect("the installation's audit")
    } };
    let outcomes = |found: &[(Uuid, i64, String)]| found.iter().map(|(_, messages, outcome)| (*messages, outcome.clone())).collect::<Vec<_>>();
    let concerned = |name: String| { let db = db.clone(); async move {
        sqlx::query_as::<_, (Option<Uuid>, String)>("SELECT target, outcome FROM mail_audit WHERE organization=$1 AND action='hosting.queue.release' ORDER BY id").bind(name).fetch_all(&db).await.expect("the organization's audit")
    } };
    // Queue identifiers of this run only, so that no review is another run's.
    let tag = tag().to_uppercase();
    let nobodys = [one(&format!("A{tag}"), 1, ""), one(&format!("B{tag}"), 2, &format!("{}@sender.mailbox.invalid", Uuid::new_v4())), one(&format!("C{tag}"), 3, &format!("noah@{}", second.domain))];
    agents.hold(&nobodys);
    let listed = engine.restored().await.expect("the list");
    assert!(listed.held.iter().all(|held| held.sender.organization.is_none()), "{:?}", listed.held);

    // Something else is on hold than what was reviewed: seen by Mail, or only by the agent when it is asked.
    let more = [&nobodys[..], &[one(&format!("D{tag}"), 4, "")]].concat();
    agents.hold(&more);
    assert_eq!(engine.release_held(&listed.review).await.err(), Some(NotReleased::Changed));
    assert!(installation(listed.review.clone()).await.is_empty(), "a release that was never asked for is recorded as one");
    agents.hold(&nobodys);
    agents.hold_meanwhile(&more);
    assert_eq!(engine.release_held(&listed.review).await.err(), Some(NotReleased::Changed), "the queue changed between the list and the release");
    assert!(agents.released().is_empty(), "a message nobody reviewed was released: {:?}", agents.released());
    assert_eq!(outcomes(&installation(listed.review.clone()).await), [(3, "intent".to_owned()), (3, "refused".to_owned())]);

    // The agent did not begin the release: that is known, and recorded and reported as such.
    agents.hold(&nobodys);
    agents.busy_at_the_next_release();
    assert_eq!(engine.release_held(&listed.review).await.err(), Some(NotReleased::Busy));
    assert_eq!(outcomes(&installation(listed.review.clone()).await)[2..], [(3, "intent".to_owned()), (3, "refused".to_owned())]);
    assert!(agents.released().is_empty());

    // Two operators release the same list at once: one release.
    let (one_of, other) = tokio::join!(engine.release_held(&listed.review), engine.release_held(&listed.review));
    assert!(one_of.is_ok() != other.is_ok() && [one_of.err(), other.err()].contains(&Some(NotReleased::Changed)));
    assert_eq!(agents.released(), nobodys.iter().map(|held| held.message.clone()).collect::<Vec<_>>());
    let recorded = installation(listed.review.clone()).await;
    assert_eq!(recorded.iter().filter(|(_, _, outcome)| outcome == "success").count(), 1, "{recorded:?}");
    for organization in [&first, &second] { assert!(concerned(organization.name.clone()).await.is_empty(), "an address alone was taken for a mailbox of {}", organization.name) }

    // The removed mailbox's message is its organization's, and an answer that is lost is not a success.
    let own = [one(&format!("E{tag}"), 5, &format!("{}@sender.mailbox.invalid", removed.0))];
    agents.hold(&own);
    agents.lose_the_next_release();
    let listed = engine.restored().await.expect("the list");
    assert_eq!(engine.release_held(&listed.review).await.err(), Some(NotReleased::Unknown));
    let recorded = installation(listed.review.clone()).await;
    assert_eq!(outcomes(&recorded), [(1, "intent".to_owned()), (1, "unknown".to_owned())]);
    assert_eq!(concerned(first.name.clone()).await, [(Some(recorded[0].0), "intent".to_owned()), (Some(recorded[0].0), "unknown".to_owned())]);
    assert!(concerned(second.name.clone()).await.is_empty());

    // The record is append-only for the service.
    for change in ["UPDATE hosting_operator_audit SET outcome='success'", "DELETE FROM hosting_operator_audit", "TRUNCATE hosting_operator_audit"] { assert!(sqlx::query(change).execute(&db).await.is_err(), "{change}") }
    engine.release_engine();
}

/// A disabling that depends on an older change of the same mailbox or domain, while another change has the turn at the
/// engine: the request is answered within its bound as deferred, and it wrote nothing, asked the engine nothing and
/// left nothing owed. With the turn free the same request holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn a_disabling_ordered_behind_an_older_change_is_deferred_with_nothing_written_while_the_turn_is_held() {
    let alone = alone().await;
    for kind in ["a mailbox disabled", "a domain disabled"] {
        let (db, sealer, agents) = (database().await, sealer(), Agents::new());
        let own = organization_alone(&db, "example.test", &alone).await;
        let engine = Arc::new(agents.engine().confined(&[&own.name]));
        engine.attach(&db);
        let hosting = Hosting::new(&db, Some(&*engine), &sealer);
        let (_, mailbox, _) = hosted(&hosting, &own, "olivia").await;
        let user = format!("olivia@{}", own.domain);
        tokio::spawn(EngineA::keeping(Arc::downgrade(&engine)));
        until("every lease is renewed", Duration::from_secs(15), || renewed(&engine)).await;
        let disable = || async { if kind == "a mailbox disabled" { hosting.mailbox_disable(&own.who, mailbox.0).await } else { hosting.domain_disable(&own.who, &own.domain).await } };
        // The older change of the same mailbox (a restoration) or domain (its key), which Mail committed and did not tell.
        let older = if kind == "a mailbox disabled" {
            assert_eq!(disable().await.map(|changed| changed.state), Ok(RevisionState::Active), "{kind}");
            hosting.breaking(Some(Step::AfterIntent));
            hosting.mailbox_restore(&own.who, mailbox.0).await
        } else {
            hosting.breaking(Some(Step::AfterIntent));
            hosting.dkim_set(&own.who, &own.domain, None).await
        };
        assert_eq!(older, Err(because(Refusal::Unavailable)), "{kind}");
        hosting.breaking(None);

        let turn = SETTLING.lock().await;
        let before = (snapshot(&db, &own.name).await, engine.leases().revision);
        let began = Instant::now();
        assert_eq!(disable().await, Err(because(Refusal::Deferred)), "{kind}: the answer while another change has the turn");
        assert!(began.elapsed() >= ORDERED_WAIT && began.elapsed() < ORDERED_WAIT + Duration::from_secs(3), "{kind}: answered after {:?}", began.elapsed());
        assert_eq!((snapshot(&db, &own.name).await, engine.leases().revision), before, "{kind}: the deferred request wrote something or changed the engine");
        assert_eq!(engine.leases().withdrawals_owed, 0, "{kind}: the deferred request left a withdrawal owed");
        drop(turn);

        assert_eq!(disable().await.map(|changed| changed.state), Ok(RevisionState::Active), "{kind}: the same request with the turn free");
        assert!(!agents.signs_in(&user), "{kind}: the member still signs in");
        assert!(intents(&db, &own.name).await.iter().all(|intent| intent.2 != "pending"), "{kind}");
        engine.release_engine();
    }
}

/// The database itself refuses the commit of a withdrawal: the transaction is there in full and the last check of it
/// fails. The caller is told that it failed, nothing stays owed at the engine, every lease is renewed on, and the
/// member keeps the access. The same request holds once the database takes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn a_withdrawal_whose_commit_the_database_refuses_leaves_nothing_owed_and_the_member_signs_in() {
    let alone = alone().await;
    let owner = PgPoolOptions::new().max_connections(1).connect_with(migration_role()).await.expect("the Mail database as its owner");
    for kind in ["a credential revoked", "a mailbox disabled", "a domain disabled"] {
        let (db, sealer, agents) = (database().await, sealer(), Agents::new());
        let own = organization_alone(&db, "example.test", &alone).await;
        let engine = Arc::new(agents.engine().confined(&[&own.name]));
        engine.attach(&db);
        let hosting = Hosting::new(&db, Some(&*engine), &sealer);
        let (_, mailbox, issued) = hosted(&hosting, &own, "olivia").await;
        let user = format!("olivia@{}", own.domain);
        tokio::spawn(EngineA::keeping(Arc::downgrade(&engine)));
        until("every lease is renewed", Duration::from_secs(15), || renewed(&engine)).await;
        let withdraw = || async { match kind {
            "a credential revoked" => hosting.credential_revoke(&own.who, mailbox.0, issued.credential.0).await.map(|_| ()),
            "a mailbox disabled" => hosting.mailbox_disable(&own.who, mailbox.0).await.map(|_| ()),
            _ => hosting.domain_disable(&own.who, &own.domain).await.map(|_| ()),
        } };

        // A constraint that is judged at the commit, for this test's organization only.
        let refusing = format!("refuse_{}", Uuid::new_v4().simple());
        sqlx::raw_sql(&format!("CREATE FUNCTION {refusing}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'the test refuses this commit'; END $$;
            CREATE CONSTRAINT TRIGGER {refusing} AFTER INSERT ON hosting_intent DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.organization = '{}') EXECUTE FUNCTION {refusing}()", own.name)).execute(&owner).await.expect("the constraint");
        let refused = withdraw().await;
        let owed = engine.leases().withdrawals_owed;
        // Longer than a lease: a renewal that had stopped would have ended the member's access by now.
        tokio::time::sleep(Duration::from_millis(crate::engine::a::wire::LEASE_MS + 600)).await;
        let served = renewed(&engine) && agents.signs_in(&user);
        sqlx::raw_sql(&format!("DROP TRIGGER {refusing} ON hosting_intent; DROP FUNCTION {refusing}()")).execute(&owner).await.expect("the constraint is gone");
        assert!(refused.is_err(), "{kind}: the commit was not refused");
        assert_eq!(owed, 0, "{kind}: a withdrawal that is not in Mail's tables is owed at the engine");
        assert!(served, "{kind}: the member lost the access");

        assert_eq!(withdraw().await, Ok(()), "{kind}: the same request afterwards");
        assert!(!agents.signs_in(&user) && engine.leases().withdrawals_owed == 0, "{kind}: the member still signs in");
        engine.release_engine();
    }
}
