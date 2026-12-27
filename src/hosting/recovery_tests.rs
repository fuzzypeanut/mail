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

/// "Revocation does not preempt actual hosting calls." A settings update that the engine is slow to take (12 seconds
/// before it is staged) has the turn, asked through the hosting layer, and two more changes wait behind it. A
/// revocation is then asked through the hosting layer too, with two sessions of the member open and the credential
/// still taken by the store. It is owed at the engine at once, so nothing is renewed while it waits; the slow change
/// gives way; the revocation is asked before the changes that waited before it, and is confirmed by the engine inside
/// the 5 seconds of E-16.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn a_revocation_is_owed_at_the_engine_at_once_and_asked_before_the_changes_that_wait() {
    let (db, sealer, agents) = (database().await, sealer(), Agents::new());
    let (first, second, third, fourth) = (organization(&db, "example.test").await, organization(&db, "example.test").await, organization(&db, "example.test").await, organization(&db, "example.test").await);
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
    let owed = { let engine = engine.clone(); tokio::spawn(async move {
        while engine.leases().withdrawals_owed == 0 { assert!(asked.elapsed() < Duration::from_secs(60), "the withdrawal was never owed"); tokio::time::sleep(Duration::from_millis(2)).await; }
        Instant::now()
    }) };
    let revoked = hosting.credential_revoke(&first.who, mailbox.0, issued.credential.0).await.expect("the revocation is recorded");
    let confirmed = Instant::now();
    let owed = owed.await.expect("the withdrawal is owed");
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
    // The changes that waited before the revocation were asked after it: the engine took each (asked while the
    // withdrawal was owed it would have deferred them), and Mail settled each after it had the confirmation.
    let confirmed_at: chrono::DateTime<chrono::Utc> = sqlx::query_scalar("SELECT confirmed_at FROM hosted_credential WHERE id=$1").bind(issued.credential.0).fetch_one(&db).await.unwrap();
    for (task, organization) in waiting.into_iter().zip([&third, &fourth]) {
        assert_eq!(task.await.expect("a change that waited ends"), Ok(Changed { revision: 1, state: RevisionState::Active }));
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
