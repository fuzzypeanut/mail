//! Tests of the move of a domain between two installations (`hosting::moves`), against two installations that are
//! made here. They keep mail in memory, serve what Mail's tables tell them to, and are asked by a steady sender and
//! a member at every single call the move makes, so there is no moment of a move at which nobody writes. A process
//! that dies is a `Moves` that fails from one point on and is never used again: every point is tried.

use std::{collections::{BTreeMap, BTreeSet, HashMap}, sync::{Mutex, MutexGuard}};
use sha2::{Digest, Sha256};
use super::*;
use crate::hosting::moves::*;

const FROM: &str = "primary";
const TO: &str = "second";

#[derive(Clone, Default)]
struct Side {
    mail: BTreeMap<Uuid, Contents>,
    standing: Option<Standing>,
    queue: Vec<Waiting>,
    /// It answers nothing.
    down: bool,
    /// It says it did what it was asked, and goes on as before.
    stale: bool,
}
/// What the member and the sender know: mail the sender was told is accepted and the member did not expunge, by its
/// number; what has to be tried again; and every message a peer or a mailbox outside took, with its delivery ID.
#[derive(Default)]
struct Outside { next: u32, expected: BTreeMap<String, BTreeSet<String>>, expunged: BTreeSet<String>, folders: BTreeSet<String>, waiting: Vec<String>, taken: Vec<(String, Uuid)> }
#[derive(Default)]
struct World { sides: HashMap<&'static str, Side>, outside: Outside, mailbox: Option<Uuid>, quiet: bool, unfinished: u32,
    plant: Option<fn(&mut Contents)>, answer: Option<Carried>, asked: Vec<String> }
struct Two { db: PgPool, world: Mutex<World>, provider: Option<crate::net::Provider> }

fn message(text: &str) -> Message {
    Message { flags: BTreeSet::new(), keywords: BTreeSet::new(), received: 1_800_000_000, size: u64::try_from(text.len()).unwrap(), content: Sha256::digest(text.as_bytes()).into() }
}
fn append(contents: &mut Contents, folder: &str, text: &str) -> u32 {
    let status = contents.folders.entry(folder.to_owned()).or_insert_with(|| Folder { status: Some(FolderStatus { validity: 77, next: 1, count: 0 }), ..Folder::default() }).status.as_mut().expect("a folder");
    let uid = status.next;
    status.next += 1; status.count += 1;
    contents.messages.insert((folder.to_owned(), uid), message(text));
    uid
}
impl World {
    /// The sender offers one more message, tries again what waits, and the member changes something. Whatever is not
    /// open refuses. There are never two that accept.
    fn traffic(&mut self) {
        let open: Vec<&'static str> = self.sides.iter().filter(|(_, side)| side.standing.is_some_and(|standing| standing.open)).map(|(name, _)| *name).collect();
        assert!(open.len() <= 1, "two installations accept writes: {open:?}");
        if self.quiet { return }
        let Some(mailbox) = self.mailbox else { return };
        self.outside.next += 1;
        let number = self.outside.next;
        self.outside.waiting.push(format!("message {number}"));
        let Some(name) = open.first() else { return };
        let contents = self.sides.get_mut(name).unwrap().mail.entry(mailbox).or_default();
        for text in std::mem::take(&mut self.outside.waiting) {
            append(contents, "INBOX", &text);
            self.outside.expected.insert(text, BTreeSet::new());
        }
        let hash = |text: &String| -> [u8; 32] { Sha256::digest(text.as_bytes()).into() };
        match number % 4 {
            0 => { // The oldest message is expunged.
                if let Some((text, _)) = self.outside.expected.pop_first() {
                    contents.messages.retain(|_, one| one.content != hash(&text));
                    self.outside.expunged.insert(text);
                    let left = u32::try_from(contents.messages.keys().filter(|(folder, _)| folder == "INBOX").count()).unwrap();
                    contents.folders.get_mut("INBOX").unwrap().status.as_mut().unwrap().count = left;
                }
            }
            1 => { // A flag.
                let (text, flags) = self.outside.expected.last_entry().map(|entry| { let text = entry.key().clone(); (text, entry.into_mut()) }).expect("a message");
                flags.insert(r"\Flagged".into());
                contents.messages.values_mut().filter(|one| one.content == hash(&text)).for_each(|one| { one.flags.insert(r"\Flagged".into()); });
            }
            2 => { // A folder is made and subscribed.
                let folder = format!("Folder {number}");
                contents.folders.insert(folder.clone(), Folder { subscribed: true, special_use: BTreeSet::new(), status: Some(FolderStatus { validity: number, next: 1, count: 0 }) });
                self.outside.folders.insert(folder);
            }
            _ => {}
        }
    }
    /// The mailbox where the domain is served has what the member and the sender saw succeed: once each, and nothing
    /// that was expunged.
    fn verify(&self, installation: &str) {
        let contents = &self.sides[installation].mail[&self.mailbox.unwrap()];
        for (text, flags) in &self.outside.expected {
            let hash: [u8; 32] = Sha256::digest(text.as_bytes()).into();
            let found: Vec<&Message> = contents.messages.values().filter(|one| one.content == hash).collect();
            assert_eq!(found.len(), 1, "{text} is there {} times", found.len());
            assert_eq!(&found[0].flags, flags, "{text}");
        }
        for text in &self.outside.expunged {
            let hash: [u8; 32] = Sha256::digest(text.as_bytes()).into();
            assert!(contents.messages.values().all(|one| one.content != hash), "{text} returned");
        }
        assert!(self.outside.folders.iter().all(|folder| contents.folders.contains_key(folder)));
    }
}
impl Two {
    fn new(db: &PgPool) -> Two {
        let world = World { sides: HashMap::from([(FROM, Side { standing: Some(Standing { open: true, fence: 0 }), ..Side::default() }), (TO, Side::default())]), ..World::default() };
        Two { db: db.clone(), world: Mutex::new(world), provider: None }
    }
    fn world(&self) -> MutexGuard<'_, World> { self.world.lock().unwrap() }
    fn asked(&self, installation: &str, what: &str) -> Result<MutexGuard<'_, World>, Refusal> {
        let mut world = self.world();
        world.traffic();
        world.asked.push(format!("{what} {installation}"));
        if world.sides[installation].down { Err(Refusal::Unavailable) } else { Ok(world) }
    }
}
impl Installations for Two {
    fn knows(&self, installation: &str) -> bool { [FROM, TO].contains(&installation) }
    fn provider(&self, installation: &str) -> Option<crate::net::Provider> { self.provider.clone().filter(|_| installation == TO) }
    fn placed<'a>(&'a self, installation: &'a str, moving: &'a Moving) -> Answer<'a, Standing> {
        Box::pin(async move {
            let (open, fence): (bool, i64) = sqlx::query_as("SELECT open, fence FROM hosting_place WHERE organization=$1 AND domain_id=$2 AND installation=$3")
                .bind(&moving.organization).bind(moving.domain).bind(installation).fetch_one(&self.db).await.map_err(|_| Refusal::Unavailable)?;
            // What an installation is configured from says the same: it has the domain with its mailboxes, closed or
            // not, and an installation without a place has nothing of it.
            for (at, there) in [(installation, true), ("third", false)] {
                let held = held(&self.db, true, at).await.map_err(|_| Refusal::Unavailable)?;
                let own = held.organizations.iter().find(|own| own.organization == moving.organization);
                let domains: Vec<(&str, bool)> = own.into_iter().flat_map(|own| &own.domains).map(|domain| (domain.name.as_str(), domain.closed)).collect();
                assert_eq!(domains, if there { vec![(moving.name.as_str(), !open)] } else { Vec::new() }, "{at}");
                assert_eq!(own.is_some_and(|own| !own.mailboxes.is_empty()), there, "{at}");
                assert!(i64::try_from(held.fence).unwrap() >= fence, "the number a configuration carries is not older than the place's");
            }
            let mut world = self.asked(installation, if open { "open" } else { "close" })?;
            let side = world.sides.get_mut(installation).unwrap();
            let (was, told) = (side.standing.unwrap_or(Standing { open: false, fence: 0 }), Standing { open, fence: u64::try_from(fence).unwrap() });
            if side.stale { return Ok(was) }
            assert!(told.fence >= was.fence, "an older number was sent");
            side.standing = Some(told);
            world.traffic();
            Ok(told)
        })
    }
    fn copied<'a>(&'a self, from: &'a str, to: &'a str, _moving: &'a Moving, mailbox: Uuid, anew: bool) -> Answer<'a, bool> {
        Box::pin(async move {
            let mut world = self.asked(from, if anew { "copy anew" } else { "copy" })?;
            assert!(!world.sides[to].standing.is_some_and(|standing| standing.open) && world.sides[to].standing.is_some(), "copied to an installation that is not closed");
            let copy = world.sides[from].mail.get(&mailbox).cloned().unwrap_or_default();
            world.sides.get_mut(to).unwrap().mail.insert(mailbox, copy);
            if let Some(plant) = world.plant { plant(world.sides.get_mut(to).unwrap().mail.get_mut(&mailbox).unwrap()) }
            // Every third copy says that something changed under it.
            world.unfinished += 1;
            Ok(world.unfinished % 3 != 0)
        })
    }
    fn contents<'a>(&'a self, installation: &'a str, _moving: &'a Moving, mailbox: Uuid) -> Answer<'a, Contents> {
        Box::pin(async move { Ok(self.asked(installation, "read")?.sides[installation].mail.get(&mailbox).cloned().unwrap_or_default()) })
    }
    fn waiting<'a>(&'a self, installation: &'a str, _moving: &'a Moving) -> Answer<'a, Vec<Waiting>> {
        Box::pin(async move { Ok(self.asked(installation, "queue")?.sides[installation].queue.clone()) })
    }
    fn carried<'a>(&'a self, from: &'a str, to: &'a str, _moving: &'a Moving, waiting: &'a Waiting, delivery: Uuid) -> Answer<'a, Carried> {
        Box::pin(async move {
            let mut world = self.asked(to, "carry")?;
            assert!(world.sides[to].standing.is_some_and(|standing| standing.open) && !world.sides[from].standing.unwrap().open, "carried before the switch");
            assert!(world.sides[from].queue.contains(waiting));
            let answer = world.answer.unwrap_or(Carried::Accepted);
            if answer == Carried::Accepted { world.outside.taken.push((waiting.recipient.clone(), delivery)); }
            Ok(answer)
        })
    }
    fn cleared<'a>(&'a self, installation: &'a str, _moving: &'a Moving, settled: &'a crate::hosting::moves::Settled) -> Answer<'a, ()> {
        Box::pin(async move {
            let mut world = self.asked(installation, "clear")?;
            let queue = &mut world.sides.get_mut(installation).unwrap().queue;
            let of = |one: &Waiting| one.queue == settled.queue && one.arrived == settled.arrived;
            if queue.iter().filter(|one| of(one)).all(|one| settled.over.contains(&one.hash())) { queue.retain(|one| !of(one)); }
            Ok(())
        })
    }
}

fn waiting(queue: &str, recipient: &str, certain: bool) -> Waiting { Waiting { queue: queue.into(), arrived: 1_800_000_000, recipient: recipient.into(), certain } }
/// The writer and the open installation of the domain, by Mail's tables.
async fn placed(db: &PgPool, organization: &str) -> Vec<(String, bool, bool, i64)> {
    sqlx::query_as("SELECT installation, writer, open, fence FROM hosting_place WHERE organization=$1 ORDER BY installation").bind(organization).fetch_all(db).await.unwrap()
}
/// The step and the code of the organization's last move.
async fn step(db: &PgPool, organization: &str) -> (String, Option<String>) {
    sqlx::query_as("SELECT step, stopped FROM hosting_move WHERE organization=$1 ORDER BY started_at DESC LIMIT 1").bind(organization).fetch_one(db).await.unwrap()
}
/// The domains these tests moved are taken away again: the server's own values can not be changed while one is elsewhere.
async fn cleared(db: &PgPool) {
    sqlx::query("UPDATE hosted_domain SET removed_at=clock_timestamp() WHERE removed_at IS NULL AND id IN (SELECT domain_id FROM hosting_place)").execute(db).await.expect("the moved domains removed");
    sqlx::query("UPDATE hosting_move SET step='cancelled', ended_at=clock_timestamp(), switched_at=NULL WHERE ended_at IS NULL").execute(db).await.expect("the moves ended");
}

#[test]
fn every_item_of_the_comparison_is_seen_by_itself() {
    let mailbox = Uuid::new_v4();
    let mut source = Contents::default();
    for text in ["one", "twice", "twice"] { append(&mut source, "INBOX", text); }
    append(&mut source, "Archive.2026", "old");
    source.folders.insert("Archive".into(), Folder { subscribed: true, special_use: BTreeSet::new(), status: None });
    source.folders.get_mut("Archive.2026").unwrap().special_use.insert(r"\Archive".into());
    source.messages.get_mut(&("INBOX".to_owned(), 1)).unwrap().keywords.insert("$Forwarded".into());
    assert_eq!(compared(mailbox, &source, &source.clone()), []);

    let inbox = |uid: u32| ("INBOX".to_owned(), uid);
    type Plant = Box<dyn Fn(&mut Contents)>;
    let status = |change: fn(&mut FolderStatus)| -> Plant { Box::new(move |c| change(c.folders.get_mut("INBOX").unwrap().status.as_mut().unwrap())) };
    let mail = |change: fn(&mut Message)| -> Plant { Box::new(move |c| change(c.messages.get_mut(&("INBOX".to_owned(), 2)).unwrap())) };
    let cases: Vec<(Item, Plant)> = vec![
        (Item::FolderMissing, Box::new(|c| { c.folders.remove("Archive"); })),
        (Item::FolderExtra, Box::new(|c| { c.folders.insert("New".into(), Folder::default()); })),
        (Item::Subscription, Box::new(|c| { c.folders.get_mut("Archive").unwrap().subscribed = false; })),
        (Item::SpecialUse, Box::new(|c| { c.folders.get_mut("Archive.2026").unwrap().special_use.clear(); })),
        (Item::Validity, status(|s| s.validity += 1)), (Item::NextUid, status(|s| s.next += 1)), (Item::Count, status(|s| s.count += 1)),
        (Item::Flags, mail(|m| { m.flags.insert(r"\Seen".into()); })), (Item::Keywords, mail(|m| { m.keywords.insert("work".into()); })),
        (Item::Received, mail(|m| m.received += 1)), (Item::Size, mail(|m| m.size += 1)), (Item::Content, mail(|m| m.content[0] ^= 1)),
    ];
    for (item, plant) in cases {
        let mut target = source.clone();
        plant(&mut target);
        for (a, b) in [(&source, &target), (&target, &source)] {
            let found = compared(mailbox, a, b);
            let expected = match (item, std::ptr::eq(a, &source)) { (Item::FolderMissing, false) => Item::FolderExtra, (Item::FolderExtra, false) => Item::FolderMissing, _ => item };
            assert_eq!(found.iter().map(|one| one.item).collect::<Vec<_>>(), [expected], "{item:?}: {found:?}");
        }
    }
    // One of two identical messages is missing, with counts that agree: the UID says it, and no hash hides it.
    let mut target = source.clone();
    let moved = target.messages.remove(&inbox(3)).unwrap();
    assert!(compared(mailbox, &source, &target).iter().any(|one| one.item == Item::MessageMissing && one.uid == Some(3)));
    // The same message under another UID, and a message that the source expunged.
    target.messages.insert(inbox(9), moved);
    let found: Vec<_> = compared(mailbox, &source, &target).into_iter().map(|one| (one.item, one.uid)).collect();
    assert_eq!(found, [(Item::MessageMissing, Some(3)), (Item::MessageExtra, Some(9))]);
    // A count that both sides state and neither has.
    let mut wrong = source.clone();
    wrong.folders.get_mut("INBOX").unwrap().status.as_mut().unwrap().count = 7;
    assert_eq!(compared(mailbox, &wrong, &wrong.clone()).iter().map(|one| one.item).collect::<Vec<_>>(), [Item::Count]);
}

#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn a_move_that_is_killed_at_any_point_ends_as_one_that_is_not() {
    let (db, sealer, engine) = (database().await, sealer(), Double::new());
    let _turn = server_turn(&db).await;
    let mut point = 1;
    loop {
        let organization = organization(&db, "test").await;
        let hosting = Hosting::new(&db, Some(&engine), &sealer);
        let (domain, mailbox, _) = hosted(&hosting, &organization, "olivia").await;
        let two = Two::new(&db);
        {
            let mut world = two.world();
            world.mailbox = Some(mailbox.0);
            // Two messages to several recipients: some may have been delivered, and one queue identifier is used twice.
            world.sides.get_mut(FROM).unwrap().queue = vec![waiting("4bXq", "peer-1@peer.test", true), waiting("4bXq", "peer-2@peer.test", true), waiting("4bXr", "peer-3@peer.test", false)];
            for _ in 0..5 { world.traffic(); }
        }
        let first = Moves::new(&db, &two);
        first.kill.store(point, Ordering::SeqCst);
        let begun = first.begin(&organization.name, &organization.domain, FROM, TO).await;
        let killed = match &begun { Ok(id) => first.advance(&organization.name, *id).await.is_err(), Err(_) => true };
        // At the moment of death there is one writer or, before the move is recorded, no record at all.
        let places = placed(&db, &organization.name).await;
        assert!(places.is_empty() || places.iter().filter(|place| place.1).count() == 1, "point {point}: {places:?}");
        assert!(places.iter().filter(|place| place.2).count() <= 1);
        // Another process goes on, from the record alone.
        let next = Moves::new(&db, &two);
        let id = match begun { Ok(id) => id, Err(_) => next.begin(&organization.name, &organization.domain, FROM, TO).await.expect("the move begins") };
        let outcome = next.advance(&organization.name, id).await.unwrap_or_else(|stopped| panic!("point {point}: {stopped:?}"));
        assert_eq!(outcome.step, crate::hosting::moves::Step::Done, "point {point}");
        assert!(outcome.held.is_some_and(|held| held >= 0));
        // Going on with a move that has ended does nothing.
        assert_eq!(next.advance(&organization.name, id).await.unwrap(), outcome);
        let places = placed(&db, &organization.name).await;
        assert_eq!(places.iter().map(|place| (place.0.as_str(), place.1, place.2)).collect::<Vec<_>>(), [(FROM, false, false), (TO, true, true)], "point {point}");
        let mut world = two.world();
        for _ in 0..3 { world.traffic(); }
        world.verify(TO);
        // Each recipient was handed over at most once. One that was not is in the report, and still in the queue.
        let taken: Vec<&str> = world.outside.taken.iter().map(|(recipient, _)| recipient.as_str()).collect();
        assert!(taken.iter().all(|one| taken.iter().filter(|other| other == &one).count() == 1) && !taken.contains(&"peer-3@peer.test"), "point {point}: {taken:?}");
        let ids: BTreeSet<Uuid> = world.outside.taken.iter().map(|(_, id)| *id).collect();
        assert_eq!(ids.len(), taken.len());
        assert_eq!(outcome.carried + outcome.unknown.len(), 3, "point {point}");
        // What is unknown stays at the source in its message, and no message stays without one.
        let unknown: BTreeSet<Vec<u8>> = sqlx::query_scalar("SELECT recipient_hash FROM hosting_move_recipient WHERE organization=$1 AND state='unknown'").bind(&organization.name).fetch_all(&db).await.unwrap().into_iter().collect();
        for one in &world.sides[FROM].queue { assert!(world.sides[FROM].queue.iter().any(|other| other.queue == one.queue && unknown.contains(&other.hash())), "point {point}: {one:?} stays for nothing"); }
        assert_eq!(world.sides[FROM].queue.iter().filter(|one| unknown.contains(&one.hash())).count(), outcome.unknown.len(), "point {point}");
        assert!(outcome.unknown.len() <= 2, "point {point}");
        if !killed {
            assert_eq!((outcome.carried, outcome.unknown.len()), (2, 1));
            assert!(point > 25, "only {point} points were tried");
            let records = audits(&db, &organization.name).await;
            let moved: Vec<_> = records.iter().filter(|record| record.1.starts_with("hosting.move.")).map(|record| (record.0, record.1.as_str(), record.2, record.3.as_str())).collect();
            assert_eq!(moved, ["hosting.move.begin", "hosting.move.hold", "hosting.move.switch", "hosting.move.done"].map(|action| (Uuid::nil(), action, Some(domain), "success")));
            break;
        }
        drop(world);
        point += 1;
    }
    cleared(&db).await;
}

#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn a_move_back_carries_what_changed_since_and_brings_nothing_back() {
    let (db, sealer, engine) = (database().await, sealer(), Double::new());
    let _turn = server_turn(&db).await;
    let organization = organization(&db, "test").await;
    let (_, mailbox, _) = hosted(&Hosting::new(&db, Some(&engine), &sealer), &organization, "olivia").await;
    let two = Two::new(&db);
    two.world().mailbox = Some(mailbox.0);
    for _ in 0..9 { two.world().traffic(); }
    let moves = Moves::new(&db, &two);
    let report = moves.report(&organization.name, &organization.domain, FROM, TO).await.unwrap();
    assert!(report.refused.is_empty() && !report.replaces && report.mailboxes.len() == 1 && report.mailboxes[0].2 > 0, "{report:?}");
    assert!(placed(&db, &organization.name).await.is_empty(), "the report wrote something");
    let mut fence = 0;
    for (from, to) in [(FROM, TO), (TO, FROM), (FROM, TO)] {
        // Only the writer can be moved from.
        assert_eq!(moves.begin(&organization.name, &organization.domain, to, from).await, Err(Stopped::Refused(because(Refusal::Conflict))));
        let id = moves.begin(&organization.name, &organization.domain, from, to).await.unwrap();
        assert_eq!(moves.advance(&organization.name, id).await.unwrap().step, crate::hosting::moves::Step::Done);
        for _ in 0..9 { two.world().traffic(); }
        two.world().verify(to);
        let places = placed(&db, &organization.name).await;
        let highest = places.iter().map(|place| place.3).max().unwrap();
        assert!(highest >= fence + 3, "the number rises at the beginning, the hold and the switch");
        fence = highest;
        let kept: Vec<String> = sqlx::query_scalar("SELECT installation FROM hosting_place WHERE organization=$1 AND kept_until > clock_timestamp()+interval '29 days'").bind(&organization.name).fetch_all(&db).await.unwrap();
        assert_eq!(kept, [from]);
        assert!(moves.report(&organization.name, &organization.domain, to, from).await.unwrap().replaces);
    }
    assert!(!two.world().outside.expunged.is_empty());
    cleared(&db).await;
}

#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn a_difference_or_an_open_writer_stops_a_move_before_its_switch_and_it_can_be_cancelled() {
    use crate::hosting::moves::Step;
    let (db, sealer, engine) = (database().await, sealer(), Double::new());
    let _turn = server_turn(&db).await;
    let hosting = Hosting::new(&db, Some(&engine), &sealer);
    let before_the_switch = |places: Vec<(String, bool, bool, i64)>| assert_eq!(places.iter().map(|place| (place.0.as_str(), place.1, place.2)).collect::<Vec<_>>(), [(FROM, true, false), (TO, false, false)]);

    // A message on the target that the source does not have.
    let first = organization(&db, "test").await;
    let (_, mailbox, _) = hosted(&hosting, &first, "olivia").await;
    let two = Two::new(&db);
    { let mut world = two.world(); world.mailbox = Some(mailbox.0); for _ in 0..6 { world.traffic(); } world.plant = Some(|contents| { append(contents, "INBOX", "expunged long ago"); }); }
    let moves = Moves::new(&db, &two);
    let id = moves.begin(&first.name, &first.domain, FROM, TO).await.unwrap();
    let Err(Stopped::Different(found)) = moves.advance(&first.name, id).await else { panic!("the move did not see the difference") };
    assert_eq!(found.iter().map(|one| one.item).collect::<BTreeSet<_>>(), BTreeSet::from([Item::Count, Item::NextUid, Item::MessageExtra]));
    before_the_switch(placed(&db, &first.name).await);
    assert_eq!(step(&db, &first.name).await, ("reconciling".to_owned(), Some("different".to_owned())));
    // It stays closed while the difference does, and nothing in the record names a folder or a message. The next copy
    // is not built on the one that was found different.
    let anew = |world: &World| world.asked.iter().filter(|asked| asked.starts_with("copy anew")).count();
    assert_eq!(anew(&two.world()), 0);
    assert!(matches!(moves.advance(&first.name, id).await, Err(Stopped::Different(_))));
    assert_eq!(anew(&two.world()), 1);
    before_the_switch(placed(&db, &first.name).await);
    // Cancelling needs the target's word that it is closed; then the source goes on with everything that waited.
    two.world().sides.get_mut(TO).unwrap().down = true;
    assert_eq!(moves.cancel(&first.name, id).await, Err(Stopped::NotConfirmed));
    before_the_switch(placed(&db, &first.name).await);
    two.world().sides.get_mut(TO).unwrap().down = false;
    // A process that dies while it cancels leaves the domain closed, and the next one opens the source.
    for point in 1..=2 {
        let dying = Moves::new(&db, &two);
        dying.kill.store(point, Ordering::SeqCst);
        assert!(dying.cancel(&first.name, id).await.is_err());
        before_the_switch(placed(&db, &first.name).await);
    }
    assert_eq!(moves.cancel(&first.name, id).await.unwrap().step, Step::Cancelled);
    assert_eq!(placed(&db, &first.name).await.iter().map(|place| (place.0.as_str(), place.1, place.2)).collect::<Vec<_>>(), [(FROM, true, true), (TO, false, false)]);
    for _ in 0..3 { two.world().traffic(); }
    two.world().verify(FROM);
    // The same domain moves afterwards, when nothing differs.
    two.world().plant = None;
    let id = moves.begin(&first.name, &first.domain, FROM, TO).await.unwrap();
    assert_eq!(moves.advance(&first.name, id).await.unwrap().step, Step::Done);
    two.world().verify(TO);
    assert_eq!(moves.cancel(&first.name, id).await, Err(Stopped::Switched));

    // A writer that can not be confirmed closed: the source is not reached, or says it is still open.
    for stale in [false, true] {
        let organization = organization(&db, "test").await;
        let (_, mailbox, _) = hosted(&hosting, &organization, "olivia").await;
        let two = Two::new(&db);
        two.world().mailbox = Some(mailbox.0);
        let moves = Moves::new(&db, &two);
        let id = moves.begin(&organization.name, &organization.domain, FROM, TO).await.unwrap();
        { let mut world = two.world(); let side = world.sides.get_mut(FROM).unwrap(); side.stale = stale; }
        if !stale {
            // It goes away between the copy and the hold.
            let dying = Moves::new(&db, &two);
            dying.kill.store(5, Ordering::SeqCst);
            assert!(dying.advance(&organization.name, id).await.is_err());
            assert_eq!(step(&db, &organization.name).await.0, "holding");
            two.world().sides.get_mut(FROM).unwrap().down = true;
        }
        assert_eq!(moves.advance(&organization.name, id).await, Err(Stopped::NotConfirmed));
        assert_eq!(step(&db, &organization.name).await, ("holding".to_owned(), Some("not-confirmed".to_owned())));
        before_the_switch(placed(&db, &organization.name).await);
        { let mut world = two.world(); let side = world.sides.get_mut(FROM).unwrap(); side.stale = false; side.down = false; }
        assert_eq!(moves.advance(&organization.name, id).await.unwrap().step, Step::Done);
        two.world().verify(TO);
    }

    // The queue of the target has a recipient of the domain already.
    let organization = organization(&db, "test").await;
    let (_, mailbox, _) = hosted(&hosting, &organization, "olivia").await;
    let two = Two::new(&db);
    { let mut world = two.world(); world.mailbox = Some(mailbox.0); world.sides.get_mut(TO).unwrap().queue.push(waiting("4bXq", "peer@peer.test", true)); }
    let moves = Moves::new(&db, &two);
    let id = moves.begin(&organization.name, &organization.domain, FROM, TO).await.unwrap();
    let Err(Stopped::Different(found)) = moves.advance(&organization.name, id).await else { panic!("the recipient on the target was not seen") };
    assert_eq!(found.iter().map(|one| (one.mailbox, one.item)).collect::<Vec<_>>(), [(None, Item::QueueExtra)]);
    before_the_switch(placed(&db, &organization.name).await);
    cleared(&db).await;
}

#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn while_a_domain_moves_only_access_is_taken_away_and_only_its_writer_is_told() {
    use crate::hosting::moves::Step;
    let (db, sealer, engine, other) = (database().await, sealer(), Double::new(), Double::at(TO));
    let _turn = server_turn(&db).await;
    let organization = organization(&db, "test").await;
    let (hosting, elsewhere) = (Hosting::new(&db, Some(&engine), &sealer), Hosting::new(&db, Some(&other), &sealer));
    let (_, mailbox, issued) = hosted(&hosting, &organization, "olivia").await;
    let second = member(&db, &organization.name).await;
    let (noah, _) = hosting.mailbox_create(&organization.who, &format!("noah@{}", organization.domain), second).await.unwrap();
    let administrator = AdmittedServer::synthetic(&organization.name, organization.who.actor());
    // Before a move the primary installation has every domain.
    assert_eq!(elsewhere.mailbox_disable(&organization.who, noah.0).await, Err(because(Refusal::Unavailable)));
    assert_eq!(elsewhere.credential_revoke(&organization.who, mailbox.0, issued.credential.0).await.err(), Some(because(Refusal::Unavailable)));

    let two = Two::new(&db);
    { let mut world = two.world(); world.mailbox = Some(mailbox.0); world.sides.get_mut(TO).unwrap().down = true; }
    let moves = Moves::new(&db, &two);
    let id = moves.begin(&organization.name, &organization.domain, FROM, TO).await.unwrap();
    assert_eq!(moves.begin(&organization.name, &organization.domain, FROM, TO).await, Err(Stopped::Refused(because(Refusal::Conflict))));
    assert_eq!(moves.report(&organization.name, &organization.domain, FROM, TO).await.unwrap().refused, [Reason::AlreadyMoving]);
    let deferred = Err(because(Refusal::Deferred));
    let third = member(&db, &organization.name).await;
    let before = snapshot(&db, &organization.name).await;
    assert_eq!(hosting.mailbox_create(&organization.who, &format!("mia@{}", organization.domain), third).await.err(), Some(because(Refusal::Deferred)));
    assert_eq!(hosting.mailbox_remove(&organization.who, noah.0).await, deferred);
    assert_eq!(hosting.blocked_organization_set(&organization.who, &["pest@peer.test".to_owned()]).await, deferred);
    assert_eq!(hosting.domain_add(&organization.who, &format!("more.{}", organization.domain)).await.err(), Some(because(Refusal::Deferred)));
    assert_eq!(hosting.sensitivity_set(&administrator, Sensitivity::High).await, deferred);
    assert_eq!(snapshot(&db, &organization.name).await, before);
    // Taking access away does not wait for a move.
    hosting.mailbox_disable(&organization.who, noah.0).await.expect("disabled during a move");
    two.world().sides.get_mut(TO).unwrap().down = false;
    assert_eq!(moves.advance(&organization.name, id).await.unwrap().step, Step::Done);

    // From the switch on the other installation is the one that is told, and the first one's word counts for nothing.
    let before = snapshot(&db, &organization.name).await;
    assert_eq!(hosting.credential_revoke(&organization.who, mailbox.0, issued.credential.0).await.err(), Some(because(Refusal::Unavailable)));
    assert_eq!(hosting.mailbox_restore(&organization.who, noah.0).await, Err(because(Refusal::Unavailable)));
    assert_eq!(snapshot(&db, &organization.name).await, before);
    assert_eq!(hosting.sensitivity_set(&administrator, Sensitivity::High).await, deferred);
    cleared(&db).await;
}

/// Review of pull request 86. The target does not take two recipients, however often it is asked. Everything the operator
/// does about them comes from what the moves answer: nothing is read from the database.
#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn the_operator_is_told_which_recipients_the_target_does_not_take_and_decides_about_each() {
    use crate::hosting::moves::Step;
    let (db, sealer, engine) = (database().await, sealer(), Double::new());
    let _turn = server_turn(&db).await;
    let organization = organization(&db, "test").await;
    let (_, mailbox, _) = hosted(&Hosting::new(&db, Some(&engine), &sealer), &organization, "olivia").await;
    let two = Two::new(&db);
    { let mut world = two.world(); world.mailbox = Some(mailbox.0); world.sides.get_mut(FROM).unwrap().queue = vec![waiting("4bXq", "peer-1@peer.test", true), waiting("4bXr", "peer-2@peer.test", true)]; }
    let moves = Moves::new(&db, &two);
    let id = moves.begin(&organization.name, &organization.domain, FROM, TO).await.unwrap();
    two.world().answer = Some(Carried::No);
    let Err(Stopped::NotCarried(refused)) = moves.advance(&organization.name, id).await else { panic!("the target took them") };
    assert_eq!(refused.len(), 2);
    assert_eq!(moves.advance(&organization.name, id).await, Err(Stopped::NotCarried(refused.clone())), "other delivery IDs the second time");
    // An operator who comes later asks where the move is.
    let outcome = moves.outcome(&organization.name, id).await.unwrap();
    assert_eq!((outcome.step, outcome.carried, outcome.unknown, outcome.pending), (Step::Carrying, 0, Vec::new(), refused.clone()));
    // One is given up. The other is still not taken, and the answer says which it is.
    assert_eq!(moves.resolve("org-hosting-nobody", refused[0], Decision::Drop).await, Err(Stopped::Refused(because(Refusal::NotFound))));
    assert_eq!(moves.resolve(&organization.name, refused[0], Decision::Drop).await, Err(Stopped::NotCarried(vec![refused[1]])));
    assert_eq!(moves.outcome(&organization.name, id).await.unwrap().pending, [refused[1]]);
    // The operator repaired the target, and the other is sent, with its delivery ID.
    two.world().answer = None;
    let after = moves.resolve(&organization.name, refused[1], Decision::Send).await.unwrap();
    assert_eq!((after.step, after.carried, after.unknown.len(), after.pending.len()), (Step::Carrying, 1, 0, 0));
    { let world = two.world(); assert_eq!((world.outside.taken.clone(), world.sides[FROM].queue.len()), (vec![("peer-2@peer.test".to_owned(), refused[1])], 0)); }
    assert_eq!(moves.advance(&organization.name, id).await.unwrap().step, Step::Done);
    cleared(&db).await;
}

#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn a_recipient_whose_state_is_unknown_is_sent_again_only_by_the_operator() {
    use crate::hosting::moves::Step;
    let (db, sealer, engine) = (database().await, sealer(), Double::new());
    let _turn = server_turn(&db).await;
    let organization = organization(&db, "test").await;
    let (_, mailbox, _) = hosted(&Hosting::new(&db, Some(&engine), &sealer), &organization, "olivia").await;
    let two = Two::new(&db);
    { let mut world = two.world(); world.mailbox = Some(mailbox.0); world.sides.get_mut(FROM).unwrap().queue = vec![waiting("4bXq", "peer-1@peer.test", true), waiting("4bXq", "peer-2@peer.test", false)]; }
    let moves = Moves::new(&db, &two);
    let id = moves.begin(&organization.name, &organization.domain, FROM, TO).await.unwrap();
    // The target answers that it did not take it: nothing was delivered, and it is tried when the move goes on.
    two.world().answer = Some(Carried::No);
    assert!(matches!(moves.advance(&organization.name, id).await, Err(Stopped::NotCarried(refused)) if refused.len() == 1));
    assert_eq!(step(&db, &organization.name).await, ("carrying".to_owned(), Some("not-carried".to_owned())));
    // Then its answer is lost.
    two.world().answer = Some(Carried::Unknown);
    let outcome = moves.advance(&organization.name, id).await.unwrap();
    assert_eq!((outcome.step, outcome.carried, outcome.unknown.len()), (Step::Done, 0, 2));
    two.world().answer = None;
    assert_eq!(moves.advance(&organization.name, id).await.unwrap(), outcome);
    assert!(two.world().outside.taken.is_empty(), "an unknown recipient was sent again");
    assert_eq!(moves.report(&organization.name, &organization.domain, TO, FROM).await.unwrap().refused, [Reason::UnresolvedRecipients]);

    // The operator decides about each, and another organization's operator about none of them.
    assert_eq!(moves.resolve("org-hosting-nobody", outcome.unknown[0], Decision::Send).await, Err(Stopped::Refused(because(Refusal::NotFound))));
    let after = moves.resolve(&organization.name, outcome.unknown[0], Decision::Send).await.unwrap();
    assert_eq!((after.carried, after.unknown.clone()), (1, vec![outcome.unknown[1]]));
    assert_eq!(two.world().outside.taken.iter().map(|(_, id)| *id).collect::<Vec<_>>(), [outcome.unknown[0]], "it kept its delivery ID");
    let after = moves.resolve(&organization.name, outcome.unknown[1], Decision::Drop).await.unwrap();
    assert_eq!((after.carried, after.unknown.len()), (1, 0));
    { let world = two.world(); assert_eq!((world.outside.taken.len(), world.sides[FROM].queue.len()), (1, 0)); }
    assert_eq!(moves.resolve(&organization.name, outcome.unknown[1], Decision::Send).await, Err(Stopped::Refused(because(Refusal::NotFound))));
    let records: Vec<(String, Option<Uuid>)> = audits(&db, &organization.name).await.into_iter().filter(|record| record.1.starts_with("hosting.move.recipient.")).map(|record| (record.1, record.2)).collect();
    assert_eq!(records, [("hosting.move.recipient.send".to_owned(), Some(outcome.unknown[0])), ("hosting.move.recipient.drop".to_owned(), Some(outcome.unknown[1]))]);
    // No address of a recipient is in Mail's tables.
    let kept: Vec<String> = sqlx::query_scalar("SELECT to_jsonb(r)::text FROM hosting_move_recipient r WHERE organization=$1").bind(&organization.name).fetch_all(&db).await.unwrap();
    assert!(kept.len() == 2 && kept.iter().all(|row| !row.contains("peer")), "{kept:?}");
    assert!(moves.report(&organization.name, &organization.domain, TO, FROM).await.unwrap().refused.is_empty());
    cleared(&db).await;
}

/// E-33. Mail dies while it hands over one recipient, at the two moments that nobody can tell apart afterwards: the
/// target was not asked yet, and the target took it and the record does not say so. The recipient is unknown then, and
/// that one alone; nothing is sent by itself; and the operator's word is carried out, whichever it is.
#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn a_recipient_under_way_when_mail_dies_is_unknown_and_the_operator_sends_it_again_or_gives_it_up() {
    use crate::hosting::moves::Step;
    let (db, sealer, engine) = (database().await, sealer(), Double::new());
    let _turn = server_turn(&db).await;
    for (taken_before, decision) in [(false, Decision::Send), (false, Decision::Drop), (true, Decision::Send), (true, Decision::Drop)] {
        let case = format!("taken before Mail died: {taken_before}, the operator says {decision:?}");
        let organization = organization(&db, "test").await;
        let (_, mailbox, _) = hosted(&Hosting::new(&db, Some(&engine), &sealer), &organization, "olivia").await;
        let two = Two::new(&db);
        { let mut world = two.world(); world.mailbox = Some(mailbox.0); world.sides.get_mut(FROM).unwrap().queue = vec![waiting("4bXq", "peer-1@peer.test", true), waiting("4bXr", "peer-2@peer.test", true)]; }
        let states = || sqlx::query_scalar::<_, String>("SELECT state FROM hosting_move_recipient WHERE organization=$1 ORDER BY queue_id").bind(&organization.name).fetch_all(&db);
        let next = Moves::new(&db, &two);
        let id = next.begin(&organization.name, &organization.domain, FROM, TO).await.unwrap();
        // The switch is done and both recipients wait: from here on the points are counted.
        two.world().answer = Some(Carried::No);
        let Err(Stopped::NotCarried(ids)) = next.advance(&organization.name, id).await else { panic!("{case}: the target took them") };
        two.world().answer = None;
        assert_eq!(states().await.unwrap(), ["pending", "pending"], "{case}");
        // The first point is the start of the step, the second is before the target is asked, the third after its answer.
        let dying = Moves::new(&db, &two);
        dying.kill.store(if taken_before { 3 } else { 2 }, Ordering::SeqCst);
        assert!(dying.advance(&organization.name, id).await.is_err(), "{case}");
        let first = ("peer-1@peer.test".to_owned(), ids[0]);
        let second = ("peer-2@peer.test".to_owned(), ids[1]);
        let mut taken = if taken_before { vec![first.clone()] } else { Vec::new() };
        assert_eq!((states().await.unwrap(), two.world().outside.taken.clone()), (vec!["sending".to_owned(), "pending".to_owned()], taken.clone()), "{case}: Mail did not die where it should");

        // Another process goes on. It hands over the second and says that the first is unknown, however often it is asked.
        let outcome = next.advance(&organization.name, id).await.unwrap();
        taken.push(second);
        assert_eq!((outcome.step, outcome.carried, outcome.unknown.clone(), outcome.pending.len()), (Step::Done, 1, vec![ids[0]], 0), "{case}");
        assert_eq!(next.advance(&organization.name, id).await.unwrap(), outcome, "{case}");
        { let world = two.world(); assert_eq!(world.outside.taken, taken, "{case}: sent without the operator's word"); assert_eq!(world.sides[FROM].queue, [waiting("4bXq", "peer-1@peer.test", true)], "{case}"); }
        assert_eq!(next.report(&organization.name, &organization.domain, TO, FROM).await.unwrap().refused, [Reason::UnresolvedRecipients], "{case}");

        let mut said = vec![decision];
        if decision == Decision::Send {
            // Mail dies on the operator's word as well: that is not a reason to send it by itself either.
            let dying = Moves::new(&db, &two);
            dying.kill.store(1, Ordering::SeqCst);
            assert!(dying.resolve(&organization.name, ids[0], Decision::Send).await.is_err(), "{case}");
            assert_eq!(states().await.unwrap(), ["sending", "carried"], "{case}");
            assert_eq!(next.advance(&organization.name, id).await.unwrap(), outcome, "{case}");
            assert_eq!(two.world().outside.taken, taken, "{case}: sent without the operator's word");
            said.push(Decision::Send);
        }
        let after = next.resolve(&organization.name, ids[0], decision).await.unwrap();
        // Sent again, it keeps its delivery ID, by which the message that arrived twice is known. Given up, nothing is sent.
        if decision == Decision::Send { taken.push(first); }
        assert_eq!((after.step, after.carried, after.unknown.len(), after.pending.len()), (Step::Done, if decision == Decision::Send { 2 } else { 1 }, 0, 0), "{case}");
        assert_eq!(next.advance(&organization.name, id).await.unwrap(), after, "{case}");
        { let world = two.world(); assert_eq!((world.outside.taken.clone(), world.sides[FROM].queue.len()), (taken, 0), "{case}"); }
        // A turn that has ended holds nothing: the next call, however soon, is not told that the move is busy.
        for _ in 0..50 { assert_eq!(next.advance(&organization.name, id).await.as_ref(), Ok(&after), "{case}"); }
        // The word was the last one, and each is on record.
        for again in [Decision::Send, Decision::Drop] { assert_eq!(next.resolve(&organization.name, ids[0], again).await, Err(Stopped::Refused(because(Refusal::NotFound))), "{case}"); }
        let records: Vec<(String, Option<Uuid>)> = audits(&db, &organization.name).await.into_iter().filter(|record| record.1.starts_with("hosting.move.recipient.")).map(|record| (record.1, record.2)).collect();
        assert_eq!(records, said.iter().map(|one| (match one { Decision::Send => "hosting.move.recipient.send", Decision::Drop => "hosting.move.recipient.drop" }.to_owned(), Some(ids[0]))).collect::<Vec<_>>(), "{case}");
        assert!(next.report(&organization.name, &organization.domain, TO, FROM).await.unwrap().refused.is_empty(), "{case}");
    }
    cleared(&db).await;
}

#[tokio::test]
#[ignore = "needs the PostgreSQL of tests/run.sh"]
async fn the_members_own_client_stops_for_the_hold_and_goes_on_at_the_target() {
    let (db, sealer, engine) = (database().await, sealer(), Double::new());
    let _turn = server_turn(&db).await;
    let organization = organization(&db, "test").await;
    let hosting = Hosting::new(&db, Some(&engine), &sealer);
    hosting.domain_add(&organization.who, &organization.domain).await.unwrap();
    hosting.domain_verify(&organization.who, &DnsProof::synthetic(&organization.domain)).await.unwrap();
    let (mailbox, _) = hosting.mailbox_create(&organization.who, &format!("olivia@{}", organization.domain), organization.member).await.unwrap();
    hosting.account_connect(&organization.who, mailbox.0, &approved(993)).await.expect("connected");
    // The operator approved no destination at the target: the move does not begin.
    let mut two = Two::new(&db);
    two.world().mailbox = Some(mailbox.0);
    assert_eq!(Moves::new(&db, &two).report(&organization.name, &organization.domain, FROM, TO).await.unwrap().refused, [Reason::NotApproved]);
    assert!(Moves::new(&db, &two).begin(&organization.name, &organization.domain, FROM, TO).await.is_err());
    let mut provider = approved(993).provider("hosted-double").unwrap().clone();
    provider.id = "hosted-second".into(); provider.imap.host = "second.test".into(); provider.smtp.host = "second.test".into();
    two.provider = Some(provider);
    let moves = Moves::new(&db, &two);
    let id = moves.begin(&organization.name, &organization.domain, FROM, TO).await.unwrap();
    assert_eq!(account_state(&db, mailbox.0).await, running());
    // It is stopped in the transaction of the hold, before any installation is asked to close.
    two.world().sides.get_mut(FROM).unwrap().stale = true;
    assert_eq!(moves.advance(&organization.name, id).await, Err(Stopped::NotConfirmed));
    assert_eq!(account_state(&db, mailbox.0).await, stopped("HOSTED_DOMAIN_MOVING"));
    two.world().sides.get_mut(FROM).unwrap().stale = false;
    // The switch is committed and the target can not be opened yet: it stays stopped.
    let dying = Moves::new(&db, &two);
    let switched = || async { sqlx::query_scalar::<_, bool>("SELECT switched_at IS NOT NULL FROM hosting_move WHERE id=$1").bind(id).fetch_one(&db).await.unwrap() };
    let mut point = 1;
    while !switched().await { dying.kill.store(point, Ordering::SeqCst); assert!(dying.advance(&organization.name, id).await.is_err()); point += 1; }
    assert_eq!(account_state(&db, mailbox.0).await, stopped("HOSTED_DOMAIN_MOVING"));
    moves.advance(&organization.name, id).await.unwrap();
    assert_eq!(account_state(&db, mailbox.0).await, running());
    let served: (String, String, String) = sqlx::query_as("SELECT provider, imap_host, smtp_host FROM account WHERE id=$1").bind(mailbox.0).fetch_one(&db).await.unwrap();
    assert_eq!(served, ("hosted-second".into(), "second.test".into(), "second.test".into()));
    cleared(&db).await;
}
