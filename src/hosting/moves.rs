//! Moving a hosted domain between two installations without losing mail (PRD 0093, "Moving between engines"; E-25,
//! E-30 to E-33, migration 0020). First between two installations of Engine A.
//!
//! - **One writer.** `hosting_place` names the installation that writes a domain and whether it is open; the schema
//!   allows one writer, and nothing but the writer to be open. The number of `hosting_fence` rises in the transaction
//!   of every hold, switch and back-out, and is handed to the installations with every configuration.
//! - **A recorded step.** `hosting_move.step` is what an interrupted move goes on from. Every step can be done again:
//!   `advance` does the steps that are left, whatever process asks for them, and one process at a time does.
//! - **The hold** is committed first and then confirmed by both installations. What an installation says is compared
//!   with what was asked of it (closed, under this number); anything else stops the move.
//! - **Compared by reading.** After the last copy both sides are read, message by message, and compared here
//!   (`compared`). What the copying program says about its own work decides nothing. A difference stops the move.
//! - **The switch** is one transaction. Before it the source is the writer, after it the target.
//! - **Recipients** that waited in the source's queue get a delivery ID under the hold. Each is handed to the target
//!   once: the row says `sending` before, and a row that still says it after an interruption is `unknown`.
//!   Unknown recipients are held and reported, and only the operator decides about them (decision 16).
//!
//! It is an operator's work: no route leads here, and an audit record names no member. A record holds the kind of
//! change and the domain's identifier. A report names folders and addresses, is shown to the operator, and is not stored.

use std::{collections::{BTreeMap, BTreeSet}, future::Future, pin::Pin};
use sha2::{Digest, Sha256};
use sqlx::{pool::PoolConnection, PgPool, Postgres, Transaction};
use uuid::Uuid;
use crate::engine::PRIMARY;
use crate::net::Provider;
use super::{audit_of, client, lock, Kind, Refusal, Refused};

/// Who an audit record of an operator's work names: no member.
const OPERATOR: Uuid = Uuid::nil();
/// How long the copy of the installation that wrote before is kept. Proposed by the PRD.
const KEPT_DAYS: i32 = 30;
/// How often the live copy is made again when an installation says that it was not complete.
const COPIES_MOST: usize = 10;

// What Mail's own changes ask before they write.

/// The domain a change is about, for `$2` its organization, `$3` its target: a domain, a mailbox or a credential.
const OF_TARGET: &str = "SELECT d.id FROM hosted_domain d WHERE d.organization=$2 AND d.id=$3
    UNION ALL SELECT m.domain_id FROM hosted_mailbox m WHERE m.organization=$2 AND m.id=$3
    UNION ALL SELECT m.domain_id FROM hosted_credential c JOIN hosted_mailbox m ON m.organization=c.organization AND m.id=c.mailbox_id WHERE c.organization=$2 AND c.id=$3";

/// Whether the installation writes the domain a change is about. A change of the organization's own list is about all
/// of its domains. A domain without a place is the primary installation's.
pub(super) async fn written_here(db: &mut sqlx::PgConnection, organization: &str, installation: &str, kind: Kind, target: Uuid) -> Result<(), Refused> {
    let here = if kind == Kind::BlockedOrganizationSet {
        !sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT FROM hosted_domain d LEFT JOIN hosting_place p ON p.organization=d.organization AND p.domain_id=d.id AND p.writer
            WHERE d.organization=$2 AND d.removed_at IS NULL AND coalesce(p.installation,$3)<>$1)").bind(installation).bind(organization).bind(PRIMARY).fetch_one(&mut *db).await?
    } else { is_written_here(db, organization, installation, target).await? };
    if here { Ok(()) } else { Err(Refusal::Unavailable.into()) }
}

/// Whether the installation writes the domain of this target: a domain, a mailbox or a credential.
pub(super) async fn is_written_here(db: &mut sqlx::PgConnection, organization: &str, installation: &str, target: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(&format!("SELECT coalesce((SELECT p.installation FROM hosting_place p WHERE p.organization=$2 AND p.writer AND p.domain_id IN ({OF_TARGET})), $4)=$1"))
        .bind(installation).bind(organization).bind(target).bind(PRIMARY).fetch_one(db).await
}

/// Whether a change may be written now, under the lock of the organization's row. While one of the organization's
/// domains moves, its changes are deferred until the move ends, so that both installations are configured from the
/// same tables. Taking access away is not deferred: a revocation, and a mailbox or a domain that is disabled. They
/// change no mail and no list of mailboxes. Removing a mailbox does, and waits: disabling it takes the access away.
pub(super) async fn admits(db: &mut sqlx::PgConnection, organization: &str, installation: &str, kind: Kind, target: Uuid) -> Result<(), Refused> {
    if !matches!(kind, Kind::CredentialRevoke | Kind::MailboxDisable | Kind::DomainDisable) {
        let moving: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM hosting_move WHERE organization=$1 AND ended_at IS NULL)").bind(organization).fetch_one(&mut *db).await?;
        if moving { return Err(Refusal::Deferred.into()) }
    }
    written_here(db, organization, installation, kind, target).await
}

/// The server's own values are rendered by every installation, and a change of them is told to one: it is refused
/// while an installation other than this one has a domain. Provisional, until Mail runs with two installations.
pub(super) async fn admits_server(db: &mut sqlx::PgConnection, installation: &str) -> Result<(), Refused> {
    let elsewhere: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM hosting_place p JOIN hosted_domain d ON d.organization=p.organization AND d.id=p.domain_id
        WHERE d.removed_at IS NULL AND p.installation<>$1 AND (p.writer OR EXISTS (SELECT FROM hosting_move m WHERE m.organization=p.organization AND m.domain_id=p.domain_id AND m.ended_at IS NULL)))")
        .bind(installation).fetch_one(db).await?;
    if elsewhere { Err(Refusal::Deferred.into()) } else { Ok(()) }
}

// What an installation holds, and the comparison.

/// A folder: its name with its whole path. `status` is absent for a name that is only a level of the hierarchy.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Folder { pub subscribed: bool, pub special_use: BTreeSet<String>, pub status: Option<FolderStatus> }
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FolderStatus { pub validity: u32, pub next: u32, pub count: u32 }
/// `flags` are the system flags without `\Recent`, which belongs to a session. `content` is the hash of the message's bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message { pub flags: BTreeSet<String>, pub keywords: BTreeSet<String>, pub received: i64, pub size: u64, pub content: [u8; 32] }
/// Everything of one mailbox that a move has to carry. Messages are named by folder and UID, never by their hash.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Contents { pub folders: BTreeMap<String, Folder>, pub messages: BTreeMap<(String, u32), Message> }

/// The items of move step 4.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Item { FolderMissing, FolderExtra, Subscription, SpecialUse, Validity, NextUid, Count, MessageMissing, MessageExtra, Flags, Keywords, Received, Size, Content, QueueExtra, QueueTwice }
/// One item that does not agree. For the operator; nothing of it is stored or written to a log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Difference { pub mailbox: Option<Uuid>, pub folder: String, pub uid: Option<u32>, pub item: Item }

/// Every item in which the target does not agree with the source, for one mailbox.
pub fn compared(mailbox: Uuid, source: &Contents, target: &Contents) -> Vec<Difference> {
    let mut found = Vec::new();
    let mut differs = |folder: &str, uid: Option<u32>, item: Item| found.push(Difference { mailbox: Some(mailbox), folder: folder.to_owned(), uid, item });
    for (name, ours) in &source.folders {
        let Some(theirs) = target.folders.get(name) else { differs(name, None, Item::FolderMissing); continue };
        if ours.subscribed != theirs.subscribed { differs(name, None, Item::Subscription) }
        if ours.special_use != theirs.special_use { differs(name, None, Item::SpecialUse) }
        match (ours.status, theirs.status) {
            (Some(ours), Some(theirs)) => {
                if ours.validity != theirs.validity { differs(name, None, Item::Validity) }
                if ours.next != theirs.next { differs(name, None, Item::NextUid) }
                if ours.count != theirs.count { differs(name, None, Item::Count) }
            }
            (None, None) => {}
            (Some(_), None) => differs(name, None, Item::FolderMissing),
            (None, Some(_)) => differs(name, None, Item::FolderExtra),
        }
    }
    for name in target.folders.keys().filter(|name| !source.folders.contains_key(*name)) { differs(name, None, Item::FolderExtra) }
    for (at, ours) in &source.messages {
        let (folder, uid) = (at.0.as_str(), Some(at.1));
        let Some(theirs) = target.messages.get(at) else { differs(folder, uid, Item::MessageMissing); continue };
        if ours.flags != theirs.flags { differs(folder, uid, Item::Flags) }
        if ours.keywords != theirs.keywords { differs(folder, uid, Item::Keywords) }
        if ours.received != theirs.received { differs(folder, uid, Item::Received) }
        if ours.size != theirs.size { differs(folder, uid, Item::Size) }
        if ours.content != theirs.content { differs(folder, uid, Item::Content) }
    }
    for at in target.messages.keys().filter(|at| !source.messages.contains_key(*at)) { differs(&at.0, Some(at.1), Item::MessageExtra) }
    // The counts a side states are its own statement; the messages read are compared with them as well.
    for contents in [source, target] {
        for (name, folder) in &contents.folders {
            let read = contents.messages.keys().filter(|(of, _)| of == name).count();
            if folder.status.map_or(read != 0, |status| usize::try_from(status.count) != Ok(read)) { differs(name, None, Item::Count) }
        }
    }
    found.sort_by(|a, b| (&a.folder, a.uid, a.item).cmp(&(&b.folder, b.uid, b.item)));
    found.dedup();
    found
}

/// A recipient that waits in an installation's queue and belongs to the domain: one of its mailboxes, or a recipient
/// elsewhere of a message one of its members sent. `certain`: nothing says that it may have been delivered already.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Waiting { pub queue: String, pub arrived: i64, pub recipient: String, pub certain: bool }
impl Waiting {
    pub fn hash(&self) -> Vec<u8> { Sha256::digest(self.recipient.as_bytes()).to_vec() }
}
/// A message in the source's queue, and the hashes of the recipients that need nothing any more: the target accepted
/// them, or the operator dropped them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settled { pub queue: String, pub arrived: i64, pub over: BTreeSet<Vec<u8>> }
/// What came of handing one recipient to the target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Carried {
    /// The target took the responsibility for it.
    Accepted,
    /// The target certainly did not: it was not reached, or it answered no.
    No,
    /// The answer was lost, so it may have.
    Unknown,
}

/// What an installation says about one domain after it was told: whether it serves it, and under which number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Standing { pub open: bool, pub fence: u64 }

/// The domain a move is about, as the installations need it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Moving { pub organization: String, pub domain: Uuid, pub name: String }

pub type Answer<'a, T> = Pin<Box<dyn Future<Output = Result<T, Refusal>> + Send + 'a>>;

/// What a move asks of the installations it runs between, each called by its name.
pub trait Installations: Send + Sync {
    fn knows(&self, installation: &str) -> bool;
    /// The destination the operator approved for the installation, for Mail's own client. None: there is none.
    fn provider(&self, installation: &str) -> Option<Provider>;
    /// Configures the installation from Mail's tables as they are now and answers when the configuration is in force:
    /// for a domain that is closed there, when no writer of the hold table is left, no session is open and no
    /// delivery runs. It refuses a number older than one it was given.
    fn placed<'a>(&'a self, installation: &'a str, moving: &'a Moving) -> Answer<'a, Standing>;
    /// Makes the mailbox at `to` what it is at `from`. `false`: something changed meanwhile, and it has to run again.
    /// `anew`: from nothing, and not from what `to` has of it.
    fn copied<'a>(&'a self, from: &'a str, to: &'a str, moving: &'a Moving, mailbox: Uuid, anew: bool) -> Answer<'a, bool>;
    fn contents<'a>(&'a self, installation: &'a str, moving: &'a Moving, mailbox: Uuid) -> Answer<'a, Contents>;
    fn waiting<'a>(&'a self, installation: &'a str, moving: &'a Moving) -> Answer<'a, Vec<Waiting>>;
    /// Hands one recipient that waits at `from` to `to`, with its delivery ID. It stays in the source's queue.
    fn carried<'a>(&'a self, from: &'a str, to: &'a str, moving: &'a Moving, waiting: &'a Waiting, delivery: Uuid) -> Answer<'a, Carried>;
    /// Takes a message out of the queue when none of its outstanding recipients needs anything any more, without a word
    /// to its sender. Otherwise the message is kept there, without an attempt and without an end. It is refused while
    /// a recipient of another domain waits in the same message. Not there any more: nothing happens.
    fn cleared<'a>(&'a self, installation: &'a str, moving: &'a Moving, settled: &'a Settled) -> Answer<'a, ()>;
}

/// Why a move did not go on. It stays where it is, and `advance` goes on from there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stopped {
    Refused(Refused),
    /// Another process works on this move.
    Busy,
    /// The organization has changes that an engine did not confirm.
    Unsettled,
    /// An installation did not confirm what was asked of it.
    NotConfirmed,
    /// The two sides do not agree. Nothing was switched.
    Different(Vec<Difference>),
    /// Recipients could not be handed over; none of them was delivered. They are carried when the move goes on.
    NotCarried(Vec<Uuid>),
    /// The switch is committed, so there is nothing to cancel: a move back is a move of its own.
    Switched,
}
impl Stopped {
    fn code(&self) -> Option<&'static str> {
        match self {
            Stopped::Refused(_) => Some("unavailable"), Stopped::Unsettled => Some("unsettled"), Stopped::NotConfirmed => Some("not-confirmed"),
            Stopped::Different(_) => Some("different"), Stopped::NotCarried(_) => Some("not-carried"), Stopped::Busy | Stopped::Switched => None,
        }
    }
}
impl From<Refused> for Stopped { fn from(refused: Refused) -> Stopped { Stopped::Refused(refused) } }
impl From<Refusal> for Stopped { fn from(refusal: Refusal) -> Stopped { Stopped::Refused(refusal.into()) } }
impl From<sqlx::Error> for Stopped { fn from(error: sqlx::Error) -> Stopped { Stopped::Refused(error.into()) } }

/// Why a move can not begin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason { SameInstallation, UnknownInstallation, SourceIsNotTheWriter, AlreadyMoving, Unsettled, UnresolvedRecipients,
    /// Members read the domain's mail with Mail's own client, and the operator approved no destination at the target.
    NotApproved }
/// Move step 1: what a move would do. Reading it changes nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub source: String, pub target: String,
    /// Imported: each mailbox with its folders and messages, and the recipients that wait in the queue.
    pub mailboxes: Vec<(Uuid, usize, usize)>, pub waiting: usize,
    /// Replaced: the target keeps an earlier copy of this domain, which becomes what the source holds now.
    pub replaces: bool,
    /// Not imported: mailboxes that were removed. Their mail stays at the source.
    pub removed: Vec<Uuid>,
    pub refused: Vec<Reason>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step { Copying, Holding, Reconciling, Opening, Carrying, Cancelling, Done, Cancelled }
impl Step {
    const ALL: [Step; 8] = [Step::Copying, Step::Holding, Step::Reconciling, Step::Opening, Step::Carrying, Step::Cancelling, Step::Done, Step::Cancelled];
    fn name(self) -> &'static str {
        match self {
            Step::Copying => "copying", Step::Holding => "holding", Step::Reconciling => "reconciling", Step::Opening => "opening",
            Step::Carrying => "carrying", Step::Cancelling => "cancelling", Step::Done => "done", Step::Cancelled => "cancelled",
        }
    }
}

/// How a move ended. `held`: how long the domain had no open writer, in milliseconds. `unknown`: the delivery IDs of
/// the recipients that the operator has to decide about. `pending`: those of the recipients that still wait to be handed
/// over; the operator may decide about one that the target does not take (`Stopped::NotCarried` names those).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome { pub step: Step, pub held: Option<i64>, pub carried: usize, pub unknown: Vec<Uuid>, pub pending: Vec<Uuid> }

/// The operator's decision about a recipient whose state is unknown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision { Send, Drop }

struct Move { id: Uuid, source: String, target: String, step: Step, fence: i64, moving: Moving }

/// The moves of one database between the installations.
pub struct Moves<'a> { db: &'a PgPool, installations: &'a dyn Installations, #[cfg(test)] pub(crate) kill: std::sync::atomic::AtomicI64 }

async fn raised(db: &mut sqlx::PgConnection) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("UPDATE hosting_fence SET fence=fence+1 RETURNING fence").fetch_one(db).await
}

impl<'a> Moves<'a> {
    pub fn new(db: &'a PgPool, installations: &'a dyn Installations) -> Moves<'a> {
        Moves { db, installations, #[cfg(test)] kill: std::sync::atomic::AtomicI64::new(i64::MAX) }
    }
    /// For tests: the process dies at the point that is reached when the count is used up.
    fn reached(&self) -> Result<(), Stopped> {
        #[cfg(test)]
        if self.kill.fetch_sub(1, std::sync::atomic::Ordering::SeqCst) <= 1 { return Err(Refusal::Unavailable.into()) }
        Ok(())
    }

    /// The domain by its name, one that is not removed.
    async fn moving(&self, organization: &str, name: &str) -> Result<Moving, Stopped> {
        let id: Option<Uuid> = sqlx::query_scalar("SELECT id FROM hosted_domain WHERE organization=$1 AND name=$2 AND removed_at IS NULL").bind(organization).bind(name).fetch_optional(self.db).await?;
        Ok(Moving { organization: organization.to_owned(), domain: id.ok_or(Refusal::NotFound)?, name: name.to_owned() })
    }
    async fn mailboxes(&self, moving: &Moving) -> Result<Vec<Uuid>, sqlx::Error> {
        sqlx::query_scalar("SELECT id FROM hosted_mailbox WHERE organization=$1 AND domain_id=$2 AND removed_at IS NULL ORDER BY id").bind(&moving.organization).bind(moving.domain).fetch_all(self.db).await
    }
    async fn refused(&self, db: &mut sqlx::PgConnection, moving: &Moving, source: &str, target: &str) -> Result<Vec<Reason>, sqlx::Error> {
        let mut reasons = Vec::new();
        if source == target { reasons.push(Reason::SameInstallation) }
        if !self.installations.knows(source) || !self.installations.knows(target) { reasons.push(Reason::UnknownInstallation) }
        let writer: Option<String> = sqlx::query_scalar("SELECT installation FROM hosting_place WHERE organization=$1 AND domain_id=$2 AND writer").bind(&moving.organization).bind(moving.domain).fetch_optional(&mut *db).await?;
        if writer.as_deref().unwrap_or(PRIMARY) != source { reasons.push(Reason::SourceIsNotTheWriter) }
        if sqlx::query_scalar("SELECT EXISTS (SELECT FROM hosting_move WHERE organization=$1 AND ended_at IS NULL)").bind(&moving.organization).fetch_one(&mut *db).await? { reasons.push(Reason::AlreadyMoving) }
        if unsettled(&mut *db, &moving.organization).await? { reasons.push(Reason::Unsettled) }
        // The source of an earlier move holds them in its queue; a move back would find them there.
        if sqlx::query_scalar("SELECT EXISTS (SELECT FROM hosting_move_recipient r JOIN hosting_move m ON m.organization=r.organization AND m.id=r.move_id
            WHERE m.organization=$1 AND m.domain_id=$2 AND r.state IN ('pending','sending','unknown'))").bind(&moving.organization).bind(moving.domain).fetch_one(&mut *db).await? { reasons.push(Reason::UnresolvedRecipients) }
        let read: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM account a JOIN hosted_mailbox m ON m.organization=a.organization AND m.id=a.id AND m.account=a.actor WHERE m.organization=$1 AND m.domain_id=$2)")
            .bind(&moving.organization).bind(moving.domain).fetch_one(&mut *db).await?;
        if read && self.installations.provider(target).is_none() { reasons.push(Reason::NotApproved) }
        Ok(reasons)
    }

    /// Step 1. The target is not read: a program that opens a mailbox to count it also creates it.
    pub async fn report(&self, organization: &str, domain: &str, source: &str, target: &str) -> Result<Report, Stopped> {
        let moving = self.moving(organization, domain).await?;
        let refused = self.refused(&mut *self.db.acquire().await?, &moving, source, target).await?;
        let mut report = Report { source: source.to_owned(), target: target.to_owned(), mailboxes: Vec::new(), waiting: 0, replaces: false, removed: Vec::new(), refused };
        report.replaces = sqlx::query_scalar("SELECT EXISTS (SELECT FROM hosting_place WHERE organization=$1 AND domain_id=$2 AND installation=$3)").bind(organization).bind(moving.domain).bind(target).fetch_one(self.db).await?;
        report.removed = sqlx::query_scalar("SELECT id FROM hosted_mailbox WHERE organization=$1 AND domain_id=$2 AND removed_at IS NOT NULL ORDER BY id").bind(organization).bind(moving.domain).fetch_all(self.db).await?;
        if !report.refused.is_empty() { return Ok(report) }
        for mailbox in self.mailboxes(&moving).await? {
            let contents = self.installations.contents(source, &moving, mailbox).await?;
            report.mailboxes.push((mailbox, contents.folders.len(), contents.messages.len()));
        }
        report.waiting = self.installations.waiting(source, &moving).await?.len();
        Ok(report)
    }

    /// Records a move, which has copied nothing yet: `advance` does the rest. Refused if the report would refuse it.
    pub async fn begin(&self, organization: &str, domain: &str, source: &str, target: &str) -> Result<Uuid, Stopped> {
        let moving = self.moving(organization, domain).await?;
        let mut tx = self.db.begin().await?;
        lock(&mut tx, organization).await?;
        let refused = self.refused(&mut tx, &moving, source, target).await?;
        if refused.contains(&Reason::Unsettled) { return Err(Stopped::Unsettled) }
        if !refused.is_empty() { return Err(Refusal::Conflict.into()) }
        let id = Uuid::new_v4();
        let fence = raised(&mut tx).await?;
        sqlx::query("INSERT INTO hosting_place (organization,domain_id,installation,writer,open,fence) VALUES ($1,$2,$3,true,true,$4) ON CONFLICT (organization,domain_id,installation) DO UPDATE SET fence=excluded.fence")
            .bind(organization).bind(moving.domain).bind(source).bind(fence).execute(&mut *tx).await?;
        // The kept copy of an earlier move is written over from here on.
        sqlx::query("INSERT INTO hosting_place (organization,domain_id,installation,writer,open,fence) VALUES ($1,$2,$3,false,false,$4) ON CONFLICT (organization,domain_id,installation) DO UPDATE SET fence=excluded.fence, kept_until=NULL")
            .bind(organization).bind(moving.domain).bind(target).bind(fence).execute(&mut *tx).await?;
        sqlx::query("INSERT INTO hosting_move (organization,id,domain_id,source,target,step,fence) VALUES ($1,$2,$3,$4,$5,'copying',$6)")
            .bind(organization).bind(id).bind(moving.domain).bind(source).bind(target).bind(fence).execute(&mut *tx).await?;
        audit_of(&mut *tx, organization, OPERATOR, "hosting.move.begin", Some(moving.domain), "success", None).await?;
        self.reached()?;
        tx.commit().await?;
        Ok(id)
    }

    /// Does what is left of the move, from its recorded step to its end. What stops it is recorded as a code.
    pub async fn advance(&self, organization: &str, id: Uuid) -> Result<Outcome, Stopped> {
        let turn = self.turn(id).await?;
        let result = self.advancing(organization, id).await;
        if let Err(stopped) = &result { self.stopped(organization, id, stopped).await }
        Self::turned(turn, id).await;
        result
    }

    /// Takes the move back before its switch: the source opens again, after the target confirmed that it is closed.
    /// It was never the writer and never open, so it took nothing but the copy.
    pub async fn cancel(&self, organization: &str, id: Uuid) -> Result<Outcome, Stopped> {
        let turn = self.turn(id).await?;
        let result = self.cancelling(organization, id).await;
        if let Err(stopped) = &result { self.stopped(organization, id, stopped).await }
        Self::turned(turn, id).await;
        result
    }

    /// The operator's decision about one recipient whose state is unknown, or that the target does not take, after the
    /// switch. The decision stands also when the answer is `Stopped::NotCarried`: that names what the target still does not take.
    pub async fn resolve(&self, organization: &str, delivery: Uuid, decision: Decision) -> Result<Outcome, Stopped> {
        let id: Option<Uuid> = sqlx::query_scalar("SELECT move_id FROM hosting_move_recipient WHERE organization=$1 AND id=$2 AND state IN ('pending','unknown')").bind(organization).bind(delivery).fetch_optional(self.db).await?;
        let id = id.ok_or(Refusal::NotFound)?;
        let turn = self.turn(id).await?;
        let result = async {
            let moved = self.read(organization, id).await?;
            if !matches!(moved.step, Step::Carrying | Step::Done) { return Err(Refusal::Conflict.into()) }
            let mut tx = self.db.begin().await?;
            let state = match decision { Decision::Send => "pending", Decision::Drop => "dropped" };
            let changed = sqlx::query("UPDATE hosting_move_recipient SET state=$3, changed_at=clock_timestamp() WHERE organization=$1 AND id=$2 AND state IN ('pending','unknown')")
                .bind(organization).bind(delivery).bind(state).execute(&mut *tx).await?.rows_affected();
            if changed != 1 { return Err(Refusal::Conflict.into()) }
            audit_of(&mut *tx, organization, OPERATOR, match decision { Decision::Send => "hosting.move.recipient.send", Decision::Drop => "hosting.move.recipient.drop" }, Some(delivery), "success", None).await?;
            tx.commit().await?;
            self.carry(&moved).await?;
            self.outcome(organization, id).await
        }.await;
        Self::turned(turn, id).await;
        result
    }

    /// One process works on a move at a time: an advisory lock of a connection that is kept for it and closed after
    /// it. A process that dies loses the connection, and with it the lock. An ordinary end gives it back in `turned`.
    async fn turn(&self, id: Uuid) -> Result<PoolConnection<Postgres>, Stopped> {
        let mut connection = self.db.acquire().await?;
        connection.close_on_drop();
        let taken: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)").bind(Self::key(id)).fetch_one(&mut *connection).await?;
        if taken { Ok(connection) } else { Err(Stopped::Busy) }
    }

    /// The end of a turn, after its last write. To close the connection does not wait until PostgreSQL has ended the
    /// session: the lock could still be held when the next call came, and that call was told Busy. So the lock is given
    /// back first. Where that fails, the end of the session releases it: the connection never goes back to the pool.
    async fn turned(mut turn: PoolConnection<Postgres>, id: Uuid) {
        let _ = sqlx::query("SELECT pg_advisory_unlock($1)").bind(Self::key(id)).execute(&mut *turn).await;
        let _ = turn.close().await;
    }

    fn key(id: Uuid) -> i64 { i64::from_be_bytes(id.as_u64_pair().0.to_be_bytes()) }

    async fn stopped(&self, organization: &str, id: Uuid, stopped: &Stopped) {
        let Some(code) = stopped.code() else { return };
        // Best effort: the step says where the move is, and this only why it stopped.
        let _ = async {
            let mut tx = self.db.begin().await?;
            let domain: Option<Uuid> = sqlx::query_scalar("UPDATE hosting_move SET stopped=$3 WHERE organization=$1 AND id=$2 AND ended_at IS NULL RETURNING domain_id").bind(organization).bind(id).bind(code).fetch_optional(&mut *tx).await?;
            if domain.is_some() { audit_of(&mut *tx, organization, OPERATOR, "hosting.move.stop", domain, code, None).await?; }
            tx.commit().await
        }.await;
    }

    async fn read(&self, organization: &str, id: Uuid) -> Result<Move, Stopped> {
        let row: Option<(String, String, String, i64, Uuid, String)> = sqlx::query_as("SELECT v.source, v.target, v.step, v.fence, v.domain_id, d.name FROM hosting_move v
            JOIN hosted_domain d ON d.organization=v.organization AND d.id=v.domain_id WHERE v.organization=$1 AND v.id=$2").bind(organization).bind(id).fetch_optional(self.db).await?;
        let (source, target, step, fence, domain, name) = row.ok_or(Refusal::NotFound)?;
        if !self.installations.knows(&source) || !self.installations.knows(&target) { return Err(Refusal::Unavailable.into()) }
        let step = Step::ALL.into_iter().find(|one| one.name() == step).ok_or(Refusal::Unavailable)?;
        Ok(Move { id, source, target, step, fence, moving: Moving { organization: organization.to_owned(), domain, name } })
    }

    async fn advancing(&self, organization: &str, id: Uuid) -> Result<Outcome, Stopped> {
        // What this loses in a process that dies is the lock and nothing else: each turn of the loop starts from the
        // recorded step, and each step repeats what it can not know to be done.
        loop {
            let moved = self.read(organization, id).await?;
            self.reached()?;
            match moved.step {
                Step::Copying => self.copy(&moved).await?,
                Step::Holding => self.hold(&moved).await?,
                Step::Reconciling => self.reconcile(&moved).await?,
                Step::Opening => self.open(&moved, &moved.target, Step::Carrying).await?,
                Step::Cancelling => self.open(&moved, &moved.source, Step::Cancelled).await?,
                Step::Carrying => { self.carry(&moved).await?; self.finish(&moved).await? }
                // A recipient the operator decided to send again may still wait for a target that was not reached.
                Step::Done => { self.carry(&moved).await?; return self.outcome(organization, id).await }
                Step::Cancelled => return self.outcome(organization, id).await,
            }
            self.reached()?;
        }
    }

    async fn cancelling(&self, organization: &str, id: Uuid) -> Result<Outcome, Stopped> {
        let moved = self.read(organization, id).await?;
        match moved.step {
            Step::Copying | Step::Holding | Step::Reconciling => {
                self.confirmed(&moved, &moved.target, false, moved.fence).await?;
                self.reached()?;
                let mut tx = self.begun(&moved).await?;
                let fence = raised(&mut tx).await?;
                self.place(&mut tx, &moved, &moved.source, true, true, fence).await?;
                self.place(&mut tx, &moved, &moved.target, false, false, fence).await?;
                sqlx::query("DELETE FROM hosting_move_recipient WHERE organization=$1 AND move_id=$2").bind(organization).bind(id).execute(&mut *tx).await?;
                self.stepped(&mut tx, &moved, Step::Cancelling, fence, "").await?;
                audit_of(&mut *tx, organization, OPERATOR, "hosting.move.cancel", Some(moved.moving.domain), "success", None).await?;
                self.reached()?;
                tx.commit().await?;
                self.reached()?;
            }
            Step::Cancelling | Step::Cancelled => {}
            Step::Opening | Step::Carrying | Step::Done => return Err(Stopped::Switched),
        }
        self.advancing(organization, id).await
    }

    /// A transaction that changes the move: it holds the organization's row, as every change of the organization does,
    /// and the move is still at the step and the number this process read.
    async fn begun(&self, moved: &Move) -> Result<Transaction<'static, Postgres>, Stopped> {
        let mut tx = self.db.begin().await?;
        lock(&mut tx, &moved.moving.organization).await?;
        let same: Option<bool> = sqlx::query_scalar("SELECT step=$3 AND fence=$4 FROM hosting_move WHERE organization=$1 AND id=$2 FOR UPDATE").bind(&moved.moving.organization).bind(moved.id)
            .bind(moved.step.name()).bind(moved.fence).fetch_optional(&mut *tx).await?;
        if same == Some(true) { Ok(tx) } else { Err(Stopped::Busy) }
    }
    async fn stepped(&self, tx: &mut Transaction<'static, Postgres>, moved: &Move, step: Step, fence: i64, stamp: &str) -> Result<(), Stopped> {
        sqlx::query(&format!("UPDATE hosting_move SET step=$3, fence=$4, stopped=NULL{stamp} WHERE organization=$1 AND id=$2")).bind(&moved.moving.organization).bind(moved.id).bind(step.name()).bind(fence).execute(&mut **tx).await?;
        Ok(())
    }
    async fn place(&self, tx: &mut Transaction<'static, Postgres>, moved: &Move, installation: &str, writer: bool, open: bool, fence: i64) -> Result<(), Stopped> {
        let changed = sqlx::query("UPDATE hosting_place SET writer=$4, open=$5, fence=$6 WHERE organization=$1 AND domain_id=$2 AND installation=$3")
            .bind(&moved.moving.organization).bind(moved.moving.domain).bind(installation).bind(writer).bind(open).bind(fence).execute(&mut **tx).await?.rows_affected();
        if changed == 1 { Ok(()) } else { Err(Refusal::Unavailable.into()) }
    }

    /// Tells an installation and takes nothing but exactly what was asked for as its confirmation.
    async fn confirmed(&self, moved: &Move, installation: &str, open: bool, fence: i64) -> Result<(), Stopped> {
        let fence = u64::try_from(fence).map_err(|_| Refusal::Unavailable)?;
        match self.installations.placed(installation, &moved.moving).await {
            Ok(standing) if standing.open == open && standing.fence >= fence => Ok(()),
            _ => Err(Stopped::NotConfirmed),
        }
    }

    async fn copies(&self, moved: &Move) -> Result<(), Stopped> {
        // After a difference the target's copy is not built on: a synchronization passes over a message that has the
        // same UID and name on both sides, whatever is in it. The code stays until the step is over or another
        // reason to stop replaces it, and the first copy after it does not.
        let anew: bool = sqlx::query_scalar("SELECT stopped IS NOT DISTINCT FROM 'different' FROM hosting_move WHERE organization=$1 AND id=$2").bind(&moved.moving.organization).bind(moved.id).fetch_one(self.db).await?;
        for mailbox in self.mailboxes(&moved.moving).await? {
            let mut tries = 0;
            while !self.installations.copied(&moved.source, &moved.target, &moved.moving, mailbox, anew && tries == 0).await? {
                tries += 1;
                if tries == COPIES_MOST { return Err(Refusal::Unavailable.into()) }
            }
            self.reached()?;
        }
        Ok(())
    }

    /// Step 2, and the commit of step 3. The target knows the domain, closed, before anything is copied to it.
    async fn copy(&self, moved: &Move) -> Result<(), Stopped> {
        self.confirmed(moved, &moved.target, false, moved.fence).await?;
        self.reached()?;
        self.copies(moved).await?;
        let mut tx = self.begun(moved).await?;
        // Both sides are configured from the tables from here on, so nothing in them may wait for an answer.
        if unsettled(&mut tx, &moved.moving.organization).await? { return Err(Stopped::Unsettled) }
        let fence = raised(&mut tx).await?;
        self.place(&mut tx, moved, &moved.source, true, false, fence).await?;
        self.place(&mut tx, moved, &moved.target, false, false, fence).await?;
        self.stepped(&mut tx, moved, Step::Holding, fence, ", held_at=clock_timestamp()").await?;
        client::follow(&mut *tx, &moved.moving.organization).await?;
        audit_of(&mut *tx, &moved.moving.organization, OPERATOR, "hosting.move.hold", Some(moved.moving.domain), "success", None).await?;
        self.reached()?;
        tx.commit().await?;
        Ok(())
    }

    /// Step 3: both installations confirm that the hold is in force. One that does not stops the move.
    async fn hold(&self, moved: &Move) -> Result<(), Stopped> {
        self.confirmed(moved, &moved.source, false, moved.fence).await?;
        self.reached()?;
        self.confirmed(moved, &moved.target, false, moved.fence).await?;
        self.reached()?;
        let mut tx = self.begun(moved).await?;
        self.stepped(&mut tx, moved, Step::Reconciling, moved.fence, "").await?;
        self.reached()?;
        tx.commit().await?;
        Ok(())
    }

    /// Steps 4 and 5: the last copy, the comparison of everything, and the switch in one transaction.
    async fn reconcile(&self, moved: &Move) -> Result<(), Stopped> {
        // Asked again by a move that goes on after an interruption: an installation may have been started since.
        self.confirmed(moved, &moved.source, false, moved.fence).await?;
        self.confirmed(moved, &moved.target, false, moved.fence).await?;
        self.copies(moved).await?;
        let mut different = Vec::new();
        let mailboxes = self.mailboxes(&moved.moving).await?;
        for mailbox in &mailboxes {
            let source = self.installations.contents(&moved.source, &moved.moving, *mailbox).await?;
            let target = self.installations.contents(&moved.target, &moved.moving, *mailbox).await?;
            different.extend(compared(*mailbox, &source, &target));
        }
        let waiting = self.installations.waiting(&moved.source, &moved.moving).await?;
        let queue = |item| Difference { mailbox: None, folder: String::new(), uid: None, item };
        // Every recipient on exactly one side, once: the target has none of this domain before the switch.
        different.extend(self.installations.waiting(&moved.target, &moved.moving).await?.iter().map(|_| queue(Item::QueueExtra)));
        let once: BTreeSet<(&str, i64, &str)> = waiting.iter().map(|one| (one.queue.as_str(), one.arrived, one.recipient.as_str())).collect();
        if once.len() != waiting.len() { different.push(queue(Item::QueueTwice)) }
        if !different.is_empty() { return Err(Stopped::Different(different)) }
        self.reached()?;

        let organization = moved.moving.organization.as_str();
        let mut tx = self.begun(moved).await?;
        if unsettled(&mut tx, organization).await? { return Err(Stopped::Unsettled) }
        // Nothing removes or adds a mailbox during a move; the rows are read again under the lock all the same.
        let now: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM hosted_mailbox WHERE organization=$1 AND domain_id=$2 AND removed_at IS NULL ORDER BY id").bind(organization).bind(moved.moving.domain).fetch_all(&mut *tx).await?;
        if now != mailboxes { return Err(Stopped::Unsettled) }
        // The delivery IDs are issued with the switch. An uncertain recipient starts as unknown.
        for one in &waiting {
            sqlx::query("INSERT INTO hosting_move_recipient (organization,move_id,id,queue_id,arrived,recipient_hash,state) VALUES ($1,$2,$3,$4,$5,$6,$7)")
                .bind(organization).bind(moved.id).bind(Uuid::new_v4()).bind(&one.queue).bind(one.arrived).bind(one.hash()).bind(if one.certain { "pending" } else { "unknown" }).execute(&mut *tx).await?;
        }
        let fence = raised(&mut tx).await?;
        // The writer that was goes first: the schema refuses two at any moment.
        self.place(&mut tx, moved, &moved.source, false, false, fence).await?;
        self.place(&mut tx, moved, &moved.target, true, true, fence).await?;
        sqlx::query("UPDATE hosting_place SET kept_until=clock_timestamp()+make_interval(days => $4) WHERE organization=$1 AND domain_id=$2 AND installation=$3")
            .bind(organization).bind(moved.moving.domain).bind(&moved.source).bind(KEPT_DAYS).execute(&mut *tx).await?;
        self.stepped(&mut tx, moved, Step::Opening, fence, ", switched_at=clock_timestamp()").await?;
        audit_of(&mut *tx, organization, OPERATOR, "hosting.move.switch", Some(moved.moving.domain), "success", None).await?;
        self.reached()?;
        tx.commit().await?;
        Ok(())
    }

    /// The writer opens: the target after the switch, or the source after a move was cancelled. The other side has to
    /// confirm the new number, closed, first: after a switch nothing may still serve the old one.
    async fn open(&self, moved: &Move, writer: &str, next: Step) -> Result<(), Stopped> {
        let other = if writer == moved.source { &moved.target } else { &moved.source };
        self.confirmed(moved, other, false, moved.fence).await?;
        self.reached()?;
        self.confirmed(moved, writer, true, moved.fence).await?;
        self.reached()?;
        let mut tx = self.begun(moved).await?;
        let stamp = if next == Step::Cancelled { ", opened_at=clock_timestamp(), ended_at=clock_timestamp()" } else { ", opened_at=clock_timestamp()" };
        self.stepped(&mut tx, moved, next, moved.fence, stamp).await?;
        if let Some(provider) = self.installations.provider(writer) { client::served_at(&mut *tx, &moved.moving.organization, moved.moving.domain, &provider).await?; }
        client::follow(&mut *tx, &moved.moving.organization).await?;
        self.reached()?;
        tx.commit().await?;
        Ok(())
    }

    /// Hands every recipient that is `pending` to the target, once each, and takes out of the source's queue what
    /// needs nothing any more; what does stays there on hold. One that is found `sending` was handed over by a process that died: it is unknown.
    async fn carry(&self, moved: &Move) -> Result<(), Stopped> {
        let organization = moved.moving.organization.as_str();
        sqlx::query("UPDATE hosting_move_recipient SET state='unknown', changed_at=clock_timestamp() WHERE organization=$1 AND move_id=$2 AND state='sending'").bind(organization).bind(moved.id).execute(self.db).await?;
        let rows: Vec<(Uuid, String, i64, Vec<u8>, String)> = sqlx::query_as("SELECT id,queue_id,arrived,recipient_hash,state FROM hosting_move_recipient WHERE organization=$1 AND move_id=$2 ORDER BY arrived,queue_id,id")
            .bind(organization).bind(moved.id).fetch_all(self.db).await?;
        if rows.is_empty() { return Ok(()) }
        let waiting = self.installations.waiting(&moved.source, &moved.moving).await?;
        let mut left = Vec::new();
        for (id, queue, arrived, hash, state) in rows {
            let there = waiting.iter().find(|one| one.queue == queue && one.arrived == arrived && one.hash() == hash);
            if state == "pending" {
                // Not at the source any more although nothing was handed over: somebody else dealt with it.
                let Some(there) = there else { self.recorded(organization, id, "pending", "unknown").await?; continue };
                if !self.recorded(organization, id, "pending", "sending").await? { continue }
                self.reached()?;
                let answer = self.installations.carried(&moved.source, &moved.target, &moved.moving, there, id).await;
                self.reached()?;
                match answer {
                    Ok(Carried::Accepted) => { self.recorded(organization, id, "sending", "carried").await?; }
                    Ok(Carried::No) => { self.recorded(organization, id, "sending", "pending").await?; left.push(id) }
                    Ok(Carried::Unknown) | Err(_) => { self.recorded(organization, id, "sending", "unknown").await?; }
                }
                self.reached()?;
            }
        }
        // By the record alone, so that it does not matter where an earlier process stopped.
        let rows: Vec<(String, i64, Vec<u8>, bool)> = sqlx::query_as("SELECT queue_id,arrived,recipient_hash,state IN ('carried','dropped') FROM hosting_move_recipient WHERE organization=$1 AND move_id=$2")
            .bind(organization).bind(moved.id).fetch_all(self.db).await?;
        let mut messages: BTreeMap<(String, i64), BTreeSet<Vec<u8>>> = BTreeMap::new();
        for (queue, arrived, hash, over) in rows { let settled = messages.entry((queue, arrived)).or_default(); if over { settled.insert(hash); } }
        for ((queue, arrived), over) in messages {
            if !waiting.iter().any(|one| one.queue == queue && one.arrived == arrived) { continue }
            self.installations.cleared(&moved.source, &moved.moving, &Settled { queue, arrived, over }).await?;
            self.reached()?;
        }
        if left.is_empty() { Ok(()) } else { Err(Stopped::NotCarried(left)) }
    }
    async fn recorded(&self, organization: &str, id: Uuid, from: &str, to: &str) -> Result<bool, sqlx::Error> {
        Ok(sqlx::query("UPDATE hosting_move_recipient SET state=$4, changed_at=clock_timestamp() WHERE organization=$1 AND id=$2 AND state=$3").bind(organization).bind(id).bind(from).bind(to).execute(self.db).await?.rows_affected() == 1)
    }

    async fn finish(&self, moved: &Move) -> Result<(), Stopped> {
        let mut tx = self.begun(moved).await?;
        self.stepped(&mut tx, moved, Step::Done, moved.fence, ", ended_at=clock_timestamp()").await?;
        audit_of(&mut *tx, &moved.moving.organization, OPERATOR, "hosting.move.done", Some(moved.moving.domain), "success", None).await?;
        self.reached()?;
        tx.commit().await?;
        Ok(())
    }

    /// Where a move is, with the length of its hold and the recipients the operator has to decide about.
    pub async fn outcome(&self, organization: &str, id: Uuid) -> Result<Outcome, Stopped> {
        let step = self.read(organization, id).await?.step;
        let held: Option<i64> = sqlx::query_scalar("SELECT (extract(epoch FROM opened_at-held_at)*1000)::bigint FROM hosting_move WHERE organization=$1 AND id=$2").bind(organization).bind(id).fetch_one(self.db).await?;
        let carried: i64 = sqlx::query_scalar("SELECT count(*) FROM hosting_move_recipient WHERE organization=$1 AND move_id=$2 AND state='carried'").bind(organization).bind(id).fetch_one(self.db).await?;
        let of = |state| sqlx::query_scalar("SELECT id FROM hosting_move_recipient WHERE organization=$1 AND move_id=$2 AND state=$3 ORDER BY arrived,queue_id,id").bind(organization).bind(id).bind(state).fetch_all(self.db);
        let (unknown, pending) = (of("unknown").await?, of("pending").await?);
        Ok(Outcome { step, held, carried: usize::try_from(carried).unwrap_or_default(), unknown, pending })
    }
}

/// Whether the organization has a change that an engine did not confirm.
async fn unsettled(db: &mut sqlx::PgConnection, organization: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT FROM hosting_intent WHERE organization=$1 AND state='pending') OR EXISTS (SELECT FROM hosting_revision WHERE organization=$1 AND state IN ('target','pending'))")
        .bind(organization).fetch_one(db).await
}
