//! After a restore (PRD 0093, E-22): what the transport holds back, and whether Mail and the store know the same
//! mailboxes. For the operator, by a command of the Mail binary (`fp-mail engine-restored`,
//! `fp-mail engine-release REVIEW`); no route leads here and the engine interface does not change.
//!
//! The transport's agent puts whatever is in the queue on hold before the transport starts for the first time with an
//! empty revision volume (`agent/main.rs`, `HOLD`). A backup cannot know what was delivered after it was taken, so the
//! release is the operator's decision, about the list they read: the list is named by its content (`wire::reviewed`),
//! the release carries that name, and Mail and the agent each refuse it when what is on hold is not that list any
//! more. Only the transport's queue holds the state.

use serde::Serialize;
use std::collections::BTreeMap;
use super::*;

/// Who a held message is from or for. A hosted mailbox, removed or not, is named with its organization and its address,
/// by its identifier in the queue and never by the address: an address may have changed hands. A sender or recipient
/// that the queue names by an address alone belongs to nobody here, whoever has that address now.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Party { pub address: String, #[serde(skip_serializing_if = "Option::is_none")] pub organization: Option<String>, #[serde(skip_serializing_if = "Option::is_none")] pub mailbox: Option<Uuid> }
/// `message` is the transport's own queue identifier, `arrived` in seconds of the day's clock.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct HeldMessage { pub message: String, pub arrived: i64, pub sender: Party, pub recipients: Vec<Party> }
/// A mailbox on one side only. `removed`: Mail knows it, as one that was removed. A directory whose name is not a
/// mailbox of Mail's making is listed by that name alone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AtTheStoreOnly { pub directory: String, pub removed: bool }
/// Mail has the mailbox and the store has no directory for it: it is lost, or it was never used (the store makes the
/// directory with the first message or sign-in). Mail cannot tell which, and says so by listing it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct InMailOnly { pub organization: String, pub mailbox: Uuid, pub address: String }
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Restored {
    /// Names exactly what is held here: what the operator gives to `engine-release`.
    pub review: String, pub held: Vec<HeldMessage>, pub at_the_store_only: Vec<AtTheStoreOnly>, pub in_mail_only: Vec<InMailOnly> }

/// A mailbox as Mail's tables have it, removed ones included.
struct Known { organization: String, address: String, removed: bool }

const WAIT: Duration = Duration::from_secs(90);
/// The domains of the transport's own names for hosted mailboxes (`render`): `MAILBOX@mailbox.invalid` for one that
/// receives, and `MAILBOX@sender.mailbox.invalid` for the one that sent the message.
const INTERNAL: &str = "@mailbox.invalid";
const SENDER: &str = "@sender.mailbox.invalid";
/// Who an audit record of an operator's command names: no member.
const OPERATOR: Uuid = Uuid::nil();
/// Why a release was not made, or not shown to be made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotReleased {
    /// What is on hold is not what was reviewed. Nothing was released.
    Changed,
    /// The engine or Mail's database did not answer before the release was asked for. Nothing was released.
    Unavailable,
    /// The transport's agent had too many requests about the queue and did not begin this one. Nothing was released.
    Busy,
    /// The release was asked for and its result is not known or could not be recorded: some or all may be released.
    Unknown,
}
const RELEASED: &str = "hosting.queue.release";

fn compared(known: &BTreeMap<Uuid, Known>, held: Vec<wire::Waiting>, directories: Vec<String>) -> Restored {
    let review = wire::reviewed(&held);
    let party = |address: String| {
        let mailbox = address.strip_suffix(SENDER).or_else(|| address.strip_suffix(INTERNAL)).and_then(|id| id.parse::<Uuid>().ok());
        match mailbox.and_then(|id| known.get(&id).map(|found| (id, found))) {
            Some((id, found)) => Party { address: found.address.clone(), organization: Some(found.organization.clone()), mailbox: Some(id) },
            None => Party { address, organization: None, mailbox },
        }
    };
    let held = held.into_iter().map(|one| HeldMessage { message: one.message, arrived: one.arrived, sender: party(one.sender), recipients: one.recipients.into_iter().map(party).collect() }).collect();
    // A directory is a mailbox's only below that mailbox's own organization.
    let of = |directory: &str| directory.split_once('/').and_then(|(organization, id)| { let id = id.parse::<Uuid>().ok()?; known.get(&id).filter(|found| found.organization == organization && directory.ends_with(&id.to_string())).map(|found| (id, found)) });
    let there: std::collections::BTreeSet<Uuid> = directories.iter().filter_map(|directory| of(directory).map(|(id, _)| id)).collect();
    let at_the_store_only = directories.into_iter().filter_map(|directory| match of(&directory) { Some((_, found)) if !found.removed => None, found => { let removed = found.is_some(); Some(AtTheStoreOnly { directory, removed }) } }).collect();
    let in_mail_only = known.iter().filter(|(id, found)| !found.removed && !there.contains(id)).map(|(id, found)| InMailOnly { organization: found.organization.clone(), mailbox: *id, address: found.address.clone() }).collect();
    Restored { review, held, at_the_store_only, in_mail_only }
}

impl EngineA {
    async fn every_mailbox(&self) -> Result<BTreeMap<Uuid, Known>, Refusal> {
        let db = self.source.get().ok_or(Refusal::Unavailable)?;
        let rows: Vec<(Uuid, String, String, bool)> = sqlx::query_as("SELECT m.id, m.organization, m.local_part || '@' || d.name, m.removed_at IS NOT NULL FROM hosted_mailbox m
            JOIN hosted_domain d ON d.organization=m.organization AND d.id=m.domain_id").fetch_all(db).await.map_err(|_| Refusal::Unavailable)?;
        Ok(rows.into_iter().map(|(id, organization, address, removed)| (id, Known { organization, address, removed })).collect())
    }

    /// What the transport holds back and the mailboxes that only one side has. Changes nothing. It needs a running
    /// transport, so Mail has put a revision in force by then.
    pub async fn restored(&self) -> Result<Restored, Refusal> {
        let known = self.every_mailbox().await?;
        let held = self.binding.ask(Program::Postfix, &Request::Held {}, WAIT).await.filter(|answer| answer.refused.is_none()).and_then(|answer| answer.held).ok_or(Refusal::Unavailable)?;
        let directories = self.binding.ask(Program::Dovecot, &Request::Mailboxes {}, WAIT).await.filter(|answer| answer.refused.is_none()).and_then(|answer| answer.mailboxes).ok_or(Refusal::Unavailable)?;
        Ok(compared(&known, held, directories))
    }

    /// The operator releases what they reviewed: the held messages that `review` names, each to its outstanding
    /// recipients only. If anything is on hold that was not reviewed, or anything reviewed is not on hold any more,
    /// nothing is released. The agent looks again when it is asked, and releases by queue identifier.
    ///
    /// Before the transport is asked, and again with the result, the release is recorded for the installation
    /// (`hosting_operator_audit`), whoever the messages belong to and also when they belong to nobody Mail knows, and
    /// for each organization that has a mailbox among the senders and recipients (`mail_audit`): identifiers, a number
    /// and the kind of change, no address and nothing of a message. Without the first records nothing is released.
    pub async fn release_held(&self, review: &str) -> Result<Restored, NotReleased> {
        let listed = self.restored().await.map_err(|_| NotReleased::Unavailable)?;
        if listed.review != review { return Err(NotReleased::Changed) }
        let db = self.source.get().ok_or(NotReleased::Unavailable)?;
        let organizations: std::collections::BTreeSet<String> = listed.held.iter().flat_map(|one| one.recipients.iter().chain([&one.sender])).filter_map(|party| party.organization.clone()).collect();
        let (operation, messages) = (Uuid::new_v4(), listed.held.len() as i64);
        let audit = |outcome: &'static str| { let organizations = organizations.clone(); async move {
            let mut tx = db.begin().await?;
            sqlx::query("INSERT INTO hosting_operator_audit (operation,action,review,messages,outcome) VALUES ($1,$2,$3,$4,$5)").bind(operation).bind(RELEASED).bind(review).bind(messages).bind(outcome).execute(&mut *tx).await?;
            for organization in &organizations {
                sqlx::query("INSERT INTO mail_audit (organization,actor,action,target,outcome) VALUES ($1,$2,$3,$4,$5)").bind(organization).bind(OPERATOR).bind(RELEASED).bind(operation).bind(outcome).execute(&mut *tx).await?;
            }
            tx.commit().await
        } };
        audit("intent").await.map_err(|_| NotReleased::Unavailable)?;
        let answer = self.binding.ask(Program::Postfix, &Request::Release { review: review.to_owned() }, WAIT).await;
        // Only the agent's own word that the queue was another one, or that it did not begin, says that nothing was released. A failure may have
        // come after a part of them, and no answer after all of them. The list says, and nothing is released twice.
        let (outcome, result) = match answer.map(|answer| answer.refused) {
            Some(None) => ("success", Ok(())),
            Some(Some(wire::Why::NotReviewed)) => ("refused", Err(NotReleased::Changed)),
            Some(Some(wire::Why::Busy)) => ("refused", Err(NotReleased::Busy)),
            _ => ("unknown", Err(NotReleased::Unknown)),
        };
        let recorded = audit(outcome).await;
        result?;
        recorded.map_err(|_| NotReleased::Unknown)?;
        Ok(listed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_held_is_named_by_mails_own_names_and_a_mailbox_on_one_side_only_is_listed() {
        let id = |last: u8| Uuid::from_bytes([10, 0, 0, 0, 0, 0, 64, 0, 128, 0, 0, 0, 0, 0, 0, last]);
        let known = BTreeMap::from([(id(1), "org-a", "both@a.test", false), (id(2), "org-a", "lost@a.test", false), (id(3), "org-b", "gone@b.test", true), (id(4), "org-b", "moved@b.test", false)]
            .map(|(id, organization, address, removed)| (id, Known { organization: organization.into(), address: address.into(), removed })));
        let held = vec![wire::Waiting { message: "4B1".into(), arrived: 7, sender: format!("{}{SENDER}", id(3)), recipients: vec![format!("{}{INTERNAL}", id(1)), "someone@peer.test".into(), format!("{}{INTERNAL}", id(9))] }];
        let directories = vec![format!("org-a/{}", id(1)), format!("org-a/{}", id(4)), format!("org-b/{}", id(3)), "org-b/notes".into()];
        let found = compared(&known, held, directories);
        assert_eq!((INTERNAL, SENDER), (&format!("@{}", super::super::render::INTERNAL_DOMAIN)[..], &format!("@{}", super::super::render::SENDER_DOMAIN)[..]));
        // The sender is a mailbox that was removed: still its organization's. An address alone is nobody's.
        assert_eq!(found.held[0].sender, Party { address: "gone@b.test".into(), organization: Some("org-b".into()), mailbox: Some(id(3)) });
        assert_eq!(compared(&known, vec![wire::Waiting { message: "4B1".into(), arrived: 7, sender: "both@a.test".into(), recipients: vec!["lost@a.test".into()] }], vec![]).held[0], HeldMessage { message: "4B1".into(), arrived: 7,
            sender: Party { address: "both@a.test".into(), organization: None, mailbox: None }, recipients: vec![Party { address: "lost@a.test".into(), organization: None, mailbox: None }] });
        assert_eq!(found.held[0].recipients, [
            Party { address: "both@a.test".into(), organization: Some("org-a".into()), mailbox: Some(id(1)) },
            Party { address: "someone@peer.test".into(), organization: None, mailbox: None },
            Party { address: format!("{}{INTERNAL}", id(9)), organization: None, mailbox: Some(id(9)) }]);
        // A directory below another organization is not that mailbox's.
        assert_eq!(found.at_the_store_only, [AtTheStoreOnly { directory: format!("org-a/{}", id(4)), removed: false }, AtTheStoreOnly { directory: format!("org-b/{}", id(3)), removed: true }, AtTheStoreOnly { directory: "org-b/notes".into(), removed: false }]);
        assert_eq!(found.in_mail_only.iter().map(|one| one.address.as_str()).collect::<Vec<_>>(), ["lost@a.test", "moved@b.test"]);
    }
}
