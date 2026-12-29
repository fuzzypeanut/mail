//! Mail's own client on a hosted mailbox (PRD 0093 E-11, piece 8c-15): the account a member reads and sends with,
//! made from the mailbox by the hosting layer instead of from a password somebody types.
//!
//! - **Who.** The administrator whom Authorization admitted to manage the organization's hosting (`Admitted`), as for
//!   every change of this layer. A member's own request makes no proof that an engine is asked with, so a member does
//!   not connect a mailbox themselves. Provisional: see the PRD, piece 8c-15.
//! - **For whom.** The member the mailbox was created for, and nobody else: the account's owner is the mailbox's
//!   member and its identifier is the mailbox's. Those are the identifiers the credential is sealed under, so the
//!   sealed secret opens as that account's credential and as no other's. Nobody is shown the secret.
//! - **Where.** Where the engine says the mailbox is served (`imap_access`), and only if the operator's document of
//!   approved destinations has a provider with exactly that IMAP endpoint. Its SMTP endpoint is the submission the
//!   operator stated for it. Selecting an engine approves nothing. Provisional.
//! - **One change.** The credential, the account row, the intent and the audit record are committed together, and
//!   only then is the engine told the secret. A credential the engine does not take is withdrawn as always, and an
//!   account that this request made goes with it.
//! - **When access ends.** `follow` keeps every such account in step with Mail's own tables: a mailbox or domain that
//!   is disabled or removed, or a mailbox without a credential in use, stops its account (status `disabled`, with the
//!   reason as its code), in the transaction that commits the change, before the engine is asked. The workers claim no
//!   disabled account, and no connection is opened for one. The reason is about the member's own mailbox and is read
//!   by the account's organization and identifiers only.

use sqlx::PgExecutor;
use uuid::Uuid;
use crate::engine::{CredentialId, MailboxId, Refusal};
use crate::net::{Endpoint, Policy, Provider, Security};
use super::{audit, generated, hash_of, taken_error, Admitted, Changed, Hosting, Kind, Refused, Revoked, SCHEME};

/// The most accounts a member has (`accounts::create` has the same limit).
const ACCOUNTS_MOST: i64 = 20;

/// The codes a stopped account says why with.
pub const MAILBOX_REMOVED: &str = "HOSTED_MAILBOX_REMOVED";
pub const MAILBOX_DISABLED: &str = "HOSTED_MAILBOX_DISABLED";
pub const CREDENTIAL_REVOKED: &str = "HOSTED_CREDENTIAL_REVOKED";
/// The mailbox's domain has no open writer: it is being moved (`moves`). Nothing Mail does for an account runs then.
pub const DOMAIN_MOVING: &str = "HOSTED_DOMAIN_MOVING";
/// The account waits for a change of the mailbox that the engine does not have in force yet.
pub const CHANGE_PENDING: &str = "HOSTED_CHANGE_PENDING";

/// What was connected: the account (its identifier is the mailbox's), its member, the credential and its revision.
#[derive(Debug, PartialEq, Eq)]
pub struct Connected { pub account: Uuid, pub member: Uuid, pub credential: CredentialId, pub change: Changed }

/// Why no account was connected. Nothing was written, or what was written was taken back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotConnected {
    /// As for every operation of the layer.
    Refused(Refused),
    /// The operator's document approves no provider at the endpoint the engine serves the mailbox at.
    NotApproved,
}
impl From<Refused> for NotConnected { fn from(refused: Refused) -> NotConnected { NotConnected::Refused(refused) } }
impl From<Refusal> for NotConnected { fn from(refusal: Refusal) -> NotConnected { NotConnected::Refused(refusal.into()) } }
impl From<sqlx::Error> for NotConnected { fn from(error: sqlx::Error) -> NotConnected { NotConnected::Refused(error.into()) } }

/// Why an account of a hosted mailbox is stopped, for the rows `m` (hosted_mailbox) and `d` (its hosted_domain); NULL
/// if it is not. A credential that is revoked is not in use from the commit of its revocation, confirmed or not.
const REASON: &str = "CASE WHEN m.removed_at IS NOT NULL OR d.removed_at IS NOT NULL THEN 'HOSTED_MAILBOX_REMOVED'
    WHEN m.disabled OR d.disabled THEN 'HOSTED_MAILBOX_DISABLED'
    WHEN NOT EXISTS (SELECT FROM hosted_credential c WHERE c.organization=m.organization AND c.mailbox_id=m.id AND c.revoked_at IS NULL) THEN 'HOSTED_CREDENTIAL_REVOKED'
    WHEN EXISTS (SELECT FROM hosting_place p WHERE p.organization=m.organization AND p.domain_id=m.domain_id AND p.writer AND NOT p.open)
      OR EXISTS (SELECT FROM hosting_move v WHERE v.organization=m.organization AND v.domain_id=m.domain_id AND v.step IN ('opening','cancelling')) THEN 'HOSTED_DOMAIN_MOVING' END";

/// Brings the accounts of an organization's hosted mailboxes in step with its hosting tables. An account whose
/// mailbox gives no access is disabled with the reason, loses a synchronization it holds, and asks for none; one that
/// was stopped for such a reason and has access again is connected and synchronizes, but only once the organization's
/// newest revision is in force at the engine: Mail's tables say what shall be, and a client that goes on before the
/// engine has it meets the programs of the revision before (a message sent then was refused for good by a transport
/// that did not know the restored mailbox yet). Taking access away does not wait. Any other account, and an
/// account disabled for another reason, is not touched. The number of accounts changed.
pub(super) async fn follow(db: impl PgExecutor<'_>, organization: &str) -> Result<u64, sqlx::Error> {
    let statement = format!("UPDATE account a SET status=CASE WHEN r.reason IS NULL THEN 'connected' ELSE 'disabled' END, status_code=r.reason,
            sync_requested=(r.reason IS NULL), sync_claim=CASE WHEN r.reason IS NULL THEN a.sync_claim END,
            sync_lease_until=CASE WHEN r.reason IS NULL THEN a.sync_lease_until END
        FROM (SELECT m.organization, m.id, m.account, {REASON} AS reason FROM hosted_mailbox m
            JOIN hosted_domain d ON d.organization=m.organization AND d.id=m.domain_id WHERE m.organization=$1) r
        WHERE a.organization=$1 AND a.organization=r.organization AND a.id=r.id AND a.actor=r.account
          AND ((r.reason IS NOT NULL AND (a.status<>'disabled' OR a.status_code IS DISTINCT FROM r.reason))
            OR (r.reason IS NULL AND a.status='disabled' AND a.status_code IN ('HOSTED_MAILBOX_REMOVED','HOSTED_MAILBOX_DISABLED','HOSTED_CREDENTIAL_REVOKED','HOSTED_DOMAIN_MOVING','HOSTED_CHANGE_PENDING')
                AND (SELECT v.state FROM hosting_revision v WHERE v.organization=$1 AND v.state<>'refused' ORDER BY v.revision DESC LIMIT 1)='active'))");
    Ok(sqlx::query(&statement).bind(organization).execute(db).await?.rows_affected())
}

/// After a move: the accounts of the domain's mailboxes reach them where the operator approved it for the installation
/// that writes the domain now. The user name and the secret stay what they are.
pub(super) async fn served_at(db: impl PgExecutor<'_>, organization: &str, domain: Uuid, provider: &Provider) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query("UPDATE account a SET provider=$3, imap_host=$4, imap_port=$5, imap_security=$6, smtp_host=$7, smtp_port=$8, smtp_security=$9, revision=a.revision+1
        FROM hosted_mailbox m WHERE m.organization=$1 AND m.domain_id=$2 AND a.organization=m.organization AND a.id=m.id AND a.actor=m.account")
        .bind(organization).bind(domain).bind(&provider.id)
        .bind(&provider.imap.host).bind(i32::from(provider.imap.port)).bind(provider.imap.security.as_str())
        .bind(&provider.smtp.host).bind(i32::from(provider.smtp.port)).bind(provider.smtp.security.as_str()).execute(db).await?.rows_affected())
}

/// Whether the account is one of a hosted mailbox: the mailbox with the account's identifier, of its organization,
/// made for its owner. Removed mailboxes count: their account stays what it was.
pub async fn hosted(db: impl PgExecutor<'_>, organization: &str, actor: Uuid, account: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT FROM hosted_mailbox WHERE organization=$1 AND id=$2 AND account=$3)")
        .bind(organization).bind(account).bind(actor).fetch_one(db).await
}

impl<'a> Hosting<'a> {
    /// The same as `follow`, after the engine's answer to a change was recorded: a change that was taken back gives
    /// its account back, and a credential that was withdrawn stops it. A failure here stops nothing that the change's
    /// own transaction did not stop already, and the next change of the organization repeats it.
    pub(super) async fn followed(&self, organization: &str) { let _ = follow(self.db, organization).await; }

    /// Revokes what gives access to a mailbox: its credential in use, and any whose revocation the engine has not
    /// confirmed yet, each by `credential_revoke` and its rules. A mailbox with nothing left to revoke is a conflict.
    /// The revision is the last revocation's; confirmed only if the engine confirmed every one.
    pub async fn access_revoke(&self, who: &'a Admitted, mailbox: Uuid) -> Result<Revoked, Refused> {
        self.engine()?;
        who.proof.admits(who.proof.scope())?;
        let known: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM hosted_mailbox WHERE organization=$1 AND id=$2 AND removed_at IS NULL)")
            .bind(who.proof.organization()).bind(mailbox).fetch_one(self.db).await?;
        if !known { return Err(Refusal::NotFound.into()) }
        let open: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM hosted_credential WHERE organization=$1 AND mailbox_id=$2 AND confirmed_at IS NULL ORDER BY issued_at, id")
            .bind(who.proof.organization()).bind(mailbox).fetch_all(self.db).await?;
        let mut result = None;
        for credential in open {
            let revoked = self.credential_revoke(who, mailbox, credential).await?;
            result = Some(Revoked { confirmed: revoked.confirmed && result.is_none_or(|before: Revoked| before.confirmed), revision: revoked.revision });
        }
        result.ok_or(Refusal::Conflict.into())
    }

    /// Connects Mail's own client to a hosted mailbox, for the mailbox's member: issues the mailbox's credential and
    /// keeps it sealed in the member's account, which it makes, or renews if the member has it already. A mailbox
    /// with a credential in use is a conflict: that secret is sealed elsewhere or lost, and is revoked first.
    pub async fn account_connect(&self, who: &'a Admitted, mailbox: Uuid, policy: &Policy) -> Result<Connected, NotConnected> {
        let engine = self.engine()?;
        who.proof.admits(who.proof.scope())?;
        // An older change is told first: with a restoration that the engine has not heard of, it would refuse as disabled
        // what Mail's tables say is not, on every attempt. If it can not be told now, that is the answer.
        self.told_first(who).await?;
        // Where the engine serves the mailbox, and whether the operator approved that destination. Asked before
        // anything is opened: no transaction is held across the question.
        let access = engine.imap_access(&who.proof, MailboxId(mailbox)).await?;
        let served = Endpoint { host: access.host.clone(), port: access.port, security: if access.tls { Security::Tls } else { Security::Starttls } };
        let provider = policy.serving(&served).ok_or(NotConnected::NotApproved)?;
        policy.admit(&provider.id, &provider.imap).map_err(|_| NotConnected::NotApproved)?;
        policy.admit(&provider.id, &provider.smtp).map_err(|_| NotConnected::NotApproved)?;
        let sent_copy = provider.sent_copy.as_deref().unwrap_or("append");
        if !matches!(sent_copy, "append" | "server") || access.username.is_empty() { return Err(Refusal::Invalid.into()) }

        let mut open = self.open(who, true).await?;
        let organization = open.checked.organization();
        let (member, disabled) = open.mailbox(mailbox).await?;
        if disabled { return Err(Refusal::Disabled.into()) }
        let address: String = sqlx::query_scalar("SELECT m.local_part || '@' || d.name FROM hosted_mailbox m
            JOIN hosted_domain d ON d.organization=m.organization AND d.id=m.domain_id WHERE m.organization=$1 AND m.id=$2")
            .bind(organization).bind(mailbox).fetch_one(&mut *open.tx).await?;
        let existing: Option<(String, Uuid)> = sqlx::query_as("SELECT organization, actor FROM account WHERE id=$1 FOR UPDATE").bind(mailbox).fetch_optional(&mut *open.tx).await?;
        // An account with this identifier that is not this member's own is not written over. Identifiers are random.
        if existing.as_ref().is_some_and(|(of, owner)| of != organization || *owner != member) { return Err(Refusal::Conflict.into()) }
        if existing.is_none() {
            let held: i64 = sqlx::query_scalar("SELECT count(*) FROM account WHERE organization=$1 AND actor=$2").bind(organization).bind(member).fetch_one(&mut *open.tx).await?;
            if held >= ACCOUNTS_MOST { return Err(Refusal::Conflict.into()) }
        }

        let (secret, salt) = generated()?;
        let (secret, hash) = hash_of(secret, salt).await?;
        let credential = CredentialId(Uuid::new_v4());
        sqlx::query("INSERT INTO hosted_credential (organization,id,mailbox_id,scheme,hash,issued_by) VALUES ($1,$2,$3,$4,$5,$6)")
            .bind(organization).bind(credential.0).bind(mailbox).bind(SCHEME).bind(&hash).bind(open.checked.actor())
            .execute(&mut *open.tx).await.map_err(taken_error)?;
        let sealed = self.sealer.seal(secret.expose(), organization, member, mailbox).map_err(|_| Refused::Because(Refusal::Unavailable))?;
        // The account waits until the engine has the credential in force (`follow`, after the change is settled): a
        // worker that took it at this commit would sign in with a secret the engine does not know yet.
        let written = if existing.is_some() {
            sqlx::query("UPDATE account SET provider=$4, imap_host=$5, imap_port=$6, imap_security=$7, smtp_host=$8, smtp_port=$9, smtp_security=$10, username=$11,
                sealed_credential=$12, status='disabled', status_code='HOSTED_CHANGE_PENDING', sync_requested=false, revision=revision+1 WHERE organization=$1 AND actor=$2 AND id=$3")
                .bind(organization).bind(member).bind(mailbox).bind(&provider.id)
                .bind(&provider.imap.host).bind(i32::from(provider.imap.port)).bind(provider.imap.security.as_str())
                .bind(&provider.smtp.host).bind(i32::from(provider.smtp.port)).bind(provider.smtp.security.as_str())
                .bind(&access.username).bind(&sealed).execute(&mut *open.tx).await?
        } else {
            // The member may hold the address as an account of another kind already: that one is not replaced.
            sqlx::query("INSERT INTO account (organization,actor,id,display_name,email,provider,imap_host,imap_port,imap_security,smtp_host,smtp_port,smtp_security,
                username,sealed_credential,sent_copy,status,status_code,sync_requested) VALUES ($1,$2,$3,$4,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,'disabled','HOSTED_CHANGE_PENDING',false) ON CONFLICT (organization,actor,email) DO NOTHING")
                .bind(organization).bind(member).bind(mailbox).bind(&address).bind(&provider.id)
                .bind(&provider.imap.host).bind(i32::from(provider.imap.port)).bind(provider.imap.security.as_str())
                .bind(&provider.smtp.host).bind(i32::from(provider.smtp.port)).bind(provider.smtp.security.as_str())
                .bind(&access.username).bind(&sealed).bind(sent_copy).execute(&mut *open.tx).await?
        };
        if written.rows_affected() != 1 { return Err(Refusal::Conflict.into()) }
        let intent = open.intend(Kind::CredentialIssue, credential.0, Some(mailbox), false).await?;
        audit(&mut *open.tx, open.checked, "hosting.account.connect", Some(mailbox), "success", Some(intent.revision)).await?;
        let organization = organization.to_owned();
        match self.told(open, intent, Some(&secret)).await {
            Ok(change) => {
                // After the commit, and not part of the answer: a new secret also resumes the searches for Sent copies
                // that the old one's refusal paused. If that fails here, the account's next synchronization that
                // succeeds does it (`sync::finish`), and the mailbox is connected all the same.
                if existing.is_some() && crate::send::restart_reconciliation(self.db, mailbox).await.is_err() {
                    eprintln!("mail hosting: the Sent-copy searches of a connected mailbox were not restarted");
                }
                Ok(Connected { account: mailbox, member, credential, change })
            }
            Err(refused) => {
                // An error is not always a refusal. Nothing may be committed (then nothing is here to clean up); the
                // engine may have refused and Mail withdrawn the credential (definite: its row says revoked); or the
                // intent is committed and its outcome is not known to Mail yet: the engine was not asked, or took the
                // secret and Mail did not record it. Only the durable row decides. Withdrawn: an account that only
                // this request made holds a secret for nothing, and goes; one the member had before stays, stopped
                // (`follow`). Not known: the account stays as committed, waiting, with the secret the engine may have. The
                // reconciler settles the intent, always by withdrawing (an intent holds no secret to offer again), and
                // `follow` then stops the account; connecting again settles it first and renews the account.
                let withdrawn: Option<bool> = sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM hosted_credential WHERE organization=$1 AND id=$2")
                    .bind(&organization).bind(credential.0).fetch_optional(self.db).await.unwrap_or(Some(false));
                if existing.is_none() && withdrawn == Some(true) {
                    let _ = sqlx::query("DELETE FROM account WHERE organization=$1 AND actor=$2 AND id=$3").bind(&organization).bind(member).bind(mailbox).execute(self.db).await;
                }
                Err(refused.into())
            }
        }
    }
}
