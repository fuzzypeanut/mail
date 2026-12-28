//! Proof that platform Authorization admitted a request to manage mail hosting (PRD 0093, "Security"; E-15).
//!
//! A proof is the record of one successful decision: for the hosting permission, for one scope (an organization, or the
//! whole server) and for the request that was checked. It is made here and nowhere else:
//!
//! - `Checked::admit` and `ServerChecked::admit` ask Authorization themselves, for the hosting permission of their scope,
//!   and make the proof from the answer. There is no way to hand them an actor, a claim or an organization.
//! - `Checked::replayed` is the same decision again, for a change that Mail committed under such a proof and has to
//!   tell the engine after a crash. It takes the hosting layer's committed intent, which only that layer can make.
//!   `ServerChecked::replayed` is the same for a change of the server's own values: it takes the server's committed
//!   intent, which that layer writes only in a change it opened with the server's proof, and covers the server only.
//! - The fields are private to this module, so no other code can write a proof down, copy one into another scope or
//!   change one. The constructors for tests are compiled for tests only.
//!
//! A proof says what it covers (`covers`, `admits`). The hosting layer and an engine check it against the organization
//! of whatever they are about to read or change, and a proof for one scope is refused for every other: an organization's
//! proof for another organization and for the server, and the server's proof for any organization. The two scopes are
//! also two types, so an operation of the whole server can not even be called with an organization's proof.
//!
//! Provisional: which platform permission lets an administrator manage hosting is not decided (platform issue 179). Until
//! it is, the permission is the most restrictive one Mail has for each scope, the settings permission of that level,
//! checked together with the delegation as `settings::permitted` does. No route, screen, setting or listener uses this.

use axum::http::HeaderMap;
use fuzzypeanut_sdk::SettingsPermission;
use uuid::Uuid;
use crate::{App, Fault, hosting, settings};
use super::Refusal;

/// What a proof covers, and what an operation acts on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope<'a> { Organization(&'a str), Server }

/// One change of the hosting layer, as an engine is told of it: the identifier of the committed intent, which is random
/// and says nothing, and a hash that stands for what is asked (the organization, the kind of change, its target and the
/// content Mail wants after it). An engine remembers the operations it applied by these two. Asked again for the same
/// identifier with the same hash, it has applied that change already and says so; the same identifier with another
/// hash, or for another organization, is not that change and is refused. Without one, nothing is ever a repetition.
/// A change of the server's own values is named the same way, by the server's intent, and belongs to no organization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Intended { pub id: Uuid, pub content: [u8; 32] }

/// Proof that Authorization admitted this request to manage hosting for one organization.
pub struct Checked { organization: String, actor: Uuid, permission: SettingsPermission, intended: Option<Intended> }
impl Checked {
    /// Provisional: the permission that admits managing an organization's hosting.
    pub const PERMISSION: SettingsPermission = SettingsPermission::Organization;

    /// Asks Authorization, for this request only, and is the proof of its answer. The organization is the one the
    /// decision was made for, never one the request names elsewhere.
    pub async fn admit(app: &App, headers: &HeaderMap) -> Result<Checked, Fault> {
        let admitted = settings::permitted(app, headers, Checked::PERMISSION, None).await?;
        Ok(Checked { organization: admitted.organization, actor: admitted.id, permission: Checked::PERMISSION, intended: None })
    }
    /// The proof under which a committed intent of the hosting layer is told to the engine again (`hosting::Intent`).
    /// The intent is the durable record of a decision made by `admit`: the hosting layer writes one only in a change it
    /// opened with that proof, and only that layer can make the value this takes. The proof is for the intent's own
    /// organization and administrator, and for that one change (`intended`), and for nothing else.
    pub fn replayed(intent: &hosting::Intent) -> Checked {
        Checked { organization: intent.organization().to_owned(), actor: intent.actor(), permission: Checked::PERMISSION, intended: Some(intent.intended()) }
    }
    #[cfg(test)]
    pub fn synthetic(organization: &str, actor: Uuid) -> Checked { Checked { organization: organization.to_owned(), actor, permission: Checked::PERMISSION, intended: None } }
    /// For tests of an engine: a proof that names one operation, as the hosting layer's does.
    #[cfg(test)]
    pub fn operating(organization: &str, actor: Uuid, intended: Intended) -> Checked { Checked { intended: Some(intended), ..Checked::synthetic(organization, actor) } }

    /// The one change this proof is for, if the hosting layer made it from a committed intent.
    pub fn intended(&self) -> Option<Intended> { self.intended }

    pub fn organization(&self) -> &str { &self.organization }
    pub fn actor(&self) -> Uuid { self.actor }
    pub fn permission(&self) -> SettingsPermission { self.permission }
    pub fn scope(&self) -> Scope<'_> { Scope::Organization(&self.organization) }
    /// Whether this proof is for exactly that scope. An organization's proof covers no other organization and never the server.
    pub fn covers(&self, scope: Scope<'_>) -> bool { self.permission == Checked::PERMISSION && !self.organization.is_empty() && scope == self.scope() }
    /// The same as a refusal: what is outside the proof's scope is not found, as if it did not exist.
    pub fn admits(&self, scope: Scope<'_>) -> Result<(), Refusal> { if self.covers(scope) { Ok(()) } else { Err(Refusal::NotFound) } }
}

/// Proof that Authorization admitted this request to manage hosting for the whole server.
///
/// `organization` is the administrator's own, as Authorization gave it. It is what the audit record of a change of the
/// server is kept under, and it is not what the proof covers: the proof covers the server and no organization.
pub struct ServerChecked { actor: Uuid, organization: String, permission: SettingsPermission, intended: Option<Intended> }
impl ServerChecked {
    /// Provisional: the permission that admits managing the server's hosting.
    pub const PERMISSION: SettingsPermission = SettingsPermission::Server;

    /// Asks Authorization for the server's permission, for this request only, and is the proof of its answer.
    pub async fn admit(app: &App, headers: &HeaderMap) -> Result<ServerChecked, Fault> {
        let admitted = settings::permitted(app, headers, ServerChecked::PERMISSION, None).await?;
        Ok(ServerChecked { actor: admitted.id, organization: admitted.organization, permission: ServerChecked::PERMISSION, intended: None })
    }
    /// The proof under which a committed intent of the server is told to the engine again (`hosting::ServerIntent`).
    /// The intent is the durable record of a decision made by `admit`: the hosting layer writes one only in a change
    /// of the server that it opened with that proof, and only that layer can make the value this takes. The proof is
    /// for the server, for the intent's own administrator and for that one change (`intended`). It covers no
    /// organization: the organization it holds is the administrator's own, for the audit record only.
    pub fn replayed(intent: &hosting::ServerIntent) -> ServerChecked {
        ServerChecked { actor: intent.actor(), organization: intent.organization().to_owned(), permission: ServerChecked::PERMISSION, intended: Some(intent.intended()) }
    }
    #[cfg(test)]
    pub fn synthetic(actor: Uuid) -> ServerChecked { ServerChecked::synthetic_of("", actor) }
    #[cfg(test)]
    pub fn synthetic_of(organization: &str, actor: Uuid) -> ServerChecked { ServerChecked { actor, organization: organization.to_owned(), permission: ServerChecked::PERMISSION, intended: None } }
    /// For tests of an engine: the server's proof that names one operation, as the hosting layer's does.
    #[cfg(test)]
    pub fn operating(actor: Uuid, intended: Intended) -> ServerChecked { ServerChecked { intended: Some(intended), ..ServerChecked::synthetic(actor) } }

    /// The one change this proof is for, if the hosting layer made it from a committed intent of the server.
    pub fn intended(&self) -> Option<Intended> { self.intended }

    /// The administrator's own organization, for the audit record only.
    pub fn organization(&self) -> &str { &self.organization }

    pub fn actor(&self) -> Uuid { self.actor }
    pub fn permission(&self) -> SettingsPermission { self.permission }
    pub fn scope(&self) -> Scope<'static> { Scope::Server }
    /// Whether this proof is for exactly that scope. The server's proof covers no organization.
    pub fn covers(&self, scope: Scope<'_>) -> bool { self.permission == ServerChecked::PERMISSION && scope == Scope::Server }
    pub fn admits(&self, scope: Scope<'_>) -> Result<(), Refusal> { if self.covers(scope) { Ok(()) } else { Err(Refusal::NotFound) } }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{Address, Blocked, Domain, Engine, Entry, Mailbox, MailboxId, Reach, Sensitivity, double::Double};

    #[test]
    fn a_proof_for_one_scope_is_refused_for_every_other() {
        let (first, second, server) = (Checked::synthetic("org-first", Uuid::new_v4()), Checked::synthetic("org-second", Uuid::new_v4()), ServerChecked::synthetic(Uuid::new_v4()));
        // Its own organization, and nothing else: not another organization, not a name that only looks alike, not the server.
        assert!(first.covers(Scope::Organization("org-first")) && first.admits(first.scope()).is_ok());
        for other in ["org-second", "org-first ", "Org-First", "org-firs", "org-first-2", "", "*", "%"] {
            assert!(!first.covers(Scope::Organization(other)), "{other:?}");
            assert_eq!(first.admits(Scope::Organization(other)), Err(Refusal::NotFound), "{other:?}");
        }
        assert!(!first.covers(second.scope()) && !second.covers(first.scope()));
        assert!(!first.covers(Scope::Server) && first.admits(Scope::Server) == Err(Refusal::NotFound), "an organization's proof was taken for the server");
        // The server's proof is for the server's own operations. It is not a proof for any organization.
        assert!(server.covers(Scope::Server) && server.admits(server.scope()).is_ok());
        for organization in ["org-first", "org-second", ""] {
            assert!(!server.covers(Scope::Organization(organization)), "{organization:?}");
            assert_eq!(server.admits(Scope::Organization(organization)), Err(Refusal::NotFound));
        }
        // The server's proof for one operation is still the server's and nothing more, whatever organization its administrator is of.
        let replaying = ServerChecked { intended: Some(Intended { id: Uuid::new_v4(), content: [1; 32] }), ..ServerChecked::synthetic_of("org-first", Uuid::new_v4()) };
        assert!(replaying.covers(Scope::Server) && !replaying.covers(Scope::Organization("org-first")) && !replaying.covers(Scope::Organization("")));
        // A proof without an organization covers nothing, not even the empty name.
        assert!(!Checked::synthetic("", Uuid::new_v4()).covers(Scope::Organization("")));
        // Each proof names the permission it was given for, and they are not the same permission.
        assert_eq!((first.permission(), server.permission()), (SettingsPermission::Organization, SettingsPermission::Server));
    }

    #[tokio::test]
    async fn an_engine_refuses_a_proof_for_another_organization() {
        let double = Double::new();
        let (first, second, server) = (Checked::synthetic("org-first", Uuid::new_v4()), Checked::synthetic("org-second", Uuid::new_v4()), ServerChecked::synthetic(Uuid::new_v4()));
        let domain = Domain::parse("example.test").unwrap();
        let mailbox = Mailbox { id: MailboxId(Uuid::new_v4()), address: Address::parse("olivia@example.test").unwrap(), account: Uuid::new_v4() };
        double.domain_add(&first, &domain).await.unwrap();
        double.domain_verify(&first, &domain).await.unwrap();
        double.mailbox_create(&first, &mailbox).await.unwrap();
        // The second organization's proof finds none of it and changes none of it.
        assert_eq!(double.domain_verify(&second, &domain).await.err(), Some(Refusal::NotFound));
        assert_eq!(double.domain_disable(&second, &domain).await.err(), Some(Refusal::NotFound));
        assert_eq!(double.domain_remove(&second, &domain).await.err(), Some(Refusal::NotFound));
        assert_eq!(double.mailbox_disable(&second, mailbox.id).await.err(), Some(Refusal::NotFound));
        assert_eq!(double.mailbox_remove(&second, mailbox.id).await.err(), Some(Refusal::NotFound));
        assert_eq!(double.imap_access(&second, mailbox.id).await.err(), Some(Refusal::NotFound));
        assert_eq!(double.blocked_senders_set(Blocked::Personal(&second, mailbox.id), &[Entry::parse("pest@blocked.test").unwrap()]).await.err(), Some(Refusal::NotFound));
        assert!(double.imap_access(&first, mailbox.id).await.is_ok(), "the first organization's own proof still reaches it");
        // The server's operations take the server's proof. With an organization's proof these lines would not compile:
        // `spam_sensitivity_set` takes `&ServerChecked`, and `Reach::Server` and `Blocked::Server` hold one.
        assert!(double.spam_sensitivity_set(&server, Sensitivity::High).await.is_ok());
        assert!(double.status(Reach::Server(&server)).await.is_ok() && double.status(Reach::Organization(&first)).await.is_ok());
    }

    /// The lines of a source that are compiled outside tests: not its test module, not an item marked for tests, not a comment.
    fn compiled(source: &str) -> Vec<&str> {
        let mut lines = Vec::new();
        let mut test_only = false;
        for line in source.split("#[cfg(test)]\nmod tests {").next().unwrap_or_default().lines().map(str::trim) {
            if line == "#[cfg(test)]" { test_only = true; continue }
            if !test_only && !line.starts_with("//") { lines.push(line) }
            test_only = false;
        }
        lines
    }
    /// The names of the functions outside tests that give back a proof, in one source.
    fn makers(source: &str) -> Vec<String> {
        compiled(source).into_iter().filter(|line| ["-> Checked", "-> ServerChecked", "<Checked,", "<ServerChecked,", "-> Self", "<Self,"].iter().any(|shape| line.contains(shape)))
            .filter_map(|line| line.split("fn ").nth(1)).map(|name| name.split(['(', '<']).next().unwrap_or_default().to_owned()).collect()
    }

    #[test]
    fn a_proof_is_made_only_from_the_decision_of_authorization() {
        let own = include_str!("proof.rs");
        let outside_tests = compiled(own).join("\n");
        // The fields are private, so only this module can write a proof down. (That is what makes the rest of this test
        // a check of this one file: `Checked { .. }` anywhere else does not compile.)
        for declared in ["pub struct Checked { organization: String, actor: Uuid, permission: SettingsPermission, intended: Option<Intended> }", "pub struct ServerChecked { actor: Uuid, organization: String, permission: SettingsPermission, intended: Option<Intended> }"] {
            assert!(outside_tests.contains(declared), "{declared}");
        }
        // Nothing here derives a way to copy or build one, and nothing takes an actor, claims or a token it did not check.
        assert_eq!(outside_tests.matches("Clone").count(), 2, "only Scope and the name of an operation are copied");
        for generic in ["Actor", "Claims", "impl Default", "impl From", "Deserialize", "pub fn new", "fn after"] {
            assert!(!outside_tests.contains(generic), "a proof can be made from {generic}");
        }
        // The only makers outside tests are the two that ask Authorization themselves, and for each scope the replay
        // of an intent that was committed under such a proof, which takes nothing but that intent.
        assert_eq!(makers(own), MAKERS, "another way to make a proof");
        assert!(outside_tests.contains("pub fn replayed(intent: &hosting::Intent) -> Checked {"));
        assert!(outside_tests.contains("pub fn replayed(intent: &hosting::ServerIntent) -> ServerChecked {"));
        let layer = compiled(include_str!("../hosting/mod.rs")).join("\n");
        assert!(layer.contains("pub struct Intent { organization: String, id: Uuid, revision: i64, kind: Kind, target: Uuid, actor: Uuid, desired: Vec<u8> }"), "an intent can be written down outside the hosting layer");
        // The hosting layer makes an intent in two places: where a change opened with a proof commits one, and
        // where it reads back a row of its own table.
        assert_eq!(layer.matches("Intent { organization").count(), 3, "the declaration, the commit and the row");
        // The server's intent the same way, and it names no organization that it could be replayed for.
        assert!(layer.contains("pub struct ServerIntent { id: Uuid, revision: i64, kind: ServerKind, actor: Uuid, administrator: String, desired: Vec<u8> }"), "a server's intent can be written down outside the hosting layer");
        assert_eq!(layer.matches("ServerIntent { id").count(), 3, "the declaration, the commit and the row");
        let server_replays = layer.matches("ServerChecked::replayed(").count();
        assert_eq!(server_replays, 3, "a replay, the reconciler's status and asking again, for the server");
        assert_eq!(layer.matches("Checked::replayed(").count() - server_replays, 5, "a replay, the reconciler's status, asking again, the revocation of a credential the engine did not take, and the end of a hold whose withdrawal is not pending");
        // The last one may be of an intent whose commit failed. It was opened under a proof all the same, and the only thing it is shown for is that nothing is owed.
        assert!(layer.contains("if !pending { unfence(engine, &Checked::replayed(intent), intent, access) }"));
        for asks in ["settings::permitted(app, headers, Checked::PERMISSION, None).await?", "settings::permitted(app, headers, ServerChecked::PERMISSION, None).await?"] {
            assert_eq!(outside_tests.matches(asks).count(), 1, "{asks}");
        }
        // And no other source of the engine or the hosting layer writes one down or makes one from an actor.
        for (name, source) in [("engine/mod.rs", include_str!("mod.rs")), ("engine/double.rs", include_str!("double.rs")), ("engine/a/mod.rs", include_str!("a/mod.rs")),
            ("hosting/mod.rs", include_str!("../hosting/mod.rs")), ("settings.rs", include_str!("../settings.rs")), ("main.rs", include_str!("../main.rs"))] {
            let source = compiled(source);
            for written in ["Checked { organization", "ServerChecked { actor", "Checked::after", "ServerChecked::after", "Checked::synthetic", "ServerChecked::synthetic"] {
                assert_eq!(source.iter().filter(|line| line.contains(written)).count(), 0, "{name} makes a proof: {written}");
            }
        }
    }
    const MAKERS: [&str; 4] = ["admit", "replayed", "admit", "replayed"];
}
