//! Engine A (PRD 0093): pinned Postfix, Dovecot CE and Rspamd containers that only Mail configures.
//!
//! Only the configuration renderer exists (order step 8, piece 8b). There is no agent, no revision switching and no
//! `Engine` adapter yet, so nothing in Mail calls this and Engine A still can not be selected.
pub mod render;
