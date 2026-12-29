//! Rspamd: one self-contained rspamd.conf, read from `/revision/current/rspamd/rspamd.conf`.
//!
//! The file includes nothing, so no packaged configuration takes part, and it loads none of the program's bundled
//! rule files: a check runs only if it is named here, and a result counts only if `SCORES` gives it a weight. Of the two
//! compiled-in modules in `filters`, `dkim` verifies signatures and `regexp` holds one rule, the test pattern
//! (`TEST_RULE`), and no other. Of the plugins, `spf` and `dmarc` get a section, and
//! `dkim_signing` only while a domain has a key, `settings` only while there is a mailbox. Every module that looks something up at a third party, and the
//! history, stay unconfigured. SPF, DKIM and DMARC are checked through the operator's resolver (owner decision 12).
//!
//! - The filter listens above 1023 for Postfix. The scanner behind it listens on the loopback address only. Neither
//!   reads a file a client names. There is no controller, so no web interface, no password and no history.
//! - Spam is marked with one header, which the store's script files in Junk. Nothing is refused by score.
//! - A lookup the resolver answers with a failure is scored (`SCORES`). A lookup the resolver does not answer at all
//!   is not: the message is deferred with a temporary error and the sending server tries again (`LOOKUP_SECONDS`).
//!   So the loss of the resolver files nothing in Junk. Provisional (PRD 0093, Order, step 8).
//! - The scores are Mail's own table, `SCORES`: the results of the SPF, DKIM and DMARC checks and nothing else; the test
//!   pattern has its score in its rule. It is provisional (PRD 0093, Order, step 8). No weight, rule or text of the packaged configuration is used.
//! - DMARC aggregate reports are off: the first slice sends nothing except to the synthetic peer.
//! - A signed-in member's message names the mailbox it signed in to in every From field, or it is refused with a
//!   permanent error and neither signed nor sent (`from_rule`). Provisional (PRD 0093, Order, step 8, 8d-1).
//! - Only mail from a signed-in sender is signed, for an active domain with a key, with the key an operator secret
//!   holds. The selector is the key's name.

use super::{Plan, Program, RenderError, Tree, paths, ports};
use crate::engine::Sensitivity;

/// The header the filter adds to a message it marks as spam, with the value `Yes`. The transport removes every copy a
/// sender wrote (`postfix`), and the store's script files a message that has one (`dovecot`).
pub(super) const SPAM_HEADER: &str = "X-Spam";

/// The name under which the DMARC check reports that it could not decide: its policy lookup failed, or the SPF or
/// key lookup it needed failed and nothing else passed. The check's own name for that result has no weight in the
/// pinned program's inventory, so the template gives the result a name that has one (`dmarc.symbols.dnsfail`). The
/// check that owns this name is not on, so nothing else can report under it.
pub const DMARC_UNDECIDED: &str = "ARC_DNSFAIL";

/// The group the pinned program's packaged configuration keeps these symbols in. Only the name is taken from it.
pub(super) const SCORE_GROUP: &str = "policies";

/// Mail's own score table: every symbol the filter is told to count, with its weight. A symbol that is not here has no
/// weight. A result that says nothing against a message is listed with 0, so that its check runs and the DMARC check
/// can see it. In the order they are written.
///
/// With the thresholds of `threshold` (low 10, medium 6, high 4): a failed DMARC check under a reject or quarantine
/// policy is junk at medium and high by itself, and at low only together with a hard SPF failure (reject) or with a
/// hard SPF failure and a broken signature (quarantine); a hard SPF failure alone is never junk; nothing a domain
/// does right earns a credit.
///
/// A lookup that fails counts as the worst answer it could have brought, so that a domain whose name servers do not
/// answer is never better off than one that publishes the strictest record: no SPF answer as a hard SPF failure, no
/// key for a signature as a broken signature, and a DMARC check that could not be decided (`DMARC_UNDECIDED`) as a
/// failure under a reject policy. That is for a lookup the resolver answered with a failure, which is one domain's
/// trouble. A lookup the resolver did not answer is never scored: the message is deferred (`LOOKUP_SECONDS`).
pub const SCORES: [(&str, u32); 20] = [
    (DMARC_UNDECIDED, 8),
    ("DMARC_NA", 0),
    ("DMARC_POLICY_ALLOW", 0),
    ("DMARC_POLICY_QUARANTINE", 6),
    ("DMARC_POLICY_REJECT", 8),
    ("DMARC_POLICY_SOFTFAIL", 1),
    ("R_DKIM_ALIGNED", 0),
    ("R_DKIM_ALLOW", 0),
    ("R_DKIM_NA", 0),
    ("R_DKIM_PERMFAIL", 0),
    ("R_DKIM_REJECT", 1),
    ("R_DKIM_TEMPFAIL", 1),
    ("R_SPF_ALLOW", 0),
    ("R_SPF_DNSFAIL", 3),
    ("R_SPF_FAIL", 3),
    ("R_SPF_NA", 0),
    ("R_SPF_NEUTRAL", 0),
    ("R_SPF_PERMFAIL", 0),
    ("R_SPF_PLUSALL", 0),
    ("R_SPF_SOFTFAIL", 1),
];

/// The one rule of Mail's own that reads content: the published test pattern for spam filters, the one the contract of
/// the engine interface sends (`double::SPAM_PATTERN`), is spam at every sensitivity and is filed in Junk like any
/// other. Left to itself the program refuses a message with that pattern in the session, before any score
/// (`gtube_patterns`, which is turned off for it), and nothing is refused by score here. The exact text only, in the
/// decoded text of the message's parts. Both readers of a rendered revision (`allowed`,
/// tools/parity/engine_rendered.py) take this section as it stands and refuse any other rule.
pub(super) const TEST_RULE: &str = r#"regexp {
  "FP_TEST_PATTERN" {
    re = "/XJS[*]C4JDBQADN1[.]NSBN3[*]2IDNEN[*]GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL[*]C[.]34X/{mime}";
    score = 10;
  }
}
"#;

/// What the transport answers a member whose message has another address than the mailbox's own in a From field.
pub const FROM_REFUSED: &str = "The From address is not the address of the signed-in mailbox";

/// The rule for one mailbox: a message that was submitted under its sign-in, and that has a From field which is not
/// this address, once, with or without a name before it, is refused. The transport checks the envelope sender only,
/// and the filter would sign the From field's domain, so without this a member writes in a coworker's name and the
/// signature vouches for it. The program can not compare a message with whoever signed in, so there is one rule for
/// each mailbox. It is written for a mailbox that may not sign in as well, so that a credential that is issued or
/// revoked changes nothing of the filter's part.
///
/// The pattern matches a field that is NOT the mailbox's own, and one such field is enough, wherever it stands. It is
/// asked for the field as the program decodes it: unfolded, encoded words resolved, a name with a space before the
/// colon included. Two addresses, a group, a comment, a route or an address in the name outside quotes is refused.
pub(super) fn from_rule(id: &str, address: &str) -> String {
    let exact: String = address.chars().map(|c| if matches!(c, '.' | '+') { format!("[{c}]") } else { c.to_string() }).collect();
    format!(r#"  "fp-from-{id}" {{
    user = "/^{exact}$/i";
    header {{
      "From" = "/^(?!\\s*(?:(?:\"(?:[^\"\\\\]|\\\\.)*\"|[^<>@]*)\\s*<{exact}>|{exact})\\s*$)/is";
    }}
    apply {{
      actions {{
        reject = 0;
      }}
      messages {{
        smtp_message = "{FROM_REFUSED}";
      }}
    }}
  }}
"#)
}

/// How long the filter works on one message before it gives up and defers it (`task_timeout`, with
/// `soft_reject_on_timeout`): the sending server gets a temporary error and keeps the message. The pinned program
/// asks the resolver again every second and takes a lookup as failed after five, with its packaged values, which the
/// template does not set. Four seconds is below that, so a message whose lookup got no answer at all is deferred
/// before the missing answer could be scored as a failure, and a message whose lookups were answered, with a record
/// or with a failure, is long done. Measured with the pinned program by tests/engine-render.sh.
pub const LOOKUP_SECONDS: u32 = 4;

/// The inside of a quoted string. The values written here are domains, key names and the resolver's address; anything
/// that could end the string, start a variable or continue a line is refused, not escaped.
fn plain(value: &str) -> Result<&str, RenderError> {
    let plain = !value.is_empty() && value.len() <= 253 && value.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b':'));
    plain.then_some(value).ok_or(RenderError::Invalid("rspamd value"))
}

/// The score from which mail is marked as spam.
pub(super) fn threshold(sensitivity: Sensitivity) -> u32 {
    match sensitivity { Sensitivity::Low => 10, Sensitivity::Medium => 6, Sensitivity::High => 4 }
}

pub(super) fn render(plan: &Plan, tree: &mut Tree) -> Result<(), RenderError> {
    let settings = plan.settings;
    let resolver = settings.deployment.resolver.to_string();
    let mut text = format!(
"options {{
  filters = \"dkim,regexp\";
  gtube_patterns = \"disable\";
  local_addrs = [\"127.0.0.1\", \"::1\"];
  max_message = {};
  soft_reject_on_timeout = true;
  task_timeout = {LOOKUP_SECONDS};
  dns {{
    nameserver = [\"{}\"];
  }}
}}
worker \"normal\" {{
  bind_socket = \"127.0.0.1:{}\";
  allow_file_and_shm_inputs = false;
}}
worker \"rspamd_proxy\" {{
  bind_socket = \"*:{}\";
  milter = true;
  allow_file_and_shm_inputs = false;
  spam_header = \"{SPAM_HEADER}\";
  upstream \"local\" {{
    default = true;
    hosts = \"127.0.0.1:{}\";
  }}
}}
actions {{
  add_header = {};
}}
modules {{
  path = \"$PLUGINSDIR\";
}}
", settings.limits.0.message_bytes, plain(&resolver)?, ports::SCANNER, ports::FILTER, ports::SCANNER, threshold(settings.sensitivity));
    text.push_str(&format!("group \"{SCORE_GROUP}\" {{\n  symbols {{\n"));
    for (symbol, weight) in SCORES { text.push_str(&format!("    \"{symbol}\" {{\n      weight = {weight};\n    }}\n")) }
    text.push_str(&format!("  }}\n}}\nspf {{\n  enabled = true;\n}}\ndmarc {{\n  reporting {{\n    enabled = false;\n  }}\n  symbols {{\n    dnsfail = \"{DMARC_UNDECIDED}\";\n  }}\n}}\n"));
    text.push_str(TEST_RULE);
    if !plan.slots.is_empty() {
        text.push_str("settings {\n");
        for slot in &plan.slots { text.push_str(&from_rule(&slot.id.as_hyphenated().to_string(), super::postfix::bare(slot.address)?)) }
        text.push_str("}\n");
    }
    if !plan.signing.is_empty() {
        text.push_str("dkim_signing {\n  sign_authenticated = true;\n  sign_local = false;\n  use_domain = \"header\";\n  allow_username_mismatch = false;\n  try_fallback = false;\n  domain {\n");
        for (domain, key) in &plan.signing {
            let key = plain(key)?;
            text.push_str(&format!("    \"{}\" {{\n      selector = \"{key}\";\n      path = \"{}/{key}.key\";\n    }}\n", plain(domain)?, paths::DKIM_KEYS));
        }
        text.push_str("  }\n}\n");
    }
    tree.put(Program::Rspamd, "rspamd.conf", text)
}
