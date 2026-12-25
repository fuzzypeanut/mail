//! Rspamd: one self-contained rspamd.conf, read from `/revision/current/rspamd/rspamd.conf`.
//!
//! The file includes nothing, so no packaged configuration takes part: a module is on only if it is named here. The
//! compiled-in modules are the two in `filters`, and of the others only `dkim_signing` gets a section, and only while
//! a domain has a key. Every module that looks something up at a third party, and the history, stay unconfigured.
//!
//! - The filter listens above 1023 for Postfix. The scanner behind it listens on the loopback address only. Neither
//!   reads a file a client names. There is no controller, so no web interface, no password and no history.
//! - Spam is marked with one header, which the store's script files in Junk. Nothing is refused by score.
//! - NOT YET: no symbol is given a score here, so the program skips its checks and only its built-in test pattern
//!   gives a verdict. The threshold below is rendered and nothing reaches it. SPF and DMARC are not configured.
//!   PRD 0093 lists this under Order, step 8 (owner decision 12 is not met).
//! - Only mail from a signed-in sender is signed, for an active domain with a key, with the key an operator secret
//!   holds. The selector is the key's name.

use super::{Plan, Program, RenderError, Tree, paths, ports};
use crate::engine::Sensitivity;

/// The inside of a quoted string. The values written here are domains, key names and the resolver's address; anything
/// that could end the string, start a variable or continue a line is refused, not escaped.
fn plain(value: &str) -> Result<&str, RenderError> {
    let plain = !value.is_empty() && value.len() <= 253 && value.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b':'));
    plain.then_some(value).ok_or(RenderError::Invalid("rspamd value"))
}

/// The score from which mail is marked as spam.
fn threshold(sensitivity: Sensitivity) -> u32 {
    match sensitivity { Sensitivity::Low => 10, Sensitivity::Medium => 6, Sensitivity::High => 4 }
}

pub(super) fn render(plan: &Plan, tree: &mut Tree) -> Result<(), RenderError> {
    let settings = plan.settings;
    let resolver = settings.deployment.resolver.to_string();
    let mut text = format!(
"options {{
  filters = \"dkim,regexp\";
  local_addrs = [\"127.0.0.1\", \"::1\"];
  max_message = {};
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
  spam_header = \"X-Spam\";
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
lua = \"$RULESDIR/rspamd.lua\";
", settings.limits.0.message_bytes, plain(&resolver)?, ports::SCANNER, ports::FILTER, ports::SCANNER, threshold(settings.sensitivity));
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
