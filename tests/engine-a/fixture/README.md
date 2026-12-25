# Fixture revision: hand-written, to be replaced by the renderer's output

**This is a test fixture, not Mail's configuration and not a template.** Piece 8d of [PRD 0093](../../../prds/Todo/0093-mail-hosting-engines.md)
needed a revision directory before the renderer (piece 8b) was on the same branch, so this one was written by hand, as
small as the smoke cases allow. When the renderer lands, its output for the same two organizations replaces this
directory: `ENGINE_A_REVISION=DIRECTORY ENGINE_A_ACCOUNTS=FILE bash tests/engine-a.sh` already runs the harness on any
other revision. Nothing here is evidence about what the renderer writes.

- `revision/` has the layout of a rendered revision: `postfix/`, `dovecot/`, `rspamd/`. Two organizations,
  `example.test` and `second.test`, two mailboxes each. It fits [hardening.json](../../../deploy/engine-a/hardening.json):
  listeners above 1023 (2525, 2587, 10993, and 2424, 12345, 11332 between the workloads), state only under the
  mounted volumes and temporary directories, each program as the user the profile gives it.
- `accounts.txt` lists the mailboxes with their credentials. They are synthetic, follow the renderer fixtures'
  convention and exist nowhere else. `dovecot/passwd` holds their ARGON2ID hashes, made with the pinned Dovecot.
- No key is in the fixture. The harness makes a TLS key and a DKIM key for each run and puts them in the revision
  volume under `/revision/secrets` (see [the harness](../README.md), "Plugging in the renderer").

## Two things in it that the renderer of piece 8b does not write

1. Keys are read from `/revision/secrets/…`. The definitions of piece 8a mount no `/secrets`.
2. Dovecot's `anvil`, `imap-login` and `lmtp` services are started through the dynamic loader
   (`executable = /lib64/ld-linux-x86-64.so.2 /dovecot/libexec/dovecot/NAME`). In the pinned image those three files
   carry the file capability `cap_sys_chroot`, and a profile that drops every capability refuses to execute a file
   that asks for one. Started this way the file's capability is not consulted, and Dovecot runs with no capability at
   all. The alternative is a listed `SYS_CHROOT` exception in the profile, which is the owner's decision.

## Identifiers beyond the allow-list

[parity/engine-a-allow-list.json](../../../parity/engine-a-allow-list.json) holds 83 identifiers on this branch. The
fixture sets or names 159, read with the renderer branch's own reader (`tools/parity/engine_rendered.py`): 63 are on
the list and 96 are not. All 96 are in the inventory. 95 of them are on the list as piece 8b extends it (187
identifiers); the one that is on neither is Dovecot's `service_executable`, from point 2 above.

- **Postfix.** Parameters `config_directory`, `local_recipient_maps`, `maillog_file`. Table type `texthash`. Service
  types `inet`, `unix`, `unix-dgram`. Services `anvil`, `bounce`, `cleanup`, `defer`, `error`, `lmtp`, `postlog`,
  `qmgr`, `retry`, `rewrite`, `scache`, `showq`, `smtp`, `tlsmgr`, `trace`, and their programs `anvil`, `bounce`,
  `cleanup`, `error`, `postlogd`, `qmgr`, `scache`, `showq`, `smtp`, `smtpd`, `tlsmgr`, `trivial-rewrite`.
  Restrictions `permit_sasl_authenticated`, `reject`, `reject_sender_login_mismatch`, `reject_unauth_destination`,
  `reject_unlisted_recipient`.
- **Dovecot.** Settings `base_dir`, `default_internal_group`, `default_internal_user`, `default_login_user`,
  `dovecot_config_version`, `dovecot_storage_version`, `inet_listener_name`, `inet_listener_port`,
  `inet_listener_ssl`, `log_path`, `mailbox_name`, `namespace_name`, `passdb_name`, `passwd_file_path`,
  `service_chroot`, `service_executable`, `service_name`, `ssl_server_cert_file`, `ssl_server_key_file`,
  `state_dir`, `userdb_name`. Blocks `inet_listener`, `mailbox`, `namespace`, `passdb`, `service`, `userdb`.
  Programs `anvil`, `auth`, `imap`, `imap-login`, `lmtp`. Storage `maildir`, password scheme `ARGON2ID`, sign-in
  method `PLAIN`.
- **Rspamd.** Modules `dkim`, `regexp`. Worker types `normal`, `rspamd_proxy`. Options `lua`, `options.filters`,
  `workers.normal.allow_file_and_shm_inputs`, `workers.rspamd_proxy.allow_file_and_shm_inputs`. Keys
  `actions.add_header`, `modules.path`, `worker.normal.bind_socket`, `worker.rspamd_proxy.bind_socket`,
  `worker.rspamd_proxy.upstream.local.default`, `worker.rspamd_proxy.upstream.local.hosts`. `dkim_signing` options
  `allow_username_mismatch`, `domain`, `path`, `selector`, `sign_authenticated`, `sign_local`, `try_fallback`,
  `use_domain`.

The fixture is not checked against the allow-list in CI: the check that does that arrives with piece 8b, and applies
to what the renderer writes.
