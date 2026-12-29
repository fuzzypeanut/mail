# Rendered configuration fixtures (PRD 0093, order step 8b)

Each directory is one set of settings and the revision the Engine A renderer (`src/engine/a/render`) writes for it.

| Fixture | What it holds |
|---|---|
| `two-organizations` | `example.test` and `second.test`, each its own organization, with blocked senders at the three levels, a disabled mailbox, a mailbox without a credential and one DKIM key |
| `postmaster-mailbox` | `two-organizations` with the server's own name a hosted domain (`example.test`) and a mailbox `postmaster@example.test`: the postmaster of the server is a mailbox, so its mail is delivered there and nothing is discarded (PRD 0093 piece 8c-12) |
| `states` | Domains and mailboxes in each state the renderer knows, and a hosted subdomain |
| `moving` | `two-organizations` while `second.test` is moved to or from another installation: a closed domain (PRD 0093 step 9) |
| `empty` | An installation that hosts nothing |
| `address-reused` | `two-organizations` afterwards: the first organization's mailboxes and its domain are gone, and the second organization hosts `example.test` with a new mailbox for `olivia@example.test`. `bash tests/engine-render.sh` hands the pinned transport and store one revision after the other and shows that mail taken for the first mailbox is never filed for the second (PRD 0093, piece 8c-21) |

`blocked-matching` is no revision. It is the match table of blocked senders: `cases.json` gives an entry, a From address and, where the two are known to differ, what the engine does and why, with its disposition against PRD 0067 B-1 (`right`: which side is right; `disposition`: why the difference stands, provisional until the owner answers). A unit test computes what Mail's `src/blocking.rs` answers for each case and writes `rendered/` (the table, a member's script for each entry and a message for each case); `bash tests/engine-render.sh` runs each message through its script in the pinned store and compares.

- `settings.json` is the input. `expected/` is the output, byte for byte, and `expected/revision.sha256` is its hash.
- The unit tests fail when the renderer writes anything else. After a deliberate change to the template, `bash tools/engine-render-fixtures.sh` writes the trees again; review the difference before committing it.
- `bash tests/engine-render.sh` gives every `expected/` tree to the pinned Postfix, Dovecot and Rspamd, and `bash tests/parity.sh` compares it with the allow-list.
- `bash tests/engine-a.sh` runs the `two-organizations` revision in the Engine A harness. For that the fixture has `accounts.txt`, the synthetic credentials of its mailboxes that have one, and `senders.txt`, its blocked senders and where each recipient's copy must be filed. The revision is written by a test entry point with the file modes the renderer states, which git does not keep; the harness compares it with `expected/`.

Everything is synthetic. The names are under `.test`. The credential hashes were made in the pinned Dovecot from the text `synthetic-credential-` followed by the local part of the address (`synthetic-credential-olivia`), which the check uses to verify them; they open nothing. No key is here: a DKIM key is named, never held.
