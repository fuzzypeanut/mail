# Purging an organization's data

Uninstalling Mail keeps an organization's data. `purge.sql` adds the operation that deletes it, for the platform's purge
of retained data: the Registry's request and confirmation, and the platform's data-owner worker, as its
`components/deploy/data-owner/README.md` describes them. Without this file Mail has no operation that may be used for a receipt.

1. Apply `purge.sql` once to Mail's database, as its migration role.
2. Give a separate maintenance login `CONNECT` on the database, `USAGE` on the schema `fp_retained` and `EXECUTE` on
   `fp_retained.purge(text,text,text,text)`, and no table privileges. The runtime role gets nothing in this schema.
3. The data owner adds the organization's scope to `fp_retained.mail_scope`, and binds the scope and the key for receipts in
   the Registry. A scope that is `held` is not purged.
4. After the uninstall, prepare and confirm the purge in the Registry. The data owner checks the plan and adds its hash, the
   organization and the scope to `fp_retained.mail_purge_grant`.
5. Run the platform's `components/deploy/data-owner/purge.sh` with the maintenance login, and submit its receipt.
   If signing fails, run it again: the operation answers a completed plan without deleting anything. A later installation
   gets a new scope, which an old plan cannot delete.

The operation deletes everything or nothing. It stops when:

- another transaction is writing to Mail's tables;
- the database has a table that `purge.sql` does not name, or misses one that it names. A migration that adds a table must
  add it to one of the lists in `purge.sql`; `tests/purge.sh` fails until it does. An installation that applied an earlier
  `purge.sql` applies only the function of the new one, from `CREATE OR REPLACE FUNCTION` to `$$;`. The rights given in
  step 2 stay;
- the organization has hosted domains, mailboxes or other hosting rows (PRD 0093). Their messages are in the engine's mail
  store, which this operation cannot reach. A receipt must not say that they are deleted;
- an administrator of the organization has changed the server's hosting settings. The journal of these changes
  (`hosting_server_intent`) belongs to the installation and names the administrator's organization.

It keeps the rows of the whole installation: the server's settings, the server's hosting settings and their journals.

It does not delete backups, the platform's audit records, or anything on the members' mail servers.

**Provisional, for the owner to decide:**

- Mail's own audit records of the organization (`mail_audit`) are deleted with the rest. They hold identifiers and outcomes,
  no content.
- An organization that ever hosted mail can not be purged, also after its mailboxes and domains are removed: their rows stay.
  This is permanent until Mail has an operation that deletes them and the messages in the engine's mail store.
- An organization whose administrator ever changed the server's hosting settings can not be purged. This is permanent too. The
  alternative is to replace the name in the journal once a change is settled.
