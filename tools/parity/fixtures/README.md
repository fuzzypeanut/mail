# Conformance fixtures (MAIL-0072-02)

Synthetic transcripts of a native listener for `tools/parity/conformance.py`. `tests/parity.sh` runs every one against
the real profiles: a `.pass.json` file must pass, and a `.fail.json` file must be refused with the error named for it
in `tests/parity.sh`, so a fixture cannot be refused for some other reason. The reference transcripts, taken from the
pinned programs, are in `parity/transcripts/reference.json`.

A native transcript has exactly five fields: `profile`, `tls`, `authenticated`, `advertised` and `mechanisms`.

Accepted:

- `native-smtp-ingress.pass.json`, `native-imap.pass.json`: only capabilities and sign-in mechanisms the profile allows.
- `selection-imap.narrow.json`: an organization's selection inside the profile. `native-imap.pass.json` passes with it.

Refused, capabilities:

- `native-smtp-ingress.etrn.fail.json`: advertises ETRN, excluded by D-5.
- `native-smtp-ingress.unassigned.fail.json`: advertises a keyword that no inventory identifier names.
- `selection-imap.too-narrow.json`: a selection that leaves out what `native-imap.pass.json` advertises.
- `selection-imap.outside.fail.json`: a selection that names something outside the profile.

Refused, sign-in mechanisms:

- `native-imap.cram-md5.fail.json`: offers CRAM-MD5, excluded by D-6.
- `native-imap.unregistered-mechanism.fail.json`: offers a mechanism that no assignment allows.
- `native-imap.lowercase-mechanism.fail.json`: a mechanism name that is not the inventoried one.

Refused, missing or inconsistent fields:

- `native-imap.no-mechanisms-field.fail.json`: no `mechanisms` field. Nothing is defaulted.
- `native-imap.unknown-field.fail.json`: a field the check does not know, where capabilities could hide.
- `native-imap.auth-mismatch.fail.json`: lists a mechanism that no `AUTH=` capability advertises.
- `native-smtp-ingress.mechanisms-without-auth.fail.json`: lists a mechanism without advertising AUTH.
- `native-smtp-ingress.auth-without-mechanisms.fail.json`: advertises AUTH and lists no mechanism.
- `native-imap.starttls-inside-tls.fail.json`: advertises STARTTLS in a phase that says it is inside TLS.
- `native-imap.duplicate.fail.json`: advertises a capability twice.
- `native-imap.truncated.fail.json`: not readable as JSON.
- `native-smtp-ingress.pass.json` checked against the IMAP profile: the transcript names another profile.
