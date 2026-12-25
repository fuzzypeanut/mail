# Conformance fixtures (MAIL-0072-02)

Synthetic transcripts of a native listener for `tools/parity/conformance.py`. `tests/parity.sh` runs every one against
the real profiles: a `.pass.json` file must pass and a `.fail.json` file must be refused. The reference transcripts,
taken from the pinned programs, are in `parity/transcripts/reference.json`.

- `native-smtp-ingress.pass.json`, `native-imap.pass.json`: only capabilities the profile allows.
- `native-smtp-ingress.etrn.fail.json`: advertises ETRN, excluded by D-5.
- `native-smtp-ingress.unassigned.fail.json`: advertises a keyword that no inventory identifier names.
- `native-imap.cram-md5.fail.json`: offers CRAM-MD5, excluded by D-6.
- `selection-imap.narrow.json`: an organization's selection inside the profile. `native-imap.pass.json` passes with it.
- `selection-imap.too-narrow.json`: a selection that leaves out what `native-imap.pass.json` advertises, so it is refused.
- `selection-imap.outside.fail.json`: a selection that names something outside the profile, so it is refused.
