# Platform compatibility

`suite.json` is the pinned suite manifest: the exact platform Mail is qualified against, and the exact
releases of other components it is qualified together with (`components`, each
`{"id": ..., "repository": ..., "version": ..., "commit": ...}`). The Rust SDK pin in `Cargo.toml` and the
design-system pin in `Web.Dockerfile` name the same platform commit; move all three together, only in a pull
request whose CI passes.

`bash tests/compat.sh` fetches the pinned platform, builds Mail with that platform's SDK and design system,
builds the platform's Authorization, and runs:

- `service`: the Rust unit tests; the signed manifest against the platform's manifest schema
  (`tests/manifest.sh`); and the service suite with the scoped group-membership phases (`tests/run.sh`), the
  real Mail and Authorization services over TLS against PostgreSQL provisioned the way the platform deploys
  it, a disposable GreenMail IMAP/SMTP server and a relay that cuts one submission after DATA.
- `browser`: the built module in Chromium (the Shell's browser fixture) under the Shell's CSP against the
  real service (`FP_TEST_SUITE=ui tests/run.sh`).
- `performance`: Dovecot with 10,200 messages and 20 accounts, and Chromium frame timing while scrolling
  (`FP_TEST_SUITE=performance tests/run.sh`).
- `hosted`, only when named: the service suite with the pinned Postfix, Dovecot and Rspamd of Engine A (PRD 0093, E-11)
  in place of GreenMail. What is left out is listed with its reason in
  [tests/engine-a/greenmail-only.txt](../tests/engine-a/greenmail-only.txt). CI runs it as the job `engine-suite` of ci.yml.

Beside them, `bash tests/installed.sh` installs the pinned platform with its own installer and Mail from the checkout, and
checks the settings pages, diagnosis and the check of a sender through its Gateways and Shells (PRD 0067).

CI runs the first three suites and `tests/installed.sh` in the merge queue and on every push to `main`, on AMD64; ARM64 is
[paused until stable 1.0](https://github.com/fuzzypeanut/fuzzypeanut/issues/246) and ran natively before that. `bash tests/compat.sh latest` does the
same for the first three suites against the newest platform (its latest release tag, or `main` until the platform publishes releases);
CI runs it weekly so a platform change that breaks Mail is reported before a release depends on it.

Until the platform publishes signed releases (PRD 0040), Authorization and the deployment fixtures are built
from the platform source at the pinned commit. When releases exist, the suite manifest names released images
instead.

Not here yet: the signed qualifications in `tests/signed/`, including Files and Office interoperability, need
the full signed platform and the other applications. They run from the platform repository's
`components/mail` until the applications install from their own releases (PRD 0052 R-6).

## Every compatibility bug becomes a regression test

When Mail and the platform (or another component, such as Files, Contacts, Calendar or an Office
application) turn out to be incompatible:

1. Add a test under `tests/compat/` that fails on the incompatible combination and passes on the fixed
   one, and name the issue it covers.
2. Add the counterpart test to every other repository involved, so each side keeps the pairing working on
   its own CI.
3. Fix the bug, and move `suite.json` to the combination that now passes.

Each `tests/compat/*.sh` runs from the repository root with `FP_PLATFORM_DIR` (the platform checkout),
`FP_PLATFORM_COMMIT`, `FP_COMPAT_MODE` (`pinned` or `latest`), `FP_TEST_MAIL_IMAGE`,
`FP_TEST_AUTHORIZATION_IMAGE` and `FP_TEST_DIST` (the built module). It runs its tools in pinned containers
and exits non-zero on failure.
