# PRD 0093: Engine A licence review (evidence, not approval)

Status: **evidence recorded 2026-12-23. Nothing here is approved.** The owner's 18 decisions of 2026-12-23 are taken as decided and are not reopened here. This document supports the gate in [PRD 0093, "Licence review is a gate"](Todo/0093-mail-hosting-engines.md#licence-review-is-a-gate). It states what the pinned artifacts say about their own licences, what the platform policy says, and what is still open. The owner decides. This is not legal advice. Where a lawyer's reading is needed, it says so. No engine image may be built into a release, published or recommended to operators on the strength of this document.

## What was inspected, and how

| Image | Reference | Packages | Program files read |
| --- | --- | ---: | ---: |
| Postfix 3.11.8 | Built locally from [tools/parity/postfix.Dockerfile](../tools/parity/postfix.Dockerfile) on `debian@sha256:519babd7eb8bea95d110bfcd2c322c1a4ddb453dcba0aec454073917eec5d28a`, Debian sid snapshot `20261222T000000Z`, packages checked against [tools/parity/postfix-debs.sha256](../tools/parity/postfix-debs.sha256). No registry digest exists. | 117 | 217 |
| Dovecot CE 2.4.5 with Pigeonhole 2.4.5 | `dovecot/dovecot:2.4.5@sha256:9d18926dae1304cc7daff288c62bb85dbb438375bfa52ee025c47d6eed1863bd` | 116 | 1,017 |
| Rspamd 4.3.4 | `rspamd/rspamd:4.3.4@sha256:c153d32e63c872db3541c666edc5768b95c3b9a0585264126fd45e9bf8915cf8` | 101 | 463 |

**Scope limit.** All three are `linux/amd64` only, as in [parity/baseline.json](../parity/baseline.json). That matches [owner decision 14](Todo/0093-mail-hosting-engines.md#owner-decision-register-2026-12-23): Engine A is amd64-only in the first slice. Follow-up, already decided there: arm64 gets its own pins and its own run of this inventory before qualification. An arm64 image is a different image, and nothing here covers it.

- The script refuses an image that is not the pinned one. It fails when a package pinned in the baseline or in the package hash file is absent or has another version, when the platform or the registry digest differs, when the Dovecot, Pigeonhole or Rspamd version in the image differs, or when the Postfix build file does not match the base image, snapshot and package pins that the result claims. `tools/parity/test_engine_licences.py` tests this with synthetic input.
- `bash tools/engine-licences.sh` writes [parity/engine-licences/](../parity/engine-licences/): one JSON file for each image and [summary.generated.md](../parity/engine-licences/summary.generated.md). `--check` regenerates and fails on any difference. `bash tests/parity.sh` runs the check with the other reproducibility check. It takes about 12 seconds once the images are present.
- No image is started. Each is created without a network and its file system is exported to a pinned Python container that runs with `--network none`. Only the image pulls and the Postfix build use the network.
- The inventory holds names, versions, declared licence names, fixed markers and SHA-256 hashes. It holds no licence text, rule or upstream prose.
- All three images use dpkg. For each installed package the inventory records the version and its Debian copyright file: the declared `License:` names when the file is machine-readable, otherwise the fixed markers found in it and the common licence files it points to, always with the file's SHA-256.
- "Policy class" is a mechanical reading of declared names against the platform policy. It is over-inclusive on purpose. A package that names the GPL for one build script is classed the same as one that is GPL throughout. For a free-form copyright file a marker shows that a licence is named in the file, not that it applies.
- The platform policy read is [docs/licenses/README.md](https://github.com/fuzzypeanut/fuzzypeanut/blob/441866feb630e80f4a8752d0a3905261d172dabd/docs/licenses/README.md#dependency-licensing-policy) at platform commit `441866f` (file SHA-256 `7d4545c396921ee5d049fbfe9099e4eda2c282d8c8d93bcb0c2f0f9ca626542d`).

Not done, and still needed by the PRD's table: the upstream source releases of Postfix and Rspamd were not fetched or compared. For Dovecot and Pigeonhole one upstream file each was fetched by hand, outside the script, because the image states no licence (see below). The registry terms for the two upstream images were not read. The use of the three names was not reviewed.

## How Engine A uses the programs

From PRD 0093 ("Engine A"), not from the artifacts. This is the design, and none of it is built yet.

- Each program runs unmodified in its own container, pinned by digest. "The images are used unmodified. No Mail code is added to them."
- Mail configures them only through generated configuration. A small first-party agent runs beside each program and "holds no upstream code".
- Mail talks to them over network protocols (SMTP, LMTP, IMAP, milter, the controller). Nothing is linked into a Mail binary. No upstream source, rule or data file is copied into this repository. This review checked the last point only for its own output.
- The engine is optional and separately deployed. The default is no engine.
- The [owner decision register](Todo/0093-mail-hosting-engines.md#owner-decision-register-2026-12-23) of 2026-12-23 is taken as decided here and is not reopened. Decision 1: the pinned versions are used for the first slice. Decision 2: FuzzyPeanut builds the Postfix image in tests now, and publishes it, with its digest fixed in the engine image lock, "only after the licence review passes". Decision 12: third-party lookups "are off by default, and each needs operator approval". Decision 14: amd64 only in the first slice.
- So FuzzyPeanut will be the distributor of the Postfix image and of everything in it once it is published. For Dovecot and Rspamd the operator pulls the upstream image by digest.

## What the platform policy says

Short quotations from the policy:

1. Rule 1 prefers "permissive licenses" and names MIT, Apache-2.0, BSD-2/3-Clause, ISC, Zlib, 0BSD, Unicode, CC0, BSL-1.0, OFL-1.1 "and comparable licenses".
2. Rule 2 allows weak copyleft, "MPL-2.0, EPL-2.0 and similar file-level or library-level licenses", "only when no mature permissive alternative exists, used unmodified and isolated, and recorded below with the reason".
3. Rule 3: strong copyleft, network copyleft and source-available licences "must not be shipped in first-party artifacts or bundled by default". It names GPL, AGPL, SSPL, BUSL, RSAL and Commons Clause.
4. Rule 4: a dual-licensed dependency is used "under their permissive option, and that choice is recorded".
5. Rule 5: "Undeclared or unverifiable licenses are not allowed in shipped artifacts."
6. Rule 6: every exception is documented in that file "and is approved in review".

Three more points in the policy matter here:

- It applies to "every new or upgraded first-party dependency, base image and bundled asset".
- It already lists "Infrastructure images, pulled by digest and not rebuilt" (PostgreSQL, RabbitMQ, Valkey and others) and says "Their Debian base layers carry their own distribution licenses." RabbitMQ (MPL-2.0) is recorded as "Runs as a separate, unmodified service".
- First-party service images are described as `scratch` images with one static binary. The policy describes no first-party image that FuzzyPeanut builds on a distribution base. It also says "A release must produce an SBOM and a notice bundle for each published image."

The policy does not say which class the LGPL is in. Rule 2 covers "library-level" licences, but the only LGPL entry in the policy (`psycopg`, LGPL-3.0-only) is filed under the heading "Strong copyleft or source-available". The inventory therefore keeps LGPL as its own class.

## Postfix 3.11.8

**What the artifact states.** The only licence file for Postfix in the image is the Debian copyright file, `usr/share/doc/postfix/copyright`, SHA-256 `824b3b21540d0e21603ee61d26647dcb9a5a96d632017efa1fc595d02b7f350f`. It is free-form, not machine-readable. The six map packages (`postfix-ldap`, `-mongodb`, `-mysql`, `-pcre`, `-pgsql`, `-sqlite`) link to the same file. Its identifying lines:

> This software is dual-licensed under both the Eclipse Public License version 2.0 and the IBM Public License version 1.0

> Recipients can choose to take the software under the license of their choice.

The same file also carries, each for a named part:

- MIT-style terms for `examples/chroot-setup/LINUX2`.
- BSD terms for `src/util/strcasecmp.c`.
- A statement that `src/tls/mkcert.sh` is under "the Postfix SECURE MAILER license".
- Text from "the legacy TLS_LICENSE file" which the packager introduces with "It is not clear which files, if any it applies to". That text asks for acknowledgement of use.

The inventory shows the marker `GPL` for this file. The only place the GPL is named is the Eclipse Public License's own definition of "Secondary License" (line 80). The file does not say that Postfix is offered under the GPL. The upstream `LICENSE` file is not in the image as a separate file, and the upstream source release was not fetched.

**How Engine A uses it.** Unmodified Debian packages, in a container that FuzzyPeanut builds. No linking into Mail. No source copied.

**What the policy says.** EPL-2.0 is named in rule 2 (weak copyleft), with three conditions: no mature permissive alternative, used unmodified and isolated, and recorded with the reason. The IBM Public License 1.0 is not named anywhere in the policy. Rule 4 expects the permissive option of a dual licence, and neither option here is in rule 1.

**What publishing the FuzzyPeanut-built image would oblige.** Decision 2 settles that FuzzyPeanut builds and, after this review passes, publishes the image. The points below are conditions to settle before that publication, written as questions because this review cannot answer them. They are collected under [Conditions before the Postfix image is published](#conditions-before-the-postfix-image-is-published).

- Which of the two licences does FuzzyPeanut take? Rule 4 wants the choice recorded.
- Under the EPL-2.0 text in the file, section 3.1 begins "If a Contributor Distributes the Program in any form, then:" and section 3.3 forbids removing "any copyright, patent, trademark, attribution notices". Does publishing an image with unmodified Debian binaries make FuzzyPeanut a distributor who must make the source available and say how to get it? Is a pointer to the pinned Debian snapshot enough, or must FuzzyPeanut keep and offer the source itself? Lawyer's reading needed.
- Both licences have a section headed "COMMERCIAL DISTRIBUTION" (lines 177 and 417 of the file) about defending and indemnifying other contributors. Does it apply to FuzzyPeanut or to a company that ships FuzzyPeanut commercially? Lawyer's reading needed.
- Both licences have patent grant and patent litigation clauses (lines 94 to 115 and 246 to 249 for the EPL text). No view is taken here on their effect.
- The licence text and the notices in the copyright file are in the image already. Would the platform's notice bundle have to repeat them?
- The legacy TLS text asks for acknowledgement. Is that a condition, and does it apply to anything in the package? The packager could not tell.

**The rest of the image.** Of 117 packages, 94 declare at least one name in rule 3 (GPL family), 52 declare an LGPL name, 7 a weak-copyleft name, 83 a name the policy does not list, and 5 declare only names from rule 1 (`debconf`, `libcdb1`, `libjson-c5`, `libutf8proc3`, `zlib1g`). 101 copyright files are machine-readable and 16 are free-form. The full list, with every declared name, is in [summary.generated.md](../parity/engine-licences/summary.generated.md#postfix). Examples of what a FuzzyPeanut-built image would distribute: `bash`, `coreutils`, `dpkg`, `apt`, `libc6`, `libmariadb3`, `libdb5.3t64` (declared "Sleepycat", not in the policy) and `perl-base`. This is the ordinary content of a Debian base. It is still content that FuzzyPeanut will publish under decision 2.

## Dovecot CE 2.4.5

**What the artifact states.** Nothing that identifies the licence.

- Dovecot is not a package in this image. It is installed under `/dovecot`, outside dpkg, so there is no Debian copyright file for it.
- The inventory found no file named COPYING, LICENSE, NOTICE, COPYRIGHT or AUTHORS in `/dovecot` or `/etc/dovecot` (`program_licence_files` is empty in [dovecot.json](../parity/engine-licences/dovecot.json)).
- 23 installed headers and one script carry this line and nothing more, for example `dovecot/libexec/dovecot/health-check.sh`, SHA-256 `d787f3d920ff8a442a988f436b3117cfd2142412307f34e1ef13a37d1cdda3e5`:

  > Copyright (c) Dovecot authors, see top-level COPYING file

  The file it points to is not in the image.
- The image's own label is `org.opencontainers.image.licenses: CC-BY-SA-4.0`, with `org.opencontainers.image.source: https://github.com/dovecot/docker`. The artifact does not say what that label covers. It is a licence for content, and it is not in the platform policy.
- `dovecot/include/dovecot/config.h` (SHA-256 `8ed4e29647aa4fef8497cf1de7756d51232b836f9b892c34ab83c2efc66d6d11`) gives the version as 2.4.5. Nothing in the image says "Community Edition". No file name in the inventory suggests a commercial add-on, but a file list cannot prove the absence of one.

**Evidence from outside the artifact.** Fetched by hand on 2026-12-23, not by the script, and not part of the inventory: `COPYING` from `github.com/dovecot/core` at tag `2.4.5` (tag object `0df514df79c52c4e03c557e4b0570213ad2ec344`, commit `0cbb641e3e88d1616c2e8c1ff109c67c0985ddc6`), SHA-256 `4825bf42bebc624c4ce283bd6147daa1aa2c874a12af6f7fb7b07a2c793cc131`. Its identifying lines:

> Everything in src/lib/, src/auth/, and src/lib-sql/ is under MIT license

> Everything else is LGPLv2.1 (see COPYING.LGPL) unless otherwise mentioned at the beginning of the file.

It then lists exceptions for named files. Nothing in the image ties its binaries to that commit, so this is a pointer, not proof. The upstream release tarball was not fetched.

**Third-party parts found in the Dovecot tree.**

- 14 stop-word lists in `dovecot/share/dovecot/stopwords/`. 12 say they are "distributed under the BSD License" and point to the Snowball project. `stopwords_en.txt` (SHA-256 `b8e5faec247d4eb5e1f1be387e05dd64d95169ba90d8de42e475888e166af7a6`) carries an Apache-2.0 header that refers to a NOTICE file which is not in the image. `stopwords_tr.txt` (SHA-256 `f4faf9a9d691ed81a5714840fbe96c93b369e2f1e818aafecb6ca5868af752f8`) carries "The MIT License (MIT)".
- Headers with their own terms: `sha1.h`, `sha2.h` and `sha3.h` (BSD terms), `md4.h` and `md5.h` (public domain), `byteorder.h` and `dlua-wrapper.h` (MIT), and `event-filter-parser.h`, a generated parser header under the GPL with the generator's "special exception".
- `dovecot/share/aclocal/dovecot.m4` names the LGPL.

**How Engine A uses it.** The upstream image, unmodified, pulled by digest by the operator. No linking into Mail. No source copied.

**What the policy says.** Rule 5 does not allow "undeclared or unverifiable" licences in shipped artifacts. From the artifact alone the Dovecot licence is unverifiable. If the upstream `COPYING` is accepted as the statement, most of Dovecot is LGPL-2.1, whose class the policy leaves open (see above).

**What distribution would oblige.** FuzzyPeanut does not plan to rebuild or publish this image. Questions:

- Does a Compose file or Helm chart that names the upstream digest count as "bundled by default" under rule 3? This is the PRD's own question, and the policy's list of infrastructure images pulled by digest is the nearest precedent. Owner decision.
- If FuzzyPeanut ever mirrors or republishes the image, it would distribute LGPL binaries with no licence text or notices in the image. What must then be added (licence texts, notices for the stop-word lists, a source offer)? Lawyer's reading needed.
- What does the `CC-BY-SA-4.0` label apply to, and does it place a share-alike condition on anything FuzzyPeanut writes, such as generated configuration? Upstream should be asked. Lawyer's reading needed if the answer is not clear.

**The rest of the image.** Of 116 installed packages, 87 declare a rule 3 name, 45 an LGPL name, 2 a weak-copyleft name, 77 a name the policy does not list, 10 declare only rule 1 names, and one free-form file (`netcat-traditional`) names no licence the markers recognise. 8 more packages were removed by the image build and left only configuration files (`apt`, `bash`, `dpkg`, `libc-bin`, `pkg-config`, `procps`, `ucf`, `util-linux`), so the image no longer has their copyright files or package records, although files they installed may remain. The list is in [summary.generated.md](../parity/engine-licences/summary.generated.md#dovecot).

## Pigeonhole 2.4.5

**What the artifact states.** Nothing that identifies the licence.

- Pigeonhole is built into the same `/dovecot` tree. The inventory marks 103 files as Pigeonhole by name (`sieve`, `managesieve`, `pigeonhole`). None of them carries a licence marker or a licence file.
- `dovecot/include/dovecot/sieve/pigeonhole-config.h` (SHA-256 `437e19dcff9bcc9acd3e61ccecdc19c478081ef823f18a1cdb3c8f602c5b3336`) gives the version as 2.4.5.

**Evidence from outside the artifact.** Fetched by hand on 2026-12-23: `COPYING` from `github.com/dovecot/pigeonhole` at tag `2.4.5` (tag object `101a57281873aa5d6814cb021baa972077359f88`, commit `742bb8923b5aab398f8d962e827fcde7ad4a3f73`), SHA-256 `1fc821d394719d8b5337223c1f4bd898a231f2fb559f2cf3ebeda97be8362d6d`. Its identifying line:

> Everything is licenced under LGPLv2.1 (see COPYING.LGPL) unless otherwise mentioned at the beginning of the file.

The same limit applies: nothing ties the image to that commit.

**Use, policy and obligations.** As for Dovecot. Mail would generate Sieve scripts as configuration. Those are FuzzyPeanut's own text, not copies of Pigeonhole files. Whether generated scripts are affected by any licence here is not a question this review can answer. It expects not, but that is for a lawyer if it matters.

## Rspamd 4.3.4

**What the artifact states.** `usr/share/doc/rspamd/copyright`, SHA-256 `d609644ec5b8787b8bd838bf7f27231a457f55126ddfe5528ef8931f55a82324`, machine-readable. The `rspamd-dbg` package carries an identical file. Its first stanza:

> Files: *
> License: Apache-2.0

The image label agrees: `org.opencontainers.image.licenses: Apache-2.0`. 120 of the 157 Lua library files, 52 of the 54 plugins and 20 of the 24 rule files carry an Apache-2.0 header.

The same copyright file declares other licences for bundled parts. The full table is in [summary.generated.md](../parity/engine-licences/summary.generated.md#rspamd). The ones outside rule 1:

| Files (as the copyright file names them) | Declared licence | Policy class |
| --- | --- | --- |
| `contrib/aho-corasick/*` | LGPL-3+ | lgpl |
| `contrib/lgpl/*`, `contrib/lgpl/gregex.*` | LGPL-2+, LGPL-2.1+ | lgpl |
| `contrib/publicsuffix/*` | MPL-2 | weak-copyleft |
| `contrib/hiredis/*` | BSD-3-Clause-Redis | not listed |
| `contrib/uthash/*` | BSD-1-Clause | not listed |
| `src/libcryptobox/curve25519/curve25519-donna*` | BSD-3-Clause-Google | not listed |
| `contrib/cdb*`, `contrib/libottery/chacha_merged.c` | public-domain | not listed |

These paths are source paths. The image holds binaries, so the inventory cannot show which of them are compiled in. The image does ship `usr/lib/rspamd/librspamd-actrie.so`, `-ev.so`, `-kann.so`, `-replxx.so` and `-server.so`. The copyright file has no stanza that names `ev`, `kann` or `replxx`, and its main stanza gives the years 2008-2023, so it may be older than this release. It may not list everything that is bundled.

**Bundled rules, libraries, maps and data.** Counts from [rspamd.json](../parity/engine-licences/rspamd.json). "Statement" means a licence marker inside the file itself.

| Kind | Files | With a statement | Without | Notes |
| --- | ---: | ---: | ---: | --- |
| Rules (`usr/share/rspamd/rules`) | 24 | 20 Apache-2.0 | 4 | Without: `archives.lua`, `parts.lua`, `compromised_hosts.lua`, `urls.lua`. The copyright file has a separate stanza for `rules/regexp/*`: copyright "The Apache Software Foundation", Apache-2.0. |
| Plugins (`plugins`) | 54 | 52 Apache-2.0 | 2 | Without: `emails.lua`, `ip_score.lua`. |
| Lua libraries (`lualib`) | 157 | 120 Apache-2.0, 2 MIT (`argparse.lua`, `fun.lua`), 1 that refers to a LICENSE file not in the image (`lupa.lua`) | 34 | The 34 include 12 Redis scripts, 5 neural providers, 9 `rspamadm` commands and `ansicolors.lua`, `lpegre.lua`. Listed in the summary. |
| Maps (`config/maps.d`) | 13 | 0 | 13 | Lists of domains, redirectors, MIME types and similar. No licence statement and no copyright notice in any of them. No stanza of their own. |
| Language data (`languages`) | 48 | 0 | 48 | 47 per-language JSON files and `stop_words`. No statement, no notice, no stanza of their own. |
| Public suffix list (`effective_tld_names.dat`) | 1 | 1 MPL-2.0 | 0 | SHA-256 `55ac46ec521b835e23e617e4cdc787d67805b1e4c9b334e4fc1ca6e628dcaaf5`. Matches the `contrib/publicsuffix/*` stanza. |
| Web interface libraries (`www/js/lib`) | 11 | 2 MIT (`bootstrap.bundle.min.js`, `require.min.js`) | 9 | 7 of the 9 have a copyright notice but no licence statement (`d3`, `d3evolution`, `d3pie`, `codejar`, `codejar-linenumbers`, `nprogress`, `visibility`). `tabulator.min.js` and `prism.js` have neither. The copyright file covers them only with `interface/*`: MIT. |
| Web interface icons | 2 | 2 CC BY 4.0 | 0 | `www/img/icons.svg` and `www/css/icons.css` say the icons are a Font Awesome Free subset, "Icons: CC BY 4.0". An attribution licence, not in the policy. |
| Statistical or fuzzy data (`var/lib/rspamd`) | 0 | | | The image ships no trained statistics and no fuzzy hashes. |
| Configuration (`config`, without maps) | 95 | 0 | 95 | Covered only by `Files: *`. |

Whether `Files: *` reaches the maps and language data is the open question that PRD 0072 already records as OQ-6, "Rule and data licenses". The artifact gives no more than that stanza.

**Data the image does not ship but is set up to fetch.** The packaged configuration names `maps.rspamd.com` 31 times and also `bl.rspamd.com`, `uribl.rspamd.com` and `updates.rspamd.com`. Those are services and data outside the image. Their terms were not read. Owner decision 12 already settles the product side: block lists and shared fuzzy hashes are off by default, and each needs operator approval. What is missing is an assessment of each service's terms of use, so that an operator who is asked to approve one knows what they agree to. That assessment is needed before Mail offers any of them for approval. It is not needed for the first slice, which enables none.

**How Engine A uses it.** The upstream image, unmodified, pulled by digest by the operator. Mail renders configuration for a few modules. The PRD forbids exposing a third-party administration interface, so the bundled web interface would not be shown to members, but it is in the image. No rule, map or Lua file is copied into this repository.

**What the policy says.** Apache-2.0 is in rule 1. The LGPL parts fall under the open LGPL question. MPL-2 is in rule 2. Rule 5 is the one that bears on the maps, the language data and the web libraries without a statement.

**What distribution would oblige.** FuzzyPeanut does not plan to rebuild or publish this image. Questions:

- The same "bundled by default" question as for Dovecot.
- Apache-2.0 asks a redistributor to pass on the licence and any NOTICE file. The image has no NOTICE file for Rspamd. Is one expected upstream? Only relevant if FuzzyPeanut republishes.
- If Engine B, the native implementation, ever wants the maps, the language data or the rules as test data or as shipped defaults, each needs a clear licence first. PRD 0072 already forbids copying rules or data without review. This review does not clear any of them.

**The rest of the image.** Of 101 packages, 82 declare a rule 3 name, 49 an LGPL name, 4 a weak-copyleft name, 67 a name the policy does not list, and 4 declare only rule 1 names. The image includes build and debug content that a runtime does not need, such as `rspamd-dbg`, `binutils-common`, `libbinutils` and `apt`. The list is in [summary.generated.md](../parity/engine-licences/summary.generated.md#rspamd).

## Packages in a class the policy restricts or does not list

The complete lists are generated, one table for each image, in [summary.generated.md](../parity/engine-licences/summary.generated.md) under "Packages with a class the policy restricts or does not list". Each row gives the package, version, classes, every declared name and the start of the copyright file's SHA-256. The JSON files hold the full hashes and paths.

| Image | Packages | In those tables | Only rule 1 names | Strong copyleft | LGPL | Weak copyleft | Not listed | No identifier found |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Postfix (FuzzyPeanut-built) | 117 | 112 | 5 | 94 | 52 | 7 | 83 | 0 |
| Dovecot (upstream) | 116 | 106 | 10 | 87 | 45 | 2 | 77 | 1 |
| Rspamd (upstream) | 101 | 97 | 4 | 82 | 49 | 4 | 67 | 0 |

A package can be in several columns. "Not listed" includes many names that may well be "comparable" under rule 1, such as `public-domain`, `X11` and BSD variants. The script does not guess. Someone has to read them, or the owner has to say that Debian `main` as a whole is acceptable in a base layer.

## Findings

These are observations with a severity for the gate. None is a legal conclusion.

**High: the gate cannot pass while these are open**

1. **The Dovecot image states no licence for Dovecot or Pigeonhole.** It has no licence file, its headers point to a COPYING file that is not shipped, and its label says `CC-BY-SA-4.0`. Under rule 5 the licence is unverifiable from the artifact. The upstream COPYING files at tag 2.4.5 say MIT and LGPLv2.1, but nothing ties the image to them.
2. **The published Postfix image will be a first-party artifact with a Debian base.** 94 of its 117 packages declare a GPL-family name. Rule 3 says such licences "must not be shipped in first-party artifacts". The policy has a precedent for upstream images pulled by digest. It has none for an image FuzzyPeanut builds and publishes on a distribution base. Decision 2 stands. What is open is the set of conditions under which publication fits the policy.
3. **Postfix is dual-licensed EPL-2.0 or IPL-1.0, and neither is a rule 1 licence.** Rule 2 allows EPL-2.0 on three conditions and wants the reason recorded. Rule 4 wants the choice recorded. Neither record exists. The IPL-1.0 is not in the policy.

**Medium**

4. **The policy does not place the LGPL.** It decides the class of Dovecot and Pigeonhole (if the upstream statement is accepted), of the LGPL parts declared inside Rspamd, and of 45 to 52 packages in each image.
5. **Rspamd ships 13 maps and 48 language data files with no licence statement of their own**, covered at most by the general `Files: *` Apache-2.0 stanza. This is OQ-6 of PRD 0072, still open.
6. **Rspamd's copyright file may be incomplete.** It names no licence for three of the five bundled shared libraries, and nine bundled web libraries carry no licence statement. The icon set is CC BY 4.0.
7. **The packaged Rspamd configuration fetches maps and uses lists from `rspamd.com` services.** They are off by default under decision 12. Their terms were not read, and an operator cannot approve one knowingly until they are.
8. **"Bundled by default" is undecided** for the two upstream images that the shipped Compose file and chart would name by digest.
9. **The upstream source releases were not checked**, although the PRD's table asks for it. For Postfix the Debian copyright file was the only source. For Rspamd likewise. For Dovecot and Pigeonhole one file each was fetched by hand.

**Low**

10. Postfix's copyright file carries legacy TLS licence text whose scope the packager could not determine.
11. `libdb5.3t64` declares "Sleepycat" in all three images. `netcat-traditional` in the Dovecot image has a free-form copyright file with no recognised licence name. 43 free-form copyright files across the three images were only scanned for markers, not read.
12. All three images hold packages a runtime does not need (`apt` in Postfix and Rspamd; `curl` in Dovecot; `binutils` libraries and debug symbols in Rspamd). They widen what a distributor must account for.
13. Dovecot's stop-word lists and a few headers carry third-party terms (BSD, Apache-2.0, MIT, GPL with the parser generator's exception). One refers to a NOTICE file that is not in the image.
14. The use of the names Postfix, Dovecot, Pigeonhole and Rspamd in the interface and documentation was not reviewed. Nothing in the three images was found that states trademark terms.
15. Only `linux/amd64` was inspected, which is the decided scope of the first slice (decision 14). The arm64 inventory is a recorded follow-up, not an open question.

## Conditions before the Postfix image is published

Owner decision 2 is not reopened: FuzzyPeanut builds the Postfix image in tests now and publishes it only after this review passes. These are the distribution conditions that must be met, or explicitly judged not to apply, before that publication. Each needs the owner's sign-off, and those marked need a lawyer's reading first.

1. **A rule 6 exception is recorded in the platform policy** for a first-party image on a Debian base, since rule 3 as written forbids shipping GPL-family packages in first-party artifacts. It states the scope (this one image), the reason and the effect on redistribution.
2. **The Postfix licence choice is recorded**: EPL-2.0 or IPL-1.0 (rule 4), with the rule 2 reason: why no permissive alternative is suitable, and that Postfix runs unmodified and isolated.
3. **A source arrangement exists** for the packages whose licences ask for one (GPL, LGPL, EPL): either a pointer to the pinned Debian snapshot is judged enough, or FuzzyPeanut keeps and offers the corresponding source. Lawyer's reading needed.
4. **The EPL-2.0 and IPL-1.0 commercial distribution and patent clauses have been read** for their effect on FuzzyPeanut and on anyone who ships FuzzyPeanut commercially. Lawyer's reading needed.
5. **A notice bundle and an SBOM are produced for the image**, as the policy requires for each published image, and it is decided whether the bundle must repeat the licence texts already in the image.
6. **The legacy TLS text** in the Postfix copyright file is judged: whether it applies to anything shipped and whether its request for acknowledgement is a condition.
7. **The not-listed names are read or accepted as a class.** 83 packages declare a name outside the policy's lists. Either someone reads them, or the owner records that Debian `main` is acceptable in the base layer of this image.
8. **The upstream Postfix source release is compared** with the Debian copyright file, as the PRD's table asks.

## Change request, not an open question

Three alternatives would each **change owner decision 2**. They are listed only so that the record is complete. This review does not ask for any of them, and none is needed to answer the conditions above.

- Operators build the Postfix image themselves from the pinned inputs, and FuzzyPeanut publishes none.
- Postfix is built on a base with far fewer packages than Debian's.
- An image published by someone else is used in place of a FuzzyPeanut build.

If the conditions above cannot be met, the owner would have to raise one of these as a change to decision 2.

## Points still open for the owner

These are not covered by the decision register.

1. **Upstream images by digest.** Does naming an unmodified upstream image by digest in the shipped Compose file and Helm chart count as "shipped in first-party artifacts or bundled by default"? This is the question the PRD's own licence table asks. If not, record Dovecot and Rspamd beside the existing infrastructure images in the platform policy, with the reason.
2. **The LGPL.** Say whether the policy treats LGPL as rule 2 (library-level weak copyleft) or rule 3, for a separately running, unmodified service.
3. **Dovecot and Pigeonhole evidence.** Accept the upstream COPYING files at the tag as the licence statement, or require more: a statement from upstream about the image, or some other proof that ties the image to the source release.
4. **The `CC-BY-SA-4.0` label on the Dovecot image.** Ask upstream what it covers before relying on the image.
5. **Rspamd bundled maps and data.** Decision 4 accepts Rspamd's own bundled rules inside Engine A. It does not speak to their licence. Accept the general Apache-2.0 stanza for the maps and language data when running the unmodified image, or ask upstream. Separately, confirm that none of it may be copied into Mail or Engine B without its own review (OQ-6).
6. **A lawyer.** Whether to ask one about the points marked above, the share-alike label and the use of the three names. This review marks those points and answers none of them.
7. **Where the result is recorded.** The PRD says the result goes "under the platform's licence documents, with any exception approved there". That is a change in the platform repository, which this work did not touch.

## Follow-ups already decided

- **arm64** (decision 14): its own pins in the baseline and its own run of `bash tools/engine-licences.sh` before qualification.
- **Third-party lookups** (decision 12): before Mail offers a block list, a map service or shared fuzzy hashes for operator approval, the terms of that service are assessed and the result is shown with the approval.
- **A new pin** (decision 1, security-update rule): a new digest or package version needs a new inventory. The script now fails until the baseline and the image agree.

## Reproducing this

```sh
bash tools/engine-licences.sh           # regenerate parity/engine-licences/
bash tools/engine-licences.sh --check   # regenerate and compare with the committed files
bash tests/parity.sh                    # runs the check above with the PRD 0072 checks
```

The inventory changes whenever a pin in [parity/baseline.json](../parity/baseline.json) changes. A new pin needs a new inventory and a fresh reading of this document.
