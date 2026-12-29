"""Turn raw oracle introspection output into the committed PRD 0072 inventory files.

Usage: python -I normalize.py BASELINE RAWDIR OUTDIR [TRANSCRIPTDIR]

With TRANSCRIPTDIR it also writes reference.json: what each reference listener advertised in each phase of the live
probes (clear, after STARTTLS, after sign-in), as identifiers only (MAIL-0072-02).

Only identifiers, the value types the introspection itself reports, and a source locator are kept. Descriptive text
printed by the reference programs or found in public documentation is never written out (licence review is a gate).
Every list is sorted, so the output depends only on the pinned oracles.
"""
import json
import pathlib
import re
import sys

ITEM_KEYS = ("kind", "id", "type", "state", "section", "source")


class Inventory:
    def __init__(self, product, reference):
        self.product = product
        self.reference = reference
        self.sources = {}
        self.items = {}

    def source(self, key, locator):
        self.sources[key] = locator
        return key

    def add(self, kind, ident, source, **extra):
        ident = ident.strip()
        if not ident:
            raise SystemExit(f"{self.product}: empty identifier from {source}")
        if source not in self.sources:
            raise SystemExit(f"{self.product}: undeclared source {source}")
        key = (kind, ident)
        item = {"kind": kind, "id": ident, "source": source, **{k: v for k, v in extra.items() if v is not None}}
        if key in self.items:
            previous = self.items[key]
            if "section" in extra and "section" in previous:
                previous["section"] = sorted(set(previous.get("section", [])) | set(extra.get("section", [])))
                return
            if previous != item:
                raise SystemExit(f"{self.product}: conflicting entries for {key}: {previous} / {item}")
            return
        self.items[key] = item

    def add_new(self, kind, ident, source, **extra):
        """Add an identifier unless an earlier source already gave it; the earlier source stays its locator."""
        if (kind, ident.strip()) not in self.items:
            self.add(kind, ident, source, **extra)

    def write(self, path):
        items = sorted(self.items.values(), key=lambda i: (i["kind"], i["id"]))
        lines = ["{",
                 f'  "schema": 1,',
                 f'  "product": {json.dumps(self.product)},',
                 f'  "reference": {json.dumps(self.reference, sort_keys=True)},',
                 f'  "sources": {json.dumps(dict(sorted(self.sources.items())), sort_keys=True)},',
                 '  "items": [']
        for index, item in enumerate(items):
            ordered = {k: item[k] for k in ITEM_KEYS if k in item}
            lines.append("    " + json.dumps(ordered, ensure_ascii=False) + ("," if index < len(items) - 1 else ""))
        lines += ["  ]", "}"]
        pathlib.Path(path).write_text("\n".join(lines) + "\n")
        return len(items)


def read(raw, name):
    return (raw / name).read_text(errors="strict")


def expect(condition, message):
    if not condition:
        raise SystemExit(message)


def smtp_keywords(lines):
    """Keywords, with their arguments, of every multi-line 250 reply; the first line of a reply names the server."""
    found, first = [], True
    for line in lines:
        match = re.match(r"^250([- ])(.*)$", line.rstrip("\r"))
        if not match:
            first = True
            continue
        if not first:
            words = match.group(2).split()
            found.append((words[0], words[1:]))
        first = match.group(1) == " "
    return found


def live_keywords(replies, what):
    """Keywords of several transcripts of one service, each of which must hold a complete multi-line 250 reply. The probes
    tolerate a client that fails, so a transcript that is empty or cut short must stop the run, not shrink the result."""
    found = []
    for name, text in sorted(replies.items()):
        lines = [line.rstrip("\r") for line in text.splitlines()]
        keywords = smtp_keywords(lines)
        codes = [line[:4] for line in lines if re.match(r"^250[- ]", line)]
        expect(keywords and codes[-1] == "250 ", f"{what}: no complete reply in {name}")
        found += keywords
    return found


def key_paths(node, path):
    """Dotted paths of the keys of nested objects; values and arrays are not read."""
    if isinstance(node, dict):
        for key, value in node.items():
            name = f"{path}.{key}"
            yield name
            yield from key_paths(value, name)


def postfix(baseline, raw):
    ref = baseline["references"]["postfix"]
    version = read(raw, "mail_version.txt").strip()
    expect(version == ref["version"], f"postfix: oracle reports {version}, baseline pins {ref['version']}")
    packages = dict(line.split() for line in read(raw, "packages.txt").splitlines())
    expect(packages == ref["packages"], f"postfix: installed packages {packages} differ from the baseline")
    inv = Inventory("postfix", {"version": version, "packages": packages, "oracle": "tools/parity/postfix.Dockerfile"})
    src = inv.source("postconf-d", "postconf -d (parameter names; defaults are host-dependent and not recorded)")
    for line in read(raw, "postconf-d.txt").splitlines():
        match = re.match(r"^([A-Za-z0-9_]+) =", line)
        if match:
            inv.add("parameter", match.group(1), src)
    for flag, kind, what in (("m", "lookup-table-type", "lookup table types"),
                             ("a", "sasl-server-type", "SASL server plug-in types"),
                             ("A", "sasl-client-type", "SASL client plug-in types"),
                             ("l", "mailbox-lock-method", "mailbox locking methods")):
        src = inv.source(f"postconf-{flag}", f"postconf -{flag} ({what})")
        for line in read(raw, f"postconf-{flag}.txt").split():
            inv.add(kind, line, src)
    src = inv.source("postconf-T-public-key-algorithms", "postconf -T public-key-algorithms")
    for token in read(raw, "postconf-T-public-key-algorithms.txt").split():
        inv.add("tls-public-key-algorithm", token, src)
    src = inv.source("postconf-M", "postconf -M of the packaged master.cf.dist (service name and type)")
    src_type = inv.source("postconf-M-types", "postconf -M (service types used by the packaged master.cf.dist, "
                          "including its commented-out entries)")
    for line in read(raw, "postconf-M.txt").splitlines():
        fields = line.split()
        if len(fields) >= 2:
            inv.add("master-service", f"{fields[0]}/{fields[1]}", src)
            inv.add("master-service-type", fields[1], src_type)
    expect(not read(raw, "postconf-M-examples.err").strip(), "postfix: postconf rejected the enabled example entries")
    src = inv.source("postconf-M-examples", "postconf -M of the packaged master.cf.dist with its commented-out service "
                     "entries enabled (service name and type; entries not active by default)")
    for line in read(raw, "postconf-M-examples.txt").splitlines():
        fields = line.split()
        if len(fields) >= 2:
            inv.add("master-service-type", fields[1], src_type)
            if ("master-service", f"{fields[0]}/{fields[1]}") not in inv.items:
                inv.add("master-service-example", f"{fields[0]}/{fields[1]}", src)
    src = inv.source("postconf-F", "postconf -F (master.cf field names)")
    for line in read(raw, "postconf-F.txt").splitlines():
        match = re.match(r"^[^/\s]+/[^/\s]+/([a-z_]+) =", line)
        expect(match, f"postfix: unparsed postconf -F line {line[:60]!r}")
        inv.add("master-field", match.group(1), src)
    src = inv.source("postconf-t", "postconf -t (bounce template names; the template text is not kept)")
    names = read(raw, "postconf-t-names.txt").split()
    expect(names, "postfix: no bounce template names")
    for name in names:
        inv.add("bounce-template", name, src)
    # Restriction names are taken only where the oracle prints them as the value of a *_restrictions parameter.
    src = inv.source("postconf-d-restrictions", "postconf -d (names in the default values of smtpd_*_restrictions)")
    for line in read(raw, "postconf-d.txt").splitlines():
        match = re.match(r"^smtpd_[a-z_]+_restrictions = (.*)$", line)
        if match:
            for group in re.findall(r"\{([^{}]*)\}", match.group(1)):
                for token in re.split(r"[,\s]+", group):
                    if re.fullmatch(r"[a-z]+(_[a-z0-9]+)+", token):
                        inv.add("restriction-name", token, src)
    src = inv.source("postconf-P-examples-restrictions", "postconf -P of the packaged master.cf.dist with its "
                     "commented-out service entries enabled (names in the values of smtpd_*_restrictions overrides)")
    for line in read(raw, "postconf-P-examples.txt").splitlines():
        match = re.match(r"^\S+/smtpd_[a-z_]+_restrictions = (.*)$", line)
        if match:
            for token in re.split(r"[,\s]+", match.group(1)):
                if re.fullmatch(r"[a-z]+(_[a-z0-9]+)*", token):
                    inv.add_new("restriction-name", token, src)
    src_man = inv.source("manual-pages", "manual pages installed by the pinned packages (dpkg -L)")
    src_cmd = inv.source("programs", "programs installed by the pinned packages in /usr/sbin, /usr/bin (dpkg -L)")
    src_daemon = inv.source("daemon-programs", "programs in daemon_directory /usr/lib/postfix/sbin (dpkg -L)")
    for path in read(raw, "files.txt").splitlines():
        man = re.match(r"^/usr/share/man/man(\d)/(.+)\.(\d)\.gz$", path)
        if man:
            inv.add("manual-page", f"{man.group(2)}.{man.group(3)}", src_man)
        elif re.match(r"^/usr/(s?bin)/[^/]+$", path):
            inv.add("command", path.rsplit("/", 1)[1], src_cmd)
        elif path.startswith("/usr/lib/postfix/sbin/"):
            inv.add("daemon-program", path.rsplit("/", 1)[1], src_daemon)
    src = inv.source("ehlo", "EHLO reply of the default smtpd on loopback, XCLIENT and XFORWARD authorized for the client")
    lines = read(raw, "ehlo.txt").splitlines()
    expect(lines and lines[-1].startswith("250 "), "postfix: incomplete EHLO reply")
    for line in lines[1:]:
        inv.add("ehlo-keyword", line[4:].split()[0], src)
    src = inv.source("ehlo-tls-sasl", "EHLO replies of the same smtpd before and after STARTTLS, with a test certificate "
                     "and smtpd_sasl_type=dovecot against the pinned Dovecot oracle (posttls-finger chat log)")
    src_mech = inv.source("ehlo-auth", "AUTH line of those EHLO replies (mechanisms offered by the pinned Dovecot oracle "
                          "with its default auth_mechanisms)")
    chat = read(raw, "ehlo-tls.txt")
    expect(re.search(r"^posttls-finger: \S+ TLS connection established", chat, re.M), "postfix: no TLS session")
    replies = [m.group(1) for m in re.finditer(r"^posttls-finger: < (.*)$", chat, re.M)]
    keywords = smtp_keywords(replies)
    expect({"STARTTLS", "AUTH"} <= {k for k, _ in keywords}, "postfix: STARTTLS or AUTH not advertised")
    for keyword, arguments in keywords:
        inv.add_new("ehlo-keyword", keyword, src)
        if keyword == "AUTH":
            for mechanism in arguments:
                inv.add("sasl-mechanism", mechanism, src_mech)
    # PRD 0093 E-4: restriction names beyond those postconf prints. The program decides; nothing is taken from a manual.
    src = inv.source("smtpd-restriction-probe", "smtpd evaluates the name as the only restriction of a restriction class "
                     "and does not log it as unknown or as removed; candidates are the words in the smtpd program that "
                     "begin with check, defer, permit, reject, sleep or warn, so the list is partial")
    candidates = read(raw, "restriction-candidates.txt").split()
    replies = [line.split() for line in read(raw, "restriction-replies.txt").splitlines()]
    expect(len(candidates) == len(set(candidates)) and [r[0] for r in replies] == candidates
           and all(len(r) == 2 and re.fullmatch(r"[245]\d\d", r[1]) for r in replies),
           "postfix: the restriction probe did not get a reply for every candidate")
    refused = set(re.findall(r'^(?:unknown smtpd restriction: |support for restriction )"([a-z0-9_]+)"',
                             read(raw, "restriction-warnings.txt"), re.M))
    expect(refused <= set(candidates) and "inventory_no_such_restriction" in refused,
           "postfix: the restriction probe did not refuse its control name")
    printed = {ident for kind, ident in inv.items if kind == "restriction-name"}
    expect(printed and printed <= set(candidates) - refused,
           "postfix: the restriction probe refused a name that postconf prints as a restriction")
    for name in candidates:
        if name not in refused:
            inv.add_new("restriction-name", name, src)
    return inv


def dovecot(baseline, raw):
    ref = baseline["references"]["dovecot"]
    version = read(raw, "version.txt").split()[0]
    expect(version == ref["version"], f"dovecot: oracle reports {version}, baseline pins {ref['version']}")
    config = read(raw, "doveconf-a.txt")
    pigeonhole = re.search(r"^# Pigeonhole version (\S+)", config, re.M)
    expect(pigeonhole and pigeonhole.group(1) == ref["pigeonhole_version"], "dovecot: Pigeonhole version mismatch")
    inv = Inventory("dovecot", {"version": version, "pigeonhole_version": pigeonhole.group(1), "oracle": ref["image"]})
    src_set = inv.source("doveconf-a", "doveconf -a (top-level setting names)")
    src_filter = inv.source("doveconf-a-filters", "doveconf -a (named filter and block types)")
    src_group = inv.source("doveconf-a-groups", "doveconf -a (setting group names included with @)")
    depth = 0
    for line in config.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.endswith("{"):
            inv.add("config-filter", stripped.split()[0], src_filter)
            depth += 1
        elif stripped == "}":
            depth -= 1
        elif depth == 0 and stripped.startswith("@"):
            inv.add("setting-group", re.match(r"^@([A-Za-z0-9_]+) =", stripped).group(1), src_group)
        elif depth == 0:
            match = re.match(r"^([A-Za-z0-9_]+) =", stripped)
            expect(match, f"dovecot: unparsed doveconf line {stripped[:60]!r}")
            inv.add("setting", match.group(1), src_set)
    expect(depth == 0, "dovecot: unbalanced doveconf output")
    src = inv.source("doveconf-a-minimal", "doveconf -a of a configuration that sets only dovecot_config_version and "
                     "dovecot_storage_version (top-level setting names not shown as such by the image's configuration)")
    for line in read(raw, "doveconf-a-minimal.txt").splitlines():
        match = re.match(r"^([A-Za-z0-9_]+) =", line)
        if match:
            inv.add_new("setting", match.group(1), src)
    src = inv.source("doveconf-d", "doveconf -d of that configuration (built-in default blocks: nested block headers "
                     "joined with ' > '; the settings inside are not recorded)")
    stack = []
    for line in read(raw, "doveconf-d.txt").splitlines():
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        if stripped.endswith(" {"):
            stack.append(stripped[:-2].strip())
            inv.add("default-block", " > ".join(stack), src)
        elif stripped == "}":
            expect(stack, "dovecot: unbalanced doveconf -d output")
            stack.pop()
    expect(not stack, "dovecot: unbalanced doveconf -d output")
    src = inv.source("doveadm-help", "doveadm help (command words and listed sub-commands)")
    for line in read(raw, "doveadm-help.txt").splitlines():
        match = re.match(r"^  ([a-z0-9-]+)(?:\s+(.*))?$", line)
        if not match:
            continue
        command, args = match.group(1), (match.group(2) or "").strip()
        inv.add("doveadm-command", command, src)
        if re.fullmatch(r"[a-z0-9-]+(\|[a-z0-9-]+)*", args):
            for sub in args.split("|"):
                inv.add("doveadm-command", f"{command} {sub}", src)
    src = inv.source("doveadm-usage", "usage printed by each doveadm command that lists sub-commands (command words)")
    for path in sorted(raw.glob("doveadm-usage-*.txt")):
        command = path.name[len("doveadm-usage-"):-len(".txt")]
        expect(("doveadm-command", command) in inv.items, f"dovecot: usage file for unknown command {command}")
        for line in path.read_text().splitlines():
            match = re.match(r"^  ([a-z0-9-]+)(?:\s+(.*))?$", line)
            if not match:
                continue
            sub, args = match.group(1), (match.group(2) or "").strip()
            inv.add_new("doveadm-command", f"{command} {sub}", src)
            if re.fullmatch(r"[a-z0-9-]+(\|[a-z0-9-]+)*", args):
                for word in args.split("|"):
                    inv.add_new("doveadm-command", f"{command} {sub} {word}", src)
    src = inv.source("doveadm-dump-types", "doveadm dump -t with an unknown type (the types it lists)")
    match = re.search(r"^Available dump types: (.*)$", read(raw, "doveadm-dump-types.txt"), re.M)
    expect(match, "dovecot: doveadm dump did not list its types")
    for token in match.group(1).split():
        inv.add("doveadm-dump-type", token, src)
    build = read(raw, "build-options.txt")
    for label, kind in (("SQL driver plugins", "sql-driver"), ("Passdb", "passdb-driver"), ("Userdb", "userdb-driver")):
        match = re.search(rf"^{label}: (.*)$", build, re.M)
        expect(match, f"dovecot: build options lack {label}")
        src = inv.source(f"build-options-{kind}", f"dovecot --build-options ({label})")
        for token in match.group(1).split():
            inv.add(kind, re.sub(r"\(plugin\)$", "", token), src)
    src_man = inv.source("manual-pages", "manual pages in the image (/dovecot/share/man)")
    src_prog = inv.source("programs", "programs in the image (/dovecot/bin, /dovecot/sbin, /dovecot/libexec/dovecot)")
    src_plugin = inv.source("plugins", "plug-in modules in the image (lib*_plugin.so under /dovecot/lib/dovecot/modules)")
    src_module = inv.source("modules", "other loadable modules in the image (/dovecot/lib/dovecot/modules)")
    for path in read(raw, "files.txt").splitlines():
        man = re.match(r"^dovecot/share/man/man(\d)/(.+)\.(\d)$", path)
        if man:
            inv.add("manual-page", f"{man.group(2)}.{man.group(3)}", src_man)
        elif re.match(r"^dovecot/(bin|sbin|libexec/dovecot)/[^/]+$", path):
            inv.add("program", path.rsplit("/", 1)[1], src_prog)
        elif path.startswith("dovecot/lib/dovecot/modules/") and path.endswith(".so"):
            relative = path[len("dovecot/lib/dovecot/modules/"):]
            name = relative.rsplit("/", 1)[-1]
            plugin = re.fullmatch(r"lib(?:\d+_)?(.+)_plugin\.so", name)
            if plugin:
                inv.add("plugin", plugin.group(1), src_plugin)
            else:
                stem = re.sub(r"^lib", "", name[:-3])
                inv.add("module", "/".join(relative.split("/")[:-1] + [stem]), src_module)
    src = inv.source("imap-capability", "IMAP CAPABILITY of a pre-authenticated synthetic session (doveadm exec imap)")
    match = re.search(r"^\* CAPABILITY (.*)$", read(raw, "imap.txt"), re.M)
    expect(match, "dovecot: no IMAP CAPABILITY reply")
    for token in match.group(1).split():
        inv.add("imap-capability", token, src)
    src_mech = inv.source("advertised-mechanisms", "sign-in mechanisms advertised by the running instance (IMAP AUTH=, "
                          "POP3 and ManageSieve SASL, submission AUTH) with the default auth_mechanisms")
    src = inv.source("imap-capability-plugins", "IMAP CAPABILITY of a pre-authenticated synthetic session with every "
                     "installed mail plug-in that such a session can load (added in file order, kept if it starts)")
    match = re.search(r"^\* CAPABILITY (.*)$", read(raw, "imap-all-plugins.txt"), re.M)
    expect(match, "dovecot: no IMAP CAPABILITY reply with plug-ins loaded")
    for token in match.group(1).split():
        inv.add_new("imap-capability", token, src)
    src = inv.source("imap-capability-live", "IMAP CAPABILITY of a running instance (the image's configuration with a "
                     "test certificate): before STARTTLS, after STARTTLS and after LOGIN")
    live = read(raw, "live-imap-clear.txt") + read(raw, "live-imap-tls.txt")
    expect(re.search(r"^b OK", read(raw, "live-imap-tls.txt"), re.M), "dovecot: IMAP LOGIN over TLS failed")
    lists = re.findall(r"^\* (?:OK \[)?CAPABILITY ([^\]\r\n]*)", live, re.M)
    expect(len(lists) >= 4, "dovecot: incomplete live IMAP capability replies")
    for tokens in lists:
        for token in tokens.split():
            inv.add_new("imap-capability", token, src)
            if token.startswith("AUTH="):
                inv.add("sasl-mechanism", token[5:], src_mech)
    src = inv.source("pop3-capability", "POP3 CAPA of a pre-authenticated synthetic session (doveadm exec pop3)")
    capa = read(raw, "pop3.txt").replace("\r", "").split("\n")
    start = capa.index("CAPA") if "CAPA" in capa else capa.index("+OK") + 1
    for line in capa[start + 1:]:
        if line == ".":
            break
        if line and not line.startswith("+OK"):
            inv.add("pop3-capability", line.split()[0], src)
    src = inv.source("pop3-capability-live", "POP3 CAPA of the running instance: before STLS, after STLS and after sign-in")
    live = (read(raw, "live-pop3-clear.txt") + read(raw, "live-pop3-tls.txt")).replace("\r", "").split("\n")
    expect(live.count("CAPA") >= 3 and "+OK Logged in." in live, "dovecot: incomplete live POP3 replies")
    listing = False
    for line in live:
        if line == "CAPA":
            listing = True
        elif line == "." or line.startswith("+OK"):
            listing = False
        elif listing and line:
            words = line.split()
            inv.add_new("pop3-capability", words[0], src)
            if words[0] == "SASL":
                for mechanism in words[1:]:
                    inv.add("sasl-mechanism", mechanism, src_mech)
    for name, kind, what, files in (
            ("submission", "submission-ehlo-keyword", "EHLO replies of the running submission service before and after "
             "STARTTLS", ("live-submission-clear.txt", "live-submission-tls.txt")),
            ("lmtp", "lmtp-lhlo-keyword", "LHLO reply of the running LMTP service on its TLS listener",
             ("live-lmtp-tls.txt",))):
        src = inv.source(kind, what)
        for keyword, arguments in live_keywords({f: read(raw, f) for f in files}, f"dovecot {name}"):
            inv.add(kind, keyword, src)
            if keyword == "AUTH":
                for mechanism in arguments:
                    inv.add("sasl-mechanism", mechanism, src_mech)
    sieve = read(raw, "managesieve.txt").replace("\r", "")
    src_cap = inv.source("managesieve-capability", "ManageSieve CAPABILITY of a pre-authenticated synthetic session")
    src_ext = inv.source("sieve-extensions", "SIEVE line of the ManageSieve CAPABILITY reply (extensions enabled by default)")
    src_notify = inv.source("sieve-notify-methods", "NOTIFY line of the ManageSieve CAPABILITY reply")
    for name, value in re.findall(r'^"([A-Z0-9-]+)"(?: "([^"]*)")?$', sieve, re.M):
        inv.add("managesieve-capability", name, src_cap)
        if name == "SIEVE":
            for token in value.split():
                inv.add("sieve-extension", token, src_ext)
        elif name == "NOTIFY":
            for token in value.split():
                inv.add("sieve-notify-method", token, src_notify)
    src_cap = inv.source("managesieve-capability-live", "ManageSieve capabilities of the running instance before and "
                         "after STARTTLS")
    src_ext = inv.source("sieve-extensions-plugins", "SIEVE line of the ManageSieve CAPABILITY reply with every installed "
                         "Sieve plug-in that such a session can load")
    live = (read(raw, "live-managesieve-clear.txt") + read(raw, "live-managesieve-tls.txt")
            + read(raw, "managesieve-all-plugins.txt")).replace("\r", "")
    expect('"STARTTLS"' in live and "TLS negotiation successful" in live, "dovecot: incomplete live ManageSieve replies")
    for name, value in re.findall(r'^"([A-Z0-9-]+)"(?: "([^"]*)")?$', live, re.M):
        inv.add_new("managesieve-capability", name, src_cap)
        if name == "SIEVE":
            for token in value.split():
                inv.add_new("sieve-extension", token, src_ext)
        elif name == "SASL":
            for mechanism in value.split():
                inv.add("sasl-mechanism", mechanism, src_mech)
    src = inv.source("sieve-compiler-probe", "sievec accepts the name with -x +NAME and a script that requires it; "
                     "candidates are the underscore-separated words of sieve_* setting names, so the list is partial")
    verdicts = [line.split() for line in read(raw, "sieve-candidates.txt").splitlines()]
    expect(verdicts and all(len(v) == 2 and v[0] in ("known", "unknown") for v in verdicts), "dovecot: bad Sieve probe")
    for verdict, name in verdicts:
        if verdict == "known":
            inv.add_new("sieve-extension", name, src)
    src = inv.source("mail-driver-probe", "imap accepts the name as mail_driver (it does not answer Unknown mail storage "
                     "driver); candidates are the nameless top-level blocks of doveconf -d and the first words of "
                     "setting names, so the list is partial")
    verdicts = [line.split() for line in read(raw, "mail-drivers.txt").splitlines()]
    expect(verdicts and all(len(v) == 2 and v[0] in ("known", "unknown") for v in verdicts), "dovecot: bad driver probe")
    for verdict, name in verdicts:
        if verdict == "known":
            inv.add("mail-storage-driver", name, src)
    # PRD 0093 E-4.
    src = inv.source("doveadm-pw-l", "doveadm pw -l (password scheme names)")
    schemes = read(raw, "password-schemes.txt").split()
    expect(schemes and all(re.fullmatch(r"[A-Z0-9-]+", s) for s in schemes), "dovecot: bad password scheme list")
    for scheme in schemes:
        inv.add("password-scheme", scheme, src)
    src = inv.source("doveconf-section-probe", "doveconf accepts a configuration with one empty section of that name, "
                     "with or without a section name; candidates are the setting names and their leading parts that "
                     "end before an underscore, so the list is partial")
    verdicts = [line.split() for line in read(raw, "section-candidates.txt").splitlines()]
    expect(verdicts and all(len(v) == 2 and v[0] in ("named", "nameless", "unknown", "crashed") for v in verdicts),
           "dovecot: bad section probe")
    accepted = [name for verdict, name in verdicts if verdict in ("named", "nameless")]
    expect("namespace" in accepted and len(accepted) < len(verdicts), "dovecot: the section probe did not discriminate")
    for name in accepted:
        inv.add_new("config-filter", name, src)
    src = inv.source("auth-mechanism-probe", "the auth service starts with the name as its only auth_mechanisms value, or "
                     "stops for a reason other than an unknown mechanism; candidates are the upper-case words in the "
                     "auth program and its modules, so the list is partial")
    verdicts = [line.split() for line in read(raw, "auth-mechanisms.txt").splitlines()]
    expect(verdicts and all(len(v) == 2 and v[0] in ("known", "unknown") for v in verdicts), "dovecot: bad mechanism probe")
    expect(["unknown", "INVENTORY-NO-SUCH-MECHANISM"] in verdicts and ["known", "PLAIN"] in verdicts,
           "dovecot: the mechanism probe did not refuse its control name or did not accept PLAIN")
    advertised = {ident for kind, ident in inv.items if kind == "sasl-mechanism"}
    expect(advertised <= {name for verdict, name in verdicts if verdict == "known"},
           "dovecot: the mechanism probe refused a mechanism that the running instance advertises")
    for verdict, name in verdicts:
        if verdict == "known":
            inv.add_new("sasl-mechanism", name, src)
    meta = next(m for m in baseline["public_metadata"] if m["id"] == "dovecot-rfc-summary")
    src = inv.source("rfc-summary", f"{meta['url']} (sha256 {meta['sha256']}): RFC numbers and extension headings")
    section = None
    for line in read(raw.parent / "public", "dovecot-rfc-summary.txt").splitlines():
        heading = re.match(r"^(#{2,3}) (.+)$", line)
        if heading:
            if heading.group(1) == "##":
                section = heading.group(2).strip()
            else:
                inv.add("documented-extension", heading.group(2).strip(), src, section=[section])
            continue
        for number in re.findall(r"\[\[rfc,(\d+)\]\]", line):
            expect(section, "dovecot: RFC reference before any section heading")
            inv.add("rfc", number, src, section=[section])
    return inv


def flatten_options(node, path, inv, src):
    for key, value in node.items():
        if not isinstance(value, dict):
            continue
        name = f"{path}.{key}" if path else key
        inv.add("option", name, src, type=value.get("type") if isinstance(value.get("type"), str) else None)
        flatten_options(value, name, inv, src)


def schema_paths(node, path, found):
    """Option paths, with the types the help gives, of one module's registered help. A choice (one_of with options named
    variant_N) and an array (item) describe the same path, so they add no path component; every other object-valued key
    does. Descriptions, defaults and examples are strings and are never read."""
    for key, value in node.items():
        if not isinstance(value, dict):
            continue
        if (key == "options" and node.get("type") == "one_of" and value
                and all(re.fullmatch(r"variant_\d+", name) for name in value)):
            for variant in value.values():
                if isinstance(variant, dict):
                    schema_paths(variant, path, found)
        elif key == "item" and node.get("type") == "array":
            schema_paths(value, path, found)
        else:
            name = f"{path}.{key}"
            found.setdefault(name, set())
            if isinstance(value.get("type"), str):
                found[name].add(value["type"])
            schema_paths(value, name, found)


def rspamd(baseline, raw):
    ref = baseline["references"]["rspamd"]
    match = re.search(r"version (\S+)", read(raw, "rspamadm-version.txt"))
    expect(match and match.group(1) == ref["version"], f"rspamd: oracle reports {match and match.group(1)}")
    inv = Inventory("rspamd", {"version": match.group(1), "oracle": ref["image"]})
    src = inv.source("configdump-m", "rspamadm configdump -m (module names and default state)")
    for line in read(raw, "modules.txt").splitlines():
        state = re.match(r"^Modules (enabled|disabled \(([^)]*)\)):(.*)$", line)
        if not state:
            continue
        label = "enabled" if state.group(1) == "enabled" else f"disabled-{state.group(2).replace(' ', '-').lower()}"
        for name in state.group(3).split(","):
            if name.strip():
                inv.add("module", name.strip(), src, state=label)
    src = inv.source("configdump-d", "rspamadm configdump -d -j (symbol names and symbol types)")
    for name, details in json.loads(read(raw, "symbols.json"))["symbols"].items():
        inv.add("symbol", name, src, type=details.get("type"))
    src_group = inv.source("configdump-d-groups", "rspamadm configdump -d -j (symbol group names)")
    for details in json.loads(read(raw, "symbols.json"))["symbols"].values():
        for group in ([details["group"]] if "group" in details else []) + list(details.get("groups", [])):
            inv.add("symbol-group", group, src_group)
    help_tree = json.loads(read(raw, "confighelp.json"))
    src = inv.source("confighelp", "rspamadm confighelp -j (option paths and value types)")
    flatten_options(help_tree, "", inv, src)
    src = inv.source("confighelp-workers", "rspamadm confighelp -j (worker types under workers)")
    for worker in help_tree["workers"]:
        if isinstance(help_tree["workers"][worker], dict):
            inv.add("worker-type", worker, src)
    dynamic = json.loads(read(raw, "dynamic.json"))["modules"]
    src_default = inv.source("configdump-dynamic-defaults", "rspamadm configdump --dynamic -j (key paths of the defaults "
                             "each module registers; values are not recorded)")
    src_dynamic = inv.source("configdump-dynamic-names", "rspamadm configdump --dynamic -j (option names each module "
                             "lists as dynamic)")
    src_static = inv.source("configdump-dynamic-static", "rspamadm configdump --dynamic -j (key paths the packaged "
                            "configuration sets in each module section, rule names included; values are not recorded)")
    for module in sorted(dynamic):
        state = dynamic[module]
        for path in key_paths(state.get("defaults"), module):
            inv.add("module-option", path, src_default)
        for name in state.get("dynamic") or []:
            if isinstance(name, str) and name != "*":
                inv.add_new("module-option", f"{module}.{name}", src_dynamic)
        for path in key_paths(state.get("static"), module):
            inv.add("packaged-config-key", path, src_static)
    # PRD 0093 E-4 (order step 8b): the key paths of the worker, actions and modules sections of the packaged configuration.
    # The help above does not report every key of these sections: the listen address of a worker is one it leaves out.
    # The group sections were added for the score table of Engine A: the help names a group's two limits and not the
    # keys that give a symbol its weight. Group and symbol names are part of a path. No weight or description is read.
    src = inv.source("configdump-core-sections", "rspamadm configdump -C (key paths the packaged configuration sets in its "
                     "actions, group, modules and worker sections, with the names of workers, upstreams, groups and "
                     "symbols; values are not recorded)")
    core = json.loads(read(raw, "configdump.json"))
    for section in ("actions", "modules"):
        expect(isinstance(core.get(section), dict), f"rspamd: the packaged configuration has no {section} section")
        for path in key_paths(core[section], section):
            inv.add("packaged-config-key", path, src)
    expect(isinstance(core.get("group"), list) and core["group"], "rspamd: the packaged configuration has no group section")
    for group in core["group"]:
        expect(isinstance(group, dict), "rspamd: unexpected group section in the packaged configuration")
        for path in key_paths(group, "group"):
            inv.add("packaged-config-key", path, src)
    expect(isinstance(core.get("worker"), list) and core["worker"], "rspamd: the packaged configuration has no worker section")
    for worker in core["worker"]:
        expect(isinstance(worker, dict), "rspamd: unexpected worker section in the packaged configuration")
        for path in key_paths(worker, "worker"):
            inv.add("packaged-config-key", path, src)
    # PRD 0093 E-4: option paths of the modules that register their help under their own name (milter_headers among them).
    src = inv.source("confighelp-modules", "rspamadm confighelp -j MODULE for each module of configdump -m (option paths "
                     "and value types of the help a module registers; a path reached with more than one type has none)")
    with_help = 0
    for module in sorted(ident for kind, ident in inv.items if kind == "module"):
        text = read(raw, f"confighelp-module-{module}.json").strip()
        tree = json.loads(text) if text else {}
        if not tree:
            continue
        expect(list(tree) == [module] and isinstance(tree[module], dict), f"rspamd: unexpected help for module {module}")
        with_help += 1
        found = {}
        schema_paths(tree[module], module, found)
        for path, types in sorted(found.items()):
            inv.add_new("module-option", path, src, type=types.pop() if len(types) == 1 else None)
    expect(with_help, "rspamd: no module printed help under its own name")
    src = inv.source("rspamadm-help", "rspamadm help (command names)")
    for line in read(raw, "rspamadm-help.txt").splitlines():
        command = re.match(r"^  ([a-z0-9_]+)\s", line)
        if command:
            inv.add("rspamadm-command", command.group(1), src)
    src = inv.source("rspamc-commands", "rspamc --commands (command names)")
    for line in read(raw, "rspamc-commands.txt").splitlines():
        command = re.match(r"^\s+([a-z0-9_]+) \((normal|control)", line)
        if command:
            inv.add("rspamc-command", command.group(1), src)
    return inv


def smtp_replies(lines):
    """The keyword lists of each complete multi-line 250 reply, in order, with the mechanisms of its AUTH line."""
    replies, current, first = [], None, True
    for line in lines:
        match = re.match(r"^250([- ])(.*)$", line.rstrip("\r"))
        if not match:
            current, first = None, True
            continue
        if first:
            current = {"advertised": [], "mechanisms": []}
        else:
            words = match.group(2).split()
            current["advertised"].append(words[0])
            if words[0] == "AUTH":
                current["mechanisms"] += words[1:]
        first = match.group(1) == " "
        if first:
            replies.append(current)
    return replies


def pop3_listings(text):
    """The capability listings of each CAPA reply, in order, with the mechanisms of its SASL line."""
    listings, current = [], None
    for line in text.replace("\r", "").split("\n"):
        if line == "CAPA":
            current = {"advertised": [], "mechanisms": []}
        elif current is not None and line == ".":
            listings.append(current)
            current = None
        elif current is not None and line and not line.startswith("+OK"):
            words = line.split()
            current["advertised"].append(words[0])
            if words[0] == "SASL":
                current["mechanisms"] += words[1:]
    return listings


def imap_listings(text):
    """The capability lists of each untagged CAPABILITY reply, in order, with the mechanisms of its AUTH= items."""
    return [{"advertised": tokens.split(), "mechanisms": [t[5:] for t in tokens.split() if t.startswith("AUTH=")]}
            for tokens in re.findall(r"^\* CAPABILITY ([^\r\n]*)", text, re.M)]


def managesieve_listing(text):
    pairs = re.findall(r'^"([A-Z0-9-]+)"(?: "([^"]*)")?$', text.replace("\r", ""), re.M)
    return {"advertised": [name for name, _ in pairs],
            "mechanisms": [m for name, value in pairs if name == "SASL" for m in value.split()]}


def transcripts(raw):
    """What each reference listener advertised in each phase of the live probes. Identifiers only: no banner, host
    name, argument or reply text is kept. Every phase must be present, or the run stops."""
    found = []

    def phase(ident, product, protocol, kind, tls, authenticated, listing):
        expect(listing and listing["advertised"], f"transcripts: no capabilities for {ident}")
        found.append({"id": ident, "product": product, "protocol": protocol, "kind": kind, "tls": tls,
                      "authenticated": authenticated, "advertised": sorted(set(listing["advertised"])),
                      "mechanisms": sorted(set(listing["mechanisms"]))})

    default = smtp_replies(read(raw / "postfix", "ehlo.txt").splitlines())
    expect(len(default) == 1, "transcripts: the default Postfix EHLO reply is incomplete")
    phase("postfix-smtp-default-clear", "postfix", "smtp", "ehlo-keyword", False, False, default[0])
    chat = [m.group(1) for m in re.finditer(r"^posttls-finger: < (.*)$", read(raw / "postfix", "ehlo-tls.txt"), re.M)]
    replies = smtp_replies(chat)
    expect(len(replies) == 2, "transcripts: Postfix did not reply to EHLO both before and after STARTTLS")
    phase("postfix-smtp-tls-enabled-clear", "postfix", "smtp", "ehlo-keyword", False, False, replies[0])
    phase("postfix-smtp-tls-enabled-tls", "postfix", "smtp", "ehlo-keyword", True, False, replies[1])

    dovecot_raw = raw / "dovecot"
    clear = imap_listings(read(dovecot_raw, "live-imap-clear.txt"))
    tls_text = read(dovecot_raw, "live-imap-tls.txt")
    before, logged_in, after = tls_text.partition("\nb OK")
    expect(clear and logged_in and imap_listings(before) and imap_listings(after), "transcripts: incomplete IMAP phases")
    phase("dovecot-imap-clear", "dovecot", "imap", "imap-capability", False, False, clear[-1])
    phase("dovecot-imap-tls", "dovecot", "imap", "imap-capability", True, False, imap_listings(before)[0])
    phase("dovecot-imap-authenticated", "dovecot", "imap", "imap-capability", True, True, imap_listings(after)[-1])
    clear = pop3_listings(read(dovecot_raw, "live-pop3-clear.txt"))
    tls_text = read(dovecot_raw, "live-pop3-tls.txt")
    before, logged_in, after = tls_text.partition("+OK Logged in.")
    expect(clear and logged_in and pop3_listings(before) and pop3_listings(after), "transcripts: incomplete POP3 phases")
    phase("dovecot-pop3-clear", "dovecot", "pop3", "pop3-capability", False, False, clear[-1])
    phase("dovecot-pop3-tls", "dovecot", "pop3", "pop3-capability", True, False, pop3_listings(before)[-1])
    phase("dovecot-pop3-authenticated", "dovecot", "pop3", "pop3-capability", True, True, pop3_listings(after)[-1])
    for name, protocol, kind, tls in (("live-submission-clear.txt", "smtp", "submission-ehlo-keyword", False),
                                      ("live-submission-tls.txt", "smtp", "submission-ehlo-keyword", True),
                                      ("live-lmtp-tls.txt", "lmtp", "lmtp-lhlo-keyword", True)):
        replies = smtp_replies(read(dovecot_raw, name).splitlines())
        expect(len(replies) == 1, f"transcripts: no complete reply in {name}")
        service = "submission" if "submission" in name else "lmtp"
        phase(f"dovecot-{service}-{'tls' if tls else 'clear'}", "dovecot", protocol, kind, tls, False, replies[0])
    tls_text = read(dovecot_raw, "live-managesieve-tls.txt")
    expect("TLS negotiation successful" in tls_text, "transcripts: no ManageSieve TLS phase")
    phase("dovecot-managesieve-clear", "dovecot", "managesieve", "managesieve-capability", False, False,
          managesieve_listing(read(dovecot_raw, "live-managesieve-clear.txt")))
    phase("dovecot-managesieve-tls", "dovecot", "managesieve", "managesieve-capability", True, False,
          managesieve_listing(tls_text))
    return found


def write_transcripts(found, path):
    lines = ["{", '  "schema": 1,', '  "generated_by": "bash tools/parity-inventory.sh",',
             '  "meaning": "What each pinned reference listener advertised in each phase of the live probes '
             '(tools/parity/introspect-*.sh): identifiers only, sorted. tls: the phase ran inside TLS. authenticated: '
             'after sign-in.",', '  "transcripts": [']
    lines += ["    " + json.dumps(entry, ensure_ascii=False) + ("," if index < len(found) - 1 else "")
              for index, entry in enumerate(found)]
    pathlib.Path(path).write_text("\n".join(lines + ["  ]", "}"]) + "\n")


def main(baseline_path, rawdir, outdir, transcriptdir=None):
    baseline = json.loads(pathlib.Path(baseline_path).read_text())
    raw = pathlib.Path(rawdir)
    out = pathlib.Path(outdir)
    for name, build in (("postfix", postfix), ("dovecot", dovecot), ("rspamd", rspamd)):
        count = build(baseline, raw / name).write(out / f"{name}.json")
        print(f"{name}: {count} identifiers")
    if transcriptdir is not None:
        found = transcripts(raw)
        write_transcripts(found, pathlib.Path(transcriptdir) / "reference.json")
        print(f"transcripts: {len(found)} phases")


if __name__ == "__main__":
    main(*sys.argv[1:])
