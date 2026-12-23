"""Turn raw oracle introspection output into the committed PRD 0072 inventory files.

Usage: python -I normalize.py BASELINE RAWDIR OUTDIR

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
    for line in read(raw, "postconf-M.txt").splitlines():
        fields = line.split()
        if len(fields) >= 2:
            inv.add("master-service", f"{fields[0]}/{fields[1]}", src)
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
    src = inv.source("pop3-capability", "POP3 CAPA of a pre-authenticated synthetic session (doveadm exec pop3)")
    capa = read(raw, "pop3.txt").replace("\r", "").split("\n")
    start = capa.index("CAPA") if "CAPA" in capa else capa.index("+OK") + 1
    for line in capa[start + 1:]:
        if line == ".":
            break
        if line and not line.startswith("+OK"):
            inv.add("pop3-capability", line.split()[0], src)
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


def main(baseline_path, rawdir, outdir):
    baseline = json.loads(pathlib.Path(baseline_path).read_text())
    raw = pathlib.Path(rawdir)
    out = pathlib.Path(outdir)
    for name, build in (("postfix", postfix), ("dovecot", dovecot), ("rspamd", rspamd)):
        count = build(baseline, raw / name).write(out / f"{name}.json")
        print(f"{name}: {count} identifiers")


if __name__ == "__main__":
    main(*sys.argv[1:])
