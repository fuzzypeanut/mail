"""PRD 0072 traceability checker (MAIL-0072-04, structural half).

Loads the source inventory (parity/inventory/*.json), the catalog crosswalk (the "catalog" of
prds/mail-native-parity-matrix.json, rendered in prds/mail-native-parity-catalog.md) and the capability matrix.

Fails on: malformed inventory or crosswalk entries, duplicate inventory identifiers, duplicate crosswalk keys,
duplicate mapping edges, crosswalk identifiers that are neither found in the inventory nor listed as pending in
parity/crosswalk-pending.json, stale pending entries, a markdown catalog that differs from the data, an out-of-date
parity/crosswalk-links.json, and summary counts that differ from the data.

Reports without failing: the PRD 0072 completion-gate items that cannot be satisfied yet (inventory identifiers with
no capability, capabilities pending classification, missing evidence targets, unresolved owner questions and crosswalk
keys still pending a source). --completion-gate makes those fail too.

Usage: python -I check.py ROOT [--write-links] [--completion-gate]
Standard library only. Nothing is classified here: a crosswalk key is linked to an inventory identifier only by the
exact rules in resolve().
"""
import collections
import json
import pathlib
import re
import sys

PRODUCTS = {"Postfix": "postfix", "Dovecot": "dovecot", "Rspamd": "rspamd"}
# Inventory kinds a crosswalk family may link to. A family with no kinds has nothing introspected yet, so all of its
# keys stay pending until a source is added.
FAMILY_KINDS = {
    "Postfix / manpages": ("manual-page", "command", "daemon-program"),
    "Postfix / extensions": ("ehlo-keyword",),
    "Dovecot / plugins": ("plugin", "module"),
    "Dovecot / IMAP RFCs": ("rfc", "documented-extension"),
    "Dovecot / POP RFCs": ("rfc", "documented-extension"),
    "Dovecot / delivery RFCs": ("rfc", "documented-extension"),
    "Dovecot / auth RFCs": ("rfc", "documented-extension"),
    "Dovecot / message RFCs": ("rfc", "documented-extension"),
    "Dovecot / formats": ("mail-storage-driver",),
    "Dovecot / admin commands": ("manual-page", "program"),
    "Rspamd / modules": ("module",),
    "Rspamd / workers": ("worker-type",),
    "Rspamd / protocols": (),
    "Rspamd / removed aliases": ("module",),
}
ITEM_KEYS = {"kind", "id", "type", "state", "section", "source"}
MAPPING_STATUSES = {"proposed-unverified"}
ROW_STATUSES = {"named-initial", "pending-classification"}
CAPABILITY = re.compile(r"^MAIL-(\d{4})-\d{2}$")


def text(value):
    """A non-empty string without surrounding whitespace."""
    return isinstance(value, str) and bool(value) and value == value.strip()


def resolve(family, identifier, index):
    """Inventory keys that a crosswalk key names exactly.

    Rules: the identifier equals an inventory identifier of a kind allowed for the family; a manual page also matches
    its name without the section suffix (postmap = postmap.1); a Dovecot plug-in or module also matches with "_"
    written as "-" (imap-acl = imap_acl), because the crosswalk uses the hyphenated spelling.
    """
    product = PRODUCTS[family.split(" / ")[0]]
    found = []
    for kind in FAMILY_KINDS[family]:
        for ident in index.get((product, kind), ()):
            names = {ident}
            if kind == "manual-page":
                names.add(re.sub(r"\.\d$", "", ident))
            if product == "dovecot" and kind in ("plugin", "module"):
                names.add(ident.rsplit("/", 1)[-1].replace("_", "-"))
            if identifier in names:
                found.append(f"{product}:{kind}:{ident}")
    return sorted(found)


def load(root):
    root = pathlib.Path(root)
    data = {
        "matrix": json.loads((root / "prds/mail-native-parity-matrix.json").read_text()),
        "catalog_md": (root / "prds/mail-native-parity-catalog.md").read_text(),
        "baseline": json.loads((root / "parity/baseline.json").read_text()),
        "pending": json.loads((root / "parity/crosswalk-pending.json").read_text()),
        "inventory": {},
    }
    for product in PRODUCTS.values():
        data["inventory"][product] = json.loads((root / f"parity/inventory/{product}.json").read_text())
    links = root / "parity/crosswalk-links.json"
    data["links"] = links.read_text() if links.exists() else None
    return data


def render_links(links):
    lines = ["{", '  "schema": 1,',
             '  "generated_by": "python -I tools/parity/check.py . --write-links",',
             '  "rule": "exact identifier match only; see resolve() in tools/parity/check.py",', '  "links": [']
    for index, (key, refs) in enumerate(sorted(links.items())):
        entry = {"family": key[0], "identifier": key[1], "inventory": refs}
        lines.append("    " + json.dumps(entry, ensure_ascii=False) + ("," if index < len(links) - 1 else ""))
    return "\n".join(lines + ["  ]", "}"]) + "\n"


def markdown_edges(text):
    edges = []
    for line in text.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")] if line.startswith("| ") else []
        if len(cells) == 5 and cells[0].split(" / ")[0] in PRODUCTS:
            capabilities = cells[2].split("; ")
            prds = [re.match(r"^\[(\d{4}) ", link) for link in cells[3].split("; ")]
            if len(prds) != len(capabilities) or not all(prds):
                edges.append((cells[0], cells[1], cells[2], cells[3]))
                continue
            for capability, prd in zip(capabilities, prds):
                edges.append((cells[0], cells[1], capability, prd.group(1)))
    return edges


def check(data):
    errors, report = [], collections.OrderedDict()
    err = errors.append
    baseline, matrix = data["baseline"], data["matrix"]

    # Inventory structure.
    index, all_items = collections.defaultdict(list), {}
    for product, inv in data["inventory"].items():
        ref = baseline["references"][product]
        if inv.get("schema") != 1 or inv.get("product") != product:
            err(f"inventory {product}: wrong schema or product")
            continue
        if inv.get("reference", {}).get("version") != ref["version"]:
            err(f"inventory {product}: version {inv.get('reference', {}).get('version')} is not the baseline {ref['version']}")
        sources = inv.get("sources")
        if not isinstance(sources, dict) or not all(text(k) and text(v) for k, v in sources.items()):
            err(f"inventory {product}: malformed sources")
            continue
        seen = set()
        for item in inv.get("items", []):
            if not isinstance(item, dict) or set(item) - ITEM_KEYS or not {"kind", "id", "source"} <= set(item):
                err(f"inventory {product}: malformed item {item!r}")
                continue
            if not all(text(item[k]) for k in item.keys() & {"kind", "id", "source", "type", "state"}) or (
                    "section" in item and not (isinstance(item["section"], list) and item["section"]
                                               and all(map(text, item["section"]))
                                               and len(set(item["section"])) == len(item["section"]))):
                err(f"inventory {product}: malformed item {item!r}")
                continue
            if item["source"] not in inv.get("sources", {}):
                err(f"inventory {product}: item {item['kind']}:{item['id']} names undeclared source {item['source']}")
            key = (item["kind"], item["id"])
            if key in seen:
                err(f"inventory {product}: duplicate identifier {item['kind']}:{item['id']}")
            seen.add(key)
            index[(product, item["kind"])].append(item["id"])
            all_items[f"{product}:{item['kind']}:{item['id']}"] = product
    planning = matrix.get("baseline", {})
    for product, key in (("postfix", "postfix"), ("dovecot", "dovecot_ce"), ("rspamd", "rspamd")):
        if planning.get(key) != baseline["references"][product]["version"]:
            err(f"matrix baseline {key}={planning.get(key)} differs from parity/baseline.json")

    # Capabilities.
    rows = {}
    for group in matrix["groups"]:
        for row in group["rows"]:
            if row["id"] in rows:
                err(f"matrix: duplicate capability {row['id']}")
            rows[row["id"]] = row
            if row.get("catalog_mapping_status") not in ROW_STATUSES:
                err(f"matrix: {row['id']} has catalog_mapping_status {row.get('catalog_mapping_status')!r}")

    # Crosswalk structure, duplicate keys and duplicate edges.
    keys, edges, mapped = collections.Counter(), collections.Counter(), collections.defaultdict(set)
    valid_keys = []
    for entry in matrix.get("catalog", []):
        if not isinstance(entry, dict) or set(entry) != {"family", "identifier", "mappings"}:
            err(f"crosswalk: malformed entry {entry!r}")
            continue
        family, identifier, mappings = entry["family"], entry["identifier"], entry["mappings"]
        if family not in FAMILY_KINDS:
            err(f"crosswalk: unknown catalog family {family!r}")
            continue
        if not isinstance(identifier, str) or not identifier or identifier != identifier.strip():
            err(f"crosswalk: malformed identifier {identifier!r} in {family}")
            continue
        if not isinstance(mappings, list) or not mappings:
            err(f"crosswalk: {family} {identifier} has no mappings")
            continue
        keys[(family, identifier)] += 1
        valid_keys.append((family, identifier))
        for mapping in mappings:
            if not isinstance(mapping, dict) or set(mapping) != {"capability", "prd", "status"}:
                err(f"crosswalk: malformed mapping {mapping!r} for {family} {identifier}")
                continue
            match = CAPABILITY.match(str(mapping["capability"]))
            if not match or mapping["prd"] != match.group(1):
                err(f"crosswalk: {family} {identifier} maps to {mapping['capability']!r} with PRD {mapping['prd']!r}")
                continue
            if mapping["capability"] not in rows:
                err(f"crosswalk: {family} {identifier} maps to unknown capability {mapping['capability']}")
            if mapping["status"] not in MAPPING_STATUSES:
                err(f"crosswalk: {family} {identifier} has mapping status {mapping['status']!r}")
            edges[(family, identifier, mapping["capability"])] += 1
            mapped[mapping["capability"]].add((family, identifier))
    for key, count in keys.items():
        if count > 1:
            err(f"crosswalk: duplicate identifier key {key[0]} {key[1]} ({count} entries)")
    for edge, count in edges.items():
        if count > 1:
            err(f"crosswalk: duplicate mapping edge {edge[0]} {edge[1]} -> {edge[2]} ({count} times)")

    # The markdown rendering must list exactly the same edges.
    md = collections.Counter(markdown_edges(data["catalog_md"]))
    js = collections.Counter((f, i, m["capability"], m["prd"]) for e in matrix.get("catalog", []) if isinstance(e, dict)
                             and isinstance(e.get("mappings"), list) for f, i in [(e.get("family"), e.get("identifier"))]
                             for m in e["mappings"] if isinstance(m, dict))
    for edge in sorted((md - js).keys()):
        err(f"catalog markdown lists {edge} which the data does not")
    for edge in sorted((js - md).keys()):
        err(f"catalog markdown is missing {edge}")

    # Summary counts and row statuses must agree with the data.
    with_mapping = {c for c in mapped if c in rows}
    pending_rows = sorted(r for r in rows if r not in with_mapping)
    summary = matrix.get("catalog_summary", {})
    expected = {"unique_identifiers": len(keys), "mapping_edges": len(edges),
                "capabilities_with_named_mapping": len(with_mapping),
                "capabilities_pending_classification": len(pending_rows),
                "pending_classification_ids": pending_rows}
    for name, value in expected.items():
        if summary.get(name) != value:
            err(f"matrix catalog_summary.{name} is {summary.get(name)!r}, the data gives {value!r}")
    for cap, row in rows.items():
        want = "named-initial" if cap in with_mapping else "pending-classification"
        if row.get("catalog_mapping_status") != want:
            err(f"matrix: {cap} is {row.get('catalog_mapping_status')}, the crosswalk makes it {want}")
    for disposition in matrix.get("dispositions", {}).get("register", []) if isinstance(matrix.get("dispositions"), dict) else []:
        for cap in disposition.get("capabilities", []):
            if cap not in rows:
                err(f"disposition {disposition.get('id')} names unknown capability {cap}")
    for question in baseline.get("open_owner_questions", []):
        for cap in question.get("capabilities", []):
            if cap not in rows:
                err(f"open owner question {question.get('id')} names unknown capability {cap}")

    # Unknown identifiers: every crosswalk key resolves exactly or is listed as pending.
    links, unresolved = {}, set()
    for key in sorted(set(valid_keys)):
        refs = resolve(key[0], key[1], index)
        if refs:
            links[key] = refs
        else:
            unresolved.add(key)
    pending = set()
    for entry in data["pending"].get("pending", []):
        key = (entry.get("family"), entry.get("identifier"))
        if set(entry) != {"family", "identifier"} or key in pending:
            err(f"crosswalk-pending: malformed or duplicate entry {entry!r}")
        pending.add(key)
    for key in sorted(unresolved - pending):
        err(f"crosswalk: unknown identifier {key[0]} {key[1]}: not in the inventory and not listed in parity/crosswalk-pending.json")
    for key in sorted(pending - unresolved):
        state = "now resolves to the inventory" if key in links else "is not in the crosswalk"
        err(f"crosswalk-pending: {key[0]} {key[1]} {state}; remove it")
    rendered = render_links(links)
    if data["links"] is not None and data["links"] != rendered:
        err("parity/crosswalk-links.json is out of date: run python -I tools/parity/check.py . --write-links")
    if data["links"] is None:
        err("parity/crosswalk-links.json is missing: run python -I tools/parity/check.py . --write-links")

    # Report.
    covered = {ref for refs in links.values() for ref in refs}
    for product, inv in data["inventory"].items():
        report[f"inventory identifiers ({product})"] = sum(1 for p in all_items.values() if p == product)
    report["inventory identifiers (total)"] = len(all_items)
    report["crosswalk identifier keys"] = len(keys)
    report["crosswalk mapping edges"] = len(edges)
    report["crosswalk keys linked exactly to the inventory"] = len(links)
    report["inventory identifiers linked from the crosswalk"] = len(covered)
    report["capabilities"] = len(rows)
    report["capabilities with a named upstream mapping"] = len(with_mapping)
    gate = collections.OrderedDict()
    for product in data["inventory"]:
        gate[f"inventory identifiers with no capability ({product})"] = sum(
            1 for ref, p in all_items.items() if p == product and ref not in covered)
    gate["crosswalk keys pending a source (no exact inventory match)"] = len(unresolved)
    gate["capabilities pending classification"] = len(pending_rows)
    gate["capabilities without evidence targets"] = sum(1 for r in rows.values() if not r.get("evidence"))
    gate["unresolved owner questions"] = len(baseline.get("open_owner_questions", []))
    return errors, report, gate, rendered


def main(argv):
    root = argv[1] if len(argv) > 1 and not argv[1].startswith("--") else "."
    data = load(root)
    errors, report, gate, rendered = check(data)
    if "--write-links" in argv:
        (pathlib.Path(root) / "parity/crosswalk-links.json").write_text(rendered)
        errors = [e for e in errors if "crosswalk-links.json" not in e]
        print("Wrote parity/crosswalk-links.json")
    for name, value in report.items():
        print(f"COUNT {name}: {value}")
    for name, value in gate.items():
        print(f"GATE {name}: {value}")
    for error in errors:
        print(f"ERROR {error}")
    if errors:
        print(f"FAIL {len(errors)} traceability errors")
        return 1
    print("PASS inventory and crosswalk are well-formed: no unknown identifiers, duplicate keys or duplicate edges")
    if "--completion-gate" in argv and any(gate.values()):
        print("FAIL the PRD 0072 completion gate is not met (GATE lines above)")
        return 1
    if any(gate.values()):
        print("NOTE the PRD 0072 completion gate is not met yet; the GATE lines are reported, not enforced")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
