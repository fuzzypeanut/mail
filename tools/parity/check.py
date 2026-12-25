"""PRD 0072 traceability checker (MAIL-0072-01 to MAIL-0072-04).

Loads the source inventory (parity/inventory/*.json), the catalog crosswalk (the "catalog" of
prds/mail-native-parity-matrix.json, rendered in prds/mail-native-parity-catalog.md), the capability matrix, the
identifier assignments (parity/assignment-rules.json, parity/assignments/*.json), the reviewed crosswalk resolutions
(parity/crosswalk-resolutions.json), the capability classification and evidence targets (parity/capabilities.json), the
owner dispositions and provisional answers, and the protocol profiles with the reference transcripts.

Fails on: malformed inventory or crosswalk entries, duplicate inventory identifiers, duplicate crosswalk keys,
duplicate mapping edges, crosswalk identifiers that are neither found in the inventory, resolved by review nor listed
as pending, stale pending entries or resolutions, a markdown catalog that differs from the data, an out-of-date
parity/crosswalk-links.json, summary counts that differ from the data, an inventory identifier that no assignment rule
matches, frozen assignments that differ from the rules, an assignment or capability that names an unknown capability or
disposition, a malformed classification or evidence target, a disposition that the matrix rows do not carry, and a
protocol profile or reference transcript that disagrees with the inventory or the assignments.

The PRD 0072 completion gate (GATE lines) counts what is still missing: inventory identifiers with no frozen
assignment, crosswalk keys pending a source, capabilities without a classification, capabilities without evidence
targets and unresolved owner questions. --completion-gate makes a non-zero gate fail; tests/parity.sh passes it.

Usage: python -I check.py ROOT [--write-links] [--completion-gate]
Standard library only. A crosswalk key is linked to an inventory identifier only by the exact rules in resolve() or by
a reviewed alias in parity/crosswalk-resolutions.json.
"""
import collections
import json
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import assign  # noqa: E402
import conformance  # noqa: E402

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
RESOLUTIONS = {"alias": {"inventory"}, "owner-disposition": {"disposition"}, "not-in-baseline": set(), "historical": set()}
CLASSIFICATIONS = ("upstream-backed", "composite", "fp-specific")
LEVELS = ("server", "org", "personal")
ANSWER_KEYS = {"id", "question", "topic", "outcome", "status", "date", "capabilities", "answer", "evidence"}
EVIDENCE_KEYS = {"prd", "stage", "settings", "tests", "state"}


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

    def optional(path, default):
        return json.loads((root / path).read_text()) if (root / path).exists() else default

    data["rules"] = optional("parity/assignment-rules.json", {})
    data["assignments"] = {product: optional(f"parity/assignments/{product}.json", None) for product in PRODUCTS.values()}
    data["resolutions"] = optional("parity/crosswalk-resolutions.json", {})
    data["capabilities"] = optional("parity/capabilities.json", {})
    data["profiles"] = optional("parity/protocol-profiles.json", {})
    data["transcripts"] = optional("parity/transcripts/reference.json", {})
    # What the evidence targets are checked against: the text of every PRD and which named test paths exist.
    data["prd_text"] = {str(path.relative_to(root)): path.read_text() for folder in ("prds/Todo", "prds/Done")
                        for path in sorted((root / folder).glob("*.md"))}
    tests = {test for entry in data["capabilities"].get("capabilities", []) if isinstance(entry, dict)
             and isinstance(entry.get("evidence"), dict) and isinstance(entry["evidence"].get("tests"), list)
             for test in entry["evidence"]["tests"] if isinstance(test, str)}
    data["existing_paths"] = sorted(test for test in tests if text(test) and ".." not in test and (root / test).exists())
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


def crosswalk_capabilities(data):
    """The capability the crosswalk gives each linked inventory identifier ("product:kind:id")."""
    return analyse(data)["crosswalk"]


def check(data):
    result = analyse(data)
    return result["errors"], result["report"], result["gate"], result["rendered"]


def analyse(data):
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
    # Owner dispositions (confirmed, in the matrix) and provisional owner answers (in the baseline). A row carries the
    # number of every disposition or answer that names it, and names no other.
    dispositions = collections.OrderedDict()
    register = matrix.get("dispositions", {}).get("items", []) if isinstance(matrix.get("dispositions"), dict) else []
    for disposition in register:
        if not isinstance(disposition, dict) or not re.match(r"^D-\d+$", str(disposition.get("id"))) \
                or disposition["id"] in dispositions or not isinstance(disposition.get("capabilities"), list):
            err(f"disposition register: malformed or duplicate entry {disposition!r}")
            continue
        dispositions[disposition["id"]] = disposition["capabilities"]
    answers = collections.OrderedDict()
    for answer in baseline.get("provisional_owner_answers", []):
        if not isinstance(answer, dict) or set(answer) != ANSWER_KEYS or not re.match(r"^P-\d+$", str(answer["id"])) \
                or answer["id"] in answers or not isinstance(answer["capabilities"], list) \
                or not all(text(answer[k]) for k in ANSWER_KEYS - {"capabilities"}):
            err(f"provisional owner answer: malformed or duplicate entry {answer!r}")
            continue
        if answer["status"] != "provisional":
            err(f"provisional owner answer {answer['id']} has status {answer['status']!r}; a confirmed decision belongs "
                "in the owner decision register")
        answers[answer["id"]] = answer["capabilities"]
    open_questions = baseline.get("open_owner_questions", [])
    answered = {a.get("question") for a in baseline.get("provisional_owner_answers", []) if isinstance(a, dict)}
    for question in open_questions:
        for cap in question.get("capabilities", []):
            if cap not in rows:
                err(f"open owner question {question.get('id')} names unknown capability {cap}")
        if question.get("id") in answered:
            err(f"owner question {question.get('id')} is listed as open and as answered")
    known_dispositions = {**dispositions, **answers}
    for ident, capabilities in known_dispositions.items():
        for cap in capabilities:
            if cap not in rows:
                err(f"disposition {ident} names unknown capability {cap}")
            elif ident not in rows[cap].get("dispositions", []):
                err(f"matrix: {cap} does not carry disposition {ident}, which names it")
    for cap, row in rows.items():
        for ident in row.get("dispositions", []):
            if ident not in known_dispositions:
                err(f"matrix: {cap} carries unknown disposition {ident}")
            elif cap not in known_dispositions[ident]:
                err(f"matrix: {cap} carries disposition {ident}, which does not name it")

    # Unknown identifiers: every crosswalk key resolves exactly or is listed as pending.
    links, unresolved = {}, set()
    for key in sorted(set(valid_keys)):
        refs = resolve(key[0], key[1], index)
        if refs:
            links[key] = refs
        else:
            unresolved.add(key)
    # Reviewed resolutions of keys with no exact match.
    resolved = collections.OrderedDict()
    for entry in data["resolutions"].get("resolutions", []):
        kind = entry.get("resolution") if isinstance(entry, dict) else None
        key = (entry.get("family"), entry.get("identifier")) if isinstance(entry, dict) else None
        if kind not in RESOLUTIONS or set(entry) != {"family", "identifier", "resolution", "reason"} | RESOLUTIONS[kind] \
                or not text(entry["reason"]) or key in resolved:
            err(f"crosswalk-resolutions: malformed or duplicate entry {entry!r}")
            continue
        if key not in unresolved:
            state = "now resolves to the inventory" if key in links else "is not in the crosswalk"
            err(f"crosswalk-resolutions: {key[0]} {key[1]} {state}; remove it")
            continue
        if kind == "alias":
            refs = entry["inventory"]
            product = PRODUCTS[key[0].split(" / ")[0]]
            if not isinstance(refs, list) or not refs or len(set(map(str, refs))) != len(refs):
                err(f"crosswalk-resolutions: {key[0]} {key[1]} has a malformed inventory list")
                continue
            bad = [ref for ref in refs if all_items.get(ref) != product]
            if bad:
                err(f"crosswalk-resolutions: {key[0]} {key[1]} names {bad[0]!r}, which is not a {product} inventory identifier")
                continue
        if kind == "owner-disposition" and entry["disposition"] not in known_dispositions:
            err(f"crosswalk-resolutions: {key[0]} {key[1]} names unknown disposition {entry['disposition']!r}")
            continue
        resolved[key] = entry
    pending = set()
    for entry in data["pending"].get("pending", []):
        key = (entry.get("family"), entry.get("identifier"))
        if set(entry) != {"family", "identifier"} or key in pending:
            err(f"crosswalk-pending: malformed or duplicate entry {entry!r}")
        pending.add(key)
    for key in sorted(unresolved - pending - set(resolved)):
        err(f"crosswalk: unknown identifier {key[0]} {key[1]}: not in the inventory, not resolved in "
            "parity/crosswalk-resolutions.json and not listed in parity/crosswalk-pending.json")
    for key in sorted(pending - unresolved):
        state = "now resolves to the inventory" if key in links else "is not in the crosswalk"
        err(f"crosswalk-pending: {key[0]} {key[1]} {state}; remove it")
    for key in sorted(pending & set(resolved)):
        err(f"crosswalk-pending: {key[0]} {key[1]} is also resolved in parity/crosswalk-resolutions.json; remove it")
    rendered = render_links(links)
    if data["links"] is not None and data["links"] != rendered:
        err("parity/crosswalk-links.json is out of date: run python -I tools/parity/check.py . --write-links")
    if data["links"] is None:
        err("parity/crosswalk-links.json is missing: run python -I tools/parity/check.py . --write-links")

    # The capability the crosswalk gives an identifier: an exact link first, in catalog order, then a reviewed alias.
    first_capability = {}
    for entry in matrix.get("catalog", []):
        if isinstance(entry, dict) and isinstance(entry.get("mappings"), list) and entry["mappings"] \
                and isinstance(entry["mappings"][0], dict):
            first_capability.setdefault((entry.get("family"), entry.get("identifier")), entry["mappings"][0].get("capability"))
    crosswalk = {}
    for source in (links, {key: entry["inventory"] for key, entry in resolved.items() if entry["resolution"] == "alias"}):
        for key in [k for k in first_capability if k in source]:
            for ref in source[key]:
                crosswalk.setdefault(ref, first_capability[key])

    # Assignments: every inventory identifier has one capability and one compatibility class, frozen and equal to
    # what the rules give.
    built, assignment_errors = assign.build(data["inventory"], data["rules"].get("rules", []), crosswalk)
    errors.extend(assignment_errors)
    unassigned = collections.Counter()
    assigned_caps, compat_counts = collections.Counter(), collections.Counter()
    for product, entries in built.items():
        for entry in entries:
            ref = f"{product}:{entry['kind']}:{entry['id']}"
            if entry["capability"] not in rows:
                err(f"assignment of {ref} names unknown capability {entry['capability']}")
            if "disposition" in entry and entry["disposition"] not in known_dispositions:
                err(f"assignment of {ref} names unknown disposition {entry['disposition']}")
        frozen = data["assignments"].get(product)
        want = {(e["kind"], e["id"]): e for e in entries}
        have = {}
        if not isinstance(frozen, dict) or not isinstance(frozen.get("assignments"), list):
            if frozen is not None:
                err(f"parity/assignments/{product}.json is malformed")
        else:
            for entry in frozen["assignments"]:
                key = (entry.get("kind"), entry.get("id")) if isinstance(entry, dict) else None
                if key is None or key in have:
                    err(f"parity/assignments/{product}.json: malformed or duplicate entry {entry!r}")
                    continue
                have[key] = entry
            differing = [key for key in want if key in have and have[key] != want[key]]
            stale = [key for key in have if key not in want]
            for key in differing[:5]:
                err(f"assignment of {product}:{key[0]}:{key[1]} differs from the rules: "
                    "run python -I tools/parity/assign.py . --write and review the difference")
            for key in stale[:5]:
                err(f"parity/assignments/{product}.json: {key[0]}:{key[1]} is not assigned by the rules or not in the inventory; remove it")
            if len(differing) > 5 or len(stale) > 5:
                err(f"parity/assignments/{product}.json: {len(differing)} assignments differ and {len(stale)} are stale")
            if not differing and not stale and list(have) != [k for k in want if k in have]:
                err(f"parity/assignments/{product}.json is not in inventory order: run python -I tools/parity/assign.py . --write")
        inventory_keys = [(i["kind"], i["id"]) for i in data["inventory"][product].get("items", [])
                          if isinstance(i, dict) and isinstance(i.get("kind"), str) and isinstance(i.get("id"), str)]
        unassigned[product] = sum(1 for key in set(inventory_keys) if key not in have or key not in want)
        for key, entry in want.items():
            if key in have:
                assigned_caps[entry["capability"]] += 1
                compat_counts[entry["compat"]] += 1

    # Capability classification and evidence targets.
    stages = {s.get("id"): s.get("prd") for s in matrix.get("execution_stages", []) if isinstance(s, dict)}
    existing = set(data.get("existing_paths", []))
    entries, classified, with_evidence = {}, collections.Counter(), collections.Counter()
    for entry in data["capabilities"].get("capabilities", []):
        if not isinstance(entry, dict) or not text(entry.get("id")) or entry["id"] in entries:
            err(f"capabilities: malformed or duplicate entry {entry!r}")
            continue
        entries[entry["id"]] = entry
        if entry["id"] not in rows:
            err(f"capabilities: {entry['id']} is not a capability of the matrix")
    for cap, row in rows.items():
        entry = entries.get(cap)
        if entry is None:
            continue
        unknown = set(entry) - {"id", "classification", "rationale", "related", "evidence"}
        if unknown:
            err(f"capabilities: {cap} has unknown field {sorted(unknown)[0]!r}")
        kind = entry.get("classification")
        linked = cap in assigned_caps or cap in with_mapping
        problem = None
        if kind is None:
            pass
        elif kind not in CLASSIFICATIONS:
            problem = f"has classification {kind!r}"
        elif kind == "upstream-backed" and not linked:
            problem = "is upstream-backed but no inventory identifier or crosswalk key names it"
        elif kind != "upstream-backed" and not text(entry.get("rationale")):
            problem = f"is {kind} without a rationale"
        elif kind == "fp-specific" and linked:
            problem = "is fp-specific but inventory identifiers or crosswalk keys name it; classify it upstream-backed or composite"
        elif kind == "composite" and not linked:
            related = entry.get("related")
            if not isinstance(related, list) or not related or cap in related or not all(r in rows for r in related):
                problem = "is composite with no upstream link of its own and no valid related capability"
        if "related" in entry and kind != "composite":
            problem = problem or "lists related capabilities but is not composite"
        if problem:
            err(f"capabilities: {cap} {problem}")
        elif kind is not None:
            classified[kind] += 1
        evidence = entry.get("evidence")
        if evidence is None:
            continue
        problem = None
        want_settings = {"rule": row.get("rule"), "levels": [level for level in LEVELS if row.get(level, "-") != "-"]}
        if not isinstance(evidence, dict) or set(evidence) != EVIDENCE_KEYS:
            problem = "is malformed"
        elif evidence["prd"] not in data.get("prd_text", {}) or f"/{row.get('prd')}-" not in evidence["prd"]:
            problem = f"names PRD file {evidence['prd']!r}, which is missing or not the owning PRD"
        elif cap not in data["prd_text"][evidence["prd"]]:
            problem = f"names {evidence['prd']}, which does not mention {cap}"
        elif stages.get(evidence["stage"]) != row.get("prd"):
            problem = f"names stage {evidence['stage']!r}, which is not an execution stage of PRD {row.get('prd')}"
        elif evidence["settings"] != want_settings:
            problem = f"has settings target {evidence['settings']!r}; the matrix row gives {want_settings!r}"
        elif not isinstance(evidence["tests"], list) or not evidence["tests"] or not all(map(text, evidence["tests"])) \
                or len(set(evidence["tests"])) != len(evidence["tests"]):
            problem = "has no test target or a malformed one"
        elif evidence["state"] not in ("planned", "verified"):
            problem = f"has state {evidence['state']!r}"
        elif evidence["state"] == "verified" and [t for t in evidence["tests"] if t not in existing]:
            problem = f"is verified but its test {[t for t in evidence['tests'] if t not in existing][0]!r} does not exist"
        if problem:
            err(f"capabilities: evidence of {cap} {problem}")
        else:
            with_evidence[evidence["state"]] += 1

    # Protocol profiles and reference transcripts (MAIL-0072-02).
    profile_errors, profile_report = conformance.check_all(data, built, rows, known_dispositions)
    errors.extend(profile_errors)

    # Report.
    covered = {ref for refs in links.values() for ref in refs}
    for product, inv in data["inventory"].items():
        report[f"inventory identifiers ({product})"] = sum(1 for p in all_items.values() if p == product)
    report["inventory identifiers (total)"] = len(all_items)
    report["crosswalk identifier keys"] = len(keys)
    report["crosswalk mapping edges"] = len(edges)
    report["crosswalk keys linked exactly to the inventory"] = len(links)
    report["inventory identifiers linked from the crosswalk"] = len(covered)
    for kind in RESOLUTIONS:
        report[f"crosswalk keys resolved by review ({kind})"] = sum(1 for e in resolved.values() if e["resolution"] == kind)
    report["capabilities"] = len(rows)
    report["capabilities with a named upstream mapping"] = len(with_mapping)
    for kind in assign.COMPAT:
        report[f"assigned identifiers ({kind})"] = compat_counts[kind]
    report["assigned identifiers required of the native implementation (exact or equivalent)"] = (
        compat_counts["exact-interoperability"] + compat_counts["native-equivalent"])
    for kind in CLASSIFICATIONS:
        report[f"capabilities classified {kind}"] = classified[kind]
    report["capabilities with verified evidence"] = with_evidence["verified"]
    report["capabilities with planned evidence targets (not yet verified)"] = with_evidence["planned"]
    report["owner dispositions confirmed"] = len(dispositions)
    report["owner answers provisional (owner-disposition-pending)"] = len(answers)
    report.update(profile_report)
    gate = collections.OrderedDict()
    for product in data["inventory"]:
        gate[f"inventory identifiers with no capability ({product})"] = unassigned[product]
    gate["crosswalk keys pending a source (no exact inventory match)"] = len(pending & unresolved)
    gate["capabilities pending classification"] = len(rows) - sum(classified.values())
    gate["capabilities without evidence targets"] = len(rows) - sum(with_evidence.values())
    gate["unresolved owner questions"] = len(open_questions)
    return {"errors": errors, "report": report, "gate": gate, "rendered": rendered, "crosswalk": crosswalk,
            "assignments": built}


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
    print("PASS inventory, crosswalk, assignments, classification and profiles are well-formed: no unknown or unassigned "
          "identifiers, duplicate keys or duplicate edges")
    if "--completion-gate" in argv and any(gate.values()):
        print("FAIL the PRD 0072 completion gate is not met (GATE lines above)")
        return 1
    if any(gate.values()):
        print("NOTE the PRD 0072 completion gate is not met; pass --completion-gate to enforce the GATE lines")
    else:
        print("PASS the PRD 0072 completion gate is met: every GATE count is zero")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
