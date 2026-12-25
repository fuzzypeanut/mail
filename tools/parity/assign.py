"""PRD 0072 identifier assignment (MAIL-0072-01, MAIL-0072-03).

Every inventory identifier gets one owning capability and one compatibility class, proposed by the ordered rules in
parity/assignment-rules.json and frozen in parity/assignments/*.json. The checker (check.py) fails when the frozen files
differ from what the rules give, so a new or renamed upstream identifier cannot pass unassigned and a rule change is
always a reviewed diff.

Usage: python -I tools/parity/assign.py ROOT --write
Standard library only.
"""
import json
import pathlib
import re
import sys

COMPAT = ("exact-interoperability", "native-equivalent", "import-only", "replaced", "excluded")
# These classes are differences from the reference and must name the owner disposition (D-n) or provisional answer
# (P-n) that allows them.
NEEDS_DISPOSITION = {"import-only", "replaced", "excluded"}
RULE_KEYS = {"product", "kind", "match", "capability", "compat", "disposition"}
MODULE = "@module"


def compile_rules(rules, errors):
    compiled = []
    for number, rule in enumerate(rules, 1):
        if (not isinstance(rule, dict) or set(rule) - RULE_KEYS
                or not RULE_KEYS - {"disposition"} <= set(rule) or not all(isinstance(v, str) and v for v in rule.values())):
            errors.append(f"assignment rule {number}: malformed {rule!r}")
            continue
        if rule["compat"] not in COMPAT:
            errors.append(f"assignment rule {number}: unknown compatibility class {rule['compat']!r}")
            continue
        if (rule["compat"] in NEEDS_DISPOSITION) != ("disposition" in rule):
            errors.append(f"assignment rule {number}: {rule['compat']} "
                          + ("needs a disposition" if "disposition" not in rule else "must not name a disposition"))
            continue
        try:
            pattern = re.compile(rule["match"])
        except re.error as error:
            errors.append(f"assignment rule {number}: bad pattern {rule['match']!r}: {error}")
            continue
        compiled.append((rule["product"], set(rule["kind"].split("|")), pattern, rule))
    return compiled


def build(inventory, rules, crosswalk):
    """Assignments per product from the rules. crosswalk maps "product:kind:id" to the capability the catalog
    crosswalk gives it (exact links and reviewed aliases); it wins over the rule's capability.

    Returns ({product: [entry, ...]}, errors). Entries follow the inventory order.
    """
    errors = []
    compiled = compile_rules(rules, errors)
    used = [False] * len(compiled)
    result = {}
    for product, inv in inventory.items():
        entries, by_key = [], {}
        deferred = []
        for item in inv.get("items", []):
            if not isinstance(item, dict) or not isinstance(item.get("kind"), str) or not isinstance(item.get("id"), str):
                continue
            kind, ident = item["kind"], item["id"]
            ref = f"{product}:{kind}:{ident}"
            rule = None
            for index, (rule_product, kinds, pattern, candidate) in enumerate(compiled):
                if rule_product == product and kind in kinds and pattern.fullmatch(ident):
                    rule, used[index] = candidate, True
                    break
            if rule is None:
                errors.append(f"unassigned identifier {ref}: no assignment rule matches it")
                continue
            entry = {"kind": kind, "id": ident, "capability": rule["capability"], "compat": rule["compat"]}
            if "disposition" in rule:
                entry["disposition"] = rule["disposition"]
            entry["basis"] = "rule"
            if ref in crosswalk:
                entry["capability"], entry["basis"] = crosswalk[ref], "crosswalk"
            elif rule["capability"] == MODULE:
                deferred.append(entry)
            entries.append(entry)
            by_key[(kind, ident)] = entry
        for entry in deferred:
            module = by_key.get(("module", entry["id"].split(".")[0]))
            if module is None or module["capability"] == MODULE:
                errors.append(f"unassigned identifier {product}:{entry['kind']}:{entry['id']}: its first segment names "
                              "no module, so " + MODULE + " cannot decide its capability")
                entries.remove(entry)
                continue
            entry["capability"], entry["basis"] = module["capability"], "module"
        result[product] = entries
    for (rule_product, _, _, rule), hit in zip(compiled, used):
        if not hit and rule_product in inventory:
            errors.append(f"assignment rule for {rule_product} {rule['kind']} {rule['match']!r} matches nothing; remove it")
    return result, errors


def render(product, entries):
    lines = ["{", '  "schema": 1,', f'  "product": {json.dumps(product)},',
             '  "generated_by": "python -I tools/parity/assign.py . --write",',
             '  "status": "provisional 2026-12-25; the owner may change any assignment",', '  "assignments": [']
    lines += ["    " + json.dumps(entry, ensure_ascii=False) + ("," if index < len(entries) - 1 else "")
              for index, entry in enumerate(entries)]
    return "\n".join(lines + ["  ]", "}"]) + "\n"


def main(argv):
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
    import check  # noqa: E402  (check imports this module too; only main() needs it)
    if len(argv) != 3 or argv[2] != "--write":
        print(__doc__.strip().splitlines()[-2], file=sys.stderr)
        return 2
    root = pathlib.Path(argv[1])
    data = check.load(root)
    built, errors = build(data["inventory"], data["rules"].get("rules", []), check.crosswalk_capabilities(data))
    for error in errors:
        print(f"ERROR {error}")
    if errors:
        return 1
    (root / "parity/assignments").mkdir(exist_ok=True)
    for product, entries in built.items():
        (root / f"parity/assignments/{product}.json").write_text(render(product, entries))
        print(f"Wrote parity/assignments/{product}.json ({len(entries)} identifiers)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
