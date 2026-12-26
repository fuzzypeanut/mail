"""PRD 0093 E-4, first half: the Engine A rendering allow-list against the source inventory.

Loads parity/engine-a-allow-list.json and parity/inventory/*.json. Fails on a malformed or unsorted list, a duplicate
entry, and any entry whose product, kind and id are not exactly those of one inventory identifier. Nothing is matched
loosely: an identifier of another kind or another product does not count.

The second half of E-4, that a rendered configuration sets no identifier outside the allow-list, belongs to order
step 8 and is not written: there is no renderer yet. Its place is rendered_outside_allow_list() below and the
--rendered argument, which refuses to run until then.

Usage: python -I engine_allow_list.py ROOT [--rendered DIR]
Standard library only.
"""
import json
import pathlib
import sys

PRODUCTS = ("postfix", "dovecot", "rspamd")
USES = ("set", "value", "configure-module", "disable-module")
TOP_KEYS = {"schema", "prd", "requirement", "engine", "slice", "statement", "use", "check", "identifiers"}
ENTRY_KEYS = {"product", "kind", "id", "use", "basis"}
ALLOW_LIST = "parity/engine-a-allow-list.json"


def text(value):
    """A non-empty string without surrounding whitespace."""
    return isinstance(value, str) and bool(value) and value == value.strip()


def load(root):
    root = pathlib.Path(root)
    return {
        "allow": json.loads((root / ALLOW_LIST).read_text()),
        "inventory": {p: json.loads((root / f"parity/inventory/{p}.json").read_text()) for p in PRODUCTS},
    }


def inventory_keys(inventory):
    return {(product, item.get("kind"), item.get("id")) for product, inv in inventory.items()
            for item in inv.get("items", []) if isinstance(item, dict)}


def check(data):
    """Errors, and the number of allow-list identifiers for each product."""
    errors, counts = [], {product: 0 for product in PRODUCTS}
    allow = data["allow"]
    if not isinstance(allow, dict) or set(allow) != TOP_KEYS or allow.get("schema") != 1:
        return [f"{ALLOW_LIST}: wrong schema or top-level keys"], counts
    if (allow["prd"], allow["requirement"], allow["engine"], allow["slice"]) != ("0093", "E-4", "A", "first"):
        errors.append(f"{ALLOW_LIST}: not the PRD 0093 E-4 list of the Engine A first slice")
    if not isinstance(allow["use"], dict) or set(allow["use"]) != set(USES) or not all(map(text, allow["use"].values())):
        errors.append(f"{ALLOW_LIST}: the use legend must explain exactly {', '.join(USES)}")
    entries = allow["identifiers"]
    if not isinstance(entries, list) or not entries:
        return errors + [f"{ALLOW_LIST}: no identifiers"], counts
    known = inventory_keys(data["inventory"])
    seen, order = set(), []
    for entry in entries:
        if (not isinstance(entry, dict) or set(entry) != ENTRY_KEYS or entry["product"] not in PRODUCTS
                or not text(entry["kind"]) or not text(entry["id"]) or entry["use"] not in USES
                or not isinstance(entry["basis"], list) or not entry["basis"] or not all(map(text, entry["basis"]))
                or entry["basis"] != sorted(set(entry["basis"]))):
            errors.append(f"{ALLOW_LIST}: malformed entry {entry!r}")
            continue
        key = (entry["product"], entry["kind"], entry["id"])
        name = ":".join(key)
        if key in seen:
            errors.append(f"{ALLOW_LIST}: duplicate identifier {name}")
            continue
        seen.add(key)
        order.append(key)
        counts[entry["product"]] += 1
        if entry["use"].endswith("-module") != (entry["kind"] == "module"):
            errors.append(f"{ALLOW_LIST}: {name} has use {entry['use']}, which does not fit its kind")
        if key not in known:
            errors.append(f"allow-list identifier {name} is not in parity/inventory: the template may not set it "
                          "until the inventory holds it (bash tools/parity-inventory.sh)")
    if order != sorted(order):
        errors.append(f"{ALLOW_LIST}: identifiers are not sorted by product, kind and id")
    return errors, counts


def rendered_outside_allow_list(allow, rendered):
    """PRD 0093 E-4, second half (order step 8): the identifiers a rendered configuration sets that are not on the
    allow-list. Not written. It needs the renderer, the parsers of the three programs' rendered files and the settings
    fixtures, none of which exists before step 8."""
    raise NotImplementedError("PRD 0093 E-4, second half: belongs to order step 8 (the Engine A first slice)")


def main(argv):
    if "--rendered" in argv:
        print("FAIL --rendered is not implemented: comparing rendered configuration with the allow-list is the second "
              "half of PRD 0093 E-4 and belongs to order step 8")
        return 2
    root = argv[1] if len(argv) > 1 else "."
    errors, counts = check(load(root))
    for product in PRODUCTS:
        print(f"COUNT allow-list identifiers ({product}): {counts[product]}")
    print(f"COUNT allow-list identifiers (total): {sum(counts.values())}")
    for error in errors:
        print(f"ERROR {error}")
    if errors:
        print(f"FAIL {len(errors)} allow-list errors")
        return 1
    print("PASS every identifier on the Engine A rendering allow-list is in parity/inventory (PRD 0093 E-4, first half; "
          "the rendered-output half belongs to order step 8)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
