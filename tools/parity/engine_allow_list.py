"""PRD 0093 E-4: the Engine A rendering allow-list against the source inventory, and rendered configuration against
the allow-list.

First half. Loads parity/engine-a-allow-list.json and parity/inventory/*.json. Fails on a malformed or unsorted list,
a duplicate entry, and any entry whose product, kind and id are not exactly those of one inventory identifier. Nothing
is matched loosely: an identifier of another kind or another product does not count.

Second half (order step 8, piece 8b). With --rendered DIR, each DIR is a rendered revision tree (postfix/, dovecot/,
rspamd/): an expected tree of tests/engine/render-fixtures, which the unit tests of src/engine/a/render hold byte for
byte to what the renderer writes. engine_rendered.py reads it in each program's own syntax. Fails when the tree can not
be read exactly, or sets or names an identifier that is not on the allow-list with a use that fits.

Usage: python -I engine_allow_list.py ROOT [--rendered DIR]...
Standard library only.
"""
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import engine_rendered  # noqa: E402

PRODUCTS = ("postfix", "dovecot", "rspamd")
USES = ("set", "value", "configure-module", "enable-module", "disable-module")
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


def rendered_outside_allow_list(data, rendered):
    """PRD 0093 E-4, second half: what a rendered revision tree sets outside the allow-list.

    Returns the errors and the number of distinct identifiers the tree sets or names for each product. An error is a
    file or a line the reader could not read exactly, an identifier that is not in the inventory, an identifier that
    is not on the allow-list, or one that is on it with a use that does not fit how the tree uses it."""
    allow = {(e["product"], e["kind"], e["id"]): e["use"] for e in data["allow"]["identifiers"]}
    off = {ident for (product, kind, ident), use in allow.items() if product == "rspamd" and use == "disable-module"}
    found = engine_rendered.read(rendered, data["inventory"], off)
    errors, seen = list(found.errors), set()
    for product, kind, ident, where in found.items:
        key = (product, kind, ident)
        if key in seen:
            continue
        seen.add(key)
        name = ":".join(key)
        if key not in allow:
            errors.append(f"{where}: sets or names {name}, which is not on the allow-list ({ALLOW_LIST})")
        elif allow[key] == "disable-module":
            errors.append(f"{where}: uses {name}, which the allow-list keeps off")
    counts = {product: sum(1 for key in seen if key[0] == product) for product in PRODUCTS}
    return errors, counts


def main(argv):
    arguments, rendered = argv[1:], []
    while "--rendered" in arguments:
        at = arguments.index("--rendered")
        if at + 1 >= len(arguments):
            print("FAIL --rendered needs the directory of a rendered revision")
            return 2
        rendered.append(arguments[at + 1])
        del arguments[at:at + 2]
    root = arguments[0] if arguments else "."
    data = load(root)
    errors, counts = check(data)
    for product in PRODUCTS:
        print(f"COUNT allow-list identifiers ({product}): {counts[product]}")
    print(f"COUNT allow-list identifiers (total): {sum(counts.values())}")
    for error in errors:
        print(f"ERROR {error}")
    if errors:
        print(f"FAIL {len(errors)} allow-list errors")
        return 1
    print("PASS every identifier on the Engine A rendering allow-list is in parity/inventory (PRD 0093 E-4, first half)")
    used, failed = set(), 0
    for tree in rendered:
        errors, counts = rendered_outside_allow_list(data, tree)
        for product in PRODUCTS:
            print(f"COUNT identifiers set or named by {tree} ({product}): {counts[product]}")
        for error in errors:
            print(f"ERROR {tree}: {error}")
        failed += len(errors)
        found = engine_rendered.read(tree, data["inventory"])
        used |= {(product, kind, ident) for product, kind, ident, _ in found.items}
    if rendered:
        if failed:
            print(f"FAIL {failed} errors in {len(rendered)} rendered revisions")
            return 1
        unused = sorted(":".join((e["product"], e["kind"], e["id"])) for e in data["allow"]["identifiers"]
                        if (e["product"], e["kind"], e["id"]) not in used and e["use"] != "disable-module")
        print(f"COUNT allow-list identifiers that no rendered revision uses: {len(unused)}")
        for name in unused:
            print(f"NOTE not rendered: {name}")
        print(f"PASS {len(rendered)} rendered revisions set and name only identifiers on the allow-list (PRD 0093 E-4, second half)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
