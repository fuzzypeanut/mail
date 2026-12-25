"""Compares what a run observed with the expected observations, which are what the oracle did when they were recorded.

usage: compare.py EXPECTED_DIR OUT_DIR --target NAME [--differences FILE] [--record] [CASE ...]

Per case it prints one of
  PASS        the observation equals the expected one
  DIFFERENCE  it differs only in places that the approved-difference list names for this target, with the decision
  FAIL        it differs anywhere else, the case did not complete, or there is no expected observation
and exits 1 if any case failed. With --record it writes the observations as the new expected ones instead; only a run
against the oracle may be recorded.
"""
import json, os, sys

def differences(expected, observed, path=""):
    """[(path, expected value, observed value)] for every place where two observations differ. Lists are one value."""
    if isinstance(expected, dict) and isinstance(observed, dict):
        out = []
        for key in sorted(set(expected) | set(observed)):
            out += differences(expected.get(key, "(absent)"), observed.get(key, "(absent)"), f"{path}/{key}")
        return out
    return [] if expected == observed else [(path or "/", expected, observed)]

def approvals(listing, target):
    """(case, path) -> decision, for one target. An approval must cite the owner decision it follows from."""
    out = {}
    for entry in listing.get("approved", []):
        if not str(entry.get("decision", "")).strip():
            raise ValueError(f"an approved difference without a decision: {entry}")
        if entry.get("target") == target: out[(entry["case"], entry["path"])] = entry["decision"]
    return out

def judge(case, expected, result, approved):
    """(verdict, lines). expected is the expected file's content or None; result is the run's file content or None."""
    if result is None: return "FAIL", ["the case was not run"]
    if "error" in result: return "FAIL", ["the case did not complete:"] + result["error"].rstrip().split("\n")[-3:]
    if expected is None: return "FAIL", ["there is no expected observation; record one against the oracle"]
    found = differences(expected["observation"], result["observation"])
    lines, failed = [], False
    for path, want, got in found:
        decision = approved.get((case, path))
        if decision: lines.append(f"{path}: expected {json.dumps(want)}, observed {json.dumps(got)} (approved: {decision})")
        else: failed = True; lines.append(f"{path}: expected {json.dumps(want)}, observed {json.dumps(got)}")
    return ("FAIL" if failed else "DIFFERENCE" if found else "PASS"), lines

def load(path):
    try:
        with open(path) as f: return json.load(f)
    except FileNotFoundError:
        return None

def main(argv):
    args, target, listing, record = [], None, None, False
    it = iter(argv)
    for a in it:
        if a == "--target": target = next(it)
        elif a == "--differences": listing = next(it)
        elif a == "--record": record = True
        else: args.append(a)
    if len(args) < 2 or not target: sys.exit(__doc__)
    expected_dir, out_dir, cases = args[0], args[1], args[2:]
    ran = sorted(f[:-5] for f in os.listdir(out_dir) if f.endswith(".json"))
    if record:
        if target != "oracle": sys.exit("FAIL only a run against the oracle is recorded as the expectation")
        for case in cases or ran:
            result = load(f"{out_dir}/{case}.json")
            if result is None or "error" in result: sys.exit(f"FAIL {case} did not complete; nothing recorded for it")
            with open(f"{expected_dir}/{case}.json", "w") as f:
                json.dump({"case": case, "about": result["about"], "observation": result["observation"],
                           "information_at_recording": result["info"]}, f, indent=1, sort_keys=True)
                f.write("\n")
            print(f"RECORDED {case}")
        return 0
    known = sorted(f[:-5] for f in os.listdir(expected_dir) if f.endswith(".json"))
    approved = approvals(load(listing) or {}, target) if listing else {}
    counts = {"PASS": 0, "DIFFERENCE": 0, "FAIL": 0}
    for case in cases or sorted(set(known) | set(ran)):
        result = load(f"{out_dir}/{case}.json")
        verdict, lines = judge(case, load(f"{expected_dir}/{case}.json"), result, approved)
        counts[verdict] += 1
        print(f"{verdict} {case}")
        for line in lines: print(f"     {line}")
        if result and result.get("info"): print(f"     information, not compared: {json.dumps(result['info'], sort_keys=True)}")
    print(f"{sum(counts.values())} cases against {target}: {counts['PASS']} passed, {counts['DIFFERENCE']} with approved differences, {counts['FAIL']} failed")
    return 1 if counts["FAIL"] else 0

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
