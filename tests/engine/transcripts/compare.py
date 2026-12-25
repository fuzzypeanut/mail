"""Compares what a run observed with the expected observations, which are what the oracle did when they were recorded.

usage: compare.py EXPECTED_DIR OUT_DIR --target NAME --bound-e16 true|false [--differences FILE] [--record] [CASE ...]

Per case it prints one of
  PASS        the observation equals the expected one
  DIFFERENCE  it differs only in places that the approved-difference list names for this target, with the decision
  FAIL        it differs anywhere else, the case did not complete, or there is no expected observation
and exits 1 if any case failed. With --record it writes the observations as the new expected ones instead; only a run
against the oracle may be recorded.

Two things are kept apart. The comparison above says whether a target behaves as the oracle did. Product acceptance
says whether a target meets a requirement of its own, whatever the oracle does: the 5 second bound of 0093 E-16 on
the times that the two access cases measure. The adapter declares which the target is (--bound-e16, from
TARGET_BOUND_E16): "true" for an engine under test, for which the bound is enforced and a miss fails the case; "false"
for the oracle, which E-16 does not bind and whose times are printed as observations. A target that declares neither
fails both cases, so the bound is never skipped without a word.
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

E16_BOUND = 5.0   # seconds, 0093 E-16
E16_CASES = ("access-after-disable", "access-after-revoke")
E16_TIMES = (("first_refused_new_sign_in", "first refused new sign-in"), ("idle_session_closed", "session in IDLE closed"),
             ("fetching_session_closed", "fetching session closed"), ("appending_session_closed", "appending session closed"))

def declared_bound(value, target):
    """True for an engine under test, False for the oracle. Anything else is an error, never a silent skip."""
    if value not in ("true", "false"):
        raise ValueError(f"the target {target} declares neither bound_e16=true (an engine under test) nor bound_e16=false (the oracle): "
                         f"TARGET_BOUND_E16 is {value!r}, so the E-16 acceptance check can be neither applied nor left out")
    if target == "oracle" and value == "true":
        raise ValueError("the oracle declares bound_e16=true, but it is not an engine under test and E-16 does not bind it")
    return value == "true"

def e16(acceptance, bound):
    """(failed, lines) for the times one access case measured from the verb's return. With bound true this is the
    product acceptance check of 0093 E-16: every time must exist and be at most 5 seconds. With bound false the same
    times are an observation of the oracle and cannot fail."""
    measured = (acceptance or {}).get("E-16", {}).get("seconds_from_the_verbs_return")
    if not isinstance(measured, dict): return True, ["ACCEPTANCE E-16: the case measured no times, so the check cannot be made"]
    shown, missed = [], []
    for key, label in E16_TIMES:
        t = measured.get(key)
        timed = isinstance(t, (int, float)) and not isinstance(t, bool)
        shown.append(f"{label} after {t:.3f} s" if timed else f"{label}: not while observed")
        if not timed or t > E16_BOUND: missed.append(label)
    if bound:
        if missed: return True, [f"ACCEPTANCE E-16 FAIL (bound {E16_BOUND:g} s from the verb's return), not met by: {', '.join(missed)}. Measured: {'; '.join(shown)}"]
        return False, [f"ACCEPTANCE E-16 PASS (bound {E16_BOUND:g} s from the verb's return). Measured: {'; '.join(shown)}"]
    line = f"ORACLE OBSERVATION, not product acceptance (bound_e16=false, E-16 not evaluated): {'; '.join(shown)}"
    if missed: line += f". An engine under test would fail E-16 on: {', '.join(missed)}"
    return False, [line]

def judge(case, expected, result, approved, bound=None):
    """(verdict, lines). expected is the expected file's content or None; result is the run's file content or None.
    bound is True or False as the target declared, or the text of the error when it declared neither; it matters
    only for the cases that measure E-16."""
    if result is None: return "FAIL", ["the case was not run"]
    if "error" in result: return "FAIL", ["the case did not complete:"] + result["error"].rstrip().split("\n")[-3:]
    if expected is None: return "FAIL", ["there is no expected observation; record one against the oracle"]
    found = differences(expected["observation"], result["observation"])
    lines, failed = [], False
    for path, want, got in found:
        decision = approved.get((case, path))
        if decision: lines.append(f"{path}: expected {json.dumps(want)}, observed {json.dumps(got)} (approved: {decision})")
        else: failed = True; lines.append(f"{path}: expected {json.dumps(want)}, observed {json.dumps(got)}")
    if case in E16_CASES:
        if not isinstance(bound, bool): missed, more = True, [f"ACCEPTANCE E-16 cannot be decided: {bound or 'the target made no declaration'}"]
        else: missed, more = e16(result.get("acceptance"), bound)
        failed = failed or missed; lines += more
    return ("FAIL" if failed else "DIFFERENCE" if found else "PASS"), lines

def load(path):
    try:
        with open(path) as f: return json.load(f)
    except FileNotFoundError:
        return None

def main(argv):
    args, target, listing, record, declared = [], None, None, False, None
    it = iter(argv)
    for a in it:
        if a == "--target": target = next(it)
        elif a == "--differences": listing = next(it)
        elif a == "--bound-e16": declared = next(it)
        elif a == "--record": record = True
        else: args.append(a)
    if len(args) < 2 or not target: sys.exit(__doc__)
    expected_dir, out_dir, cases = args[0], args[1], args[2:]
    ran = sorted(f[:-5] for f in os.listdir(out_dir) if f.endswith(".json"))
    try: bound = declared_bound(declared, target)
    except ValueError as e: bound = str(e)
    if record:
        if target != "oracle": sys.exit("FAIL only a run against the oracle is recorded as the expectation")
        if bound is not False: sys.exit(f"FAIL {bound}")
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
        verdict, lines = judge(case, load(f"{expected_dir}/{case}.json"), result, approved, bound)
        counts[verdict] += 1
        print(f"{verdict} {case}")
        for line in lines: print(f"     {line}")
        if result and result.get("info"): print(f"     information, not compared: {json.dumps(result['info'], sort_keys=True)}")
    if bound is True: print(f"E-16 acceptance ({E16_BOUND:g} s): enforced, {target} declares itself an engine under test")
    elif bound is False: print(f"E-16 acceptance ({E16_BOUND:g} s): not evaluated, {target} declares bound_e16=false (the oracle is not bound by it); its times are oracle observations")
    else: print(f"E-16 acceptance ({E16_BOUND:g} s): ERROR, {bound}")
    print(f"{sum(counts.values())} cases against {target}: {counts['PASS']} passed, {counts['DIFFERENCE']} with approved differences, {counts['FAIL']} failed")
    return 1 if counts["FAIL"] else 0

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
