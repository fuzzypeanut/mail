"""Compares what a run observed with the expected observations, which are what the oracle did when they were recorded.

usage: compare.py EXPECTED_DIR OUT_DIR --target NAME --bound-e16 VALUE --adapter FILE [--differences FILE] [--record] [CASE ...]
       compare.py --binding --target NAME --bound-e16 VALUE --adapter FILE   (only decides whether E-16 binds the target)

Per case it prints one of
  PASS        the observation equals the expected one
  DIFFERENCE  it differs only in places that the approved-difference list names for this target, with the decision
  FAIL        it differs anywhere else, the case did not complete, or there is no expected observation
and exits 1 if any case failed. With --record it writes the observations as the new expected ones instead; only a run
against the oracle may be recorded.

Two things are kept apart. The comparison above says whether a target behaves as the oracle did. Product acceptance
says whether a target meets a requirement of its own, whatever the oracle does: the 5 second bound of 0093 E-16 on
the times that the two access cases measure from the invocation of the adapter's verb.

Every target is bound by E-16 except the oracle, and a target cannot exempt itself. The exemption follows from the
target's identity: its name is in the fixed list below, and the adapter file that the runner started (--adapter) has
the same bytes as this suite's own adapters/oracle.sh. An adapter that only takes the oracle's name is an error. The
adapter's declaration (--bound-e16, from TARGET_BOUND_E16) decides nothing; it must agree: "true" for every target
but the oracle, "false" for the oracle. Any other combination is an error that stops the run. For a bound target,
missing times fail the case.

A time is a finite number that is not negative. A value in the place of a time that is anything else (NaN, an
infinity, a negative number, a yes/no value, a text) fails the case for every target, the oracle included: it is a
fault of the measurement, and it is never read as a time within the bound. "No time" (null) stays what it was: the
thing did not happen while observed. The same holds for the evidence that the three sessions were alive when the
verb was invoked (timing.py): without it, or with a proof older than ALIVE_WITHIN, the case fails for every target.

The times are judged as they were measured, not as they are printed: 5.0004 seconds is more than 5. And a refused
sign-in counts only with conclusive evidence that the refusal stood through the observation (coverage): every sign-in
after it was answered, and the last answer came at most COVERED_WITHIN seconds before the observation ended. A
refusal followed only by attempts without an answer is inconclusive: it fails a bound target, and is named as
inconclusive in the oracle's observation. A case without that evidence fails for every target.
"""
import hashlib, json, math, os, sys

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
ALIVE_WITHIN = 0.5   # seconds: the oldest proof of life before the invocation that is accepted (the same value as timing.ALIVE_WITHIN)
COVERED_WITHIN = 1.0   # seconds before the end of the observation within which the last sign-in must have been answered (timing.COVERED_WITHIN)
ALIVE = "last_proof_of_life_seconds_before_the_invocation"
SESSIONS = (("idle", "session in IDLE"), ("fetching", "fetching session"), ("appending", "appending session"))
E16_CASES = ("access-after-disable", "access-after-revoke")
E16_TIMES = (("first_refused_new_sign_in", "first refused new sign-in"), ("idle_session_closed", "session in IDLE closed"),
             ("fetching_session_closed", "fetching session closed"), ("appending_session_closed", "appending session closed"))

EXEMPT_FROM_E16 = ("oracle",)   # the only targets E-16 does not bind; a name alone is not enough, see e16_binding
ORACLE_ADAPTER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "adapters", "oracle.sh")

def same_bytes(a, b):
    try:
        with open(a, "rb") as fa, open(b, "rb") as fb: return hashlib.sha256(fa.read()).digest() == hashlib.sha256(fb.read()).digest()
    except (OSError, TypeError):
        return False

def e16_binding(target, declared, adapter, oracle_adapter=ORACLE_ADAPTER):
    """True when 0093 E-16 binds the target, which is every target but the oracle; False for the oracle.
    target is the adapter's TARGET_NAME, declared its TARGET_BOUND_E16, adapter the file the runner started.
    The exemption is decided by identity and not by the declaration. Every disagreement is an error (ValueError)."""
    if not target: raise ValueError("the adapter's target.env names no target (TARGET_NAME)")
    if target in EXEMPT_FROM_E16:
        if not same_bytes(adapter, oracle_adapter):
            raise ValueError(f"an adapter that is not this suite's adapters/oracle.sh claims the name {target!r}: "
                             "the exemption from E-16 belongs to the oracle adapter alone, and its name cannot be borrowed")
        if declared != "false":
            raise ValueError(f"the oracle adapter must declare TARGET_BOUND_E16=false and declares {declared!r}; it is not an engine under test")
        return False
    if declared != "true":
        raise ValueError(f"the target {target!r} is not the oracle, so 0093 E-16 binds it, but its adapter declares TARGET_BOUND_E16={declared!r}. "
                         "Only the oracle is exempt, by its identity; every other adapter must declare true, and none can declare itself exempt")
    return True

def is_time(t):
    """A finite number that is not negative. NaN, the infinities, negative numbers and yes/no values are no times."""
    return isinstance(t, (int, float)) and not isinstance(t, bool) and math.isfinite(t) and t >= 0

def coverage(part, refused):
    """(invalid, inconclusive) for the evidence of how the sign-ins went through the observation. invalid: what is
    missing or is no number, a fault of the measurement. inconclusive: why a refusal that was measured ('refused')
    is not shown to have stood until the end of the observation, or None."""
    signs, until = part.get("sign_ins"), part.get("observed_until_seconds_from_the_invocation")
    if not isinstance(signs, dict): return ["no evidence of how the sign-ins went through the observation"], None
    invalid = []
    if not is_time(until): invalid.append(f"the end of the observation ({until!r})")
    if not refused: return invalid, None
    after, last = signs.get("without_an_answer_after_the_refusal_that_stood"), signs.get("last_answer_seconds_from_the_invocation")
    if isinstance(after, bool) or not isinstance(after, int) or after < 0: invalid.append(f"the number of sign-ins without an answer after the refusal ({after!r})")
    if not is_time(last): invalid.append(f"the time of the last answered sign-in ({last!r})")
    if invalid: return invalid, None
    if signs.get("last_answer") != "refused": return [], f"the last answered sign-in was not a refusal ({signs.get('last_answer')!r})"
    if after: return [], f"{after} sign-in(s) after the refusal got no answer"
    if last < until - COVERED_WITHIN:
        return [], f"the last sign-in was answered after {last:.3f} s and the observation ended after {until:.3f} s, more than {COVERED_WITHIN:g} s later"
    return [], None

def shown_time(t):
    """Three decimals, unless they would show a time above the bound as the bound."""
    return f"{t:.3f}" if not (t > E16_BOUND and round(t, 3) <= E16_BOUND) else repr(t)

def e16(acceptance, bound):
    """(failed, lines) for the times one access case measured from the INVOCATION of the verb, so that a verb which
    stalls counts its stall. With bound true this is the product acceptance check of 0093 E-16: every time must exist
    and be at most 5 seconds; missing times fail. With bound false (the oracle alone, see e16_binding) the same times
    are an observation, and a missing time or one above the bound cannot fail. For every target, a value that is no
    time (is_time) and missing or stale evidence that the sessions were alive at the invocation fail."""
    part = (acceptance or {}).get("E-16")
    measured = part.get("seconds_from_the_verbs_invocation") if isinstance(part, dict) else None
    if not isinstance(measured, dict):
        if bound: return True, ["ACCEPTANCE E-16 FAIL: the case holds no times measured from the verb's invocation; missing evidence is a failure, not a skip"]
        return True, ["ORACLE OBSERVATION missing: the case holds no times measured from the verb's invocation"]
    shown, missed, invalid = [], [], []
    for key, label in E16_TIMES:
        t = measured.get(key)
        if t is None: shown.append(f"{label}: not while observed"); missed.append(label)
        elif not is_time(t): shown.append(f"{label}: {t!r} is not a time"); invalid.append(f"{label} ({t!r})")
        else:
            shown.append(f"{label} after {shown_time(t)} s")
            if t > E16_BOUND: missed.append(label)
    faults, inconclusive = coverage(part, is_time(measured.get("first_refused_new_sign_in")))
    invalid += faults
    if inconclusive:
        shown[0] += f", INCONCLUSIVE: {inconclusive}"
        if E16_TIMES[0][1] not in missed: missed.insert(0, E16_TIMES[0][1])
    verb = part.get("the_verb_took_seconds")
    took = f". The verb took {verb:.3f} s" if is_time(verb) else ""
    if verb is not None and not is_time(verb): invalid.append(f"the time the verb took ({verb!r})")
    after_return = part.get("seconds_from_the_verbs_return")
    for key, label in E16_TIMES:
        t = after_return.get(key) if isinstance(after_return, dict) else None
        if t is not None and not is_time(t): invalid.append(f"{label}, from the verb's return ({t!r})")
    proofs = part.get(ALIVE)
    if not isinstance(proofs, dict): invalid.append("no evidence that the three sessions were alive when the verb was invoked")
    else:
        for key, label in SESSIONS:
            t = proofs.get(key)
            if not is_time(t): invalid.append(f"the last proof of life of the {label} before the invocation ({t!r})")
            elif t > ALIVE_WITHIN: invalid.append(f"the {label} last proved to be alive {t:.3f} s before the invocation, more than {ALIVE_WITHIN:g} s")
    if invalid:
        head = f"ACCEPTANCE E-16 FAIL (bound {E16_BOUND:g} s from the verb's invocation)" if bound else "ORACLE OBSERVATION invalid"
        return True, [f"{head}, the measurement is not valid: {'; '.join(invalid)}. Measured from the invocation: {'; '.join(shown)}{took}"]
    if bound:
        if missed: return True, [f"ACCEPTANCE E-16 FAIL (bound {E16_BOUND:g} s from the verb's invocation), not met by: {', '.join(missed)}. Measured from the invocation: {'; '.join(shown)}{took}"]
        return False, [f"ACCEPTANCE E-16 PASS (bound {E16_BOUND:g} s from the verb's invocation). Measured from the invocation: {'; '.join(shown)}{took}"]
    line = f"ORACLE OBSERVATION, not product acceptance (the oracle is exempt, E-16 not evaluated). Measured from the verb's invocation: {'; '.join(shown)}{took}"
    if missed: line += f". An engine under test would fail E-16 on: {', '.join(missed)}"
    return False, [line]

def judge(case, expected, result, approved, bound=None):
    """(verdict, lines). expected is the expected file's content or None; result is the run's file content or None.
    bound is what e16_binding decided: True, False for the oracle, or the text of its error; it matters only for the
    cases that measure E-16."""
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
        if not isinstance(bound, bool): missed, more = True, [f"ACCEPTANCE E-16 FAIL, it cannot be decided whether the target is bound: {bound or 'no decision was made'}"]
        else: missed, more = e16(result.get("acceptance"), bound)
        failed = failed or missed; lines += more
    return ("FAIL" if failed else "DIFFERENCE" if found else "PASS"), lines

def load(path):
    try:
        with open(path) as f: return json.load(f)
    except FileNotFoundError:
        return None

def main(argv):
    args, target, listing, record, declared, adapter, binding = [], None, None, False, None, None, False
    it = iter(argv)
    for a in it:
        if a == "--target": target = next(it)
        elif a == "--differences": listing = next(it)
        elif a == "--bound-e16": declared = next(it)
        elif a == "--adapter": adapter = next(it)
        elif a == "--binding": binding = True
        elif a == "--record": record = True
        else: args.append(a)
    try: bound = e16_binding(target, declared, adapter)
    except ValueError as e: bound = str(e)
    if binding:
        if not isinstance(bound, bool): sys.exit(f"FAIL {bound}")
        print(f"PASS 0093 E-16 binds the target {target}: its 5 second bound is enforced" if bound else
              f"PASS the target is the oracle, by its name and its adapter file: 0093 E-16 does not bind it, and its times are observations")
        return 0
    if len(args) < 2 or not target: sys.exit(__doc__)
    expected_dir, out_dir, cases = args[0], args[1], args[2:]
    ran = sorted(f[:-5] for f in os.listdir(out_dir) if f.endswith(".json"))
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
    counts, judged = {"PASS": 0, "DIFFERENCE": 0, "FAIL": 0}, 0
    for case in cases or sorted(set(known) | set(ran)):
        judged += case in E16_CASES
        result = load(f"{out_dir}/{case}.json")
        verdict, lines = judge(case, load(f"{expected_dir}/{case}.json"), result, approved, bound)
        counts[verdict] += 1
        print(f"{verdict} {case}")
        for line in lines: print(f"     {line}")
        if result and result.get("info"): print(f"     information, not compared: {json.dumps(result['info'], sort_keys=True)}")
    of = f"{judged} of the {len(E16_CASES)} cases that measure it were in this run"
    if bound is True: print(f"E-16 acceptance ({E16_BOUND:g} s from the verb's invocation): the target {target} is bound; {of}" + ("" if judged else ", so it was NOT evaluated"))
    elif bound is False: print(f"E-16 acceptance ({E16_BOUND:g} s from the verb's invocation): not evaluated, the target is the oracle (by name and adapter file) and is exempt; its times are oracle observations; {of}")
    else: print(f"E-16 acceptance ({E16_BOUND:g} s from the verb's invocation): ERROR, {bound}")
    print(f"{sum(counts.values())} cases against {target}: {counts['PASS']} passed, {counts['DIFFERENCE']} with approved differences, {counts['FAIL']} failed")
    return 1 if counts["FAIL"] else 0

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
