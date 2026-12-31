"""Regression tests of five holes in the E-16 measurement and its gate (PRD 0094 H-3, hardening before any engine
is accepted against the suite). Each failed on the code before the change; how is in VERIFICATION.md.
 (a) a session that was already closed when the verb was invoked counted as ended after 0 seconds;
 (b) fresh sign-ins were tried only until the first refusal, so access that came back was not seen;
 (c) the gate took a time that is not a number (NaN), is infinite or is negative as a time within the bound;
 (d) a refusal followed only by sign-ins without an answer counted as a refusal that stood to the end;
 (e) the times were rounded to milliseconds before they were judged, so 5.0004 seconds met the 5 second bound.
Unlike the other self-tests this one runs every check and then fails, so that one run shows all of them."""
import os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import contextlib, io, json, tempfile
from compare import ORACLE_ADAPTER, e16, judge, main
from timing import access_times, since, watch_access_change

failures = []
def check(name, ok, detail=""):
    if not ok: failures.append(name)
    print(f"{'PASS' if ok else 'FAIL'} {name}" + (f"\n     {detail}" if detail and not ok else ""), flush=True)

class Target:
    """A made-up target with a fast verb. answers(t) says whether a fresh sign-in is refused t seconds after the invocation."""
    def __init__(self, answers): self.answers, self.at = answers, None
    def invoke(self): self.at = time.monotonic(); time.sleep(0.05); return 0
    def sign_in_refused(self): return self.at is not None and self.answers(time.monotonic() - self.at)
    def run(self): return watch_access_change(self.invoke, self.sign_in_refused, observed_for=1.2, every=0.05)

# (a) Already closed when the verb was invoked.
target = Target(lambda t: t >= 0.1)
run = target.run()
ended = run["invoked"] + 0.1
for name in ("idle", "fetching", "appending"):
    closed = {"idle": ended, "fetching": ended, "appending": ended, name: run["invoked"] - 0.2}
    try: measured, error = access_times(run, closed), None
    except Exception as e: measured, error = None, e
    check(f"(a) a session ({name}) that was closed 0.2 s before the verb was invoked fails the case", type(error).__name__ == "NotAlive" and name in str(error),
          f"no error; the case went on with {json.dumps((measured or {}).get('seconds_from_the_verbs_invocation'))}" if error is None else repr(error))
try: measured = access_times(run, {"idle": ended, "fetching": ended, "appending": ended})
except Exception as e: measured = e
check("(a) sessions closed 0.1 s after the invocation are measured as that", isinstance(measured, dict) and all(0.09 <= measured["seconds_from_the_verbs_invocation"][f"{n}_session_closed"] <= 0.11 for n in ("idle", "fetching", "appending")), repr(measured))

# (b) Access that comes back after a refusal.
def sign_in_time(answers):
    target = Target(answers); run = target.run()
    return run, access_times(run, {"idle": None, "fetching": None, "appending": None})["seconds_from_the_verbs_invocation"]["first_refused_new_sign_in"]
run, t = sign_in_time(lambda t: 0.1 <= t < 0.3)            # refused for 0.2 s, then accepted until the end
check("(b) a sign-in that is refused once and accepted again until the end counts as never refused", t is None, f"first_refused_new_sign_in is {t} s; sign-in attempts: {run['attempts']}")
run, t = sign_in_time(lambda t: 0.1 <= t < 0.3 or t >= 0.8)  # refused, accepted again from 0.3 to 0.8 s, refused from then on
check("(b) a refusal that is taken back counts from the refusal that stood, after the last accepted sign-in", t is not None and 0.8 <= t <= 1.0, f"first_refused_new_sign_in is {t} s; sign-in attempts: {run['attempts']}")
check("(b) the sign-ins go on through the whole observation", run["attempts"] >= 15, f"sign-in attempts: {run['attempts']}")
run, t = sign_in_time(lambda t: t >= 0.1)                  # refused from 0.1 s on
check("(b) a refusal that stands counts from its first refused sign-in", t is not None and 0.1 <= t <= 0.3, f"first_refused_new_sign_in is {t} s; sign-in attempts: {run['attempts']}")

# (c) Values that are no times.
def times(took=0.2, **changed):
    t = {"first_refused_new_sign_in": 2.3, "idle_session_closed": 0.1, "fetching_session_closed": 0.2, "appending_session_closed": 0.2}
    t.update(changed)
    return {"E-16": {"seconds_from_the_verbs_invocation": t, "seconds_from_the_verbs_return": {k: 0.0 for k in t}, "the_verb_took_seconds": took,
                     "last_proof_of_life_seconds_before_the_invocation": {"idle": 0.05, "fetching": 0.04, "appending": 0.03},
                     "sign_ins": {"last_answer": "refused", "last_answer_seconds_from_the_invocation": took + 7.95, "without_an_answer_after_the_refusal_that_stood": 0},
                     "observed_until_seconds_from_the_invocation": took + 8.0}}
access = "access-after-revoke"
closed = {"observation": {"new_sign_in_refused": True, "sessions": "closed"}}
check("(c) made-up times within the bound pass (the planted values below are the only fault)", not e16(times(), True)[0] and judge(access, closed, dict(closed, acceptance=times()), {}, True)[0] == "PASS", e16(times(), True)[1][0])
for label, value in (("not a number (NaN)", float("nan")), ("minus infinity", float("-inf")), ("negative (-0.5)", -0.5), ("negative (-0.001)", -0.001), ("infinity", float("inf"))):
    for key in times()["E-16"]["seconds_from_the_verbs_invocation"]:
        failed, lines = e16(times(**{key: value}), True)
        check(f"(c) a time that is {label} fails a bound target: {key}", failed and lines[0].startswith("ACCEPTANCE E-16 FAIL"), lines[0])
    check(f"(c) a time that is {label} fails the whole case of a bound target", judge(access, closed, dict(closed, acceptance=times(idle_session_closed=value)), {}, True)[0] == "FAIL")
    check(f"(c) a time that is {label} is no observation of the oracle either", e16(times(idle_session_closed=value), False)[0], e16(times(idle_session_closed=value), False)[1][0])
with tempfile.TemporaryDirectory() as d:
    other = os.path.join(d, "second.sh")
    with open(other, "w") as f: f.write("#!/bin/sh\n# a made-up adapter of a second target\n")
    exp, out = os.path.join(d, "expected"), os.path.join(d, "out")
    os.mkdir(exp); os.mkdir(out)
    with open(os.path.join(exp, access + ".json"), "w") as f: json.dump(closed, f)
    def exits(text):
        with open(os.path.join(out, access + ".json"), "w") as f: f.write(text)   # as a run writes it: Python's json writes NaN and -Infinity
        shown = io.StringIO()
        with contextlib.redirect_stdout(shown): code = main([exp, out, "--target", "engine-b", "--bound-e16", "true", "--adapter", other, access])
        return code, shown.getvalue()
    code, shown = exits(json.dumps(dict(closed, acceptance=times())))
    check("(c) a whole comparison of a bound target with made-up times within the bound exits 0", code == 0, shown)
    for label, value in (("NaN", float("nan")), ("-Infinity", float("-inf")), ("-0.5", -0.5)):
        code, shown = exits(json.dumps(dict(closed, acceptance=times(fetching_session_closed=value))))
        check(f"(c) a whole comparison of a bound target exits 1 on a result file that holds {label}", code == 1 and "ACCEPTANCE E-16 FAIL" in shown, f"exit {code}: " + " | ".join(l.strip() for l in shown.splitlines() if "E-16" in l)[:400])

# (d) A refusal that is not followed through the observation. None is a sign-in without an answer.
def accepted(answers):
    """A whole measurement of a made-up bound target whose three sessions end 0.1 s after the invocation: the run, the E-16 part, and the gate's verdict."""
    target = Target(answers)
    run = watch_access_change(target.invoke, target.sign_in_refused, observed_for=1.2, every=0.05, alive_at=lambda: {name: time.monotonic() - 0.01 for name in ("idle", "fetching", "appending")})
    part = access_times(run, {name: run["invoked"] + 0.1 for name in ("idle", "fetching", "appending")})
    return run, part, e16({"E-16": part}, True), e16({"E-16": part}, False)
run, part, (failed, lines), oracle = accepted(lambda t: t >= 0.1)
check("(d) refusals from 0.1 s to the end of the observation are conclusive and pass (the control)", not failed and part["sign_ins"].get("evidence") == "conclusive" and run["unanswered"] == 0, lines[0])
for label, answers in (("followed only by sign-ins without an answer", lambda t: True if 0.1 <= t < 0.3 else None if t >= 0.3 else False),
                       ("followed by one sign-in without an answer and then refusals", lambda t: None if 0.5 <= t < 0.56 else t >= 0.1),
                       ("whose last sign-ins get no answer", lambda t: None if t >= 1.0 else t >= 0.1)):
    run, part, (failed, lines), oracle = accepted(answers)
    detail = f"{lines[0]} | refused {run['refused']}, without an answer {run['unanswered']}"
    check(f"(d) an early refusal {label} was still measured as a refusal", run["refused"] >= 1 and run["unanswered"] >= 1 and part["seconds_from_the_verbs_invocation"]["first_refused_new_sign_in"] is not None, detail)
    check(f"(d) an early refusal {label} is inconclusive and fails a bound target", failed and lines[0].startswith("ACCEPTANCE E-16 FAIL") and "INCONCLUSIVE" in lines[0]
          and "first refused new sign-in" in lines[0].split("Measured")[0] and str(part["sign_ins"].get("evidence")).startswith("inconclusive"), detail)
    check(f"(d) an early refusal {label} is named as inconclusive in the oracle's observation, which it does not fail", not oracle[0] and "INCONCLUSIVE" in oracle[1][0] and "would fail E-16 on: first refused new sign-in" in oracle[1][0], oracle[1][0])
def covered(**changed):
    a = times(); a["E-16"]["sign_ins"].update(changed)
    return a
check("(d) the gate itself: a last answer 5 s before the end of the observation is inconclusive", e16(covered(last_answer_seconds_from_the_invocation=3.2), True)[0] and "INCONCLUSIVE" in e16(covered(last_answer_seconds_from_the_invocation=3.2), True)[1][0])
check("(d) the gate itself: a last answer exactly 1 s before the end of the observation is conclusive", not e16(covered(last_answer_seconds_from_the_invocation=7.2), True)[0])
check("(d) the gate itself: sign-ins without an answer after the refusal are inconclusive", e16(covered(without_an_answer_after_the_refusal_that_stood=3), True)[0] and judge(access, closed, dict(closed, acceptance=covered(without_an_answer_after_the_refusal_that_stood=3)), {}, True)[0] == "FAIL")
check("(d) the gate itself: a last answer that was an accepted sign-in is inconclusive", e16(covered(last_answer="accepted"), True)[0])
without = times(); del without["E-16"]["sign_ins"]
unended = times(); del unended["E-16"]["observed_until_seconds_from_the_invocation"]
for label, acceptance in (("no account of the sign-ins", without), ("no end of the observation", unended), ("a count that is no number", covered(without_an_answer_after_the_refusal_that_stood=None)),
                          ("a last answer that is not a number (NaN)", covered(last_answer_seconds_from_the_invocation=float("nan"))), ("no last answer", covered(last_answer_seconds_from_the_invocation=None))):
    check(f"(d) a refusal with {label} is no valid measurement for any target", e16(acceptance, True)[0] and e16(acceptance, False)[0] and "not valid" in e16(acceptance, True)[1][0], e16(acceptance, True)[1][0])

# (e) Rounding before the judgement.
check("(e) a time from the invocation is not rounded: 5.0004 s stays above 5 s", since(105.0004, 100.0) is not None and since(105.0004, 100.0) > 5.0, repr(since(105.0004, 100.0)))
run, part, _, _ = accepted(lambda t: t >= 0.1)
for name in ("idle", "fetching", "appending"):
    closed_at = {n: run["invoked"] + 0.1 for n in ("idle", "fetching", "appending")}
    closed_at[name] = run["invoked"] + 5.0004
    measured = access_times(run, closed_at)
    failed, lines = e16({"E-16": measured}, True)
    check(f"(e) a session ({name}) closed 5.0004 s after the invocation fails the 5 s bound", failed and lines[0].startswith("ACCEPTANCE E-16 FAIL") and "5.000 s" not in lines[0],
          f"{measured['seconds_from_the_verbs_invocation'][name + '_session_closed']!r}: {lines[0]}")
late = dict(run, refused_at=run["invoked"] + 5.0004)
failed, lines = e16({"E-16": access_times(late, {n: run["invoked"] + 0.1 for n in ("idle", "fetching", "appending")})}, True)
check("(e) a sign-in refused 5.0004 s after the invocation fails the 5 s bound", failed and lines[0].startswith("ACCEPTANCE E-16 FAIL") and "5.000 s" not in lines[0], lines[0])
check("(e) the gate: 5.0004 fails, exactly 5 passes", e16(times(idle_session_closed=5.0004), True)[0] and not e16(times(idle_session_closed=5.0), True)[0])

if failures: sys.exit(f"{len(failures)} check(s) FAILED")
