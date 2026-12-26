"""Regression tests of three holes in the E-16 measurement and its gate (PRD 0094 H-3, hardening before any engine
is accepted against the suite). Each failed on the code before the change; how is in VERIFICATION.md.
 (a) a session that was already closed when the verb was invoked counted as ended after 0 seconds;
 (b) fresh sign-ins were tried only until the first refusal, so access that came back was not seen;
 (c) the gate took a time that is not a number (NaN), is infinite or is negative as a time within the bound.
Unlike the other self-tests this one runs every check and then fails, so that one run shows all of them."""
import os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import contextlib, io, json, tempfile
from compare import ORACLE_ADAPTER, e16, judge, main
from timing import access_times, watch_access_change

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
                     "last_proof_of_life_seconds_before_the_invocation": {"idle": 0.05, "fetching": 0.04, "appending": 0.03}}}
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

if failures: sys.exit(f"{len(failures)} check(s) FAILED")
