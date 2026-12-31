"""Self-test of the E-16 timing (timing.py) against made-up targets, with the acceptance check of compare.py.
The regression: the acceptance window starts when the adapter's verb is INVOKED. A verb that stalls for longer than
the bound and then denies quickly must fail, although every time is short when counted from the verb's return."""
import os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from compare import E16_BOUND, e16
from timing import ALIVE_WITHIN, NotAlive, access_times, wait_until_alive, watch_access_change

def check(name, ok):
    if not ok: sys.exit(f"FAIL {name}")
    print(f"PASS {name}", flush=True)

class Target:
    """A made-up target. Its verb takes 'verb' seconds. The change takes effect 'effect' seconds after the invocation:
    from then on a fresh sign-in is refused and the three open sessions are ended."""
    def __init__(self, verb, effect): self.verb, self.effect, self.at = verb, effect, None
    def invoke(self):
        self.at = time.monotonic() + self.effect
        time.sleep(self.verb)
        return 0
    def sign_in_refused(self): return self.at is not None and time.monotonic() >= self.at
    def measure(self):
        run = watch_access_change(self.invoke, self.sign_in_refused, observed_for=1.0, every=0.05, alive_at=lambda: {name: time.monotonic() - 0.01 for name in ("idle", "fetching", "appending")})
        closed = self.at if time.monotonic() >= self.at else None
        return run, {"E-16": access_times(run, {"idle": closed, "fetching": closed, "appending": closed})}

stall = E16_BOUND + 0.4
run, acceptance = Target(verb=stall, effect=stall + 0.3).measure()   # stalls longer than the bound, then denies 0.3 s after its return
after_return = acceptance["E-16"]["seconds_from_the_verbs_return"]
from_invocation = acceptance["E-16"]["seconds_from_the_verbs_invocation"]
check("the stalled verb denies quickly when counted from its return", all(t is not None and t <= 1.0 for t in after_return.values()))
check("the stalled verb is counted from its invocation", all(t is not None and t > E16_BOUND for t in from_invocation.values()) and acceptance["E-16"]["the_verb_took_seconds"] >= stall)
failed, lines = e16(acceptance, True)
check("a verb that stalls longer than the bound and then denies quickly FAILS acceptance", failed and lines[0].startswith("ACCEPTANCE E-16 FAIL"))
check("judged from the verb's return, as before, the same run would have passed", not e16({"E-16": {**acceptance["E-16"], "seconds_from_the_verbs_invocation": after_return}}, True)[0])
check("fresh sign-ins were tried while the stalled verb was running", run["attempts_before_return"] >= 20)

run, acceptance = Target(verb=0.1, effect=0.4).measure()             # a fast verb, in force 0.4 s after the invocation
failed, lines = e16(acceptance, True)
check("a fast verb that denies quickly passes acceptance", not failed and lines[0].startswith("ACCEPTANCE E-16 PASS") and all(0.3 <= t <= 1.0 for t in acceptance["E-16"]["seconds_from_the_verbs_invocation"].values()))

run, acceptance = Target(verb=1.0, effect=0.3).measure()             # in force before the verb returns
check("a refusal during the verb is seen during the verb", run["refused_at"] is not None and run["refused_at"] < run["returned"]
      and acceptance["E-16"]["seconds_from_the_verbs_return"]["first_refused_new_sign_in"] == 0.0 and 0.3 <= acceptance["E-16"]["seconds_from_the_verbs_invocation"]["first_refused_new_sign_in"] <= 0.6)

run, acceptance = Target(verb=0.1, effect=3600).measure()            # never takes effect while observed
check("a change that never takes effect fails acceptance", acceptance["E-16"]["seconds_from_the_verbs_invocation"]["first_refused_new_sign_in"] is None and e16(acceptance, True)[0])

class Broken(Target):
    def invoke(self): raise RuntimeError("the adapter did not answer")
try: Broken(0, 0).measure(); raised = False
except RuntimeError: raised = True
check("a verb that fails to run is an error of the case, not a measurement", raised)

# All three sessions must be shown to be alive when the verb is invoked (the regressions themselves are in test_hardening.py).
def measured_with(proofs, closed_before=None):
    target = Target(verb=0.05, effect=0.1)
    run = watch_access_change(target.invoke, target.sign_in_refused, observed_for=0.3, every=0.05, alive_at=(lambda: proofs(time.monotonic())) if proofs else None)
    closed = {name: target.at for name in ("idle", "fetching", "appending")}
    if closed_before: closed[closed_before] = run["invoked"] - 0.001
    try: return access_times(run, closed)
    except NotAlive as e: return e
fresh = lambda now: {"idle": now - 0.02, "fetching": now - 0.03, "appending": now - 0.04}
good = measured_with(fresh)
check("proofs of life just before the invocation are recorded with the times", isinstance(good, dict) and all(0.0 <= t <= 0.1 for t in good["last_proof_of_life_seconds_before_the_invocation"].values())
      and not e16({"E-16": good}, True)[0])
for name in ("idle", "fetching", "appending"):
    check(f"a proof of life of the {name} session older than {ALIVE_WITHIN:g} s fails the case", isinstance(measured_with(lambda now: dict(fresh(now), **{name: now - ALIVE_WITHIN - 0.05})), NotAlive))
    check(f"no proof of life of the {name} session fails the case", isinstance(measured_with(lambda now: dict(fresh(now), **{name: None})), NotAlive))
    check(f"a {name} session closed a millisecond before the invocation fails the case, whatever its proof", isinstance(measured_with(fresh, closed_before=name), NotAlive))
unproved = measured_with(None)
check("a run that asked for no proofs gives times that the acceptance check and the oracle's observation both refuse",
      isinstance(unproved, dict) and "last_proof_of_life_seconds_before_the_invocation" not in unproved and e16({"E-16": unproved}, True)[0] and e16({"E-16": unproved}, False)[0])
began = time.monotonic()
try: wait_until_alive(lambda: {"idle": time.monotonic(), "fetching": None, "appending": time.monotonic() - 1.0}, within=0.25, patience=0.4); waited = None
except NotAlive as e: waited = str(e)
check("the verb is not invoked while a session gives no fresh proof of life: the wait gives up and names the sessions", waited is not None and "appending, fetching" in waited and "idle" not in waited and time.monotonic() - began >= 0.4)
late = {"at": time.monotonic() + 0.3}
began = time.monotonic()
wait_until_alive(lambda: {name: (time.monotonic() if time.monotonic() >= late["at"] else None) for name in ("idle", "fetching", "appending")}, within=0.25, patience=5)
check("the wait ends as soon as all three sessions have proved to be alive", 0.3 <= time.monotonic() - began < 1.0)

# The sign-ins go on through the whole observation.
run, acceptance = Target(verb=0.1, effect=0.2).measure()
signs = acceptance["E-16"]["sign_ins"]
check("the sign-ins are tried until the end of the observation and counted", signs["attempts"] >= 15 and signs["refused"] >= 10 and signs["accepted_after_a_refusal"] == 0
      and signs["last_answered_attempt_started_seconds_from_the_invocation"] >= 1.0)
