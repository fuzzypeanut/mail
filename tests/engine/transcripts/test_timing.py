"""Self-test of the E-16 timing (timing.py) against made-up targets, with the acceptance check of compare.py.
The regression: the acceptance window starts when the adapter's verb is INVOKED. A verb that stalls for longer than
the bound and then denies quickly must fail, although every time is short when counted from the verb's return."""
import os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from compare import E16_BOUND, e16
from timing import access_times, watch_access_change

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
        run = watch_access_change(self.invoke, self.sign_in_refused, observed_for=1.0, every=0.05)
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
check("judged from the verb's return, as before, the same run would have passed", not e16({"E-16": {"seconds_from_the_verbs_invocation": after_return}}, True)[0])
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
