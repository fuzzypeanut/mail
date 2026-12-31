"""Self-test of the comparison (the verdicts 0093 E-24 names), with a deliberately different second observation.
There is no second target yet, so this tests the comparison only, on made-up observations. The second half tests that
product acceptance (the 5 second bound of 0093 E-16) is kept apart from the oracle's behaviour, on made-up times."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import contextlib, io, json, tempfile
from compare import E16_CASES, EXEMPT_FROM_E16, ORACLE_ADAPTER, approvals, differences, e16, e16_binding, judge, main

expected = {"observation": {"reply": 250, "copies": 1, "methods": ["LOGIN", "PLAIN"], "nested": {"refused": True}}}
same = {"observation": {"copies": 1, "reply": 250, "methods": ["LOGIN", "PLAIN"], "nested": {"refused": True}}, "info": {"seconds": 3}}
other = {"observation": {"reply": 521, "copies": 1, "methods": ["LOGIN", "PLAIN"], "nested": {"refused": False}}}
listing = {"approved": [{"target": "second", "case": "c", "path": "/reply", "decision": "made-up decision 1"},
                        {"target": "second", "case": "c", "path": "/nested/refused", "decision": "made-up decision 2"}]}
def check(name, ok):
    if not ok: sys.exit(f"FAIL {name}")
    print(f"PASS {name}")

check("an equal observation passes, whatever the key order and the uncompared information", judge("c", expected, same, {}) == ("PASS", []))
verdict, lines = judge("c", expected, other, {})
check("a different observation fails and names each place", verdict == "FAIL" and len(lines) == 2 and lines[0].startswith("/nested/refused: expected true, observed false") and lines[1].startswith("/reply: expected 250, observed 521"))
verdict, lines = judge("c", expected, other, approvals(listing, "second"))
check("differences that are all approved for this target are reported with their decisions", verdict == "DIFFERENCE" and "made-up decision 1" in lines[1] and "made-up decision 2" in lines[0])
check("an approval for another target does not apply", judge("c", expected, other, approvals(listing, "third"))[0] == "FAIL")
check("an approval for another case does not apply", judge("d", expected, other, approvals(listing, "second"))[0] == "FAIL")
partly = {"approved": listing["approved"][:1]}
check("one unapproved place fails the case", judge("c", expected, other, approvals(partly, "second"))[0] == "FAIL")
try: approvals({"approved": [{"target": "second", "case": "c", "path": "/reply", "decision": " "}]}, "second"); refused = False
except ValueError: refused = True
check("an approval that cites no decision is refused", refused)
check("a case that did not complete fails", judge("c", expected, {"error": "Traceback\nBoom"}, {})[0] == "FAIL")
check("a case that was not run fails", judge("c", expected, None, {})[0] == "FAIL")
check("a case with no expected observation fails", judge("c", None, same, {})[0] == "FAIL")
check("a missing or extra key is a difference", differences({"a": 1}, {"b": 1}) == [("/a", 1, "(absent)"), ("/b", "(absent)", 1)])
check("a list is compared as one value", differences({"a": [1, 2]}, {"a": [2, 1]}) == [("/a", [1, 2], [2, 1])])

# Product acceptance (0093 E-16) apart from the oracle's behaviour. The times are made up; 5.5 is the planted failure.
def times(took=0.2, **changed):
    t = {"first_refused_new_sign_in": 2.3, "idle_session_closed": 0.1, "fetching_session_closed": 0.2, "appending_session_closed": 0.2}
    t.update(changed)
    return {"E-16": {"seconds_from_the_verbs_invocation": t, "seconds_from_the_verbs_return": {k: 0.0 for k in t}, "the_verb_took_seconds": took,
                     "last_proof_of_life_seconds_before_the_invocation": {"idle": 0.05, "fetching": 0.04, "appending": 0.03},
                     "sign_ins": {"last_answer": "refused", "last_answer_seconds_from_the_invocation": took + 7.95, "without_an_answer_after_the_refusal_that_stood": 0},
                     "observed_until_seconds_from_the_invocation": took + 8.0}}
access = "access-after-revoke"
closed = {"observation": {"new_sign_in_refused": True, "sessions": "closed"}}
def run(acceptance=None, **kw): return dict(closed, **({"acceptance": acceptance} if acceptance is not None else {}), **kw)

failed, lines = e16(times(idle_session_closed=5.5), True)
check("a planted closure after 5.5 seconds fails the acceptance check of a bound target", failed and lines[0].startswith("ACCEPTANCE E-16 FAIL") and "session in IDLE closed" in lines[0].split("Measured")[0] and "5.500 s" in lines[0])
failed, lines = e16(times(idle_session_closed=5.5), False)
check("the same 5.5 seconds pass as an observation of the oracle, and are named as one", not failed and lines[0].startswith("ORACLE OBSERVATION, not product acceptance") and "5.500 s" in lines[0] and "would fail E-16 on: session in IDLE closed" in lines[0])
check("the planted 5.5 seconds fail the whole case for a bound target, with an equal observation", judge(access, closed, run(times(idle_session_closed=5.5)), {}, True)[0] == "FAIL")
check("the planted 5.5 seconds leave the case passing for the oracle", judge(access, closed, run(times(idle_session_closed=5.5)), {}, False)[0] == "PASS")
check("5.5 seconds fail in each of the four times", all(e16(times(**{k: 5.5}), True)[0] for k in times()["E-16"]["seconds_from_the_verbs_invocation"]))
check("exactly 5 seconds meets the bound and 5.001 does not", not e16(times(fetching_session_closed=5.0), True)[0] and e16(times(fetching_session_closed=5.001), True)[0])
verdict, lines = judge(access, closed, run(times()), {}, True)
check("times within the bound pass for a bound target and say that acceptance was applied from the invocation", verdict == "PASS" and lines[-1].startswith("ACCEPTANCE E-16 PASS (bound 5 s from the verb's invocation)"))
failed, lines = e16(times(appending_session_closed=None), True)
check("a session that was never closed fails acceptance", failed and "appending session closed: not while observed" in lines[0])
check("a session that was never closed is an observation of the oracle", not e16(times(appending_session_closed=None, idle_session_closed=None), False)[0])
check("a sign-in that was never refused fails acceptance", e16(times(first_refused_new_sign_in=None), True)[0])
check("a yes/no value is not a time", e16(times(idle_session_closed=True), True)[0])

# The window starts at the invocation: times that are short from the verb's return do not count.
stalled = times(took=30.0, first_refused_new_sign_in=30.9, idle_session_closed=30.0, fetching_session_closed=30.1, appending_session_closed=30.1)
stalled["E-16"]["seconds_from_the_verbs_return"] = {"first_refused_new_sign_in": 0.9, "idle_session_closed": 0.0, "fetching_session_closed": 0.1, "appending_session_closed": 0.1}
verdict, lines = judge(access, closed, run(stalled), {}, True)
check("a verb that stalled 30 seconds and then denied within one second fails acceptance", verdict == "FAIL" and "30.900 s" in lines[-1] and "The verb took 30.000 s" in lines[-1])
only_return = {"E-16": {"seconds_from_the_verbs_return": {"first_refused_new_sign_in": 0.9, "idle_session_closed": 0.0, "fetching_session_closed": 0.1, "appending_session_closed": 0.1}}}
check("times measured only from the verb's return are no evidence for a bound target", judge(access, closed, run(only_return), {}, True)[0] == "FAIL")

# Missing evidence for a bound target is a failure, not a skip.
for name, acceptance in (("no acceptance part", None), ("an empty acceptance part", {}), ("an empty E-16 part", {"E-16": {}}), ("an E-16 part that is no table", {"E-16": "skipped"}),
                         ("an empty table of times", {"E-16": {"seconds_from_the_verbs_invocation": {}}})):
    verdict, lines = judge(access, closed, run(acceptance), {}, True)
    check(f"a bound target with no timing evidence fails: {name}", verdict == "FAIL" and "ACCEPTANCE E-16 FAIL" in lines[-1])
check("the oracle's case without times fails too", judge(access, closed, run(), {}, False)[0] == "FAIL")
verdict, lines = judge(access, closed, run(times()), {}, None)
check("a case for which nothing was decided fails and is not skipped", verdict == "FAIL" and "cannot be decided" in lines[-1])
verdict, lines = judge(access, closed, run(times()), {}, "the target 'second' is not the oracle")
check("an error about the binding fails the case with its text", verdict == "FAIL" and "the target 'second' is not the oracle" in lines[-1])

# Evidence that the three sessions were alive when the verb was invoked: required of every target, the oracle included.
def proofs(**changed):
    a = times(); a["E-16"]["last_proof_of_life_seconds_before_the_invocation"].update(changed)
    return a
unproved = times(); del unproved["E-16"]["last_proof_of_life_seconds_before_the_invocation"]
for name, acceptance in (("no proofs", unproved), ("a session without a proof", proofs(idle=None)), ("a proof older than half a second", proofs(fetching=0.501)),
                         ("a proof after the invocation", proofs(appending=-0.01)), ("a proof that is not a number", proofs(idle=float("nan")))):
    failed, lines = e16(acceptance, True)
    check(f"times within the bound are no evidence without proof that the sessions were alive at the invocation: {name}", failed and lines[0].startswith("ACCEPTANCE E-16 FAIL") and "not valid" in lines[0])
    check(f"the oracle's observation is not valid either: {name}", e16(acceptance, False)[0] and e16(acceptance, False)[1][0].startswith("ORACLE OBSERVATION invalid") and judge(access, closed, run(acceptance), {}, False)[0] == "FAIL")
check("a proof of life exactly half a second before the invocation is accepted", not e16(proofs(idle=0.5, fetching=0.0), True)[0])
check("a verb time that is no time fails every target", e16(times(took=float("nan")), True)[0] and e16(times(took=-1), False)[0])
negative_from_return = times(); negative_from_return["E-16"]["seconds_from_the_verbs_return"]["idle_session_closed"] = -0.2
check("a negative time from the verb's return is a fault of the measurement too", e16(negative_from_return, True)[0] and e16(negative_from_return, False)[0])

# Which targets are bound. The exemption follows from identity: the oracle's name together with the oracle's adapter file.
def refused(*a, **kw):
    try: e16_binding(*a, **kw)
    except ValueError as e: return str(e)
    return ""
with tempfile.TemporaryDirectory() as d:
    other = os.path.join(d, "other.sh")
    with open(other, "w") as f: f.write("#!/usr/bin/env bash\n# an adapter that is not the oracle's\nexec bash adapters/oracle.sh \"$@\"\n")
    copy = os.path.join(d, "copy-of-oracle.sh")
    with open(ORACLE_ADAPTER, "rb") as src, open(copy, "wb") as dst: dst.write(src.read())
    check("the oracle is the only exempt name", EXEMPT_FROM_E16 == ("oracle",))
    check("the oracle adapter under the oracle's name is exempt", e16_binding("oracle", "false", ORACLE_ADAPTER) is False and e16_binding("oracle", "false", copy) is False)
    check("every other target is bound", e16_binding("engine-a", "true", other) is True and e16_binding("engine-b", "true", other) is True)
    check("a target that is not the oracle and declares false is an error", "is not the oracle" in refused("engine-b", "false", other))
    check("a target that is not the oracle cannot exempt itself with the oracle's adapter file either", "is not the oracle" in refused("engine-b", "false", ORACLE_ADAPTER))
    check("another adapter that claims the oracle's name is an error", "cannot be borrowed" in refused("oracle", "false", other))
    check("another adapter that claims the oracle's name and declares true is an error too", "cannot be borrowed" in refused("oracle", "true", other))
    check("the oracle's name without an adapter file is an error", "cannot be borrowed" in refused("oracle", "false", None) and "cannot be borrowed" in refused("oracle", "false", os.path.join(d, "absent.sh")))
    check("the oracle cannot declare itself an engine under test", "must declare TARGET_BOUND_E16=false" in refused("oracle", "true", ORACLE_ADAPTER))
    for value in (None, "", "yes", "True", "1", "false"):
        check(f"a declaration of {value!r} by a target that is not the oracle is an error", refused("second", value, other) != "")
    check("a target without a name is an error", refused("", "true", other) != "" and refused(None, "true", other) != "")
    def exits(argv):
        with contextlib.redirect_stdout(io.StringIO()):   # the verdict lines of these made-up runs are not this self-test's
            try: return main(argv)
            except SystemExit as e: return e.code
    check("the runner's check of the binding stops a target that is not the oracle and declares false", str(exits(["--binding", "--target", "engine-b", "--bound-e16", "false", "--adapter", other])).startswith("FAIL"))
    check("the runner's check of the binding stops another adapter that claims the oracle's name", str(exits(["--binding", "--target", "oracle", "--bound-e16", "false", "--adapter", other])).startswith("FAIL"))
    check("the runner's check of the binding lets the oracle and a bound target through", exits(["--binding", "--target", "oracle", "--bound-e16", "false", "--adapter", ORACLE_ADAPTER]) == 0 and exits(["--binding", "--target", "engine-b", "--bound-e16", "true", "--adapter", other]) == 0)
    # A whole comparison: a target that is not the oracle, declares false, and would otherwise equal the oracle.
    out, exp = os.path.join(d, "out"), os.path.join(d, "expected"); os.mkdir(out); os.mkdir(exp)
    with open(os.path.join(exp, access + ".json"), "w") as f: json.dump(dict(closed, case=access), f)
    with open(os.path.join(out, access + ".json"), "w") as f: json.dump(run(times()), f)
    check("a whole comparison fails for a target that is not the oracle and declares false", exits([exp, out, "--target", "engine-b", "--bound-e16", "false", "--adapter", other, access]) == 1)
    check("a whole comparison fails for another adapter under the oracle's name", exits([exp, out, "--target", "oracle", "--bound-e16", "false", "--adapter", other, access]) == 1)
    check("a whole comparison passes for a bound target within the bound", exits([exp, out, "--target", "engine-b", "--bound-e16", "true", "--adapter", other, access]) == 0)
    with open(os.path.join(out, access + ".json"), "w") as f: json.dump(run(), f)
    check("a whole comparison fails for a bound target with no timing evidence", exits([exp, out, "--target", "engine-b", "--bound-e16", "true", "--adapter", other, access]) == 1)

other_closed = {"observation": {"new_sign_in_refused": True, "sessions": "open"}}
check("meeting the bound does not excuse a different observation", judge(access, closed, dict(other_closed, acceptance=times()), {}, True)[0] == "FAIL")
check("an approved difference still fails when the bound is missed", judge(access, closed, dict(other_closed, acceptance=times(idle_session_closed=5.5)), {(access, "/sessions"): "made-up decision 3"}, True)[0] == "FAIL")
check("an approved difference with the bound met is a difference", judge(access, closed, dict(other_closed, acceptance=times()), {(access, "/sessions"): "made-up decision 3"}, True)[0] == "DIFFERENCE")
check("both access cases carry the check, and no other case does", E16_CASES == ("access-after-disable", "access-after-revoke") and judge("c", expected, same, {}, None) == ("PASS", []))
