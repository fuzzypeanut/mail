"""Self-test of the comparison (the verdicts 0093 E-24 names), with a deliberately different second observation.
There is no second target yet, so this tests the comparison only, on made-up observations. The second half tests that
product acceptance (the 5 second bound of 0093 E-16) is kept apart from the oracle's behaviour, on made-up times."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from compare import E16_CASES, approvals, declared_bound, differences, e16, judge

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
def times(**changed):
    t = {"first_refused_new_sign_in": 2.3, "idle_session_closed": 0.1, "fetching_session_closed": 0.2, "appending_session_closed": 0.2}
    t.update(changed)
    return {"E-16": {"seconds_from_the_verbs_return": t, "observed_for_seconds": 8.0}}
access = "access-after-revoke"
closed = {"observation": {"new_sign_in_refused": True, "sessions": "closed"}}
def run(acceptance=None, **kw): return dict(closed, **({"acceptance": acceptance} if acceptance is not None else {}), **kw)

failed, lines = e16(times(idle_session_closed=5.5), True)
check("a planted closure after 5.5 seconds fails the acceptance check of an engine under test", failed and lines[0].startswith("ACCEPTANCE E-16 FAIL") and "session in IDLE closed" in lines[0].split("Measured")[0] and "5.500 s" in lines[0])
failed, lines = e16(times(idle_session_closed=5.5), False)
check("the same 5.5 seconds pass as an observation of the oracle, and are named as one", not failed and lines[0].startswith("ORACLE OBSERVATION, not product acceptance") and "5.500 s" in lines[0] and "would fail E-16 on: session in IDLE closed" in lines[0])
check("the planted 5.5 seconds fail the whole case for an engine under test, with an equal observation", judge(access, closed, run(times(idle_session_closed=5.5)), {}, True)[0] == "FAIL")
check("the planted 5.5 seconds leave the case passing for the oracle", judge(access, closed, run(times(idle_session_closed=5.5)), {}, False)[0] == "PASS")
check("5.5 seconds fail in each of the four times", all(e16(times(**{k: 5.5}), True)[0] for k in times()["E-16"]["seconds_from_the_verbs_return"]))
check("exactly 5 seconds meets the bound and 5.001 does not", not e16(times(fetching_session_closed=5.0), True)[0] and e16(times(fetching_session_closed=5.001), True)[0])
verdict, lines = judge(access, closed, run(times()), {}, True)
check("times within the bound pass for an engine under test and say that acceptance was applied", verdict == "PASS" and lines[-1].startswith("ACCEPTANCE E-16 PASS"))
failed, lines = e16(times(appending_session_closed=None), True)
check("a session that was never closed fails acceptance", failed and "appending session closed: not while observed" in lines[0])
check("a session that was never closed is an observation of the oracle", not e16(times(appending_session_closed=None, idle_session_closed=None), False)[0])
check("a sign-in that was never refused fails acceptance", e16(times(first_refused_new_sign_in=None), True)[0])
check("an engine under test whose case measured nothing fails", judge(access, closed, run(), {}, True)[0] == "FAIL" and e16({}, True)[0] and e16({"E-16": {}}, True)[0])
check("a yes/no value is not a time", e16(times(idle_session_closed=True), True)[0])
verdict, lines = judge(access, closed, run(times()), {}, None)
check("a target that declared nothing fails the case and is not skipped", verdict == "FAIL" and "cannot be decided" in lines[-1])
for value in (None, "", "yes", "True", "1"):
    try: declared_bound(value, "second"); refused = False
    except ValueError: refused = True
    check(f"a declaration of {value!r} is an error", refused)
verdict, lines = judge(access, closed, run(times()), {}, "the target second declares neither")
check("the declaration error fails the case with its text", verdict == "FAIL" and "the target second declares neither" in lines[-1])
check("true and false are the two declarations", declared_bound("true", "second") is True and declared_bound("false", "second") is False and declared_bound("false", "oracle") is False)
try: declared_bound("true", "oracle"); refused = False
except ValueError: refused = True
check("the oracle cannot declare itself an engine under test", refused)
other_closed = {"observation": {"new_sign_in_refused": True, "sessions": "open"}}
check("meeting the bound does not excuse a different observation", judge(access, closed, dict(other_closed, acceptance=times()), {}, True)[0] == "FAIL")
check("an approved difference still fails when the bound is missed", judge(access, closed, dict(other_closed, acceptance=times(idle_session_closed=5.5)), {(access, "/sessions"): "made-up decision 3"}, True)[0] == "FAIL")
check("an approved difference with the bound met is a difference", judge(access, closed, dict(other_closed, acceptance=times()), {(access, "/sessions"): "made-up decision 3"}, True)[0] == "DIFFERENCE")
check("both access cases carry the check, and no other case does", E16_CASES == ("access-after-disable", "access-after-revoke") and judge("c", expected, same, {}, None) == ("PASS", []))
