"""Self-test of the comparison (the verdicts 0093 E-24 names), with a deliberately different second observation.
There is no second target yet, so this tests the comparison only, on made-up observations."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from compare import approvals, differences, judge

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
