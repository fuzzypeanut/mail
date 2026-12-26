"""Runs cases against the target named by the TARGET_* variables and writes one JSON file per case to /out.
usage: run.py [CASE ...]   (all cases, in their order in cases.py, when none is named)"""
import json, os, sys, time, traceback
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))   # python -I leaves the script's directory out
from cases import CASES

names = sys.argv[1:] or list(CASES)
unknown = [n for n in names if n not in CASES]
if unknown: sys.exit("unknown case: " + ", ".join(unknown) + "\nknown: " + ", ".join(CASES))
for name in names:
    out = {"case": name, "about": " ".join(CASES[name].__doc__.split())}
    start = time.time()
    try:
        observation, info, *acceptance = CASES[name]()
        out["observation"], out["info"] = json.loads(json.dumps(observation)), info
        if acceptance: out["acceptance"] = acceptance[0]   # judged apart from the comparison with the oracle
    except Exception:
        out["error"] = traceback.format_exc()
    out["seconds"] = round(time.time() - start, 1)
    with open(f"/out/{name}.json", "w") as f: json.dump(out, f, indent=1, sort_keys=True)
    print(f"{'ERROR' if 'error' in out else 'RAN  '} {name} ({out['seconds']} s)", flush=True)
