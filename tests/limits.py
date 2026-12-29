"""Limits that keep one member, or one mail server, from taking what the others need. Run by tests/limits.sh.

Synthetic data only. Each phase prints PASS lines for the evidence log."""
import sys
import time
from concurrent.futures import ThreadPoolExecutor

from mail import api, load_state, save_state

# More than Mail has database connections.
CROWD = 40

def crowd_prepare():
    account = load_state()["account"]
    drafts = [api("POST", "/drafts", dict(account=account, fields=dict(subject=f"Crowd {n}", html="<p>One of many</p>")), expected=201) for n in range(CROWD)]
    save_state(crowd=[dict(id=d["id"], revision=d["revision"]) for d in drafts])

def together(what, request):
    """Every request of the crowd at once. tests/limits.sh holds them all at the same point, then lets them go."""
    def timed(draft):
        begun = time.monotonic()
        result = request(draft)
        return result, time.monotonic() - begun
    with ThreadPoolExecutor(CROWD) as pool:
        answers = list(pool.map(timed, load_state()["crowd"]))
    slowest = max(seconds for _, seconds in answers)
    assert slowest < 25, f"{what}: the slowest of {CROWD} took {slowest:.1f} s"
    print(f"PASS {CROWD} requests at once to {what} are all answered, the slowest after {slowest:.1f} s")
    return [answer for answer, _ in answers]

def crowd_saves():
    account = load_state()["account"]
    saved = together("save a draft with its account", lambda d: api("PUT", "/draft", dict(subject="Crowd saved", html="<p>Saved</p>", account=account),
                     params={"id": d["id"]}, headers={"If-Match": f'"{d["revision"]}"'}))
    save_state(crowd=[dict(id=d["id"], revision=d["revision"]) for d in saved])

def crowd_sends():
    # Without a recipient nothing is sent. The account is looked up before that is noticed.
    refused = together("send a draft", lambda d: api("POST", "/send", dict(draft=d["id"], revision=d["revision"]), expected=400))
    assert {r["code"] for r in refused} == {"RECIPIENT_REQUIRED"}, refused
    for draft in load_state()["crowd"]:
        api("DELETE", "/draft", params={"id": draft["id"]}, headers={"If-Match": f'"{draft["revision"]}"'})

phases = dict(crowd_prepare=crowd_prepare, crowd_saves=crowd_saves, crowd_sends=crowd_sends)
if __name__ == "__main__":
    phases[sys.argv[1]]()
