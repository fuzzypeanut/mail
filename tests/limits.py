"""Limits that keep one member, or one mail server, from taking what the others need. Run by tests/limits.sh.

Synthetic data only. Each phase prints PASS lines for the evidence log."""
import sys
import time
from concurrent.futures import ThreadPoolExecutor

from mail import (account_status, api, find, greenmail, load_state, message, other_actor, relay_control, save_state, settled, smtp_send)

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

# Mailboxes of one member (Alice) on a server that will hang: more than Mail synchronizes at a time.
HANGING = [f"limits-hanging{n}" for n in range(6)]
NEIGHBOUR = "limits-neighbour"

def connect(name, provider, **who):
    login = f"{name}@example.test"
    greenmail("POST", "/api/user", dict(email=login, login=login, password="synthetic"))
    account = api("POST", "/accounts", dict(displayName="Limits", email=login, provider=provider, username=login, password="synthetic"), expected=201, **who)["id"]
    settled(account, **who)
    return account

def share_prepare():
    smtp_send("bob", message("Limits snoozed", to=(NEIGHBOUR,)))
    neighbour = connect(NEIGHBOUR, "fixture", who=other_actor)
    assert find(neighbour, "Limits snoozed", who=other_actor)
    save_state(limits=[connect(name, "counted") for name in HANGING], neighbour=neighbour)
    relay_control("/imap/stall")

def share_remove():
    relay_control("/imap/resume")
    state = load_state()
    for account, who in [*((account, {}) for account in state["limits"]), (state["neighbour"], dict(who=other_actor))]:
        api("DELETE", "/accounts", params={"id": account}, headers={"If-Match": f'"{account_status(account, **who)["revision"]}"'}, expected=(200, 204), **who)

# tests/limits.sh fills Alice's space with rows of its own, whose subject is "Filled".
def refused(code, method, path, body, **more):
    answer = api(method, path, body, expected=409, **more)
    assert answer["code"] == code, (path, answer)

def new_draft(expected=201):
    return api("POST", "/drafts", dict(account=load_state()["account"], fields=dict(to=[dict(address="bob@example.test")], subject="Limits one more", html="<p>More</p>")), expected=expected)

def attach(draft, size, **more):
    return api("POST", "/draft/attachments", dict(name="part.bin", contentType="application/octet-stream", size=size), params={"draft": draft["id"]}, **more)

def discard(draft):
    draft = api("GET", "/draft", params={"id": draft["id"]})
    api("DELETE", "/draft", params={"id": draft["id"]}, headers={"If-Match": f'"{draft["revision"]}"'})

def filled_drafts():
    assert new_draft(expected=409)["code"] == "TOO_MANY_DRAFTS"
    mine = [d for d in api("GET", "/drafts")["items"] if d["subject"] == "Filled"]
    discard(mine[0])
    discard(new_draft())
    print("PASS a member has at most 1,000 drafts; at the limit they are still listed, read and deleted, and then there is room again")

def filled_attachments():
    draft = new_draft()
    for _ in range(100):
        attach(draft, 0)
    refused("TOO_MANY_ATTACHMENTS", "POST", "/draft/attachments", dict(name="part.bin", contentType="application/octet-stream", size=0), params={"draft": draft["id"]})
    discard(draft)
    print("PASS a draft has at most 100 attachments")

def filled_bytes():
    draft = new_draft()
    refused("STORAGE_FULL", "POST", "/draft/attachments", dict(name="part.bin", contentType="application/octet-stream", size=1_000_000), params={"draft": draft["id"]})
    draft = api("GET", "/draft", params={"id": draft["id"]})
    save_state(space=draft["id"])
    refused("STORAGE_FULL", "POST", "/send", dict(draft=draft["id"], revision=draft["revision"]))
    print("PASS drafts with 4 GiB of attachments leave no room for another attachment or message")

def filled_waiting():
    draft = api("GET", "/draft", params={"id": load_state()["space"]})
    refused("TOO_MANY_WAITING", "POST", "/send", dict(draft=draft["id"], revision=draft["revision"]))
    waiting = next(s for s in api("GET", "/submissions")["items"] if s["subject"] == "Filled")
    api("POST", "/submission/cancel", {}, params={"id": waiting["id"]})
    sent = api("POST", "/send", dict(draft=draft["id"], revision=draft["revision"], sendAt=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 3600))), expected=202)
    api("POST", "/submission/cancel", {}, params={"id": sent["id"]})
    discard(draft)
    print("PASS at most 2,000 messages wait; one that is cancelled makes room for another")

def cache_prepare():
    for n in range(6):
        smtp_send("bob", message(f"Cache {n}", to=("limits-cache",), body="x" * 60 + "\n" + ("y" * 70 + "\n") * 280, headers={"Date": f"Mon, 0{n + 1} Dec 2025 10:00:00 +0000"}))
    save_state(cache=connect("limits-cache", "fixture", who=other_actor))

def cache_check():
    who = dict(who=other_actor)
    oldest = find(load_state()["cache"], "Cache 0", **who)
    assert api("GET", "/message", params={"id": oldest["id"]}, **who)["body"]["text"].startswith("xxx")
    account = load_state()["cache"]
    api("DELETE", "/accounts", params={"id": account}, headers={"If-Match": f'"{account_status(account, **who)["revision"]}"'}, expected=(200, 204), **who)
    print("PASS a member's newest mail is downloaded as far as there is room; an older message is read from the server when it is opened")

phases = dict(filled_drafts=filled_drafts, filled_attachments=filled_attachments, filled_bytes=filled_bytes, filled_waiting=filled_waiting, cache_prepare=cache_prepare, cache_check=cache_check,
              crowd_prepare=crowd_prepare, crowd_saves=crowd_saves, crowd_sends=crowd_sends, share_prepare=share_prepare, share_remove=share_remove)
if __name__ == "__main__":
    phases[sys.argv[1]]()
