"""Timing of an access change for 0093 E-16: an adapter's verb is invoked, and from that instant fresh sign-ins are
tried and the sessions that were already open are watched. Everything is on the monotonic clock.

The origin of the acceptance window is the INVOCATION of the verb, not its return. The adapter cannot say at which
instant the change was durably committed, so the earliest instant it can have been is used. A verb that stalls and
then denies quickly therefore counts its whole stall. The times from the verb's return are kept as information.
This module needs no target, so that test_timing.py can run it against a made-up one."""
import threading, time

OBSERVED_FOR, EVERY = 8.0, 0.1   # seconds: how long the target is watched after the verb's return, and the polling interval
TIMES = ("first_refused_new_sign_in", "idle_session_closed", "fetching_session_closed", "appending_session_closed")

def watch_access_change(invoke, sign_in_refused, observed_for=OBSERVED_FOR, every=EVERY):
    """invoke() runs the verb, blocks until it returns and gives its exit code. sign_in_refused() tries one fresh
    sign-in and says True (refused), False (accepted) or None (no answer). The verb runs in a thread of its own; the
    sign-ins start at the invocation, one every 'every' seconds, until the first is refused. Watching ends
    'observed_for' seconds after the verb's return. Returns the instants, all monotonic."""
    done = {}
    def call():
        try: done["code"] = invoke()
        except BaseException as e: done["error"] = e
        finally: done["returned"] = time.monotonic()
    verb = threading.Thread(target=call)
    invoked = time.monotonic(); verb.start()
    refused_at = refused_attempt_started = None
    attempts = attempts_before_return = 0
    while "returned" not in done or time.monotonic() - done["returned"] < observed_for:
        began = time.monotonic()
        if refused_at is None:
            attempts += 1; attempts_before_return += "returned" not in done
            if sign_in_refused() is True: refused_at, refused_attempt_started = time.monotonic(), began
        time.sleep(max(0, every - (time.monotonic() - began)))
    verb.join()
    if "error" in done: raise done["error"]
    return {"code": done["code"], "invoked": invoked, "returned": done["returned"], "refused_at": refused_at,
            "refused_attempt_started": refused_attempt_started, "attempts": attempts, "attempts_before_return": attempts_before_return}

def seconds(at, origin):
    """None when it did not happen; 0.0 when it happened at or before the origin."""
    return None if at is None else round(max(0.0, at - origin), 3)

def access_times(run, closed_at):
    """The four times from the invocation (what E-16 is judged on) and from the return (information).
    closed_at: the instant each of the sessions idle, fetching and appending was ended, or None."""
    def table(origin):
        return {"first_refused_new_sign_in": seconds(run["refused_at"], origin), **{f"{name}_session_closed": seconds(closed_at[name], origin) for name in ("idle", "fetching", "appending")}}
    return {"seconds_from_the_verbs_invocation": table(run["invoked"]), "seconds_from_the_verbs_return": table(run["returned"]),
            "the_verb_took_seconds": round(run["returned"] - run["invoked"], 3)}
