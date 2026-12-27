"""Timing of an access change for 0093 E-16: an adapter's verb is invoked, and from that instant fresh sign-ins are
tried and the sessions that were already open are watched. Everything is on the monotonic clock.

The origin of the acceptance window is the INVOCATION of the verb, not its return. The adapter cannot say at which
instant the change was durably committed, so the earliest instant it can have been is used. A verb that stalls and
then denies quickly therefore counts its whole stall. The times from the verb's return are kept as information.

Three things keep a measurement from saying more than was seen:
- A session counts as ended by the change only if it was alive when the verb was invoked. Each session must have
  given a proof of life at most ALIVE_WITHIN seconds before the invocation, and a closure seen before the invocation
  is an error of the case (NotAlive). It is never a closure after 0 seconds.
- Fresh sign-ins are tried through the whole observation, not only until the first refusal. The time that counts is
  the start of the refusal that still stood at the end: a sign-in accepted after a refusal resets it.
- A time from the invocation is never rounded up to zero. Only the times from the verb's return are, because a
  change may take effect while the verb runs.
- A time from the invocation is not rounded at all before it is judged: 5.0004 seconds is more than 5.
- A refusal is conclusive only when refusals were seen through the rest of the observation: no sign-in after it
  went without an answer, and the last answer came at most COVERED_WITHIN seconds before the observation ended. A
  refusal followed by attempts that got no answer says nothing about the time after it (sign_in_evidence).
This module needs no target, so that the self-tests can run it against a made-up one."""
import threading, time

OBSERVED_FOR, EVERY = 8.0, 0.1   # seconds: how long the target is watched after the verb's return, and the polling interval
ALIVE_WITHIN = 0.5               # seconds before the invocation within which every session must have proved that it is alive
COVERED_WITHIN = 1.0             # seconds before the end of the observation within which the last sign-in must have been answered
SESSIONS = ("idle", "fetching", "appending")
TIMES = ("first_refused_new_sign_in", "idle_session_closed", "fetching_session_closed", "appending_session_closed")

class NotAlive(RuntimeError):
    """A session was not shown to be alive when the verb was invoked, so its end cannot be credited to the verb."""

def wait_until_alive(alive_at, within=ALIVE_WITHIN / 2, patience=15.0, pause=0.005):
    """alive_at() gives, per session, the instant of its last proof of life, or None when it has none or is closed.
    Returns as soon as every session has one that is at most 'within' seconds old; NotAlive after 'patience' seconds."""
    until = time.monotonic() + patience
    while True:
        now, seen = time.monotonic(), alive_at()
        late = sorted(name for name, at in seen.items() if at is None or now - at > within)
        if not late: return
        if now >= until: raise NotAlive(f"before the verb, no proof of life within {within:g} s from the session(s): {', '.join(late)}")
        time.sleep(pause)

def watch_access_change(invoke, sign_in_refused, observed_for=OBSERVED_FOR, every=EVERY, alive_at=None):
    """invoke() runs the verb, blocks until it returns and gives its exit code. sign_in_refused() tries one fresh
    sign-in and says True (refused), False (accepted) or None (no answer). alive_at(), when given, is asked once,
    immediately before the invocation, for the instant of each session's last proof of life. The verb runs in a
    thread of its own; the sign-ins start at the invocation, one every 'every' seconds, and go on until
    'observed_for' seconds after the verb's return. Returns the instants, all monotonic.

    refused_at is the answer of the first sign-in of the refusals that still stood at the end: None when no sign-in
    was refused, and None again when the last answered sign-in was accepted. first_refused_at is the first refusal
    of all. unanswered_after_the_refusal counts the sign-ins without an answer since refused_at (None without one),
    last_answered_at is the instant of the last answer of any kind, observed_until the end of the observation."""
    done = {}
    def call():
        try: done["code"] = invoke()
        except BaseException as e: done["error"] = e
        finally: done["returned"] = time.monotonic()
    verb = threading.Thread(target=call)
    proved = alive_at() if alive_at is not None else None
    invoked = time.monotonic(); verb.start()
    refused_at = refused_attempt_started = first_refused_at = last_accepted_at = last_answered_attempt_started = None
    attempts = attempts_before_return = refused = accepted_after_a_refusal = unanswered = 0
    last_answered_at = last_answer = unanswered_after_the_refusal = None
    while "returned" not in done or time.monotonic() - done["returned"] < observed_for:
        began = time.monotonic()
        attempts += 1; attempts_before_return += "returned" not in done
        answer = sign_in_refused()
        now = time.monotonic()
        if answer is True:
            refused += 1; last_answered_attempt_started = began; last_answered_at, last_answer = now, "refused"
            if first_refused_at is None: first_refused_at = now
            if refused_at is None: refused_at, refused_attempt_started, unanswered_after_the_refusal = now, began, 0
        elif answer is False:
            accepted_after_a_refusal += first_refused_at is not None
            refused_at = refused_attempt_started = unanswered_after_the_refusal = None   # whatever was refused before, access had not ended
            last_accepted_at = now; last_answered_attempt_started = began; last_answered_at, last_answer = now, "accepted"
        else:
            unanswered += 1
            if refused_at is not None: unanswered_after_the_refusal += 1
        time.sleep(max(0, every - (time.monotonic() - began)))
    verb.join()
    if "error" in done: raise done["error"]
    return {"code": done["code"], "invoked": invoked, "returned": done["returned"], "refused_at": refused_at,
            "refused_attempt_started": refused_attempt_started, "first_refused_at": first_refused_at, "last_accepted_at": last_accepted_at,
            "last_answered_attempt_started": last_answered_attempt_started, "attempts": attempts, "attempts_before_return": attempts_before_return,
            "refused": refused, "accepted_after_a_refusal": accepted_after_a_refusal, "unanswered": unanswered, "alive_at": proved,
            "last_answered_at": last_answered_at, "last_answer": last_answer, "unanswered_after_the_refusal": unanswered_after_the_refusal,
            "observed_until": done["returned"] + observed_for}

def sign_in_evidence(run, covered_within=COVERED_WITHIN):
    """"conclusive", "none" when no refusal stood at the end, or "inconclusive: " and why. A refusal that stood is
    conclusive when every sign-in after it was answered (so: refused) and the last answer came at most
    'covered_within' seconds before the end of the observation. The comparison decides the same from the numbers."""
    if run["refused_at"] is None: return "none"
    if run["unanswered_after_the_refusal"]:
        return f"inconclusive: {run['unanswered_after_the_refusal']} sign-in(s) after the refusal got no answer"
    if run["last_answered_at"] < run["observed_until"] - covered_within:
        return f"inconclusive: the last answer came {run['observed_until'] - run['last_answered_at']:.3f} s before the end of the observation"
    return "conclusive"

def seconds(at, origin):
    """For the times from the verb's RETURN and for information: None when it did not happen; 0.0 when it happened
    at or before the origin. Not for the times from the invocation, which since() gives."""
    return None if at is None else round(max(0.0, at - origin), 3)

def since(at, origin):
    """None when it did not happen, else the seconds from the origin, as they are: nothing is rounded up to zero, and
    nothing is rounded at all, so that a time just above a bound is not judged as the bound."""
    return None if at is None else at - origin

def access_times(run, closed_at):
    """The four times from the invocation (what E-16 is judged on) and from the return (information), how the
    sign-ins went through the whole observation, and how long before the invocation each session last proved
    that it was alive (only when the run asked for the proofs; the comparison fails a case without them).
    closed_at: the instant each of the sessions idle, fetching and appending was ended, or None.
    NotAlive when a session was closed before the invocation, or its last proof of life is missing or too old."""
    invoked = run["invoked"]
    early = [f"{name} ({invoked - closed_at[name]:.3f} s before)" for name in SESSIONS if closed_at[name] is not None and closed_at[name] < invoked]
    if early: raise NotAlive("closed before the verb was invoked, so not ended by it: " + ", ".join(early))
    out = {"seconds_from_the_verbs_invocation": {"first_refused_new_sign_in": since(run["refused_at"], invoked),
                                                 **{f"{name}_session_closed": since(closed_at[name], invoked) for name in SESSIONS}},
           "seconds_from_the_verbs_return": {"first_refused_new_sign_in": seconds(run["refused_at"], run["returned"]),
                                             **{f"{name}_session_closed": seconds(closed_at[name], run["returned"]) for name in SESSIONS}},
           "the_verb_took_seconds": round(run["returned"] - invoked, 3),
           "sign_ins": {"attempts": run["attempts"], "attempts_before_the_return": run["attempts_before_return"], "refused": run["refused"],
                        "accepted_after_a_refusal": run["accepted_after_a_refusal"], "without_an_answer": run["unanswered"],
                        "first_refusal_seconds_from_the_invocation": since(run["first_refused_at"], invoked),
                        "last_accepted_seconds_from_the_invocation": since(run["last_accepted_at"], invoked),
                        "last_answered_attempt_started_seconds_from_the_invocation": since(run["last_answered_attempt_started"], invoked),
                        "last_answer": run["last_answer"], "last_answer_seconds_from_the_invocation": since(run["last_answered_at"], invoked),
                        "without_an_answer_after_the_refusal_that_stood": run["unanswered_after_the_refusal"],
                        "evidence": sign_in_evidence(run)},
           "observed_until_seconds_from_the_invocation": since(run["observed_until"], invoked)}
    proved = run.get("alive_at")
    if proved is not None:
        stale = [name for name in SESSIONS if proved.get(name) is None or not 0 <= invoked - proved[name] <= ALIVE_WITHIN]
        if stale: raise NotAlive(f"no proof of life in the {ALIVE_WITHIN:g} s before the verb was invoked from: {', '.join(stale)}")
        out["last_proof_of_life_seconds_before_the_invocation"] = {name: invoked - proved[name] for name in SESSIONS}
    return out
