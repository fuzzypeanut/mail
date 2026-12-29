"""Sign-ins that fail, and what they cost the next sign-in (PRD 0093 piece 8c-18; E-21, and E-15 for what one member's
failures do to another's sign-in). Against the running engine of the Engine A harness, from the smoke client: one
address, as Mail's own client is one address to the engine. Test code only; synthetic accounts and credentials only.

The pinned store slows sign-ins by the address they come from (measured with the pinned programs, 2026-12-26): after
one refused sign-in the next from that address, for any account, over IMAP or through the transport's AUTH, waits 4
seconds, after two 8, after three 15; a sign-in that is taken ends it, and so do about 15 seconds without a new
refusal. The transport waits 10 seconds for the store and then answers 454. That is the engine's protection against
a client that guesses, and this file fails if it is gone. It also shows the limit of it: the member of another
organization behind the same address is slowed with the guesser, but never refused, and is not slowed any longer
once one sign-in from the address is taken or the refusals are forgotten. That a member is not slowed at all by
another's failures is not something the engine can give two accounts that share an address; it is Mail's part, in
src/engine/a/gate.rs (Mail presents no guess and never lets the store count a third refusal), with unit tests there.

Judged:
  1. a guesser is slowed: three wrong credentials for one account are each refused, and each answer takes longer
     than the one before;
  2. the store's protection is in force for the address: the next sign-in from it waits (12 seconds or more);
  3. that next sign-in is the correct one of a member of the other organization, and it is taken, not refused;
  4. after it, a sign-in from the address is taken at once (under 3 seconds);
  5. after one refusal, a correct sign-in through the transport (AUTH on the submission port) is taken;
  6. after three, the transport's answer to a correct sign-in is never a permanent refusal, and a second try a few
     seconds later is taken;
  7. refusals are forgotten: 17 seconds after two of them a sign-in is taken at once.
Written down and not judged: how long each answer took, what the transport answered while the store made it wait
(454 with the pinned programs), and what the same wrong credential costs when it is repeated (nothing more).

Run inside the smoke client with the TARGET_* variables, after the open-relay transcript. Writes /out/signin.json.
Credentials are never written. It leaves no refusal behind: its last sign-in is one that is taken."""
import base64, json, os, sys, time, traceback
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))   # python -I leaves the script's directory out
from client import *

ACCOUNTS = list(accounts(os.environ.get("ENGINE_A_ACCOUNTS", "/accounts.txt")).values())
ORGANIZATIONS = list(dict.fromkeys(a[2] for a in ACCOUNTS))
if len(ORGANIZATIONS) < 2: sys.exit("the sign-in cases need a mailbox with a credential in each of two organizations")
GUESSED = [a for a in ACCOUNTS if a[2] == ORGANIZATIONS[0]][0]   # the account a guesser tries
OTHER = [a for a in ACCOUNTS if a[2] == ORGANIZATIONS[1]][0]     # a member of the other organization, same address
AT_ONCE, WAITS = 3.0, 12.0   # seconds: below the store's smallest wait (4), and well into its largest (15)

class Stop(Exception): pass
STEPS, FAILED, NOTES = [], [], {}
guesses = 0

def kept(what, how, account, right, answer, seconds):
    STEPS.append({"what": what, "how": how, "account": account, "credential": "its own" if right else "a wrong one", "answer": answer, "seconds": round(seconds, 1)})
    print("STEP %-4s %-22s %-11s -> %-28s in %5.1f s  (%s)" % (how, account, "correct" if right else "wrong", answer[:28], seconds, what), flush=True)

def imap(what, user, credential=None, wrong=False):
    """One sign-in over IMAP inside TLS: (taken, seconds). Without a credential, a wrong one that was not tried before."""
    global guesses
    right = credential is not None and not wrong
    if credential is None: guesses += 1; credential = "not-the-credential-%s-%d" % (TAG, guesses)
    session = Imap(user, login=False, timeout=45)
    began = time.time()
    status, _, tagged = session.cmd('LOGIN "%s" "%s"' % (user[0], credential))
    seconds = time.time() - began
    try: session.s.close()
    except OSError: pass
    kept(what, "IMAP", user[0], right, "OK" if status == "OK" else tagged, seconds)
    return status == "OK", seconds

def submission(what, user, credential):
    """One correct sign-in through the transport: (code, seconds). The transport counts every AUTH of an address in a
    minute, and the transcript before this file used some: an answer that says so is waited out once."""
    for again in (False, True):
        s = Smtp(SUBMISSION, timeout=45)
        try:
            if s.reply()[0] != 220 or s.cmd("EHLO client.test")[0] != 250 or s.starttls()[0] != 220 or s.cmd("EHLO client.test")[0] != 250:
                raise Stop("the submission port did not get as far as a sign-in")
            began = time.time()
            code, lines = s.cmd("AUTH PLAIN " + base64.b64encode(("\0%s\0%s" % (user[0], credential)).encode()).decode())
            seconds = time.time() - began
            s.cmd("QUIT")
        finally:
            s.close()
        kept(what, "AUTH", user[0], True, " ".join(lines)[:60] if lines else "(no answer)", seconds)
        if code == 450 and "too many AUTH" in " ".join(lines) and not again:
            NOTES["the_transports_count_of_sign_ins_was_waited_out"] = True
            time.sleep(61)
            continue
        return code, seconds

def judged(holds, text):
    if not holds: FAILED.append(text)
    print("%s %s" % ("HOLDS" if holds else "FAILS", text), flush=True)

def run():
    # Whatever the cases before left behind for this address ends with a sign-in that is taken.
    imap("clears what earlier cases left for this address (not judged)", OTHER, OTHER[1])
    for user in (GUESSED, OTHER):
        taken, seconds = imap("before anything was refused", user, user[1])
        if not taken or seconds >= AT_ONCE: raise Stop("no clean start: a correct sign-in of %s was %s after %.1f s" % (user[0], "taken" if taken else "refused", seconds))

    # 1. The guesser.
    answers = [imap("guess %d for one account" % n, GUESSED) for n in (1, 2, 3)]
    times = [seconds for _, seconds in answers]
    judged(not any(taken for taken, _ in answers), "three wrong credentials for %s were each refused" % GUESSED[0])
    judged(times[0] >= 1.0 and times[1] >= times[0] + 2.5 and times[2] >= times[1] + 2.5,
           "the guesser is slowed, more with each guess: the answers took %.1f, %.1f and %.1f s" % tuple(times))
    # 2, 3. The member of the other organization, from the same address, right behind the guesser.
    taken, seconds = imap("the other organization's member, right after three refusals for another account", OTHER, OTHER[1])
    judged(seconds >= WAITS, "the store's protection is in force for the address: the next sign-in from it waited %.1f s" % seconds)
    judged(taken, "that sign-in, the correct one of %s, was taken and not refused" % OTHER[0])
    # 4.
    taken, seconds = imap("the same member again", OTHER, OTHER[1])
    judged(taken and seconds < AT_ONCE, "once a sign-in from the address was taken, the next was taken at once (%.1f s)" % seconds)

    # 5. Through the transport, after one refusal.
    imap("one guess", GUESSED)
    code, seconds = submission("the other member through the transport, after one refusal", OTHER, OTHER[1])
    judged(code == 235, "after one refusal a correct sign-in through the transport was taken (%s after %.1f s)" % (code, seconds))
    # 6. Through the transport, after three: the store answers later than the transport waits.
    for n in (1, 2, 3): imap("guess %d of three" % n, GUESSED)
    code, seconds = submission("the other member through the transport, right after three refusals", OTHER, OTHER[1])
    NOTES["the_transport_while_the_store_made_a_correct_sign_in_wait"] = {"code": code, "seconds": round(seconds, 1)}
    judged(code == 235 or 400 <= code < 500, "after three refusals the transport did not refuse a correct sign-in for good (%s after %.1f s)" % (code, seconds))
    if code != 235:
        time.sleep(7)   # the store finishes the sign-in the transport gave up on, and with it forgets the refusals
        code, seconds = submission("the same sign-in a few seconds later", OTHER, OTHER[1])
        judged(code == 235, "and the same sign-in a few seconds later was taken (%s after %.1f s)" % (code, seconds))

    # Not judged: the same wrong credential, repeated.
    same = "not-the-credential-%s-repeated" % TAG
    NOTES["the_same_wrong_credential_three_times_took_seconds"] = [round(imap("the same wrong credential, %d" % n, GUESSED, same, wrong=True)[1], 1) for n in (1, 2, 3)]
    STEPS[-1]["credential"] = STEPS[-2]["credential"] = STEPS[-3]["credential"] = "the same wrong one"
    taken, seconds = imap("ends what the repeated credential left", OTHER, OTHER[1])
    if not taken: raise Stop("a correct sign-in of %s was refused" % OTHER[0])

    # 7. Forgotten.
    for n in (1, 2): imap("guess %d of two, then 17 s of nothing" % n, GUESSED)
    time.sleep(17)
    taken, seconds = imap("17 s after two refusals", OTHER, OTHER[1])
    judged(taken and seconds < AT_ONCE, "17 s after two refusals a sign-in from the address was taken at once (%.1f s)" % seconds)
    # The guessed account itself was never locked: its own credential is taken, and that is the last sign-in here.
    taken, seconds = imap("the guessed account with its own credential, at the end", GUESSED, GUESSED[1])
    judged(taken, "the account that was guessed at signs in with its own credential afterwards (%.1f s)" % seconds)

failure = None
try:
    run()
except Stop as stop:
    failure = str(stop)
except Exception:
    failure = traceback.format_exc()
with open("/out/signin.json", "w") as f:
    json.dump({"steps": STEPS, "notes": NOTES, "failed": FAILED, "failure": failure}, f, indent=1, sort_keys=True)
for name, note in sorted(NOTES.items()): print("NOTE %s: %s" % (name, json.dumps(note, sort_keys=True)))
if failure:
    print("FAIL the sign-in cases did not run to their end: " + failure, flush=True); sys.exit(1)
if FAILED:
    print("FAIL %d of the sign-in cases do not hold:" % len(FAILED))
    for text in FAILED: print("  " + text)
    sys.exit(1)
print("PASS the sign-in cases: %d sign-ins; a guesser is slowed by the store, more with each guess; a member of the other organization behind the same address is slowed with it and never refused, "
      "and is taken at once as soon as one sign-in from the address was taken or the refusals were forgotten (E-21, E-15)" % len(STEPS), flush=True)
