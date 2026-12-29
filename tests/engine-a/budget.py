"""The transport's count of sign-ins by client address, and the one address it leaves out (PRD 0093 piece 8c-18;
E-21 for the limit, E-15 for what one member's use of it does to another). Against the running engine of the
Engine A harness. Test code only; synthetic accounts and credentials only.

The transport counts every AUTH of a client address in a minute, for any account, taken or not, and answers the one
after the rendered limit with 450 (measured with the pinned programs, 2026-12-26). Mail's own client is one address
for every member, so the revision names that one address (smtpd_client_event_limit_exceptions) and Mail counts each
account itself (src/engine/a/gate.rs, with unit tests there). Two cases, each from one address:

  python -I budget.py counted   from an address the revision does not name (the smoke client's): after a minute
                                without a sign-in, as many correct sign-ins as the limit allows are taken, for two
                                accounts in turn, and the next one, the limit exceeded by one, is answered 450 and
                                is not taken. The protection is in force. Then it waits a minute, so that the cases
                                after it find the address counted from nothing.
  python -I budget.py exempt    from the address the revision names for Mail (the runner gives this client that
                                address): two more sign-ins than the limit, for two accounts in turn, are all taken
                                within one minute.

The limit is read from the revision (TARGET_AUTH_LIMIT, set by the runner). Writes /out/budget-<case>.json.
Credentials are never written."""
import base64, json, os, sys, time, traceback
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))   # python -I leaves the script's directory out
from client import *

CASE = sys.argv[1] if len(sys.argv) == 2 else ""
if CASE not in ("counted", "exempt"): sys.exit("usage: python -I budget.py counted|exempt")
LIMIT = int(os.environ["TARGET_AUTH_LIMIT"])
if not 1 <= LIMIT <= 40: sys.exit("the sign-in limit %d is not one this case can exceed within a minute" % LIMIT)
ACCOUNTS = list(accounts(os.environ.get("ENGINE_A_ACCOUNTS", "/accounts.txt")).values())
ORGANIZATIONS = list(dict.fromkeys(a[2] for a in ACCOUNTS))
if len(ORGANIZATIONS) < 2: sys.exit("the cases need a mailbox with a credential in each of two organizations")
MEMBERS = [[a for a in ACCOUNTS if a[2] == organization][0] for organization in ORGANIZATIONS[:2]]
STEPS = []

def sign_in(number):
    """One correct sign-in through the transport, in a session of its own: (code, text)."""
    user = MEMBERS[number % 2]
    s = Smtp(SUBMISSION, timeout=30)
    try:
        if s.reply()[0] != 220 or s.cmd("EHLO client.test")[0] != 250 or s.starttls()[0] != 220 or s.cmd("EHLO client.test")[0] != 250:
            raise IOError("the submission port did not get as far as a sign-in")
        code, lines = s.cmd("AUTH PLAIN " + base64.b64encode(("\0%s\0%s" % (user[0], user[1])).encode()).decode())
        s.cmd("QUIT")
    finally:
        s.close()
    answer = " ".join(lines)[:70]
    STEPS.append({"number": number + 1, "account": user[0], "code": code, "answer": answer, "at": round(time.time() - BEGAN, 1)})
    print("STEP %2d %-22s -> %s (%.1f s)" % (number + 1, user[0], answer, time.time() - BEGAN), flush=True)
    return code, answer

failed, failure = [], None
def judged(holds, text):
    if not holds: failed.append(text)
    print("%s %s" % ("HOLDS" if holds else "FAILS", text), flush=True)

try:
    if CASE == "counted":
        time.sleep(61)   # the sign-ins of the cases before this one are no longer counted
        BEGAN = time.time()
        within = [sign_in(number) for number in range(LIMIT)]
        over = sign_in(LIMIT)
        seconds = time.time() - BEGAN
        judged(seconds < 50, "the %d sign-ins were made within one minute (%.1f s)" % (LIMIT + 1, seconds))
        judged(all(code == 235 for code, _ in within), "%d correct sign-ins in a minute from one address, for two accounts in turn, were each taken" % LIMIT)
        judged(over[0] == 450 and "too many AUTH" in over[1], "the next one, the limit exceeded by one, was not taken: %s" % over[1])
        time.sleep(61)   # the cases after this one start from nothing
        again = sign_in(LIMIT + 1)
        judged(again[0] == 235, "a minute later a sign-in from the address was taken again")
    else:
        BEGAN = time.time()
        answers = [sign_in(number) for number in range(LIMIT + 2)]
        seconds = time.time() - BEGAN
        judged(seconds < 50, "the %d sign-ins were made within one minute (%.1f s)" % (LIMIT + 2, seconds))
        judged(all(code == 235 for code, _ in answers), "%d correct sign-ins in a minute from the address the revision names for Mail, two more than the limit, were each taken" % (LIMIT + 2))
except Exception:
    failure = traceback.format_exc()
with open("/out/budget-%s.json" % CASE, "w") as f:
    json.dump({"case": CASE, "limit": LIMIT, "steps": STEPS, "failed": failed, "failure": failure}, f, indent=1, sort_keys=True)
if failure:
    print("FAIL the case did not run to its end: " + failure, flush=True); sys.exit(1)
if failed:
    print("FAIL %d of the judgements do not hold:" % len(failed))
    for text in failed: print("  " + text)
    sys.exit(1)
if CASE == "counted":
    print("PASS the transport counts sign-ins by client address: %d in a minute were taken and the next was answered 450, whatever the account (E-21)" % LIMIT, flush=True)
else:
    print("PASS the one address the revision names for Mail is not counted: %d sign-ins in a minute, two more than the limit, were each taken (E-15: Mail counts each account itself)" % (LIMIT + 2), flush=True)
