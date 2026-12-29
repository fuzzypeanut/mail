"""Why a message is in the inbox and in Junk after a rollout that was stopped by cutting off the transport (PRD 0093
E-28, piece 8c-34). Called by tests/engine-a.sh when that live case has failed. It changes no result: the case has
failed either way. It says whether the logs show the one known cause, and otherwise that this is a new finding.

The known cause, each point read from the logs: the store saved the same message ID twice; the first save, in the
inbox, was under an older revision than the second, in Junk; the transport had it in its queue once, noted no result
for it between the two and was started again before the second; and the first save was at the moment of a recorded cut
of the transport. All messages the case counted must be like that. The times of the logs and of the cuts are the
Docker host's, so one clock; a log line has the time Docker got it, a moment after it was written.
usage: python -I -B second-copy.py STORE_LOG TRANSPORT_LOG CUTS CASE_LOG SINCE
  the logs as "docker logs --timestamps" gives them; CUTS: lines "PART BEGAN ENDED"; SINCE: when the case began (all
  times in seconds). Exit code 0: the known cause. 1: another pattern, or not enough to tell.
"""
import datetime, pathlib, re, sys
# An answer takes about a tenth of a second. A message saved longer than this before the cut had time to be answered.
BEFORE = 1.0


def lines(text):
    for line in text.splitlines():
        found = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?Z (.*)", line)
        if found:
            second = datetime.datetime.strptime(found[1], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.timezone.utc).timestamp()
            yield second + float(found[2] or 0), found[3]


def clock(at):
    return datetime.datetime.fromtimestamp(at, datetime.timezone.utc).strftime("%H:%M:%S.%f")[:-3]


def explain(store, transport, cuts, case, since):
    """(whether every counted message shows the known cause, what to print)."""
    counted = re.search(r"(\d+) messages are in the inbox and in Junk", case)
    if not counted:
        return False, ["the case did not fail on a message in both folders"]
    cut = [(float(began), float(ended)) for part, began, ended in (line.split() for line in cuts.splitlines()) if part == "transport"]
    saves, revision = {}, None
    for at, line in lines(store):
        in_force = re.search(r"fp-mail-engine-agent: revision (\d+) [0-9a-f]+ is in force", line)
        if in_force:
            revision = int(in_force[1])
        saved = re.search(r"sieve: msgid=<([^>]+)>: .*stored mail into mailbox '([^']+)'", line)
        if saved and at >= since:
            saves.setdefault(saved[1], []).append((at, saved[2], revision))
    noted = list(lines(transport))
    stops = {part: [at for at, line in entries if at >= since and re.match(r"fp-mail-engine-agent: the lease is over: \w+ was stopped", line)]
             for part, entries in (("transport", noted), ("store", list(lines(store))))}
    both = {message: found for message, found in saves.items() if {"INBOX", "Junk"} <= {folder for _, folder, _ in found}}
    said, known = [], len(both) == int(counted[1])
    if not known:
        said.append(f"the case counted {counted[1]} messages in both folders, the store's log shows {len(both)}")
    for message, found in both.items():
        (first, _, before), (last, _, after) = found[0], found[-1]
        queued = {part[1] for _, line in noted if (part := re.search(r"cleanup\[\d+\]: ([0-9A-Za-z]+): message-id=<" + re.escape(message) + ">", line))}
        answers = [at for at, line in noted if (part := re.search(r"/(?:lmtp|qmgr|error)\[\d+\]: ([0-9A-Za-z]+): .*(?:status=|removed)", line)) and part[1] in queued]
        restarted = [at for at, line in noted if line.startswith("fp-mail-engine-agent: started postfix") and first < at < last]
        near = [(began, ended) for began, ended in cut if began - BEFORE <= first <= ended]
        wrong = []
        if [folder for _, folder, _ in found] != ["INBOX", "Junk"]:
            wrong.append("it was not saved exactly once in the inbox and then once in Junk")
        if before is None or after is None or before >= after:
            wrong.append("the first save was not under an older revision than the second")
        if len(queued) != 1:
            wrong.append(f"the transport's log has {len(queued)} queue entries for it and not one")
        if any(at < last for at in answers):
            wrong.append("the transport had noted a result before the second save")
        if not any(at >= last for at in answers):
            wrong.append("the transport noted no result of the second save either")
        if not restarted:
            wrong.append("the transport was not started again between the two saves")
        if not near:
            wrong.append("no cut of the transport is recorded at the moment of the first save")
        said.append(f"message {message}: saved " + ", ".join(f"{clock(at)} in {folder} under revision {number}" for at, folder, number in found)
                    + "; cuts of the transport: " + (", ".join(f"{clock(began)} to {clock(ended)}" for began, ended in cut) or "none recorded")
                    + "".join(f"; the {part} was stopped at the end of its lease: " + (", ".join(clock(at) for at in found_at) or "not noted") for part, found_at in stops.items())
                    + "; the transport started again: " + (", ".join(clock(at) for at in restarted) or "no")
                    + "; results noted by the transport: " + (", ".join(clock(at) for at in answers) or "none")
                    + ("; NOT the known cause: " + "; ".join(wrong) if wrong else "; no result of the first save reached the transport's queue before the cut and the end of its lease"))
        known = known and not wrong
    return known, said


def main(argv):
    known, said = explain(*(pathlib.Path(name).read_text(errors="replace") for name in argv[1:5]), float(argv[5]))
    print("\n".join(said))
    print("CAUSE a second copy after the transport was cut off inside a delivery: known and open (PRD 0093 E-28, piece 8c-34). The case has failed all the same."
          if known else "CAUSE not the known second copy of piece 8c-34, or not enough to tell: a new finding")
    return 0 if known else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
