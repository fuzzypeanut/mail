#!/usr/bin/env bash
# What became of mail for the postmaster of the server after the open-relay transcript (relay.py; PRD 0093 E-18,
# piece 8c-12), asked of the transport's own log. Used by harness.sh (Compose) and helm.sh (K3s). Test code only.
#
#   bash postmaster.sh LOG TRANSCRIPT REVISION
#     LOG         the transport's log after the transcript
#     TRANSCRIPT  what relay.py printed (its POSTMASTER lines name the message it sent)
#     REVISION    the revision directory the transport runs
#
# "postmaster" without a domain can not be refused (RFC 5321, 4.5.1): the transport takes it and rewrites it to the
# postmaster of its own name. That the message was taken says nothing about where it went, so this is judged apart
# from the SMTP reply, and by what the revision says the postmaster is:
#   - no mailbox (the provisional answer; the owner decides before production): the transport discards the message
#     with a line the operator can read. Every line of a delivery agent for the postmaster must be that line.
#     Where the server's name is a hosted domain without that mailbox, it is discarded under the one fixed address the
#     revision renames it to (`discarded@mailbox.invalid`).
#   - a mailbox (the server's name is a hosted domain and "postmaster" is a mailbox of it): the message is handed to
#     the store under that mailbox's internal address (piece 8c-21), once, and the transcript itself found it there, once. Nothing is discarded.
# Either way the transcript's own message is followed by the name the transport gave it: one such line, out of the
# queue, never handed to a program that sends, and no notice written for it. Prints "discarded" or "delivered".
set -euo pipefail
log=${1:?the log of the transport} transcript=${2:?what relay.py printed} revision=${3:?the revision directory}
fail() { echo "FAIL $*" >&2; exit 1; }
host=$(sed -n 's/^myhostname = //p' "$revision/postfix/main.cf")
[ -n "$host" ] || fail "the revision names no myhostname"
pattern=$(sed 's/[.[\*^$]/\\&/g' <<<"$host")
renamed=$(sed -n "s/^postmaster@$pattern //p" "$revision/postfix/virtual_aliases")
if [ -n "$renamed" ] && grep -q -x -F "$renamed hosted" "$revision/postfix/virtual_mailboxes"; then
  ! grep -q -E "^(postmaster|discarded)@" "$revision/postfix/own_addresses" || fail "the revision has a mailbox for postmaster@$host and a line of own_addresses for it"
  became=delivered
  line="postfix/lmtp\\[[0-9]+\\]: [0-9A-Za-z]+: to=<$renamed>, orig_to=<postmaster(@$pattern)?>, relay=[^ ]+, .* status=sent "
  others='postfix/(smtp|bounce|error|local|virtual|pipe|discard)\['
else
  to=${renamed:-postmaster@$pattern}
  [ "$to" = "postmaster@$pattern" ] || [ "$to" = discarded@mailbox.invalid ] || fail "the revision renames postmaster@$host to $to, which is no mailbox it delivers"
  grep -q "^$to discard:" "$revision/postfix/own_addresses" || fail "the revision has neither a mailbox for postmaster@$host nor a line that discards its mail"
  became=discarded
  line="postfix/discard\\[[0-9]+\\]: [0-9A-Za-z]+: to=<$to>,( orig_to=<postmaster>,)? relay=none, .* status=sent \\(mail for the postmaster of this server has no mailbox yet and is discarded\\)\$"
  others='postfix/(smtp|lmtp|bounce|error|local|virtual|pipe)\['
fi
postmaster=$(grep -E "orig_to=<postmaster>|to=<postmaster[@>]" "$log" | grep " status=" || true)
if [ -n "$postmaster" ] && grep -v -E "$line" <<<"$postmaster" >&2; then
  fail "mail for the postmaster of the server was not $became as the revision says (the lines above): it is queued, sent elsewhere, handed to another program or returned to a sender anyone can claim"
fi
taken=$(sed -n 's/^POSTMASTER \([0-9A-Za-z][0-9A-Za-z]*\) .*/\1/p' "$transcript" | head -1)
if [ -n "$taken" ]; then
  [ "$(grep -F " $taken: " "$log" | grep -c -E "$line")" = 1 ] || fail "the transport's log does not hold the one line that says the transcript's message for postmaster ($taken) was $became"
  if grep -F "$taken" "$log" | grep -E "$others" >&2; then fail "the transcript's message for postmaster ($taken) was handed to a program other than the one the revision names (the lines above)"; fi
  grep -q -E "postfix/qmgr\[[0-9]+\]: $taken: removed" "$log" || fail "the transport's log does not say that the transcript's message for postmaster ($taken) left the queue"
  if [ "$became" = delivered ]; then
    grep -q -x "POSTMASTER-MAILBOX postmaster@$pattern 1" "$transcript" || fail "the transcript did not find its message for postmaster exactly once in the mailbox postmaster@$host"
  else
    ! grep -q '^POSTMASTER-MAILBOX ' "$transcript" || fail "the transcript looked into a mailbox of the postmaster that the revision does not have"
  fi
elif grep -q '^POSTMASTER ' "$transcript"; then
  fail "the transcript's message for postmaster was taken and the transcript does not name it, so the log can not be asked what became of it"
elif [ "$became" = delivered ]; then
  fail "the revision has a mailbox for postmaster@$host and the transcript's message for postmaster was not taken"
else
  became="not taken"   # refused for good at RCPT, which the transcript judges like every other attempt
fi
echo "$became"
