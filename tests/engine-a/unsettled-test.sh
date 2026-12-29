#!/usr/bin/env bash
# Tests unsettled.awk on lines as the pinned programs write them. Run by tests/engine-a.sh; needs nothing but awk.
set -euo pipefail
cd "$(dirname "$0")"
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
message() { # ID TOKEN STATUS: the lines of one message; without a status it never leaves the queue
  echo "Dec 29 15:38:54 mail postfix/smtpd[1]: $1: client=unknown[192.0.2.7]"
  echo "Dec 29 15:38:54 mail postfix/cleanup[2]: $1: message-id=<$2@live.test>"
  [ -z "${3:-}" ] || echo "Dec 29 15:38:54 mail postfix/lmtp[3]: $1: to=<a@mailbox.invalid>, relay=dovecot[192.0.2.5]:2424, dsn=2.0.0, status=$3"
  [ "${3:-}" != "sent (250 2.0.0 Saved)" ] || echo "Dec 29 15:38:55 mail postfix/qmgr[4]: $1: removed"
}
{ message AAA1 one "sent (250 2.0.0 Saved)"; message AAA2 two "sent (250 2.0.0 Saved)"; message AAA3 three "deferred (lost connection)"; message AAA4 four
  echo "Dec 29 15:38:55 mail postfix/smtpd[1]: NOQUEUE: lost connection after CONNECT from localhost[127.0.0.1]"; } >"$work/transport"
echo "Dec 29 15:38:54 lmtp(olivia@e8.test)<5><x>: Info: sieve: msgid=<two@live.test>: stored mail into mailbox 'INBOX'" >"$work/store"
printf 'one\nnever\n' >"$work/missing"
expect() { # what it is about, the expected lines, then the arguments of awk
  local what=$1 wanted=$2; shift 2
  [ "$(awk "$@")" = "$wanted" ] || { echo "FAIL unsettled.awk: $what" >&2; diff <(awk "$@") - <<<"$wanted" >&2 || true; exit 1; }
}
put_off=$(grep -E ' AAA[34]: ' "$work/transport")
expect "without missing messages it prints what was not delivered" "$put_off" -f unsettled.awk "$work/transport"
expect "a list that does not exist is an empty one" "$put_off" -v missing="$work/none" -f unsettled.awk "$work/transport"
# The worst case: the transport calls it sent and removed, and it is in no folder.
expect "a missing message is printed although the log calls it sent" "$(grep ' AAA1: ' "$work/transport"; echo "$put_off"; echo "the missing message never: no line in this log")" \
  -v missing="$work/missing" -f unsettled.awk "$work/transport"
[ "$(awk -v missing="$work/missing" -f unsettled.awk "$work/store" | sort)" = "$(printf 'the missing message %s: no line in this log\n' never one)" ] \
  || { echo "FAIL unsettled.awk: the store never saved the missing messages, and that is not said" >&2; exit 1; }
printf 'two\n' >"$work/missing"
expect "the store's lines about a missing message are printed" "$(cat "$work/store")" -v missing="$work/missing" -f unsettled.awk "$work/store"
echo "PASS after a failed run every line of a message that was put off, or that a case misses, is printed from the transport's and the store's whole logs, also when the transport calls it sent"
