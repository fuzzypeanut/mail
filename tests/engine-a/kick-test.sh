#!/usr/bin/env bash
# The cases of kick.sh with a command in postkick's place, which ends as the case says. Test code only.
set -euo pipefail
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/kick.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export KICK_PAUSE=0
absent='postkick: warning: Cannot contact class public service qmgr - perhaps the mail system is down'
ends() { # the exit codes, one for each call (the last one also for every later call); what it says goes to stderr
  local n
  n=$(($(cat "$work/calls") + 1)); echo "$n" >"$work/calls"
  [ -z "$1" ] || echo "$1" >&2
  shift; [ "$n" -le $# ] || n=$#
  return "${!n}"
}
expect() { # name, exit code, calls, then the arguments of ends
  local name=$1 code=$2 calls=$3 got=0; shift 3
  echo 0 >"$work/calls"
  kicked ends "$@" >"$work/said" 2>&1 9>"$work/printed" || got=$?
  [ "$got" = "$code" ] && [ "$(cat "$work/calls")" = "$calls" ] && [ "$(grep -c '^KICKED AGAIN' "$work/said")" = "$((calls - 1))" ] \
    && [ "$(cat "$work/printed")" = "$(grep '^KICKED AGAIN' "$work/said")" ] \
    || { cat "$work/said" >&2; echo "FAIL $name: exit code $got after $(cat "$work/calls") requests" >&2; exit 1; }
}
expect "taken at once" 0 1 '' 0
expect "closed twice, then taken" 0 3 '' 141 141 0
expect "no socket twice, then taken" 0 3 "$absent" 1 1 0
expect "always closed" 141 20 '' 141
expect "never a socket" 1 20 "$absent" 1
expect "exit code 1 for another reason" 1 1 'postkick: fatal: open /etc/postfix/main.cf: No such file or directory' 1
expect "exit code 1 without a word" 1 1 '' 1
expect "no such container" 125 1 'Error response from daemon: No such container' 125
expect "killed" 137 1 '' 137
expect "closed, then another failure" 126 2 '' 141 126
