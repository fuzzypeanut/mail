# shellcheck shell=bash
# Read by engine-a.sh, helm-mail.sh and moves.sh; not run by itself. Test code only.
#
# kicked COMMAND...: runs a command that ends in "postkick ... public qmgr DFA", which wakes the queue manager. Postfix's
# postkick writes the request and its closing zero byte one after the other, and the queue manager closes the connection
# as soon as it has read. If it does so between the two, postkick ends with SIGPIPE, exit code 141, at a transport that
# runs and has the request. A transport that is just starting has no socket yet: exit code 1 and the warning below.
# After exactly these two the request is made again, at most 20 times and half a second apart. To ask twice does no harm.
# Every other failure is a failure at once. Each repetition is written to the command's output and, as the callers send
# that to a file, to the output of the run (file descriptor 9).
exec 9>&1
kicked() {
  local try code said
  for try in $(seq 20); do
    code=0
    said=$("$@" 2>&1) || code=$?
    [ -z "$said" ] || printf '%s\n' "$said"
    case $code in
      0) return 0 ;;
      141) ;;
      1) grep -qF 'warning: Cannot contact class public service qmgr - perhaps the mail system is down' <<<"$said" || return 1 ;;
      *) return "$code" ;;
    esac
    [ "$try" != 20 ] || break
    echo "KICKED AGAIN after exit code $code (request $try of at most 20)"
    echo "KICKED AGAIN after exit code $code (request $try of at most 20)" >&9
    sleep "${KICK_PAUSE:-0.5}"
  done
  return "$code"
}
