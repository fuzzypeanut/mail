# shellcheck shell=bash
# The probes of the Helm leg (helm.sh reads this file; test_harness.py runs it with a stand-in for docker). Each
# answers with its exit code:
#
#   0  open: from inside the pod the connection stood, or the name had an address
#   1  shut: the pod itself reported that it asked, and was refused or had no answer in the time given there
#   2  nothing is known: the command did not start in the pod, was cut off, or said something else
#
# Only 1 shows that a port is closed. A kubectl exec that fails, or that is cut off from outside, is 2.
# The caller sets node, namespace and tests, and has fail.
attempt=20   # seconds for one probe, from outside the pod; inside it the question ends after 5
said_by() { # what the probe in the pod printed, as an exit code
  case $1 in
    *"PROBE OPEN"*) return 0 ;;
    *"PROBE SHUT"*) return 1 ;;
    *) return 2 ;;
  esac
}
in_pod() { timeout "$attempt" docker exec "$node" kubectl "$@" 2>/dev/null || true; } # what the pod printed
# With bash and nothing else: the connection is made by a process of its own, which is ended when it takes too long. Its
# answer comes through a descriptor that stays open when that process has ended (that of a coprocess does not, and an
# answer that came quickly was lost). Only a read that ran out of time, which bash reports as more than 128, is no answer.
# shellcheck disable=SC2016
by_bash='exec 4< <(if : 3<>"/dev/tcp/$1/$2"; then echo OPEN; else echo SHUT refused; fi 2>/dev/null); pid=$!
read -r -t 5 said <&4; ended=$?
if [ "$ended" = 0 ]; then echo "PROBE $said"; elif [ "$ended" -gt 128 ]; then echo "PROBE SHUT no answer"; else echo "PROBE FAILED read $ended"; fi
kill "$pid" 2>/dev/null; exit 0'
# The store's image has a shell without network redirections or a timed read, and nothing else but openssl. Its client
# says CONNECTED once the TCP connection stands, whatever is said on it afterwards, and connect:errno when it was
# refused. The clock is the kernel's. It gets a terminal, so that a line is written at once.
# shellcheck disable=SC2016
by_openssl='openssl s_client -connect "$1:$2" </dev/null 2>&1 &
pid=$!; read -r now _ </proc/uptime; end=$((${now%.*} + 6))
while read -r _ _ state _ </proc/$pid/stat && [ "$state" != Z ]; do
  read -r now _ </proc/uptime
  if [ "${now%.*}" -ge "$end" ]; then echo "PROBE WAITED"; kill $pid; break; fi
done 2>/dev/null
wait $pid; echo "PROBE ENDED"'
# In a test-only pod. A question that could not be asked at all says neither word.
by_python='import socket, sys
try: socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=5).close(); print("PROBE OPEN")
except (ConnectionRefusedError, TimeoutError): print("PROBE SHUT")
except OSError as e: print("PROBE SHUT" if e.errno in (101, 113) else "PROBE FAILED %r" % e)'
connects() { # namespace, pod, host, port: one TCP connection from inside that pod
  local said
  case $1/$2 in
    "$namespace/mail-engine-a-dovecot-0")
      said=$(in_pod -n "$1" exec -t "$2" -- /bin/sh -c "$by_openssl" probe "$3" "$4")
      case $said in
        *CONNECTED*) return 0 ;;
        *connect:errno=*"PROBE ENDED"* | *"PROBE WAITED"*"PROBE ENDED"*) return 1 ;;
        *) return 2 ;;
      esac ;;
    "$tests"/*) said_by "$(in_pod -n "$1" exec "$2" -- python -I -c "$by_python" "$3" "$4")" ;;
    *) said_by "$(in_pod -n "$1" exec "$2" -- bash -c "$by_bash" probe "$3" "$4")" ;;
  esac
}
# The name lookup of a pod. getent says 2 for a name without an address. The store's image has no getent, so there openssl
# is asked for a connection to the name: it reports a lookup that failed as such, and anything else came after one that did not.
looks_up() { # program, name: the pod's own name lookup gives an address
  local said
  if [ "$1" = dovecot ]; then
    # shellcheck disable=SC2016
    said=$(attempt=60 in_pod -n "$namespace" exec -t mail-engine-a-dovecot-0 -- /bin/sh -c 'openssl s_client -connect "$1:25" </dev/null 2>&1; echo "PROBE ENDED"' probe "$2")
    case $said in
      *:BIO_lookup_ex:*connect:errno=*"PROBE ENDED"*) return 1 ;;
      *CONNECTED* | *connect:errno=*"PROBE ENDED"*) return 0 ;;
      *) return 2 ;;
    esac
  fi
  # shellcheck disable=SC2016
  said_by "$(attempt=60 in_pod -n "$namespace" exec "mail-engine-a-$1-0" -- bash -c 'getent hosts "$1" >/dev/null 2>&1; case $? in 0) echo PROBE OPEN ;; 2) echo PROBE SHUT ;; esac' probe "$2")"
}
within() { connects "$namespace" "mail-engine-a-$1-0" "$2" "$3"; }
beside() { connects "$tests" "$1" "$2" "$3"; }   # from a test-only pod: peer or client
open_to() { # what is said on failure, then a probe that must come to succeed
  local what=$1; shift
  for _ in $(seq 60); do "$@" && return 0; sleep 1; done
  fail "$what"
}
closed_to() { # what is said on failure, then a probe that must come to be refused, as the pod itself reports it
  local what=$1 answer; shift
  for _ in $(seq 30); do
    answer=0; "$@" || answer=$?
    [ "$answer" != 1 ] || return 0
    sleep 1
  done
  [ "$answer" = 0 ] || fail "not shown, the probe gave no answer from inside the pod: $what"
  fail "$what"
}
