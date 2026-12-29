# shellcheck shell=bash
# Mail's own code against the engine on K3s (PRD 0093: E-7, E-8 and E-22 on Helm). Read by helm.sh at its end, with
# its functions and variables; not run by itself. Test code only.
#
# The same live cases as on Compose (src/engine/a/live.rs, unchanged, the same test binary) run in a pod of the
# test-only namespace, with a PostgreSQL of the run and Mail's test certificate for the control link. The chart opens no route
# from Mail to the engine; k3s-test-mail.yaml opens it for this one pod and says what it opens. What a live case can
# not do itself it asks for by leaving a file, as on Compose; "answer" below does it with the means of a cluster:
#   kill-PART            SIGKILL from the node to the first process of the pod's container, the agent, which ends every
#                        process of it. Then the pod is deleted and the StatefulSet makes another, with the same
#                        claims. (The container started again in the same pod is shown by the cases of revise.py; after
#                        a few kills the kubelet would wait minutes before it starts one again.)
#   kill-staging-PART    the same, at a moment in which the agent holds a revision that it has not staged yet
#   partition-, heal-PART  the node's end of the pod's one network link is taken down, and up again. The node answers
#                        for the pod's address meanwhile that it can not be reached: on Compose the name of a workload
#                        off the network is gone and a delivery is put off at once, and a connection that only waits
#                        here would be made after all when the link is back
#   hang-, unhang-PART   SIGSTOP and SIGCONT to the agent alone
#   backup-all           the three StatefulSets have no pod while the volumes of their claims are read, and Mail's database
#   put-off, show-queue, flush-transport, peer-accepts-later  as on Compose
#   command-restored, command-release    the Mail binary itself, `fp-mail engine-restored` and `fp-mail engine-release`,
#                        in Mail's pod beside the running case, with a configuration as a deployment gives it

. "$here/put-off.sh"
live_out=$state/k3s-run/live mail_requests=
# The kill itself is made by a loop on the node, which sees the request in the same directory. It writes down what it
# did, once for each request; "answer" waits for that and does the rest. For kill-staging-PART it looks into the
# volume of the pod's claim and kills when the agent's directory for a revision that is not yet staged is there, which is
# the time in which the agent writes the files and has them checked (a tenth of a second for the store).
strikes='cd /engine-test/run/tasks || exit 1
strike() { # part, program, and what is said beside the kill
  read -r pid _ <"$2"
  if [ "$(cat "/proc/$pid/comm")" != fp-mail-engine- ]; then echo "process $pid is no agent"; return; fi
  if [ "$3" = staging ]; then
    : >"../live/armed-$1"
    end=$(($(date +%s) + 30)) turns=0
    while :; do
      for incoming in "/engine/$2-revision/revisions"/.incoming-*; do [ -e "$incoming" ] && break 2; done
      turns=$((turns + 1)); if [ "$((turns % 2000))" = 0 ] && [ "$(date +%s)" -gt "$end" ]; then echo "nothing was staged"; return; fi
    done
  fi
  kill -KILL "$pid" && echo killed && if [ "$3" = staging ]; then echo "while ${incoming##*/} was written or checked"; fi
}
while :; do
  for pair in transport:postfix store:dovecot filter:rspamd; do
    part=${pair%%:*} program=${pair#*:} how=
    [ -e "struck-$part" ] && continue
    if [ -e "../live/kill-staging-$part" ]; then how=staging; elif [ ! -e "../live/kill-$part" ]; then continue; fi
    strike "$part" "$program" "$how" >"struck-$part.new" 2>&1
    mv "struck-$part.new" "struck-$part"
  done
  usleep 10000
done'
part() { case $1 in transport) echo postfix ;; store) echo dovecot ;; filter) echo rspamd ;; *) fail "no part named $1" ;; esac; }
remembered() { # each pod's identifier and the node's number of its agent, so that a kill needs no question first
  local program uid pid
  for program in postfix dovecot rspamd; do
    uid=$(kube -n "$namespace" get pod "mail-engine-a-$program-0" -o jsonpath='{.metadata.uid}') && pid=$(task "$program") || return 1
    echo "$pid $uid" >"$state/k3s-run/tasks/$program"
  done
}
agents_answer() { # the three agents take connections from Mail's pod, by the names of the binding
  timeout 120 docker exec "$node" kubectl -n "$tests" exec mail -- python -I -c '
import socket, sys, time
end, waiting = time.time() + 90, {"postfix", "dovecot", "rspamd"}
while waiting and time.time() < end:
    for name in list(waiting):
        try: socket.create_connection((name, 2610), timeout=3).close(); waiting.discard(name)
        except OSError: pass
    if waiting: time.sleep(0.2)
if waiting: sys.exit("no agent answers at: " + ", ".join(sorted(waiting)))'
}
returned() { located && remembered && agents_answer; }
checked_again() { # before pods start: the same admission and hardening check on what Helm renders
  tool images.py admit /mail --image-record /work/record.json --manifests /work/manifests.yaml >/dev/null \
    && tool definitions.py hardening /mail --manifests /work/manifests.yaml >/dev/null
}
emptied() { # no pod of the engine is left; the transport ends first, as the operator's guide says ("Taking a backup")
  kube -n "$namespace" scale statefulset mail-engine-a-postfix --replicas=0 >/dev/null \
    && kube -n "$namespace" wait --for=delete pod/mail-engine-a-postfix-0 --timeout=120s >/dev/null \
    && kube -n "$namespace" scale statefulset mail-engine-a-dovecot mail-engine-a-rspamd --replicas=0 >/dev/null \
    && kube -n "$namespace" wait --for=delete pod/mail-engine-a-dovecot-0 pod/mail-engine-a-rspamd-0 --timeout=120s >/dev/null
}
filled() { # a new pod of each, which runs
  local program
  checked_again && kube -n "$namespace" scale statefulset mail-engine-a-postfix mail-engine-a-dovecot mail-engine-a-rspamd --replicas=1 >/dev/null || return 1
  for program in postfix dovecot rspamd; do replaced "$program" none || return 1; done
  returned
}
link() { # program, up or down: the node's end of the link of that pod, and what the node says of its address
  local address
  address=$(kube -n "$namespace" get pod "mail-engine-a-$1-0" -o jsonpath='{.status.podIP}') && [[ $address =~ ^[0-9.]+$ ]] || return 1
  docker exec "$node" sh -c '
case $1 in down) ip route add unreachable "$2/32" ;; up) ip route del unreachable "$2/32" ;; esac || exit 1
[ "$(cat "/proc/$0/comm")" = fp-mail-engine- ] || { echo "process $0 is no agent"; exit 1; }
index=$(cat "/proc/$0/root/sys/class/net/eth0/iflink") || exit 1
for found in /sys/class/net/*; do
  if [ "$(cat "$found/ifindex")" = "$index" ]; then ip link set "${found##*/}" "$1" && echo "the link ${found##*/} of process $0 is $1"; exit; fi
done
echo "the node has no link with the index $index"; exit 1' "$(cut -d' ' -f1 "$state/k3s-run/tasks/$1")" "$2" "$address"
}
agent_signal() { # program, signal: to its agent, and to nothing else that may have the number by now
  docker exec "$node" sh -c '[ "$(cat "/proc/$0/comm")" = fp-mail-engine- ] && kill "-$1" "$0"' "$(cut -d' ' -f1 "$state/k3s-run/tasks/$1")" "$2"
}
struck() { # part: until the node's loop has killed its agent
  local i
  for i in $(seq 800); do
    if [ -e "$state/k3s-run/tasks/struck-$1" ]; then cat "$state/k3s-run/tasks/struck-$1"; grep -qx killed "$state/k3s-run/tasks/struck-$1"; return; fi
    sleep 0.05
  done
  echo "the node did not kill the agent of $1"; return 1
}
command_of_mail() { # restored or release: the binary's own output, kept for the case to compare
  # A release is of the list that engine-restored printed, by the name it printed for it.
  local review=
  [ "$1" != release ] || { review=$(sed -n 's/^  "review": "\([0-9a-f]\{64\}\)",\{0,1\}$/\1/p' "$live_out/command-restored.json") && [ -n "$review" ] || { echo "engine-restored printed no review"; return 1; }; }
  kube -n "$tests" exec mail -- /mail-bin/fp-mail "engine-$1" ${review:+"$review"} >"$state/out/command-$1.json" && mv "$state/out/command-$1.json" "$live_out/command-$1.json"
}
answer() { # one request, in a subshell: every step must succeed ("set -e" does not hold here)
  local program was part
  case $1 in
    kill-*)
      part=${1#kill-}; part=${part#staging-}
      program=$(part "$part") && was=$(cut -d' ' -f2 "$state/k3s-run/tasks/$program") && struck "$part" \
        && kube -n "$namespace" delete pod "mail-engine-a-$program-0" --grace-period=1 --wait=false >/dev/null && replaced "$program" "$was" && returned ;;
    partition-*) program=$(part "${1#partition-}") && link "$program" down ;;
    heal-*) program=$(part "${1#heal-}") && link "$program" up ;;
    hang-*) program=$(part "${1#hang-}") && agent_signal "$program" STOP ;;
    unhang-*) program=$(part "${1#unhang-}") && agent_signal "$program" CONT ;;
    backup-all) emptied && h backup-files "${id}_k3s-" && filled ;;
    put-off) put_off kube -n "$namespace" exec mail-engine-a-postfix-0 -- postqueue -c /revision/current/postfix -j ;;
    flush-transport) kicked kube -n "$namespace" exec mail-engine-a-postfix-0 -- postkick -c /revision/current/postfix public qmgr DFA ;;
    show-queue) kube -n "$namespace" exec mail-engine-a-postfix-0 -- postqueue -c /revision/current/postfix -j >"$live_out/queue.jsonl" || { rm -f "$live_out/queue.jsonl"; return 1; } ;;
    peer-accepts-later) touch "$state/k3s-run/peer/accepts-later" ;;
    command-*) command_of_mail "${1#command-}" ;;
    *) echo "unknown request"; return 1 ;;
  esac
}
mail_case() { # one live case of src/engine/a/live.rs, then NAME=value settings for it
  local name=$1 code=0 began; shift
  local file=$state/out/live-k3s-$name.txt
  began=$(now)
  keeper_stop   # Mail renews the leases itself
  kube -n "$tests" exec mail -- env FP_ENGINE_A_BINDING=/run/fp/application/engine/engine-a FP_ENGINE_A_PEER=/peer FP_ENGINE_A_OUT=/out \
    FP_ENGINE_A_DATABASE_URL=postgres://postgres:synthetic-live-database@db/fp_mail "$@" \
    /mail-bin/fp-mail-tests --ignored --exact --test-threads 1 --nocapture "engine::a::live::$name" >"$file" 2>&1 || code=$?
  if [ "$code" != 0 ] || ! grep -q '^test result: ok\. 1 passed; 0 failed; 0 ignored' "$file"; then
    { tail -60 "$file"; echo "--- what the case asked for"; tail -40 "$state/out/live-k3s-requests.txt"; } >&2
    fail "the live case $name failed on K3s"
  fi
  # A case that passed although a change was first answered "pending": which program it was, for whoever reads the run.
  if grep -q 'the change after the restore was answered' "$file"; then grep -E 'engine a: |the change after the restore was answered' "$file" >&2; fi
  if grep -q '^FAIL' "$state/out/live-k3s-requests.txt"; then cat "$state/out/live-k3s-requests.txt" >&2; fail "the harness could not do on K3s what the live case $name asked of it"; fi
  keeper_start
  located       # the pods that were replaced meanwhile, for this shell
  open_to "the engine on K3s does not greet the client after the live case $name" greets
  took=$(since "$began")
}
found() { # the result a live case left, on one line, without the credentials and mailboxes of a rehearsal
  docker run --rm --network none --user "$user" -v "$live_out:/live:ro" "$python" python -I -c 'import json, sys; print(json.dumps(json.load(open("/live/%s.json" % sys.argv[1]))))' "$1"
}

# ---- Mail's pod: the test binary and the Mail binary, the binding with Mail's certificate, the selection of Engine A, and
# the configuration a deployment gives the service, of which the two commands use the database alone.
mkdir -p "$live_out" "$state/k3s-run/tasks" "$state/k3s-run/mail/bin" "$state/k3s-run/mail/engine" "$state/k3s-run/mail/workload"
: >"$state/out/live-k3s-requests.txt"
for stage in engine-a-live:/fp-mail-tests runtime:/usr/local/bin/fp-mail; do
  docker build -q --target "${stage%%:*}" -t "$id-k3s-${stage%%:*}:test" "$root" >"$state/out/live-k3s-build.txt" 2>&1 || { tail -40 "$state/out/live-k3s-build.txt" >&2; fail "the stage ${stage%%:*} could not be built"; }
  docker create --name "$id-k3s-binary" --network none "$id-k3s-${stage%%:*}:test" none >/dev/null
  docker cp -q "$id-k3s-binary:${stage#*:}" "$state/k3s-run/mail/bin/"
  docker rm -f "$id-k3s-binary" >/dev/null
  docker image rm --no-prune "$id-k3s-${stage%%:*}:test" >/dev/null 2>&1 || true
done
cp -r "$state/secrets/binding" "$state/k3s-run/mail/engine/engine-a"
echo '{"version": 1, "engine": "engine-a"}' >"$state/k3s-run/mail/engine/mail-engine.json"
cp "$state/secrets/engine-ca/ca.pem" "$state/k3s-run/mail/workload/gateway-ca.crt"
echo '{"databaseUrl": "postgres://postgres:synthetic-live-database@db/fp_mail", "authorizationOrigin": "https://authorization.test", "workloadIdentity": "fp.workload.mail-test"}' >"$state/k3s-run/mail/workload/application.json"
h database tls
database_address=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$net\").IPAddress}}" "$id-db")
sed -e "s|@IMAGE@|$tool_image|g" -e "s/@UID@/$(id -u)/g" -e "s/@GID@/$(id -g)/g" -e "s/@RESOLVER@/$PLAN_RESOLVER/g" -e "s/@SMTP@/$PLAN_SMTP_PORT/g" \
  -e "s/@SUBMISSION@/$PLAN_SUBMISSION_PORT/g" -e "s/@IMAPS@/$PLAN_IMAPS_PORT/g" -e "s/@DATABASE@/$database_address/g" \
  -e "s/@TRANSPORT@/10.43.25.10/g" -e "s/@STORE@/10.43.25.11/g" -e "s/@FILTER@/10.43.25.12/g" "$here/k3s-test-mail.yaml" | grep -v '^#' >"$state/k3s/test-mail.yaml"
! grep -q '@[A-Z]*@' "$state/k3s/test-mail.yaml" || fail "the manifest of Mail's test pod holds a placeholder this leg does not fill"
kube apply -f - <"$state/k3s/test-mail.yaml" >/dev/null
kube -n "$tests" wait --for=condition=Ready pod/mail --timeout=120s >/dev/null || fail "Mail's test pod did not start"
mail_pod=$(kube -n "$tests" get pod mail -o jsonpath='{.status.podIP}')
[[ $mail_pod =~ ^[0-9.]+$ ]] || fail "the cluster did not report the address of Mail's test pod"
returned || fail "Mail's test pod does not reach the three agents through the test-only opening"
# The opening is for that one pod: the transport's delivery port to the store and the filter's port stay shut for it.
closed_to "Mail's test pod reached the store's delivery port" beside mail "$store" 2424
closed_to "Mail's test pod reached the filter" beside mail "$filter" 11332
docker exec -d "$node" sh -c "$strikes"
(
  while :; do
    for request in "$live_out"/kill-* "$live_out"/partition-* "$live_out"/heal-* "$live_out"/hang-* "$live_out"/unhang-* "$live_out"/backup-all "$live_out"/flush-transport "$live_out"/put-off "$live_out"/show-queue "$live_out"/peer-* "$live_out"/command-restored "$live_out"/command-release; do
      [ -e "$request" ] || continue
      name=$(basename "$request")
      echo "$(now) $name" >>"$state/out/live-k3s-requests.txt"
      ( answer "$name" ) >>"$state/out/live-k3s-requests.txt" 2>&1 || echo "FAIL $name" >>"$state/out/live-k3s-requests.txt"
      now >"$live_out/done-$name"
      rm -f "$request"
      name=${name#kill-}; rm -f "$state/k3s-run/tasks/struck-${name#staging-}"   # after the request, so that it is answered once
    done
    sleep 0.05
  done
) &
mail_requests=$!

mail_case a_revision_the_checker_refuses_is_not_switched
note "PASS on K3s Mail's own adapter is refused a revision by each program's checker in turn, and it is staged and switched nowhere: all three agents report what they reported before (E-7; $took s): $(found refused-revision)"
mail_case an_agent_killed_between_the_steps_of_a_switch_leaves_whole_revisions_and_mail_converges
note "PASS on K3s, with Mail's own adapter, each agent was killed with SIGKILL after a stage, after the first program switched and after all switched (9 kills, each with a new pod): every workload came back holding one whole revision, the one before or the new one, and Mail put the new one in force everywhere (E-7; $took s): $(found killed)"
mail_case an_agent_killed_while_it_stages_a_revision_leaves_the_one_before_in_force_and_mail_converges
note "PASS on K3s each agent was killed with SIGKILL while its volume held the unfinished directory of a revision that Mail's own adapter sent it, with the three lists of blocked senders full: the staging was never answered, every program held the revision before, whole, none held the one that was cut off, and Mail staged it again and had it in force everywhere (E-7; $took s): $(found killed-staging)"
mail_case a_switch_in_which_an_agent_is_held_up_for_longer_than_a_lease_ends_in_force
note "PASS on K3s the filter's agent stood still (SIGSTOP) in the middle of a switch until the lease of the store was over, and the change was in force when it went on (E-7, E-29; $took s): $(found held-up)"
mail_case a_newly_blocked_sender_is_not_let_through_later_than_the_bound_after_an_undisturbed_change
note "PASS on K3s a sender newly blocked at the server's, an organization's and a member's level, and a sender whose mail became spam when the sensitivity went from low to medium, with mail of that sender handed to the transport every 200 ms from before the change until 10 seconds after it: no message taken later than 5 seconds after the request is in the inbox, none is in both folders or in none, and between 5 and 10 seconds the sender's mail was filed in Junk by a store that ran (E-8, Helm, an undisturbed rollout; $took s): $(found e8-undisturbed)"
# E-22, last: the installation of the run goes back to its backup.
mail_case an_installation_is_backed_up_with_mail_waiting_and_goes_on
keeper_stop
emptied || fail "the pods of the engine did not end before the restore"
h restore-files "${id}_k3s-"
filled || fail "the pods of the engine did not start after the restore"
backed=$took
mail_case a_restored_installation_holds_every_mailbox_as_it_was_at_the_backup FP_ENGINE_A_COMMANDS=1
kill "$mail_requests" 2>/dev/null || true
wait "$mail_requests" 2>/dev/null || true
mail_requests=
note "PASS on K3s a backup of the queue's and the mailboxes' volumes and of Mail's database, taken with no pod of the engine running while a message to two members waited and another had reached one of its three recipients, was restored into empty volumes and an empty database, and new pods started: Mail put a revision made from its tables in force and each mailbox agreed with the backup on its folders, subscriptions, UID validity, next UID and each message's UID, flags, keywords, date, size and hash. The queue started on hold and stayed so when the transport was asked to try again and when it was killed; the Mail binary itself (fp-mail engine-restored, then engine-release) listed what Mail's code lists and released it, and each outstanding recipient had the message once and the one that had it before the backup got nothing (E-22, on Helm; $backed s and $took s): $(found restore)"
settle
digests >/dev/null
profile | tee -a "$log"
[ -z "$(kube get services -A -o jsonpath='{range .items[?(@.spec.type!="ClusterIP")]}{.metadata.name}{"\n"}{end}')" ] || fail "a Service is not cluster-internal"
[ -z "$(docker port "$node")" ] || fail "the K3s node publishes a port"
note "PASS after Mail's cases on K3s nothing is queued, the pods run the images of the lock and the run's record under the recorded hardening profile, and nothing is published"
