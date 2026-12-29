# shellcheck shell=bash
# Read by tests/engine-a.sh (Compose) and tests/engine-a/helm-mail.sh (K3s); not run by itself. Test code only.

# put_off COMMAND: waits until the transport has tried everything it holds, so that all of it waits for its next turn,
# minutes later. COMMAND prints the queue ("postqueue -j"). A message that was only just taken can still be delivered at any
# moment, also when whatever kept it from its receiver is over.
put_off() {
  local listed=
  for _ in $(seq 300); do
    if listed=$("$@") && ! grep -qE '"queue_name": "(incoming|active)"' <<<"$listed"; then return; fi
    sleep 0.2
  done
  echo "the transport was still delivering, or did not say, for a minute: $listed" >&2
  return 1
}
