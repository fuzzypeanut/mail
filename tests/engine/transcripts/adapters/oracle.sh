#!/usr/bin/env bash
# Adapter for the oracle target: the pinned Postfix (transport) and Dovecot CE with Pigeonhole (store) of
# parity/baseline.json, each in its own container on an isolated Docker network with no published port. The interface
# is in ../README.md. Every container and the network are named $TRANSCRIPTS_ID-*; nothing else is touched.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$here/../../../.." && pwd)
id=${TRANSCRIPTS_ID:?the runner sets TRANSCRIPTS_ID}
state=${TRANSCRIPTS_STATE:?the runner sets TRANSCRIPTS_STATE}
[[ $id == mail-transcripts-* ]] || { echo "FAIL the adapter only manages names that begin with mail-transcripts-" >&2; exit 2; }
platform=linux/amd64
dovecot_image=dovecot/dovecot:2.4.5@sha256:9d18926dae1304cc7daff288c62bb85dbb438375bfa52ee025c47d6eed1863bd
postfix_image=fp-parity-postfix:3.11.8-2
net=$id-net transport=$id-postfix store=$id-dovecot
admin() { docker exec "$store" doveadm -c /fixture/dovecot.conf "$@"; }

ready() { # ready transport|store: the part answers on its listeners
  local i
  for i in $(seq 150); do
    case $1 in
      transport) docker exec "$transport" bash -c 'for p in 25 587; do read -r -t 2 line <"/dev/tcp/127.0.0.1/$p" && [[ $line == 220* ]] || exit 1; done' 2>/dev/null && return 0 ;;
      store) docker exec "$store" sh -c 'nc -z 127.0.0.1 993 && nc -z 127.0.0.1 24 && nc -z 127.0.0.1 12345' 2>/dev/null && return 0 ;;
    esac
    sleep 0.2
  done
  echo "FAIL the $1 of the oracle did not become ready" >&2
  docker logs --tail 40 "$([ "$1" = transport ] && echo "$transport" || echo "$store")" >&2 || true
  return 1
}
containers() { # containers transport|store|all
  case $1 in
    transport) echo "$transport" ;;
    store) echo "$store" ;;
    all) echo "$transport $store" ;;
    *) echo "FAIL unknown part: $1" >&2; return 2 ;;
  esac
}
parts() { if [ "$1" = all ]; then echo store transport; else echo "$1"; fi; }
queue() { docker exec "$transport" postqueue -j; }

case ${1:-} in
  up)
    grep -qF "\"image\": \"$dovecot_image\"" "$root/parity/baseline.json" && grep -qF '"postfix": "3.11.8-2"' "$root/parity/baseline.json" \
      || { echo "FAIL the oracle images differ from the pins in parity/baseline.json" >&2; exit 1; }
    # The Postfix oracle is the hash-checked build that the PRD 0072 inventory uses (same tag, so it is built once).
    docker build -q --platform "$platform" -t "$postfix_image" -f "$root/tools/parity/postfix.Dockerfile" "$root/tools/parity" >/dev/null
    docker network create --internal "$net" >/dev/null
    # Dovecot's run-time directory is a tmpfs owned by the image's vmail user (1000), as /run is on a real host: a
    # start after a kill then finds no pid file of the previous run. The mail itself stays in the container.
    docker run -d --name "$store" --platform "$platform" --network "$net" --network-alias imap.example.test --hostname imap.example.test \
      --memory 1g --cpus 2 -v "$here/oracle:/fixture:ro" -v "$here/../accounts.txt:/accounts.txt:ro" \
      --tmpfs /run/dovecot:uid=1000,gid=1000,mode=0755 \
      "$dovecot_image" /bin/sh /fixture/dovecot-start.sh >/dev/null
    ready store
    docker run -d --name "$transport" --platform "$platform" --network "$net" --network-alias mx.example.test --hostname mx.example.test \
      --memory 1g --cpus 2 -v "$here/oracle:/fixture:ro" -v "$here/../accounts.txt:/accounts.txt:ro" \
      "$postfix_image" /bin/sh /fixture/postfix-start.sh >/dev/null
    # A run-time key and certificate for the transport, made with the store image's openssl (the Postfix image has none).
    docker exec "$store" openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=mx.example.test -keyout /dev/stdout -out /dev/stdout 2>/dev/null \
      | docker exec -i "$transport" sh -c 'umask 077; cat >/etc/postfix/tls.tmp && mv /etc/postfix/tls.tmp /etc/postfix/tls.pem'
    ready transport
    cat >"$state/target.env" <<EOF
TARGET_NAME=oracle
TARGET_BOUND_E16=false
TARGET_NETWORK=$net
TARGET_SMTP_HOST=mx.example.test
TARGET_SMTP_PORT=25
TARGET_SUBMISSION_HOST=mx.example.test
TARGET_SUBMISSION_PORT=587
TARGET_IMAP_HOST=imap.example.test
TARGET_IMAP_PORT=143
TARGET_IMAPS_PORT=993
TARGET_SIEVE_HOST=imap.example.test
TARGET_SIEVE_PORT=4190
EOF
    ;;
  down)
    # -v also removes the anonymous volume that the Dovecot image declares.
    docker rm -fv "$transport" "$store" >/dev/null 2>&1 || true
    docker network rm "$net" >/dev/null 2>&1 || true
    ;;
  kill)
    # shellcheck disable=SC2046
    docker kill -s KILL $(containers "${2:-}") >/dev/null
    for part in $(parts "$2"); do docker start "$(containers "$part")" >/dev/null; ready "$part"; done
    ;;
  restart)
    for part in $(parts "${2:-}"); do docker restart -t 10 "$(containers "$part")" >/dev/null; ready "$part"; done
    ;;
  settle)
    # Until the transport holds no message, for at most 120 seconds. Prints the number of messages still queued.
    # The fixture's queue retries by itself every few seconds; it is flushed only now and then, because every flush
    # tries every deferred message again at once.
    for i in $(seq 240); do
      left=$(queue | grep -c . || true)
      [ "$left" = 0 ] && break
      [ $((i % 30)) = 1 ] && { docker exec "$transport" postqueue -f >/dev/null 2>&1 || true; }
      sleep 0.5
    done
    echo "$left"
    [ "$left" = 0 ]
    ;;
  queued)
    # The number of queued messages with a recipient in the given domain.
    queue | grep -c -F "@${2:?domain}\"" || true
    ;;
  disable)
    # Dovecot by itself: the address goes on the deny list, which refuses the next sign-in and the next delivery.
    # Sessions that are already open are not told.
    docker exec "$store" sh -c 'printf "%s\n" "$1" >>/tmp/mail-transcripts-denied' sh "${2:?address}"
    ;;
  revoke)
    # What ending an account's access takes on these programs: the deny list, then the open sessions are disconnected.
    docker exec "$store" sh -c 'printf "%s\n" "$1" >>/tmp/mail-transcripts-denied' sh "${2:?address}"
    admin kick "$2" >/dev/null
    ;;
  logs)
    for c in "$store" "$transport"; do echo "--- $c"; docker logs --tail "${2:-60}" "$c" 2>&1 || true; done
    ;;
  *) echo "usage: oracle.sh up|down|kill PART|restart PART|settle|queued DOMAIN|disable ADDRESS|revoke ADDRESS|logs [LINES]" >&2; exit 2 ;;
esac
