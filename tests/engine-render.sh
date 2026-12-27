#!/usr/bin/env bash
# PRD 0093, Engine A first slice, piece 8b: the rendered configuration against the pinned programs themselves
# ("Configuration is generated only by Mail", step 3), and against the allow-list (E-4, second half).
#
#   bash tests/engine-render.sh
#
# What is checked is the expected tree of every settings fixture in tests/engine/render-fixtures. The unit tests of
# src/engine/a/render (docker build --target test .) hold those trees byte for byte to what the renderer writes, so a
# tree that passes here is what Mail renders for those settings.
#
# No program takes mail, and none is started but the filter, alone, for the lookups below. Each program's own checker reads the tree at the path the deployment definitions mount
# (/revision/current/<program>), in the pinned image, as the user and with the capabilities of the hardening profile
# (deploy/engine-a/hardening.json), with a read-only root file system and no network at all: nothing is published and
# nothing is reachable. The TLS key and certificate are test material made for the run and discarded with it; each
# program sees them where the definitions mount its operator secret (/secrets/tls, and /secrets/dkim for the filter).
#
#   Postfix   postconf -n, -M and -P accept every parameter, service and override without a warning; postfix check
#             finds nothing; every line of every table is found again by postmap -q; the header table takes out the
#             filter's spam header as a sender could write it and no other header; the local class is refused and the
#             table of the server's own names only refuses or discards
#   Dovecot   doveconf accepts the file without a warning and reports the settings sign-in depends on as rendered;
#             sievec compiles every generated script; doveadm pw verifies a rendered hash against its synthetic credential
#   Levels    sieve-test runs the server's, the organization's and the member's script in order for each sender and
#             recipient of a fixture's senders.txt: one copy, in Junk with the keyword of every level that blocks it
#   Matching  sieve-test runs the script rendered for each entry of the blocked-senders match table on each sender of
#             that table, and files exactly the senders that Mail's own matching blocks (and the differences it names)
#   Rspamd    rspamadm configtest accepts the file; configdump -m names as enabled only the modules the template turns
#             on (the SPF, DKIM and DMARC checks, and DKIM signing where a key is named), and none that the
#             allow-list keeps off, among them the module that runs the program's bundled rules
#   Lookups   the filter itself, started alone on a loopback interface with the harness's test resolver beside it: a
#             zone whose lookups the resolver fails is scored, the loss of the resolver defers every message, and
#             the filter decides as before when the resolver is back
#
# The host needs only Docker and bash. Linux AMD64 only. Containers are named mail-render-* and removed on exit.
# Nothing here uses a Docker network: the filter and the test resolver share one container's loopback interface.
set -euo pipefail
cd "$(dirname "$0")/.."
python=python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
dovecot=dovecot/dovecot:2.4.5@sha256:9d18926dae1304cc7daff288c62bb85dbb438375bfa52ee025c47d6eed1863bd
rspamd=rspamd/rspamd:4.3.4@sha256:c153d32e63c872db3541c666edc5768b95c3b9a0585264126fd45e9bf8915cf8
postfix=fp-parity-postfix:3.11.8-2
platform=linux/amd64
fixtures=tests/engine/render-fixtures
[ $# = 0 ] || { echo "usage: bash tests/engine-render.sh" >&2; exit 2; }

work=$(mktemp -d)
run=mail-render-$$
cleanup() {
  docker rm -f "$run-postfix" "$run-dovecot" "$run-rspamd" "$run-resolver" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
fail() { echo "FAIL $*" >&2; exit 1; }

trees=()
for tree in "$fixtures"/*/expected; do trees+=("$tree"); done
[ "${#trees[@]}" -ge 3 ] || fail "fewer than three rendered fixtures in $fixtures"

# E-4, second half: every tree sets and names only identifiers on the allow-list.
rendered=()
for tree in "${trees[@]}"; do rendered+=(--rendered "/mail/$tree"); done
docker run --rm --network none -v "$PWD:/mail:ro" "$python" python -I -B /mail/tools/parity/engine_allow_list.py /mail "${rendered[@]}" | grep -E '^(ERROR|FAIL|PASS)'

# The Postfix image is built from the pinned Debian snapshot and hash-checked packages, as for the inventory.
docker build -q --platform "$platform" -t "$postfix" -f tools/parity/postfix.Dockerfile tools/parity >/dev/null

# Test key and certificate for this run only, at the paths the template names. Synthetic, never committed.
mkdir -p "$work/secrets/tls" "$work/secrets/dkim"
docker run --rm --network none --user "$(id -u):$(id -g)" -v "$work/secrets/tls:/out" "$python" \
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=mail.example.test -keyout /out/key.pem -out /out/cert.pem >/dev/null 2>&1
chmod -R a+rX "$work/secrets"

hardened=(--rm --platform "$platform" --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true --tmpfs /tmp:size=16m,mode=1777)

for tree in "${trees[@]}"; do
  name=$(basename "$(dirname "$tree")")
  out="$work/$name"
  mkdir -p "$out"

  # ---- Postfix. The files of a revision belong to root and nobody else may write them, so the tree is copied in.
  docker run "${hardened[@]}" --name "$run-postfix" --user 0:0 --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add SETGID --cap-add SETUID \
    --tmpfs /var/lib/postfix:size=32m,mode=0700,uid=995,gid=995 --tmpfs /var/spool/postfix:size=32m --tmpfs /revision:size=16m \
    -v "$PWD/$tree/postfix:/rendered:ro" -v "$work/secrets/tls:/secrets/tls:ro" "$postfix" sh -euc '
      c=/revision/current/postfix
      mkdir -p /revision/current && cp -r /rendered "$c" && chmod -R go-w "$c"
      postconf -c "$c" -n >/tmp/n 2>/tmp/n.err || { cat /tmp/n.err; exit 1; }
      postconf -c "$c" -M >/tmp/m 2>/tmp/m.err || { cat /tmp/m.err; exit 1; }
      postconf -c "$c" -P >/tmp/p 2>/tmp/p.err || { cat /tmp/p.err; exit 1; }
      postfix -c "$c" check >/tmp/check 2>&1 || { cat /tmp/check; exit 1; }
      grep -v "^updating " /tmp/check >/tmp/check.rest || true
      cat /tmp/n.err /tmp/m.err /tmp/p.err /tmp/check.rest >/tmp/noise
      [ ! -s /tmp/noise ] || { echo "postfix reported:"; cat /tmp/noise; exit 1; }
      # Every parameter of main.cf is one the program knows and reports back, and so is every service and override.
      sed "s/ =.*//" "$c/main.cf" | sort >/tmp/rendered.names
      sed "s/ =.*//" /tmp/n | sort >/tmp/reported.names
      cmp /tmp/rendered.names /tmp/reported.names || { echo "postconf -n does not report the parameters of main.cf"; exit 1; }
      [ "$(grep -c "^[^ ]" "$c/master.cf")" = "$(wc -l </tmp/m)" ] || { echo "postconf -M does not report the services of master.cf"; exit 1; }
      [ "$(grep -c "^  -o " "$c/master.cf")" = "$(wc -l </tmp/p)" ] || { echo "postconf -P does not report the overrides of master.cf"; exit 1; }
      # Every table is read by the program: each key gives back its value.
      lines=0
      for table in virtual_domains virtual_mailboxes sender_logins held_recipients own_addresses; do
        while read -r key value; do
          [ "$(postmap -c "$c" -q "$key" "texthash:$c/$table")" = "$value" ] || { echo "table $table: $key"; exit 1; }
          lines=$((lines + 1))
        done <"$c/$table"
      done
      # The header table takes out the header the filter marks spam with, in every spelling a sender could write, and no other.
      taken() { [ "$(postmap -c "$c" -q "$1" "regexp:$c/header_checks")" = "$2" ] || { echo "header_checks answers \"$1\" otherwise than \"$2\""; exit 1; }; }
      taken "X-Spam: Yes" IGNORE; taken "x-spam: no" IGNORE; taken "X-SPAM : Yes" IGNORE; taken "X-Spam:" IGNORE
      taken "X-Spam-Status: Yes" ""; taken "Subject: X-Spam: Yes" ""; taken "XX-Spam: Yes" ""; taken "From: <x-spam@example.test>" ""
      lines=$((lines + 1))
      # No right to relay, whatever the fixture: the values as the program expands them.
      same() { [ "$(postconf -c "$c" -hx "$1")" = "$2" ] || { echo "$1 is not \"$2\" as the program reads it"; exit 1; }; }
      same mydestination ""; same relay_domains ""; same smtpd_relay_restrictions reject_unauth_destination
      same smtpd_tls_auth_only yes; same milter_default_action tempfail; same smtpd_sasl_auth_enable no
      # Nothing for the server itself: the local class is refused, and no line of the table of its own names gives
      # mail a program that sends or delivers (PRD 0093 E-18, piece 8c-12).
      same local_transport "error:5.1.1 this server has no local mailboxes"; same transport_maps "texthash:$c/own_addresses"
      while read -r key program; do
        case "$program" in "error:5."*|"discard:"*) ;; *) echo "own_addresses: $key goes to $program"; exit 1 ;; esac
      done <"$c/own_addresses"
      # The postmaster of the server, both cases: a mailbox (then the tables of hosted mail answer for it and this
      # table does not), or none (then it is discarded here). Never both, never neither.
      postmaster="postmaster@$(postconf -c "$c" -hx myhostname)"
      if [ "$(postmap -c "$c" -q "$postmaster" "texthash:$c/virtual_mailboxes")" = hosted ]; then
        [ -z "$(postmap -c "$c" -q "$postmaster" "texthash:$c/own_addresses")" ] || { echo "the postmaster of the server is a mailbox and is discarded"; exit 1; }
        echo "the postmaster of the server is a mailbox" >/tmp/postmaster
      else
        [ "$(postmap -c "$c" -q "$postmaster" "texthash:$c/own_addresses" | cut -d: -f1)" = discard ] || { echo "the postmaster of the server is no mailbox and is not discarded"; exit 1; }
        echo "the postmaster of the server has no mailbox and is discarded" >/tmp/postmaster
      fi
      echo "$(wc -l </tmp/n) parameters, $(wc -l </tmp/m) services, $(wc -l </tmp/p) overrides, $lines table lines; $(cat /tmp/postmaster)"
    ' >"$out/postfix.txt" 2>&1 || { cat "$out/postfix.txt" >&2; fail "$name: Postfix does not accept the rendered configuration"; }
  echo "PASS $name: postconf and postfix check accept the rendered Postfix configuration ($(tail -1 "$out/postfix.txt"))"

  # ---- Dovecot, as the user of its image.
  docker run "${hardened[@]}" --name "$run-dovecot" --user 1000:1000 -e HOME=/tmp --tmpfs /run:size=16m,mode=0750,uid=1000,gid=1000 \
    -v "$PWD/$tree/dovecot:/revision/current/dovecot:ro" -v "$work/secrets/tls:/secrets/tls:ro" --entrypoint /bin/sh "$dovecot" -euc '
      c=/revision/current/dovecot/dovecot.conf
      doveconf -c "$c" -n >/tmp/n 2>/tmp/n.err || echo "doveconf failed" >>/tmp/n.err
      [ ! -s /tmp/n.err ] || { echo "doveconf reported:"; while read -r line; do echo "$line"; done </tmp/n.err; exit 1; }
      same() { [ "$(doveconf -c "$c" -h "$1")" = "$2" ] || { echo "$1 is not \"$2\" as the program reads it"; exit 1; }; }
      same ssl required; same auth_allow_cleartext no; same auth_mechanisms plain; same protocols "imap lmtp"
      same sieve_plugins ""; same ssl_min_protocol TLSv1.2; same sieve_extensions "fileinto mailbox imap4flags"
      scripts=0
      for script in /revision/current/dovecot/sieve/*.sieve /revision/current/dovecot/sieve/domain/*.sieve /revision/current/dovecot/sieve/mailbox/*.sieve; do
        [ -e "$script" ] || continue
        sievec -c "$c" "$script" /tmp/compiled.svbin >/tmp/sievec 2>&1 && [ ! -s /tmp/sievec ] || { echo "sievec $script:"; while read -r line; do echo "$line"; done </tmp/sievec; exit 1; }
        scripts=$((scripts + 1))
      done
      # A rendered hash is one the program verifies. The credential is the synthetic one of the fixtures, by its mailbox.
      hashes=0
      while IFS=: read -r address hash; do
        doveadm -c "$c" pw -t "$hash" -p "synthetic-credential-${address%%@*}" >/tmp/pw 2>&1 || { echo "the hash of $address is not verified"; exit 1; }
        if doveadm -c "$c" pw -t "$hash" -p "another-synthetic-credential" >/tmp/pw 2>&1; then echo "the hash of $address verifies anything"; exit 1; fi
        hashes=$((hashes + 1))
      done </revision/current/dovecot/passwd
      echo "$scripts scripts compiled, $hashes hashes verified"
    ' >"$out/dovecot.txt" 2>&1 || { cat "$out/dovecot.txt" >&2; fail "$name: Dovecot does not accept the rendered configuration"; }
  echo "PASS $name: doveconf, sievec and doveadm pw accept the rendered Dovecot configuration ($(tail -1 "$out/dovecot.txt"))"

  # ---- Rspamd, as the user of its image.
  docker run "${hardened[@]}" --name "$run-rspamd" --user 11333:11333 --tmpfs /var/lib/rspamd:size=64m,mode=0750,uid=11333,gid=11333 \
    -v "$PWD/$tree/rspamd:/revision/current/rspamd:ro" -v "$work/secrets/dkim:/secrets/dkim:ro" --entrypoint /bin/sh "$rspamd" -euc '
      c=/revision/current/rspamd/rspamd.conf
      rspamadm configtest -c "$c" >/tmp/test 2>&1 || { cat /tmp/test; exit 1; }
      grep -qx "syntax OK" /tmp/test || { cat /tmp/test; exit 1; }
      rspamadm configdump -m -c "$c" 2>/dev/null | grep "^Modules " >/tmp/modules
      cat /tmp/modules
    ' >"$out/rspamd.txt" 2>&1 || { cat "$out/rspamd.txt" >&2; fail "$name: Rspamd does not accept the rendered configuration"; }
  enabled=$(sed -n 's/^Modules enabled: *//p' "$out/rspamd.txt" | tr -d ' ' | tr ',' '\n' | sort | tr '\n' ' ')
  if grep -q '^dkim_signing {' "$tree/rspamd/rspamd.conf"; then expected="dkim dkim_signing dmarc spf "; else expected="dkim dmarc spf "; fi
  [ "$enabled" = "$expected" ] || fail "$name: Rspamd enables \"$enabled\", the template turns on \"$expected\""
  for off in regexp rbl fuzzy_check gpt url_redirector external_services history_redis; do
    case " $enabled" in *" $off "*) fail "$name: Rspamd enables $off, which the first slice keeps off" ;; esac
  done
  for state in explicitly "no Redis" experimental failed; do
    [ -z "$(sed -n "s/^Modules disabled ($state): *//p" "$out/rspamd.txt" | tr -d ' ')" ] || fail "$name: Rspamd reports modules disabled ($state)"
  done
  echo "PASS $name: rspamadm configtest accepts the rendered Rspamd configuration; enabled modules: $enabled"
done
# ---- Blocked senders, every level (PRD 0067 B-8): the three scripts of a recipient, run by the pinned store in the
# order the configuration gives them, for each sender and recipient of the fixture's senders.txt. A copy is filed in
# Junk once, with the keyword of every level whose list names the sender, or stays in the inbox without one.
for tree in "${trees[@]}"; do
  name=$(basename "$(dirname "$tree")")
  [ -f "$fixtures/$name/senders.txt" ] || continue
  rm -rf "$work/levels" && mkdir -p "$work/levels" && cp -r "$tree/dovecot" "$work/levels/dovecot"
  number=0
  while read -r sender wanted; do
    case $sender in "" | "#"*) continue ;; esac
    number=$((number + 1))
    printf 'From: Sender <%s>\nTo: undisclosed-recipients:;\nSubject: levels %s\n\nSynthetic.\n' "$sender" "$number" >"$work/levels/$number.eml"
    for copy in $wanted; do echo "$number ${copy%%=*} ${copy#*=}"; done
  done <"$fixtures/$name/senders.txt" >"$work/levels/table.txt"
  chmod -R a+rwX "$work/levels"
  docker run "${hardened[@]}" --name "$run-dovecot" --user 1000:1000 -e HOME=/tmp --tmpfs /run:size=16m,mode=0750,uid=1000,gid=1000 \
    -v "$work/levels/dovecot:/revision/current/dovecot" -v "$work/secrets/tls:/secrets/tls:ro" -v "$work/levels:/levels:ro" --entrypoint /bin/sh "$dovecot" -euc '
      d=/revision/current/dovecot
      copies=0; wrong=0; several=0
      while read -r number recipient wanted; do
        out=$(sieve-test -c "$d/dovecot.conf" -r "$recipient" -a "$recipient" -s "$d/sieve/server.sieve" -s "$d/sieve/domain/${recipient#*@}.sieve" \
          "$d/sieve/mailbox/$recipient.sieve" "/levels/$number.eml" 2>&1) || { echo "$recipient, message $number: sieve-test failed"; echo "$out"; exit 1; }
        last=${out##*Performed actions:}
        got=
        for keyword in fp_blocked_server fp_blocked_organization fp_blocked_personal fp_spam; do
          case $last in *"\$$keyword"*) got="$got,\$$keyword" ;; esac
        done
        got=${got#,}
        case $last in
          *"folder: Junk"*"folder: Junk"*) got="twice in Junk $got" ;;
          *"folder: Junk"*"folder: INBOX"* | *"folder: INBOX"*"folder: Junk"* | *"folder: Junk"*" * keep"*) got="Junk and inbox $got" ;;
          *"folder: Junk"*) [ -n "$got" ] || got="Junk without a keyword" ;;
          *"folder: INBOX"* | *" * keep"*) [ -z "$got" ] && got=- || got="inbox $got" ;;
          *) got=unreadable ;;
        esac
        copies=$((copies + 1))
        case $wanted in *,*) several=$((several + 1)) ;; esac
        if [ "$got" != "$wanted" ]; then
          wrong=$((wrong + 1))
          read -r from <"/levels/$number.eml"
          echo "$recipient, $from: expected $wanted, the store gives $got"
        fi
      done </levels/table.txt
      [ "$wrong" = 0 ] || { echo "$wrong of $copies copies differ"; exit 1; }
      echo "$copies copies, $several of them blocked at more than one level"
    ' >"$work/levels.txt" 2>&1 || { cat "$work/levels.txt" >&2; fail "$name: the pinned store does not mark a blocked sender with every level that blocks it"; }
  echo "PASS $name: every level that blocks a sender marks the recipient's copy, which is filed once ($(tail -1 "$work/levels.txt"))"
done

# ---- Blocked senders: the pinned store against Mail's own matching (PRD 0067 B-1, PRD 0093 E-13).
# Each case of the match table is one entry and one From address. The unit tests hold the table to what src/blocking.rs
# answers and each script to what the renderer writes for a mailbox whose own list holds that entry. Here the store
# runs the script on the message, and must file it in Junk exactly when the table says so.
matching=$fixtures/blocked-matching/rendered
[ -s "$matching/table.txt" ] || fail "the match table of blocked senders is not rendered ($matching)"
cp -r "$matching" "$work/matching" && chmod -R a+rwX "$work/matching"
docker run "${hardened[@]}" --name "$run-dovecot" --user 1000:1000 -e HOME=/tmp --tmpfs /run:size=16m,mode=0750,uid=1000,gid=1000 \
  -v "$PWD/$fixtures/two-organizations/expected/dovecot:/revision/current/dovecot:ro" -v "$work/secrets/tls:/secrets/tls:ro" -v "$work/matching:/matching" --entrypoint /bin/sh "$dovecot" -euc '
    c=/revision/current/dovecot/dovecot.conf
    cases=0; wrong=0; blocked=0
    while read -r number script mail engine; do
      out=$(sieve-test -c "$c" "/matching/scripts/$script.sieve" "/matching/messages/$number.eml" 2>&1) || { echo "case $number: sieve-test failed"; echo "$out"; exit 1; }
      last=${out##*Performed actions:}
      case $last in
        *"store message in folder: Junk"*fp_blocked_personal*) got=junk; blocked=$((blocked + 1)) ;;
        *"store message in folder: INBOX"*) got=inbox ;;
        *) got=unreadable ;;
      esac
      cases=$((cases + 1))
      if [ "$got" != "$engine" ]; then
        wrong=$((wrong + 1))
        read -r from <"/matching/messages/$number.eml"
        echo "case $number: Mail $mail, the table expects $engine, the store answers $got ($from)"
      fi
    done </matching/table.txt
    [ "$wrong" = 0 ] || { echo "$wrong of $cases cases differ"; exit 1; }
    echo "$cases cases, $blocked filed in Junk"
  ' >"$work/matching.txt" 2>&1 || { cat "$work/matching.txt" >&2; fail "the pinned store does not match blocked senders as the match table says"; }
differences=$(grep -c -v -E '^[0-9]+ [0-9]+ (blocks junk|passes inbox)$' "$matching/table.txt" || true)
echo "PASS blocked senders: the pinned store files what Mail's matching blocks ($(tail -1 "$work/matching.txt"); $differences cases are differences the table names)"
# ---- Lookups: the loss of the resolver against one domain's failed lookup (PRD 0093, Order, step 8, second review).
# The pinned filter runs alone with the rendered configuration of the two-organization fixture, in a container with
# no network but its own loopback interface. The one change to the rendered file is the resolver's address, which
# becomes that loopback address; the test fails if anything else differs. The test resolver of the harness
# (tests/engine-a/dns.py: synthetic zones only, no upstream) is put into the same network namespace and taken out
# again. The filter is asked about two messages as a sending server at the peer's address would hand them over:
#   the resolver answers        mail the peer's records allow is passed; mail of a zone whose every query the
#                               resolver answers with "server failure" is marked, by the weights of the score table
#   the resolver is gone        both are deferred (the filter's "soft reject", which the transport turns into a
#                               temporary error to the sender), and neither is marked or passed
#   the resolver is back        as at first
lk=$work/lookups
mkdir -p "$lk/rspamd" "$lk/dns" "$lk/mail" "$lk/dkim"
sed 's/^    nameserver = \["[0-9a-f.:]*"\];$/    nameserver = ["127.0.0.1"];/' "$fixtures/two-organizations/expected/rspamd/rspamd.conf" >"$lk/rspamd/rspamd.conf"
[ "$(diff "$fixtures/two-organizations/expected/rspamd/rspamd.conf" "$lk/rspamd/rspamd.conf" | grep -c '^[<>]')" = 2 ] && grep -qx '    nameserver = \["127.0.0.1"\];' "$lk/rspamd/rspamd.conf" \
  || fail "lookups: the resolver's address is not the one line that differs from the rendered file"
cat >"$lk/dns/zone.json" <<'ZONE'
{"zones": ["example.test", "second.test", "peer.test", "unreachable.test"], "failing": ["unreachable.test"], "records": {
 "peer.test": {"MX": [[10, "mx.peer.test"]], "TXT": ["v=spf1 ip4:192.0.2.25 -all"]},
 "mx.peer.test": {"A": ["192.0.2.25"], "TXT": ["v=spf1 ip4:192.0.2.25 -all"]},
 "_dmarc.peer.test": {"TXT": ["v=DMARC1; p=reject"]},
 "unreachable.test": {"TXT": ["v=spf1 -all"]}}}
ZONE
: >"$lk/dns/queries.log"
for name in peer unreachable; do
  printf 'From: Sender <billing@%s.test>\r\nTo: <noah@second.test>\r\nSubject: lookups %s\r\nMessage-ID: <lookups-%s@%s.test>\r\nDate: Sat, 26 Dec 2026 10:00:00 +0000\r\n\r\nSynthetic.\r\n' "$name" "$name" "$name" "$name" >"$lk/mail/$name.eml"
done
# The contract's spam pattern (src/engine/double.rs), in a message of the peer that is otherwise the one above.
pattern=$(sed -n 's/^pub const SPAM_PATTERN: &str = "\(.*\)";$/\1/p' src/engine/double.rs)
[ -n "$pattern" ] || fail "lookups: src/engine/double.rs names no spam pattern"
printf 'From: Sender <billing@peer.test>\r\nTo: <noah@second.test>\r\nSubject: Test pattern\r\nMessage-ID: <pattern@peer.test>\r\nDate: Sat, 26 Dec 2026 10:00:00 +0000\r\n\r\n%s\r\n' "$pattern" >"$lk/mail/pattern.eml"
chmod -R a+rwX "$lk"
docker run -d "${hardened[@]}" --name "$run-rspamd" --user 11333:11333 --tmpfs /var/lib/rspamd:size=64m,mode=0750,uid=11333,gid=11333 \
  -v "$lk/rspamd:/revision/current/rspamd:ro" -v "$lk/dkim:/secrets/dkim:ro" -v "$lk/mail:/mail:ro" --entrypoint /bin/sh "$rspamd" \
  -c 'exec rspamd -f -c /revision/current/rspamd/rspamd.conf' >/dev/null
resolver_up() {
  docker run -d --rm --platform "$platform" --name "$run-resolver" --network "container:$run-rspamd" --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --user "$(id -u):$(id -g)" -v "$PWD/tests/engine-a/dns.py:/dns.py:ro" -v "$lk/dns:/zone" "$python" python -I -B /dns.py /zone/zone.json /zone/queries.log 127.0.0.1 >/dev/null
}
# What the filter decides for one message and how long it took: "ACTION SECONDS SYMBOL..." in the program's own words.
scan() {
  local started=$SECONDS out
  out=$(docker exec "$run-rspamd" rspamc -h 127.0.0.1:11333 -t 30 -i 192.0.2.25 --helo mx.peer.test -F "billing@$1.test" -r noah@second.test "/mail/$1.eml" 2>&1) || true
  echo "$(echo "$out" | sed -n 's/^Action: //p' | tr ' ' '-') $((SECONDS - started)) $(echo "$out" | sed -n 's/^Symbol: \([A-Z_]*\) (\([0-9.]*\)).*\[\(.*\)\]$/\1=\2[\3]/p; s/^Symbol: \([A-Z_]*\) (\([0-9.]*\))$/\1=\2/p' | tr '\n' ' ')"
}
verdict() { # verdict PHASE MESSAGE ACTION MOST-SECONDS PATTERN...: the filter's answer, which must be this one
  local phase=$1 message=$2 action=$3 most=$4 got pattern
  got=$(scan "$message")
  echo "$phase $message: $got" >>"$lk/verdicts.txt"
  [ "${got%% *}" = "$action" ] || { cat "$lk/verdicts.txt" >&2; docker logs "$run-rspamd" 2>&1 | tail -20 >&2; fail "lookups, $phase: the filter answers \"${got%% *}\" for the $message message, not \"$action\""; }
  set -- "${@:5}"
  for pattern in "$@"; do case " $got " in *" $pattern"*) ;; *) cat "$lk/verdicts.txt" >&2; fail "lookups, $phase: the $message message has no $pattern" ;; esac; done
  local took=${got#* }; took=${took%% *}
  [ "$took" -le "$most" ] || fail "lookups, $phase: the $message message took $took seconds"
}
resolver_up
# The filter and the resolver are up when the peer's message is passed; until then every answer is a deferral or none.
for _ in 1 2 3 4 5 6 7 8 9 10; do case $(scan peer) in no-action*) break ;; esac; sleep 1; done
verdict answering peer no-action 2 "R_SPF_ALLOW=0.00" "DMARC_POLICY_ALLOW=0.00"
verdict answering unreachable add-header 2 "R_SPF_DNSFAIL=3.00" "ARC_DNSFAIL=8.00[unreachable.test : server fail]"
grep -q '"name": "unreachable.test", "rcode": "SERVFAIL"' "$lk/dns/queries.log" && grep -q '"name": "_dmarc.unreachable.test", "rcode": "SERVFAIL"' "$lk/dns/queries.log" \
  || fail "lookups: the test resolver did not answer the lookups for unreachable.test with a server failure"
docker rm -f "$run-resolver" >/dev/null
asked=$(wc -l <"$lk/dns/queries.log")
for message in peer peer unreachable; do verdict gone "$message" soft-reject 6; done
[ "$(wc -l <"$lk/dns/queries.log")" = "$asked" ] || fail "lookups: something answered while the resolver was gone"
if grep -E '^gone .*: (no-action|add-header|reject|greylist)' "$lk/verdicts.txt" >&2; then fail "lookups: mail was passed or marked while the resolver was gone"; fi
resolver_up
for _ in 1 2 3 4 5; do case $(scan peer) in no-action*) break ;; esac; sleep 1; done
verdict back peer no-action 2 "R_SPF_ALLOW=0.00" "DMARC_POLICY_ALLOW=0.00"
verdict back unreachable add-header 2 "R_SPF_DNSFAIL=3.00" "ARC_DNSFAIL=8.00[unreachable.test : server fail]"
# The spam scenario of the contract, which Engine A does not pass (tests/engine-a/contract-fails.txt; PRD 0093, step 8,
# "The spam scenario of the contract, measured"). Held here so that the reason stays the one that is written down: the
# pinned filter, with the rendered configuration and a working resolver, does not score the contract's pattern. It
# refuses the message itself, before any weight counts. When this stops being so, the scenario may pass: this line,
# the PRD and the list of failing scenarios change together.
gap=$(docker exec "$run-rspamd" rspamc -h 127.0.0.1:11333 -t 30 -i 192.0.2.25 --helo mx.peer.test -F billing@peer.test -r noah@second.test /mail/pattern.eml 2>&1) || true
{ grep -qx 'Action: reject' <<<"$gap" && grep -q '^Symbol: GTUBE (0.00)' <<<"$gap" && grep -q 'smtp_message: Gtube pattern' <<<"$gap" && grep -q '^Score: 0.00 / ' <<<"$gap"; } \
  || { echo "$gap" >&2; fail "the pinned filter no longer refuses the contract's spam pattern unscored: see PRD 0093 (the spam scenario) and tests/engine-a/contract-fails.txt"; }
grep -qx 'Spam is filed in Junk, and the diagnosis says so' tests/engine-a/contract-fails.txt || fail "the spam scenario is not listed as failing while the pinned filter refuses its pattern"
docker rm -f "$run-resolver" "$run-rspamd" >/dev/null
echo "GAP the contract's spam pattern: the pinned filter with the rendered configuration refuses it unscored (action reject, GTUBE at 0, \"Gtube pattern\"), so nothing is filed in Junk and the scenario stays listed as failing"
echo "PASS lookups: with the resolver answering, the pinned filter passes the peer's mail and marks mail of a zone whose lookups fail (11 against 6); with the resolver gone it defers both and marks or passes neither (3 messages, each within 6 seconds); with the resolver back it decides as at first"
echo "PASS ${#trees[@]} rendered revisions are accepted by the pinned Postfix, Dovecot and Rspamd, without a network and without taking mail"
