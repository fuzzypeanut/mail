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
# Mail is taken in two checks only ("Bound" and "Limits" below), by the transport and the store on a loopback interface, and the
# filter is started alone for the lookups. Otherwise no program is started: each program's own checker reads the tree at the path the deployment definitions mount
# (/revision/current/<program>), in the pinned image, as the user and with the capabilities of the hardening profile
# (deploy/engine-a/hardening.json), with a read-only root file system and no network at all: nothing is published and
# nothing is reachable. The TLS key and certificate are test material made for the run and discarded with it; each
# program sees them where the definitions mount its operator secret (/secrets/tls, and /secrets/dkim for the filter).
#
#   Postfix   postconf -n, -M and -P accept every parameter, service and override without a warning; postfix check
#             finds nothing; every line of every table is found again by postmap -q; the header table takes out the
#             filter's spam header as a sender could write it and no other header; the local class is refused and the
#             table of the server's own names only refuses or discards; every address is renamed to a mailbox's
#             internal address, only those are delivered, and that form is refused to every sender
#   Dovecot   doveconf accepts the file without a warning and reports the settings sign-in depends on as rendered;
#             sievec compiles every generated script; doveadm pw verifies a rendered hash against its synthetic credential
#   Levels    sieve-test runs the server's, the organization's and the member's script in order for each sender and
#             recipient of a fixture's senders.txt: one copy, in Junk with the keyword of every level that blocks it
#   Matching  sieve-test runs the script rendered for each entry of the blocked-senders match table on each sender of
#             that table, and files exactly the senders that Mail's own matching blocks (and the differences it names)
#   Rspamd    rspamadm configtest accepts the file; configdump -m names as enabled only the modules the template turns
#             on (the SPF, DKIM and DMARC checks, and DKIM signing where a key is named), and none that the
#             allow-list keeps off, among them the module that runs the program's bundled rules
#   Bound     the transport and the store themselves, with no network but a loopback interface they share, and without
#             the filter: mail is taken for a mailbox while the store is away, the mailbox is removed and another
#             organization's new mailbox gets its address, and the store comes back. The message is returned and is
#             in no mailbox; the internal form of an address is refused from outside and from a signed-in member
#             (PRD 0093, piece 8c-21, review of pull request 56). This is the one check here in which mail is taken.
#   Limits    the same two programs and one client address: each limit of the rendered revision is exceeded by one, and
#             each sign-in method but PLAIN is tried and refused (E-21, E-19; tests/engine-a/limits.py)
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
  docker rm -f "$run-postfix" "$run-dovecot" "$run-rspamd" "$run-resolver" "$run-slow" "$run-loopback" >/dev/null 2>&1 || true
  docker volume rm "$run-mail" >/dev/null 2>&1 || true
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
      for table in virtual_domains sender_identities virtual_aliases virtual_mailboxes sender_logins held_recipients closed_addresses own_addresses internal_senders sender_routes; do
        while read -r key value; do
          [ "$(postmap -c "$c" -q "$key" "texthash:$c/$table")" = "$value" ] || { echo "table $table: $key"; exit 1; }
          lines=$((lines + 1))
        done <"$c/$table"
      done
      # The header table takes out the header the filter marks spam with, in every spelling a sender could write, and no other.
      taken() { [ "$(postmap -c "$c" -q "$1" "regexp:$c/header_checks")" = "$2" ] || { echo "header_checks answers \"$1\" otherwise than \"$2\""; exit 1; }; }
      taken "X-Spam: Yes" IGNORE; taken "x-spam: no" IGNORE; taken "X-SPAM : Yes" IGNORE; taken "X-Spam:" IGNORE
      taken "X-Spam-Status: Yes" ""; taken "Subject: X-Spam: Yes" ""; taken "XX-Spam: Yes" ""; taken "From: <x-spam@example.test>" ""
      # A header that names an internal address is refused, and one that only looks like it is not (piece 8c-31).
      closed="REJECT 5.7.1 No such address"
      taken "From: <a@mailbox.invalid>" "$closed"; taken "Reply-To: a@SENDER.Mailbox.Invalid" "$closed"; split="sender.mail(b)box.invalid"; taken "From: <a@$split>" "$closed"; taken "Resent-Sender: <a@$split>" "$closed"
      taken "From: <a%sender.mailbox.invalid>" "$closed"; taken "From: <sender.mailbox.invalid!a>" "$closed"
      taken "From: <a@mailbox.test>" ""; taken "Subject: about <a@mailbox.invalid>" ""; taken "References: <1@sender.mailbox.invalid>" ""; taken "From: <mailbox.invalid@example.test>" ""
      lines=$((lines + 1))
      # No right to relay, whatever the fixture: the values as the program expands them.
      same() { [ "$(postconf -c "$c" -hx "$1")" = "$2" ] || { echo "$1 is not \"$2\" as the program reads it"; exit 1; }; }
      same mydestination ""; same relay_domains ""; same smtpd_relay_restrictions reject_unauth_destination
      # The refusal covers the headers this Postfix rewrites. It would rewrite the ones it drops too if it kept them.
      same message_drop_headers "bcc, content-length, resent-bcc, return-path"
      same smtpd_tls_auth_only yes; same milter_default_action tempfail; same smtpd_sasl_auth_enable no
      # Nothing for the server itself: the local class is refused, and no line of the table of its own names gives
      # mail a program that sends or delivers (PRD 0093 E-18, piece 8c-12).
      same local_transport "error:5.1.1 this server has no local mailboxes"; same transport_maps "texthash:$c/own_addresses"
      while read -r key program; do
        # The mailboxes of a closed domain, whose mail stays in the queue, and nothing else of the table.
        case "$key $program" in *"@mailbox.invalid retry:4.2.1 "*) [ "$(postmap -c "$c" -q "${key%@*}@sender.mailbox.invalid" "texthash:$c/sender_routes")" = "$program" ] || { echo "$key waits and what it sent does not"; exit 1; }; continue ;; esac
        case "$program" in "error:5."*|"discard:"*) ;; *) echo "own_addresses: $key goes to $program"; exit 1 ;; esac
      done <"$c/own_addresses"
      # The line of a sender lets its mail out or keeps it in the queue; every sender that is not hosted is ended.
      same sender_dependent_default_transport_maps "texthash:$c/sender_routes"
      while read -r key program; do
        case "$key $program" in *"@sender.mailbox.invalid DUNNO"|*"@sender.mailbox.invalid retry:4.2.1 "*|"@sender.mailbox.invalid error:5.1.8 "*) ;; *) echo "sender_routes: $key goes to $program"; exit 1 ;; esac
      done <"$c/sender_routes"
      # The postmaster of the server, three cases: a mailbox (it is renamed to its internal address like any other and
      # nothing is discarded); none, and the name of the server is hosted (the transport does not ask its own table
      # for an address of an alias domain, so it is renamed to the one address that is discarded, and refused when a
      # client writes it with its domain); or none, and the name is not hosted (it is discarded by its own address).
      postmaster="postmaster@$(postconf -c "$c" -hx myhostname)"
      renamed=$(postmap -c "$c" -q "$postmaster" "texthash:$c/virtual_aliases" || true)
      if [ -n "$renamed" ] && [ "$(postmap -c "$c" -q "$renamed" "texthash:$c/virtual_mailboxes")" = hosted ]; then
        ! grep -q " discard:" "$c/own_addresses" || { echo "the postmaster of the server is a mailbox and something is discarded"; exit 1; }
        echo "the postmaster of the server is a mailbox" >/tmp/postmaster
      else
        if [ "$(postmap -c "$c" -q "${postmaster#*@}" "texthash:$c/virtual_domains")" = hosted ]; then
          [ "$renamed" = discarded@mailbox.invalid ] || { echo "the postmaster of the server is in a hosted domain, is no mailbox and would be returned"; exit 1; }
          [ "$(postmap -c "$c" -q "$postmaster" "texthash:$c/held_recipients")" = "550 5.1.1 No such address" ] || { echo "the postmaster of the server is discarded when a client writes it with its domain"; exit 1; }
        else
          [ -z "$renamed" ] || { echo "the postmaster of the server is renamed to $renamed"; exit 1; }
        fi
        [ "$(postmap -c "$c" -q "${renamed:-$postmaster}" "texthash:$c/own_addresses" | cut -d: -f1)" = discard ] || { echo "the postmaster of the server is no mailbox and is not discarded"; exit 1; }
        echo "the postmaster of the server has no mailbox and is discarded" >/tmp/postmaster
      fi
      # A message is bound to its mailbox (PRD 0093, piece 8c-21): a hosted domain only renames, the one domain that
      # is delivered is the internal one, every address is renamed to an internal address that is delivered, and the
      # internal form is refused to senders and recipients before any other rule, on both listeners.
      same virtual_mailbox_domains mailbox.invalid; same virtual_alias_domains "sender.mailbox.invalid, texthash:$c/virtual_domains"
      closed="check_sender_access texthash:$c/closed_addresses, check_recipient_access texthash:$c/closed_addresses, "
      case "$(postconf -c "$c" -hx smtpd_recipient_restrictions)" in "$closed"*) ;; *) echo "the inbound listener does not begin by refusing the internal form"; exit 1 ;; esac
      case "$(postconf -c "$c" -Phx 2587/inet/smtpd_recipient_restrictions)" in "$closed"*) ;; *) echo "the submission listener does not begin by refusing the internal form"; exit 1 ;; esac
      [ "$(postmap -c "$c" -q mailbox.invalid "texthash:$c/closed_addresses")" = "550 5.1.1 No such address" ] || { echo "the internal domain is not refused"; exit 1; }
      [ "$(postmap -c "$c" -q sender.mailbox.invalid "texthash:$c/closed_addresses")" = "550 5.1.1 No such address" ] || { echo "the domain of the senders is not refused"; exit 1; }
      [ -z "$(postmap -c "$c" -q mailbox.invalid "texthash:$c/virtual_domains")" ] || { echo "the internal domain is hosted"; exit 1; }
      while read -r address internal; do
        [ "$address $internal" != "$postmaster discarded@mailbox.invalid" ] || continue   # judged above
        case "$address" in *@sender.mailbox.invalid)   # a return to a sender: the same mailbox by its other name
          [ "${address%@*}@mailbox.invalid" = "$internal" ] || { echo "a return to $address goes to $internal"; exit 1; }
          continue ;;
        esac
        case "$internal" in *@mailbox.invalid) ;; *) echo "$address is renamed to $internal"; exit 1 ;; esac
        [ "$(postmap -c "$c" -q "$internal" "texthash:$c/virtual_mailboxes")" = hosted ] || { echo "$address is renamed to $internal, which is not delivered"; exit 1; }
        [ -z "$(postmap -c "$c" -q "$address" "texthash:$c/virtual_mailboxes")" ] || { echo "$address is delivered by its address"; exit 1; }
        [ "$(postmap -c "$c" -q "${address#*@}" "texthash:$c/virtual_domains")" = hosted ] || { echo "$address is in no hosted domain"; exit 1; }
      done <"$c/virtual_aliases"
      [ "$(grep -v " discarded@mailbox\.invalid$" "$c/virtual_aliases" | grep -v -c "^[^ ]*@sender\.mailbox\.invalid " || true)" = "$(wc -l <"$c/virtual_mailboxes")" ] || { echo "not every delivered mailbox has one address"; exit 1; }
      # The transport asks the generic tables for the recipient and the headers as well as the sender: none of them holds a
      # name that is delivered, so the store is asked for the mailbox and never for the address (piece 8c-31).
      same smtp_generic_maps "texthash:$c/internal_senders"; same lmtp_generic_maps "texthash:$c/internal_senders"
      while read -r mailbox hosted; do
        [ -z "$(postmap -c "$c" -q "$mailbox" "texthash:$c/internal_senders")" ] || { echo "the recipient $mailbox is written as an address on its way to the store"; exit 1; }
      done <"$c/virtual_mailboxes"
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
  if grep -q '^dkim_signing {' "$tree/rspamd/rspamd.conf"; then expected="dkim dkim_signing dmarc regexp "; else expected="dkim dmarc regexp "; fi
  if grep -q '^settings {' "$tree/rspamd/rspamd.conf"; then expected+="settings "; fi
  expected+="spf "
  [ "$enabled" = "$expected" ] || fail "$name: Rspamd enables \"$enabled\", the template turns on \"$expected\""
  for off in rbl fuzzy_check gpt url_redirector external_services history_redis; do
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
# ---- Bound: a message is delivered to the mailbox it was taken for, or to nobody (PRD 0093, piece 8c-21; the review
# of pull request 56, "Queued deliveries can cross a mailbox ownership boundary on address reuse").
# The pinned transport and store run with the two-organizations revision, then with address-reused: the same
# installation after the first organization's mailboxes and its domain are gone and the second organization hosts
# example.test with a new mailbox for olivia@example.test. Three containers share one loopback interface and have no
# other network. The one change to the rendered files is that the four lines that name the filter are taken out of
# main.cf (the transport defers everything while the filter is away, and the filter needs a resolver); the test fails
# if anything else differs.
first=$fixtures/two-organizations/expected
second=$fixtures/address-reused/expected
third=$fixtures/hosted-name/expected
[ -d "$second/postfix" ] || fail "bound: there is no address-reused fixture"
old=$(sed -n 's/^olivia@example\.test //p' "$first/postfix/virtual_aliases")
new=$(sed -n 's/^olivia@example\.test //p' "$second/postfix/virtual_aliases")
liam=$(sed -n 's/^liam@example\.test //p' "$first/postfix/virtual_aliases")
noah=$(sed -n 's/^noah@second\.test //p' "$first/postfix/virtual_aliases")
[ -n "$old" ] && [ -n "$new" ] && [ "$old" != "$new" ] || fail "bound: the two fixtures do not give olivia@example.test to two mailboxes"
bd=$work/bound
mkdir -p "$bd/first" "$bd/second" "$bd/third" "$bd/store"
for name in first second third; do
  case $name in first) tree=$first ;; second) tree=$second ;; third) tree=$third ;; esac
  cp -r "$tree/postfix" "$bd/$name/postfix"
  grep -v -E '^(smtpd_milters|non_smtpd_milters|milter_protocol|milter_default_action) = ' "$tree/postfix/main.cf" >"$bd/$name/postfix/main.cf"
  [ "$(diff "$tree/postfix/main.cf" "$bd/$name/postfix/main.cf" | grep -c '^[<>]')" = 4 ] || fail "bound: the filter's four lines are not all that differs from the rendered main.cf"
done
cp -r "$first/dovecot" "$bd/store/dovecot"
chmod -R a+rX "$bd"
docker volume create "$run-mail" >/dev/null
docker run --rm --network none --user 0:0 -v "$run-mail:/srv/vmail" "$python" chown 1000:1000 /srv/vmail
# The loopback interface the three share, with the names the rendered files call the store and the transport by.
docker run -d --rm --platform "$platform" --name "$run-loopback" --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  --add-host dovecot:127.0.0.1 --add-host postfix:127.0.0.1 "$python" sleep 900 >/dev/null
shared=(--platform "$platform" --network "container:$run-loopback" --read-only --cap-drop ALL --security-opt no-new-privileges:true --tmpfs /tmp:size=16m,mode=1777)
store_up() {
  docker run -d --rm "${shared[@]}" --name "$run-dovecot" --user 1000:1000 --tmpfs /run:size=16m,mode=0750,uid=1000,gid=1000 \
    -v "$bd/store:/revision/current:ro" -v "$run-mail:/srv/vmail" -v "$work/secrets/tls:/secrets/tls:ro" --entrypoint /dovecot/sbin/dovecot "$dovecot" \
    -F -c /revision/current/dovecot/dovecot.conf >/dev/null
}
transport_up() {
  docker run -d --rm "${shared[@]}" --name "$run-postfix" --user 0:0 --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add SETGID --cap-add SETUID \
    --tmpfs /var/lib/postfix:size=32m,mode=0700,uid=995,gid=995 --tmpfs /var/spool/postfix:size=64m --tmpfs /revision:size=16m \
    -v "$bd:/bound:ro" -v "$work/secrets/tls:/secrets/tls:ro" "$postfix" sh -euc '
      mkdir -p /revision/current && cp -r /bound/first/postfix /revision/current/postfix && chmod -R go-w /revision/current/postfix
      exec postfix -c /revision/current/postfix start-fg' >/dev/null
}
transport_up
store_up
# One session: bound PORT SENDER SUBJECT RECIPIENT... [--auth USER PASSWORD], the transport's answers one to a line.
bound() {
  docker run --rm "${shared[@]}" --user "$(id -u):$(id -g)" -v "$PWD/tests/engine/bound.py:/bound.py:ro" "$python" python -I -B /bound.py "$@"
}
# Where a message with this subject is, among all mailboxes: its directories below the mail volume, one to a line.
held() {
  docker run --rm --network none --user 1000:1000 --read-only -v "$run-mail:/srv/vmail:ro" "$python" \
    sh -c 'grep -rl -F -x -- "Subject: $0" /srv/vmail 2>/dev/null | sed "s|^/srv/vmail/||; s|/[^/]*$||" | grep -E "/(new|cur)$" | sort' "$1"
}
# The text of the stored messages with this subject.
stored() { docker run --rm --network none --user 1000:1000 --read-only -v "$run-mail:/srv/vmail:ro" "$python" sh -c 'cat $(grep -rl -F -x -- "Subject: $0" /srv/vmail | grep -E "/(new|cur)/")' "$1" | tr -d '\r'; }
queue() { docker exec "$run-postfix" postqueue -c /revision/current/postfix -j; }
# What reads a log below reads all of it (no "grep -q"): one that stops at its line ends the program before it, and with
# "pipefail" the line then counts as not there.
transport_log() { docker logs "$run-postfix" 2>&1; }
answer() { # answer TEXT STEP WANTED WHAT: the session has the line "STEP WANTED"
  grep -q -x -F -- "$2 $3" <<<"$1" || { echo "$1" >&2; transport_log | tail -20 >&2; fail "bound: $4 (wanted \"$2 $3\")"; }
}
for _ in $(seq 60); do bound 2525 billing@peer.test bound-ready liam@example.test 2>/dev/null | grep -q -x 'DATA 250' && break; sleep 1; done
for _ in $(seq 40); do [ -n "$(held bound-ready)" ] && break; sleep 0.5; done
[ "$(held bound-ready | sort -u)" = "org-first/${liam%@*}/mail/new" ] || { transport_log | tail -20 >&2; docker logs "$run-dovecot" 2>&1 | tail -20 >&2; fail "bound: the transport and the store did not deliver a first message ($(held bound-ready))"; }

# 1. A delivery under the internal address runs as the address: the organization's list of the recipient's own domain
# is applied (seller@shop.test is on the first organization's list only), and the stored message names neither form.
out=$(bound 2525 seller@shop.test bound-levels olivia@example.test noah@second.test)
answer "$out" "RCPT olivia@example.test" 250 "a hosted address was not taken"; answer "$out" DATA 250 "the message was not taken"
for _ in $(seq 40); do [ "$(held bound-levels | wc -l)" = 2 ] && break; sleep 0.5; done
[ "$(held bound-levels)" = "$(printf '%s\n%s' "org-first/${old%@*}/mail/.Junk/cur" "org-second/${noah%@*}/mail/new")" ] \
  || { docker logs "$run-dovecot" 2>&1 | tail -20 >&2; fail "bound: a blocked sender's mail was not filed by the recipient's own lists when it was delivered under the internal address: $(held bound-levels | tr '\n' ' ')"; }
if docker run --rm --network none --user 1000:1000 --read-only -v "$run-mail:/srv/vmail:ro" "$python" grep -rl -e 'mailbox\.invalid' -e '^Delivered-To:' /srv/vmail/org-first /srv/vmail/org-second >&2; then
  fail "bound: a stored message names an internal address or carries a delivery address"
fi

# A member's message is held and delivered under the mailbox that signed in, and arrives with the member's address.
out=$(bound 2587 noah@second.test bound-between-members liam@example.test --auth noah@second.test synthetic-credential-noah)
answer "$out" DATA 250 "a member's message to a hosted address was not taken"
for _ in $(seq 40); do [ -n "$(held bound-between-members)" ] && break; sleep 0.5; done
grep -q -x 'Return-Path: <noah@second.test>' <<<"$(stored bound-between-members)" || { stored bound-between-members >&2; fail "bound: a member's message does not arrive with the member's address as its sender"; }

# 2. The internal form is nobody's: not a recipient and not a sender from outside, not a recipient, a sender or a
# sign-in for a member. A hosted address that names no mailbox is refused where it is asked for.
out=$(bound 2525 billing@peer.test bound-closed "$old" x@mailbox.invalid nobody@example.test olivia@example.test)
answer "$out" "RCPT $old" 550 "a mailbox's internal address was taken as a recipient from outside"
answer "$out" "RCPT x@mailbox.invalid" 550 "an address of the internal domain was taken as a recipient from outside"
answer "$out" "RCPT nobody@example.test" 550 "a hosted address that names no mailbox was taken"
answer "$out" "RCPT olivia@example.test" 250 "a hosted address was not taken"
out=$(bound 2525 "$old" bound-closed-sender olivia@example.test)
answer "$out" "RCPT olivia@example.test" 550 "a mailbox's internal address was taken as a sender from outside"
credential=synthetic-credential-noah
out=$(bound 2587 noah@second.test bound-closed-member "$old" olivia@example.test --auth noah@second.test "$credential")
answer "$out" AUTH 235 "the member could not sign in"
answer "$out" "RCPT $old" 550 "a mailbox's internal address was taken as a recipient from a signed-in member"
answer "$out" "RCPT olivia@example.test" 250 "a member could not send to a hosted address"
out=$(bound 2587 "$noah" bound-closed-member-sender olivia@example.test --auth noah@second.test "$credential")
answer "$out" "RCPT olivia@example.test" 550 "a member sent from the internal address of the own mailbox"
out=$(bound 2587 noah@second.test bound-closed-sign-in olivia@example.test --auth "$noah" "$credential")
answer "$out" AUTH 535 "the internal address of a mailbox signs in"
sleep 2
[ -z "$(held bound-closed-sender)$(held bound-closed-member-sender)$(held bound-closed-sign-in)" ] || fail "bound: a refused session left a message"

# The generic tables write an internal sender as the address as a message leaves, in the headers too. So a header that
# names a mailbox by an internal address, in any form the transport reads as one, is refused (piece 8c-31): it would
# reach the reader as the member's address, after the filter has judged the message.
forged=$(docker run --rm "${shared[@]}" --user "$(id -u):$(id -g)" -v "$PWD/tests/engine/bound_headers.py:/bound_headers.py:ro" "$python" python -I -B /bound_headers.py "${liam%@*}" liam@example.test) \
  || { echo "$forged" >&2; fail "bound: the messages with an internal address in a header could not be sent"; }
grep -q -x 'REFUSED \([0-9]*\) of \1' <<<"$forged" || { echo "$forged" >&2; fail "bound: a message whose header names a mailbox by an internal address was taken"; }
[ -z "$(held bound-forged)" ] || fail "bound: a message with an internal address in a header was stored"
# The list of the refused headers is right for the pinned transport only. So every word of its own programs is sent as a
# header with an internal sender: each arrives as it was written, but for the ones the transport drops. A header that a
# later version rewrites fails here, and one that is listed and gone from the programs as well.
docker exec "$run-postfix" sh -c "grep -rahoE '[A-Za-z][A-Za-z0-9-]+' /usr/lib/postfix | sort -u" >"$bd/words"
[ "$(docker exec "$run-postfix" postmap -c /revision/current/postfix -q "${liam%@*}@sender.mailbox.invalid" texthash:/revision/current/postfix/internal_senders)" = liam@example.test ] || fail "bound: the sweep's sender is not one the transport rewrites"
swept=$(docker run --rm -i "${shared[@]}" --user "$(id -u):$(id -g)" -v "$PWD/tests/engine/bound_headers.py:/bound_headers.py:ro" "$python" python -I -B /bound_headers.py --sweep "${liam%@*}" liam@example.test <"$bd/words") \
  || { echo "$swept" | tail -5 >&2; fail "bound: the words of the transport could not be sent as headers"; }
messages=$(sed -n 's/^MESSAGES //p' <<<"$swept")
for _ in $(seq 60); do [ "$(held bound-swept | wc -l)" = "$messages" ] && break; sleep 0.5; done
[ "$(held bound-swept | wc -l)" = "$messages" ] || fail "bound: of $messages messages with the words of the transport $(held bound-swept | wc -l) arrived"
sed -n 's/^SWEPT //p' <<<"$swept" | LC_ALL=C sort >"$bd/sent"
stored bound-swept | sed -n "s/^\([A-Za-z0-9-]*\): <${liam%@*}@sender\.mailbox\.invalid>$/\1/p" | tr 'A-Z' 'a-z' | LC_ALL=C sort -u >"$bd/kept"
[ "$(LC_ALL=C comm -23 "$bd/sent" "$bd/kept" | tr '\n' ' ')" = "bcc content-length resent-bcc return-path " ] \
  || { LC_ALL=C comm -23 "$bd/sent" "$bd/kept" >&2; fail "bound: the transport rewrites or drops other headers than the ones Mail knows"; }
grep -q -x 'MENTIONED 250' <<<"$forged" || { echo "$forged" >&2; fail "bound: a message that names an internal address in its subject, a reference and a file's name was not taken"; }
for _ in $(seq 40); do [ -n "$(held "bound-mentioned <${liam%@*}@sender.mailbox.invalid>")" ] && break; sleep 0.5; done
[ "$(stored "bound-mentioned <${liam%@*}@sender.mailbox.invalid>" | grep -c -F "<${liam%@*}@sender.mailbox.invalid>")" = 3 ] || fail "bound: an internal address in a subject or a reference was changed on its way"
grep -q -x 'ENCLOSED 250' <<<"$forged" || { echo "$forged" >&2; fail "bound: a message that encloses a return was not taken"; }

# A member asks to be told of a delivery to another organization's member. The report names the recipient by the address.
out=$(bound 2587 noah@second.test bound-told liam@example.test --told --auth noah@second.test synthetic-credential-noah)
answer "$out" DATA 250 "a member's message with a request for a report was not taken"
report='Successful Mail Delivery Report'
identifier='[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'
for _ in $(seq 40); do [ -n "$(held "$report")" ] && break; sleep 0.5; done
[ "$(held "$report")" = "org-second/${noah%@*}/mail/new" ] || { transport_log | tail -20 >&2; fail "bound: the report of a delivery is not in the mailbox of the member who asked for it, and nowhere else: $(held "$report" | tr '\n' ' ')"; }
told_of=$(stored "$report")
if grep -q -F "${liam%@*}" <<<"$told_of"; then echo "$told_of" >&2; fail "bound: the report of a delivery names another organization's mailbox by its identifier"; fi
if grep -q -E "$identifier" <<<"$told_of"; then echo "$told_of" >&2; fail "bound: the report of a delivery names a mailbox by its identifier"; fi
grep -q -x 'X-Postfix-Sender: rfc822; mailbox@sender.mailbox.invalid' <<<"$told_of" || { echo "$told_of" >&2; fail "bound: the report of a delivery is not written anew where it named the sender's mailbox"; }
grep -q -x 'Final-Recipient: rfc822; liam@example.test' <<<"$told_of" || { echo "$told_of" >&2; fail "bound: the report of a delivery does not name the recipient by the address"; }

# Two members send to another server, which is not found here, so both messages wait: one of the first holder of
# olivia@example.test, one of a mailbox that stays. Whoever is to hear of their failure is the mailbox that signed in.
credential=synthetic-credential-olivia
out=$(bound 2587 olivia@example.test bound-sent-by-the-first-holder someone@peer.test --auth olivia@example.test "$credential")
answer "$out" AUTH 235 "the first holder could not sign in"; answer "$out" DATA 250 "the first holder's message to another server was not taken"
out=$(bound 2587 noah@second.test bound-sent-by-one-who-stays someone-else@peer.test --auth noah@second.test synthetic-credential-noah)
answer "$out" DATA 250 "a member's message to another server was not taken"
for _ in $(seq 60); do [ "$(queue | grep -c -E '"address": "someone(-else)?@peer.test", "delay_reason"')" = 2 ] && break; sleep 0.5; done
waiting=$(queue)
for sender in "$old" "$noah"; do   # the identifiers of the two mailboxes
  grep -q -F "\"sender\": \"${sender%@*}@sender.mailbox.invalid\"" <<<"$waiting" || { echo "$waiting" >&2; fail "bound: a message a member sent waits under the address, not under the mailbox that signed in ($sender)"; }
done

# 3. The store is away. The transport takes two messages for the first holder of olivia@example.test and keeps them,
# under the mailbox's internal address. (The second has a hosted address that names no mailbox as its sender.)
docker rm -f "$run-dovecot" >/dev/null
# First a delivery that begins now and names its recipient after the address has changed hands: something takes the
# transport's one connection and passes it on to the store once that is back.
docker run -d "${shared[@]}" --name "$run-slow" --user "$(id -u):$(id -g)" -v "$PWD/tests/engine/bound_slow.py:/bound_slow.py:ro" "$python" python -I -B /bound_slow.py >/dev/null
for _ in $(seq 40); do docker logs "$run-slow" 2>&1 | grep -x LISTENING >/dev/null && break; sleep 0.25; done
out=$(bound 2525 billing@peer.test bound-open-delivery olivia@example.test)
answer "$out" DATA 250 "the transport did not take mail while a delivery was slow"
for _ in $(seq 60); do docker logs "$run-slow" 2>&1 | grep -x ACCEPTED >/dev/null && break; sleep 0.25; done
docker logs "$run-slow" 2>&1 | grep -x ACCEPTED >/dev/null || { transport_log | tail -20 >&2; fail "bound: the transport did not begin the delivery that was to stay open"; }
out=$(bound 2525 billing@peer.test bound-first-holder olivia@example.test)
answer "$out" DATA 250 "the transport did not take mail while the store was away"
out=$(bound 2525 ghost@example.test bound-first-holder-ghost olivia@example.test)
answer "$out" DATA 250 "the transport did not take mail while the store was away"
for _ in $(seq 60); do [ "$(queue | grep -c -F "\"address\": \"$old\", \"delay_reason\"")" = 2 ] && break; sleep 0.5; done
waiting=$(queue)
[ "$(grep -c -F "\"orig_address\": \"olivia@example.test\", \"address\": \"$old\"" <<<"$waiting")" = 3 ] \
  || { echo "$waiting" >&2; transport_log | tail -20 >&2; fail "bound: what the transport holds for olivia@example.test does not name the mailbox it was taken for ($old)"; }
if grep -q -F '"address": "olivia@example.test"' <<<"$waiting"; then echo "$waiting" >&2; fail "bound: the transport holds a recipient by its address"; fi

# 4. The mailbox is removed and the address is another organization's: the second revision, on both programs. The
# store comes back and the transport tries again at once.
rm -rf "$bd/store/dovecot" && cp -r "$second/dovecot" "$bd/store/dovecot" && chmod -R a+rX "$bd/store"
docker exec "$run-postfix" sh -euc '
  rm -rf /revision/current/postfix && cp -r /bound/second/postfix /revision/current/postfix && chmod -R go-w /revision/current/postfix
  postfix -c /revision/current/postfix reload >/dev/null 2>&1'
store_up
returned() { [ "$(transport_log | grep -F "to=<$old>, orig_to=<olivia@example.test>" | grep -c "status=bounced (host dovecot\[127.0.0.1\] said: 550 5.1.1 <mailbox@mailbox.invalid> User doesn")" = 3 ]; }
for i in $(seq 120); do
  returned && break
  if [ $((i % 10)) = 1 ]; then docker exec "$run-postfix" postkick -c /revision/current/postfix public qmgr DFA >/dev/null 2>&1 || true; fi
  sleep 0.5
done
returned || { transport_log | tail -30 >&2; queue >&2; docker logs "$run-slow" >&2; fail "bound: the three messages taken for the removed mailbox were not returned on the store's refusal of its identifier"; }
# What the container wrote reaches its log a moment after the transport has logged the answer to it.
for _ in $(seq 40); do docker logs "$run-slow" 2>&1 | grep -F -x "> RCPT TO:<$old>" >/dev/null && break; sleep 0.25; done
docker logs "$run-slow" 2>&1 | grep -F -x "> RCPT TO:<$old>" >/dev/null || { docker logs "$run-slow" >&2; fail "bound: a delivery that was open while the address changed hands does not name the mailbox to the store"; }
# Two of the three came from another server, which is not found here, so their returns wait. An outsider reads in them that
# olivia@example.test could not be reached, and no mailbox's identifier (piece 8d-6). Every folded line goes on from a header.
notices() { docker exec "$run-postfix" sh -c 'for file in $(find /var/spool/postfix/incoming /var/spool/postfix/active /var/spool/postfix/deferred -type f); do postcat -c /revision/current/postfix -h -b "$file" 2>/dev/null | grep -q -x "To: billing@peer.test" && postcat -c /revision/current/postfix -h -b "$file"; done; true'; }
# The queue manager was started again while the first of them was being delivered and passes it over until it looks once
# more, so it is asked to. It moves a file as it tries again: the reading that is judged is one that found both.
for i in $(seq 120); do
  outside=$(notices); [ "$(grep -c -x 'To: billing@peer.test' <<<"$outside")" = 2 ] && break
  if [ $((i % 10)) = 1 ]; then docker exec "$run-postfix" postkick -c /revision/current/postfix public qmgr IDFA >/dev/null 2>&1 || true; fi
  sleep 0.5
done
[ "$(grep -c -x 'Final-Recipient: rfc822; mailbox@mailbox.invalid' <<<"$outside")" = 2 ] && [ "$(grep -c -x 'Original-Recipient: rfc822;olivia@example.test' <<<"$outside")" = 2 ] \
  || { echo "$outside" >&2; fail "bound: the returns to the outsider do not name the address and hide the mailbox"; }
if grep -q -E "$identifier" <<<"$outside"; then echo "$outside" >&2; fail "bound: a return to an outsider names a mailbox by its identifier"; fi
reports=$(docker run --rm -i --network none "$python" python -I -c '
import email, sys
for text in sys.stdin.read().split("Received: by mail.example.test")[1:]:
    text = email.message_from_string("Received: by mail.example.test" + text)
    part = [part for part in text.walk() if part.get_content_type() == "message/delivery-status"][0]
    fields = part.get_payload()[1]
    print(fields["Status"], " ".join(fields["Diagnostic-Code"].split()), len(fields.defects) + len(fields.get_payload() or ""))' <<<"$outside")
[ "$(grep -c -x "5.1.1 smtp; 550 5.1.1 <mailbox@mailbox.invalid> User doesn't exist: mailbox@mailbox.invalid 0" <<<"$reports")" = 2 ] || { echo "$reports" >&2; echo "$outside" >&2; fail "bound: a program can not read the return to the outsider"; }
# A hosted address that was not renamed (the sender of the second message, to which its return is addressed) has no
# delivery at all: the transport returns it itself and the store is not asked.
unrenamed() { transport_log | grep -F 'to=<ghost@example.test>' | grep 'status=bounced (User unknown in virtual alias table)' >/dev/null; }
for _ in $(seq 40); do unrenamed && break; sleep 0.5; done
unrenamed || { transport_log | tail -30 >&2; fail "bound: a recipient of a hosted domain that names no mailbox was not returned by the transport itself"; }
if transport_log | grep -F 'to=<ghost@example.test>' | grep 'relay=dovecot' >/dev/null; then fail "bound: the store was asked for a recipient by its address"; fi

# The two messages to another server come back now: the transport gives them up at its next attempt (the days it would
# wait are the one thing changed). What tells of the first is for the mailbox that signed in, which is gone, so nobody
# gets it, least of all the new holder of the address. What tells of the second reaches the mailbox that sent it.
docker exec "$run-postfix" sh -euc '
  postconf -c /revision/current/postfix -e maximal_queue_lifetime=0
  postfix -c /revision/current/postfix reload >/dev/null 2>&1'
for i in $(seq 120); do
  [ -n "$(queue)" ] || break
  if [ $((i % 10)) = 1 ]; then docker exec "$run-postfix" postkick -c /revision/current/postfix public qmgr DFA >/dev/null 2>&1 || true; fi
  sleep 0.5
done
[ -z "$(queue)" ] || { queue >&2; fail "bound: the messages to another server are still waiting"; }
told='Undelivered Mail Returned to Sender'
for _ in $(seq 40); do [ -n "$(held "$told")" ] && break; sleep 0.5; done
[ "$(held "$told")" = "org-second/${noah%@*}/mail/new" ] \
  || { transport_log | tail -30 >&2; fail "bound: what the transport says of members' failed messages is not in the mailbox of the one sender that is left, and nowhere else: $(held "$told" | tr '\n' ' ')"; }
grep -q -x 'To: noah@second.test' <<<"$(stored "$told")" || { stored "$told" >&2; fail "bound: a return is not addressed to the member by the address"; }

# 5. The new holder gets mail from now on and nothing from before; nobody holds the two messages.
out=$(bound 2525 billing@peer.test bound-new-holder olivia@example.test)
answer "$out" DATA 250 "mail for the new holder was not taken"
for _ in $(seq 40); do [ -n "$(held bound-new-holder)" ] && break; sleep 0.5; done
[ "$(held bound-new-holder)" = "org-second/${new%@*}/mail/new" ] || { transport_log | tail -20 >&2; fail "bound: mail for the new holder is not in the new mailbox ($(held bound-new-holder))"; }
sleep 2
[ -z "$(held bound-first-holder)$(held bound-first-holder-ghost)$(held bound-open-delivery)" ] || fail "bound: mail taken for the first holder of the address is in a mailbox: $(held bound-first-holder | tr '\n' ' ')"
count=$(docker run --rm --network none --user 1000:1000 --read-only -v "$run-mail:/srv/vmail:ro" "$python" sh -c 'find "/srv/vmail/org-second/$0/mail" -type f -path "*/new/*" -o -type f -path "*/cur/*" | wc -l' "${new%@*}")
[ "$count" = 1 ] || fail "bound: the new mailbox holds $count messages, not the one sent to its holder"

# 6. The server's own name is a hosted domain and "postmaster" is no mailbox of it. Postfix takes "postmaster" without
# a domain before any rule: it is discarded with its line in the log, and never returned to a sender anyone can claim
# to be. Written with the domain it is an address that names no mailbox, and refused.
docker exec "$run-postfix" sh -euc '
  rm -rf /revision/current/postfix && cp -r /bound/third/postfix /revision/current/postfix && chmod -R go-w /revision/current/postfix
  postfix -c /revision/current/postfix reload >/dev/null 2>&1'
for _ in $(seq 40); do bound 2525 billing@peer.test bound-reloaded postmaster@example.test | grep -q -x 'RCPT postmaster@example.test 550' && break; sleep 0.5; done
returns=$(transport_log | grep -c 'postfix/bounce' || true)
out=$(bound 2525 victim@peer.test bound-postmaster postmaster postmaster@example.test)
answer "$out" "RCPT postmaster" 250 "postmaster without a domain was not taken"
answer "$out" "RCPT postmaster@example.test" 550 "the postmaster of a hosted domain, which is no mailbox, was taken"
answer "$out" DATA 250 "the message to postmaster was not taken"
nobody() { transport_log | grep -F 'to=<discarded@mailbox.invalid>, orig_to=<postmaster>, relay=none' | grep 'status=sent (mail for the postmaster of this server has no mailbox yet and is discarded)' >/dev/null; }
for _ in $(seq 40); do nobody && break; sleep 0.5; done
nobody || { transport_log | tail -20 >&2; fail "bound: mail for the postmaster of a hosted server name was not discarded with its line in the log"; }
sleep 2
[ "$(transport_log | grep -c 'postfix/bounce' || true)" = "$returns" ] && [ -z "$(held bound-postmaster)" ] || { transport_log | tail -20 >&2; fail "bound: mail for the postmaster of a hosted server name was returned or stored"; }
docker rm -f "$run-postfix" "$run-dovecot" "$run-slow" "$run-loopback" >/dev/null 2>&1 || true
docker volume rm "$run-mail" >/dev/null
echo "PASS bound: the pinned transport renamed every recipient to its mailbox's internal address when it took the message, and the store filed by the recipient's own lists; 2 messages taken for a mailbox while the store was away were returned when the mailbox was gone and another organization's new mailbox had its address (the store refused the identifier), and are in no mailbox, and so was one whose delivery was open while the address changed hands; the new holder got only mail sent afterwards; a member's message to another server that failed after the member's mailbox was gone was told to nobody, and not to the new holder of the address, and another member's failure reached that member's mailbox; a hosted address that names no mailbox was returned by the transport without asking the store; the internal form was refused as a recipient, a sender, a sign-in and in a header in every form the transport reads as one, from outside and from a signed-in member (without the filter: its four lines taken out of main.cf)"
# ---- Limits (PRD 0093, E-21) and excluded sign-in methods (E-19): tests/engine-a/limits.py against the pinned
# transport and store with the two-organizations revision. The two and the client share one loopback interface and have
# no other network. As in the bound check, the four lines that name the filter are taken out of main.cf and nothing
# else differs. What each limit is, the client is told from the rendered files; the methods it tries are the ones the
# pinned store's inventory holds. About four minutes, most of it waiting for the transport's minute.
limit_of() { sed -n "s/^$2 = //p" "$first/$1"; }
grep -q '^smtpd_client_event_limit_exceptions = ' "$first/postfix/main.cf" && ! limit_of postfix/main.cf smtpd_client_event_limit_exceptions | grep -q '127\.' \
  || fail "limits: the revision does not say that the loopback address, from which this client comes, is counted"
methods=$(sed -n 's/.*"kind": "sasl-mechanism", "id": "\([A-Z0-9-]*\)".*/\1/p' parity/inventory/dovecot.json | grep -v -x PLAIN | tr '\n' ' ')
read -r member credential _ < <(grep -v -e '^#' -e '^[[:space:]]*$' "$fixtures/two-organizations/accounts.txt")
rm -rf "$bd/store/dovecot" && cp -r "$first/dovecot" "$bd/store/dovecot" && chmod -R a+rX "$bd"
docker volume create "$run-mail" >/dev/null
docker run --rm --network none --user 0:0 -v "$run-mail:/srv/vmail" "$python" chown 1000:1000 /srv/vmail
docker run -d --rm --platform "$platform" --name "$run-loopback" --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  --add-host dovecot:127.0.0.1 --add-host postfix:127.0.0.1 "$python" sleep 900 >/dev/null
store_up
transport_up
limits() {
  docker run --rm "${shared[@]}" --user "$(id -u):$(id -g)" -v "$PWD/tests/engine-a:/harness:ro" \
    -e TARGET_SMTP_HOST=127.0.0.1 -e TARGET_SMTP_PORT=2525 -e TARGET_SUBMISSION_HOST=127.0.0.1 -e TARGET_SUBMISSION_PORT=2587 -e TARGET_IMAP_HOST=127.0.0.1 -e TARGET_IMAPS_PORT=10993 \
    -e "MEMBER=$member" -e "MEMBER_CREDENTIAL=$credential" -e "TRIED_METHODS=$methods" -e "LIMIT_SIGN_INS=$(limit_of postfix/main.cf smtpd_client_auth_rate_limit)" \
    -e "LIMIT_CONNECTIONS=$(limit_of postfix/main.cf smtpd_client_connection_rate_limit)" -e "LIMIT_MESSAGES=$(limit_of postfix/main.cf smtpd_client_message_rate_limit)" \
    -e "LIMIT_RECIPIENTS=$(limit_of postfix/main.cf smtpd_client_recipient_rate_limit)" -e "LIMIT_PER_MESSAGE=$(limit_of postfix/main.cf smtpd_recipient_limit)" \
    -e "LIMIT_SIZE=$(limit_of postfix/main.cf message_size_limit)" -e "LIMIT_SESSIONS=$(limit_of dovecot/dovecot.conf mail_max_userip_connections)" \
    "$python" python -I -B /harness/limits.py "$1" >"$work/limits-$1.txt" 2>&1 \
    || { cat "$work/limits-$1.txt" >&2; transport_log | tail -20 >&2; docker logs "$run-dovecot" 2>&1 | tail -20 >&2; fail "limits: the case $1 does not hold"; }
}
for _ in $(seq 60); do bound 2525 billing@peer.test limits-ready "$member" 2>/dev/null | grep -q -x 'DATA 250' && break; sleep 1; done
sleep 61   # the sessions that asked whether it is up are no longer counted
limits limits
echo "PASS limits: each limit of the rendered revision was exceeded by one at the pinned transport and store, taken up to it and refused after it: $(grep -c '^HOLDS' "$work/limits-limits.txt") judgements for the recipients of a message, the recipients, messages and connections of an address in a minute, the size of a message and the sessions of a member (E-21; the count of sign-ins is tests/engine-a/budget.py)"
limits methods
echo "PASS sign-in methods: the pinned transport and store offer PLAIN alone, inside TLS alone, and refuse the $(wc -w <<<"$methods") other methods the store's inventory knows ($(grep -c '^HOLDS' "$work/limits-methods.txt") judgements; E-19)"
docker rm -f "$run-postfix" "$run-dovecot" "$run-slow" "$run-loopback" >/dev/null 2>&1 || true
docker volume rm "$run-mail" >/dev/null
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
# The contract's spam pattern is marked, which files it in Junk, in each form a mail program may send it in, by Mail's
# own rule and at its whole score; not refused in the session. What only looks like it is ordinary mail: a letter less,
# another first letter (the program's own second pattern), or the pattern in the subject alone.
similar() { printf 'From: Sender <billing@peer.test>\r\nTo: <noah@second.test>\r\nSubject: %s\r\nMessage-ID: <%s@peer.test>\r\nDate: Sat, 26 Dec 2026 10:00:00 +0000\r\nMIME-Version: 1.0\r\n%s\r\n\r\n' "$2" "$1" "$3" >"$lk/mail/$1.eml"; cat >>"$lk/mail/$1.eml"; }
echo "<p>Synthetic $pattern</p>" | similar html "Test pattern" 'Content-Type: text/html; charset=utf-8'
echo "Synthetic $pattern" | base64 | similar base64 "Test pattern" $'Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64'
echo "${pattern%X}" | similar short "Test pattern" 'Content-Type: text/plain; charset=utf-8'
echo "Y${pattern#X}" | similar second "Test pattern" 'Content-Type: text/plain; charset=utf-8'
echo "Synthetic." | similar subject "$pattern" 'Content-Type: text/plain; charset=utf-8'
chmod a+r "$lk"/mail/*.eml
for message in pattern html base64 short second subject; do
  got=$(docker exec "$run-rspamd" rspamc -h 127.0.0.1:11333 -t 30 -i 192.0.2.25 --helo mx.peer.test -F billing@peer.test -r noah@second.test "/mail/$message.eml" 2>&1) || true
  case $message in
    pattern | html | base64) { grep -qx 'Action: add header' <<<"$got" && grep -q '^Symbol: FP_TEST_PATTERN (10.00)' <<<"$got" && grep -q '^Score: 10.00 / ' <<<"$got"; } \
      || { echo "$got" >&2; fail "pattern: the filter does not mark the contract's spam pattern ($message) at 10 by Mail's rule"; } ;;
    *) { grep -qx 'Action: no action' <<<"$got" && grep -q '^Score: 0.00 / ' <<<"$got"; } || { echo "$got" >&2; fail "pattern: the filter marks or refuses a message that does not hold the contract's pattern ($message)"; } ;;
  esac
done
# The From field of a member's own message (render::rspamd::from_rule): the pinned filter refuses, with the text the
# transport passes on, every message submitted under a sign-in whose From field is not that mailbox's address alone,
# and no other. Each case is asked for the member; the ones an outsider may send are asked without a sign-in too.
me=olivia@example.test other=noah@example.test cases=0
written() { # written NAME pass|refuse FIELD...: the lines of a message's From fields as they are sent
  local name=$1 expected=$2 got user; shift 2
  { printf '%b\r\n' "$@"; printf 'To: <sender@peer.test>\r\nSubject: From field\r\nMessage-ID: <%s@example.test>\r\nDate: Sun, 27 Dec 2026 10:00:00 +0000\r\n\r\nSynthetic.\r\n' "$name"; } >"$lk/mail/from-$name.eml"
  chmod a+r "$lk/mail/from-$name.eml"
  for user in "$me" ""; do
    got=$(docker exec "$run-rspamd" rspamc -h 127.0.0.1:11333 -t 30 -i 192.0.2.25 --helo mx.peer.test ${user:+-u "$user"} -F "$me" -r sender@peer.test "/mail/from-$name.eml" 2>&1) || true
    if [ "$expected" = refuse ] && [ -n "$user" ]; then
      { grep -qx 'Action: reject' <<<"$got" && grep -qF 'The From address is not the address of the signed-in mailbox' <<<"$got"; } || { echo "$got" >&2; fail "from: the filter does not refuse the member's message ($name)"; }
    else
      { grep -q '^Action: ' <<<"$got" && ! grep -qx 'Action: reject' <<<"$got" && ! grep -qF 'signed-in mailbox' <<<"$got"; } || { echo "$got" >&2; fail "from: the filter refuses a message it should not (${user:-no sign-in}, $name)"; }
    fi
  done
  cases=$((cases + 1))
}
written bare pass "From: $me"
written angle pass "From: <$me>"
written name pass "From: Olivia P. O'Neil-Z <$me>"
written quoted pass "From: \"P, Olivia\" <$me>"
written escaped pass "From: \"Ol\\\\\"ivia\" <$me>"
written encoded pass "From: =?utf-8?B?xZLDsw==?= <$me>"
written utf8 pass "From: \xc5\x92livia <$me>"
written folded pass "From: \"Olivia\"\r\n <$me>"
written case pass "FROM: Olivia <OLIVIA@Example.TEST>"
written absent pass "X-Synthetic: no From field"
written coworker refuse "From: $other"
written coworker-angle refuse "From: Olivia <$other>"
written stranger refuse "From: <ceo@outside.test>"
written lower-case-name refuse "from: $other"
written folded-coworker refuse "From:\r\n $other"
written two-addresses refuse "From: $me, $other"
written two-addresses-reversed refuse "From: $other, $me"
written two-fields refuse "From: $me" "From: $other"
written two-fields-reversed refuse "From: $other" "From: $me"
written space-before-colon refuse "From : $other"
written both-with-space refuse "From: $me" "From : $other"
written group refuse "From: staff: $other, $me;"
written comment refuse "From: $other ($me)"
written name-is-an-address refuse "From: $other <$me>"
written two-angles refuse "From: <$other> <$me>"
written two-angles-reversed refuse "From: <$me> <$other>"
written encoded-address refuse "From: =?utf-8?Q?noah=40example.test=2C?= <$me>"
written route refuse "From: <@peer.test:$me>"
written longer-local-part refuse "From: x$me"
written longer-domain refuse "From: $me.evil.test"
written dot-is-a-dot refuse "From: olivia@exampleXtest"
docker rm -f "$run-resolver" "$run-rspamd" >/dev/null
echo "PASS from: the pinned filter with the rendered configuration refused, for a signed-in member, each form of a From field that is not the mailbox's own address alone, and took the own address in every ordinary form ($cases cases); without a sign-in it refused none of them"
echo "PASS pattern: the pinned filter with the rendered configuration marks the contract's spam pattern, plain, in HTML and in base64, at 10 (low sensitivity's threshold) by Mail's one rule, and refuses nothing; a pattern a letter short, the program's second pattern and the pattern in a subject are ordinary mail (E-2, E-12)"
echo "PASS lookups: with the resolver answering, the pinned filter passes the peer's mail and marks mail of a zone whose lookups fail (11 against 6); with the resolver gone it defers both and marks or passes neither (3 messages, each within 6 seconds); with the resolver back it decides as at first"
echo "PASS ${#trees[@]} rendered revisions are accepted by the pinned Postfix, Dovecot and Rspamd, without a network; mail was taken in the bound and limits checks only"
