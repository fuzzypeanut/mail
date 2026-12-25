#!/bin/sh
# Runs inside the Dovecot CE + Pigeonhole oracle with --network none. The image has no coreutils, so only shell
# built-ins, Dovecot programs and the image's own openssl and nc are used. Users, names and paths are synthetic.
#   static  write raw introspection output to /out (no daemon)
#   serve   write a throwaway configuration with a test certificate generated here, then run Dovecot in the foreground
#   probe   (docker exec into the serving container) record what the listeners advertise before and after TLS and login
#   mechanisms  ask the auth service, one candidate name at a time, whether it has that sign-in mechanism
set -eu
o=/out
min=/tmp/inventory-min.conf
probe=/tmp/inventory-probe
minimal() {
  # The two settings every configuration must have, at the oracle's own version; everything else stays at its default.
  dovecot --version | { read -r version _; printf 'dovecot_config_version = %s\ndovecot_storage_version = %s\n' "$version" "$version"; } >"$min"
}

static() {
  dovecot --version >"$o/version.txt"
  dovecot --build-options >"$o/build-options.txt"
  doveconf -a >"$o/doveconf-a.txt" 2>/dev/null
  minimal
  doveconf -c "$min" -a >"$o/doveconf-a-minimal.txt" 2>/dev/null
  doveconf -c "$min" -d >"$o/doveconf-d.txt" 2>/dev/null
  doveadm help >"$o/doveadm-help.txt" 2>&1 || true
  # Usage of every command that the help lists with a|b|c sub-commands (running such a command bare prints its usage).
  doveadm help 2>&1 | while read -r command args; do
    case $args in
      *"|"*) case $command$args in *[!a-z0-9\|-]*) ;; *) doveadm "$command" >"$o/doveadm-usage-$command.txt" 2>&1 || true ;; esac ;;
    esac
  done
  doveadm dump -t inventory-no-such-type /tmp >"$o/doveadm-dump-types.txt" 2>&1 || true

  export USER=fixture HOME=/tmp/fixture
  printf 'a CAPABILITY\r\na LOGOUT\r\n' | doveadm exec imap -o mail_path=/tmp/fixture/Maildir >"$o/imap.txt" 2>/dev/null
  printf 'CAPA\r\nQUIT\r\n' | doveadm exec pop3 -o mail_path=/tmp/fixture/Maildir >"$o/pop3.txt" 2>/dev/null
  printf 'CAPABILITY\r\nLOGOUT\r\n' | doveadm exec managesieve -o mail_path=/tmp/fixture/Maildir >"$o/managesieve.txt" 2>/dev/null

  # Every installed mail plug-in, in file order, is kept if a pre-authenticated IMAP session still starts with it added.
  # The same is done for the Sieve plug-ins with a ManageSieve session under the image's packaged configuration.
  loaded=
  for file in /dovecot/lib/dovecot/modules/lib*_plugin.so; do
    name=${file##*/lib}; name=${name%_plugin.so}; name=${name#*_}
    reply=$(printf 'a LOGOUT\r\n' | doveadm -c "$min" exec imap -o mail_driver=maildir -o mail_path=/tmp/fixture/Maildir \
      -o "mail_plugins=$loaded $name" 2>/dev/null) || true
    case $reply in *"a OK"*) loaded="$loaded $name"; echo "loaded $name" ;; *) echo "skipped $name" ;; esac
  done >"$o/imap-plugins.txt"
  printf 'a CAPABILITY\r\na LOGOUT\r\n' | doveadm -c "$min" exec imap -o mail_driver=maildir \
    -o mail_path=/tmp/fixture/Maildir -o "mail_plugins=$loaded" >"$o/imap-all-plugins.txt" 2>/dev/null
  sieve_plugins=
  for file in /dovecot/lib/dovecot/modules/sieve/lib*_plugin.so; do
    name=${file##*/lib}; name=${name%_plugin.so}; name=${name#*_}
    reply=$(printf 'CAPABILITY\r\nLOGOUT\r\n' | doveadm exec managesieve -o mail_path=/tmp/fixture/Maildir \
      -o "sieve_plugins=$sieve_plugins $name" 2>/dev/null) || true
    case $reply in *'"SIEVE"'*) sieve_plugins="$sieve_plugins $name"; echo "loaded $name" ;; *) echo "skipped $name" ;; esac
  done >"$o/sieve-plugins.txt"
  printf 'CAPABILITY\r\nLOGOUT\r\n' | doveadm exec managesieve -o mail_path=/tmp/fixture/Maildir \
    -o "sieve_plugins=$sieve_plugins" >"$o/managesieve-all-plugins.txt" 2>/dev/null

  # Candidate names come only from the oracle's own output; the binaries decide. A mail storage driver candidate is a
  # nameless top-level block of doveconf -d or the first word of a setting name, with the loadable plug-ins present.
  { doveconf -c "$min" -d 2>/dev/null | while IFS= read -r line; do
      case $line in [a-z]*" {") name=${line% \{}; case $name in *[!a-z0-9_+-]*) ;; *) echo "$name" ;; esac ;; esac
    done
    doveconf -c "$min" -a 2>/dev/null | while read -r name rest; do
      case $name in [a-z]*) case $name in *[!a-z0-9_]*) ;; *) echo "${name%%_*}" ;; esac ;; esac
    done
  } >/tmp/driver-candidates.txt
  seen=" "
  while read -r name; do
    case $seen in *" $name "*) continue ;; esac
    seen="$seen$name "
    reply=$(printf 'a LOGOUT\r\n' | doveadm -c "$min" exec imap -o "mail_driver=$name" -o "mail_path=/tmp/fixture/$name" \
      -o "mail_plugins=$loaded" 2>&1) || true
    case $reply in *"Unknown mail storage driver"*) echo "unknown $name" ;; *PREAUTH*) echo "known $name" ;; *) echo "failed $name" ;; esac
  done </tmp/driver-candidates.txt >"$o/mail-drivers.txt"
  # A Sieve extension candidate is an underscore-separated word of a sieve_* setting name. The compiler is asked to
  # enable and require it, with the loadable Sieve plug-ins present.
  seen=" "
  doveconf -c "$min" -a 2>/dev/null | while read -r name rest; do
    case $name in sieve_*) ;; *) continue ;; esac
    case $name in *[!a-z0-9_]*) continue ;; esac
    old=$IFS; IFS=_
    # Split on purpose; the name holds only a-z, 0-9 and _.
    # shellcheck disable=SC2086
    set -- $name
    IFS=$old
    for word; do echo "$word"; done
  done >/tmp/sieve-candidates.txt
  while read -r name; do
    case $seen in *" $name "*) continue ;; esac
    seen="$seen$name "
    printf 'require "%s";\n' "$name" >/tmp/candidate.sieve
    if reply=$(sievec -c "$min" -o "sieve_plugins=$sieve_plugins" -x "+$name" /tmp/candidate.sieve /tmp/candidate.svbin 2>&1); then
      case $reply in *"unknown"*) echo "unknown $name" ;; *) echo "known $name" ;; esac
    else
      echo "unknown $name"
    fi
  done </tmp/sieve-candidates.txt >"$o/sieve-candidates.txt"

  # PRD 0093 E-4. Password scheme names, as doveadm lists them.
  doveadm pw -l >"$o/password-schemes.txt" 2>/dev/null
  # A section candidate is a setting name or any leading part of one that ends before an underscore. doveconf is given
  # a configuration with one empty section of that name and decides: taken with a name (also when it then misses a
  # setting such a section must have, or fails a later check after printing the section), taken only without a name, or
  # not a section. One candidate makes doveconf abort on the section name used as a value; that is reported as crashed
  # and nothing is concluded from it. The shell's own notice of the abort is discarded.
  doveconf -c "$min" -a 2>/dev/null | while read -r name rest; do
    case $name in [a-z]*) ;; *) continue ;; esac
    case $name in *[!a-z0-9_]*) continue ;; esac
    old=$IFS; IFS=_
    # Split on purpose; the name holds only a-z, 0-9 and _.
    # shellcheck disable=SC2086
    set -- $name
    IFS=$old
    prefix=
    for word; do prefix=${prefix:+${prefix}_}$word; echo "$prefix"; done
  done >/tmp/section-candidates.txt
  seen=" "
  while read -r name; do
    case $seen in *" $name "*) continue ;; esac
    seen="$seen$name "
    { while IFS= read -r line; do printf '%s\n' "$line"; done <"$min"; printf '%s inventory_probe {\n}\n' "$name"; } >/tmp/section.conf
    status=0
    reply=$(doveconf -c /tmp/section.conf -n 2>&1) || status=$?
    if [ "$status" = 0 ]; then
      echo "named $name"
    elif [ "$status" -gt 128 ]; then
      echo "crashed $name"
    else
      case $reply in
        *"must not have a section name"*) echo "nameless $name" ;;
        *"Named filter $name is required to have "*) echo "named $name" ;;
        *"Unknown section name: $name"* | *"Setting $name cannot be used as a section"* | \
          *"Setting $name cannot have a value for the section"* | *"$name value can't be changed once set"*) echo "unknown $name" ;;
        *"
$name inventory_probe {
"*) echo "named $name" ;;
        *) echo "failed $name" ;;
      esac
    fi
  done </tmp/section-candidates.txt >"$o/section-candidates.txt" 2>/dev/null
}

mechanisms() {
  # Candidates are the upper-case words found in the auth program and its modules (written to /out by the host from the
  # exported image), plus one control name that must come back unknown. The auth service decides: with a name it does not
  # have it stops with "Unknown authentication mechanism"; with one it has, the listener greets, or auth stops for
  # another reason (a mechanism that needs configuration this throwaway instance lacks). The image has no sleep, so nc
  # with a one-second read timeout is the wait. Loopback only, in a container without a network.
  read -r first </etc/dovecot/dovecot.conf
  { while read -r name; do echo "$name"; done <"$o/auth-mechanism-candidates.txt"; echo INVENTORY-NO-SUCH-MECHANISM; } >/tmp/mechanisms.txt
  while read -r name; do
    case $name in "" | *[!A-Z0-9-]*) continue ;; esac
    {
      printf '%s\n' "$first"
      echo '!include /etc/dovecot/dovecot.conf'
      echo 'protocols = imap'
      echo "auth_mechanisms = $name"
      echo "log_path = $probe.log"
    } >"$probe.conf"
    : >"$probe.log"
    verdict=failed
    if USER_PASSWORD='{PLAIN}unused' dovecot -c "$probe.conf" 2>/dev/null; then
      # The login service holds a connection until auth answers, and only then greets with its capabilities.
      for _ in 1 2 3 4 5 6; do
        reply=$(nc -w 1 127.0.0.1 31143 </dev/null 2>/dev/null) || true
        log=
        while IFS= read -r line; do log="$log$line
"; done <"$probe.log"
        case $log in
          *"auth: Fatal: Unknown authentication mechanism '$name'"*) verdict=unknown ;;
          *"auth: Fatal: "*) verdict=known ;;
          *) case $reply in *"[CAPABILITY "*) verdict=known ;; esac ;;
        esac
        [ "$verdict" = failed ] || break
      done
      doveadm -c "$probe.conf" stop >/dev/null 2>&1 || true
      # Wait for the listener to go before the next instance starts.
      while nc -z 127.0.0.1 31143 2>/dev/null; do :; done
    fi
    echo "$verdict $name"
  done </tmp/mechanisms.txt >"$o/auth-mechanisms.txt"
}

serve() {
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=inventory.example.test \
    -keyout /shared/tls.key -out /shared/tls.crt >/dev/null 2>&1
  password=$(openssl rand -hex 16)
  printf '%s\n' "$password" >"$probe.password"
  # The image's packaged configuration, plus POP3, the test certificate and an auth socket for the Postfix oracle. A
  # configuration must begin with dovecot_config_version, so the packaged file's first line is repeated before it.
  {
    read -r first </etc/dovecot/dovecot.conf
    printf '%s\n' "$first"
    echo '!include /etc/dovecot/dovecot.conf'
    echo 'protocols = imap pop3 submission lmtp sieve'
    echo 'ssl_server_cert_file = /shared/tls.crt'
    echo 'ssl_server_key_file = /shared/tls.key'
    echo 'log_path = /tmp/inventory-probe.log'
    echo 'hostname = inventory.example.test'
    echo 'service auth {'
    echo '  unix_listener /shared/auth {'
    echo '    mode = 0666'
    echo '  }'
    echo '}'
  } >"$probe.conf"
  USER_PASSWORD="{PLAIN}$password" exec dovecot -F -c "$probe.conf"
}

probe() {
  read -r password <"$probe.password"
  h=127.0.0.1
  tls() { openssl s_client -quiet "$@" 2>/dev/null || true; }
  printf 'a CAPABILITY\r\nb LOGOUT\r\n' | nc -q 10 $h 31143 >"$o/live-imap-clear.txt" || true
  printf 'a CAPABILITY\r\nb LOGIN fixture %s\r\nc CAPABILITY\r\nd LOGOUT\r\n' "$password" |
    tls -starttls imap -connect $h:31143 >"$o/live-imap-tls.txt"
  printf 'CAPA\r\nQUIT\r\n' | nc -q 10 $h 31110 >"$o/live-pop3-clear.txt" || true
  printf 'CAPA\r\nUSER fixture\r\nPASS %s\r\nCAPA\r\nQUIT\r\n' "$password" |
    tls -starttls pop3 -connect $h:31110 >"$o/live-pop3-tls.txt"
  printf 'EHLO client.example.test\r\nQUIT\r\n' | nc -q 10 $h 31587 >"$o/live-submission-clear.txt" || true
  printf 'EHLO client.example.test\r\nQUIT\r\n' | tls -starttls smtp -connect $h:31587 >"$o/live-submission-tls.txt"
  printf 'LHLO client.example.test\r\nQUIT\r\n' | tls -connect $h:31024 >"$o/live-lmtp-tls.txt"
  printf 'LOGOUT\r\n' | nc -q 10 $h 34190 >"$o/live-managesieve-clear.txt" || true
  printf 'LOGOUT\r\n' | tls -starttls sieve -connect $h:34190 >"$o/live-managesieve-tls.txt"
}

case ${1:-static} in
  static) static ;;
  serve) serve ;;
  probe) probe ;;
  mechanisms) mechanisms ;;
  *) echo "usage: $0 [static|serve|probe|mechanisms]" >&2; exit 2 ;;
esac
