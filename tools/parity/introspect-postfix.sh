#!/bin/bash
# Runs inside the Postfix oracle with --network none and writes raw introspection output to /out. Synthetic names only.
set -euo pipefail
o=/out
pkgs=(postfix postfix-ldap postfix-mongodb postfix-mysql postfix-pcre postfix-pgsql postfix-sqlite)
postconf -h mail_version >"$o/mail_version.txt"
dpkg-query -W -f '${Package} ${Version}\n' "${pkgs[@]}" | sort >"$o/packages.txt"
postconf -d >"$o/postconf-d.txt"
postconf -m >"$o/postconf-m.txt"
postconf -a >"$o/postconf-a.txt"
postconf -A >"$o/postconf-A.txt"
postconf -l >"$o/postconf-l.txt"
postconf -T public-key-algorithms >"$o/postconf-T-public-key-algorithms.txt"
postconf -M >"$o/postconf-M.txt"
postconf -F >"$o/postconf-F.txt"
# Template names only; the template text is not kept.
postconf -t | sed -n 's/^\([a-z_][a-z_]*\) = <<EOF$/\1/p' >"$o/postconf-t-names.txt"
# The packaged master.cf.dist with its commented-out service entries enabled, read back through postconf: a line is
# enabled only if it has the shape of a service entry, or continues one with -o or with pipe(8) attributes.
examples=$(mktemp -d)
: >"$examples/main.cf"
sed -E -e 's/^#([^[:space:]#]+[[:space:]]+(inet|unix|unix-dgram|fifo|pass)[[:space:]]+[yn-][[:space:]])/\1/' \
  -e 's/^#([[:space:]]+-o[[:space:]])/\1/' -e 's/^#([[:space:]]+(flags|user|argv)=)/\1/' \
  /usr/share/postfix/master.cf.dist >"$examples/master.cf"
postconf -c "$examples" -M >"$o/postconf-M-examples.txt" 2>"$o/postconf-M-examples.err"
postconf -c "$examples" -P >"$o/postconf-P-examples.txt" 2>>"$o/postconf-M-examples.err"
rm -rf "$examples"
dpkg -L "${pkgs[@]}" | sort -u | while IFS= read -r f; do if [ -f "$f" ]; then printf '%s\n' "$f"; fi; done >"$o/files.txt"
# EHLO keywords of the default smtpd on loopback, with XCLIENT and XFORWARD authorized for the loopback client.
postconf -e compatibility_level=3.11 myhostname=inventory.example.test mydomain=example.test \
  inet_interfaces=loopback-only inet_protocols=ipv4 alias_maps= alias_database= \
  smtpd_relay_restrictions=reject_unauth_destination \
  smtpd_authorized_xclient_hosts=127.0.0.0/8 smtpd_authorized_xforward_hosts=127.0.0.0/8
postfix start >/dev/null 2>&1
for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/25) 2>/dev/null && break; sleep 0.2; done
exec 3<>/dev/tcp/127.0.0.1/25
IFS= read -r -t 10 _greeting <&3
printf 'EHLO client.example.test\r\n' >&3
while IFS= read -r -t 10 line <&3; do
  line=${line%$'\r'}; printf '%s\n' "$line"
  case $line in "250 "*) break ;; esac
done >"$o/ehlo.txt"
printf 'QUIT\r\n' >&3
exec 3>&-
postfix stop >/dev/null 2>&1 || true
# The same smtpd with TLS and SASL enabled: the test certificate and the auth socket come from the Dovecot oracle
# through /shared (smtpd_sasl_type=dovecot; the Postfix packages carry no Cyrus mechanism plug-in). posttls-finger
# logs the EHLO replies before and after STARTTLS.
postconf -e smtpd_tls_security_level=may 'smtpd_tls_chain_files=/shared/tls.key /shared/tls.crt' \
  smtpd_sasl_auth_enable=yes smtpd_sasl_type=dovecot smtpd_sasl_path=/shared/auth
postfix start >/dev/null 2>&1
for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/25) 2>/dev/null && break; sleep 0.2; done
posttls-finger -t 10 -T 10 -l may -h native -o inet_protocols=ipv4 '[127.0.0.1]:25' >"$o/ehlo-tls.txt" 2>&1 || true
postfix stop >/dev/null 2>&1 || true
# Restriction names (PRD 0093 E-4). Candidates are the words in the smtpd binary itself that begin like a restriction
# name, plus one control name that must come back unknown; smtpd decides. Each candidate is the whole content of its own
# restriction class, reached through a recipient access table, in a session of its own, so nothing a candidate does
# reaches another. smtpd logs "unknown smtpd restriction" for a name it does not have. The list ends with reject, and
# the listener is loopback-only in a container without a network.
grep -aoE '\b(check|defer|permit|reject|sleep|warn)[a-z0-9_]*\b' /usr/lib/postfix/sbin/smtpd | LC_ALL=C sort -u >"$o/restriction-candidates.txt"
echo inventory_no_such_restriction >>"$o/restriction-candidates.txt"
map=; classes=; n=0
settings=()
while IFS= read -r candidate; do
  n=$((n + 1))
  classes="$classes inventory_class_$n"
  map="$map {r$n@example.test = inventory_class_$n}"
  settings+=("inventory_class_$n=$candidate")
done <"$o/restriction-candidates.txt"
postconf -e smtpd_tls_security_level=none smtpd_sasl_auth_enable=no maillog_file=/var/log/postfix-inventory.log \
  "smtpd_restriction_classes=$classes" "${settings[@]}" \
  "smtpd_relay_restrictions=check_recipient_access inline:{$map}, reject"
postfix start >/dev/null 2>&1
for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/25) 2>/dev/null && break; sleep 0.2; done
n=0
while IFS= read -r candidate; do
  n=$((n + 1))
  exec 3<>/dev/tcp/127.0.0.1/25
  IFS= read -r -t 10 _greeting <&3
  printf 'HELO client.example.test\r\n' >&3; IFS= read -r -t 10 _reply <&3
  printf 'MAIL FROM:<sender@example.test>\r\n' >&3; IFS= read -r -t 10 _reply <&3
  printf 'RCPT TO:<r%s@example.test>\r\n' "$n" >&3; IFS= read -r -t 30 line <&3
  printf '%s %s\n' "$candidate" "${line:0:3}"
  printf 'QUIT\r\n' >&3
  exec 3>&-
done <"$o/restriction-candidates.txt" >"$o/restriction-replies.txt"
postfix stop >/dev/null 2>&1 || true
# Only the two fixed warnings that name a restriction are kept, without time stamps or process numbers.
sed -n -E 's/^.*postfix\/smtpd\[[0-9]+\]: warning: (unknown smtpd restriction: "[a-z0-9_]+"|support for restriction "[a-z0-9_]+" has been removed).*$/\1/p' \
  /var/log/postfix-inventory.log | LC_ALL=C sort -u >"$o/restriction-warnings.txt"
