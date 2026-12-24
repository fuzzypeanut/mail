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
postfix stop >/dev/null 2>&1 || true
