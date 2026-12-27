#!/bin/sh
# Starts the store of the transcript oracle. The image has no coreutils: shell built-ins, openssl and Dovecot's own
# programs only. The certificate and the password hashes are made here at first start and kept across a kill and
# restart of the container; they leave with the container.
set -eu
p=/tmp/mail-transcripts
if [ ! -s "$p-tls.key" ]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=imap.example.test -keyout "$p-tls.key" -out "$p-tls.crt" 2>/dev/null
fi
[ -e "$p-denied" ] || : >"$p-denied"
if [ ! -s "$p-accounts" ]; then
  while read -r address password; do
    case $address in "" | "#"*) continue ;; esac
    printf '%s:%s\n' "$address" "$(doveadm -c /fixture/dovecot.conf pw -s SHA512-CRYPT -p "$password")"
  done </accounts.txt >"$p-accounts"
fi
exec dovecot -F -c /fixture/dovecot.conf
