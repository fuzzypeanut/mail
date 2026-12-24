#!/bin/sh
# Runs inside the Dovecot CE + Pigeonhole oracle with --network none and writes raw introspection output to /out. The
# image has no coreutils, so only shell built-ins and Dovecot programs are used. The user and paths are synthetic.
set -eu
o=/out
dovecot --version >"$o/version.txt"
dovecot --build-options >"$o/build-options.txt"
doveconf -a >"$o/doveconf-a.txt" 2>/dev/null
doveadm help >"$o/doveadm-help.txt" 2>&1 || true
export USER=fixture HOME=/tmp/fixture
printf 'a CAPABILITY\r\na LOGOUT\r\n' | doveadm exec imap -o mail_path=/tmp/fixture/Maildir >"$o/imap.txt" 2>/dev/null
printf 'CAPA\r\nQUIT\r\n' | doveadm exec pop3 -o mail_path=/tmp/fixture/Maildir >"$o/pop3.txt" 2>/dev/null
printf 'CAPABILITY\r\nLOGOUT\r\n' | doveadm exec managesieve -o mail_path=/tmp/fixture/Maildir >"$o/managesieve.txt" 2>/dev/null
