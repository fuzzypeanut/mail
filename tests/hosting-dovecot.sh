#!/bin/sh
# PRD 0093: run by tests/run.sh inside the pinned Dovecot of parity/baseline.json, with no network. /exchange/mail.txt
# holds a synthetic secret and the Argon2id hash that Mail's hosting layer made of it. Dovecot must accept that hash for
# that secret and for no other, as it would at sign-in from Engine A's user file. Then Dovecot hashes a synthetic secret
# of its own into /exchange/dovecot.txt, which Mail's layer must accept in turn. The image has a shell and doveadm only.
set -eu
{ read -r secret; read -r hash; } < /exchange/mail.txt
answer=$(doveadm pw -t "{ARGON2ID}$hash" -p "$secret" 2>&1) || { echo 'FAIL the pinned Dovecot refused a hash of the hosting layer'; exit 1; }
case $answer in *'(verified)') ;; *) echo 'FAIL the pinned Dovecot did not verify a hash of the hosting layer'; exit 1 ;; esac
if doveadm pw -t "{ARGON2ID}$hash" -p "${secret}x" >/dev/null 2>&1; then echo 'FAIL the pinned Dovecot accepted another secret'; exit 1; fi
if doveadm pw -t "{ARGON2ID}$hash" -p '' >/dev/null 2>&1; then echo 'FAIL the pinned Dovecot accepted an empty secret'; exit 1; fi
printf 'synthetic-dovecot-secret\n' > /exchange/dovecot.txt
doveadm pw -s ARGON2ID -p synthetic-dovecot-secret >> /exchange/dovecot.txt
