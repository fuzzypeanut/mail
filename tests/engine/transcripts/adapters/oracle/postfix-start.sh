#!/bin/sh
# Starts the transport of the transcript oracle. The certificate is made at first start and leaves with the
# container. The queue lives in the container, so it survives a kill and restart.
set -eu
cp /fixture/postfix-main.cf /etc/postfix/main.cf
# The image has no openssl: at first start the adapter makes the key and certificate in the store's container and
# writes them here.
i=0
while [ ! -s /etc/postfix/tls.pem ]; do
  i=$((i + 1)); [ "$i" -le 300 ] || { echo "no certificate arrived" >&2; exit 1; }
  sleep 0.1
done
: >/etc/postfix/recipients
: >/etc/postfix/logins
while read -r address password; do
  case $address in "" | "#"*) continue ;; esac
  echo "$address ok" >>/etc/postfix/recipients
  # An account may send as its own address and as no other.
  echo "$address $address" >>/etc/postfix/logins
done </accounts.txt
# The packaged service table, with no service in a chroot and a submission service that requires TLS and a sign-in.
postconf -F '*/*/chroot=n'
postconf -M 'submission/inet=submission inet n - n - - smtpd'
postconf -P submission/inet/syslog_name=postfix/submission submission/inet/smtpd_tls_security_level=encrypt \
  submission/inet/smtpd_sasl_auth_enable=yes submission/inet/smtpd_relay_restrictions=permit_sasl_authenticated,reject \
  submission/inet/smtpd_sender_restrictions=reject_sender_login_mismatch
# A kill leaves the pid files of the previous run behind.
rm -f /var/spool/postfix/pid/*.pid
exec postfix start-fg
