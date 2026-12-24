# Disposable Postfix reference oracle for the PRD 0072 inventory. Never part of a Mail image. Debian sid at a fixed
# snapshot.debian.org timestamp, so every package version is frozen; each downloaded package must match
# postfix-debs.sha256 before it is installed. linux/amd64 only (the hashes are for amd64 packages).
FROM debian@sha256:519babd7eb8bea95d110bfcd2c322c1a4ddb453dcba0aec454073917eec5d28a
COPY postfix-debs.sha256 /tmp/postfix-debs.sha256
RUN rm -f /etc/dpkg/dpkg.cfg.d/docker /etc/apt/sources.list.d/* \
 && echo 'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/20261222T000000Z/ sid main' >/etc/apt/sources.list \
 && apt-get update -qq \
 && echo 'postfix postfix/main_mailer_type select No configuration' | debconf-set-selections \
 && pkgs='postfix=3.11.8-2 postfix-ldap=3.11.8-2 postfix-mongodb=3.11.8-2 postfix-mysql=3.11.8-2 postfix-pcre=3.11.8-2 postfix-pgsql=3.11.8-2 postfix-sqlite=3.11.8-2' \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends --download-only $pkgs \
 && cd /var/cache/apt/archives \
 && ls *.deb | sort >/tmp/got && cut -d' ' -f3 /tmp/postfix-debs.sha256 | sort >/tmp/want \
 && diff /tmp/want /tmp/got && sha256sum --strict -c /tmp/postfix-debs.sha256 \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends $pkgs \
 && : >/etc/postfix/main.cf && cp /usr/share/postfix/master.cf.dist /etc/postfix/master.cf \
 && rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*.deb
