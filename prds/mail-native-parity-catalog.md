# Native mail parity — named catalog crosswalk

Draft, 2026-12-22. 335 distinct `(catalog family, identifier)` keys mapped through 336 distinct capability edges in the [feature matrix](mail-native-parity-matrix.md). The actual settings, combining rules, acceptance and status are in the owning matrix rows. REQUIRETLS is one identifier with two complementary capability mappings; neither edge is discarded. 95 of 219 capabilities have no named mapping yet; 0072 must classify them as upstream-backed or FP-specific/composite with documented rationale, rather than treating them as upstream omissions or silently exempting them. Tokens here denote upstream technical identifiers, not a claim of binary compatibility. Named removed entries are conversion/migration-only. Differences, optional build flags, release additions, all settings keys, and dynamically registered rules/modules require exact independent inventory in PRD 0072; it is not complete just because this crosswalk exists. Postfix source [manual catalog](https://www.postfix.org/postfix-manuals.html), [features](https://www.postfix.org/features.html); Dovecot source [2.4.5 docs](https://doc.dovecot.org/2.4.5/), [RFCs](https://doc.dovecot.org/2.4.5/core/summaries/rfc.html); Rspamd [modules](https://docs.rspamd.com/modules/), [features](https://docs.rspamd.com/about/features/).

Machine-readable form: the `catalog` array of [mail-native-parity-matrix.json](mail-native-parity-matrix.json) is the data this table renders, and `tools/parity/check.py` fails when they differ. The pinned source inventory is in [parity/inventory](../parity/inventory) (reference versions in [parity/baseline.json](../parity/baseline.json)). Each key that names an inventory identifier exactly is linked in [parity/crosswalk-links.json](../parity/crosswalk-links.json); keys with no exact match are listed in [parity/crosswalk-pending.json](../parity/crosswalk-pending.json) until a source, a reviewed correction or an owner decision settles them. Run `bash tests/parity.sh` for the counts.

| Catalog | Identifier | Capability | PRD | Status |
| --- | --- | --- | --- | --- |
| Postfix / manpages | postmap | MAIL-0078-12 | [0078 MTA transports and extension interfaces](Todo/0078-mail-mta-transports-and-extension-interfaces.md) | Proposed / unverified |
| Postfix / manpages | postalias | MAIL-0078-12 | [0078 MTA transports and extension interfaces](Todo/0078-mail-mta-transports-and-extension-interfaces.md) | Proposed / unverified |
| Postfix / manpages | postlock | MAIL-0078-12 | [0078 MTA transports and extension interfaces](Todo/0078-mail-mta-transports-and-extension-interfaces.md) | Proposed / unverified |
| Postfix / manpages | postconf | MAIL-0090-05 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Postfix / manpages | postfix | MAIL-0090-05 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Postfix / manpages | postfix-tls | MAIL-0090-05 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Postfix / manpages | postmulti | MAIL-0090-05 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Postfix / manpages | sendmail | MAIL-0090-05 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Postfix / manpages | newaliases | MAIL-0090-05 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Postfix / manpages | postdrop | MAIL-0090-05 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Postfix / manpages | postcat | MAIL-0090-04 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Postfix / manpages | postkick | MAIL-0090-04 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Postfix / manpages | postqueue | MAIL-0090-04 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Postfix / manpages | postsuper | MAIL-0090-04 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Postfix / manpages | mailq | MAIL-0090-04 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Postfix / manpages | showq | MAIL-0090-04 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Postfix / manpages | postlog | MAIL-0090-12 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Postfix / manpages | master | MAIL-0078-11 | [0078 MTA transports and extension interfaces](Todo/0078-mail-mta-transports-and-extension-interfaces.md) | Proposed / unverified |
| Postfix / manpages | master.cf | MAIL-0078-11 | [0078 MTA transports and extension interfaces](Todo/0078-mail-mta-transports-and-extension-interfaces.md) | Proposed / unverified |
| Postfix / manpages | spawn | MAIL-0078-11 | [0078 MTA transports and extension interfaces](Todo/0078-mail-mta-transports-and-extension-interfaces.md) | Proposed / unverified |
| Postfix / manpages | postlogd | MAIL-0078-11 | [0078 MTA transports and extension interfaces](Todo/0078-mail-mta-transports-and-extension-interfaces.md) | Proposed / unverified |
| Postfix / manpages | postfix-wrapper | MAIL-0078-11 | [0078 MTA transports and extension interfaces](Todo/0078-mail-mta-transports-and-extension-interfaces.md) | Proposed / unverified |
| Postfix / manpages | smtpd | MAIL-0075-01 | [0075 SMTP ingress and anti-relay safeguards](Todo/0075-mail-smtp-ingress-and-anti-relay-safeguards.md) | Proposed / unverified |
| Postfix / manpages | postscreen | MAIL-0075-06 | [0075 SMTP ingress and anti-relay safeguards](Todo/0075-mail-smtp-ingress-and-anti-relay-safeguards.md) | Proposed / unverified |
| Postfix / manpages | dnsblog | MAIL-0075-06 | [0075 SMTP ingress and anti-relay safeguards](Todo/0075-mail-smtp-ingress-and-anti-relay-safeguards.md) | Proposed / unverified |
| Postfix / manpages | anvil | MAIL-0075-10 | [0075 SMTP ingress and anti-relay safeguards](Todo/0075-mail-smtp-ingress-and-anti-relay-safeguards.md) | Proposed / unverified |
| Postfix / manpages | verify | MAIL-0075-09 | [0075 SMTP ingress and anti-relay safeguards](Todo/0075-mail-smtp-ingress-and-anti-relay-safeguards.md) | Proposed / unverified |
| Postfix / manpages | cleanup | MAIL-0077-01 | [0077 Durable outbound delivery and queue engine](Todo/0077-mail-durable-outbound-delivery-and-queue-engine.md) | Proposed / unverified |
| Postfix / manpages | pickup | MAIL-0077-01 | [0077 Durable outbound delivery and queue engine](Todo/0077-mail-durable-outbound-delivery-and-queue-engine.md) | Proposed / unverified |
| Postfix / manpages | qmgr | MAIL-0077-02 | [0077 Durable outbound delivery and queue engine](Todo/0077-mail-durable-outbound-delivery-and-queue-engine.md) | Proposed / unverified |
| Postfix / manpages | oqmgr | MAIL-0077-02 | [0077 Durable outbound delivery and queue engine](Todo/0077-mail-durable-outbound-delivery-and-queue-engine.md) | Proposed / unverified |
| Postfix / manpages | bounce | MAIL-0077-10 | [0077 Durable outbound delivery and queue engine](Todo/0077-mail-durable-outbound-delivery-and-queue-engine.md) | Proposed / unverified |
| Postfix / manpages | bounce.cf | MAIL-0077-10 | [0077 Durable outbound delivery and queue engine](Todo/0077-mail-durable-outbound-delivery-and-queue-engine.md) | Proposed / unverified |
| Postfix / manpages | defer | MAIL-0077-10 | [0077 Durable outbound delivery and queue engine](Todo/0077-mail-durable-outbound-delivery-and-queue-engine.md) | Proposed / unverified |
| Postfix / manpages | trace | MAIL-0077-10 | [0077 Durable outbound delivery and queue engine](Todo/0077-mail-durable-outbound-delivery-and-queue-engine.md) | Proposed / unverified |
| Postfix / manpages | flush | MAIL-0077-12 | [0077 Durable outbound delivery and queue engine](Todo/0077-mail-durable-outbound-delivery-and-queue-engine.md) | Proposed / unverified |
| Postfix / manpages | smtp | MAIL-0077-05 | [0077 Durable outbound delivery and queue engine](Todo/0077-mail-durable-outbound-delivery-and-queue-engine.md) | Proposed / unverified |
| Postfix / manpages | lmtp | MAIL-0077-05 | [0077 Durable outbound delivery and queue engine](Todo/0077-mail-durable-outbound-delivery-and-queue-engine.md) | Proposed / unverified |
| Postfix / manpages | scache | MAIL-0077-06 | [0077 Durable outbound delivery and queue engine](Todo/0077-mail-durable-outbound-delivery-and-queue-engine.md) | Proposed / unverified |
| Postfix / manpages | tlsmgr | MAIL-0074-09 | [0074 Authentication and channel security](Todo/0074-mail-authentication-and-channel-security.md) | Proposed / unverified |
| Postfix / manpages | tlsproxy | MAIL-0074-09 | [0074 Authentication and channel security](Todo/0074-mail-authentication-and-channel-security.md) | Proposed / unverified |
| Postfix / manpages | canonical | MAIL-0076-02 | [0076 Address rewriting, maps and routing](Todo/0076-mail-address-rewriting-maps-and-routing.md) | Proposed / unverified |
| Postfix / manpages | generic | MAIL-0076-02 | [0076 Address rewriting, maps and routing](Todo/0076-mail-address-rewriting-maps-and-routing.md) | Proposed / unverified |
| Postfix / manpages | trivial-rewrite | MAIL-0076-02 | [0076 Address rewriting, maps and routing](Todo/0076-mail-address-rewriting-maps-and-routing.md) | Proposed / unverified |
| Postfix / manpages | aliases | MAIL-0076-03 | [0076 Address rewriting, maps and routing](Todo/0076-mail-address-rewriting-maps-and-routing.md) | Proposed / unverified |
| Postfix / manpages | relocated | MAIL-0076-05 | [0076 Address rewriting, maps and routing](Todo/0076-mail-address-rewriting-maps-and-routing.md) | Proposed / unverified |
| Postfix / manpages | transport | MAIL-0076-06 | [0076 Address rewriting, maps and routing](Todo/0076-mail-address-rewriting-maps-and-routing.md) | Proposed / unverified |
| Postfix / manpages | virtual-table | MAIL-0076-01 | [0076 Address rewriting, maps and routing](Todo/0076-mail-address-rewriting-maps-and-routing.md) | Proposed / unverified |
| Postfix / manpages | access | MAIL-0075-08 | [0075 SMTP ingress and anti-relay safeguards](Todo/0075-mail-smtp-ingress-and-anti-relay-safeguards.md) | Proposed / unverified |
| Postfix / manpages | header_checks | MAIL-0078-08 | [0078 MTA transports and extension interfaces](Todo/0078-mail-mta-transports-and-extension-interfaces.md) | Proposed / unverified |
| Postfix / manpages | body_checks | MAIL-0078-08 | [0078 MTA transports and extension interfaces](Todo/0078-mail-mta-transports-and-extension-interfaces.md) | Proposed / unverified |
| Postfix / manpages | cidr_table | MAIL-0076-09 | [0076 Address rewriting, maps and routing](Todo/0076-mail-address-rewriting-maps-and-routing.md) | Proposed / unverified |
| Postfix / manpages | pcre_table | MAIL-0076-09 | [0076 Address rewriting, maps and routing](Todo/0076-mail-address-rewriting-maps-and-routing.md) | Proposed / unverified |
| Postfix / manpages | regexp_table | MAIL-0076-09 | [0076 Address rewriting, maps and routing](Todo/0076-mail-address-rewriting-maps-and-routing.md) | Proposed / unverified |
| Postfix / manpages | proxymap | MAIL-0076-09 | [0076 Address rewriting, maps and routing](Todo/0076-mail-address-rewriting-maps-and-routing.md) | Proposed / unverified |
| Postfix / manpages | ldap_table | MAIL-0076-10 | [0076 Address rewriting, maps and routing](Todo/0076-mail-address-rewriting-maps-and-routing.md) | Proposed / unverified |
| Postfix / manpages | lmdb_table | MAIL-0076-10 | [0076 Address rewriting, maps and routing](Todo/0076-mail-address-rewriting-maps-and-routing.md) | Proposed / unverified |
| Postfix / manpages | memcache_table | MAIL-0076-10 | [0076 Address rewriting, maps and routing](Todo/0076-mail-address-rewriting-maps-and-routing.md) | Proposed / unverified |
| Postfix / manpages | mongodb_table | MAIL-0076-10 | [0076 Address rewriting, maps and routing](Todo/0076-mail-address-rewriting-maps-and-routing.md) | Proposed / unverified |
| Postfix / manpages | mysql_table | MAIL-0076-10 | [0076 Address rewriting, maps and routing](Todo/0076-mail-address-rewriting-maps-and-routing.md) | Proposed / unverified |
| Postfix / manpages | nisplus_table | MAIL-0076-10 | [0076 Address rewriting, maps and routing](Todo/0076-mail-address-rewriting-maps-and-routing.md) | Proposed / unverified |
| Postfix / manpages | pgsql_table | MAIL-0076-10 | [0076 Address rewriting, maps and routing](Todo/0076-mail-address-rewriting-maps-and-routing.md) | Proposed / unverified |
| Postfix / manpages | socketmap_table | MAIL-0076-10 | [0076 Address rewriting, maps and routing](Todo/0076-mail-address-rewriting-maps-and-routing.md) | Proposed / unverified |
| Postfix / manpages | sqlite_table | MAIL-0076-10 | [0076 Address rewriting, maps and routing](Todo/0076-mail-address-rewriting-maps-and-routing.md) | Proposed / unverified |
| Postfix / manpages | tcp_table | MAIL-0076-10 | [0076 Address rewriting, maps and routing](Todo/0076-mail-address-rewriting-maps-and-routing.md) | Proposed / unverified |
| Postfix / manpages | CDB | MAIL-0076-10 | [0076 Address rewriting, maps and routing](Todo/0076-mail-address-rewriting-maps-and-routing.md) | Proposed / unverified |
| Postfix / manpages | BDB | MAIL-0076-10 | [0076 Address rewriting, maps and routing](Todo/0076-mail-address-rewriting-maps-and-routing.md) | Proposed / unverified |
| Postfix / manpages | local | MAIL-0078-01 | [0078 MTA transports and extension interfaces](Todo/0078-mail-mta-transports-and-extension-interfaces.md) | Proposed / unverified |
| Postfix / manpages | virtual | MAIL-0078-02 | [0078 MTA transports and extension interfaces](Todo/0078-mail-mta-transports-and-extension-interfaces.md) | Proposed / unverified |
| Postfix / manpages | discard | MAIL-0078-02 | [0078 MTA transports and extension interfaces](Todo/0078-mail-mta-transports-and-extension-interfaces.md) | Proposed / unverified |
| Postfix / manpages | error | MAIL-0078-02 | [0078 MTA transports and extension interfaces](Todo/0078-mail-mta-transports-and-extension-interfaces.md) | Proposed / unverified |
| Postfix / manpages | pipe | MAIL-0078-03 | [0078 MTA transports and extension interfaces](Todo/0078-mail-mta-transports-and-extension-interfaces.md) | Proposed / unverified |
| Postfix / manpages | qmqpd | MAIL-0078-04 | [0078 MTA transports and extension interfaces](Todo/0078-mail-mta-transports-and-extension-interfaces.md) | Proposed / unverified |
| Postfix / manpages | ETRN | MAIL-0078-04 | [0078 MTA transports and extension interfaces](Todo/0078-mail-mta-transports-and-extension-interfaces.md) | Proposed / unverified |
| Postfix / manpages | main.cf | MAIL-0091-02 | [0091 Migration, recovery and format compatibility](Todo/0091-mail-migration-recovery-and-format-compatibility.md) | Proposed / unverified |
| Postfix / manpages | postconf.5 | MAIL-0091-02 | [0091 Migration, recovery and format compatibility](Todo/0091-mail-migration-recovery-and-format-compatibility.md) | Proposed / unverified |
| Postfix / extensions | SIZE | MAIL-0075-03 | [0075 SMTP ingress and anti-relay safeguards](Todo/0075-mail-smtp-ingress-and-anti-relay-safeguards.md) | Proposed / unverified |
| Postfix / extensions | PIPELINING | MAIL-0075-03 | [0075 SMTP ingress and anti-relay safeguards](Todo/0075-mail-smtp-ingress-and-anti-relay-safeguards.md) | Proposed / unverified |
| Postfix / extensions | 8BITMIME | MAIL-0075-03 | [0075 SMTP ingress and anti-relay safeguards](Todo/0075-mail-smtp-ingress-and-anti-relay-safeguards.md) | Proposed / unverified |
| Postfix / extensions | SMTPUTF8 | MAIL-0075-03 | [0075 SMTP ingress and anti-relay safeguards](Todo/0075-mail-smtp-ingress-and-anti-relay-safeguards.md) | Proposed / unverified |
| Postfix / extensions | CHUNKING | MAIL-0075-03 | [0075 SMTP ingress and anti-relay safeguards](Todo/0075-mail-smtp-ingress-and-anti-relay-safeguards.md) | Proposed / unverified |
| Postfix / extensions | BDAT | MAIL-0075-03 | [0075 SMTP ingress and anti-relay safeguards](Todo/0075-mail-smtp-ingress-and-anti-relay-safeguards.md) | Proposed / unverified |
| Postfix / extensions | DSN | MAIL-0075-03 | [0075 SMTP ingress and anti-relay safeguards](Todo/0075-mail-smtp-ingress-and-anti-relay-safeguards.md) | Proposed / unverified |
| Postfix / extensions | STARTTLS | MAIL-0075-03 | [0075 SMTP ingress and anti-relay safeguards](Todo/0075-mail-smtp-ingress-and-anti-relay-safeguards.md) | Proposed / unverified |
| Postfix / extensions | AUTH | MAIL-0075-03 | [0075 SMTP ingress and anti-relay safeguards](Todo/0075-mail-smtp-ingress-and-anti-relay-safeguards.md) | Proposed / unverified |
| Postfix / extensions | ENHANCEDSTATUSCODES | MAIL-0075-03 | [0075 SMTP ingress and anti-relay safeguards](Todo/0075-mail-smtp-ingress-and-anti-relay-safeguards.md) | Proposed / unverified |
| Postfix / extensions | REQUIRETLS | MAIL-0075-03; MAIL-0077-08 | [0075 SMTP ingress and anti-relay safeguards](Todo/0075-mail-smtp-ingress-and-anti-relay-safeguards.md); [0077 Durable outbound delivery and queue engine](Todo/0077-mail-durable-outbound-delivery-and-queue-engine.md) | Proposed / unverified |
| Postfix / extensions | HAProxy | MAIL-0075-07 | [0075 SMTP ingress and anti-relay safeguards](Todo/0075-mail-smtp-ingress-and-anti-relay-safeguards.md) | Proposed / unverified |
| Postfix / extensions | XCLIENT | MAIL-0075-07 | [0075 SMTP ingress and anti-relay safeguards](Todo/0075-mail-smtp-ingress-and-anti-relay-safeguards.md) | Proposed / unverified |
| Postfix / extensions | XFORWARD | MAIL-0075-07 | [0075 SMTP ingress and anti-relay safeguards](Todo/0075-mail-smtp-ingress-and-anti-relay-safeguards.md) | Proposed / unverified |
| Postfix / extensions | DANE | MAIL-0077-08 | [0077 Durable outbound delivery and queue engine](Todo/0077-mail-durable-outbound-delivery-and-queue-engine.md) | Proposed / unverified |
| Postfix / extensions | MTA-STS | MAIL-0077-08 | [0077 Durable outbound delivery and queue engine](Todo/0077-mail-durable-outbound-delivery-and-queue-engine.md) | Proposed / unverified |
| Postfix / extensions | TLS-RPT | MAIL-0077-09 | [0077 Durable outbound delivery and queue engine](Todo/0077-mail-durable-outbound-delivery-and-queue-engine.md) | Proposed / unverified |
| Postfix / extensions | SRV | MAIL-0076-07 | [0076 Address rewriting, maps and routing](Todo/0076-mail-address-rewriting-maps-and-routing.md) | Proposed / unverified |
| Postfix / extensions | Null-MX | MAIL-0076-07 | [0076 Address rewriting, maps and routing](Todo/0076-mail-address-rewriting-maps-and-routing.md) | Proposed / unverified |
| Dovecot / plugins | acl | MAIL-0082-01 | [0082 Sharing, quotas, retention and policy](Todo/0082-mail-sharing-quotas-retention-and-policy.md) | Proposed / unverified |
| Dovecot / plugins | imap-acl | MAIL-0082-01 | [0082 Sharing, quotas, retention and policy](Todo/0082-mail-sharing-quotas-retention-and-policy.md) | Proposed / unverified |
| Dovecot / plugins | apparmor | MAIL-0079-13 | [0079 Native mailbox storage and delivery](Todo/0079-mail-native-mailbox-storage-and-delivery.md) | Proposed / unverified |
| Dovecot / plugins | charset-alias | MAIL-0083-02 | [0083 Search, indexing and repair](Todo/0083-mail-search-indexing-and-repair.md) | Proposed / unverified |
| Dovecot / plugins | fs-compress | MAIL-0079-06 | [0079 Native mailbox storage and delivery](Todo/0079-mail-native-mailbox-storage-and-delivery.md) | Proposed / unverified |
| Dovecot / plugins | mail-compress | MAIL-0079-06 | [0079 Native mailbox storage and delivery](Todo/0079-mail-native-mailbox-storage-and-delivery.md) | Proposed / unverified |
| Dovecot / plugins | fts | MAIL-0083-01 | [0083 Search, indexing and repair](Todo/0083-mail-search-indexing-and-repair.md) | Proposed / unverified |
| Dovecot / plugins | fts-flatcurve | MAIL-0083-01 | [0083 Search, indexing and repair](Todo/0083-mail-search-indexing-and-repair.md) | Proposed / unverified |
| Dovecot / plugins | fts-solr | MAIL-0083-01 | [0083 Search, indexing and repair](Todo/0083-mail-search-indexing-and-repair.md) | Proposed / unverified |
| Dovecot / plugins | imap-filter-sieve | MAIL-0085-08 | [0085 Sieve and native mail automation](Todo/0085-mail-sieve-and-native-mail-automation.md) | Proposed / unverified |
| Dovecot / plugins | imap-sieve | MAIL-0085-08 | [0085 Sieve and native mail automation](Todo/0085-mail-sieve-and-native-mail-automation.md) | Proposed / unverified |
| Dovecot / plugins | sieve-imapsieve | MAIL-0085-08 | [0085 Sieve and native mail automation](Todo/0085-mail-sieve-and-native-mail-automation.md) | Proposed / unverified |
| Dovecot / plugins | imap-quota | MAIL-0082-02 | [0082 Sharing, quotas, retention and policy](Todo/0082-mail-sharing-quotas-retention-and-policy.md) | Proposed / unverified |
| Dovecot / plugins | quota | MAIL-0082-02 | [0082 Sharing, quotas, retention and policy](Todo/0082-mail-sharing-quotas-retention-and-policy.md) | Proposed / unverified |
| Dovecot / plugins | quota-clone | MAIL-0082-02 | [0082 Sharing, quotas, retention and policy](Todo/0082-mail-sharing-quotas-retention-and-policy.md) | Proposed / unverified |
| Dovecot / plugins | last-login | MAIL-0082-06 | [0082 Sharing, quotas, retention and policy](Todo/0082-mail-sharing-quotas-retention-and-policy.md) | Proposed / unverified |
| Dovecot / plugins | welcome | MAIL-0082-06 | [0082 Sharing, quotas, retention and policy](Todo/0082-mail-sharing-quotas-retention-and-policy.md) | Proposed / unverified |
| Dovecot / plugins | lazy-expunge | MAIL-0082-03 | [0082 Sharing, quotas, retention and policy](Todo/0082-mail-sharing-quotas-retention-and-policy.md) | Proposed / unverified |
| Dovecot / plugins | trash | MAIL-0082-03 | [0082 Sharing, quotas, retention and policy](Todo/0082-mail-sharing-quotas-retention-and-policy.md) | Proposed / unverified |
| Dovecot / plugins | mail-crypt | MAIL-0079-07 | [0079 Native mailbox storage and delivery](Todo/0079-mail-native-mailbox-storage-and-delivery.md) | Proposed / unverified |
| Dovecot / plugins | mail-log | MAIL-0090-14 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / plugins | mail-lua | MAIL-0090-14 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / plugins | push-notification-lua | MAIL-0090-14 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / plugins | notify | MAIL-0082-05 | [0082 Sharing, quotas, retention and policy](Todo/0082-mail-sharing-quotas-retention-and-policy.md) | Proposed / unverified |
| Dovecot / plugins | notify-status | MAIL-0082-05 | [0082 Sharing, quotas, retention and policy](Todo/0082-mail-sharing-quotas-retention-and-policy.md) | Proposed / unverified |
| Dovecot / plugins | push-notification | MAIL-0082-05 | [0082 Sharing, quotas, retention and policy](Todo/0082-mail-sharing-quotas-retention-and-policy.md) | Proposed / unverified |
| Dovecot / plugins | pop3-migration | MAIL-0081-02 | [0081 POP3, submission relay and protocol proxying](Todo/0081-mail-pop3-submission-relay-and-protocol-proxying.md) | Proposed / unverified |
| Dovecot / plugins | sieve | MAIL-0085-01 | [0085 Sieve and native mail automation](Todo/0085-mail-sieve-and-native-mail-automation.md) | Proposed / unverified |
| Dovecot / plugins | sieve-extprograms | MAIL-0085-09 | [0085 Sieve and native mail automation](Todo/0085-mail-sieve-and-native-mail-automation.md) | Proposed / unverified |
| Dovecot / plugins | virtual | MAIL-0082-04 | [0082 Sharing, quotas, retention and policy](Todo/0082-mail-sharing-quotas-retention-and-policy.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 3501 | MAIL-0080-01 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 2180 | MAIL-0080-01 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 2683 | MAIL-0080-01 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 2595 | MAIL-0080-03 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 4959 | MAIL-0080-03 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 2088 | MAIL-0080-02 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 7888 | MAIL-0080-02 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 2177 | MAIL-0080-06 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 5465 | MAIL-0080-06 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 2221 | MAIL-0080-17 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 4315 | MAIL-0080-04 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 4551 | MAIL-0080-05 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 5162 | MAIL-0080-05 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 7162 | MAIL-0080-05 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 2342 | MAIL-0080-07 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 3348 | MAIL-0080-07 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 5258 | MAIL-0080-07 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 5819 | MAIL-0080-07 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 6154 | MAIL-0080-07 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 8438 | MAIL-0080-07 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 8440 | MAIL-0080-07 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 8457 | MAIL-0080-07 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 3502 | MAIL-0080-08 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 4469 | MAIL-0080-08 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 7889 | MAIL-0080-08 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 8508 | MAIL-0080-08 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 3516 | MAIL-0080-09 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 4467 | MAIL-0080-09 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 5524 | MAIL-0080-09 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 5550 | MAIL-0080-09 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 3691 | MAIL-0080-10 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 6851 | MAIL-0080-10 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 4731 | MAIL-0080-11 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 5032 | MAIL-0080-11 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 5182 | MAIL-0080-11 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 5267 | MAIL-0080-11 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | SEARCH=MIMEPART | MAIL-0080-11 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 5255 | MAIL-0080-12 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 5256 | MAIL-0080-12 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 5957 | MAIL-0080-12 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 6203 | MAIL-0080-12 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 2971 | MAIL-0080-13 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 5464 | MAIL-0080-13 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 4978 | MAIL-0080-14 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 5161 | MAIL-0080-14 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 5530 | MAIL-0080-14 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 8514 | MAIL-0080-15 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 8970 | MAIL-0080-15 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 9585 | MAIL-0080-15 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 2087 | MAIL-0080-16 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 4314 | MAIL-0080-16 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / IMAP RFCs | 6785 | MAIL-0080-16 | [0080 IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md) | Proposed / unverified |
| Dovecot / POP RFCs | 1939 | MAIL-0081-01 | [0081 POP3, submission relay and protocol proxying](Todo/0081-mail-pop3-submission-relay-and-protocol-proxying.md) | Proposed / unverified |
| Dovecot / POP RFCs | 2449 | MAIL-0081-02 | [0081 POP3, submission relay and protocol proxying](Todo/0081-mail-pop3-submission-relay-and-protocol-proxying.md) | Proposed / unverified |
| Dovecot / POP RFCs | 2595 | MAIL-0081-02 | [0081 POP3, submission relay and protocol proxying](Todo/0081-mail-pop3-submission-relay-and-protocol-proxying.md) | Proposed / unverified |
| Dovecot / POP RFCs | 3206 | MAIL-0081-02 | [0081 POP3, submission relay and protocol proxying](Todo/0081-mail-pop3-submission-relay-and-protocol-proxying.md) | Proposed / unverified |
| Dovecot / POP RFCs | 5034 | MAIL-0081-02 | [0081 POP3, submission relay and protocol proxying](Todo/0081-mail-pop3-submission-relay-and-protocol-proxying.md) | Proposed / unverified |
| Dovecot / delivery RFCs | 2023 | MAIL-0079-04 | [0079 Native mailbox storage and delivery](Todo/0079-mail-native-mailbox-storage-and-delivery.md) | Proposed / unverified |
| Dovecot / delivery RFCs | 821 | MAIL-0075-01 | [0075 SMTP ingress and anti-relay safeguards](Todo/0075-mail-smtp-ingress-and-anti-relay-safeguards.md) | Proposed / unverified |
| Dovecot / delivery RFCs | 2821 | MAIL-0075-01 | [0075 SMTP ingress and anti-relay safeguards](Todo/0075-mail-smtp-ingress-and-anti-relay-safeguards.md) | Proposed / unverified |
| Dovecot / delivery RFCs | 5321 | MAIL-0075-01 | [0075 SMTP ingress and anti-relay safeguards](Todo/0075-mail-smtp-ingress-and-anti-relay-safeguards.md) | Proposed / unverified |
| Dovecot / delivery RFCs | 1870 | MAIL-0075-03 | [0075 SMTP ingress and anti-relay safeguards](Todo/0075-mail-smtp-ingress-and-anti-relay-safeguards.md) | Proposed / unverified |
| Dovecot / delivery RFCs | 2034 | MAIL-0075-03 | [0075 SMTP ingress and anti-relay safeguards](Todo/0075-mail-smtp-ingress-and-anti-relay-safeguards.md) | Proposed / unverified |
| Dovecot / delivery RFCs | 2920 | MAIL-0075-03 | [0075 SMTP ingress and anti-relay safeguards](Todo/0075-mail-smtp-ingress-and-anti-relay-safeguards.md) | Proposed / unverified |
| Dovecot / delivery RFCs | 3030 | MAIL-0075-03 | [0075 SMTP ingress and anti-relay safeguards](Todo/0075-mail-smtp-ingress-and-anti-relay-safeguards.md) | Proposed / unverified |
| Dovecot / delivery RFCs | 3207 | MAIL-0075-03 | [0075 SMTP ingress and anti-relay safeguards](Todo/0075-mail-smtp-ingress-and-anti-relay-safeguards.md) | Proposed / unverified |
| Dovecot / delivery RFCs | 4954 | MAIL-0075-03 | [0075 SMTP ingress and anti-relay safeguards](Todo/0075-mail-smtp-ingress-and-anti-relay-safeguards.md) | Proposed / unverified |
| Dovecot / delivery RFCs | 6152 | MAIL-0075-03 | [0075 SMTP ingress and anti-relay safeguards](Todo/0075-mail-smtp-ingress-and-anti-relay-safeguards.md) | Proposed / unverified |
| Dovecot / delivery RFCs | 6409 | MAIL-0075-02 | [0075 SMTP ingress and anti-relay safeguards](Todo/0075-mail-smtp-ingress-and-anti-relay-safeguards.md) | Proposed / unverified |
| Dovecot / delivery RFCs | 4468 | MAIL-0081-04 | [0081 POP3, submission relay and protocol proxying](Todo/0081-mail-pop3-submission-relay-and-protocol-proxying.md) | Proposed / unverified |
| Dovecot / auth RFCs | 5802 | MAIL-0074-01 | [0074 Authentication and channel security](Todo/0074-mail-authentication-and-channel-security.md) | Proposed / unverified |
| Dovecot / auth RFCs | 7677 | MAIL-0074-01 | [0074 Authentication and channel security](Todo/0074-mail-authentication-and-channel-security.md) | Proposed / unverified |
| Dovecot / auth RFCs | 7628 | MAIL-0074-01 | [0074 Authentication and channel security](Todo/0074-mail-authentication-and-channel-security.md) | Proposed / unverified |
| Dovecot / auth RFCs | XOAUTH2 | MAIL-0074-01 | [0074 Authentication and channel security](Todo/0074-mail-authentication-and-channel-security.md) | Proposed / unverified |
| Dovecot / auth RFCs | 2245 | MAIL-0074-02 | [0074 Authentication and channel security](Todo/0074-mail-authentication-and-channel-security.md) | Proposed / unverified |
| Dovecot / auth RFCs | 2831 | MAIL-0074-02 | [0074 Authentication and channel security](Todo/0074-mail-authentication-and-channel-security.md) | Proposed / unverified |
| Dovecot / auth RFCs | 4752 | MAIL-0074-02 | [0074 Authentication and channel security](Todo/0074-mail-authentication-and-channel-security.md) | Proposed / unverified |
| Dovecot / auth RFCs | 2595 | MAIL-0074-09 | [0074 Authentication and channel security](Todo/0074-mail-authentication-and-channel-security.md) | Proposed / unverified |
| Dovecot / auth RFCs | 9266 | MAIL-0074-09 | [0074 Authentication and channel security](Todo/0074-mail-authentication-and-channel-security.md) | Proposed / unverified |
| Dovecot / message RFCs | 822 | MAIL-0079-01 | [0079 Native mailbox storage and delivery](Todo/0079-mail-native-mailbox-storage-and-delivery.md) | Proposed / unverified |
| Dovecot / message RFCs | 2822 | MAIL-0079-01 | [0079 Native mailbox storage and delivery](Todo/0079-mail-native-mailbox-storage-and-delivery.md) | Proposed / unverified |
| Dovecot / message RFCs | 2045 | MAIL-0079-01 | [0079 Native mailbox storage and delivery](Todo/0079-mail-native-mailbox-storage-and-delivery.md) | Proposed / unverified |
| Dovecot / message RFCs | 2046 | MAIL-0079-01 | [0079 Native mailbox storage and delivery](Todo/0079-mail-native-mailbox-storage-and-delivery.md) | Proposed / unverified |
| Dovecot / message RFCs | 2047 | MAIL-0079-01 | [0079 Native mailbox storage and delivery](Todo/0079-mail-native-mailbox-storage-and-delivery.md) | Proposed / unverified |
| Dovecot / message RFCs | 2048 | MAIL-0079-01 | [0079 Native mailbox storage and delivery](Todo/0079-mail-native-mailbox-storage-and-delivery.md) | Proposed / unverified |
| Dovecot / message RFCs | 2049 | MAIL-0079-01 | [0079 Native mailbox storage and delivery](Todo/0079-mail-native-mailbox-storage-and-delivery.md) | Proposed / unverified |
| Dovecot / formats | Maildir | MAIL-0079-10 | [0079 Native mailbox storage and delivery](Todo/0079-mail-native-mailbox-storage-and-delivery.md) | Proposed / unverified |
| Dovecot / formats | mbox | MAIL-0079-10 | [0079 Native mailbox storage and delivery](Todo/0079-mail-native-mailbox-storage-and-delivery.md) | Proposed / unverified |
| Dovecot / formats | sdbox | MAIL-0079-10 | [0079 Native mailbox storage and delivery](Todo/0079-mail-native-mailbox-storage-and-delivery.md) | Proposed / unverified |
| Dovecot / formats | mdbox | MAIL-0079-10 | [0079 Native mailbox storage and delivery](Todo/0079-mail-native-mailbox-storage-and-delivery.md) | Proposed / unverified |
| Dovecot / formats | imapc | MAIL-0079-11 | [0079 Native mailbox storage and delivery](Todo/0079-mail-native-mailbox-storage-and-delivery.md) | Proposed / unverified |
| Dovecot / formats | pop3c | MAIL-0079-11 | [0079 Native mailbox storage and delivery](Todo/0079-mail-native-mailbox-storage-and-delivery.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-auth | MAIL-0090-06 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-user | MAIL-0090-06 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-who | MAIL-0090-06 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-kick | MAIL-0090-06 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-proxy | MAIL-0090-06 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-instance | MAIL-0090-06 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-service-status | MAIL-0090-06 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-service-stop | MAIL-0090-06 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-process-status | MAIL-0090-06 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-penalty | MAIL-0090-06 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-acl | MAIL-0090-07 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-altmove | MAIL-0090-07 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-copy | MAIL-0090-07 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-deduplicate | MAIL-0090-07 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-dict | MAIL-0090-07 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-dump | MAIL-0090-07 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-expunge | MAIL-0090-07 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-fetch | MAIL-0090-07 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-flags | MAIL-0090-07 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-force-resync | MAIL-0090-07 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-fs | MAIL-0090-07 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-fts | MAIL-0090-07 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-import | MAIL-0090-07 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-index | MAIL-0090-07 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-indexer | MAIL-0090-07 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-mail-dict | MAIL-0090-07 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-mail-fs | MAIL-0090-07 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-mailbox-cryptokey | MAIL-0090-07 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-mailbox | MAIL-0090-07 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-move | MAIL-0090-07 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-purge | MAIL-0090-07 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-quota | MAIL-0090-07 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-rebuild | MAIL-0090-07 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-save | MAIL-0090-07 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-search-query | MAIL-0090-07 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-search | MAIL-0090-07 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-backup | MAIL-0091-05 | [0091 Migration, recovery and format compatibility](Todo/0091-mail-migration-recovery-and-format-compatibility.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-sync | MAIL-0091-03 | [0091 Migration, recovery and format compatibility](Todo/0091-mail-migration-recovery-and-format-compatibility.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-help | MAIL-0090-12 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-log | MAIL-0090-12 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / admin commands | doveconf | MAIL-0090-12 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / admin commands | dovecot-sysreport | MAIL-0090-12 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / admin commands | dovecot | MAIL-0090-12 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-compress-connect | MAIL-0081-07 | [0081 POP3, submission relay and protocol proxying](Todo/0081-mail-pop3-submission-relay-and-protocol-proxying.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-sieve | MAIL-0085-11 | [0085 Sieve and native mail automation](Todo/0085-mail-sieve-and-native-mail-automation.md) | Proposed / unverified |
| Dovecot / admin commands | pigeonhole | MAIL-0085-11 | [0085 Sieve and native mail automation](Todo/0085-mail-sieve-and-native-mail-automation.md) | Proposed / unverified |
| Dovecot / admin commands | sieve-dump | MAIL-0085-11 | [0085 Sieve and native mail automation](Todo/0085-mail-sieve-and-native-mail-automation.md) | Proposed / unverified |
| Dovecot / admin commands | sieve-filter | MAIL-0085-11 | [0085 Sieve and native mail automation](Todo/0085-mail-sieve-and-native-mail-automation.md) | Proposed / unverified |
| Dovecot / admin commands | sieve-test | MAIL-0085-11 | [0085 Sieve and native mail automation](Todo/0085-mail-sieve-and-native-mail-automation.md) | Proposed / unverified |
| Dovecot / admin commands | sievec | MAIL-0085-11 | [0085 Sieve and native mail automation](Todo/0085-mail-sieve-and-native-mail-automation.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-pw | MAIL-0074-06 | [0074 Authentication and channel security](Todo/0074-mail-authentication-and-channel-security.md) | Proposed / unverified |
| Dovecot / admin commands | dovecot-lda | MAIL-0078-01 | [0078 MTA transports and extension interfaces](Todo/0078-mail-mta-transports-and-extension-interfaces.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-exec | MAIL-0089-06 | [0089 External integrations and extensibility](Todo/0089-mail-external-integrations-and-extensibility.md) | Proposed / unverified |
| Dovecot / admin commands | doveadm-stats | MAIL-0090-09 | [0090 Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md) | Proposed / unverified |
| Rspamd / modules | antivirus | MAIL-0089-03 | [0089 External integrations and extensibility](Todo/0089-mail-external-integrations-and-extensibility.md) | Proposed / unverified |
| Rspamd / modules | arc | MAIL-0086-06 | [0086 Mail authentication, signing and reports](Todo/0086-mail-mail-authentication-signing-and-reports.md) | Proposed / unverified |
| Rspamd / modules | asn | MAIL-0087-02 | [0087 Reputation, greylisting and abuse controls](Todo/0087-mail-reputation-greylisting-and-abuse-controls.md) | Proposed / unverified |
| Rspamd / modules | bayes_expiry | MAIL-0088-02 | [0088 Statistical learning and fuzzy scanning](Todo/0088-mail-statistical-learning-and-fuzzy-scanning.md) | Proposed / unverified |
| Rspamd / modules | chartable | MAIL-0084-11 | [0084 Spam analysis core and policy](Todo/0084-mail-spam-analysis-core-and-policy.md) | Proposed / unverified |
| Rspamd / modules | clickhouse | MAIL-0089-08 | [0089 External integrations and extensibility](Todo/0089-mail-external-integrations-and-extensibility.md) | Proposed / unverified |
| Rspamd / modules | elastic | MAIL-0089-08 | [0089 External integrations and extensibility](Todo/0089-mail-external-integrations-and-extensibility.md) | Proposed / unverified |
| Rspamd / modules | elasticsearch | MAIL-0089-08 | [0089 External integrations and extensibility](Todo/0089-mail-external-integrations-and-extensibility.md) | Proposed / unverified |
| Rspamd / modules | metadata_exporter | MAIL-0089-08 | [0089 External integrations and extensibility](Todo/0089-mail-external-integrations-and-extensibility.md) | Proposed / unverified |
| Rspamd / modules | metric_exporter | MAIL-0089-08 | [0089 External integrations and extensibility](Todo/0089-mail-external-integrations-and-extensibility.md) | Proposed / unverified |
| Rspamd / modules | dcc | MAIL-0089-04 | [0089 External integrations and extensibility](Todo/0089-mail-external-integrations-and-extensibility.md) | Proposed / unverified |
| Rspamd / modules | external_services | MAIL-0089-04 | [0089 External integrations and extensibility](Todo/0089-mail-external-integrations-and-extensibility.md) | Proposed / unverified |
| Rspamd / modules | dkim | MAIL-0086-02 | [0086 Mail authentication, signing and reports](Todo/0086-mail-mail-authentication-signing-and-reports.md) | Proposed / unverified |
| Rspamd / modules | dkim_signing | MAIL-0086-03 | [0086 Mail authentication, signing and reports](Todo/0086-mail-mail-authentication-signing-and-reports.md) | Proposed / unverified |
| Rspamd / modules | dmarc | MAIL-0086-04 | [0086 Mail authentication, signing and reports](Todo/0086-mail-mail-authentication-signing-and-reports.md) | Proposed / unverified |
| Rspamd / modules | external_relay | MAIL-0086-08 | [0086 Mail authentication, signing and reports](Todo/0086-mail-mail-authentication-signing-and-reports.md) | Proposed / unverified |
| Rspamd / modules | force_actions | MAIL-0084-05 | [0084 Spam analysis core and policy](Todo/0084-mail-spam-analysis-core-and-policy.md) | Proposed / unverified |
| Rspamd / modules | whitelist | MAIL-0084-05 | [0084 Spam analysis core and policy](Todo/0084-mail-spam-analysis-core-and-policy.md) | Proposed / unverified |
| Rspamd / modules | fuzzy_check | MAIL-0088-04 | [0088 Statistical learning and fuzzy scanning](Todo/0088-mail-statistical-learning-and-fuzzy-scanning.md) | Proposed / unverified |
| Rspamd / modules | gpt | MAIL-0089-05 | [0089 External integrations and extensibility](Todo/0089-mail-external-integrations-and-extensibility.md) | Proposed / unverified |
| Rspamd / modules | greylist | MAIL-0087-04 | [0087 Reputation, greylisting and abuse controls](Todo/0087-mail-reputation-greylisting-and-abuse-controls.md) | Proposed / unverified |
| Rspamd / modules | hfilter | MAIL-0084-10 | [0084 Spam analysis core and policy](Todo/0084-mail-spam-analysis-core-and-policy.md) | Proposed / unverified |
| Rspamd / modules | maillist | MAIL-0084-10 | [0084 Spam analysis core and policy](Todo/0084-mail-spam-analysis-core-and-policy.md) | Proposed / unverified |
| Rspamd / modules | mid | MAIL-0084-10 | [0084 Spam analysis core and policy](Todo/0084-mail-spam-analysis-core-and-policy.md) | Proposed / unverified |
| Rspamd / modules | once_received | MAIL-0084-10 | [0084 Spam analysis core and policy](Todo/0084-mail-spam-analysis-core-and-policy.md) | Proposed / unverified |
| Rspamd / modules | history_redis | MAIL-0089-09 | [0089 External integrations and extensibility](Todo/0089-mail-external-integrations-and-extensibility.md) | Proposed / unverified |
| Rspamd / modules | known_senders | MAIL-0087-06 | [0087 Reputation, greylisting and abuse controls](Todo/0087-mail-reputation-greylisting-and-abuse-controls.md) | Proposed / unverified |
| Rspamd / modules | replies | MAIL-0087-06 | [0087 Reputation, greylisting and abuse controls](Todo/0087-mail-reputation-greylisting-and-abuse-controls.md) | Proposed / unverified |
| Rspamd / modules | milter_headers | MAIL-0084-14 | [0084 Spam analysis core and policy](Todo/0084-mail-spam-analysis-core-and-policy.md) | Proposed / unverified |
| Rspamd / modules | mime_types | MAIL-0084-09 | [0084 Spam analysis core and policy](Todo/0084-mail-spam-analysis-core-and-policy.md) | Proposed / unverified |
| Rspamd / modules | multimap | MAIL-0084-08 | [0084 Spam analysis core and policy](Todo/0084-mail-spam-analysis-core-and-policy.md) | Proposed / unverified |
| Rspamd / modules | trie | MAIL-0084-08 | [0084 Spam analysis core and policy](Todo/0084-mail-spam-analysis-core-and-policy.md) | Proposed / unverified |
| Rspamd / modules | mx_check | MAIL-0087-07 | [0087 Reputation, greylisting and abuse controls](Todo/0087-mail-reputation-greylisting-and-abuse-controls.md) | Proposed / unverified |
| Rspamd / modules | neural | MAIL-0088-03 | [0088 Statistical learning and fuzzy scanning](Todo/0088-mail-statistical-learning-and-fuzzy-scanning.md) | Proposed / unverified |
| Rspamd / modules | phishing | MAIL-0084-12 | [0084 Spam analysis core and policy](Todo/0084-mail-spam-analysis-core-and-policy.md) | Proposed / unverified |
| Rspamd / modules | ratelimit | MAIL-0087-05 | [0087 Reputation, greylisting and abuse controls](Todo/0087-mail-reputation-greylisting-and-abuse-controls.md) | Proposed / unverified |
| Rspamd / modules | rbl | MAIL-0087-01 | [0087 Reputation, greylisting and abuse controls](Todo/0087-mail-reputation-greylisting-and-abuse-controls.md) | Proposed / unverified |
| Rspamd / modules | regexp | MAIL-0084-07 | [0084 Spam analysis core and policy](Todo/0084-mail-spam-analysis-core-and-policy.md) | Proposed / unverified |
| Rspamd / modules | reputation | MAIL-0087-03 | [0087 Reputation, greylisting and abuse controls](Todo/0087-mail-reputation-greylisting-and-abuse-controls.md) | Proposed / unverified |
| Rspamd / modules | rspamd_update | MAIL-0089-07 | [0089 External integrations and extensibility](Todo/0089-mail-external-integrations-and-extensibility.md) | Proposed / unverified |
| Rspamd / modules | spamassassin | MAIL-0084-15 | [0084 Spam analysis core and policy](Todo/0084-mail-spam-analysis-core-and-policy.md) | Proposed / unverified |
| Rspamd / modules | spamtrap | MAIL-0087-08 | [0087 Reputation, greylisting and abuse controls](Todo/0087-mail-reputation-greylisting-and-abuse-controls.md) | Proposed / unverified |
| Rspamd / modules | spf | MAIL-0086-01 | [0086 Mail authentication, signing and reports](Todo/0086-mail-mail-authentication-signing-and-reports.md) | Proposed / unverified |
| Rspamd / modules | url_redirector | MAIL-0084-13 | [0084 Spam analysis core and policy](Todo/0084-mail-spam-analysis-core-and-policy.md) | Proposed / unverified |
| Rspamd / modules | p0f | MAIL-0087-09 | [0087 Reputation, greylisting and abuse controls](Todo/0087-mail-reputation-greylisting-and-abuse-controls.md) | Proposed / unverified |
| Rspamd / modules | bimi | MAIL-0086-09 | [0086 Mail authentication, signing and reports](Todo/0086-mail-mail-authentication-signing-and-reports.md) | Proposed / unverified |
| Rspamd / modules | aws_s3 | MAIL-0089-12 | [0089 External integrations and extensibility](Todo/0089-mail-external-integrations-and-extensibility.md) | Proposed / unverified |
| Rspamd / modules | contextal | MAIL-0089-12 | [0089 External integrations and extensibility](Todo/0089-mail-external-integrations-and-extensibility.md) | Proposed / unverified |
| Rspamd / modules | http_headers | MAIL-0089-12 | [0089 External integrations and extensibility](Todo/0089-mail-external-integrations-and-extensibility.md) | Proposed / unverified |
| Rspamd / modules | maps_stats | MAIL-0089-12 | [0089 External integrations and extensibility](Todo/0089-mail-external-integrations-and-extensibility.md) | Proposed / unverified |
| Rspamd / workers | normal | MAIL-0089-02 | [0089 External integrations and extensibility](Todo/0089-mail-external-integrations-and-extensibility.md) | Proposed / unverified |
| Rspamd / workers | proxy | MAIL-0089-02 | [0089 External integrations and extensibility](Todo/0089-mail-external-integrations-and-extensibility.md) | Proposed / unverified |
| Rspamd / workers | controller | MAIL-0089-02 | [0089 External integrations and extensibility](Todo/0089-mail-external-integrations-and-extensibility.md) | Proposed / unverified |
| Rspamd / workers | fuzzy-storage | MAIL-0089-02 | [0089 External integrations and extensibility](Todo/0089-mail-external-integrations-and-extensibility.md) | Proposed / unverified |
| Rspamd / protocols | HTTP-JSON | MAIL-0089-01 | [0089 External integrations and extensibility](Todo/0089-mail-external-integrations-and-extensibility.md) | Proposed / unverified |
| Rspamd / protocols | Milter | MAIL-0089-01 | [0089 External integrations and extensibility](Todo/0089-mail-external-integrations-and-extensibility.md) | Proposed / unverified |
| Rspamd / protocols | RSPAMC | MAIL-0089-01 | [0089 External integrations and extensibility](Todo/0089-mail-external-integrations-and-extensibility.md) | Proposed / unverified |
| Rspamd / protocols | spamc | MAIL-0089-01 | [0089 External integrations and extensibility](Todo/0089-mail-external-integrations-and-extensibility.md) | Proposed / unverified |
| Rspamd / protocols | HTTPCrypt | MAIL-0089-01 | [0089 External integrations and extensibility](Todo/0089-mail-external-integrations-and-extensibility.md) | Proposed / unverified |
| Rspamd / removed aliases | emails | MAIL-0087-01 | [0087 Reputation, greylisting and abuse controls](Todo/0087-mail-reputation-greylisting-and-abuse-controls.md) | Proposed / unverified |
| Rspamd / removed aliases | surbl | MAIL-0087-01 | [0087 Reputation, greylisting and abuse controls](Todo/0087-mail-reputation-greylisting-and-abuse-controls.md) | Proposed / unverified |
| Rspamd / removed aliases | ip_score | MAIL-0087-03 | [0087 Reputation, greylisting and abuse controls](Todo/0087-mail-reputation-greylisting-and-abuse-controls.md) | Proposed / unverified |
| Rspamd / removed aliases | url_reputation | MAIL-0087-03 | [0087 Reputation, greylisting and abuse controls](Todo/0087-mail-reputation-greylisting-and-abuse-controls.md) | Proposed / unverified |
| Rspamd / removed aliases | url_tags | MAIL-0087-03 | [0087 Reputation, greylisting and abuse controls](Todo/0087-mail-reputation-greylisting-and-abuse-controls.md) | Proposed / unverified |
