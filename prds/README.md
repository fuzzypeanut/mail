# Mail PRDs

Product requirements for Mail. They were moved here from the [platform repository](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/README.md) on 2026-12-22; their earlier history is there.

## Open

- [0067 Mail: settings levels and blocked senders](Todo/0067-mail-settings-and-blocked-senders.md), after [0066](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0066-settings-levels.md)
- [0099 Mail as the application messaging gateway](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0099-mail-plugin-routing.md) (proposed, for after 1.0.0). The PRD is in the platform repository, because it needs platform contracts. Mail's part is the routes, the delivery to applications, the sending capability and the administration page.

### Hosting engines (proposed)

- [0093 Mail: two hosting engines behind one interface](Todo/0093-mail-hosting-engines.md). Engine A runs pinned Postfix, Dovecot CE and Rspamd containers that Mail configures. Engine B is the native roadmap below. The owner approved the direction and its 18 decisions on 2026-12-23. Order step 7 is built (the engine interface, its contract fixtures against a test double, and the no-engine default). Of order step 8, the engine image lock, its admission check and the Engine A deployment definitions exist (piece 8a), checked by parsing, and so does the configuration renderer for the three programs (piece 8b), checked against fixtures and the pinned programs' own checkers: nothing is deployed, nothing calls the renderer, and there is no agent or engine. Mail's own hosting state (tables and service layer, against the test double) is built as well; nothing calls it. Since 2026-12-25 the agent, the revision protocol and Mail's Engine A adapter exist (piece 8c) and run in the test harness on Compose: 9 of the 12 contract scenarios pass against the real engine, 2 are unsupported and 1 fails; the lease is not built and there is still no route. The platform index entry and the other platform edits are tracked in [platform issue 184](https://github.com/fuzzypeanut/fuzzypeanut/issues/184).
  - [Engine A licence review](0093-engine-a-licence-review.md): evidence for the 0093 licence gate from the three pinned images, with findings, the conditions to meet before an engine image is published, and the points still open for the owner. It approves nothing.
- [0094 Mail: Engine B starts from Mailhold](Todo/0094-mail-engine-b-from-mailhold.md). The owner decided on 2026-12-25 to start Engine B from Mailhold, a Rust mail server of the owner's, instead of from an empty tree. The PRD records the audit of that source, the import plan and how the roadmap below changes. It changes no gate, and nothing is imported yet.

### Native hosting parity roadmap (proposed)

[Feature matrix](mail-native-parity-matrix.md) · [Catalog crosswalk](mail-native-parity-catalog.md) · [Machine-readable matrix](mail-native-parity-matrix.json). These increments implement Engine B: optional native Rust hosting with Postfix, Dovecot CE and Rspamd functional parity, which replaces Engine A ([0093](Todo/0093-mail-hosting-engines.md)) part by part. They depend on the owner-directed platform 0058 architecture and its shared-number index; all implementation PRDs remain proposed. [0072](Todo/0072-mail-baseline-and-parity-contract.md), the first of the 21, is implemented and verified: its completion gate is met and `bash tests/parity.sh` enforces it. It stays open until the owner confirms or changes the seven provisional answers (P-1 to P-7) and the identifier classification. 0073 proceeds on the provisional answers. 0072 gated 0073 and Engine B only, not 0093 ([0093, decision 10](Todo/0093-mail-hosting-engines.md#owner-decision-register-2026-12-23)). The [confirmed dispositions](Todo/0072-mail-baseline-and-parity-contract.md#owner-compatibility-decision-register) limit the parity target. Execute 0077 **stage A** after 0074 and before 0075 (real durable acceptance prerequisite); complete 0077 **stage B** after 0076. 0075-I is the ingress gate for 0076, 0077-B and 0084; finish full 0075 integration after the downstream dependencies in the stage graph. See the [stage dependency graph](mail-native-parity-matrix.md#prd-roadmap) and [0077 acceptance gates](Todo/0077-mail-durable-outbound-delivery-and-queue-engine.md#stage-a--durable-acceptance-prerequisite-before-0075).

- [0072 Native Mail: Baseline and parity contract](Todo/0072-mail-baseline-and-parity-contract.md): implemented and verified; open until the owner confirms the provisional answers P-1 to P-7 and the classification
- [0073 Native Mail: Hosting lifecycle and domain provisioning](Todo/0073-mail-hosting-lifecycle-and-domain-provisioning.md)
- [0074 Native Mail: Authentication and channel security](Todo/0074-mail-authentication-and-channel-security.md)
- [0075 Native Mail: SMTP ingress and anti-relay safeguards](Todo/0075-mail-smtp-ingress-and-anti-relay-safeguards.md)
- [0076 Native Mail: Address rewriting, maps and routing](Todo/0076-mail-address-rewriting-maps-and-routing.md)
- [0077 Native Mail: Durable outbound delivery and queue engine](Todo/0077-mail-durable-outbound-delivery-and-queue-engine.md)
- [0078 Native Mail: MTA transports and extension interfaces](Todo/0078-mail-mta-transports-and-extension-interfaces.md)
- [0079 Native Mail: Native mailbox storage and delivery](Todo/0079-mail-native-mailbox-storage-and-delivery.md)
- [0080 Native Mail: IMAP server and extensions](Todo/0080-mail-imap-server-and-extensions.md)
- [0081 Native Mail: POP3, submission relay and protocol proxying](Todo/0081-mail-pop3-submission-relay-and-protocol-proxying.md)
- [0082 Native Mail: Sharing, quotas, retention and policy](Todo/0082-mail-sharing-quotas-retention-and-policy.md)
- [0083 Native Mail: Search, indexing and repair](Todo/0083-mail-search-indexing-and-repair.md)
- [0084 Native Mail: Spam analysis core and policy](Todo/0084-mail-spam-analysis-core-and-policy.md)
- [0085 Native Mail: Sieve and native mail automation](Todo/0085-mail-sieve-and-native-mail-automation.md)
- [0086 Native Mail: Mail authentication, signing and reports](Todo/0086-mail-mail-authentication-signing-and-reports.md)
- [0087 Native Mail: Reputation, greylisting and abuse controls](Todo/0087-mail-reputation-greylisting-and-abuse-controls.md)
- [0088 Native Mail: Statistical learning and fuzzy scanning](Todo/0088-mail-statistical-learning-and-fuzzy-scanning.md)
- [0089 Native Mail: External integrations and extensibility](Todo/0089-mail-external-integrations-and-extensibility.md)
- [0090 Native Mail: Administrative tooling and diagnosis](Todo/0090-mail-administrative-tooling-and-diagnosis.md)
- [0091 Native Mail: Migration, recovery and format compatibility](Todo/0091-mail-migration-recovery-and-format-compatibility.md)
- [0092 Native Mail: Production qualification and parity closure](Todo/0092-mail-production-qualification-and-parity-closure.md)

## Done

- [0011 Native Mail](Done/0011-mail-proposal.md)
- [0044 Mail increment 2: organize and find](Done/0044-mail-organize-and-find.md)
- [0045 Mail increment 3: daily productivity](Done/0045-mail-daily-productivity.md)
- [0046 Mail increment 4: automation and collaboration](Done/0046-mail-automation-and-collaboration.md)
- [Mail scheduling delivery capability — `org.example.mail.scheduling` 1.0.0](Done/mail-calendar-delivery.md)
- [0062 Mail: bounded Sent-copy reconciliation](Done/0062-mail-sent-copy-reconciliation.md)
- [0063 Mail: retrying a failed send keeps draft edits](Done/0063-mail-retry-preserves-drafts.md)
- [0064 Mail: consistent send authority](Done/0064-mail-send-authority.md)
- [0065 Mail: isolate slow deliveries](Done/0065-mail-delivery-isolation.md)

## Conventions

- `Todo/` holds open PRDs and `Done/` holds closed ones. A PRD moves to `Done/` when its implementation is complete and its CI verification passes.
- Numbers are shared by all FuzzyPeanut repositories. Take the next free one from the [platform index](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/README.md), which also holds the execution order, and add an entry there.
- PRDs that concern the platform or several applications stay in the platform repository.
- PRDs written before the move name files by their platform path. `components/mail/` there is the root of this repository.

Related PRDs in the platform repository: [Files cross-application capabilities](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Done/files-capabilities.md) and [0058 Self-hosted mail](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0058-integrated-mail-hosting.md), which is a separate, optional provider.
