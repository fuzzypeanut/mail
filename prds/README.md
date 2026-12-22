# Mail PRDs

Product requirements for Mail. They were moved here from the [platform repository](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/README.md) on 2026-12-22; their earlier history is there.

## Open

Implement 0062 to 0065 in order, one at a time, because they change the same worker.

- [0062 Mail: bounded Sent-copy reconciliation](Todo/0062-mail-sent-copy-reconciliation.md)
- [0063 Mail: retrying a failed send keeps draft edits](Todo/0063-mail-retry-preserves-drafts.md)
- [0064 Mail: consistent send authority](Todo/0064-mail-send-authority.md)
- [0065 Mail: isolate slow deliveries](Todo/0065-mail-delivery-isolation.md)
- [0067 Mail: settings levels and blocked senders](Todo/0067-mail-settings-and-blocked-senders.md), after [0066](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0066-settings-levels.md)

## Done

- [0011 Native Mail](Done/0011-mail-proposal.md)
- [0044 Mail increment 2: organize and find](Done/0044-mail-organize-and-find.md)
- [0045 Mail increment 3: daily productivity](Done/0045-mail-daily-productivity.md)
- [0046 Mail increment 4: automation and collaboration](Done/0046-mail-automation-and-collaboration.md)
- [Mail scheduling delivery capability — `org.example.mail.scheduling` 1.0.0](Done/mail-calendar-delivery.md)

## Conventions

- `Todo/` holds open PRDs and `Done/` holds closed ones. A PRD moves to `Done/` when its implementation is complete and its CI verification passes.
- Numbers are shared by all FuzzyPeanut repositories. Take the next free one from the [platform index](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/README.md), which also holds the execution order, and add an entry there.
- PRDs that concern the platform or several applications stay in the platform repository.
- PRDs written before the move name files by their platform path. `components/mail/` there is the root of this repository.

Related PRDs in the platform repository: [Files cross-application capabilities](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Done/files-capabilities.md) and [0058 Self-hosted mail](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0058-integrated-mail-hosting.md), which is a separate, optional provider.
