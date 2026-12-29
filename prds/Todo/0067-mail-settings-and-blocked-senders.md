# PRD 0067 — Mail: settings levels and blocked senders

Status: **In progress; proposed 2026-12-22.** The matching of entries (B-1) and the rule check (B-15) exist with unit tests. The personal level is stored and applied: the member's own personal and effective settings v1 routes, B-2, B-5, B-6, B-11 and B-12 for the personal list, and the personal part of B-13 ([verification](../../VERIFICATION.md#blocked-senders-personal-level-prd-0067)). The server and organization levels are stored and applied for blocked senders, mail domains, days to keep downloaded content and notifications, with the platform's settings permission check, a diagnosis of a member's settings and the settings declaration: B-3, B-4, the server and organization part of B-2, B-14 (the limit, the migration of existing preferences and the removal of older content from Mail only) and the audit record of B-10 ([verification](../../VERIFICATION.md#settings-levels-server-and-organization-prd-0067), which also lists the questions left to the owner), and a server limit below an organization's is confirmed by the server administrator, who is shown the affected organizations (the owner's decision of 2026-12-24). The personal settings route serves blocked senders, notifications, mark as read, next message after an action and undo time, from the same store as the preferences. They use the settings permission check and the declaration fields of [platform PR 187](https://github.com/fuzzypeanut/fuzzypeanut/pull/187) and [188](https://github.com/fuzzypeanut/fuzzypeanut/pull/188), which the pinned platform contains. The reader blocks a sender or a domain (B-7), and a message in Junk names the levels that block it (B-8). An administrator with the diagnosis permission can check a sender for a member's mailbox, through the API and in Mail settings (B-9), and each check and each diagnosis is audited and listed for the member in Mail settings (B-10, as far as Mail owns it). Not built: the settings pages of the server and organization levels, which 0066 puts in the Shell, and which are in open platform pull requests; and, because the platform has no interface for them yet, the member's view of these records outside Mail, the administrator's name in it, and choosing the member by name ([what is needed from the platform, and the state of each criterion](../../VERIFICATION.md#settings-levels-server-and-organization-prd-0067)). B-13 is measured with all three lists. **2026-12-26, platform pinned at `03cc213`:** the platform now answers the server's and an organization's settings, a diagnosis and the check of a sender only through its administrative Gateway, which Mail's tests follow; a diagnosis of another member shows a default account that the member reaches only through a group, when Authorization confirms the membership and the operator admitted the group for diagnosis (0066 S-8); and, as a consequence of the first, the form of B-9 in Mail's own settings is refused in an installation, because Mail's module is served by the workspace Gateway ([details and what is needed from the platform](../../VERIFICATION.md#settings-levels-server-and-organization-prd-0067)). **2026-12-27:** Mail's part of those pages is built: the declaration says that the server and organization lists have no effect without a mail domain (B-4), and an organization's settings can be read with the server's values beside them (B-3; 0066 S-14). **Open:** B-3 and B-4 on the pages themselves ([platform PR 204](https://github.com/fuzzypeanut/fuzzypeanut/pull/204), [207](https://github.com/fuzzypeanut/fuzzypeanut/pull/207) and [209](https://github.com/fuzzypeanut/fuzzypeanut/pull/209)); B-9 in an installation, which needs a route and a place for an application's test on the administration origin, and the member by name; B-10 outside Mail (0066 S-9). *Provisional, for the owner:* an organization administrator is shown the server's blocked senders; the form stays in Mail settings as it is until the platform has a place for an application's test on the administration origin; nothing in Mail goes around the administrative Gateway. The first complete use of [server, organization and personal settings (0066)](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0066-settings-levels.md), which it depends on. The [Mail PRD](../Done/0011-mail-proposal.md) holds the shared context and security obligations.

## Goal

- A server administrator blocks spammer.com for every organization's mailboxes. On a multi-organization installation, an organization administrator can block more for their own.
- A member blocks exboyfriend.org for their own.
- When someone asks where a message went, an administrator can see which list caught it, even if the member forgot making the block.

## What blocking can do

Mail connects to mailboxes hosted elsewhere. The provider has already accepted a message before Mail sees it, so Mail can't refuse it. Mail moves it to **Junk**. The interface says this and never claims that delivery was refused.

Refusing mail before delivery needs [self-hosted mail (0058)](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0058-integrated-mail-hosting.md), which should use the same server and organization lists.

Senders can forge addresses. A block matches the address shown in From. It is a filter, not proof of who sent the message.

## Settings

| Setting | Level | Rule |
| --- | --- | --- |
| Blocked senders | Server, organization, personal | `merge` |
| Mail domains ("our domains") | Server, organization | `merge` |
| Days to keep downloaded content | Server, organization, personal; personal value set per mailbox | `limit` (maximum) |
| New-mail notifications | Server, organization, personal | `override` |
| Mark as read, next message after an action, undo time, default account | Personal | |
| Rules | Personal, per mailbox | |
| Signatures and templates | Personal, `private` | |

Approved mail providers stay in the operator's configuration.

**Which mailboxes the server and organization lists cover** (*proposed*): only mailboxes whose address is in the mail domains that apply to that organization. A member may also have connected a private mailbox, and "our domain" does not include it. The personal list covers every mailbox the member owns.

## Requirements

| ID | Measurable acceptance criterion | Verification |
| --- | --- | --- |
| B-1 | An entry is a full address or a domain. A domain also matches its subdomains, but not other domains that end in the same text: `spammer.com` matches `mail.spammer.com` and not `notspammer.com`. Matching ignores case and handles international domains. | Unit: table of matches and non-matches |
| B-2 | New Inbox mail with any From address on an applicable list moves to Junk before rules run. Rules don't run on it, and it causes no notification. | Service: each level alone, all three, none, and a message with two From addresses |
| B-3 | The lists of all levels add together. Neither a member nor an organization administrator can remove or except an entry from a level above, through the interface or the API. | Service |
| B-4 | The server and organization lists apply only to mailboxes in the mail domains. If no domain is set, the page says that the list has no effect. An organization's entries never affect another organization. | Service: one member with a mailbox in the domain and a private one; two organizations |
| B-5 | In a shared mailbox, the owner's personal list applies. A delegate's list does not move messages there. | Service: owner and full delegate |
| B-6 | Blocking applies to mail that arrives afterwards. Removing an entry doesn't move earlier messages back. The interface says both. | Service and browser |
| B-7 | The reader offers **Block sender** and **Block domain**, with an undo. For a widely used provider such as gmail.com, blocking the domain asks for confirmation. | Browser |
| B-8 | A blocked message opened in Junk shows every level that blocks it: **Blocked by the server**, **Blocked by your organization** or **Blocked by you**, with a link to the personal entry when there is one. | Browser |
| B-9 | An administrator with the diagnosis permission enters a member's mailbox, a sender address and, optionally, the sender's display name. The answer names each matching blocked entry, its level and when it was added. If nothing blocks the sender, it also says whether the member's rules move the message: **yes**, **no** or **can't tell** ([below](#checking-rules-without-a-message)). It never looks up or shows a message, subject, recipient or list of messages. | Service, including the raw response, and browser |
| B-10 | That lookup and any view of a member's settings are audited and visible to the member under 0066. | Service and browser |
| B-11 | If Junk doesn't exist it is created. If the move fails, the message stays in the Inbox, the move is retried at the next synchronization, and nothing is lost. | Service: provider that refuses the folder; connection cut during the move |
| B-12 | A meeting reply from a blocked sender is not passed to Calendar. | Service |
| B-13 | With 10,000 server, 10,000 organization and 1,000 personal entries, checking 500 new messages adds less than 1 second to a synchronization. | Performance suite |
| B-14 | Existing preferences keep their values. Downloaded content older than a new server or organization limit is removed from Mail only, never from the mail server. | Migration and service tests |
| B-15 | The rule check uses the same evaluation code and order as live mail. | Unit: the table below; for complete input, the check and live evaluation agree |

## Checking rules without a message

Rules can test the sender, recipients and subject, joined by *all* or *any*. A sender condition compares both the address and the display name. The check knows only what the administrator entered, so each condition is **true**, **false** or **unknown**:

| Condition | Result |
| --- | --- |
| Sender, and the address or the entered name matches | True |
| Sender, neither matches, and a name was entered | False |
| Sender, the address doesn't match, and no name was entered | Unknown |
| Subject or recipient | Unknown |

| Rule | True | False | Unknown |
| --- | --- | --- | --- |
| *All* conditions | All are true | At least one is false | Otherwise |
| *Any* condition | At least one is true | All are false | Otherwise |

Enabled rules are checked in order, as for live mail:

- **Yes:** a true rule moves the message, and no earlier unknown rule could move it elsewhere or stop the rules first. The answer names the rule and the folder.
- **Can't tell:** the result depends on an unknown rule. The answer names that rule and the kind of information missing, for example "Depends on the subject". It doesn't guess.
- **No:** no rule could move it.

If the sender is blocked, rules don't run, and the answer says so.

Required test cases. The administrator enters `alice@example.test` and the name "Alice", unless stated otherwise. Each rule moves the message to a folder.

| Rules | Answer |
| --- | --- |
| *All*: sender is alice@example.test, subject contains "invoice" | Can't tell: subject |
| *Any*: sender is alice@example.test, subject contains "invoice" | Yes |
| *All*: sender is bob@example.test, subject contains "invoice" | No |
| *Any*: sender is bob@example.test, subject contains "invoice" | Can't tell: subject |
| *All*: sender contains "Alice Smith", no name entered | Can't tell: sender name |
| An unknown rule that stops further rules, then a true rule | Can't tell |
| A true rule that moves the message, then an unknown rule | Yes |

Every case also checks that the raw response contains no subject, recipient or other message data, with matching messages present in the mailbox.

## B-1 on a hosted mailbox

On a mailbox that Engine A hosts ([0093](0093-mail-hosting-engines.md), E-13) the store's script does the matching, not `src/blocking.rs`. [The match table](../../tests/engine/render-fixtures/blocked-matching/cases.json) gives both the same cases. Where they differ, the case names the difference and its disposition against B-1: which side is right and why it stands. All are provisional and wait for the owner (0093, Order, step 8, "Second review of the renderer").

## Out of scope

- Refusing, bouncing or deleting messages.
- Blocking outgoing mail to a domain.
- An allow list, spam scoring and shared public block lists.
- Applying a block to messages already received.
