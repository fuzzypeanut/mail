# PRD 0067 — Mail: settings levels and blocked senders

Status: **Not started; proposed 2026-12-22.** The first complete use of [server, organization and personal settings (0066)](https://github.com/fuzzypeanut/fuzzypeanut/blob/main/prds/Todo/0066-settings-levels.md), which it depends on. The [Mail PRD](../Done/0011-mail-proposal.md) holds the shared context and security obligations.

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
| B-9 | An administrator with the diagnosis permission enters a member's mailbox and a sender. The answer names the matching entry, its level, when it was added, and whether one of the member's rules would move the message. It shows no message content, subjects or list of messages. | Service, including the raw response, and browser |
| B-10 | That lookup and any view of a member's settings are audited and visible to the member under 0066. | Service and browser |
| B-11 | If Junk doesn't exist it is created. If the move fails, the message stays in the Inbox, the move is retried at the next synchronization, and nothing is lost. | Service: provider that refuses the folder; connection cut during the move |
| B-12 | A meeting reply from a blocked sender is not passed to Calendar. | Service |
| B-13 | With 10,000 server, 10,000 organization and 1,000 personal entries, checking 500 new messages adds less than 1 second to a synchronization. | Performance suite |
| B-14 | Existing preferences keep their values. Downloaded content older than a new server or organization limit is removed from Mail only, never from the mail server. | Migration and service tests |

## Out of scope

- Refusing, bouncing or deleting messages.
- Blocking outgoing mail to a domain.
- An allow list, spam scoring and shared public block lists.
- Applying a block to messages already received.
