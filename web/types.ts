export type Context = {
  organization: string
  user?: {actorId: string}
  route?: string
  location?: string
  signal: AbortSignal
  navigate?: (path: string) => boolean
  /** A one-shot contextual action the member chose (PRD 0042); its values are untrusted input. */
  action?: Readonly<{handler: string; values: Readonly<Record<string, unknown>>}>
  subscribeOptionalCapabilities?: (listener: (bindings: Readonly<Record<string, string>>) => void) => () => void
  request<T>(path: string, options?: RequestInit): Promise<T>
  /** Other applications that offer an interface (platform contracts/services). A Shell without it has no such applications. */
  services?: {
    providers(interfaceId: string, major: number): Promise<{pluginId: string; name: string; version: string}[]>
    request(pluginId: string, interfaceId: string, major: number, path: string, options?: RequestInit & {maxBytes?: number}): Promise<Response>
  }
}

export type Security = 'tls' | 'starttls'
export type Endpoint = {host: string; port: number; security: Security}
export type Provider = {id: string; name: string; imap: Endpoint; smtp: Endpoint; domains: string[]}
export type AccountStatus = 'pending' | 'connected' | 'syncing' | 'error' | 'credentials' | 'disabled'
export type Account = {
  id: string; revision: number; displayName: string; email: string; provider: string; imap: Endpoint; smtp: Endpoint
  username: string; sentCopy: 'append' | 'server'; status: AccountStatus; statusCode: string | null; lastSyncAt: string | null
  keywordsSupported: boolean; syncPending: boolean; hasCredential: boolean; retentionDays: number | null
  access: 'owner' | 'full' | 'read'; shared: boolean; send?: boolean; paused?: boolean
}
export type Role = 'inbox' | 'drafts' | 'sent' | 'archive' | 'junk' | 'trash' | 'all' | 'flagged'
export type Folder = {
  id: string; accountId: string; path: string; name: string; delimiter: string | null; role: Role | null
  selectable: boolean; total: number; unread: number; lastSyncAt: string | null; cached: number
}
export type Mailbox = {name?: string; address: string}
export type Summary = {
  id: string; accountId: string; folderId: string; subject: string; from: Mailbox; recipients: {to: Mailbox[]; cc: Mailbox[]}
  sentAt: string; seen: boolean; flagged: boolean; answered: boolean; hasAttachments: boolean; keywords: string[]
  preview: string; size: number; snoozedUntil: string | null; folderRole: Role | null; threadCount: number
  /** In a conversation: the same message in other folders, shown once. */
  copies?: Copy[]
}
export type Copy = {id: string; folderId: string; folderRole: Role | null}
export type Attachment = {index: number; name: string; contentType: string; size: number; inline: boolean; contentId: string | null}
export type Image = {index: number; source: 'inline' | 'remote' | 'missing'; attachment?: number}
export type Invitation = {
  method: string; uid: string | null; summary: string; location: string | null; start: string | null; startZone: string | null
  end: string | null; organizer: string | null; attendees: {address: string; status: string | null}[]; sequence: number
}
export type Body = {
  html: string | null; text: string; images: Image[]; remoteBlocked: number; attachments: Attachment[]
  replyTo: Mailbox[]; to: Mailbox[]; cc: Mailbox[]; bcc: Mailbox[]; listUnsubscribe: string | null; invitation: Invitation | null
}
/** For a message in Junk: the levels whose blocked senders match it now, and the member's own entries that do (PRD 0067 B-8). */
export type BlockedBy = {levels: ('server' | 'organization' | 'personal')[]; entries: string[]}
export type Detail = Summary & {body: Body; messageId: string | null; allAttachments: Attachment[]; blockedBy?: BlockedBy}
export type DraftAttachment = {id: string; name: string; contentType: string; size: number; received: number}
export type Draft = {
  id: string; accountId: string; revision: number; to: Mailbox[]; cc: Mailbox[]; bcc: Mailbox[]; subject: string; html: string
  inReplyTo: string | null; mode: 'reply' | 'reply-all' | 'forward' | null; state: 'editing' | 'submitted'; updatedAt: string
  attachments: DraftAttachment[]
}
export type DraftSummary = {id: string; accountId: string; revision: number; subject: string; to: Mailbox[]; updatedAt: string}
export type Submission = {
  id: string; accountId: string; draftId: string | null; subject: string
  status: 'scheduled' | 'queued' | 'sending' | 'relayed' | 'failed' | 'unknown' | 'cancelled'
  sentCopy: string; errorCode: string | null; notBefore: string; attempts: number; createdAt: string; updatedAt: string; recipients: number
}
export type Page<T> = {items: T[]; nextCursor: string | null}
/** A message list source: a folder or a unified view across accounts. */
export type View = {kind: 'folder'; folder: string; account: string} | {kind: 'unified'; name: 'inbox' | 'flagged' | 'snoozed'}
  | {kind: 'drafts'} | {kind: 'outbox'} | {kind: 'search'}
export type Filters = {q: string; from: string; to: string; after: string; before: string; attachment: boolean; unread: boolean; account: string; label: string}
