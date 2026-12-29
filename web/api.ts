import type {Context} from './types'

export type Failure = {status?: number; code?: string}

export function failure(error: unknown): Failure {
  return error && typeof error === 'object' ? error as Failure : {}
}

const messages: Record<string, string> = {
  DESTINATION_NOT_APPROVED: 'Your administrator has not approved this mail server.',
  HOST_NOT_FOUND: 'The mail server name could not be found.',
  CONNECTION_FAILED: 'The mail server could not be reached.',
  TLS_FAILED: 'A secure connection could not be verified. Check the server name and security setting.',
  PROTOCOL_ERROR: 'The mail server returned an unexpected response.',
  ANSWER_TOO_LARGE: 'The mail server sent more than Mail accepts.',
  AUTHENTICATION_FAILED: 'The mail server rejected the user name or password.',
  SERVER_TIMEOUT: 'The mail server did not respond in time.',
  SERVER_UNAVAILABLE: 'The mail server is not available at the moment.',
  STALE_REVISION: 'This item changed in another window.',
  RECIPIENT_REQUIRED: 'Add at least one recipient.',
  ATTACHMENT_UPLOADING: 'Wait for attachments to finish uploading.',
  TOO_LARGE: 'This is larger than Mail allows.',
  ACCOUNT_EXISTS: 'This email address is already connected.',
  ACCOUNT_DISABLED: 'This mailbox is disabled.',
  HOSTED_ACCOUNT: 'This mailbox is hosted here. Its connection is managed by your administrator.',
  HOSTED_MAILBOX_DISABLED: 'Your administrator has disabled this mailbox.',
  HOSTED_MAILBOX_REMOVED: 'Your administrator has removed this mailbox.',
  HOSTED_DOMAIN_MOVING: 'This mailbox is being moved to another server. It will connect again by itself.',
  HOSTED_CHANGE_PENDING: 'This mailbox is being set up. It will connect by itself in a moment.',
  HOSTED_CREDENTIAL_REVOKED: 'Access to this mailbox was withdrawn. Ask your administrator to connect it again.',
  HOSTING_CHANGE_WAITS: 'An earlier change of mail hosting is not finished. Nothing was changed. Try again shortly.',
  PASSWORD_REQUIRED: 'Enter the password to change mail servers.',
  LIMIT_CONFLICT: 'Your administrator allows a shorter time for downloaded content.',
  MESSAGE_GONE: 'This message is no longer on the server.',
  MALFORMED_MESSAGE: 'This message could not be displayed safely.',
  ALREADY_SENDING: 'This message is already being sent.',
  NOT_SENT: 'This message was not sent.',
  DRAFT_SUBMITTED: 'This message is already being sent.',
  DRAFT_CHANGED: 'You edited this message after it failed, so it was not sent again. Choose Edit to send the current version.',
  ACCESS_PAUSED: 'This was not sent, because access to Mail was paused when it was due. Choose Try again to send it, or Edit to change or delete it. If the owner of this shared mailbox has no access to Mail, it can be sent only when the owner has access again.',
  SEND_NOT_PERMITTED: 'Ask the mailbox owner for individual full access to send from this address.',
  STORAGE_FULL: 'Your drafts, waiting messages and messages that could not be sent take all the space they may have. Delete drafts, cancel messages that wait, or send failed ones again.',
  TOO_MANY_DRAFTS: 'You have 1,000 drafts. Delete some of them first.',
  TOO_MANY_ATTACHMENTS: 'A message can have at most 100 attachments.',
  TOO_MANY_WAITING: '2,000 of your messages wait to be sent or could not be sent. Cancel some that wait, or send failed ones again.',
  TOO_MANY_RECIPIENTS: 'Send to at most 300 recipients.',
  STANDARD_FOLDER: 'Standard folders cannot be renamed or deleted.',
  NO_DESTINATION: 'This account has no matching folder.',
  OUTCOME_UNKNOWN: 'The server may or may not have accepted this message.',
  SENDER_REJECTED: 'The mail server refused the sender address.',
  RECIPIENT_REJECTED: 'The mail server refused a recipient address.',
  MESSAGE_REJECTED: 'The mail server refused this message.',
  MESSAGE_DEFERRED: 'The mail server asked to try again later.',
  ACCESS_DENIED: 'You no longer have access to Mail.',
  MAIL_UNAVAILABLE: 'Mail is temporarily unavailable.',
}

export function explain(error: unknown, fallback = 'Something went wrong. Try again.'): string {
  const {code, status} = failure(error)
  if (code && messages[code]) return messages[code]
  if (status === 413) return messages.TOO_LARGE
  return fallback
}

export function codeText(code: string | null | undefined): string {
  return (code && messages[code]) || 'The mail server reported a problem.'
}

export class Api {
  constructor(private readonly context: Context) {}
  get<T>(path: string, params?: Record<string, string | number | boolean | undefined | null>): Promise<T> {
    const query = new URLSearchParams()
    for (const [key, value] of Object.entries(params ?? {})) {
      if (value !== undefined && value !== null && value !== '' && value !== false) query.set(key, String(value))
    }
    return this.context.request<T>(query.size ? `${path}?${query}` : path)
  }
  send<T>(method: string, path: string, body?: unknown, headers?: Record<string, string>, signal?: AbortSignal): Promise<T> {
    return this.context.request<T>(path, {method, headers, signal, body: body === undefined ? undefined : JSON.stringify(body)})
  }
}

/** Ask again when Mail has no room at the moment. Only for requests that may arrive twice. */
export async function patiently<T>(request: () => Promise<T>, signal?: AbortSignal): Promise<T> {
  for (let wait = 1000; ; wait *= 2) {
    try { return await request() } catch (error) {
      if (failure(error).status !== 503 || wait > 16_000 || signal?.aborted) throw error
    }
    await new Promise(resolve => setTimeout(resolve, wait * (1 + Math.random() / 2)))
    signal?.throwIfAborted()
  }
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = ''
  for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000))
  return btoa(binary)
}

export function base64ToBytes(text: string): Uint8Array {
  const binary = atob(text)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i)
  return bytes
}

export function size(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${Math.round(bytes / 1024)} KB`
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`
}

const day = 24 * 3600 * 1000
export function shortDate(iso: string): string {
  const date = new Date(iso)
  const now = new Date()
  if (date.toDateString() === now.toDateString()) return date.toLocaleTimeString([], {hour: 'numeric', minute: '2-digit'})
  if (now.getTime() - date.getTime() < 6 * day) return date.toLocaleDateString([], {weekday: 'short'})
  if (date.getFullYear() === now.getFullYear()) return date.toLocaleDateString([], {month: 'short', day: 'numeric'})
  return date.toLocaleDateString([], {year: 'numeric', month: 'short', day: 'numeric'})
}
export function longDate(iso: string): string {
  return new Date(iso).toLocaleString([], {dateStyle: 'medium', timeStyle: 'short'})
}
export function person(m: {name?: string; address: string}): string { return m.name ? m.name : m.address }
