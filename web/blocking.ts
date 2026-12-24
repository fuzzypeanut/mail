import {type Api, failure} from './api'

// The member's own blocked senders (PRD 0067): an entry is an address or a domain, and a domain covers its subdomains.
// The list is one value of the personal settings (settings v1). It applies to the mailboxes the member owns.
export const BLOCKED = 'org.fuzzypeanut.mail.blocked-senders'
export const MAX_BLOCKED = 10000
type Snapshot = {revision: number; values: Record<string, unknown>}
type Write = {revision: number; requestId: string; values: Record<string, string[]>}
export type Changed = {before: string[]; after: string[]}

// The list is full, so nothing was added.
export class BlockedFull extends Error {
  constructor() { super('The blocked senders list is full.') }
}

function entries(snapshot: Snapshot): string[] {
  const list = snapshot.values[BLOCKED]
  return Array.isArray(list) ? list.filter((entry): entry is string => typeof entry === 'string') : []
}

// Reads and changes the list through the personal settings route. A write names the revision of the list it was made
// from, and its own request ID. Between calls it keeps only a write whose result is unknown, to send exactly that again.
export class BlockedSenders {
  private unknown?: {key: string; write: Write; before: string[]}
  constructor(private readonly api: Api) {}

  async list(): Promise<string[]> {
    return entries(await this.api.get<Snapshot>('/settings/personal'))
  }
  // Add an entry. `after` is the stored list: the service writes an entry in its own form, and leaves out one it already has.
  add(entry: string): Promise<Changed> {
    return this.change(`add ${entry}`, list => {
      if (list.includes(entry)) return undefined
      if (list.length >= MAX_BLOCKED) throw new BlockedFull()
      return [...list, entry]
    })
  }
  remove(removed: string[]): Promise<Changed> {
    return this.change(`remove ${removed.join(' ')}`, list => list.some(entry => removed.includes(entry)) ? list.filter(entry => !removed.includes(entry)) : undefined)
  }

  // Apply `edit` to the latest list and store the result. The list has other editors (another window, the settings
  // routes), so every attempt starts from a list that was just read and names that list's revision; a list is never sent
  // under a revision it was not read with. If the service answers that the revision is old, nothing was stored: the list
  // is read again and the edit applied to it, once. A write whose result is unknown (the connection failed, or the
  // service did) is kept and, when the member tries the same change again, sent again exactly as it was, under its
  // request ID: the service then answers with the stored result if the first attempt did arrive, and stores nothing twice.
  private async change(key: string, edit: (list: string[]) => string[] | undefined): Promise<Changed> {
    const again = this.unknown?.key === key ? this.unknown : undefined
    this.unknown = undefined
    if (again) {
      const stored = await this.put(key, again.write, again.before)
      if (stored) return stored
    }
    for (let attempt = 0; ; attempt++) {
      const snapshot = await this.api.get<Snapshot>('/settings/personal')
      const before = entries(snapshot)
      const next = edit(before)
      if (!next) return {before, after: before}
      const stored = await this.put(key, {revision: snapshot.revision, requestId: crypto.randomUUID(), values: {[BLOCKED]: next}}, before)
      if (stored) return stored
      if (attempt) throw {status: 409, code: 'STALE_REVISION'}
    }
  }
  // The stored result, or undefined if the revision was old and nothing was stored.
  private async put(key: string, write: Write, before: string[]): Promise<Changed | undefined> {
    try {
      return {before, after: entries(await this.api.send<Snapshot>('PUT', '/settings/personal', write))}
    } catch (error) {
      const {status, code} = failure(error)
      if (status === 409 && code === 'STALE_REVISION') return undefined
      // Refused outright (invalid, not permitted): nothing to send again. Anything else may have arrived.
      if (!(status && status >= 400 && status < 500 && status !== 408 && status !== 429)) this.unknown = {key, write, before}
      throw error
    }
  }
}

// The entry for one sender: the address shown in From. Undefined if it is not an address.
export function senderEntry(address: string): string | undefined {
  const value = address.trim().toLowerCase()
  const at = value.lastIndexOf('@')
  return at > 0 && domainEntry(value) && !/\s/.test(value) ? value : undefined
}
// The entry for a sender's whole domain.
export function domainEntry(address: string): string | undefined {
  const domain = address.trim().toLowerCase().slice(address.trim().lastIndexOf('@') + 1).replace(/\.+$/, '')
  return address.includes('@') && /^[^\s@.]+(\.[^\s@.]+)+$/.test(domain) ? domain : undefined
}

// Mail providers that very many unrelated people use. Blocking one of these domains blocks all of them, so the reader
// asks first (B-7).
const providers = new Set(['gmail.com', 'googlemail.com', 'outlook.com', 'hotmail.com', 'live.com', 'msn.com', 'yahoo.com', 'ymail.com', 'rocketmail.com',
  'icloud.com', 'me.com', 'mac.com', 'aol.com', 'proton.me', 'protonmail.com', 'pm.me', 'gmx.com', 'gmx.net', 'gmx.de', 'web.de', 'mail.com', 'zoho.com',
  'yandex.com', 'yandex.ru', 'mail.ru', 'qq.com', '163.com', '126.com', 'fastmail.com', 'hey.com', 'tutanota.com', 'tuta.com', 'comcast.net', 'verizon.net',
  'att.net', 't-online.de', 'orange.fr', 'free.fr', 'libero.it', 'naver.com'])
// The widely used provider a domain entry would cover or belong to, if any: the domain itself or a name below it.
export function widelyUsed(domain: string): string | undefined {
  const labels = domain.toLowerCase().split('.')
  for (let i = 0; i < labels.length - 1; i++) {
    const name = labels.slice(i).join('.')
    if (providers.has(name)) return name
  }
  return undefined
}
