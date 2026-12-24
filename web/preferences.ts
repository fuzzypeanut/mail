import type {Api} from './api'

export type Signature = {id: string; name: string; text: string}
export type Template = {id: string; name: string; subject: string; html: string}
export type Preferences = {
  markRead: boolean; advanceAfterAction: boolean; undoSeconds: number; defaultAccount: string | null
  // The member's own choice. null while they have made none: then the organization's or the server's value applies.
  notifications: boolean | null
  signatures: Signature[]; accountSignatures: Record<string, string>; templates: Template[]
}
export const defaults: Preferences = {markRead: true, advanceAfterAction: true, undoSeconds: 10, notifications: null, defaultAccount: null,
  signatures: [], accountSignatures: {}, templates: []}

// What applies to the member, beside the stored document and never sent back with it: the effective value, the level it
// comes from, whether a level above locked it, and the value that applies without a choice of the member's own.
export type Notifications = {value: boolean; source: 'server' | 'organization' | 'personal' | null; locked: boolean; default: boolean}
export const silent: Notifications = {value: false, source: null, locked: false, default: false}
type Stored = {revision: number; value: Preferences; effective?: {notifications?: Notifications}}

export class PreferenceStore {
  revision = 0
  notifications: Notifications = silent
  private taken(result: Stored): Preferences {
    this.revision = result.revision
    this.notifications = result.effective?.notifications ?? silent
    return {...defaults, ...result.value}
  }
  constructor(private readonly api: Api) {}
  async load(): Promise<Preferences> {
    return this.taken(await this.api.get<Stored>('/preferences'))
  }
  async save(value: Preferences): Promise<Preferences> {
    try {
      return this.taken(await this.api.send<Stored>('PUT', '/preferences', value, {'If-Match': `"${this.revision}"`}))
    } catch (error) {
      // Another device changed preferences: take the latest revision and apply this change on top.
      if ((error as {status?: number}).status === 412) { await this.load(); return this.save(value) }
      throw error
    }
  }
}

export function signatureText(prefs: Preferences, account: string): string | undefined {
  const id = prefs.accountSignatures[account] ?? prefs.accountSignatures['*']
  return prefs.signatures.find(s => s.id === id)?.text
}
