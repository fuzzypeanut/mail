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
  // Save what the member changed in a form that was loaded with `baseline`. The document has other editors: another
  // device, and the settings routes, which write the same document. So when the server answers that the revision is
  // old, the form's document is never sent again as it is. Only the fields the member changed are put on top of the
  // latest document, once. If one of those fields was also changed elsewhere, or the document moved again, nothing is
  // saved and the caller gets the latest document to show (PreferenceConflict).
  async save(value: Preferences, baseline: Preferences): Promise<Preferences> {
    try { return await this.put(value) } catch (error) { if ((error as {status?: number}).status !== 412) throw error }
    const latest = await this.load()
    const changed = fields.filter(field => !same(value[field], baseline[field]))
    if (changed.some(field => !same(latest[field], baseline[field]) && !same(latest[field], value[field]))) throw new PreferenceConflict(latest)
    const merged = {...latest, ...Object.fromEntries(changed.map(field => [field, value[field]]))} as Preferences
    try { return await this.put(merged) } catch (error) {
      if ((error as {status?: number}).status !== 412) throw error
      throw new PreferenceConflict(await this.load())
    }
  }
  private async put(value: Preferences): Promise<Preferences> {
    return this.taken(await this.api.send<Stored>('PUT', '/preferences', value, {'If-Match': `"${this.revision}"`}))
  }
}

// The preferences changed elsewhere in a way that this save can't be combined with. `latest` is the stored document.
export class PreferenceConflict extends Error {
  constructor(readonly latest: Preferences) { super('The preferences changed elsewhere.') }
}

const fields = Object.keys(defaults) as (keyof Preferences)[]
// Equal values, whatever the order of an object's keys.
function same(a: unknown, b: unknown): boolean {
  const ordered = (value: unknown): unknown => Array.isArray(value) ? value.map(ordered)
    : value && typeof value === 'object' ? Object.fromEntries(Object.entries(value).sort(([x], [y]) => x < y ? -1 : 1).map(([key, item]) => [key, ordered(item)]))
    : value
  return JSON.stringify(ordered(a)) === JSON.stringify(ordered(b))
}

export function signatureText(prefs: Preferences, account: string): string | undefined {
  const id = prefs.accountSignatures[account] ?? prefs.accountSignatures['*']
  return prefs.signatures.find(s => s.id === id)?.text
}
