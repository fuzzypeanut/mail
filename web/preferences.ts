import type {Api} from './api'

export type Signature = {id: string; name: string; text: string}
export type Template = {id: string; name: string; subject: string; html: string}
export type Preferences = {
  markRead: boolean; advanceAfterAction: boolean; undoSeconds: number; keyboardShortcuts: boolean; defaultAccount: string | null
  // The member's own choice. null while they have made none: then the organization's or the server's value applies.
  notifications: boolean | null
  signatures: Signature[]; accountSignatures: Record<string, string>; templates: Template[]
}
export const defaults: Preferences = {markRead: true, advanceAfterAction: true, undoSeconds: 10, keyboardShortcuts: true, notifications: null, defaultAccount: null,
  signatures: [], accountSignatures: {}, templates: []}

// What applies to the member, beside the stored document and never sent back with it: the effective value, the level it
// comes from, whether a level above locked it, and the value that applies without a choice of the member's own.
export type Notifications = {value: boolean; source: 'server' | 'organization' | 'personal' | null; locked: boolean; default: boolean}
export const silent: Notifications = {value: false, source: null, locked: false, default: false}
type Stored = {revision: number; value: Preferences; effective?: {notifications?: Notifications}}

// The preferences document as one read or write returned it. The revision belongs to this document and to no other: the
// two are kept and passed on together, and a write names the revision of the document it was made from.
export type Loaded = {readonly revision: number; readonly value: Preferences; readonly notifications: Notifications}
export const unloaded: Loaded = {revision: 0, value: defaults, notifications: silent}
function taken(result: Stored): Loaded {
  return {revision: result.revision, value: {...defaults, ...result.value}, notifications: result.effective?.notifications ?? silent}
}

// Reads and writes the document. It keeps nothing between calls, so a failed attempt can't leave a newer revision behind
// for an older document.
export class PreferenceStore {
  constructor(private readonly api: Api) {}
  async load(): Promise<Loaded> {
    return taken(await this.api.get<Stored>('/preferences'))
  }
  // Save what the member changed in a form that was loaded with `baseline`. The document has other editors: another
  // device, and the settings routes, which write the same document. The first write names the baseline's revision. When
  // the server answers that it is old, the form's document is never sent again as it is: only the fields the member
  // changed are put on top of the latest document, under that document's revision, once. If one of those fields was
  // also changed elsewhere, or the document moved again, nothing is saved and the caller gets the latest document to
  // show (PreferenceConflict). The latest document and its revision are used for that one attempt only. Whatever
  // fails, the caller's baseline is as it was, so its next save starts from the same place.
  async save(value: Preferences, baseline: Loaded): Promise<Loaded> {
    try { return await this.put(value, baseline.revision) } catch (error) { if ((error as {status?: number}).status !== 412) throw error }
    const latest = await this.load()
    const changed = fields.filter(field => !same(value[field], baseline.value[field]))
    if (changed.some(field => !same(latest.value[field], baseline.value[field]) && !same(latest.value[field], value[field]))) throw new PreferenceConflict(latest)
    const merged = {...latest.value, ...Object.fromEntries(changed.map(field => [field, value[field]]))} as Preferences
    try { return await this.put(merged, latest.revision) } catch (error) {
      if ((error as {status?: number}).status !== 412) throw error
      throw new PreferenceConflict(await this.load())
    }
  }
  private async put(value: Preferences, revision: number): Promise<Loaded> {
    return taken(await this.api.send<Stored>('PUT', '/preferences', value, {'If-Match': `"${revision}"`}))
  }
}

// The preferences changed elsewhere in a way that this save can't be combined with. `latest` is the stored document with its revision.
export class PreferenceConflict extends Error {
  constructor(readonly latest: Loaded) { super('The preferences changed elsewhere.') }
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
