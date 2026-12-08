import type {Api} from './api'

export type Signature = {id: string; name: string; text: string}
export type Template = {id: string; name: string; subject: string; html: string}
export type Preferences = {
  markRead: boolean; advanceAfterAction: boolean; undoSeconds: number; notifications: boolean; defaultAccount: string | null
  signatures: Signature[]; accountSignatures: Record<string, string>; templates: Template[]
}
export const defaults: Preferences = {markRead: true, advanceAfterAction: true, undoSeconds: 10, notifications: false, defaultAccount: null,
  signatures: [], accountSignatures: {}, templates: []}

export class PreferenceStore {
  revision = 0
  constructor(private readonly api: Api) {}
  async load(): Promise<Preferences> {
    const result = await this.api.get<{revision: number; value: Preferences}>('/preferences')
    this.revision = result.revision
    return {...defaults, ...result.value}
  }
  async save(value: Preferences): Promise<Preferences> {
    try {
      const result = await this.api.send<{revision: number; value: Preferences}>('PUT', '/preferences', value, {'If-Match': `"${this.revision}"`})
      this.revision = result.revision
      return result.value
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
