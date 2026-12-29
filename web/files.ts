// Optional consumer of org.fuzzypeanut.files.resources (files-resources.openapi.json) and of the common Office
// interface (office-resources.openapi.json). Every call goes through the Shell Gateway with the member's own
// session, so each provider re-checks the member's current access on every request, chunk by chunk. Mail
// stores only its own copy of the bytes; nothing here grants anyone access to the original resource.
import {sha256} from '@noble/hashes/sha2'
import {bytesToBase64, base64ToBytes} from './api'
import type {Context} from './types'

export const FILES_CAPABILITY = 'org.fuzzypeanut.files.resources'
export type OfficeProvider = {plugin: string; capability: string; label: string}
export const OFFICE: OfficeProvider[] = [
  {plugin: 'org.fuzzypeanut.documents', capability: 'org.fuzzypeanut.documents.resources', label: 'Documents'},
  {plugin: 'org.fuzzypeanut.spreadsheets', capability: 'org.fuzzypeanut.spreadsheets.resources', label: 'Spreadsheets'},
  {plugin: 'org.fuzzypeanut.presentations', capability: 'org.fuzzypeanut.presentations.resources', label: 'Presentations'},
]
/** Files upload chunk size (Upload.chunkSize in the contract). */
export const FILES_CHUNK = 4128768

export type Reference = {provider: string; organization: string; id: string; revision: number | null}
export type Item = {reference: Reference; name: string; kind: 'folder' | 'file' | 'link'; contentType: string | null; size: number | null
  revision: number | null; updatedAt: string; access: 'owner' | 'editor' | 'viewer'; target: Reference | null; location?: string}
export type Crumb = {id: string; name: string}
export type Listing = {folder: {reference: Reference | null; name: string; access: string; path: Crumb[]}; items: Item[]; nextCursor: string | null}
export type Resource = {reference: Reference; title: string; kind: string; updatedAt: string; access: string; open: string}
export type Format = {contentType: string; extension: string; maxBytes: number}

export type Remote = {status?: number; code?: string}

class Client {
  constructor(readonly context: Context, readonly plugin: string) {}
  protected async call<T>(method: string, path: string, init: {json?: unknown; body?: BodyInit; headers?: Record<string, string>; signal?: AbortSignal} = {}): Promise<T> {
    const headers: Record<string, string> = {Accept: 'application/json', 'X-FP-Organization': this.context.organization, ...init.headers}
    let body = init.body
    if (init.json !== undefined) { headers['Content-Type'] = 'application/json'; body = JSON.stringify(init.json) }
    const signal = init.signal ? AbortSignal.any([init.signal, this.context.signal]) : this.context.signal
    let response: Response
    try {
      response = await fetch(`/api/v1/plugins/${this.plugin}${path}`, {method, headers, body, credentials: 'same-origin', redirect: 'error', cache: 'no-store', signal})
    } catch (error) {
      if (signal.aborted) throw error
      throw {code: 'NETWORK'} satisfies Remote
    }
    if (!response.ok) {
      const error = await response.json().catch(() => null)
      throw {status: response.status, code: typeof error?.code === 'string' ? error.code : undefined} satisfies Remote
    }
    return response.json() as Promise<T>
  }
}

export class Files extends Client {
  constructor(context: Context) { super(context, 'org.fuzzypeanut.files') }
  list(parent: string, kinds: string, after?: string, signal?: AbortSignal) {
    const query = new URLSearchParams({parent, kinds, limit: '100'})
    if (after) query.set('after', after)
    return this.call<Listing>('GET', `/resources?${query}`, {signal})
  }
  search(q: string, signal?: AbortSignal) {
    return this.call<{items: Item[]; nextCursor: string | null}>('GET', `/resources/search?${new URLSearchParams({q, kinds: 'file,link', limit: '50'})}`, {signal})
  }
  chunk(id: string, seq: number, revision: number | null, signal?: AbortSignal) {
    const query = new URLSearchParams({id, seq: String(seq)})
    if (revision) query.set('revision', String(revision))
    return this.call<{seq: number; chunks: number; size: number; data: string}>('GET', `/content/chunk?${query}`, {signal})
  }
  begin(parent: string, name: string, size: number) {
    return this.call<{id: string; chunkSize: number}>('POST', '/uploads', {json: {parent, name, size, source: {provider: 'org.fuzzypeanut.mail', label: 'Mail attachment'}}})
  }
  async put(id: string, offset: number, data: Uint8Array, signal?: AbortSignal) {
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', data as BufferSource))
    const hex = Array.from(digest, b => b.toString(16).padStart(2, '0')).join('')
    return this.call<{received: number}>('PUT', `/upload?id=${id}&offset=${offset}&sha256=${hex}`,
      {body: data as BodyInit, headers: {'Content-Type': 'application/octet-stream'}, signal})
  }
  complete(id: string) { return this.call<{id: string; name: string; parent: string | null}>('POST', `/upload/complete?id=${id}`) }
  cancel(id: string) { return this.call('DELETE', `/upload?id=${id}`) }
  status(id: string) { return this.call<{received: number; completed?: {id: string; name: string; parent: string | null}}>('GET', `/upload?id=${id}`) }
}

export class Office extends Client {
  constructor(context: Context, readonly provider: OfficeProvider) { super(context, provider.plugin) }
  list(q: string, after?: string, signal?: AbortSignal) {
    const query = new URLSearchParams({limit: '50'})
    if (q) query.set('q', q)
    if (after) query.set('after', after)
    return this.call<{items: Resource[]; nextCursor: string | null}>('GET', `/resources?${query}`, {signal})
  }
  resolve(id: string, signal?: AbortSignal) { return this.call<Resource>('GET', `/resources/resolve?${new URLSearchParams({id})}`, {signal}) }
  formats(signal?: AbortSignal) { return this.call<{import: Format[]; export: Format[]}>('GET', '/resources/formats', {signal}) }
  prepare(id: string, contentType: string) {
    return this.call<{id: string; name: string; size: number; chunks: number; sha256: string}>('POST', '/exports', {json: {id, contentType}})
  }
  chunk(id: string, seq: number, signal?: AbortSignal) {
    return this.call<{seq: number; chunks: number; data: string}>('GET', `/export/chunk?${new URLSearchParams({id, seq: String(seq)})}`, {signal})
  }
}

/** A transfer source: its name, type and size, and its bytes as a bounded sequence of chunks. */
export type Source = {name: string; contentType: string; size: number; chunks: (signal: AbortSignal) => AsyncGenerator<Uint8Array>}

/** A stored file's current revision, read one verified chunk at a time. Access is re-checked on every chunk. */
export function fileSource(files: Files, item: Item): Source {
  return {
    name: item.name, contentType: item.contentType || 'application/octet-stream', size: item.size ?? 0,
    async *chunks(signal) {
      let total = 0
      for (let seq = 0, chunks = 1; seq < chunks; seq++) {
        const part = await files.chunk(item.reference.id, seq, item.revision, signal)
        chunks = part.chunks
        const bytes = base64ToBytes(part.data)
        total += bytes.length
        yield bytes
      }
      if (total !== (item.size ?? 0)) throw {code: 'CHECKSUM_MISMATCH'} satisfies Remote
    },
  }
}

/** A rendered copy of an Office resource. The provider's whole-file SHA-256 is checked incrementally, so the copy is
 * never held in memory; the caller discards what it stored if the final check fails. */
export async function exportSource(office: Office, resource: Reference, format: Format, limit: number): Promise<Source> {
  const prepared = await office.prepare(resource.id, format.contentType)
  if (prepared.size > limit) throw {status: 413, code: 'TOO_LARGE'} satisfies Remote
  return {
    name: prepared.name, contentType: format.contentType, size: prepared.size,
    async *chunks(signal) {
      const hash = sha256.create()
      let total = 0
      for (let seq = 0; seq < prepared.chunks; seq++) {
        const bytes = base64ToBytes((await office.chunk(prepared.id, seq, signal)).data)
        hash.update(bytes)
        total += bytes.length
        yield bytes
      }
      const digest = Array.from(hash.digest(), b => b.toString(16).padStart(2, '0')).join('')
      if (total !== prepared.size || digest !== prepared.sha256) throw {code: 'CHECKSUM_MISMATCH'} satisfies Remote
    },
  }
}

/** Re-cut a chunk sequence into pieces of exactly `size` bytes (the last may be shorter), buffering at most one piece. */
export async function* rechunk(source: AsyncIterable<Uint8Array>, size: number): AsyncGenerator<Uint8Array> {
  let buffer = new Uint8Array(size)
  let filled = 0
  for await (const chunk of source) {
    let at = 0
    while (at < chunk.length) {
      const take = Math.min(size - filled, chunk.length - at)
      buffer.set(chunk.subarray(at, at + take), filled)
      filled += take
      at += take
      if (filled === size) { yield buffer; buffer = new Uint8Array(size); filled = 0 }
    }
  }
  if (filled) yield buffer.subarray(0, filled)
}

/** Member-facing explanation of a Files or Office failure. */
export function transferError(error: unknown, name: string): string {
  const {status, code} = (error && typeof error === 'object' ? error : {}) as Remote
  if (code === 'QUOTA_EXCEEDED' || status === 507) return `There is not enough storage space in Files for ${name}.`
  if (code === 'TOO_LARGE' || status === 413) return `${name} is too large. Attachments are limited to 20 MB each and 25 MB per message.`
  if (code === 'SAVE_UNCONFIRMED') return `Mail could not confirm the save. ${name} may already be in Files; check the folder before saving again.`
  if (code === 'UNSUPPORTED_FORMAT' || status === 415) return `${name} cannot be exported in that format.`
  // From the application that makes the copy. The text covers the reasons of each of them, as the one in Files does.
  if (code === 'EXPORT_UNSUPPORTED') return `${name}: This item has content that a copy cannot keep. In a presentation, replace or delete pictures and backgrounds without an image. In a spreadsheet, discussions cannot be copied: open it, choose File > Make a copy, and attach that copy instead. You can also download the file in its application.`
  if (code === 'TOO_MANY_TRANSFERS') return 'Too many transfers are in progress. Try again in a moment.'
  if (code === 'CHECKSUM_MISMATCH') return `${name} did not arrive intact and was not kept. Try again.`
  if (code === 'NETWORK') return `The connection was interrupted while transferring ${name}. Try again.`
  if (status === 403) return `You do not have permission to save into that folder.`
  if (status === 404) return `${name} is no longer available to you.`
  if (status === 401) return 'Your session has ended. Sign in again.'
  if (status === 503 || status === 502) return 'That application is unavailable right now. Try again later.'
  return `${name} could not be transferred.`
}

export {bytesToBase64}
