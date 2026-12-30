import {explain, failure} from './api'
import type {Context, Endpoint} from './types'

// PRD 0099: an organization's mailbox whose new mail goes to an application, and from which applications may send.
export const RECEIVER = 'fp.mail.receiver'
export const MAJOR = 1
const MAIL = 'org.fuzzypeanut.mail'

export type OrganizationMailbox = {
  id: string; revision: number; displayName: string; email: string; provider: string; imap: Endpoint; smtp: Endpoint; username: string
  sentCopy: 'append' | 'server'; status: string; statusCode: string | null; lastSyncAt: string | null; applications: boolean; retentionDays: number | null
}
export type RouteChoice = {provider: string; interfaceMajor: number; destination: string; mailboxCopy: boolean; attachments: boolean}
export type Route = RouteChoice & {
  id: string; revision: number; mailbox: string | null; state: 'draft' | 'active' | 'paused'; blockedCode: string | null; intakeCode: string | null
  checkedAt: string | null; lastSuccessAt: string | null; activatedAt: string | null; deliveries?: Partial<Record<DeliveryStatus, number>>
}
export type DeliveryStatus = 'held' | 'queued' | 'sending' | 'accepted' | 'failed' | 'discarded'
export type Delivery = {
  id: string; status: DeliveryStatus; holdCode: string | null; errorCode: string | null; attempts: number; nextAttemptAt: string; provider: string
  destination: string; reference: string | null; replaces: string | null; size: number; test: boolean; contentAvailable: boolean; takenAt: string; changedAt: string
}
/** What an application that sends keeps in Mail. `failed`: how many of them were not sent. */
export type Sender = {application: string; messages: number; bytes: number; failed: number; mostMessages: number; mostBytes: number}
export type Destination = {destinationId: string; label: string; availability: 'available' | 'unavailable'; code?: string}
type Grant = {grantId: string; provider: string; interface: string; major: number; destinationId: string; directions: string[]; state: string}

export const statusNames: Record<DeliveryStatus, string> = {held: 'Held', queued: 'Waiting', sending: 'Being delivered', accepted: 'Delivered',
  failed: 'Not delivered', discarded: 'Discarded'}

const texts: Record<string, string> = {
  // Why an active route stands still
  NOT_CONFIRMED: 'The connection is not confirmed yet. An administrator confirms it in Administration, under Connections. New mail waits until then.',
  CONSUMER_INACTIVE: 'Mail is disabled for this organization at the moment.',
  PROVIDER_INACTIVE: 'The application is disabled or not running.',
  INTERFACE_UNAVAILABLE: 'The installed version of the application does not take mail in this way.',
  PROVIDER_NOT_SELECTED: 'Another application is selected to take mail in this organization.',
  SET_ASIDE: 'The application was uninstalled. An administrator can restore the connection after it is installed again.',
  GRANT_WITHDRAWN: 'The connection was withdrawn. Connect the application again.',
  GRANT_UNKNOWN: 'The connection no longer exists. Connect the application again.',
  // Why Mail takes no new message
  QUEUE_FULL: 'Too many messages wait. New mail stays in the mailbox until some are delivered or discarded.',
  STORAGE_FULL: 'The space for waiting messages is full. New mail stays in the mailbox until some are delivered or discarded.',
  SOURCE_RENUMBERED: 'The mail server renumbered the Inbox. This message could be a second copy of one that was taken before.',
  // Why a message waits or was not delivered
  WAITED_FOR_EARLIER_DESTINATION: 'It waited in the Inbox while the route had another destination.',
  DESTINATION_CHANGED: 'The route has another destination now.',
  DESTINATION_GONE: 'The application no longer has this destination.',
  DESTINATION_UNAVAILABLE: 'The destination takes no mail at the moment.',
  ROUTE_PAUSED: 'The route is paused.',
  POSSIBLE_DUPLICATE: 'It may be a second copy of a message that was taken before.',
  LOOP_DETECTED: 'It went around between applications too often.',
  MESSAGE_UNREADABLE: 'It could not be read.',
  MESSAGE_TOO_LARGE: 'It is larger than the application takes.',
  REQUEST_TOO_LARGE: 'It is larger than the application takes.',
  MESSAGE_REJECTED: 'The application refused it.',
  ATTACHMENTS_REJECTED: 'The application refused its attachments.',
  DELIVERY_CONFLICT: 'The application already has another message under this delivery.',
  RECEIVER_BUSY: 'The application was busy.',
  PROVIDER_UNAVAILABLE: 'The application did not answer.',
  CALL_REFUSED: 'The platform refused the delivery.',
  OUTCOME_UNKNOWN: 'The application may or may not have this message.',
  // Answers to an administrator's request
  ROUTE_EXISTS: 'This mailbox still has a route.',
  ROUTE_ACTIVE: 'Pause the route of this mailbox first.',
  ROUTE_NOT_ACTIVE: 'The route is not active.',
  ROUTE_NOT_PAUSED: 'The route is not paused.',
  DELIVERIES_WAITING: 'Messages of this route still wait or could not be delivered.',
  DELIVERY_RUNNING: 'A message is being delivered right now. Try again shortly.',
  DELIVERY_NOT_WAITING: 'This message no longer waits.',
  SAME_DESTINATION: 'The route still has the destination of this message.',
  CONTENT_UNAVAILABLE: 'Mail no longer has a copy of this message.',
  TEST_RUNNING: 'An earlier test message is still on its way.',
  GRANT_MISMATCH: 'The connection does not belong to this destination.',
  GRANT_LIMIT: 'The organization has too many connections. An administrator can withdraw some in Administration, under Connections.',
  GRANT_IN_USE: 'The connection already belongs to another route.',
  MESSAGES_WAITING: 'Messages of applications still wait to be sent from this address.',
  ACCESS_DENIED: 'You need the permission to manage mail for applications.',
}
/** Mail kept no copy of this message, and does not take it again. */
export const lost = (delivery: Delivery, elsewhere: boolean) => delivery.status === 'held' && !delivery.contentAvailable && (elsewhere || delivery.holdCode !== 'MESSAGE_UNREADABLE')
/** The meaning of a code that Mail or the platform recorded. An unknown one is shown as it is. */
export function reason(code: string | null | undefined): string { return code ? texts[code] ?? `Reported as ${code}.` : '' }
export function explainRouting(error: unknown, fallback?: string): string {
  const {code} = failure(error)
  return (code && texts[code]) || explain(error, fallback)
}

/** The applications that take mail, and their destinations, as this member may see them (platform contracts/services). */
export class Receivers {
  constructor(private readonly context: Context) {}
  get available(): boolean { return !!this.context.services }
  async applications(): Promise<{pluginId: string; name: string}[]> { return await this.context.services?.providers(RECEIVER, MAJOR) ?? [] }
  private async read<T>(provider: string, path: string): Promise<T> {
    if (!this.context.services) throw new TypeError('No services')
    const response = await this.context.services.request(provider, RECEIVER, MAJOR, path)
    if (!response.ok) throw {status: response.status}
    return await response.json() as T
  }
  async destinations(provider: string): Promise<Destination[]> {
    const found: Destination[] = []
    let after = ''
    // A stable order with a cursor. An application with more places than this is not listed whole.
    for (let page = 0; page < 10; page++) {
      const answer = await this.read<{items: Destination[]; next?: string}>(provider, `/destinations?limit=100${after && `&after=${encodeURIComponent(after)}`}`)
      found.push(...answer.items)
      if (!answer.next || answer.next === after) break
      after = answer.next
    }
    return found
  }
  destination(provider: string, id: string): Promise<Destination> { return this.read(provider, `/destinations/${encodeURIComponent(id)}`) }

  private async grants<T>(path: string, body?: unknown): Promise<T> {
    const response = await fetch(`/api/v1/services/grants${path}`, {method: body ? 'POST' : 'GET', body: body ? JSON.stringify(body) : undefined,
      headers: {Accept: 'application/json', 'X-FP-Organization': this.context.organization, ...(body ? {'Content-Type': 'application/json'} : {})},
      credentials: 'same-origin', redirect: 'error', cache: 'no-store', signal: this.context.signal})
    if (!response.ok) throw {status: response.status, code: (await response.json().catch(() => null))?.code, connection: true}
    return await response.json() as T
  }
  /** Connections for exactly this destination that still can work. One is for one route, so the caller tries them. */
  async existing(choice: RouteChoice): Promise<string[]> {
    const {grants} = await this.grants<{grants: Grant[]}>(`?consumer=${MAIL}`)
    return grants.filter(g => g.provider === choice.provider && g.interface === RECEIVER && g.major === choice.interfaceMajor && g.destinationId === choice.destination
      && ['requested', 'valid', 'paused'].includes(g.state) && g.directions.includes('call') && g.directions.includes('return')).map(g => g.grantId)
  }
  /** Ask for a connection. It allows nothing until somebody confirms it in Administration. */
  async ask(requestId: string, choice: RouteChoice): Promise<string> {
    return (await this.grants<Grant>('', {requestId, consumer: MAIL, provider: choice.provider, interface: RECEIVER, major: choice.interfaceMajor,
      destinationId: choice.destination, directions: ['call', 'return']})).grantId
  }
}
