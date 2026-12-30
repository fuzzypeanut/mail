// Mount-context contract equivalent to the Shell's (components/shell/src/App.svelte).
import {mount} from '/main.js'

const organization = 'org-first'
const route = '/api/v1/plugins/org.fuzzypeanut.mail'
const controller = new AbortController()
const bindings = await (await fetch('/bindings.json')).json()

class ApiError extends Error {
  constructor(status, code) { super(`HTTP ${status}`); this.status = status; this.code = code }
}

async function request(path, options = {}) {
  if (controller.signal.aborted) throw new DOMException('Application closed', 'AbortError')
  if (!path.startsWith('/') || path.startsWith('//') || path.includes('\\') ||
      path.split('?')[0].split('/').some(part => part === '..' || part === '.')) throw new TypeError('Invalid application path')
  const headers = new Headers(options.headers)
  headers.set('X-FP-Organization', organization)
  headers.set('Accept', 'application/json')
  if (options.body) headers.set('Content-Type', 'application/json')
  const response = await fetch(route + path, {...options, headers, credentials: 'same-origin', redirect: 'error', cache: 'no-store',
    signal: options.signal ? AbortSignal.any([options.signal, controller.signal]) : controller.signal})
  if (!response.ok) {
    const error = await response.json().catch(() => null)
    throw new ApiError(response.status, typeof error?.code === 'string' ? error.code : undefined)
  }
  return response.json()
}

window.__csp = []
document.addEventListener('securitypolicyviolation', event => window.__csp.push(`${event.violatedDirective} ${event.blockedURI}`))
const handle = await mount(document.querySelector('.fp-app-host'), {
  organization, route, location: '/', user: Object.freeze({actorId: 'bffffa2f-48e8-4113-9d7c-d0c24c34b64e'}), signal: controller.signal,
  subscribeOptionalCapabilities: listener => { listener(Object.freeze({...bindings})); return () => {} },
  navigate: () => true, request,
  // PRD 0100: one application that takes mail. tests/ui/routing.mjs answers its requests.
  services: Object.freeze({
    providers: async () => [{pluginId: 'test.fuzzypeanut.receiver', name: 'Test tracker', version: '1.0.0'}],
    request: (plugin, _interface, _major, path) => fetch(`/api/v1/plugins/${plugin}${path}`, {headers: {'X-FP-Organization': organization}, signal: controller.signal}),
  }),
})
window.__unmount = async () => { controller.abort(); await handle.unmount() }
document.documentElement.dataset.mounted = 'true'
