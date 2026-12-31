import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import * as oauth from 'oauth4webapi'
import { Hono } from 'hono'
import { createBezzie, MemoryAdapter, type BezzieConfig, type CallbackErrorCode, type PKCEState } from '../src'
import { adapterFactory } from './helpers'

vi.mock('oauth4webapi', async () => {
  const actual = await vi.importActual('oauth4webapi')
  return {
    ...actual,
    discoveryRequest: vi.fn(),
    processDiscoveryResponse: vi.fn(),
    validateAuthResponse: vi.fn(),
    authorizationCodeGrantRequest: vi.fn(),
    processAuthorizationCodeResponse: vi.fn(),
    getValidatedIdTokenClaims: vi.fn(),
  }
})

describe('redirectOnCallbackError', () => {
  let adapter: MemoryAdapter

  const pkce = (over: Partial<PKCEState> = {}): PKCEState => ({
    _type: 'pkce',
    codeVerifier: 'v'.repeat(43),
    returnTo: '/settings?tab=1#profile',
    csrfToken: 'csrf-1',
    nonce: 'nonce-1',
    ...over,
  })

  const makeApp = (config: Partial<BezzieConfig> = {}) =>
    createBezzie({
      issuer: 'https://test.auth0.com',
      clientId: 'client',
      clientSecret: 'secret',
      adapter: adapterFactory(adapter),
      baseUrl: 'https://app.test.com',
      defaultReturnTo: '/home',
      rateLimit: { enabled: false },
      redirectOnCallbackError: true,
      ...config,
    }).routes()

  const callback = (app: ReturnType<typeof makeApp>, query: string, cookie: string | null = 'csrf-1') =>
    app.request(`/callback?${query}`, cookie ? { headers: { Cookie: `__Host-pkce-csrf=${cookie}` } } : undefined)

  const cookies = (res: Response) => res.headers.getSetCookie()
  const clearsCsrfCookie = (res: Response) =>
    cookies(res).some((c) => c.startsWith('__Host-pkce-csrf=;') && /Max-Age=0/i.test(c))
  const setsSession = (res: Response) => cookies(res).some((c) => /^__Host-session=[^;]/.test(c))

  beforeEach(async () => {
    vi.resetAllMocks()
    vi.spyOn(console, 'error').mockImplementation(() => {})
    vi.spyOn(console, 'warn').mockImplementation(() => {})
    adapter = new MemoryAdapter()
    await adapter.set('pkce:s1', pkce(), 600)
    vi.mocked(oauth.discoveryRequest).mockResolvedValue(new Response('{}'))
    vi.mocked(oauth.processDiscoveryResponse).mockResolvedValue({
      issuer: 'https://test.auth0.com',
      authorization_endpoint: 'https://test.auth0.com/authorize',
      token_endpoint: 'https://test.auth0.com/token',
    })
    vi.mocked(oauth.validateAuthResponse).mockReturnValue(new URLSearchParams({ code: 'c' }))
    vi.mocked(oauth.authorizationCodeGrantRequest).mockResolvedValue(new Response('{}'))
    vi.mocked(oauth.processAuthorizationCodeResponse).mockResolvedValue({
      access_token: 'at', refresh_token: 'rt', expires_in: 3600, id_token: 'it', token_type: 'bearer',
    })
    vi.mocked(oauth.getValidatedIdTokenClaims).mockReturnValue({ sub: 'u1', iss: 'i', aud: 'a', iat: 0, exp: 0 })
  })

  afterEach(() => {
    vi.restoreAllMocks()
  })

  describe('provider errors', () => {
    it.each([
      'access_denied', 'temporarily_unavailable', 'server_error',
      'login_required', 'interaction_required', 'consent_required', 'account_selection_required',
    ])("passes on %s and returns to this login's returnTo", async (error) => {
      const res = await callback(makeApp(), `error=${error}&state=s1`)
      expect(res.status).toBe(302)
      expect(res.headers.get('Location')).toBe(`/settings?tab=1&auth_error=${error}#profile`)
      expect(clearsCsrfCookie(res)).toBe(true)
      expect(await adapter.get('pkce:s1')).toBeNull()
    })

    it.each(['invalid_scope', 'toString', '__proto__', 'You+have+been+hacked', '%26x%3D1%23y'])(
      'reports any other error (%s) as authentication_failed',
      async (error) => {
        const res = await callback(makeApp(), `error=${error}&state=s1`)
        expect(res.headers.get('Location')).toBe('/settings?tab=1&auth_error=authentication_failed#profile')
      }
    )

    it.each([
      ['no state', 'error=access_denied', 'csrf-1'],
      ['an unknown state', 'error=access_denied&state=nope', 'csrf-1'],
      ['no CSRF cookie', 'error=access_denied&state=s1', null],
      ["another browser's CSRF cookie", 'error=access_denied&state=s1', 'someone-else'],
    ])('uses defaultReturnTo, not the stored returnTo, with %s', async (_, query, cookie) => {
      const res = await callback(makeApp(), query, cookie)
      expect(res.headers.get('Location')).toBe('/home?auth_error=access_denied')
      expect(clearsCsrfCookie(res)).toBe(false)
      expect(await adapter.get('pkce:s1')).not.toBeNull()
    })

    it('still redirects when the store fails', async () => {
      vi.spyOn(adapter, 'get').mockRejectedValue(new Error('KV down'))
      const res = await callback(makeApp(), 'error=access_denied&state=s1')
      expect(res.headers.get('Location')).toBe('/home?auth_error=access_denied')
    })
  })

  // Every other way /callback fails. `own`: whether the login is known to be
  // this browser's by then, so its returnTo can be used.
  type Case = {
    name: string; query?: string; cookie?: string | null; config?: Partial<BezzieConfig>; arrange?: () => unknown
    error: CallbackErrorCode; own: boolean; status: number; text: string
  }
  const cases: Case[] = [
    { name: 'no code', query: 'state=s1', error: 'authentication_failed', own: false, status: 400, text: 'Missing state or code' },
    { name: 'no state', query: 'code=c', error: 'authentication_failed', own: false, status: 400, text: 'Missing state or code' },
    { name: 'an expired state', query: 'code=c&state=gone', error: 'expired_state', own: false, status: 400, text: 'Invalid or expired state' },
    { name: 'a malformed PKCE state', arrange: () => adapter.set('pkce:s1', pkce({ codeVerifier: 'short' }), 600), error: 'authentication_failed', own: false, status: 400, text: 'Invalid PKCE state' },
    { name: 'no CSRF cookie', cookie: null, error: 'expired_state', own: false, status: 400, text: 'Invalid CSRF token' },
    { name: "another browser's CSRF cookie", cookie: 'someone-else', error: 'expired_state', own: false, status: 400, text: 'Invalid CSRF token' },
    { name: 'discovery down', arrange: () => vi.mocked(oauth.discoveryRequest).mockRejectedValue(new Error('down')), error: 'provider_unavailable', own: true, status: 502, text: 'Authentication provider unavailable' },
    { name: 'a rejected authorization response', arrange: () => vi.mocked(oauth.validateAuthResponse).mockImplementation(() => { throw new Error('bad iss') }), error: 'authentication_failed', own: true, status: 400, text: 'Authentication failed' },
    { name: 'the token request failing', arrange: () => vi.mocked(oauth.authorizationCodeGrantRequest).mockRejectedValue(new Error('timeout')), error: 'provider_unavailable', own: true, status: 502, text: 'Authentication provider unavailable' },
    { name: 'a token error response', arrange: () => vi.mocked(oauth.processAuthorizationCodeResponse).mockRejectedValue(new oauth.ResponseBodyError('refused', { cause: { error: 'invalid_grant' }, response: new Response(null, { status: 400 }) })), error: 'authentication_failed', own: true, status: 400, text: 'OAuth 2.0 error' },
    { name: 'a bad ID token', arrange: () => vi.mocked(oauth.processAuthorizationCodeResponse).mockRejectedValue(new Error('nonce')), error: 'authentication_failed', own: true, status: 400, text: 'Invalid ID token' },
    { name: 'no ID token', arrange: () => vi.mocked(oauth.getValidatedIdTokenClaims).mockReturnValue(undefined), error: 'authentication_failed', own: true, status: 500, text: 'Authentication failed' },
    { name: 'mapClaims throwing', config: { mapClaims: () => { throw new Error('no') } }, error: 'login_rejected', own: true, status: 500, text: 'Login failed' },
    { name: 'onLogin throwing', config: { onLogin: () => { throw new Error('no') } }, error: 'login_rejected', own: true, status: 500, text: 'Login failed' },
  ]

  describe('other failures', () => {
    it.each(cases)('redirects after $name', async ({ query, cookie, config, arrange, error, own }) => {
      await arrange?.()
      const res = await callback(makeApp(config), query ?? 'code=c&state=s1', cookie)
      expect(res.status).toBe(302)
      expect(res.headers.get('Location')).toBe(own ? `/settings?tab=1&auth_error=${error}#profile` : `/home?auth_error=${error}`)
      expect(setsSession(res)).toBe(false)
      expect(clearsCsrfCookie(res)).toBe(own)
      expect(res.headers.get('Cache-Control')).toBe('no-store')
    })

    it.each(cases)('keeps the plain page after $name when the option is off', async ({ query, cookie, config, arrange, status, text }) => {
      await arrange?.()
      const res = await callback(makeApp({ ...config, redirectOnCallbackError: undefined }), query ?? 'code=c&state=s1', cookie)
      expect(res.status).toBe(status)
      expect(await res.text()).toBe(text)
      expect(res.headers.get('Location')).toBeNull()
    })

    it.each([500, 503])('reports a %i from the token endpoint as provider_unavailable', async (status) => {
      const actual = await vi.importActual<typeof oauth>('oauth4webapi')
      vi.mocked(oauth.processAuthorizationCodeResponse).mockImplementation(actual.processAuthorizationCodeResponse)
      vi.mocked(oauth.authorizationCodeGrantRequest).mockResolvedValue(new Response('down', { status }))
      const res = await callback(makeApp(), 'code=c&state=s1')
      expect(res.headers.get('Location')).toBe('/settings?tab=1&auth_error=provider_unavailable#profile')
    })

    it.each([
      ['mapClaims', { mapClaims: () => { throw new Error('no') } }],
      ['onLogin', { onLogin: () => { throw new Error('no') } }],
    ])('clears the session cookie when %s throws', async (_, config) => {
      const res = await callback(makeApp(config), 'code=c&state=s1')
      expect(cookies(res).some((c) => c.startsWith('__Host-session=;') && /Max-Age=0/i.test(c))).toBe(true)
    })

    it('leaves store errors to the app', async () => {
      vi.spyOn(adapter, 'get').mockRejectedValue(new Error('KV down'))
      const app = new Hono()
      app.route('/', makeApp())
      app.onError((err, c) => c.text(`app: ${err.message}`, 503))
      const res = await app.request('/callback?code=c&state=s1')
      expect(res.status).toBe(503)
      expect(await res.text()).toBe('app: KV down')
    })

    it('deletes the session onLogin rejected', async () => {
      let id = ''
      await callback(makeApp({ onLogin: ({ sessionId }) => { id = sessionId; throw new Error('no') } }), 'code=c&state=s1')
      expect(id).not.toBe('')
      expect(await adapter.get(`session:${id}`)).toBeNull()
    })
  })

  it('falls back to / with no defaultReturnTo', async () => {
    const res = await callback(makeApp({ defaultReturnTo: undefined }), 'code=c&state=gone')
    expect(res.headers.get('Location')).toBe('/?auth_error=expired_state')
  })

  it('falls back to / when auth_error does not fit on defaultReturnTo', async () => {
    const res = await callback(makeApp({ defaultReturnTo: '/' + 'a'.repeat(2040) }), 'code=c&state=gone')
    expect(res.headers.get('Location')).toBe('/?auth_error=expired_state')
  })

  describe("bezzie's own routes", () => {
    const mounted = (config?: Partial<BezzieConfig>) => new Hono().route('/auth', makeApp(config))
    const denied = (app: Hono, returnTo?: string) => adapter.set('pkce:s1', pkce({ returnTo }), 600).then(() =>
      app.request('/auth/callback?error=access_denied&state=s1', { headers: { Cookie: '__Host-pkce-csrf=csrf-1' } }))

    it.each(['/auth/login', '/auth/login?returnTo=/auth/login', '/auth/./login#x', '/auth/callback?error=x'])(
      'are skipped as returnTo: %s',
      async (returnTo) => {
        expect((await denied(mounted(), returnTo)).headers.get('Location')).toBe('/home?auth_error=access_denied')
      }
    )

    it.each(['/auth/login', '/auth/callback'])('are skipped as defaultReturnTo: %s', async (defaultReturnTo) => {
      expect((await denied(mounted({ defaultReturnTo }))).headers.get('Location')).toBe('/?auth_error=access_denied')
    })

    it('are skipped with custom paths', async () => {
      const app = makeApp({ routes: { login: '/in', callback: '/cb' } })
      await adapter.set('pkce:s1', pkce({ returnTo: '/in' }), 600)
      const res = await app.request('/cb?error=access_denied&state=s1', { headers: { Cookie: '__Host-pkce-csrf=csrf-1' } })
      expect(res.headers.get('Location')).toBe('/home?auth_error=access_denied')
    })

    it('do not affect a path that only starts the same', async () => {
      expect((await denied(mounted(), '/auth/login-help')).headers.get('Location')).toBe('/auth/login-help?auth_error=access_denied')
    })
  })

  it('works with secureCookies: false', async () => {
    const app = makeApp({ secureCookies: false, baseUrl: 'http://localhost:8787' })
    const res = await app.request('http://localhost:8787/callback?error=access_denied&state=s1', { headers: { Cookie: 'pkce-csrf=csrf-1' } })
    expect(res.headers.get('Location')).toBe('/settings?tab=1&auth_error=access_denied#profile')
    const cleared = cookies(res).find((c) => c.startsWith('pkce-csrf=;'))
    expect(cleared).toBeDefined()
    expect(cleared).not.toMatch(/Secure/i)
  })

  it('never redirects to an unsafe stored returnTo', async () => {
    await adapter.set('pkce:s1', pkce({ returnTo: '//evil.example' }), 600)
    const res = await callback(makeApp(), 'error=access_denied&state=s1')
    expect(res.headers.get('Location')).toBe('/home?auth_error=access_denied')
  })

  it('still answers 429 when rate limited', async () => {
    const app = makeApp({ rateLimit: { limit: 1, trustProxyHeaders: true } })
    const hit = () => app.request('/callback?error=access_denied', { headers: { 'CF-Connecting-IP': '203.0.113.9' } })
    expect((await hit()).status).toBe(302)
    expect((await hit()).status).toBe(429)
  })

  it('leaves a successful login alone', async () => {
    const res = await callback(makeApp(), 'code=c&state=s1')
    expect(res.headers.get('Location')).toBe('/settings?tab=1#profile')
    expect(setsSession(res)).toBe(true)
  })
})
