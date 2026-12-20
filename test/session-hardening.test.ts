import { describe, it, expect, vi, beforeEach } from 'vitest'
import { Hono } from 'hono'
import * as oauth from 'oauth4webapi'
import { createBezzie, cloudflareKVAdapter, MemoryAdapter, type BezzieConfig, type CloudflareKVBinding, type PKCEState, type Session, type Variables } from '../src'
import { adapterFactory } from './helpers'

vi.mock('oauth4webapi', async () => {
  const actual = await vi.importActual('oauth4webapi')
  return {
    ...actual,
    discoveryRequest: vi.fn(),
    processDiscoveryResponse: vi.fn(),
    authorizationCodeGrantRequest: vi.fn(),
    processAuthorizationCodeResponse: vi.fn(),
    getValidatedIdTokenClaims: vi.fn(),
    refreshTokenGrantRequest: vi.fn(),
    processRefreshTokenResponse: vi.fn(),
    revocationRequest: vi.fn(),
    processRevocationResponse: vi.fn(),
  }
})

// Phase 30 item 3: session handling (full review s1-1, s1-7, s1-8, s2-3,
// s2-5, s2-7, s2-8, s2-9).

const issuer = 'https://test.auth0.com'
const cookie = { Cookie: '__Host-session=sid' }
const now = () => Math.floor(Date.now() / 1000)
const DAY = 24 * 60 * 60

function session(overrides: Partial<Session> = {}): Session {
  return { _type: 'session', accessToken: 'at', user: { sub: 'u1' }, createdAt: now(), expiresAt: now() + 3600, ...overrides }
}

let adapter: MemoryAdapter

function setup(overrides: Partial<BezzieConfig> = {}) {
  const auth = createBezzie({
    issuer,
    clientId: 'client',
    clientSecret: 'secret',
    adapter: adapterFactory(adapter),
    baseUrl: 'https://app.test.com',
    rateLimit: { enabled: false },
    ...overrides,
  })
  const app = new Hono<{ Variables: Variables }>()
  app.route('/auth', auth.routes())
  app.get('/api/me', auth.middleware(), (c) => c.json({ sub: c.var.user.sub, token: c.var.accessToken }))
  return app
}

function refreshReturns(accessToken: string) {
  vi.mocked(oauth.refreshTokenGrantRequest).mockResolvedValue({} as Response)
  vi.mocked(oauth.processRefreshTokenResponse).mockResolvedValue({
    access_token: accessToken, expires_in: 3600, token_type: 'bearer',
  } as oauth.TokenEndpointResponse)
}

function refreshRejected() {
  vi.mocked(oauth.refreshTokenGrantRequest).mockResolvedValue({} as Response)
  const body = { error: 'invalid_grant' }
  vi.mocked(oauth.processRefreshTokenResponse).mockRejectedValue(
    new oauth.ResponseBodyError('server responded with an error in the response body', {
      cause: body, response: new Response(JSON.stringify(body), { status: 400 }),
    })
  )
}

const setCookies = (res: Response) => res.headers.getSetCookie()

beforeEach(() => {
  vi.restoreAllMocks()
  vi.clearAllMocks()
  vi.spyOn(console, 'error').mockImplementation(() => {})
  vi.spyOn(console, 'warn').mockImplementation(() => {})
  adapter = new MemoryAdapter()
  vi.mocked(oauth.discoveryRequest).mockResolvedValue({} as Response)
  vi.mocked(oauth.processDiscoveryResponse).mockResolvedValue({
    issuer,
    authorization_endpoint: `${issuer}/authorize`,
    token_endpoint: `${issuer}/oauth/token`,
    end_session_endpoint: `${issuer}/oidc/logout`,
  } as oauth.AuthorizationServer)
})

describe('only a well-formed session authenticates (s2-3)', () => {
  it.each([
    ['no _type', { accessToken: 'at', user: { sub: 'u1' }, createdAt: now(), expiresAt: now() + 3600 }],
    ['another _type', { ...session(), _type: 'other' }],
    ['a missing createdAt', { ...session(), createdAt: undefined }],
    ['a string expiresAt', { ...session(), expiresAt: String(now() + 3600) }],
    ['a null expiresAt', { ...session(), expiresAt: null }],
    ['no user', { ...session(), user: undefined }],
    ['a user without sub', { ...session(), user: { email: 'a@b.c' } }],
    ['no accessToken', { ...session(), accessToken: undefined }],
    ['a non-string refreshToken', { ...session(), refreshToken: { bad: true } }],
    ['a non-string idToken', { ...session(), idToken: 42 }],
    ['a plain string', 'session'],
  ])('a record with %s is a 401', async (_label, record) => {
    const app = setup()
    await adapter.set('session:sid', record as unknown as Session, 3600)
    expect((await app.request('/api/me', { headers: cookie })).status).toBe(401)
  })

  it('a well-formed session still authenticates', async () => {
    const app = setup()
    await adapter.set('session:sid', session(), 3600)
    const res = await app.request('/api/me', { headers: cookie })
    expect(res.status).toBe(200)
    expect(await res.json()).toEqual({ sub: 'u1', token: 'at' })
  })
})

describe('a concurrently refreshed session is used only if its token is unexpired (s2-5)', () => {
  it('an expired "winner" is not used: the session is deleted and the request is a 401', async () => {
    const app = setup()
    await adapter.set('session:sid', session({ accessToken: 'old', refreshToken: 'rt', expiresAt: now() - 10 }), 3600)
    refreshRejected()
    // Another writer stores a different, but already expired, token while
    // this request's refresh is being rejected.
    vi.mocked(oauth.refreshTokenGrantRequest).mockImplementation(async () => {
      await adapter.set('session:sid', session({ accessToken: 'other', refreshToken: 'rt2', expiresAt: now() - 5 }), 3600)
      return {} as Response
    })

    const res = await app.request('/api/me', { headers: cookie })
    expect(res.status).toBe(401)
    expect(await adapter.get('session:sid')).toBeNull()
  })

  it('an unexpired winner is used', async () => {
    const app = setup()
    await adapter.set('session:sid', session({ accessToken: 'old', refreshToken: 'rt', expiresAt: now() - 10 }), 3600)
    refreshRejected()
    vi.mocked(oauth.refreshTokenGrantRequest).mockImplementation(async () => {
      await adapter.set('session:sid', session({ accessToken: 'winner', refreshToken: 'rt2', expiresAt: now() + 3600 }), 3600)
      return {} as Response
    })

    const res = await app.request('/api/me', { headers: cookie })
    expect(res.status).toBe(200)
    expect(await res.json()).toEqual({ sub: 'u1', token: 'winner' })
  })
})

describe('a failing onError cannot undo a refresh or a logout (s2-8)', () => {
  const failures: [string, () => void][] = [
    ['throws', () => { throw new Error('onError broke') }],
    ['rejects', () => Promise.reject(new Error('onError broke'))],
  ]

  it.each(failures)('onRefresh throws and onError %s: the request still succeeds with the new token', async (_label, onError) => {
    const app = setup({ onRefresh: () => { throw new Error('hook') }, onError })
    await adapter.set('session:sid', session({ accessToken: 'old', refreshToken: 'rt', expiresAt: now() - 10 }), 3600)
    refreshReturns('fresh')

    const res = await app.request('/api/me', { headers: cookie })
    expect(res.status).toBe(200)
    expect(await res.json()).toEqual({ sub: 'u1', token: 'fresh' })
    expect(((await adapter.get('session:sid')) as Session).accessToken).toBe('fresh')
  })

  it.each(failures)('onLogout throws and onError %s: the session cookie is still cleared', async (_label, onError) => {
    const app = setup({ onLogout: () => { throw new Error('hook') }, onError })
    await adapter.set('session:sid', session(), 3600)

    const res = await app.request('/auth/logout', { method: 'POST', headers: cookie })
    expect(res.status).toBe(302)
    expect(await adapter.get('session:sid')).toBeNull()
    expect(setCookies(res).some((c) => c.startsWith('__Host-session=;') && /Max-Age=0/i.test(c))).toBe(true)
  })

  it('a failed write of the refreshed session leaves the stored session as it was', async () => {
    const app = setup()
    const original = session({ accessToken: 'old', refreshToken: 'rt', expiresAt: now() - 10 })
    await adapter.set('session:sid', original, 3600)
    refreshReturns('fresh')
    vi.spyOn(adapter, 'set').mockRejectedValueOnce(new Error('store down'))

    const res = await app.request('/api/me', { headers: cookie })
    expect(res.status).toBe(401)
    expect(await adapter.get('session:sid')).toEqual(original)
  })
})

describe('a refresh keeps the stored session in step with the cookie (s2-9)', () => {
  it('stores the refreshed session only for what is left of the session TTL', async () => {
    const app = setup({ sessionTtlSeconds: 30 * DAY })
    await adapter.set('session:sid', session({ refreshToken: 'rt', createdAt: now() - 10 * DAY, expiresAt: now() - 10 }), 30 * DAY)
    refreshReturns('fresh')
    const set = vi.spyOn(adapter, 'set')

    expect((await app.request('/api/me', { headers: cookie })).status).toBe(200)
    expect(set).toHaveBeenCalledTimes(1)
    const ttl = set.mock.calls[0][2] as number
    expect(ttl).toBeGreaterThan(20 * DAY - 5)
    expect(ttl).toBeLessThanOrEqual(20 * DAY)
  })

  it('stores for what is left even under a minute, on adapters without a minimum', async () => {
    const app = setup({ sessionTtlSeconds: 7 * DAY })
    await adapter.set('session:sid', session({ refreshToken: 'rt', createdAt: now() - 7 * DAY + 10, expiresAt: now() - 10 }), 3600)
    refreshReturns('fresh')
    const set = vi.spyOn(adapter, 'set')

    expect((await app.request('/api/me', { headers: cookie })).status).toBe(200)
    const ttl = set.mock.calls[0][2] as number
    expect(ttl).toBeGreaterThanOrEqual(8)
    expect(ttl).toBeLessThanOrEqual(10)
  })

  it('never stores for less than 60 seconds on Cloudflare KV (its minimum)', async () => {
    const puts: { key: string; ttl?: number }[] = []
    const store = new Map<string, string>()
    const kv: CloudflareKVBinding = {
      get: async (key) => (store.has(key) ? JSON.parse(store.get(key)!) : null),
      put: async (key, value, options) => { store.set(key, value); puts.push({ key, ttl: options?.expirationTtl }) },
      delete: async (key) => { store.delete(key) },
    }
    store.set('session:sid', JSON.stringify(session({ refreshToken: 'rt', createdAt: now() - 7 * DAY + 10, expiresAt: now() - 10 })))
    const app = setup({ sessionTtlSeconds: 7 * DAY, adapter: cloudflareKVAdapter(kv) })
    refreshReturns('fresh')

    expect((await app.request('/api/me', { headers: cookie })).status).toBe(200)
    expect(puts).toEqual([{ key: 'session:sid', ttl: 60 }])
  })

  it('a whole number, never more than the TTL, even with a fractional or future createdAt', async () => {
    const app = setup({ sessionTtlSeconds: 30 * DAY })
    await adapter.set('session:sid', session({ refreshToken: 'rt', createdAt: now() + 5 * DAY + 0.5, expiresAt: now() - 10 }), 3600)
    refreshReturns('fresh')
    const set = vi.spyOn(adapter, 'set')

    expect((await app.request('/api/me', { headers: cookie })).status).toBe(200)
    expect(set.mock.calls[0][2]).toBe(30 * DAY)
  })

  it('a session past sessionTtlSeconds is expired before any refresh, even if still stored', async () => {
    // e.g. sessionTtlSeconds lowered on redeploy, or a lagging KV delete.
    const app = setup({ sessionTtlSeconds: 7 * DAY })
    await adapter.set('session:sid', session({ refreshToken: 'rt', createdAt: now() - 10 * DAY, expiresAt: now() - 10 }), 3600)
    refreshReturns('fresh')

    const res = await app.request('/api/me', { headers: cookie })
    expect(res.status).toBe(302)
    expect(res.headers.get('Location')).toBe('/auth/login')
    expect(oauth.refreshTokenGrantRequest).not.toHaveBeenCalled()
    expect(await adapter.get('session:sid')).toBeNull()
  })
})

describe('/logout without a live session (s1-1, s2-7)', () => {
  it('with no cookie (as from a cross-site form): redirects home, and changes nothing', async () => {
    const app = setup()
    const del = vi.spyOn(adapter, 'delete')

    const res = await app.request('/auth/logout', { method: 'POST' })
    expect(res.status).toBe(302)
    expect(res.headers.get('Location')).toBe('/')
    expect(del).not.toHaveBeenCalled()
    expect(oauth.discoveryRequest).not.toHaveBeenCalled()
    // No clearing Set-Cookie: browsers apply one on a cross-site top-level
    // POST response, which would still sign the user out of the app.
    expect(setCookies(res).filter((c) => c.startsWith('__Host-session='))).toEqual([])
  })

  it('with a cookie for an unknown session: no adapter delete, cookie cleared, redirects home', async () => {
    const app = setup()
    const del = vi.spyOn(adapter, 'delete')

    const res = await app.request('/auth/logout', { method: 'POST', headers: cookie })
    expect(res.status).toBe(302)
    expect(res.headers.get('Location')).toBe('/')
    expect(del).not.toHaveBeenCalled()
    expect(setCookies(res).some((c) => c.startsWith('__Host-session=;'))).toBe(true)
  })

  it('a malformed record under the cookie is still deleted, but is not a session to log out at the IdP', async () => {
    const app = setup()
    await adapter.set('session:sid', { _type: 'session' } as unknown as Session, 3600)

    const res = await app.request('/auth/logout', { method: 'POST', headers: cookie })
    expect(res.headers.get('Location')).toBe('/')
    expect(await adapter.get('session:sid')).toBeNull()
  })

  it('with a live session: still ends it at the IdP', async () => {
    const app = setup()
    await adapter.set('session:sid', session({ idToken: 'idt' }), 3600)

    const res = await app.request('/auth/logout', { method: 'POST', headers: cookie })
    expect(res.status).toBe(302)
    expect(res.headers.get('Location')).toContain(`${issuer}/oidc/logout`)
    expect(await adapter.get('session:sid')).toBeNull()
  })
})

describe('the login CSRF cookie lives as long as the PKCE state (s1-7)', () => {
  it.each([
    [undefined, 600],
    [300, 300],
    [1800, 1800],
  ])('pkceStateTtlSeconds %s gives Max-Age=%s', async (pkceStateTtlSeconds, maxAge) => {
    const app = setup(pkceStateTtlSeconds === undefined ? {} : { pkceStateTtlSeconds })
    const res = await app.request('/auth/login')
    expect(res.status).toBe(302)
    const csrf = setCookies(res).find((c) => c.startsWith('__Host-pkce-csrf='))
    expect(csrf).toContain(`Max-Age=${maxAge}`)
  })
})

describe('a failed onLogin never sends the new session cookie (s1-8)', () => {
  function callbackSucceeds() {
    vi.mocked(oauth.authorizationCodeGrantRequest).mockResolvedValue({} as Response)
    vi.mocked(oauth.processAuthorizationCodeResponse).mockResolvedValue({
      access_token: 'at', refresh_token: 'rt', expires_in: 3600, id_token: 'id', token_type: 'bearer',
    } as oauth.TokenEndpointResponse)
    vi.mocked(oauth.getValidatedIdTokenClaims).mockReturnValue({ sub: 'u1' } as unknown as oauth.IDToken)
  }

  it('the 500 carries only the clearing session cookie', async () => {
    const app = setup({ onLogin: () => { throw new Error('nope') } })
    await adapter.set('pkce:s1', { _type: 'pkce', codeVerifier: 'v'.repeat(43), csrfToken: 'csrf' } as PKCEState, 600)
    callbackSucceeds()

    const res = await app.request('/auth/callback?state=s1&code=c1', { headers: { Cookie: '__Host-pkce-csrf=csrf' } })
    expect(res.status).toBe(500)
    const sessionCookies = setCookies(res).filter((c) => c.startsWith('__Host-session='))
    expect(sessionCookies).toHaveLength(1)
    expect(sessionCookies[0]).toMatch(/^__Host-session=;/)
  })

  it('a successful login still sets the session cookie', async () => {
    const onLogin = vi.fn()
    const app = setup({ onLogin })
    await adapter.set('pkce:s1', { _type: 'pkce', codeVerifier: 'v'.repeat(43), csrfToken: 'csrf' } as PKCEState, 600)
    callbackSucceeds()

    const res = await app.request('/auth/callback?state=s1&code=c1', { headers: { Cookie: '__Host-pkce-csrf=csrf' } })
    expect(res.status).toBe(302)
    expect(onLogin).toHaveBeenCalledTimes(1)
    const sessionCookie = setCookies(res).find((c) => c.startsWith('__Host-session='))
    expect(sessionCookie).toMatch(/^__Host-session=[0-9a-f]{32};/)
    const sessionId = sessionCookie!.slice('__Host-session='.length, sessionCookie!.indexOf(';'))
    expect(onLogin.mock.calls[0][0].sessionId).toBe(sessionId)
  })
})

describe('hook errors that cannot be turned into a string (s2-8)', () => {
  const unprintable = () => Object.create(null) as unknown

  it('onRefresh throwing one, with no onError: the refresh still succeeds', async () => {
    const app = setup({ onRefresh: () => { throw unprintable() } })
    await adapter.set('session:sid', session({ accessToken: 'old', refreshToken: 'rt', expiresAt: now() - 10 }), 3600)
    refreshReturns('fresh')

    const res = await app.request('/api/me', { headers: cookie })
    expect(res.status).toBe(200)
    expect(await res.json()).toEqual({ sub: 'u1', token: 'fresh' })
  })

  it.each([
    ['throws', () => { throw unprintable() }],
    ['rejects', async () => { throw unprintable() }],
  ])('onLogout throwing one and onError that %s: logout still clears the cookie', async (_label, onError) => {
    const app = setup({ onLogout: () => { throw unprintable() }, onError })
    await adapter.set('session:sid', session(), 3600)

    const res = await app.request('/auth/logout', { method: 'POST', headers: cookie })
    expect(res.status).toBe(302)
    expect(setCookies(res).some((c) => c.startsWith('__Host-session=;'))).toBe(true)
  })
})

describe('onError is awaited', () => {
  it('an async onError finishes before the response', async () => {
    let finished = false
    const onError = async () => {
      await new Promise((resolve) => setTimeout(resolve, 20))
      finished = true
    }
    const app = setup({ onLogout: () => { throw new Error('hook') }, onError })
    await adapter.set('session:sid', session(), 3600)

    await app.request('/auth/logout', { method: 'POST', headers: cookie })
    expect(finished).toBe(true)
  })
})

describe('auth.endSession(c) (A7)', () => {
  function endSessionApp(overrides: Partial<BezzieConfig> = {}) {
    const auth = createBezzie({
      issuer,
      clientId: 'client',
      clientSecret: 'secret',
      adapter: adapterFactory(adapter),
      baseUrl: 'https://app.test.com',
      rateLimit: { enabled: false },
      ...overrides,
    })
    const app = new Hono()
    app.post('/account/delete', async (c) => c.json({ ended: await auth.endSession(c, { revoke: false }) }))
    return app
  }

  it('with no cookie: false, no adapter delete, no clearing cookie', async () => {
    const app = endSessionApp()
    const del = vi.spyOn(adapter, 'delete')

    const res = await app.request('/account/delete', { method: 'POST' })
    expect(await res.json()).toEqual({ ended: false })
    expect(del).not.toHaveBeenCalled()
    expect(setCookies(res)).toEqual([])
  })

  it('with a cookie for an unknown session: false, no adapter delete, cookie cleared', async () => {
    const app = endSessionApp()
    const del = vi.spyOn(adapter, 'delete')

    const res = await app.request('/account/delete', { method: 'POST', headers: cookie })
    expect(await res.json()).toEqual({ ended: false })
    expect(del).not.toHaveBeenCalled()
    expect(setCookies(res).some((c) => c.startsWith('__Host-session=;'))).toBe(true)
  })

  it('with a malformed record: false, the record deleted, onLogout not called', async () => {
    const onLogout = vi.fn()
    const app = endSessionApp({ onLogout })
    await adapter.set('session:sid', { _type: 'session' } as unknown as Session, 3600)

    const res = await app.request('/account/delete', { method: 'POST', headers: cookie })
    expect(await res.json()).toEqual({ ended: false })
    expect(await adapter.get('session:sid')).toBeNull()
    expect(onLogout).not.toHaveBeenCalled()
  })

  it.each([
    ['throws', () => { throw new Error('onError broke') }],
    ['rejects', async () => { throw new Error('onError broke') }],
  ])('onLogout throws and onError %s: true, and the cookie is cleared', async (_label, onError) => {
    const app = endSessionApp({ onLogout: () => { throw new Error('hook') }, onError })
    await adapter.set('session:sid', session(), 3600)

    const res = await app.request('/account/delete', { method: 'POST', headers: cookie })
    expect(await res.json()).toEqual({ ended: true })
    expect(setCookies(res).some((c) => c.startsWith('__Host-session=;'))).toBe(true)
  })
})
