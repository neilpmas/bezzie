import { describe, it, expect, vi, beforeEach } from 'vitest'
import { Hono } from 'hono'
import { createBezzie, MemoryAdapter, type BezzieConfig, type Session } from '../src'
import { adapterFactory } from './helpers'
import * as oauth from 'oauth4webapi'

vi.mock('oauth4webapi', async () => {
  const actual = await vi.importActual('oauth4webapi')
  return {
    ...actual,
    discoveryRequest: vi.fn(),
    processDiscoveryResponse: vi.fn(),
    refreshTokenGrantRequest: vi.fn(),
    processRefreshTokenResponse: vi.fn(),
    validateJwtAccessToken: vi.fn(),
  }
})

const issuer = 'https://test.auth0.com'
const cookie = { Cookie: '__Host-session=s1' }
const now = () => Math.floor(Date.now() / 1000)

function session(overrides: Partial<Session> = {}): Session {
  return { _type: 'session', accessToken: 'access', user: { sub: 'u1' }, createdAt: now(), expiresAt: now() + 3600, ...overrides }
}

function setup(overrides: Partial<BezzieConfig> = {}) {
  const adapter = new MemoryAdapter()
  const auth = createBezzie({
    issuer,
    clientId: 'cid',
    clientSecret: 'secret',
    adapter: adapterFactory(adapter),
    baseUrl: 'https://app.test.com',
    rateLimit: { enabled: false },
    ...overrides,
  })
  const app = new Hono()
  app.route('/auth', auth.routes())
  app.get('/api/me', auth.middleware(), (c) => c.json({ token: c.var.accessToken }))
  app.get('/public', auth.optionalMiddleware(), (c) => c.json({ user: c.var.user ?? null }))
  app.post('/account/delete', async (c) => {
    await auth.endSession(c, { revoke: false })
    return c.text('deleted')
  })
  return { adapter, auth, app }
}

function idpDown() {
  vi.mocked(oauth.discoveryRequest).mockRejectedValue(new TypeError('fetch failed'))
}

let warn: ReturnType<typeof vi.spyOn>
const warnings = () => warn.mock.calls.flat().join(' ')

beforeEach(() => {
  vi.restoreAllMocks()
  vi.clearAllMocks()
  vi.spyOn(console, 'error').mockImplementation(() => {})
  warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
})

describe('IdP unreachable', () => {
  it('a session with a valid access token still authenticates, without fetching discovery', async () => {
    idpDown()
    const { adapter, app } = setup()
    await adapter.set('session:s1', session(), 3600)

    const res = await app.request('/api/me', { headers: cookie })
    expect(res.status).toBe(200)
    expect(await res.json()).toEqual({ token: 'access' })
    expect(oauth.discoveryRequest).not.toHaveBeenCalled()
  })

  it('optionalMiddleware() public pages work for signed-in visitors', async () => {
    idpDown()
    const { adapter, app } = setup()
    await adapter.set('session:s1', session(), 3600)

    const res = await app.request('/public', { headers: cookie })
    expect(res.status).toBe(200)
    expect(await res.json()).toEqual({ user: { sub: 'u1' } })
  })

  it('a refresh that cannot reach discovery is a 401 that keeps the session', async () => {
    idpDown()
    const { adapter, app } = setup()
    await adapter.set('session:s1', session({ refreshToken: 'rt', expiresAt: now() - 10 }), 3600)

    const res = await app.request('/api/me', { headers: cookie })
    expect(res.status).toBe(401)
    expect(await adapter.get('session:s1')).not.toBeNull()
    expect(oauth.refreshTokenGrantRequest).not.toHaveBeenCalled()
  })

  it('an expired session with no refresh token is still deleted', async () => {
    idpDown()
    const { adapter, app } = setup()
    await adapter.set('session:s1', session({ expiresAt: now() - 10 }), 3600)

    const res = await app.request('/api/me', { headers: cookie })
    expect(res.status).toBe(401)
    expect(await adapter.get('session:s1')).toBeNull()
  })

  it('with audience set, the JWT check failing to discover falls back to session trust', async () => {
    idpDown()
    const { adapter, app } = setup({ audience: 'https://api.test.com' })
    await adapter.set('session:s1', session(), 3600)

    const res = await app.request('/api/me', { headers: cookie })
    expect(res.status).toBe(200)
    expect(oauth.validateJwtAccessToken).not.toHaveBeenCalled()
    expect(warnings()).toContain('OIDC discovery failed, skipping the JWT access token check')
  })

  // The JWT fallback warning is logged once per isolate. A discovery failure
  // (the test above, same module) must not use it up, or a real validation
  // failure after the IdP recovers would never be logged.
  it('a discovery failure in the JWT check does not silence a later validation failure', async () => {
    vi.mocked(oauth.discoveryRequest).mockResolvedValue({} as Response)
    vi.mocked(oauth.processDiscoveryResponse).mockResolvedValue({ issuer, jwks_uri: `${issuer}/jwks` } as oauth.AuthorizationServer)
    vi.mocked(oauth.validateJwtAccessToken).mockRejectedValue(new Error('unexpected JWT "aud" (audience) claim value'))
    const { adapter, app } = setup({ audience: 'https://api.test.com' })
    await adapter.set('session:s1', session(), 3600)

    const res = await app.request('/api/me', { headers: cookie })
    expect(res.status).toBe(200)
    expect(warnings()).toContain('JWT access token validation failed')
  })

  it('/auth/login is a 502 and writes no PKCE state or cookie', async () => {
    idpDown()
    const { adapter, app } = setup()
    const setSpy = vi.spyOn(adapter, 'set')

    const res = await app.request('/auth/login')
    expect(res.status).toBe(502)
    expect(await res.text()).toBe('Authentication provider unavailable')
    expect(setSpy).not.toHaveBeenCalled()
    expect(res.headers.get('Set-Cookie')).toBeNull()
  })

  it('/auth/login with an unparseable authorization_endpoint writes no PKCE state or cookie', async () => {
    vi.mocked(oauth.discoveryRequest).mockResolvedValue({} as Response)
    vi.mocked(oauth.processDiscoveryResponse).mockResolvedValue({ issuer, authorization_endpoint: 'not a url' } as oauth.AuthorizationServer)
    const { adapter, app } = setup()
    const setSpy = vi.spyOn(adapter, 'set')

    const res = await app.request('/auth/login')
    expect(res.status).toBe(500)
    expect(await res.text()).toBe('Invalid authorization_endpoint')
    expect(setSpy).not.toHaveBeenCalled()
    expect(res.headers.get('Set-Cookie')).toBeNull()
  })

  it('/auth/login with no authorization_endpoint writes no PKCE state or cookie', async () => {
    vi.mocked(oauth.discoveryRequest).mockResolvedValue({} as Response)
    vi.mocked(oauth.processDiscoveryResponse).mockResolvedValue({ issuer } as oauth.AuthorizationServer)
    const { adapter, app } = setup()
    const setSpy = vi.spyOn(adapter, 'set')

    const res = await app.request('/auth/login')
    expect(res.status).toBe(500)
    expect(setSpy).not.toHaveBeenCalled()
    expect(res.headers.get('Set-Cookie')).toBeNull()
  })
})

describe('JWKS fetch timeout', () => {
  it('passes an AbortSignal to validateJwtAccessToken', async () => {
    vi.mocked(oauth.discoveryRequest).mockResolvedValue({} as Response)
    vi.mocked(oauth.processDiscoveryResponse).mockResolvedValue({ issuer, jwks_uri: `${issuer}/jwks` } as oauth.AuthorizationServer)
    vi.mocked(oauth.validateJwtAccessToken).mockResolvedValue({} as oauth.JWTAccessTokenClaims)
    const { adapter, app } = setup({ audience: 'https://api.test.com' })
    await adapter.set('session:s1', session(), 3600)

    await app.request('/api/me', { headers: cookie })
    const options = vi.mocked(oauth.validateJwtAccessToken).mock.calls[0][3]
    expect(options?.signal).toBeInstanceOf(AbortSignal)
  })
})

describe('refresh racing a logout', () => {
  function pausedRefresh() {
    let release!: () => void
    vi.mocked(oauth.discoveryRequest).mockResolvedValue({} as Response)
    vi.mocked(oauth.processDiscoveryResponse).mockResolvedValue({ issuer, token_endpoint: `${issuer}/token` } as oauth.AuthorizationServer)
    vi.mocked(oauth.refreshTokenGrantRequest).mockImplementation(
      () =>
        new Promise((resolve) => {
          release = () => resolve({} as Response)
        })
    )
    vi.mocked(oauth.processRefreshTokenResponse).mockResolvedValue({
      access_token: 'fresh',
      refresh_token: 'rt2',
      token_type: 'bearer',
      expires_in: 3600,
    } as oauth.TokenEndpointResponse)
    return () => release()
  }

  async function untilRefreshStarted() {
    await vi.waitFor(() => expect(oauth.refreshTokenGrantRequest).toHaveBeenCalled())
  }

  it('a session ended by endSession() while its refresh is in flight stays ended', async () => {
    const release = pausedRefresh()
    const onRefresh = vi.fn()
    const { adapter, app } = setup({ onRefresh })
    await adapter.set('session:s1', session({ accessToken: 'old', refreshToken: 'rt', expiresAt: now() - 10 }), 3600)

    const inFlight = app.request('/api/me', { headers: cookie })
    await untilRefreshStarted()
    expect((await app.request('/account/delete', { method: 'POST', headers: cookie })).status).toBe(200)
    expect(await adapter.get('session:s1')).toBeNull()

    release()
    expect((await inFlight).status).toBe(401)
    expect(await adapter.get('session:s1')).toBeNull()
    expect(onRefresh).not.toHaveBeenCalled()
    expect((await app.request('/api/me', { headers: cookie })).status).toBe(401)
  })

  it('a session ended by POST /auth/logout while its refresh is in flight stays ended', async () => {
    const release = pausedRefresh()
    const { adapter, app } = setup()
    await adapter.set('session:s1', session({ accessToken: 'old', refreshToken: 'rt', expiresAt: now() - 10 }), 3600)

    const inFlight = app.request('/api/me', { headers: cookie })
    await untilRefreshStarted()
    await app.request('/auth/logout', { method: 'POST', headers: cookie })

    release()
    expect((await inFlight).status).toBe(401)
    expect(await adapter.get('session:s1')).toBeNull()
  })

  it('a refresh with no concurrent logout still stores the new tokens', async () => {
    const release = pausedRefresh()
    const { adapter, app } = setup()
    await adapter.set('session:s1', session({ accessToken: 'old', refreshToken: 'rt', expiresAt: now() - 10 }), 3600)

    const inFlight = app.request('/api/me', { headers: cookie })
    await untilRefreshStarted()
    release()
    const res = await inFlight
    expect(res.status).toBe(200)
    expect(await res.json()).toEqual({ token: 'fresh' })
    const stored = (await adapter.get('session:s1')) as Session
    expect(stored.accessToken).toBe('fresh')
    expect(stored.refreshToken).toBe('rt2')
  })
})
