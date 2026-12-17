import { describe, it, expect, vi, beforeEach } from 'vitest'
import { Hono } from 'hono'
import * as oauth from 'oauth4webapi'
import { createBezzie, MemoryAdapter, type BezzieConfig, type PKCEState, type Session, type Variables } from '../src'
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
    validateJwtAccessToken: vi.fn(),
  }
})

// Hono 5 sends anything a handler throws to app.onError, not only Error
// instances (Hono 4 rethrew the rest). bezzie handles a throwing hook itself,
// whatever is thrown, so none of it should reach the app's onError on either
// major: these tests run against whichever hono is installed (CI runs both).
describe('hooks that throw something other than an Error', () => {
  const issuer = 'https://test.auth0.com'
  const now = () => Math.floor(Date.now() / 1000)
  const thrown: unknown[] = ['a string', { reason: 'an object' }, undefined, null, 42]

  let adapter: MemoryAdapter
  let appErrors: unknown[]
  let hookErrors: unknown[]

  beforeEach(() => {
    vi.restoreAllMocks()
    vi.spyOn(console, 'error').mockImplementation(() => {})
    adapter = new MemoryAdapter()
    appErrors = []
    hookErrors = []
    vi.mocked(oauth.discoveryRequest).mockResolvedValue({} as Response)
    vi.mocked(oauth.processDiscoveryResponse).mockResolvedValue({
      issuer: `${issuer}/`,
      authorization_endpoint: `${issuer}/authorize`,
      token_endpoint: `${issuer}/oauth/token`,
    } as oauth.AuthorizationServer)
  })

  function app(hooks: Partial<BezzieConfig>) {
    const auth = createBezzie({
      issuer,
      clientId: 'client',
      clientSecret: 'secret',
      audience: 'https://api.test.com',
      adapter: adapterFactory(adapter),
      baseUrl: 'https://app.test.com',
      rateLimit: { enabled: false },
      onError: (err) => { hookErrors.push(err) },
      ...hooks,
    })
    const a = new Hono<{ Variables: Variables }>()
    a.onError((err, c) => {
      appErrors.push(err)
      return c.text('app onError', 500)
    })
    a.route('/auth', auth.routes())
    a.get('/api/me', auth.middleware(), (c) => c.json({ sub: c.var.user.sub }))
    return a
  }

  it.each(thrown)('onLogin throwing %o aborts the login with bezzie\'s 500, not the app\'s onError', async (value) => {
    const a = app({ onLogin: () => { throw value } })
    await adapter.set('pkce:s1', { _type: 'pkce', codeVerifier: 'v'.repeat(43), csrfToken: 'csrf' } as PKCEState, 600)
    vi.mocked(oauth.authorizationCodeGrantRequest).mockResolvedValue({} as Response)
    vi.mocked(oauth.processAuthorizationCodeResponse).mockResolvedValue({
      access_token: 'at', refresh_token: 'rt', expires_in: 3600, id_token: 'id', token_type: 'bearer',
    } as oauth.TokenEndpointResponse)
    vi.mocked(oauth.getValidatedIdTokenClaims).mockReturnValue({ sub: 'u1' } as unknown as oauth.IDToken)

    const res = await a.request('/auth/callback?state=s1&code=c1', { headers: { Cookie: '__Host-pkce-csrf=csrf' } })

    expect(res.status).toBe(500)
    expect(await res.text()).toBe('Login failed')
    expect(appErrors).toEqual([])
  })

  it.each(thrown)('mapClaims throwing %o aborts the login with bezzie\'s 500, not the app\'s onError', async (value) => {
    const a = app({ mapClaims: () => { throw value } })
    await adapter.set('pkce:s1', { _type: 'pkce', codeVerifier: 'v'.repeat(43), csrfToken: 'csrf' } as PKCEState, 600)
    vi.mocked(oauth.authorizationCodeGrantRequest).mockResolvedValue({} as Response)
    vi.mocked(oauth.processAuthorizationCodeResponse).mockResolvedValue({
      access_token: 'at', refresh_token: 'rt', expires_in: 3600, id_token: 'id', token_type: 'bearer',
    } as oauth.TokenEndpointResponse)
    vi.mocked(oauth.getValidatedIdTokenClaims).mockReturnValue({ sub: 'u1' } as unknown as oauth.IDToken)

    const res = await a.request('/auth/callback?state=s1&code=c1', { headers: { Cookie: '__Host-pkce-csrf=csrf' } })

    expect(res.status).toBe(500)
    expect(await res.text()).toBe('Login failed')
    expect(appErrors).toEqual([])
  })

  it.each(thrown)('onRefresh throwing %o goes to bezzie\'s onError and the request succeeds', async (value) => {
    const a = app({ onRefresh: () => { throw value } })
    await adapter.set('session:sid', {
      _type: 'session', accessToken: 'old', refreshToken: 'rt', expiresAt: now() - 10, createdAt: now() - 100, user: { sub: 'u1' },
    } as Session, 3600)
    vi.mocked(oauth.refreshTokenGrantRequest).mockResolvedValue({} as Response)
    vi.mocked(oauth.processRefreshTokenResponse).mockResolvedValue({
      access_token: 'new', expires_in: 3600, token_type: 'bearer',
    } as oauth.TokenEndpointResponse)
    vi.mocked(oauth.validateJwtAccessToken).mockResolvedValue({} as oauth.JWTAccessTokenClaims)

    const res = await a.request('/api/me', { headers: { Cookie: '__Host-session=sid' } })

    expect(res.status).toBe(200)
    expect(await res.json()).toEqual({ sub: 'u1' })
    expect(hookErrors).toEqual([value])
    expect(appErrors).toEqual([])
  })

  it.each(thrown)('onLogout throwing %o goes to bezzie\'s onError and logout succeeds', async (value) => {
    const a = app({ onLogout: () => { throw value } })
    await adapter.set('session:sid', {
      _type: 'session', accessToken: 'at', expiresAt: now() + 3600, createdAt: now(), user: { sub: 'u1' },
    } as Session, 3600)

    const res = await a.request('/auth/logout', { method: 'POST', headers: { Cookie: '__Host-session=sid' } })

    expect(res.status).toBe(302)
    expect(await adapter.get('session:sid')).toBeNull()
    expect(hookErrors).toEqual([value])
    expect(appErrors).toEqual([])
  })
})
