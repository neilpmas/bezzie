import { describe, it, expect, vi, beforeEach } from 'vitest'
import { Hono } from 'hono'
import { createBezzie, MemoryAdapter, type Bezzie, type Variables, type Session } from '../src'
import { adapterFactory } from './helpers'
import * as oauth from 'oauth4webapi'

// Mock oauth4webapi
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

describe('Middleware', () => {
  let adapter: MemoryAdapter
  let auth: Bezzie
  let app: Hono<{ Variables: Variables }>
  const issuer = 'https://test.auth0.com'

  beforeEach(async () => {
    vi.clearAllMocks()
    adapter = new MemoryAdapter()
    const config = {
      issuer,
      clientId: 'test-client-id',
      clientSecret: 'test-client-secret',
      audience: 'https://api.test.com',
      adapter: adapterFactory(adapter),
      baseUrl: 'https://app.test.com',
    }

    auth = createBezzie(config)
    app = new Hono<{ Variables: Variables }>()

    app.use('/api/*', auth.middleware())
    app.get('/api/me', (c) => {
      return c.json({ user: c.get('user'), accessToken: c.get('accessToken') })
    })

    // Default mock for discovery
    const mockAs = { issuer, jwks_uri: `${issuer}/jwks` }
    vi.mocked(oauth.discoveryRequest).mockResolvedValue({} as unknown as Response)
    vi.mocked(oauth.processDiscoveryResponse).mockResolvedValue(mockAs as oauth.AuthorizationServer)
  })

  it('returns 401 with no cookie', async () => {
    const res = await app.request('/api/me')
    expect(res.status).toBe(401)
    expect(await res.text()).toBe('Unauthorized')
  })

  it('returns 401 with invalid session (not in KV)', async () => {
    const res = await app.request('/api/me', {
      headers: {
        Cookie: '__Host-session=non-existent',
      },
    })
    expect(res.status).toBe(401)
  })

  it('valid session passes through and sets user on context', async () => {
    const sessionId = 'test-session-id'
    const user = { sub: 'user-123', email: 'user@example.com' }
    await adapter.set(
      `session:${sessionId}`,
      {
        _type: 'session',
        accessToken: 'valid-token',
        refreshToken: 'valid-refresh',
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        createdAt: Math.floor(Date.now() / 1000),
        user,
      },
      3600
    )

    // Mock successful JWT validation
    vi.mocked(oauth.validateJwtAccessToken).mockResolvedValue({} as oauth.JWTAccessTokenClaims)

    const res = await app.request('/api/me', {
      headers: {
        Cookie: `__Host-session=${sessionId}`,
      },
    })

    expect(res.status).toBe(200)
    const data = (await res.json()) as { user?: Record<string, unknown>; accessToken?: string }
    expect(data.user).toEqual(user)
    expect(data.accessToken).toBe('valid-token')
  })

  it('expired access token triggers refresh, updates KV, passes through', async () => {
    const sessionId = 'test-session-id'
    const user = { sub: 'user-123' }
    await adapter.set(
      `session:${sessionId}`,
      {
        _type: 'session',
        accessToken: 'expired-token',
        refreshToken: 'valid-refresh',
        expiresAt: Math.floor(Date.now() / 1000) - 10, // expired 10s ago
        createdAt: Math.floor(Date.now() / 1000) - 1000,
        user,
      },
      86400
    )

    // Mock successful refresh
    vi.mocked(oauth.refreshTokenGrantRequest).mockResolvedValue({} as Response)
    vi.mocked(oauth.processRefreshTokenResponse).mockResolvedValue({
      access_token: 'new-token',
      refresh_token: 'new-refresh',
      expires_in: 3600,
      token_type: 'bearer',
    } as oauth.TokenEndpointResponse)
    vi.mocked(oauth.validateJwtAccessToken).mockResolvedValue({} as oauth.JWTAccessTokenClaims)

    const res = await app.request('/api/me', {
      headers: {
        Cookie: `__Host-session=${sessionId}`,
      },
    })

    expect(res.status).toBe(200)
    const data = (await res.json()) as { user?: Record<string, unknown>; accessToken?: string }
    expect(data.accessToken).toBe('new-token')

    // Check adapter updated
    const stored = (await adapter.get(`session:${sessionId}`)) as Session
    expect(stored.accessToken).toBe('new-token')
    expect(stored.refreshToken).toBe('new-refresh')
    expect(stored.expiresAt).toBeGreaterThan(Date.now() / 1000)
  })

  it('failed refresh deletes session and returns 401', async () => {
    const sessionId = 'test-session-id'
    await adapter.set(
      `session:${sessionId}`,
      {
        _type: 'session',
        accessToken: 'expired-token',
        refreshToken: 'invalid-refresh',
        expiresAt: Math.floor(Date.now() / 1000) - 10,
        createdAt: Math.floor(Date.now() / 1000) - 1000,
        user: { sub: '123' },
      },
      3600
    )

    // Mock failed refresh
    vi.mocked(oauth.refreshTokenGrantRequest).mockResolvedValue({} as Response)
    const error = new oauth.ResponseBodyError('invalid_grant', { 
      cause: { error: 'invalid_grant' },
      response: new Response() 
    })
    vi.mocked(oauth.processRefreshTokenResponse).mockRejectedValue(error)

    const res = await app.request('/api/me', {
      headers: {
        Cookie: `__Host-session=${sessionId}`,
      },
    })

    expect(res.status).toBe(401)
    
    // Check session deleted
    expect(await adapter.get(`session:${sessionId}`)).toBeNull()
  })

  describe('session without a refresh token', () => {
    const seed = (expiresInSeconds: number) =>
      adapter.set(
        'session:no-refresh',
        {
          _type: 'session',
          accessToken: 'only-token',
          expiresAt: Math.floor(Date.now() / 1000) + expiresInSeconds,
          createdAt: Math.floor(Date.now() / 1000) - 1000,
          user: { sub: '123' },
        },
        3600
      )

    it('deletes the session and returns 401 once the access token has expired', async () => {
      await seed(-10)

      const res = await app.request('/api/me', { headers: { Cookie: '__Host-session=no-refresh' } })

      expect(res.status).toBe(401)
      expect(await adapter.get('session:no-refresh')).toBeNull()
      expect(oauth.refreshTokenGrantRequest).not.toHaveBeenCalled()
    })

    it('still authenticates while the token is inside the refresh buffer but not yet expired', async () => {
      await seed(30) // within the 60s buffer, not expired
      vi.mocked(oauth.validateJwtAccessToken).mockResolvedValue({} as oauth.JWTAccessTokenClaims)

      const res = await app.request('/api/me', { headers: { Cookie: '__Host-session=no-refresh' } })

      expect(res.status).toBe(200)
      expect(await adapter.get('session:no-refresh')).not.toBeNull()
    })
  })

  describe('transient refresh failures', () => {
    const seedExpired = () =>
      adapter.set(
        'session:transient',
        {
          _type: 'session',
          accessToken: 'expired-token',
          refreshToken: 'valid-refresh',
          expiresAt: Math.floor(Date.now() / 1000) - 10,
          createdAt: Math.floor(Date.now() / 1000) - 1000,
          user: { sub: '123' },
        },
        3600
      )

    it('keeps the session when the token request fails at the network level', async () => {
      await seedExpired()
      vi.mocked(oauth.refreshTokenGrantRequest).mockRejectedValue(new TypeError('fetch failed'))

      const res = await app.request('/api/me', { headers: { Cookie: '__Host-session=transient' } })

      expect(res.status).toBe(401)
      const stored = (await adapter.get('session:transient')) as Session
      expect(stored.refreshToken).toBe('valid-refresh')
    })

    it('keeps the session when the IdP returns a non-invalid_grant error', async () => {
      await seedExpired()
      vi.mocked(oauth.refreshTokenGrantRequest).mockResolvedValue({} as Response)
      vi.mocked(oauth.processRefreshTokenResponse).mockRejectedValue(
        new oauth.ResponseBodyError('temporarily_unavailable', {
          cause: { error: 'temporarily_unavailable' },
          response: new Response(),
        })
      )

      const res = await app.request('/api/me', { headers: { Cookie: '__Host-session=transient' } })

      expect(res.status).toBe(401)
      expect(await adapter.get('session:transient')).not.toBeNull()
    })

    it('recovers on the next request once the IdP is back', async () => {
      await seedExpired()
      vi.mocked(oauth.refreshTokenGrantRequest).mockRejectedValueOnce(new TypeError('fetch failed'))
      vi.mocked(oauth.processRefreshTokenResponse).mockResolvedValue({
        access_token: 'new-token',
        expires_in: 3600,
        token_type: 'bearer',
      } as oauth.TokenEndpointResponse)
      vi.mocked(oauth.refreshTokenGrantRequest).mockResolvedValue({} as Response)
      vi.mocked(oauth.validateJwtAccessToken).mockResolvedValue({} as oauth.JWTAccessTokenClaims)

      const first = await app.request('/api/me', { headers: { Cookie: '__Host-session=transient' } })
      const second = await app.request('/api/me', { headers: { Cookie: '__Host-session=transient' } })

      expect(first.status).toBe(401)
      expect(second.status).toBe(200)
    })
  })

  it('Opaque token fallback - passes through when JWT validation fails', async () => {
    const sessionId = 'test-session-id'
    await adapter.set(
      `session:${sessionId}`,
      {
        _type: 'session',
        accessToken: 'invalid-jwt',
        refreshToken: 'refresh',
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        createdAt: Math.floor(Date.now() / 1000),
        user: { sub: '123' },
      },
      3600
    )

    // Mock JWT validation failure
    vi.mocked(oauth.validateJwtAccessToken).mockRejectedValue(new Error('Invalid token'))

    const res = await app.request('/api/me', {
      headers: {
        Cookie: `__Host-session=${sessionId}`,
      },
    })

    expect(res.status).toBe(200)
    const data = (await res.json()) as { accessToken: string }
    expect(data.accessToken).toBe('invalid-jwt')
  })

  it('does not log JWT validation fallback on every request', async () => {
    const sessionId = 'opaque-session'
    await adapter.set(
      `session:${sessionId}`,
      {
        _type: 'session',
        accessToken: 'opaque-token',
        refreshToken: 'refresh',
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        createdAt: Math.floor(Date.now() / 1000),
        user: { sub: '123' },
      },
      3600
    )
    vi.mocked(oauth.validateJwtAccessToken).mockRejectedValue(new Error('Invalid token'))
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    const headers = { Cookie: `__Host-session=${sessionId}` }

    await app.request('/api/me', { headers })
    warn.mockClear()
    await app.request('/api/me', { headers })
    await app.request('/api/me', { headers })

    expect(warn).not.toHaveBeenCalled()
    warn.mockRestore()
  })

  it('triggers refresh with 60s buffer', async () => {
    const sessionId = 'test-session-id'
    await adapter.set(
      `session:${sessionId}`,
      {
        _type: 'session',
        accessToken: 'near-expiry-token',
        refreshToken: 'valid-refresh',
        expiresAt: Math.floor(Date.now() / 1000) + 30, // expires in 30s
        createdAt: Math.floor(Date.now() / 1000) - 1000,
        user: { sub: '123' },
      },
      3600
    )

    vi.mocked(oauth.refreshTokenGrantRequest).mockResolvedValue({} as Response)
    vi.mocked(oauth.processRefreshTokenResponse).mockResolvedValue({
      access_token: 'new-token',
      expires_in: 3600,
      token_type: 'bearer',
    } as oauth.TokenEndpointResponse)
    vi.mocked(oauth.validateJwtAccessToken).mockResolvedValue({} as oauth.JWTAccessTokenClaims)

    const res = await app.request('/api/me', {
      headers: {
        Cookie: `__Host-session=${sessionId}`,
      },
    })

    expect(res.status).toBe(200)
    const data = (await res.json()) as { user?: Record<string, unknown>; accessToken?: string }
    expect(data.accessToken).toBe('new-token')
  })

  it('skips JWT validation when no audience is configured', async () => {
    // Create a new app/middleware with no audience
    const configNoAudience = {
      issuer,
      clientId: 'test-client-id',
      clientSecret: 'test-client-secret',
      // no audience
      adapter: adapterFactory(adapter),
      baseUrl: 'https://app.test.com',
    }
    const authNoAudience = createBezzie(configNoAudience)
    const appNoAudience = new Hono()
    appNoAudience.use('/api/*', authNoAudience.middleware())
    appNoAudience.get('/api/me', (c) => c.json({ ok: true }))

    const sessionId = 'test-session-id'
    await adapter.set(`session:${sessionId}`, {
      _type: 'session',
      accessToken: 'valid-token',
      refreshToken: 'valid-refresh',
      expiresAt: Math.floor(Date.now() / 1000) + 3600,
      createdAt: Math.floor(Date.now() / 1000),
      user: { sub: '123' },
    }, 3600)

    const res = await appNoAudience.request('/api/me', {
      headers: {
        Cookie: `__Host-session=${sessionId}`,
      },
    })

    expect(res.status).toBe(200)
    // Should NOT have called validateJwtAccessToken
    expect(oauth.validateJwtAccessToken).not.toHaveBeenCalled()
  })

  it('skips JWT validation when validateAccessToken is false', async () => {
    const configWithValidateFalse = {
      issuer,
      clientId: 'test-client-id',
      clientSecret: 'test-client-secret',
      audience: 'https://api.test.com',
      adapter: adapterFactory(adapter),
      baseUrl: 'https://app.test.com',
      validateAccessToken: false,
    }
    const authWithValidateFalse = createBezzie(configWithValidateFalse)
    const appWithValidateFalse = new Hono()
    appWithValidateFalse.use('/api/*', authWithValidateFalse.middleware())
    appWithValidateFalse.get('/api/me', (c) => c.json({ ok: true }))

    const sessionId = 'test-session-id'
    await adapter.set(`session:${sessionId}`, {
      _type: 'session',
      accessToken: 'opaque-token',
      refreshToken: 'valid-refresh',
      expiresAt: Math.floor(Date.now() / 1000) + 3600,
      createdAt: Math.floor(Date.now() / 1000),
      user: { sub: '123' },
    }, 3600)

    const res = await appWithValidateFalse.request('/api/me', {
      headers: {
        Cookie: `__Host-session=${sessionId}`,
      },
    })

    expect(res.status).toBe(200)
    expect(oauth.validateJwtAccessToken).not.toHaveBeenCalled()
  })

  it('re-reads session from store when refresh fails with invalid_grant (race condition)', async () => {
    const sessionId = 'test-session-id'
    const user = { sub: 'user-123' }
    const oldAccessToken = 'expired-token'
    const newAccessToken = 'already-refreshed-token'

    // Initial state: near-expiry token
    await adapter.set(
      `session:${sessionId}`,
      {
        _type: 'session',
        accessToken: oldAccessToken,
        refreshToken: 'valid-refresh',
        expiresAt: Math.floor(Date.now() / 1000) + 30, // expires in 30s
        createdAt: Math.floor(Date.now() / 1000),
        user,
      },
      86400
    )

    // Mock failed refresh with invalid_grant
    vi.mocked(oauth.refreshTokenGrantRequest).mockResolvedValue({} as Response)
    const error = new oauth.ResponseBodyError('invalid_grant', { 
      cause: { error: 'invalid_grant' },
      response: new Response() 
    })
    vi.mocked(oauth.processRefreshTokenResponse).mockRejectedValue(error)
    vi.mocked(oauth.validateJwtAccessToken).mockResolvedValue({} as oauth.JWTAccessTokenClaims)

    const originalGet = adapter.get.bind(adapter)
    let getCount = 0
    vi.spyOn(adapter, 'get').mockImplementation(async (id: string) => {
      getCount++
      const result = await originalGet(id)
      if (getCount === 1) {
        // After first GET, update adapter to simulate concurrent refresh by another request
        await adapter.set(
          id,
          {
            _type: 'session',
            accessToken: newAccessToken,
            refreshToken: 'new-refresh',
            expiresAt: Math.floor(Date.now() / 1000) + 3600,
            createdAt: Math.floor(Date.now() / 1000),
            user,
          },
          86400
        )
      }
      return result
    })

    const res = await app.request('/api/me', {
      headers: {
        Cookie: `__Host-session=${sessionId}`,
      },
    })

    expect(res.status).toBe(200)
    const data = (await res.json()) as { user?: Record<string, unknown>; accessToken?: string }
    expect(data.accessToken).toBe(newAccessToken)

    // Verify it was re-read (1st in middleware start, 2nd after invalid_grant)
    expect(getCount).toBe(2)
  })

  it('finds a session refreshed by a concurrent request even if it lands after the first re-read', async () => {
    const sessionId = 'test-session-id'
    const user = { sub: 'user-123' }
    await adapter.set(
      `session:${sessionId}`,
      {
        _type: 'session',
        accessToken: 'expired-token',
        refreshToken: 'valid-refresh',
        expiresAt: Math.floor(Date.now() / 1000) - 10,
        createdAt: Math.floor(Date.now() / 1000),
        user,
      },
      86400
    )

    vi.mocked(oauth.refreshTokenGrantRequest).mockResolvedValue({} as Response)
    vi.mocked(oauth.processRefreshTokenResponse).mockRejectedValue(
      new oauth.ResponseBodyError('invalid_grant', {
        cause: { error: 'invalid_grant' },
        response: new Response(),
      })
    )
    vi.mocked(oauth.validateJwtAccessToken).mockResolvedValue({} as oauth.JWTAccessTokenClaims)

    // Reads 1 (start) and 2 (immediate re-read) see the stale session; the
    // winning request's write lands before read 3 (the delayed re-read).
    const originalGet = adapter.get.bind(adapter)
    let getCount = 0
    vi.spyOn(adapter, 'get').mockImplementation(async (id: string) => {
      getCount++
      if (getCount === 3) {
        await adapter.set(
          id,
          {
            _type: 'session',
            accessToken: 'winner-token',
            refreshToken: 'winner-refresh',
            expiresAt: Math.floor(Date.now() / 1000) + 3600,
            createdAt: Math.floor(Date.now() / 1000),
            user,
          },
          86400
        )
      }
      return originalGet(id)
    })

    const res = await app.request('/api/me', { headers: { Cookie: `__Host-session=${sessionId}` } })

    expect(res.status).toBe(200)
    const data = (await res.json()) as { accessToken?: string }
    expect(data.accessToken).toBe('winner-token')
    expect(getCount).toBe(3)
    // The winner's session was not deleted by the losing request.
    expect(await adapter.get(`session:${sessionId}`)).not.toBeNull()
  })

  it('redirects to login when session is older than 90 days (absolute expiry)', async () => {
    const sessionId = 'old-session-id'
    const MAX_SESSION_AGE = 90 * 24 * 60 * 60
    await adapter.set(
      `session:${sessionId}`,
      {
        _type: 'session',
        accessToken: 'token',
        refreshToken: 'refresh',
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        createdAt: Math.floor(Date.now() / 1000) - (MAX_SESSION_AGE + 1), // 90 days + 1 second ago
        user: { sub: 'user-123' },
      },
      3600
    )

    const res = await app.request('/api/me', {
      headers: {
        Cookie: `__Host-session=${sessionId}`,
      },
    })

    expect(res.status).toBe(302)
    expect(res.headers.get('Location')).toBe('/auth/login')

    // Session should be deleted from store
    expect(await adapter.get(`session:${sessionId}`)).toBeNull()
  })

  it('redirects to custom login path when session is older than 90 days', async () => {
    const configWithCustomLogin = {
      issuer,
      clientId: 'test-client-id',
      clientSecret: 'test-client-secret',
      adapter: adapterFactory(adapter),
      baseUrl: 'https://app.test.com',
      loginPath: '/custom/login',
    }
    const authCustomLogin = createBezzie(configWithCustomLogin)
    const appCustomLogin = new Hono()
    appCustomLogin.use('/api/*', authCustomLogin.middleware())

    const sessionId = 'old-session-id'
    const MAX_SESSION_AGE = 90 * 24 * 60 * 60
    await adapter.set(
      `session:${sessionId}`,
      {
        _type: 'session',
        accessToken: 'token',
        refreshToken: 'refresh',
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        createdAt: Math.floor(Date.now() / 1000) - (MAX_SESSION_AGE + 1),
        user: { sub: 'user-123' },
      },
      3600
    )

    const res = await appCustomLogin.request('/api/me', {
      headers: {
        Cookie: `__Host-session=${sessionId}`,
      },
    })

    expect(res.status).toBe(302)
    expect(res.headers.get('Location')).toBe('/custom/login')
  })

  it('Two instances, isolated caches - verify discovery is called for each', async () => {
    const issuer1 = 'https://auth1.example.com'
    const issuer2 = 'https://auth2.example.com'

    const adapter1 = new MemoryAdapter()
    const auth1 = createBezzie({
      issuer: issuer1,
      clientId: 'client1',
      clientSecret: 'secret1',
      // audience makes the middleware run the JWT check, which needs
      // discovery; a still-valid session with no audience never fetches it.
      audience: 'https://api.example.com',
      baseUrl: 'https://app1.example.com',
      adapter: adapterFactory(adapter1),
    })

    const auth2 = createBezzie({
      issuer: issuer2,
      clientId: 'client2',
      clientSecret: 'secret2',
      // audience makes the middleware run the JWT check, which needs
      // discovery; a still-valid session with no audience never fetches it.
      audience: 'https://api.example.com',
      baseUrl: 'https://app2.example.com',
      adapter: adapterFactory(adapter1),
    })

    const app1 = new Hono()
    app1.use('*', auth1.middleware())
    app1.get('/', (c) => c.text('ok'))

    const app2 = new Hono()
    app2.use('*', auth2.middleware())
    app2.get('/', (c) => c.text('ok'))

    const sessionId = 'test-session-id'
    await adapter1.set(
      `session:${sessionId}`,
      {
        _type: 'session',
        accessToken: 'token',
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        createdAt: Math.floor(Date.now() / 1000),
        user: { sub: 'user1' },
      },
      3600
    )

    vi.mocked(oauth.discoveryRequest).mockResolvedValue({} as Response)
    vi.mocked(oauth.processDiscoveryResponse).mockImplementation(async (iss) => {
      return { issuer: iss.toString(), jwks_uri: `${iss.toString()}/jwks` } as oauth.AuthorizationServer
    })
    vi.mocked(oauth.validateJwtAccessToken).mockResolvedValue({} as oauth.JWTAccessTokenClaims)

    await app1.request('/', { headers: { Cookie: `__Host-session=${sessionId}` } })
    await app2.request('/', { headers: { Cookie: `__Host-session=${sessionId}` } })

    expect(oauth.discoveryRequest).toHaveBeenCalledTimes(2)
    expect(oauth.discoveryRequest).toHaveBeenNthCalledWith(1, new URL(issuer1), expect.objectContaining({ signal: expect.any(AbortSignal) }))
    expect(oauth.discoveryRequest).toHaveBeenNthCalledWith(2, new URL(issuer2), expect.objectContaining({ signal: expect.any(AbortSignal) }))
  })

  describe('onRefresh hook', () => {
    it('calls onRefresh with correct context after a successful refresh', async () => {
      const onRefresh = vi.fn()
      const localAdapter = new MemoryAdapter()
      const localAuth = createBezzie({
        issuer,
        clientId: 'test-client-id',
        clientSecret: 'test-client-secret',
        audience: 'https://api.test.com',
        adapter: adapterFactory(localAdapter),
        baseUrl: 'https://app.test.com',
        onRefresh,
      })
      const localApp = new Hono<{ Variables: Variables }>()
      localApp.use('/api/*', localAuth.middleware())
      localApp.get('/api/me', (c) => c.json({ ok: true }))

      const sessionId = 'refresh-session'
      const prevExpiresAt = Math.floor(Date.now() / 1000) - 10
      await localAdapter.set(
        `session:${sessionId}`,
        {
          _type: 'session',
          accessToken: 'expired',
          refreshToken: 'refresh',
          expiresAt: prevExpiresAt,
          createdAt: Math.floor(Date.now() / 1000) - 1000,
          user: { sub: 'user-refresh' },
        },
        3600
      )

      vi.mocked(oauth.refreshTokenGrantRequest).mockResolvedValue({} as Response)
      vi.mocked(oauth.processRefreshTokenResponse).mockResolvedValue({
        access_token: 'new-token',
        expires_in: 3600,
        token_type: 'bearer',
      } as oauth.TokenEndpointResponse)
      vi.mocked(oauth.validateJwtAccessToken).mockResolvedValue({} as oauth.JWTAccessTokenClaims)

      const res = await localApp.request('/api/me', {
        headers: { Cookie: `__Host-session=${sessionId}` },
      })

      expect(res.status).toBe(200)
      expect(onRefresh).toHaveBeenCalledTimes(1)
      const ctx = onRefresh.mock.calls[0][0]
      expect(ctx.sessionId).toBe(sessionId)
      expect(ctx.user).toEqual({ sub: 'user-refresh' })
      expect(ctx.previousExpiresAt).toBe(prevExpiresAt)
      expect(ctx.newExpiresAt).toBeGreaterThan(prevExpiresAt)
      expect(ctx.c).toBeDefined()
    })

    it('onRefresh throwing routes to onError, request still succeeds', async () => {
      const hookErr = new Error('onRefresh boom')
      const onRefresh = vi.fn().mockRejectedValue(hookErr)
      const onError = vi.fn()
      const localAdapter = new MemoryAdapter()
      const localAuth = createBezzie({
        issuer,
        clientId: 'test-client-id',
        clientSecret: 'test-client-secret',
        audience: 'https://api.test.com',
        adapter: adapterFactory(localAdapter),
        baseUrl: 'https://app.test.com',
        onRefresh,
        onError,
      })
      const localApp = new Hono<{ Variables: Variables }>()
      localApp.use('/api/*', localAuth.middleware())
      localApp.get('/api/me', (c) => c.json({ ok: true }))

      const sessionId = 'refresh-err-session'
      await localAdapter.set(
        `session:${sessionId}`,
        {
          _type: 'session',
          accessToken: 'expired',
          refreshToken: 'refresh',
          expiresAt: Math.floor(Date.now() / 1000) - 10,
          createdAt: Math.floor(Date.now() / 1000) - 1000,
          user: { sub: 'u' },
        },
        3600
      )

      vi.mocked(oauth.refreshTokenGrantRequest).mockResolvedValue({} as Response)
      vi.mocked(oauth.processRefreshTokenResponse).mockResolvedValue({
        access_token: 'new-token',
        expires_in: 3600,
        token_type: 'bearer',
      } as oauth.TokenEndpointResponse)
      vi.mocked(oauth.validateJwtAccessToken).mockResolvedValue({} as oauth.JWTAccessTokenClaims)

      const res = await localApp.request('/api/me', {
        headers: { Cookie: `__Host-session=${sessionId}` },
      })

      expect(res.status).toBe(200)
      expect(onRefresh).toHaveBeenCalledTimes(1)
      expect(onError).toHaveBeenCalledTimes(1)
      expect(onError.mock.calls[0][0]).toBe(hookErr)
      expect(onError.mock.calls[0][1].hook).toBe('onRefresh')
    })
  })

  describe('optionalMiddleware', () => {
    it('passes through with no cookie and no context set', async () => {
      app = new Hono<{ Variables: Variables }>()
      app.use('/api/*', auth.optionalMiddleware())
      app.get('/api/me', (c) =>
        c.json({
          user: c.get('user') ?? null,
          accessToken: c.get('accessToken') ?? null,
        })
      )

      const res = await app.request('/api/me')
      expect(res.status).toBe(200)
      const data = (await res.json()) as { user?: Record<string, unknown>; accessToken?: string }
      expect(data.user).toBeNull()
      expect(data.accessToken).toBeNull()
    })

    it('sets context for valid session', async () => {
      app = new Hono<{ Variables: Variables }>()
      app.use('/api/*', auth.optionalMiddleware())
      app.get('/api/me', (c) =>
        c.json({
          user: c.get('user') ?? null,
          accessToken: c.get('accessToken') ?? null,
        })
      )

      const sessionId = 'test-session-id'
      const user = { sub: 'user-123' }
      await adapter.set(
        `session:${sessionId}`,
        {
          _type: 'session',
          accessToken: 'valid-token',
          refreshToken: 'valid-refresh',
          expiresAt: Math.floor(Date.now() / 1000) + 3600,
          createdAt: Math.floor(Date.now() / 1000),
          user,
        },
        3600
      )

      vi.mocked(oauth.validateJwtAccessToken).mockResolvedValue({} as oauth.JWTAccessTokenClaims)

      const res = await app.request('/api/me', {
        headers: {
          Cookie: `__Host-session=${sessionId}`,
        },
      })

      expect(res.status).toBe(200)
      const data = (await res.json()) as { user?: Record<string, unknown>; accessToken?: string }
      expect(data.user).toEqual(user)
      expect(data.accessToken).toBe('valid-token')
    })

    it('passes through but sets no context if session is invalid', async () => {
      app = new Hono<{ Variables: Variables }>()
      app.use('/api/*', auth.optionalMiddleware())
      app.get('/api/me', (c) =>
        c.json({
          user: c.get('user') ?? null,
          accessToken: c.get('accessToken') ?? null,
        })
      )

      const res = await app.request('/api/me', {
        headers: {
          Cookie: '__Host-session=non-existent',
        },
      })
      expect(res.status).toBe(200)
      const data = (await res.json()) as { user?: Record<string, unknown>; accessToken?: string }
      expect(data.user).toBeNull()
      expect(data.accessToken).toBeNull()
    })

    it('passes through but sets no context if session is expired and refresh fails', async () => {
      app = new Hono<{ Variables: Variables }>()
      app.use('/api/*', auth.optionalMiddleware())
      app.get('/api/me', (c) =>
        c.json({
          user: c.get('user') ?? null,
          accessToken: c.get('accessToken') ?? null,
        })
      )

      const sessionId = 'test-session-id'
      await adapter.set(
        `session:${sessionId}`,
        {
          _type: 'session',
          accessToken: 'expired-token',
          refreshToken: 'invalid-refresh',
          expiresAt: Math.floor(Date.now() / 1000) - 10,
          createdAt: Math.floor(Date.now() / 1000) - 1000,
          user: { sub: '123' },
        },
        3600
      )

      vi.mocked(oauth.refreshTokenGrantRequest).mockResolvedValue({} as Response)
      vi.mocked(oauth.processRefreshTokenResponse).mockRejectedValue(
        new oauth.ResponseBodyError('invalid_grant', {
          cause: { error: 'invalid_grant' },
          response: new Response(),
        })
      )

      const res = await app.request('/api/me', {
        headers: {
          Cookie: `__Host-session=${sessionId}`,
        },
      })

      expect(res.status).toBe(200)
      const data = (await res.json()) as { user?: Record<string, unknown>; accessToken?: string }
      expect(data.user).toBeNull()
      expect(data.accessToken).toBeNull()
      expect(await adapter.get(`session:${sessionId}`)).toBeNull()
    })
  })

  describe('secureCookies: false', () => {
    it('reads session cookie as "session" (not __Host-session)', async () => {
      const insecureAdapter = new MemoryAdapter()
      const insecureAuth = createBezzie({
        issuer,
        clientId: 'test-client-id',
        clientSecret: 'test-client-secret',
        audience: 'https://api.test.com',
        adapter: adapterFactory(insecureAdapter),
        baseUrl: 'https://app.test.com',
        secureCookies: false,
      })

      const insecureApp = new Hono<{ Variables: Variables }>()
      insecureApp.use('/api/*', insecureAuth.middleware())
      insecureApp.get('/api/me', (c) => {
        return c.json({ user: c.get('user'), accessToken: c.get('accessToken') })
      })

      const mockAs = { issuer, jwks_uri: `${issuer}/jwks` }
      vi.mocked(oauth.discoveryRequest).mockResolvedValue({} as unknown as Response)
      vi.mocked(oauth.processDiscoveryResponse).mockResolvedValue(mockAs as oauth.AuthorizationServer)

      const sessionId = 'insecure-session-id'
      const user = { sub: 'user-insecure' }
      await insecureAdapter.set(
        `session:${sessionId}`,
        {
          _type: 'session',
          accessToken: 'valid-token',
          refreshToken: 'valid-refresh',
          expiresAt: Math.floor(Date.now() / 1000) + 3600,
          createdAt: Math.floor(Date.now() / 1000),
          user,
        },
        3600
      )

      vi.mocked(oauth.validateJwtAccessToken).mockResolvedValue({} as oauth.JWTAccessTokenClaims)

      // Using unprefixed "session" cookie name
      const res = await insecureApp.request('/api/me', {
        headers: { Cookie: `session=${sessionId}` },
      })

      expect(res.status).toBe(200)
      const data = (await res.json()) as { user?: Record<string, unknown>; accessToken?: string }
      expect(data.user).toEqual(user)
      expect(data.accessToken).toBe('valid-token')
    })
  })
})
