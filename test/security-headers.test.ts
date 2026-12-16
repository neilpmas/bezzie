import { describe, it, expect, vi } from 'vitest'
import { createBezzie, MemoryAdapter, type PKCEState } from '../src'
import { adapterFactory } from './helpers'
import type { DiscoveryCache } from '../src/discovery'
import * as oauth from 'oauth4webapi'
import { Hono } from 'hono'

vi.mock('oauth4webapi', async () => {
  const actual = await vi.importActual('oauth4webapi')
  return {
    ...actual,
    discoveryRequest: vi.fn(),
    processDiscoveryResponse: vi.fn(),
    authorizationCodeGrantRequest: vi.fn(),
    processAuthorizationCodeResponse: vi.fn(),
    getValidatedIdTokenClaims: vi.fn(),
  }
})

function expectAuthHeaders(res: Response) {
  expect(res.headers.get('Cache-Control')).toBe('no-store')
  expect(res.headers.get('X-Content-Type-Options')).toBe('nosniff')
  expect(res.headers.get('X-Frame-Options')).toBe('DENY')
  expect(res.headers.get('Content-Security-Policy')).toBe("frame-ancestors 'none'")
}

describe('Security headers on auth routes', () => {
  const adapter = new MemoryAdapter()
  const config = {
    issuer: 'https://test.auth0.com',
    clientId: 'test-client-id',
    clientSecret: 'test-client-secret',
    adapter: adapterFactory(adapter),
    baseUrl: 'https://app.test.com',
    rateLimit: { enabled: false },
  }

  const auth = createBezzie(config)
  const app = auth.routes()

  function resetDiscoveryCache() {
    ;(auth as unknown as { cache: DiscoveryCache }).cache.cachedAS = null
    ;(auth as unknown as { cache: DiscoveryCache }).cache.cacheExpiresAt = 0
  }

  it('sets headers on the login 302', async () => {
    resetDiscoveryCache()
    vi.mocked(oauth.discoveryRequest).mockResolvedValue({} as unknown as Response)
    vi.mocked(oauth.processDiscoveryResponse).mockResolvedValue({
      issuer: config.issuer,
      authorization_endpoint: `${config.issuer}/authorize`,
    } as oauth.AuthorizationServer)

    const res = await app.request('/login')
    expect(res.status).toBe(302)
    expectAuthHeaders(res)
  })

  it('sets headers on a callback error response (error=access_denied)', async () => {
    const res = await app.request('/callback?error=access_denied')
    expect(res.status).toBe(400)
    expectAuthHeaders(res)
  })

  it('sets headers on a callback bad-CSRF response', async () => {
    const state = 'headers-csrf-state'
    await adapter.set(
      `pkce:${state}`,
      {
        _type: 'pkce',
        codeVerifier: 'a'.repeat(43),
        csrfToken: 'expected-token',
        nonce: 'n',
      } as PKCEState,
      600
    )

    const res = await app.request(`/callback?state=${state}&code=abc`, {
      headers: { Cookie: '__Host-pkce-csrf=wrong-token' },
    })
    expect(res.status).toBe(400)
    expectAuthHeaders(res)
  })

  it('sets headers on the callback success 302', async () => {
    resetDiscoveryCache()
    const state = 'headers-success-state'
    const csrfToken = 'headers-success-csrf'
    await adapter.set(
      `pkce:${state}`,
      {
        _type: 'pkce',
        codeVerifier: 'a'.repeat(43),
        csrfToken,
        nonce: 'n',
      } as PKCEState,
      600
    )

    vi.mocked(oauth.discoveryRequest).mockResolvedValue({} as unknown as Response)
    vi.mocked(oauth.processDiscoveryResponse).mockResolvedValue({
      issuer: config.issuer,
    } as oauth.AuthorizationServer)
    vi.mocked(oauth.authorizationCodeGrantRequest).mockResolvedValue({} as unknown as Response)
    vi.mocked(oauth.processAuthorizationCodeResponse).mockResolvedValue({
      access_token: 'at',
      expires_in: 3600,
      id_token: 'idt',
    } as oauth.TokenEndpointResponse)
    vi.mocked(oauth.getValidatedIdTokenClaims).mockReturnValue({
      sub: 'user-headers',
    } as unknown as oauth.IDToken)

    const res = await app.request(`/callback?state=${state}&code=abc`, {
      headers: { Cookie: `__Host-pkce-csrf=${csrfToken}` },
    })
    expect(res.status).toBe(302)
    expectAuthHeaders(res)
  })

  it('sets headers on the logout 302', async () => {
    resetDiscoveryCache()
    vi.mocked(oauth.discoveryRequest).mockResolvedValue({} as unknown as Response)
    vi.mocked(oauth.processDiscoveryResponse).mockResolvedValue({
      issuer: config.issuer,
    } as oauth.AuthorizationServer)

    const res = await app.request('/logout', { method: 'POST' })
    expect(res.status).toBe(302)
    expectAuthHeaders(res)
  })

  it('does not set these headers on a route mounted alongside the auth router', async () => {
    const outerApp = new Hono()
    outerApp.route('/auth', app)
    outerApp.get('/other', (c) => c.text('ok'))

    const res = await outerApp.request('/other')
    expect(res.status).toBe(200)
    expect(res.headers.get('Cache-Control')).not.toBe('no-store')
    expect(res.headers.get('X-Frame-Options')).toBeNull()
    expect(res.headers.get('Content-Security-Policy')).toBeNull()
  })

  it('merges into an app-wide CSP set before the auth router, rather than replacing it', async () => {
    const outerApp = new Hono()
    outerApp.use('*', async (c, next) => {
      c.header('Content-Security-Policy', "default-src 'self'; script-src 'self'")
      await next()
    })
    outerApp.route('/auth', app)

    const res = await outerApp.request('/auth/callback?error=access_denied')
    const csp = res.headers.get('Content-Security-Policy')
    expect(csp).toContain("default-src 'self'")
    expect(csp).toContain("script-src 'self'")
    expect(csp).toContain("frame-ancestors 'none'")
  })

  it('forces frame-ancestors to none even if the app set a weaker one', async () => {
    const outerApp = new Hono()
    outerApp.use('*', async (c, next) => {
      c.header('Content-Security-Policy', "default-src 'self'; frame-ancestors 'self'")
      await next()
    })
    outerApp.route('/auth', app)

    const res = await outerApp.request('/auth/callback?error=access_denied')
    const csp = res.headers.get('Content-Security-Policy')
    expect(csp).toContain("default-src 'self'")
    expect(csp).toContain("frame-ancestors 'none'")
    expect(csp).not.toContain("frame-ancestors 'self'")
  })

  // Several CSP headers read back as one value joined by ", ". Each is its
  // own policy, so splitting only on ";" used to swallow the second policy
  // into the first one's frame-ancestors directive and drop it.
  it('keeps every policy when the app set more than one CSP header', async () => {
    const outerApp = new Hono()
    outerApp.use('*', async (c, next) => {
      c.header('Content-Security-Policy', "default-src 'self'; frame-ancestors https://partner.example")
      c.header('Content-Security-Policy', "script-src 'nonce-abc'; object-src 'none'", { append: true })
      await next()
    })
    outerApp.route('/auth', app)

    const res = await outerApp.request('/auth/callback?error=access_denied')
    expect(res.headers.get('Content-Security-Policy')).toBe(
      "default-src 'self'; frame-ancestors 'none', script-src 'nonce-abc'; object-src 'none'; frame-ancestors 'none'"
    )
  })

  it('replaces frame-ancestors in every policy, whatever its case', async () => {
    const outerApp = new Hono()
    outerApp.use('*', async (c, next) => {
      c.header('Content-Security-Policy', "default-src 'self'")
      c.header('Content-Security-Policy', 'Frame-Ancestors https://evil.example', { append: true })
      await next()
    })
    outerApp.route('/auth', app)

    const res = await outerApp.request('/auth/callback?error=access_denied')
    const csp = res.headers.get('Content-Security-Policy')!
    expect(csp).not.toMatch(/evil/)
    expect(csp).toBe("default-src 'self'; frame-ancestors 'none'")
  })
})

// #252: an unmatched /auth/* path falls through to the app's own handler. On
// Workers that is often ASSETS.fetch(), whose Response has immutable headers,
// so setting the security headers in place threw and turned it into a 500.
describe('Security headers on fall-through responses with immutable headers', () => {
  const auth = createBezzie({
    issuer: 'https://test.auth0.com',
    clientId: 'test-client-id',
    clientSecret: 'test-client-secret',
    adapter: adapterFactory(new MemoryAdapter()),
    baseUrl: 'https://app.test.com',
    rateLimit: { enabled: false },
  })
  const app = new Hono()
  app.route('/auth', auth.routes())
  app.all('*', () => Response.redirect('https://app.test.com/spa', 302))

  it.each(['/auth', '/auth/logout', '/auth/does-not-exist'])('GET %s passes through with headers set', async (path) => {
    const res = await app.request(path)
    expect(res.status).toBe(302)
    expect(res.headers.get('Location')).toBe('https://app.test.com/spa')
    expectAuthHeaders(res)
  })
})
