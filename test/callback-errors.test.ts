import { describe, it, expect, vi, beforeEach } from 'vitest'
import { createBezzie, MemoryAdapter, type PKCEState } from '../src'
import { adapterFactory } from './helpers'

// The `?error=` branch of /callback: what it answers, and what it cleans up.
// It never talks to the IdP, so nothing here needs discovery mocked.
describe('/callback with an error from the provider', () => {
  let adapter: MemoryAdapter
  let app: ReturnType<ReturnType<typeof createBezzie>['routes']>

  const pkce = (over: Partial<PKCEState> = {}): PKCEState => ({
    _type: 'pkce',
    codeVerifier: 'v'.repeat(43),
    returnTo: '/settings?tab=1#profile',
    csrfToken: 'csrf-1',
    nonce: 'nonce-1',
    ...over,
  })

  const callback = (query: string, cookie?: string) =>
    app.request(`/callback?${query}`, cookie ? { headers: { Cookie: `__Host-pkce-csrf=${cookie}` } } : undefined)

  const clearsCsrfCookie = (res: Response) =>
    res.headers.getSetCookie().some((c) => c.startsWith('__Host-pkce-csrf=;') && /Max-Age=0/i.test(c))

  beforeEach(() => {
    vi.restoreAllMocks()
    adapter = new MemoryAdapter()
    app = createBezzie({
      issuer: 'https://test.auth0.com',
      clientId: 'client',
      clientSecret: 'secret',
      adapter: adapterFactory(adapter),
      baseUrl: 'https://app.test.com',
      defaultReturnTo: '/home',
      rateLimit: { enabled: false },
    }).routes()
  })

  describe('error messages', () => {
    it.each(['toString', 'constructor', 'hasOwnProperty', '__proto__', 'valueOf'])(
      'answers ?error=%s with the generic message, not an Object.prototype member',
      async (error) => {
        const res = await callback(`error=${error}`)
        expect(res.status).toBe(400)
        expect(await res.text()).toBe('Authentication failed.')
      }
    )

    it('keeps the specific messages', async () => {
      expect(await (await callback('error=access_denied')).text()).toBe('Access was denied.')
    })
  })

  describe('cleanup', () => {
    it("spends the PKCE state and clears the CSRF cookie when the error answers this browser's login", async () => {
      await adapter.set('pkce:s1', pkce(), 600)
      const res = await callback('error=access_denied&state=s1', 'csrf-1')

      expect(res.status).toBe(400)
      expect(await adapter.get('pkce:s1')).toBeNull()
      expect(clearsCsrfCookie(res)).toBe(true)
    })

    it('leaves another browser\'s login alone when the CSRF cookie does not match', async () => {
      await adapter.set('pkce:s1', pkce(), 600)
      const res = await callback('error=access_denied&state=s1', 'someone-else')

      expect(res.status).toBe(400)
      expect(await adapter.get('pkce:s1')).not.toBeNull()
      expect(clearsCsrfCookie(res)).toBe(false)
    })

    it('leaves the PKCE state alone with no CSRF cookie', async () => {
      await adapter.set('pkce:s1', pkce(), 600)
      const res = await callback('error=access_denied&state=s1')

      expect(res.status).toBe(400)
      expect(await adapter.get('pkce:s1')).not.toBeNull()
    })

    it('ignores an entry under pkce: that is not PKCE state', async () => {
      await adapter.set('pkce:s1', { ...pkce(), _type: 'ratelimit' } as unknown as PKCEState, 600)
      const res = await callback('error=login_required&state=s1', 'csrf-1')

      expect(res.status).toBe(400)
      expect(await adapter.get('pkce:s1')).not.toBeNull()
    })

    it('still answers 400 when the store fails, and logs it', async () => {
      const error = vi.spyOn(console, 'error').mockImplementation(() => {})
      vi.spyOn(adapter, 'get').mockRejectedValue(new Error('KV down'))
      const res = await callback('error=access_denied&state=s1', 'csrf-1')

      expect(res.status).toBe(400)
      expect(await res.text()).toBe('Access was denied.')
      expect(String(error.mock.calls[0]?.[0])).toContain('could not clean up PKCE state')
    })
  })

  describe('errors that need the user to interact (prompt=none)', () => {
    it.each(['login_required', 'interaction_required', 'consent_required', 'account_selection_required'])(
      'redirects %s back to returnTo with auth_error, keeping its query and fragment',
      async (error) => {
        await adapter.set('pkce:s1', pkce(), 600)
        const res = await callback(`error=${error}&state=s1`, 'csrf-1')

        expect(res.status).toBe(302)
        expect(res.headers.get('Location')).toBe(`/settings?tab=1&auth_error=${error}#profile`)
        expect(await adapter.get('pkce:s1')).toBeNull()
        expect(clearsCsrfCookie(res)).toBe(true)
      }
    )

    it('uses defaultReturnTo when the login had no returnTo', async () => {
      await adapter.set('pkce:s1', pkce({ returnTo: undefined }), 600)
      const res = await callback('error=login_required&state=s1', 'csrf-1')

      expect(res.status).toBe(302)
      expect(res.headers.get('Location')).toBe('/home?auth_error=login_required')
    })

    it('does not redirect to a stored returnTo that is not a safe relative path', async () => {
      await adapter.set('pkce:s1', pkce({ returnTo: '//evil.example/x' }), 600)
      const res = await callback('error=login_required&state=s1', 'csrf-1')

      expect(res.headers.get('Location')).toBe('/home?auth_error=login_required')
    })

    it.each(['/.//evil.example/x', '/..//evil.example/x', '/a/..//evil.example/x', '/%2e//evil.example/x', '/.///evil.example'])(
      'keeps %s as given rather than normalizing it into an off-site //host redirect',
      async (returnTo) => {
        await adapter.set('pkce:s1', pkce({ returnTo }), 600)
        const res = await callback('error=login_required&state=s1', 'csrf-1')
        const location = res.headers.get('Location')!

        expect(location).toBe(`${returnTo}?auth_error=login_required`)
        expect(location.startsWith('//')).toBe(false)
        expect(new URL(location, 'https://app.test.com').origin).toBe('https://app.test.com')
      }
    )

    it('still redirects and clears the CSRF cookie when deleting the PKCE state fails', async () => {
      vi.spyOn(console, 'error').mockImplementation(() => {})
      await adapter.set('pkce:s1', pkce(), 600)
      vi.spyOn(adapter, 'delete').mockRejectedValue(new Error('KV down'))
      const res = await callback('error=login_required&state=s1', 'csrf-1')

      expect(res.status).toBe(302)
      expect(clearsCsrfCookie(res)).toBe(true)
    })

    it.each([
      ['/app?auth_error=login_required', '/app?auth_error=consent_required'],
      ['/app?auth_error=', '/app?auth_error=consent_required'],
      ['/app?auth_error', '/app?auth_error=consent_required'],
      ['/app?a=1&auth_error=x&b=2#f', '/app?a=1&b=2&auth_error=consent_required#f'],
      ['/app?auth_errors=keep', '/app?auth_errors=keep&auth_error=consent_required'],
      ['/app#?x', '/app?auth_error=consent_required#?x'],
      ['/app?', '/app?auth_error=consent_required'],
    ])('replaces an earlier auth_error: %s -> %s', async (returnTo, expected) => {
      await adapter.set('pkce:s1', pkce({ returnTo }), 600)
      const res = await callback('error=consent_required&state=s1', 'csrf-1')
      expect(res.headers.get('Location')).toBe(expected)
    })

    it('keeps auth_error when returnTo is near the length limit, falling back to defaultReturnTo', async () => {
      const returnTo = '/' + 'a'.repeat(2030)
      await adapter.set('pkce:s1', pkce({ returnTo }), 600)
      const res = await callback('error=account_selection_required&state=s1', 'csrf-1')

      expect(res.status).toBe(302)
      expect(res.headers.get('Location')).toBe('/home?auth_error=account_selection_required')
    })

    it("is a plain 400 when the error doesn't answer this browser's login", async () => {
      await adapter.set('pkce:s1', pkce(), 600)
      for (const res of [
        await callback('error=login_required&state=s1', 'someone-else'),
        await callback('error=login_required&state=unknown', 'csrf-1'),
        await callback('error=login_required'),
      ]) {
        expect(res.status).toBe(400)
        expect(await res.text()).toBe('Authentication failed.')
      }
    })
  })

  describe('other configurations', () => {
    it('falls back to / with no defaultReturnTo', async () => {
      const local = new MemoryAdapter()
      const localApp = createBezzie({
        issuer: 'https://test.auth0.com', clientId: 'client', clientSecret: 'secret',
        adapter: adapterFactory(local), baseUrl: 'https://app.test.com', rateLimit: { enabled: false },
      }).routes()
      await local.set('pkce:s1', pkce({ returnTo: undefined }), 600)
      const res = await localApp.request('/callback?error=login_required&state=s1', { headers: { Cookie: '__Host-pkce-csrf=csrf-1' } })
      expect(res.headers.get('Location')).toBe('/?auth_error=login_required')
    })

    it('uses the pkce-csrf cookie name and no Secure flag with secureCookies: false', async () => {
      const local = new MemoryAdapter()
      const localApp = createBezzie({
        issuer: 'https://test.auth0.com', clientId: 'client', clientSecret: 'secret',
        adapter: adapterFactory(local), baseUrl: 'http://localhost:8787', secureCookies: false, rateLimit: { enabled: false },
      }).routes()
      await local.set('pkce:s1', pkce(), 600)
      const res = await localApp.request('http://localhost:8787/callback?error=access_denied&state=s1', { headers: { Cookie: 'pkce-csrf=csrf-1' } })

      expect(res.status).toBe(400)
      expect(await local.get('pkce:s1')).toBeNull()
      const cleared = res.headers.getSetCookie().find((c) => c.startsWith('pkce-csrf=;'))
      expect(cleared).toBeDefined()
      expect(cleared).not.toMatch(/Secure/i)
    })

    it('clears the CSRF cookie on a plain 400 even when deleting the state fails', async () => {
      vi.spyOn(console, 'error').mockImplementation(() => {})
      await adapter.set('pkce:s1', pkce(), 600)
      vi.spyOn(adapter, 'delete').mockRejectedValue(new Error('KV down'))
      const res = await callback('error=access_denied&state=s1', 'csrf-1')

      expect(res.status).toBe(400)
      expect(clearsCsrfCookie(res)).toBe(true)
    })
  })
})
