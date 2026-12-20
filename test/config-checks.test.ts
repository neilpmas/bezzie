import { describe, it, expect } from 'vitest'
import { env } from 'cloudflare:test'
import {
  createBezzie, memoryAdapter, cloudflareKVAdapter, providers, ConfigError, SessionStoreError, CloudflareKVAdapter,
  type BezzieConfig, type Session,
} from '../src'
import { trimTrailingSlashes } from '../src/config-checks'

const base: BezzieConfig = {
  issuer: 'https://test.auth0.com',
  clientId: 'cid',
  clientSecret: 'secret',
  adapter: memoryAdapter(),
  baseUrl: 'https://app.test.com',
}

function create(overrides: Record<string, unknown>) {
  return () => createBezzie({ ...base, ...overrides } as BezzieConfig)
}

function expectConfigError(overrides: Record<string, unknown>, message: string | RegExp) {
  const run = create(overrides)
  expect(run).toThrow(ConfigError)
  expect(run).toThrow(message)
}

describe('createBezzie config checks', () => {
  it('accepts a typical config', () => {
    expect(create({
      baseUrl: 'http://localhost:8787',
      cookieName: 'my-session',
      secureCookies: false,
      routes: { login: '/auth/signin', callback: '/auth/cb', logout: '/auth/signout' },
      loginPath: '/auth/signin',
      providerOverrides: { logoutUrl: 'https://test.auth0.com/v2/logout', tokenEndpoint: 'https://test.auth0.com/oauth/token' },
      sessionTtlSeconds: 3600,
      pkceStateTtlSeconds: 600,
      refreshBufferSeconds: 0,
      rateLimit: { limit: 5, windowSeconds: 60 },
      scopes: ['openid', 'email'],
    })).not.toThrow()
    expect(create({ baseUrl: 'https://example.com/app' })).not.toThrow()
  })

  describe('adapter', () => {
    it('rejects an adapter instance instead of a factory', () => {
      expectConfigError({ adapter: memoryAdapter()() }, 'adapter must be an adapter factory')
    })
  })

  describe('baseUrl', () => {
    it.each([
      ['app.test.com', 'baseUrl must be an absolute URL'],
      ['ftp://app.test.com', 'baseUrl must be an http:// or https:// URL'],
      ['https://app.test.com?x=1', 'baseUrl must not have a query'],
      ['https://app.test.com#top', 'baseUrl must not have a query'],
      ['https://user:pw@app.test.com', 'baseUrl must not have a query'],
      ['https://app.test.com/', 'baseUrl must not end with a slash: use "https://app.test.com"'],
      ['https://example.com/app//', 'use "https://example.com/app"'],
      ['https://app.test.com?', 'baseUrl must not have a query'],
      ['https://app.test.com#', 'baseUrl must not have a query'],
      ['https://:@app.test.com', 'baseUrl must not have a query'],
      ['https://app.test.com/ ', 'baseUrl must not have a query'],
      [' https://app.test.com', 'baseUrl must not have a query'],
      ['https://app\t.test.com', 'baseUrl must not have a query'],
      ['https://app.test.com\\', 'baseUrl must not have a query'],
    ])('rejects %s', (baseUrl, message) => {
      expectConfigError({ baseUrl }, message)
    })

    it('rejects a URL object', () => {
      expectConfigError({ baseUrl: new URL('https://app.test.com') }, 'baseUrl must be a string')
    })

    it("doesn't echo credentials in the error", () => {
      const run = create({ baseUrl: 'https://alice:supersecret@app.test.com/' })
      expect(run).toThrow('baseUrl must not have a query')
      expect(run).not.toThrow(/supersecret/)
    })

    it.each(['https://example.com/app', 'http://[::1]:8787', 'HTTPS://app.test.com', 'http://localhost:8787'])('accepts %s', (baseUrl) => {
      expect(create({ baseUrl })).not.toThrow()
    })
  })

  describe('cookieName', () => {
    it.each(['', 'my session', 'a;b', 'a=b', 'sessé', 'a,b'])('rejects %j', (cookieName) => {
      expectConfigError({ cookieName }, 'is not a valid cookie name')
    })

    it.each(['__Host-session', '__Secure-session', '__host-x'])('rejects %s with secureCookies: false', (cookieName) => {
      expectConfigError({ cookieName, secureCookies: false }, 'needs the Secure flag')
    })

    it('allows the prefixes with secure cookies', () => {
      expect(create({ cookieName: '__Host-app' })).not.toThrow()
      expect(create({ cookieName: '__Secure-app', secureCookies: true })).not.toThrow()
    })
  })

  describe('route paths', () => {
    it.each([
      [{ loginPath: 'https://evil.example/login' }, 'loginPath must be a path'],
      [{ loginPath: '//evil.example' }, 'loginPath must be a path'],
      [{ routes: { login: 'login' } }, 'routes.login must be a path'],
      [{ routes: { login: '/\\evil.example' } }, 'routes.login must be a path'],
      [{ routes: { callback: 'https://evil.example/cb' } }, 'routes.callback must be a path'],
      [{ routes: { logout: '' } }, 'routes.logout must be a path'],
      // Never match a request, and a fragment isn't allowed in a redirect URI.
      [{ routes: { callback: '/auth/cb?x=1' } }, 'routes.callback must be a path'],
      [{ routes: { callback: '/auth/cb#frag' } }, 'routes.callback must be a path'],
      [{ routes: { login: '/auth/login?' } }, 'routes.login must be a path'],
      [{ routes: '/login' }, 'routes must be an object'],
      [{ rateLimit: false }, 'rateLimit must be an object'],
    ])('rejects %j', (overrides, message) => {
      expectConfigError(overrides, message)
    })
  })

  describe('providerOverrides', () => {
    it.each([
      ['logoutUrl', 'not a url', 'providerOverrides.logoutUrl must be an absolute https:// URL'],
      ['logoutUrl', 'javascript:alert(1)', 'providerOverrides.logoutUrl must be an https:// URL'],
      ['logoutUrl', 'http://idp.example/logout', 'providerOverrides.logoutUrl must be an https:// URL'],
      ['tokenEndpoint', '/oauth/token', 'providerOverrides.tokenEndpoint must be an absolute https:// URL'],
      ['tokenEndpoint', 'http://idp.example/token', 'providerOverrides.tokenEndpoint must be an https:// URL'],
      // oauth4webapi needs a string; a URL object would only fail at request time.
      ['tokenEndpoint', new URL('https://idp.example/token'), 'providerOverrides.tokenEndpoint must be a string'],
    ])('rejects %s %j', (key, value, message) => {
      expectConfigError({ providerOverrides: { [key]: value } }, message)
    })
  })

  describe('numbers', () => {
    it.each([
      ['sessionTtlSeconds', NaN, 34560000],
      ['sessionTtlSeconds', 0, 34560000],
      ['sessionTtlSeconds', -1, 34560000],
      ['sessionTtlSeconds', Infinity, 34560000],
      ['sessionTtlSeconds', 0.5, 34560000],
      // Over the browsers' (and Hono's) 400-day cookie limit: every /callback would 500.
      ['sessionTtlSeconds', 34560001, 34560000],
      ['pkceStateTtlSeconds', NaN, 34560000],
      ['pkceStateTtlSeconds', '600', 34560000],
      // Also the CSRF cookie's Max-Age: over 400 days every /login would 500.
      ['pkceStateTtlSeconds', 34560001, 34560000],
    ])('rejects %s = %o', (key, value, max) => {
      expectConfigError({ [key]: value }, `${key} must be a whole number of seconds from 1 to ${max}`)
    })

    it('accepts the largest values', () => {
      expect(create({ sessionTtlSeconds: 34560000, pkceStateTtlSeconds: 34560000 })).not.toThrow()
    })

    it.each([NaN, -1, Infinity])('rejects refreshBufferSeconds = %o', (value) => {
      expectConfigError({ refreshBufferSeconds: value }, 'refreshBufferSeconds must be a finite number of seconds, 0 or more')
    })

    it.each([NaN, 0, 0.5, 1.5, Infinity])('rejects rateLimit.limit = %o', (value) => {
      expectConfigError({ rateLimit: { limit: value } }, 'rateLimit.limit must be a whole number, 1 or more')
    })

    // 1.5 would be sent as Retry-After: 1.5; 1e308 overflowed the window
    // arithmetic and turned rate limiting off.
    it.each([NaN, -60, 1.5, 1e308, 2147483648])('rejects rateLimit.windowSeconds = %o', (value) => {
      expectConfigError({ rateLimit: { windowSeconds: value } }, 'rateLimit.windowSeconds must be a whole number of seconds from 1 to 2147483647')
    })

    it('ignores rateLimit numbers when rate limiting is off', () => {
      expect(create({ rateLimit: { enabled: false, limit: 0, windowSeconds: NaN } })).not.toThrow()
    })
  })

  describe('scopes', () => {
    it('rejects scopes without openid', () => {
      expectConfigError({ scopes: ['profile', 'email'] }, "scopes must include 'openid'")
    })

    it('rejects scopes that are not an array of strings', () => {
      expectConfigError({ scopes: 'openid profile' }, 'scopes must be an array of strings')
      expectConfigError({ scopes: ['openid', 42] }, 'scopes must be an array of strings')
    })

    it('rejects a hole in a sparse array', () => {
      const scopes = ['openid']
      scopes[2] = 'email' // index 1 is a hole
      expectConfigError({ scopes }, 'scopes must be an array of strings')
    })

    it('accepts space-separated scopes in one entry, as 1.8.0 did', () => {
      expect(create({ scopes: ['openid profile email'] })).not.toThrow()
    })
  })
})

describe('issuer', () => {
  it('rejects a non-string issuer with a ConfigError', () => {
    expectConfigError({ issuer: new URL('https://test.auth0.com') }, 'issuer must be a string')
  })

  it('accepts an uppercase scheme', () => {
    expect(create({ issuer: 'HTTPS://test.auth0.com' })).not.toThrow()
  })
})

describe('Cloudflare KV TTL minimum at startup', () => {
  const kv = (env as { SESSION_KV: KVNamespace }).SESSION_KV

  it.each(['sessionTtlSeconds', 'pkceStateTtlSeconds'])('rejects %s below 60 with the KV adapter', (key) => {
    expectConfigError({ adapter: cloudflareKVAdapter(kv), [key]: 30 }, `${key} must be at least 60 with the Cloudflare KV adapter`)
  })

  it('allows short TTLs with other adapters', () => {
    expect(create({ sessionTtlSeconds: 30, pkceStateTtlSeconds: 30 })).not.toThrow()
  })
})

describe('auth.rateLimiter() options', () => {
  const auth = createBezzie(base)

  it.each([
    [{ limit: NaN, windowSeconds: 60 }, 'rateLimiter: limit must be a whole number'],
    [{ limit: 0, windowSeconds: 60 }, 'rateLimiter: limit must be a whole number'],
    [{ limit: 5, windowSeconds: 0 }, 'rateLimiter: windowSeconds must be a whole number of seconds'],
    [{ limit: 5, windowSeconds: 1.5 }, 'rateLimiter: windowSeconds must be a whole number of seconds'],
  ])('rejects %o', (options, message) => {
    expect(() => auth.rateLimiter(options)).toThrow(ConfigError)
    expect(() => auth.rateLimiter(options)).toThrow(message)
  })

  it('accepts whole numbers', () => {
    expect(() => auth.rateLimiter({ limit: 5, windowSeconds: 60 })).not.toThrow()
  })
})

describe('providers helpers', () => {
  it('strip trailing slashes', () => {
    expect(providers.auth0('tenant.auth0.com/')).toEqual({
      issuer: 'https://tenant.auth0.com',
      providerOverrides: { logoutUrl: 'https://tenant.auth0.com/v2/logout' },
    })
    expect(providers.okta('tenant.okta.com//').issuer).toBe('https://tenant.okta.com/oauth2/default')
    expect(providers.keycloak('https://kc.example/', 'main').issuer).toBe('https://kc.example/realms/main')
  })

  it('handle a long run of slashes (no regex backtracking)', () => {
    const slashes = '/'.repeat(100_000)
    expect(providers.auth0(`tenant.auth0.com${slashes}`).issuer).toBe('https://tenant.auth0.com')
    expect(trimTrailingSlashes(`${slashes}x`)).toBe(`${slashes}x`)
    expectConfigError({ baseUrl: `https://app.test.com${slashes}` }, 'use "https://app.test.com"')
  })

  it('keycloak encodes the realm', () => {
    expect(providers.keycloak('https://kc.example', 'my realm/x').issuer).toBe('https://kc.example/realms/my%20realm%2Fx')
  })
})

describe('CloudflareKVAdapter TTL', () => {
  const adapter = new CloudflareKVAdapter((env as { SESSION_KV: KVNamespace }).SESSION_KV)
  const session = { _type: 'session', accessToken: 'a', expiresAt: 1, createdAt: 1, user: {} } as Session

  it.each([NaN, Infinity, 59])('rejects a TTL of %o', async (ttl) => {
    await expect(adapter.set('ttl-check', session, ttl)).rejects.toThrow(SessionStoreError)
    await expect(adapter.set('ttl-check', session, ttl)).rejects.toThrow('KV TTL must be at least 60 seconds')
  })
})

describe('trimTrailingSlashes', () => {
  it.each([
    ['', ''],
    ['/', ''],
    ['///', ''],
    ['a', 'a'],
    ['a/', 'a'],
    ['a//', 'a'],
    ['/a/b/', '/a/b'],
    ['a/b', 'a/b'],
    ['a\\', 'a\\'],
  ])('%j -> %j', (input, expected) => {
    expect(trimTrailingSlashes(input)).toBe(expected)
  })
})
