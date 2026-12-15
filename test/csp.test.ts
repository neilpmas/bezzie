import { describe, it, expect, vi, beforeEach } from 'vitest'
import { buildCsp, createBezzie, MemoryAdapter, type CspPolicy } from '../src'
import type { DiscoveryCache } from '../src/discovery'
import * as oauth from 'oauth4webapi'

vi.mock('oauth4webapi', async () => {
  const actual = await vi.importActual('oauth4webapi')
  return {
    ...actual,
    discoveryRequest: vi.fn(),
    processDiscoveryResponse: vi.fn(),
  }
})

describe('cspContributions', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  function resetCache(auth: unknown) {
    ;(auth as unknown as { cache: DiscoveryCache }).cache.cachedAS = null
    ;(auth as unknown as { cache: DiscoveryCache }).cache.cacheExpiresAt = 0
  }

  it('returns the authorization and end_session origins under form-action, deduped', async () => {
    const auth = createBezzie({
      issuer: 'https://tenant.eu.auth0.com',
      clientId: 'id',
      clientSecret: 'secret',
      adapter: () => new MemoryAdapter(),
      baseUrl: 'https://app.test.com',
    })
    resetCache(auth)

    vi.mocked(oauth.discoveryRequest).mockResolvedValue({} as unknown as Response)
    vi.mocked(oauth.processDiscoveryResponse).mockResolvedValue({
      issuer: 'https://tenant.eu.auth0.com',
      authorization_endpoint: 'https://tenant.eu.auth0.com/authorize',
      end_session_endpoint: 'https://tenant.eu.auth0.com/v2/logout',
    } as oauth.AuthorizationServer)

    const contributions = await auth.cspContributions()

    // Same-origin Auth0 case — one entry, not two.
    expect(contributions['form-action']).toEqual(['https://tenant.eu.auth0.com'])
    expect(contributions['connect-src']).toEqual([])
    expect(contributions['frame-src']).toEqual([])
  })

  it('prefers providerOverrides.logoutUrl over end_session_endpoint', async () => {
    const auth = createBezzie({
      issuer: 'https://tenant.okta.com',
      clientId: 'id',
      clientSecret: 'secret',
      adapter: () => new MemoryAdapter(),
      baseUrl: 'https://app.test.com',
      providerOverrides: { logoutUrl: 'https://logout.example.com/end' },
    })
    resetCache(auth)

    vi.mocked(oauth.discoveryRequest).mockResolvedValue({} as unknown as Response)
    vi.mocked(oauth.processDiscoveryResponse).mockResolvedValue({
      issuer: 'https://tenant.okta.com',
      authorization_endpoint: 'https://tenant.okta.com/authorize',
      end_session_endpoint: 'https://tenant.okta.com/logout',
    } as oauth.AuthorizationServer)

    const contributions = await auth.cspContributions()

    expect(contributions['form-action']).toContain('https://tenant.okta.com')
    expect(contributions['form-action']).toContain('https://logout.example.com')
    expect(contributions['form-action']).not.toContain('https://tenant.okta.com/logout')
    expect(contributions['form-action']).toHaveLength(2)
  })

  it('reuses the discovery cache — no extra discovery request on a second call', async () => {
    const auth = createBezzie({
      issuer: 'https://tenant.auth0.com',
      clientId: 'id',
      clientSecret: 'secret',
      adapter: () => new MemoryAdapter(),
      baseUrl: 'https://app.test.com',
    })
    resetCache(auth)

    vi.mocked(oauth.discoveryRequest).mockResolvedValue({} as unknown as Response)
    vi.mocked(oauth.processDiscoveryResponse).mockResolvedValue({
      issuer: 'https://tenant.auth0.com',
      authorization_endpoint: 'https://tenant.auth0.com/authorize',
    } as oauth.AuthorizationServer)

    await auth.cspContributions()
    await auth.cspContributions()

    expect(oauth.discoveryRequest).toHaveBeenCalledTimes(1)
  })
})

describe('buildCsp', () => {
  const contributions = {
    'form-action': ['https://tenant.auth0.com'],
    'connect-src': [],
    'frame-src': [],
  }

  it('unions sources per directive', () => {
    expect(buildCsp({ 'form-action': ["'self'"] }, contributions)).toBe("form-action 'self' https://tenant.auth0.com")
  })

  it('removes duplicate sources', () => {
    expect(buildCsp({ 'form-action': ["'self'", 'https://tenant.auth0.com', "'self'"] }, contributions)).toBe(
      "form-action 'self' https://tenant.auth0.com"
    )
  })

  it('never lets an empty contribution replace or add a directive', () => {
    // Spreading would turn connect-src into [] here.
    expect(buildCsp({ 'default-src': ["'self'"], 'connect-src': ["'self'", 'https://api.example.com'] }, contributions)).toBe(
      "default-src 'self'; connect-src 'self' https://api.example.com; form-action https://tenant.auth0.com"
    )
  })

  it('adds a directive only bezzie contributes, after the app\'s directives in their order', () => {
    expect(buildCsp({ 'script-src': ["'self'"], 'default-src': ["'none'"] }, contributions)).toBe(
      "script-src 'self'; default-src 'none'; form-action https://tenant.auth0.com"
    )
  })

  it('matches directive names case-insensitively and keeps the app\'s spelling', () => {
    expect(buildCsp({ 'Form-Action': ["'self'"] }, contributions)).toBe("Form-Action 'self' https://tenant.auth0.com")
  })

  it('keeps an app directive with no sources', () => {
    expect(buildCsp({ 'upgrade-insecure-requests': [], 'default-src': ["'self'"] }, contributions)).toBe(
      "upgrade-insecure-requests; default-src 'self'; form-action https://tenant.auth0.com"
    )
  })

  it('drops \'none\' once a directive has other sources', () => {
    expect(buildCsp({ 'form-action': ["'none'"] }, contributions)).toBe('form-action https://tenant.auth0.com')
    expect(buildCsp({ 'object-src': ["'none'"] }, contributions)).toBe("object-src 'none'; form-action https://tenant.auth0.com")
    expect(buildCsp({ 'script-src': ["'none'", "'self'"] })).toBe("script-src 'self'")
    expect(buildCsp({ 'form-action': ["'self'"] }, { 'form-action': ["'none'"] })).toBe("form-action 'self'")
  })

  it('treats \'none\' case-insensitively and never leaves a directive empty', () => {
    expect(buildCsp({ 'object-src': ["'none'", "'NONE'"] })).toBe("object-src 'none'")
    expect(buildCsp({ 'form-action': ["'none'"] }, { 'form-action': ["'NONE'"] })).toBe("form-action 'none'")
    expect(buildCsp({ 'form-action': ["'NONE'"] }, contributions)).toBe('form-action https://tenant.auth0.com')
  })

  it('works without contributions and changes neither argument', () => {
    const policy = { 'default-src': ["'self'"], 'form-action': ["'self'"] }
    const before = JSON.stringify([policy, contributions])
    expect(buildCsp(policy)).toBe("default-src 'self'; form-action 'self'")
    buildCsp(policy, contributions)
    expect(JSON.stringify([policy, contributions])).toBe(before)
  })

  it('returns an empty string for an empty policy and no contributions', () => {
    expect(buildCsp({}, { 'connect-src': [] })).toBe('')
  })

  it('skips empty-string sources', () => {
    const devOrigin = ''
    expect(buildCsp({ 'connect-src': ["'self'", devOrigin] })).toBe("connect-src 'self'")
    expect(buildCsp({ 'default-src': ["'self'"] }, { 'frame-src': [''] })).toBe("default-src 'self'")
  })

  it('accepts readonly arrays for both arguments', () => {
    const policy = { 'default-src': ["'self'"] } as const
    const extra = { 'form-action': ['https://tenant.auth0.com'] } as const
    expect(buildCsp(policy, extra)).toBe("default-src 'self'; form-action https://tenant.auth0.com")
  })

  it('keeps directives whose values are not sources', () => {
    expect(buildCsp({ sandbox: ['allow-scripts', 'allow-forms'], 'report-to': ['csp-endpoint'], 'require-trusted-types-for': ["'script'"] })).toBe(
      "sandbox allow-scripts allow-forms; report-to csp-endpoint; require-trusted-types-for 'script'"
    )
  })

  it('rejects two directives whose names differ only in case', () => {
    expect(() => buildCsp({ 'script-src': ["'self'"], 'Script-Src': ['*'] })).toThrow(/duplicate CSP directive/)
    expect(() => buildCsp({}, { 'form-action': ['https://a.example'], 'FORM-ACTION': ['https://b.example'] })).toThrow(/duplicate CSP directive/)
  })

  const invalidSources: Array<[string, string]> = [
    ['a ;', "'self'; script-src *"],
    ['a space', "'self' *"],
    ['a ,', "'self',https://evil.example"],
    ['a tab', "'self'\t*"],
    ['a newline', "'self'\nX-Injected: 1"],
    ['a carriage return', "'self'\r"],
    ['a NUL', "'self'\u0000"],
    ['a DEL', "'self'\u007f"],
    ['a non-ASCII character', 'https://bücher.example'],
  ]

  it.each(invalidSources)('throws on a policy source with %s', (_label, source) => {
    expect(() => buildCsp({ 'script-src': [source] }, contributions)).toThrow(TypeError)
  })

  it.each(invalidSources)('throws on a contributed source with %s', (_label, source) => {
    expect(() => buildCsp({}, { 'form-action': [source] })).toThrow(TypeError)
  })

  it.each([
    ['with ;', 'script-src; img-src'],
    ['with a space', 'script src'],
    ['with ,', 'script-src,img-src'],
    ['with :', 'default:src'],
    ['with _', '__proto__'],
    ['that is empty', ''],
  ])('throws on a directive name %s, in either argument', (_label, name) => {
    expect(() => buildCsp({ [name]: ["'self'"] })).toThrow(/invalid CSP directive name/)
    expect(() => buildCsp({}, { [name]: ['https://a.example'] })).toThrow(/invalid CSP directive name/)
  })

  it.each([
    ['a string', "'self'"],
    ['null', null],
    ['undefined', undefined],
    ['a Set', new Set(["'self'"])],
    ['an array with a number', [123]],
    ['an array with a number after a string', ["'self'", 123]],
    ['a sparse array', new Array(1)],
  ])('throws when a directive\'s value is %s, in either argument', (_label, value) => {
    expect(() => buildCsp({ 'default-src': value } as unknown as CspPolicy)).toThrow(/must be an array of strings/)
    expect(() => buildCsp({}, { 'frame-src': value } as unknown as CspPolicy)).toThrow(/must be an array of strings/)
  })

  it.each([
    ['null', null],
    ['an array', [["default-src", "'self'"]]],
    ['a string', "default-src 'self'"],
  ])('throws when an argument is %s', (_label, value) => {
    expect(() => buildCsp(value as unknown as CspPolicy)).toThrow(/must be an object/)
    expect(() => buildCsp({}, value as unknown as CspPolicy)).toThrow(/must be an object/)
  })

  it('merges the real cspContributions() output', async () => {
    const auth = createBezzie({
      issuer: 'https://tenant.auth0.com',
      clientId: 'id',
      clientSecret: 'secret',
      adapter: () => new MemoryAdapter(),
      baseUrl: 'https://app.test.com',
    })
    ;(auth as unknown as { cache: DiscoveryCache }).cache.cachedAS = null
    ;(auth as unknown as { cache: DiscoveryCache }).cache.cacheExpiresAt = 0
    vi.mocked(oauth.discoveryRequest).mockResolvedValue({} as unknown as Response)
    vi.mocked(oauth.processDiscoveryResponse).mockResolvedValue({
      issuer: 'https://tenant.auth0.com',
      authorization_endpoint: 'https://tenant.auth0.com/authorize',
      end_session_endpoint: 'https://tenant.auth0.com/v2/logout',
    } as oauth.AuthorizationServer)

    const header = buildCsp(
      { 'default-src': ["'none'"], 'connect-src': ["'self'"], 'form-action': ["'self'"], 'frame-ancestors': ["'none'"] },
      await auth.cspContributions()
    )
    expect(header).toBe("default-src 'none'; connect-src 'self'; form-action 'self' https://tenant.auth0.com; frame-ancestors 'none'")
  })
})
