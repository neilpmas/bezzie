import { describe, it, expect, vi, beforeEach } from 'vitest'
import { ConfigError, createBezzie, MemoryAdapter, type BezzieConfig, type PKCEState } from '../src'
import { adapterFactory } from './helpers'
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

const issuer = 'https://test.auth0.com'

function setup(overrides: Partial<BezzieConfig> = {}) {
  const adapter = new MemoryAdapter()
  const auth = createBezzie({
    issuer,
    clientId: 'test-client-id',
    clientSecret: 'test-client-secret',
    audience: 'https://api.test.com',
    adapter: adapterFactory(adapter),
    baseUrl: 'https://app.test.com',
    rateLimit: { enabled: false },
    ...overrides,
  })
  ;(auth as unknown as { cache: DiscoveryCache }).cache.cachedAS = null
  ;(auth as unknown as { cache: DiscoveryCache }).cache.cacheExpiresAt = 0
  return { adapter, app: auth.routes() }
}

async function authorizationUrl(app: ReturnType<typeof setup>['app'], query: string): Promise<URL> {
  const res = await app.request(`/login${query}`)
  expect(res.status).toBe(302)
  return new URL(res.headers.get('Location')!)
}

describe('loginParams (#303)', () => {
  beforeEach(() => {
    vi.mocked(oauth.discoveryRequest).mockResolvedValue({} as unknown as Response)
    vi.mocked(oauth.processDiscoveryResponse).mockResolvedValue({
      issuer,
      authorization_endpoint: `${issuer}/authorize`,
    } as oauth.AuthorizationServer)
  })

  it('passes a listed parameter through to the authorization URL', async () => {
    const { app } = setup({ loginParams: ['screen_hint'] })
    const url = await authorizationUrl(app, '?screen_hint=signup')
    expect(url.searchParams.get('screen_hint')).toBe('signup')
  })

  it('passes several listed parameters, URL-encoded', async () => {
    const { app } = setup({ loginParams: ['screen_hint', 'prompt', 'login_hint'] })
    const url = await authorizationUrl(app, `?prompt=select_account&login_hint=${encodeURIComponent('a+b@example.com')}`)
    expect(url.searchParams.get('prompt')).toBe('select_account')
    expect(url.searchParams.get('login_hint')).toBe('a+b@example.com')
    expect(url.searchParams.has('screen_hint')).toBe(false)
    expect(url.search).toContain('login_hint=a%2Bb%40example.com')
  })

  it('ignores parameters that are not listed', async () => {
    const { app } = setup({ loginParams: ['screen_hint'] })
    const url = await authorizationUrl(app, '?screen_hint=signup&prompt=login&ui_locales=fr')
    expect(url.searchParams.has('prompt')).toBe(false)
    expect(url.searchParams.has('ui_locales')).toBe(false)
  })

  it('ignores every query parameter without loginParams, as before', async () => {
    const { app } = setup()
    const url = await authorizationUrl(app, '?screen_hint=signup&prompt=login')
    expect(url.searchParams.has('screen_hint')).toBe(false)
    expect(url.searchParams.has('prompt')).toBe(false)
  })

  it('passes only the first value of a repeated parameter', async () => {
    const { app } = setup({ loginParams: ['prompt'] })
    const url = await authorizationUrl(app, '?prompt=login&prompt=consent')
    expect(url.searchParams.getAll('prompt')).toEqual(['login'])
  })

  it('passes an empty value as given', async () => {
    const { app } = setup({ loginParams: ['login_hint'] })
    const url = await authorizationUrl(app, '?login_hint=')
    expect(url.searchParams.getAll('login_hint')).toEqual([''])
  })

  it('leaves bezzie\'s own parameters and returnTo handling unchanged', async () => {
    const { app, adapter } = setup({ loginParams: ['screen_hint'] })
    const url = await authorizationUrl(app, '?screen_hint=signup&returnTo=/welcome')
    expect(url.searchParams.get('client_id')).toBe('test-client-id')
    expect(url.searchParams.get('response_type')).toBe('code')
    expect(url.searchParams.get('scope')).toBe('openid profile email offline_access')
    expect(url.searchParams.get('code_challenge_method')).toBe('S256')
    expect(url.searchParams.get('audience')).toBe('https://api.test.com')
    expect(url.searchParams.has('returnTo')).toBe(false)

    const stored = (await adapter.get(`pkce:${url.searchParams.get('state')}`)) as PKCEState
    expect(stored.returnTo).toBe('/welcome')
  })

  it.each([
    'client_id',
    'client_secret',
    'redirect_uri',
    'response_type',
    'response_mode',
    'scope',
    'state',
    'nonce',
    'code_challenge',
    'code_challenge_method',
    'audience',
    'resource',
    'request',
    'request_uri',
    'returnTo',
    'dpop_jkt',
    'claims',
    'authorization_details',
    'include_granted_scopes',
    'registration',
    'sessionToken',
    'max_age',
    'id_token_hint',
    'SCOPE',
    'Redirect_URI',
    'CODE_CHALLENGE',
    'RETURNTO',
    'sessiontoken',
  ])('rejects the reserved parameter %s at createBezzie()', (name) => {
    expect(() => setup({ loginParams: ['prompt', name] })).toThrow(ConfigError)
    expect(() => setup({ loginParams: [name] })).toThrow(/loginParams can't include/)
  })

  it.each([
    ['an empty name', ''],
    ['a name with a space', 'screen hint'],
    ['a name with &', 'a&b'],
    ['a name with =', 'a=b'],
    ['a non-string', 42],
    ['a name with :', 'a:b'],
    ['a name with []', 'scope[]'],
    ['a name with a trailing space', 'scope '],
    ['null', null],
  ])('rejects %s at createBezzie()', (_label, name) => {
    expect(() => setup({ loginParams: [name as string] })).toThrow(/invalid parameter name/)
  })

  it('rejects a loginParams that is not an array', () => {
    expect(() => setup({ loginParams: 'prompt' as unknown as string[] })).toThrow(/must be an array/)
  })

  it('rejects a sparse array at createBezzie()', () => {
    expect(() => setup({ loginParams: new Array(1) })).toThrow(/invalid parameter name/)
  })

  it('rejects names that differ only in case', () => {
    expect(() => setup({ loginParams: ['prompt', 'PROMPT'] })).toThrow(/lists PROMPT twice/)
  })

  it('accepts provider-style names and an empty list', async () => {
    const { app } = setup({ loginParams: ['ext-plan', 'a.b', 'kc_idp_hint'] })
    const url = await authorizationUrl(app, '?ext-plan=pro&a.b=1&kc_idp_hint=github')
    expect(url.searchParams.get('ext-plan')).toBe('pro')
    expect(url.searchParams.get('a.b')).toBe('1')
    expect(url.searchParams.get('kc_idp_hint')).toBe('github')
    expect(() => setup({ loginParams: [] })).not.toThrow()
  })

  it('accepts a readonly list', () => {
    const loginParams = ['screen_hint', 'prompt'] as const
    expect(() => setup({ loginParams })).not.toThrow()
  })

  it('ignores changes to the caller\'s array after createBezzie()', async () => {
    const loginParams = ['screen_hint']
    const { app } = setup({ loginParams })
    loginParams.push('scope', 'prompt')
    const url = await authorizationUrl(app, '?scope=admin&prompt=none')
    expect(url.searchParams.get('scope')).toBe('openid profile email offline_access')
    expect(url.searchParams.has('prompt')).toBe(false)
  })

  it('drops a value over 2048 characters', async () => {
    const { app } = setup({ loginParams: ['login_hint'] })
    const atLimit = 'a'.repeat(2048)
    expect((await authorizationUrl(app, `?login_hint=${atLimit}`)).searchParams.get('login_hint')).toBe(atLimit)
    expect((await authorizationUrl(app, `?login_hint=${atLimit}b`)).searchParams.has('login_hint')).toBe(false)
  })

  it('never overrides a parameter the authorization endpoint already has', async () => {
    vi.mocked(oauth.processDiscoveryResponse).mockResolvedValue({
      issuer,
      authorization_endpoint: `${issuer}/authorize?p=b2c_signin`,
    } as oauth.AuthorizationServer)
    const { app } = setup({ loginParams: ['p', 'prompt'] })
    const url = await authorizationUrl(app, '?p=b2c_admin&prompt=login')
    expect(url.searchParams.getAll('p')).toEqual(['b2c_signin'])
    expect(url.searchParams.get('prompt')).toBe('login')
  })

  it('never adds a parameter the authorization endpoint already has in another case', async () => {
    vi.mocked(oauth.processDiscoveryResponse).mockResolvedValue({
      issuer,
      authorization_endpoint: `${issuer}/authorize?p=b2c_signin`,
    } as oauth.AuthorizationServer)
    const { app } = setup({ loginParams: ['P'] })
    const url = await authorizationUrl(app, '?P=b2c_admin')
    expect(url.searchParams.getAll('p')).toEqual(['b2c_signin'])
    expect(url.searchParams.has('P')).toBe(false)
  })

  it('matches the browser query by the exact name listed', async () => {
    const { app } = setup({ loginParams: ['screen_hint'] })
    const url = await authorizationUrl(app, '?SCREEN_HINT=signup')
    expect(url.searchParams.has('screen_hint')).toBe(false)
    expect(url.searchParams.has('SCREEN_HINT')).toBe(false)
  })

  it('works on a custom login path', async () => {
    const { app } = setup({ loginParams: ['screen_hint'], routes: { login: '/signin' } })
    const res = await app.request('/signin?screen_hint=signup')
    expect(res.status).toBe(302)
    expect(new URL(res.headers.get('Location')!).searchParams.get('screen_hint')).toBe('signup')
  })

  it('is still rate limited', async () => {
    const { app } = setup({ loginParams: ['screen_hint'], rateLimit: { enabled: true, limit: 2, windowSeconds: 60, trustProxyHeaders: true } })
    const headers = { 'CF-Connecting-IP': '203.0.113.9' }
    expect((await app.request('/login?screen_hint=signup', { headers })).status).toBe(302)
    expect((await app.request('/login?screen_hint=signup', { headers })).status).toBe(302)
    expect((await app.request('/login?screen_hint=signup', { headers })).status).toBe(429)
  })

  describe('hostile requests can\'t change bezzie\'s own parameters', () => {
    const expectBezzieParamsIntact = (url: URL) => {
      expect(url.origin + url.pathname).toBe(`${issuer}/authorize`)
      expect(url.searchParams.getAll('client_id')).toEqual(['test-client-id'])
      expect(url.searchParams.getAll('redirect_uri')).toEqual(['https://app.test.com/auth/callback'])
      expect(url.searchParams.getAll('response_type')).toEqual(['code'])
      expect(url.searchParams.getAll('scope')).toEqual(['openid profile email offline_access'])
      expect(url.searchParams.getAll('audience')).toEqual(['https://api.test.com'])
      expect(url.searchParams.getAll('code_challenge_method')).toEqual(['S256'])
      expect(url.searchParams.getAll('state')).toHaveLength(1)
      expect(url.searchParams.getAll('nonce')).toHaveLength(1)
      expect(url.searchParams.has('response_mode')).toBe(false)
      expect(url.searchParams.has('request_uri')).toBe(false)
    }

    it.each([
      ['reserved names', '?scope=admin&redirect_uri=https://evil.example/cb&client_id=evil&response_mode=fragment&request_uri=urn:evil'],
      ['case variants', '?Scope=admin&REDIRECT_URI=https://evil.example/cb&Client_Id=evil'],
      ['percent-encoded names', '?%73cope=admin&redirect%5Furi=https://evil.example/cb'],
      ['names with spaces or brackets', '?scope%20=admin&scope[]=admin'],
      ['a value smuggling another parameter', '?screen_hint=signup%26scope%3Dadmin%26redirect_uri%3Dhttps%3A%2F%2Fevil.example'],
      ['a value with CRLF', '?screen_hint=signup%0d%0aSet-Cookie:%20a=b'],
      ['a fragment', '?screen_hint=signup#scope=admin'],
    ])('%s', async (_label, query) => {
      const { app } = setup({ loginParams: ['screen_hint', 'prompt'] })
      const res = await app.request(`/login${query}`)
      expect(res.status).toBe(302)
      expect(res.headers.get('Set-Cookie') ?? '').not.toContain('a=b')
      const url = new URL(res.headers.get('Location')!)
      expectBezzieParamsIntact(url)
      expect(url.searchParams.has('Scope')).toBe(false)
      expect(url.searchParams.has('scope[]')).toBe(false)
    })

    it('a smuggled value stays inside its own parameter', async () => {
      const { app } = setup({ loginParams: ['screen_hint'] })
      const url = await authorizationUrl(app, '?screen_hint=signup%26scope%3Dadmin')
      expect(url.searchParams.get('screen_hint')).toBe('signup&scope=admin')
    })

    it('without audience in the config, a browser audience is ignored', async () => {
      const { app } = setup({ audience: undefined, loginParams: ['prompt'] })
      const url = await authorizationUrl(app, '?audience=https://evil.example&resource=https://evil.example')
      expect(url.searchParams.has('audience')).toBe(false)
      expect(url.searchParams.has('resource')).toBe(false)
    })
  })
})
