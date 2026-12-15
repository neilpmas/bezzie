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
    'SCOPE',
    'Redirect_URI',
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
  ])('rejects %s at createBezzie()', (_label, name) => {
    expect(() => setup({ loginParams: [name as string] })).toThrow(/invalid parameter name/)
  })

  it('rejects a loginParams that is not an array', () => {
    expect(() => setup({ loginParams: 'prompt' as unknown as string[] })).toThrow(/must be an array/)
  })
})
