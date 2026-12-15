import { describe, it, expect, vi, beforeEach } from 'vitest'
import { Hono, type MiddlewareHandler } from 'hono'
import * as oauth from 'oauth4webapi'
import { createBezzie, middleware, MemoryAdapter, type AuthenticatedVariables, type OptionalVariables } from '../src'
import { adapterFactory } from './helpers'

vi.mock('oauth4webapi', async () => {
  const actual = await vi.importActual('oauth4webapi')
  return {
    ...actual,
    discoveryRequest: vi.fn(),
    processDiscoveryResponse: vi.fn(),
  }
})

// The type checks in this file are enforced by `npm run typecheck:test`
// (`@ts-expect-error` fails the build if the line it covers compiles).
// The runtime checks confirm the widened handlers behave as before.

const issuer = 'https://test.auth0.com'
const sessionId = 'test-session-id'

function setup() {
  const adapter = new MemoryAdapter()
  const auth = createBezzie({
    issuer,
    clientId: 'test-client-id',
    clientSecret: 'test-client-secret',
    adapter: adapterFactory(adapter),
    baseUrl: 'https://app.test.com',
  })
  return { adapter, auth }
}

async function storeSession(adapter: MemoryAdapter) {
  const now = Math.floor(Date.now() / 1000)
  await adapter.set(
    `session:${sessionId}`,
    { _type: 'session', accessToken: 'valid-token', expiresAt: now + 3600, createdAt: now, user: { sub: 'user-123' } },
    3600
  )
}

const withSession = { headers: { Cookie: `__Host-session=${sessionId}` } }

describe('middleware() with an app env that has its own variables (#304)', () => {
  beforeEach(() => {
    vi.mocked(oauth.discoveryRequest).mockResolvedValue({} as unknown as Response)
    vi.mocked(oauth.processDiscoveryResponse).mockResolvedValue({ issuer } as oauth.AuthorizationServer)
  })

  type AppEnv = { Variables: AuthenticatedVariables & { requestId: string } }

  it('can be wrapped in an app middleware when given the app env', async () => {
    const { adapter, auth } = setup()
    const app = new Hono<AppEnv>()
    const signedIn = auth.middleware<AppEnv>()

    app.use('/api/*', async (c, next) => {
      c.set('requestId', 'req-1')
      if (c.req.path === '/api/health') return next()
      return signedIn(c, next)
    })
    app.get('/api/health', (c) => c.text('ok'))
    app.get('/api/me', (c) => c.json({ sub: c.var.user.sub, requestId: c.var.requestId }))

    expect((await app.request('/api/health')).status).toBe(200)
    expect((await app.request('/api/me')).status).toBe(401)

    await storeSession(adapter)
    const res = await app.request('/api/me', withSession)
    expect(res.status).toBe(200)
    expect(await res.json()).toEqual({ sub: 'user-123', requestId: 'req-1' })
  })

  it('still mounts directly with no type argument', () => {
    const { auth } = setup()

    const plain = new Hono<{ Variables: AuthenticatedVariables }>()
    plain.use('/api/*', auth.middleware())
    plain.get('/api/me', (c) => c.text(c.var.user.sub))

    const extended = new Hono<AppEnv>()
    extended.use('/api/*', auth.middleware())
    extended.get('/api/me', (c) => c.text(`${c.var.user.sub} ${c.var.requestId}`))

    expect(plain).toBeDefined()
    expect(extended).toBeDefined()
  })

  it('rejects an app env without bezzie\'s variables', () => {
    const { auth } = setup()
    type OtherEnv = { Variables: { requestId: string } }

    // @ts-expect-error OtherEnv has no `user` or `accessToken`
    const signedIn = auth.middleware<OtherEnv>()
    expect(signedIn).toBeTypeOf('function')
  })

  it('needs the app env to be wrapped: the default is bezzie\'s env only', () => {
    const { auth } = setup()
    const app = new Hono<AppEnv>()
    const signedIn = auth.middleware()

    app.use('/api/*', async (c, next) => {
      // @ts-expect-error without <AppEnv>, the handler only takes bezzie's own env
      return signedIn(c, next)
    })
    expect(app).toBeDefined()
  })
})

describe('optionalMiddleware() with an app env that has its own variables (#304)', () => {
  beforeEach(() => {
    vi.mocked(oauth.discoveryRequest).mockResolvedValue({} as unknown as Response)
    vi.mocked(oauth.processDiscoveryResponse).mockResolvedValue({ issuer } as oauth.AuthorizationServer)
  })

  type AppEnv = { Variables: OptionalVariables & { requestId: string } }

  it('can be wrapped in an app middleware when given the app env', async () => {
    const { adapter, auth } = setup()
    const app = new Hono<AppEnv>()
    const maybeSignedIn = auth.optionalMiddleware<AppEnv>()

    app.use('*', async (c, next) => {
      c.set('requestId', 'req-1')
      return maybeSignedIn(c, next)
    })
    app.get('/', (c) => c.json({ sub: c.var.user?.sub ?? null, requestId: c.var.requestId }))

    expect(await (await app.request('/')).json()).toEqual({ sub: null, requestId: 'req-1' })

    await storeSession(adapter)
    expect(await (await app.request('/', withSession)).json()).toEqual({ sub: 'user-123', requestId: 'req-1' })
  })

  it('rejects an app env without bezzie\'s variables', () => {
    const { auth } = setup()
    type OtherEnv = { Variables: { requestId: string } }

    // @ts-expect-error OtherEnv has no `user` or `accessToken`
    const maybeSignedIn = auth.optionalMiddleware<OtherEnv>()
    expect(maybeSignedIn).toBeTypeOf('function')
  })

  it('rejects an app env whose user is the wrong type', () => {
    const { auth } = setup()
    type OtherEnv = { Variables: { user: string } }

    // @ts-expect-error OtherEnv's `user` is not bezzie's user type
    const maybeSignedIn = auth.optionalMiddleware<OtherEnv>()
    expect(maybeSignedIn).toBeTypeOf('function')
  })
})

describe('middleware() env types: Bindings, custom user, standalone export (#304)', () => {
  it('needs the app env when it only adds Bindings', () => {
    const { auth } = setup()
    type WorkerEnv = { Bindings: { KV: KVNamespace }; Variables: AuthenticatedVariables }
    const app = new Hono<WorkerEnv>()
    const signedIn = auth.middleware<WorkerEnv>()
    const untyped = auth.middleware()

    app.use('/api/*', async (c, next) => signedIn(c, next))
    app.use('/other/*', async (c, next) => {
      // @ts-expect-error an env with Bindings is not exactly bezzie's env
      return untyped(c, next)
    })
    app.get('/api/me', (c) => c.text(`${c.var.user.sub} ${typeof c.env.KV}`))
    expect(app).toBeDefined()
  })

  it('takes the custom user type from createBezzie<TUser>()', () => {
    interface MyUser {
      role: 'admin' | 'member'
    }
    const auth = createBezzie<MyUser>({
      issuer,
      clientId: 'test-client-id',
      clientSecret: 'test-client-secret',
      adapter: adapterFactory(new MemoryAdapter<MyUser>()),
      baseUrl: 'https://app.test.com',
    })
    type AppEnv = { Variables: AuthenticatedVariables<MyUser> & { requestId: string } }
    const app = new Hono<AppEnv>()
    const signedIn = auth.middleware<AppEnv>()

    app.use('/api/*', async (c, next) => signedIn(c, next))
    app.get('/api/role', (c) => c.text(c.var.user.role))

    type DefaultUserEnv = { Variables: AuthenticatedVariables & { requestId: string } }
    // @ts-expect-error the env's user has no `role`, so it isn't bezzie's MyUser
    const wrongUser = auth.middleware<DefaultUserEnv>()

    expect(app).toBeDefined()
    expect(wrongUser).toBeTypeOf('function')
  })

  it('keeps the standalone export\'s return type', () => {
    type Returned = ReturnType<typeof middleware>
    type IsAny<T> = 0 extends 1 & T ? true : false
    const notAny: IsAny<Returned> = false
    const handler: MiddlewareHandler<{ Variables: AuthenticatedVariables<object> }> = null as unknown as Returned
    expect(notAny).toBe(false)
    expect(handler).toBeNull()
  })
})
