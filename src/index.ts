import { Hono, type MiddlewareHandler } from 'hono'
import { authRoutes } from './routes'
import {
  middleware,
  optionalMiddleware,
  type AuthenticatedEnv,
  type OptionalEnv,
  type LoginHookContext,
  type RefreshHookContext,
  type LogoutHookContext,
  type HookErrorContext,
} from './middleware'
import { createDiscoveryCache, type DiscoveryCache } from './discovery'
import { cspContributions, type CspContributions } from './csp'
import { adapterRateLimitStore, createRateLimiter, type RateLimiterOptions, type RateLimitStore } from './ratelimit'

import type { SessionAdapter, SessionAdapterFactory } from './session'
import { ConfigError } from './errors'
import { isSafeRelativePath } from './redirect'
import { endSession, type EndSessionOptions } from './teardown'
import type { Context } from 'hono'

/**
 * Configuration for Bezzie.
 */
export interface BezzieConfig<TUser extends object = Record<string, unknown>> {
  /**
   * Your OIDC provider issuer URL (e.g. `https://tenant.auth0.com`).
   */
  issuer: string

  /**
   * OAuth client ID.
   */
  clientId: string

  /**
   * OAuth client secret — keep this in Workers secrets.
   */
  clientSecret: string

  /**
   * Optional API audience identifier.
   */
  audience?: string

  /**
   * Session adapter factory (e.g. `cloudflareKVAdapter(env.SESSION_KV)`).
   *
   * The factory is called once during `createBezzie` with `TUser` inferred from
   * the `createBezzie` type parameter, so callers don't need to specify `TUser`
   * twice.
   */
  adapter: SessionAdapterFactory

  /**
   * Base URL of your application (used for callback and redirects).
   */
  baseUrl: string

  /**
   * Custom route paths for Bezzie's internal auth routes.
   *
   * Note: the `callback` path used for the OAuth redirect URI defaults to
   * `/auth/callback` to match the common pattern of mounting the Bezzie
   * router under `/auth`.
   */
  routes?: {
    /**
     * Path for the login route.
     * @default '/login'
     */
    login?: string

    /**
     * Path for the callback route.
     * @default '/callback'
     */
    callback?: string

    /**
     * Path for the logout route.
     * @default '/logout'
     */
    logout?: string
  }

  /**
   * Optional path to the login route (defaults to /auth/login).
   * @deprecated Use `routes.login` instead.
   */
  loginPath?: string

  /**
   * Whether to check the access token's JWT signature and claims against the
   * IdP's JWKS when `audience` is set (defaults to true).
   *
   * This is diagnostic, not enforcement: tokens come straight from the IdP's
   * token endpoint, so a failed check (including an opaque, non-JWT token)
   * is logged once and the session is still trusted. It does not make bezzie
   * reject the request. Upstream APIs must still validate the token.
   */
  validateAccessToken?: boolean

  /**
   * Hard overrides for specific provider values that cannot be derived from discovery.
   */
  providerOverrides?: {
    /**
     * Custom logout URL if different from the default OIDC logout.
     */
    logoutUrl?: string

    /**
     * Custom token endpoint if different from the discovery metadata.
     */
    tokenEndpoint?: string
  }

  /**
   * Session TTL in seconds.
   * @default 60 * 60 * 24 * 30 (30 days)
   */
  sessionTtlSeconds?: number

  /**
   * PKCE state TTL in seconds.
   * @default 60 * 10 (10 minutes)
   */
  pkceStateTtlSeconds?: number

  /**
   * Session cookie name.
   * @default '__Host-session'
   */
  cookieName?: string

  /**
   * Whether to set the `Secure` flag and `__Host-` prefix on cookies.
   * Disable for plain HTTP local development only.
   * @default true
   */
  secureCookies?: boolean

  /**
   * Default path to redirect to after login when no `?returnTo` query
   * parameter is provided on the login route.
   * Must be a relative path starting with `/` (not `//`).
   * @default '/'
   */
  defaultReturnTo?: string

  /**
   * OAuth scopes to request.
   *
   * Providing a value **replaces** the default list entirely — it does not
   * extend it. If you set `scopes`, you must explicitly include every scope
   * you need.
   *
   * In particular, include `'offline_access'` if you want Bezzie to be able
   * to refresh access tokens; without it the provider will not issue a
   * refresh token and sessions will terminate when the access token expires.
   *
   * @default ['openid', 'profile', 'email', 'offline_access']
   * @example
   * // Good — includes offline_access for refresh support:
   * scopes: ['openid', 'profile', 'email', 'offline_access', 'read:things']
   *
   * // Bad — no refresh token will be issued:
   * scopes: ['openid', 'read:things']
   */
  scopes?: string[]

  /**
   * Query parameters `/auth/login` passes through to the provider's
   * authorization URL, by name. Only listed names pass; any other query
   * parameter is ignored, as without this option. Values are passed as
   * given (first value only, URL-encoded) and validated by the provider.
   *
   * For provider options such as Auth0's `screen_hint=signup`, or
   * `prompt=login`/`prompt=select_account` and `login_hint`. The values come
   * from the browser, so list only parameters any visitor may set.
   *
   * Parameters bezzie sets or relies on can't be listed: `client_id`,
   * `client_secret`, `redirect_uri`, `response_type`, `response_mode`,
   * `scope`, `state`, `nonce`, `code_challenge`, `code_challenge_method`,
   * `audience`, `resource`, `request`, `request_uri` and `returnTo`
   * (matched case-insensitively). `createBezzie()` throws a `ConfigError`
   * if any is listed.
   *
   * @example
   * loginParams: ['screen_hint', 'prompt', 'login_hint']
   * // GET /auth/login?screen_hint=signup → ...&screen_hint=signup
   */
  loginParams?: string[]

  /**
   * Buffer in seconds for refreshing the access token before it expires.
   * @default 60
   */
  refreshBufferSeconds?: number

  /**
   * Optional function to map and validate raw ID token claims to TUser.
   * Called in /callback after the ID token is validated.
   * If provided, its return value is used as session.user instead of the raw claims.
   * If it throws, the login is aborted, the partial session is deleted, and a 500 is returned.
   * Use this to validate claims with Zod or any other schema library.
   *
   * @example
   * mapClaims: (claims) => MyUserSchema.parse(claims)
   */
  mapClaims?: (claims: unknown) => TUser | Promise<TUser>

  /**
   * Called at the end of /callback after the session is created.
   * Awaited. If it throws, the login is aborted and the partial session is deleted.
   * Use c.executionCtx?.waitUntil() for non-critical background work.
   */
  onLogin?: (ctx: LoginHookContext<TUser>) => Promise<void> | void

  /**
   * Called in middleware after a successful token refresh.
   * Awaited, but errors are caught and routed to onError — the request continues.
   */
  onRefresh?: (ctx: RefreshHookContext<TUser>) => Promise<void> | void

  /**
   * Called after the session is deleted, by /logout or `auth.endSession()`.
   * Awaited, but errors are caught and routed to onError — logout always succeeds.
   */
  onLogout?: (ctx: LogoutHookContext<TUser>) => Promise<void> | void

  /**
   * Called when a non-fatal hook throws (onRefresh, onLogout).
   * Defaults to console.error. onLogin errors still bubble.
   */
  onError?: (err: unknown, ctx: HookErrorContext) => void

  /**
   * Flood and quota protection on bezzie's own auth routes (`/auth/login`,
   * `/auth/callback`). Every unauthenticated `/auth/login` request performs
   * an adapter write (the PKCE state) — this bounds the *burst rate* of an
   * unauthenticated flood so it can't exhaust the storage write quota in
   * seconds. It is not a hard daily cap: a sustained attacker operating
   * right at the configured rate for a full day can still accumulate more
   * writes than a typical free-tier quota allows. For a hard guarantee, pair
   * this with edge-level protection (e.g. Cloudflare's own Rate Limiting
   * rules), which bounds the same traffic without touching this adapter's
   * quota at all. See the README's Security section for the numbers.
   *
   * This is **not** brute-force or credential-stuffing protection. With a
   * hosted IdP, the actual credential submission happens on the IdP's own
   * login page — bezzie never sees it, so limiting these routes does
   * nothing to slow a password-guessing attack. That is the IdP's job (e.g.
   * Auth0 Attack Protection, Okta ThreatInsight).
   *
   * Fails open on any counter-store error.
   */
  rateLimit?: {
    /**
     * @default true
     */
    enabled?: boolean
    /**
     * Max requests per window per client IP.
     * @default 10
     */
    limit?: number
    /**
     * Window size in seconds. Must be >= 60 to stay compatible with the
     * minimum TTL enforced by KV-backed adapters (a shorter value is still
     * accepted — the adapter write just uses a 60s floor for its TTL).
     * @default 120
     */
    windowSeconds?: number
    /**
     * Whether to trust `CF-Connecting-IP`, `X-Real-IP` and `X-Forwarded-For`
     * for client IP derivation. On Cloudflare Workers, `CF-Connecting-IP` is
     * always trusted (the platform sets it; a client can't forge it). On
     * other runtimes (Node, Bun, Deno) it is NOT trusted unless this is
     * `true`, because a client can send the header itself. Only enable this
     * behind a proxy you control that strips client-supplied values for
     * these headers — otherwise a client can set them itself to defeat the
     * limiter. When no trustworthy IP can be found, limiting is skipped for
     * that request rather than grouping every such client into one bucket.
     * IPv6 clients are bucketed by their /64 prefix.
     * @default false
     */
    trustProxyHeaders?: boolean
    /**
     * Where the cross-isolate rate-limit counters live. Defaults to counting
     * through the session `adapter` (portable, zero extra setup) — but
     * hot counters are a weak fit for eventually consistent stores like
     * Cloudflare KV. On Workers, prefer `cloudflareRateLimitStore()` wrapping
     * a Rate Limiting binding. The in-memory pre-filter still runs in front
     * of any store. Applies to bezzie's own `/login` and `/callback` only:
     * `auth.rateLimiter()` keeps counting through the session adapter unless
     * you pass its own `store`, so a fixed-policy store sized for login
     * doesn't silently cap your API routes.
     */
    store?: RateLimitStore
  }
}

/**
 * Resolved Bezzie configuration where the adapter factory has been invoked.
 *
 * Internal — routes and middleware use this so they can call `config.adapter.get(...)`
 * etc. directly, rather than dealing with a factory function.
 */
export type ResolvedBezzieConfig<TUser extends object = Record<string, unknown>> =
  Omit<BezzieConfig<TUser>, 'adapter'> & { adapter: SessionAdapter<TUser> }

/**
 * Common OIDC provider configurations.
 */
export const providers = {
  /**
   * Auth0 provider configuration.
   */
  auth0: (domain: string): Pick<BezzieConfig, 'issuer' | 'providerOverrides'> => ({
    issuer: `https://${domain}`,
    providerOverrides: {
      logoutUrl: `https://${domain}/v2/logout`,
    },
  }),

  /**
   * Okta provider configuration.
   */
  okta: (domain: string): Pick<BezzieConfig, 'issuer'> => ({
    issuer: `https://${domain}/oauth2/default`,
  }),

  /**
   * Keycloak provider configuration.
   */
  keycloak: (baseUrl: string, realm: string): Pick<BezzieConfig, 'issuer'> => ({
    issuer: `${baseUrl}/realms/${realm}`,
  }),

  /**
   * Google provider configuration.
   */
  google: (): Pick<BezzieConfig, 'issuer'> => ({
    issuer: 'https://accounts.google.com',
  }),
}

/**
 * Helper for consumers writing custom adapters — provides type inference for
 * the factory function without any runtime behaviour.
 */
export function defineAdapter(factory: SessionAdapterFactory): SessionAdapterFactory {
  return factory
}

/**
 * The main Bezzie interface.
 */
export interface Bezzie<TUser extends object = Record<string, unknown>> {
  /**
   * Returns a Hono app containing the auth routes (/login, /callback, /logout).
   */
  routes: () => Hono

  /**
   * Returns a Hono middleware that protects routes and manages sessions.
   *
   * Mounted directly (`app.use('/api/*', auth.middleware())`) it needs no type
   * argument. To call it from your own middleware, pass your app's Hono env,
   * which must include bezzie's variables: `auth.middleware<AppEnv>()`.
   * Hono's `Context` only accepts the exact env a handler was typed for, so
   * any env other than exactly bezzie's (extra variables or `Bindings`)
   * needs it.
   *
   * The env's `user` and `accessToken` should be bezzie's own types
   * (`AuthenticatedVariables<TUser>`): TypeScript accepts a narrower type
   * there, but the middleware sets the values it has.
   */
  middleware: <E extends AuthenticatedEnv<TUser> = AuthenticatedEnv<TUser>>() => MiddlewareHandler<E>

  /**
   * Returns a Hono middleware that sets user context if a session exists but always calls next().
   *
   * Takes the app's Hono env as for `middleware()`, here including
   * `OptionalVariables<TUser>`. Keep `user` and `accessToken` optional in
   * that env: TypeScript accepts required ones, but they are unset when
   * there's no session.
   */
  optionalMiddleware: <E extends OptionalEnv<TUser> = OptionalEnv<TUser>>() => MiddlewareHandler<E>

  /**
   * Returns the CSP directive fragments (origins keyed by directive) that
   * bezzie's OAuth flow needs, derived from OIDC discovery. Merge these into
   * your app's own Content-Security-Policy. See {@link CspContributions}.
   */
  cspContributions: () => Promise<CspContributions>

  /**
   * Creates a reusable rate-limiting Hono middleware for your own routes,
   * backed by the same adapter bezzie uses for sessions. Keyed on the
   * authenticated user (`c.var.user.sub`) by default, falling back to
   * client IP — pass `keyFn` to override. Fails open on storage errors.
   */
  rateLimiter: (options: RateLimiterOptions) => MiddlewareHandler

  /**
   * Ends the current request's session from one of your own routes, without
   * the `/auth/logout` redirect — e.g. in an account-deletion route.
   *
   * Deletes the session from the adapter, runs `onLogout`, clears the session
   * cookie (same name logic as `middleware()`, including a custom
   * `cookieName`), and by default best-effort revokes the refresh token at
   * the IdP. It does not end the IdP's own SSO session; send the user through
   * `/auth/logout` for that. Never throws on IdP trouble, and is a no-op when
   * there's no session. Return your response via `c.json()`/`c.text()`/etc.
   * so the cookie-clearing header is kept.
   *
   * @returns true if there was a live session to end.
   */
  endSession: (c: Context, options?: EndSessionOptions) => Promise<boolean>
}

/**
 * Authorization request parameters bezzie sets or relies on, so
 * `loginParams` can't pass them from the browser: they would change the
 * client, the redirect, the PKCE or state binding, how the response comes
 * back, which tokens are issued, or replace the request as a whole.
 * `returnTo` is bezzie's own `/auth/login` parameter.
 */
const RESERVED_LOGIN_PARAMS = new Set([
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
  'returnto',
])

const LOGIN_PARAM_NAME = /^[A-Za-z0-9_.-]+$/

function validateLoginParams(names: unknown): void {
  if (!Array.isArray(names)) {
    throw new ConfigError('config_invalid', 'Bezzie: loginParams must be an array of parameter names')
  }
  for (const name of names) {
    if (typeof name !== 'string' || !LOGIN_PARAM_NAME.test(name)) {
      throw new ConfigError('config_invalid', `Bezzie: loginParams has an invalid parameter name: ${JSON.stringify(name)}`)
    }
    if (RESERVED_LOGIN_PARAMS.has(name.toLowerCase())) {
      throw new ConfigError('config_invalid', `Bezzie: loginParams can't include ${name}: bezzie sets or relies on it`)
    }
  }
}

/**
 * Creates a new Bezzie instance.
 *
 * @param config Bezzie configuration
 * @returns Bezzie instance
 * @throws {ConfigError} if required configuration is missing or invalid
 */
function createBezzie<TUser extends object = Record<string, unknown>>(
  config: BezzieConfig<TUser>
): Bezzie<TUser> {
  const required = ['issuer', 'clientId', 'clientSecret', 'adapter', 'baseUrl']
  for (const key of required) {
    if (!config[key as keyof BezzieConfig<TUser>]) {
      throw new ConfigError('config_invalid', `Bezzie: missing required config: ${key}`)
    }
  }

  if (!config.issuer.startsWith('https://')) {
    throw new ConfigError('config_invalid', 'Bezzie: issuer must start with https://')
  }

  try {
    new URL(config.issuer)
  } catch {
    throw new ConfigError('config_invalid', 'Bezzie: issuer must be a valid URL')
  }

  if (config.defaultReturnTo !== undefined) {
    if (!isSafeRelativePath(config.defaultReturnTo)) {
      throw new ConfigError('config_invalid', 'Bezzie: defaultReturnTo must be a relative path starting with / (not //), with no backslashes or control characters')
    }
  }

  if (config.loginParams !== undefined) {
    validateLoginParams(config.loginParams)
  }

  // SessionAdapterFactory keeps its original constraint so existing custom factories still type-check.
  const adapter: SessionAdapter<TUser> = config.adapter<TUser & Record<string, unknown>>()
  const resolvedConfig: ResolvedBezzieConfig<TUser> = { ...config, adapter }

  const cache = createDiscoveryCache()
  const router = authRoutes(resolvedConfig, cache)

  return {
    routes: () => router,
    // The handlers are typed for exactly bezzie's env and widened to the app's
    // env E: they only read the request and set bezzie's own variables, so
    // they work with any env that includes them. Types only.
    middleware: <E extends AuthenticatedEnv<TUser>>() => middleware(resolvedConfig, cache) as unknown as MiddlewareHandler<E>,
    optionalMiddleware: <E extends OptionalEnv<TUser>>() => optionalMiddleware(resolvedConfig, cache) as unknown as MiddlewareHandler<E>,
    cspContributions: () => cspContributions(resolvedConfig, cache),
    rateLimiter: (options: RateLimiterOptions) => createRateLimiter(adapterRateLimitStore(resolvedConfig.adapter), options),
    endSession: (c: Context, options?: EndSessionOptions) => endSession(c, resolvedConfig, cache, options),
    cache,
  } as Bezzie<TUser> & { cache: DiscoveryCache }
}

export { createBezzie, middleware, optionalMiddleware }
export { cloudflareKVAdapter, cloudflareRateLimitStore } from './adapters/cloudflare-kv'
export type { CloudflareRateLimitBinding } from './adapters/cloudflare-kv'
export { redisAdapter } from './adapters/redis'
export { memoryAdapter } from './adapters/memory'
export type {
  Variables,
  AuthenticatedVariables,
  OptionalVariables,
  AuthenticatedEnv,
  OptionalEnv,
  LoginHookContext,
  RefreshHookContext,
  LogoutHookContext,
  HookErrorContext,
} from './middleware'
export type { SessionAdapter, SessionAdapterFactory, PKCEState, Session, StoredSession, RateLimitRecord } from './session'
export { CloudflareKVAdapter, RedisAdapter, MemoryAdapter } from './session'
export type { CspContributions, CspPolicy } from './csp'
export { buildCsp } from './csp'
export type { EndSessionOptions } from './teardown'
export type { RateLimiterOptions, RateLimitStore } from './ratelimit'
export { adapterRateLimitStore } from './ratelimit'
export {
  BezzieError,
  DiscoveryError,
  CallbackError,
  TokenExchangeError,
  RefreshError,
  SessionStoreError,
  ConfigError,
} from './errors'
export type { BezzieErrorCode, BezzieErrorOptions } from './errors'
