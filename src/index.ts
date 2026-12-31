import { Hono, type MiddlewareHandler } from 'hono'
import { authRoutes } from './routes.js'
import {
  middleware,
  optionalMiddleware,
  type AuthenticatedEnv,
  type OptionalEnv,
  type LoginHookContext,
  type RefreshHookContext,
  type LogoutHookContext,
  type HookErrorContext,
} from './middleware.js'
import { createDiscoveryCache, type DiscoveryCache } from './discovery.js'
import { cspContributions, type CspContributions } from './csp.js'
import { adapterRateLimitStore, createRateLimiter, type RateLimiterOptions, type RateLimitStore } from './ratelimit.js'

import type { SessionAdapter, SessionAdapterFactory } from './session.js'
import { ConfigError } from './errors.js'
import { checkConfig, checkKvTtls, checkRateLimitNumbers, trimTrailingSlashes } from './config-checks.js'
import { CloudflareKVAdapter } from './session.js'
import { isSafeRelativePath } from './redirect.js'
import { endSession, type EndSessionOptions } from './teardown.js'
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
   * Base URL of your application (used for callback and redirects), such as
   * `https://app.example.com`. An http(s) URL with no trailing slash, query
   * or fragment; `createBezzie()` throws a `ConfigError` otherwise.
   */
  baseUrl: string

  /**
   * Custom route paths for Bezzie's internal auth routes. Each must be a path
   * starting with `/`, with no query or fragment.
   *
   * Note: the `callback` path used for the OAuth redirect URI defaults to
   * `/auth/callback` to match the common pattern of mounting the Bezzie
   * router under `/auth`.
   *
   * A custom `callback` is used as given in the redirect URI
   * (`baseUrl + callback`), and a custom `login` is where `middleware()`
   * redirects a session past its 90-day limit. Both must therefore be the
   * full path the browser uses: with custom routes, mount the router at the
   * root (`app.route('/', auth.routes())`) and give full paths such as
   * `/auth/cb`. Under `app.route('/auth', …)` they won't line up.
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
     * Custom logout URL if different from the default OIDC logout (an https URL).
     */
    logoutUrl?: string

    /**
     * Custom token endpoint if different from the discovery metadata (an https URL).
     */
    tokenEndpoint?: string
  }

  /**
   * Session TTL in seconds: a whole number up to 34,560,000 (400 days, the
   * browser limit for a cookie's Max-Age), and at least 60 with the
   * Cloudflare KV adapter. Counted from login: a token refresh doesn't
   * extend it, so the stored session and the cookie expire together.
   * @default 60 * 60 * 24 * 30 (30 days)
   */
  sessionTtlSeconds?: number

  /**
   * PKCE state TTL in seconds: a whole number up to 34,560,000 (400 days),
   * and at least 60 with the Cloudflare KV adapter. The login's CSRF cookie
   * lasts as long, so the cookie limit applies.
   * @default 60 * 10 (10 minutes)
   */
  pkceStateTtlSeconds?: number

  /**
   * Session cookie name. Must be a valid cookie name, and can't start with
   * `__Host-` or `__Secure-` when `secureCookies` is false (browsers drop
   * those cookies without the Secure flag).
   * @default '__Host-session' ('session' when secureCookies is false)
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
   * Whether a sign-in that fails at `/auth/callback` sends the browser back to
   * the app with `auth_error=<code>`, instead of ending on a plain-text error
   * page. If this browser started the login, it goes to that login's
   * `returnTo`; without one, or if bezzie can't tell (an expired login, or one
   * started elsewhere), to `defaultReturnTo`, or `/`. It never goes to bezzie's
   * own login or callback route.
   *
   * The codes are in the `CallbackErrorCode` type and the README. More may be
   * added, so handle an unknown one as `authentication_failed`.
   *
   * Any page that starts a login by itself must check for `auth_error` first,
   * or a login that keeps failing loops. Not redirected: rate limiting (429),
   * failures at `/auth/login`, and errors thrown by the session adapter (other
   * than while cleaning up after a provider error).
   * @default false
   */
  redirectOnCallbackError?: boolean

  /**
   * OAuth scopes to request.
   *
   * Providing a value **replaces** the default list entirely — it does not
   * extend it. If you set `scopes`, you must explicitly include every scope
   * you need, and `'openid'` is required.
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
   * given (first value only, URL-encoded, at most 2048 characters) and
   * validated by the provider. A parameter the provider's
   * `authorization_endpoint` already carries is never overridden, whatever
   * its case.
   *
   * For provider options such as Auth0's `screen_hint=signup`, or
   * `prompt=login`/`prompt=select_account` and `login_hint`.
   *
   * Names are listed, not values: the values come from the browser, and a
   * link anyone sends can set them. Listing `prompt` also allows
   * `prompt=none`, a silent login: if the provider answers
   * `login_required`, `interaction_required`, `consent_required` or
   * `account_selection_required`, `/auth/callback` redirects to the
   * login's `returnTo` (or `defaultReturnTo`) with `auth_error=<code>`;
   * other provider errors end on its error page, unless
   * `redirectOnCallbackError` is set. Bezzie doesn't check the result of
   * parameters like `organization`, `connection`, `idp`, `kc_idp_hint`,
   * `hd`, `acr_values` or `kc_action`: if you list one, check the matching
   * claim in `mapClaims` or restrict it at the provider.
   *
   * Names are letters, digits, `_`, `.` and `-`. The `/auth/login` query
   * must use the name exactly as listed; the reserved-name check ignores
   * case, and listing one twice (in any case) is an error. These can't be
   * listed: `client_id`, `client_secret`, `redirect_uri`, `response_type`,
   * `response_mode`, `scope`, `state`, `nonce`, `code_challenge`,
   * `code_challenge_method`, `dpop_jkt`, `audience`, `resource`, `claims`,
   * `authorization_details`, `include_granted_scopes`, `request`,
   * `request_uri`, `registration`, `sessionToken`, `max_age`,
   * `id_token_hint` and `returnTo`. `createBezzie()` throws a
   * `ConfigError` for any of these.
   *
   * @example
   * loginParams: ['screen_hint', 'prompt', 'login_hint']
   * // GET /auth/login?screen_hint=signup → ...&screen_hint=signup
   */
  loginParams?: readonly string[]

  /**
   * Buffer in seconds for refreshing the access token before it expires
   * (finite, 0 or more).
   * @default 60
   */
  refreshBufferSeconds?: number

  /**
   * Optional function to map and validate raw ID token claims to TUser.
   * Called in /callback after the ID token is validated.
   * If provided, its return value is used as session.user instead of the raw claims.
   * If it throws, the login is aborted, the partial session is deleted, and a 500 is returned
   * (or a redirect with `auth_error=login_rejected`, with
   * `redirectOnCallbackError`).
   * Use this to validate claims with Zod or any other schema library.
   *
   * @example
   * mapClaims: (claims) => MyUserSchema.parse(claims)
   */
  mapClaims?: (claims: unknown) => TUser | Promise<TUser>

  /**
   * Called at the end of /callback after the session is created.
   * Awaited. If it throws (anything, not only an Error), the login is aborted
   * with a 500 "Login failed" (or a redirect with
   * `auth_error=login_rejected`, with `redirectOnCallbackError`), the partial session is deleted and the error is
   * logged; it reaches neither `onError` nor the app's error handler. The
   * session cookie is set only after it returns.
   * On Workers, use `c.executionCtx.waitUntil()` for non-critical background
   * work. Hono's `executionCtx` throws where there is none (it is never
   * undefined), so `c.executionCtx?.waitUntil()` doesn't guard against that.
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
   * Called when onRefresh or onLogout throws, with whatever was thrown.
   * Defaults to console.error. An onLogin error aborts the login instead
   * (see `onLogin`) and is not passed here. Awaited, like the other hooks.
   * If onError itself throws (or returns a promise that rejects), that is
   * logged too: it can't fail the refresh or logout.
   */
  onError?: (err: unknown, ctx: HookErrorContext) => Promise<void> | void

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
     * Max requests per window per client IP, a whole number (1 or more).
     * @default 10
     */
    limit?: number
    /**
     * Window size in whole seconds (it is also sent as `Retry-After`). A
     * value under 60 is accepted: KV-backed adapters just use a 60 s floor
     * for the counter's TTL.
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
  auth0: (domain: string): Pick<BezzieConfig, 'issuer' | 'providerOverrides'> => {
    const host = trimTrailingSlashes(domain)
    return {
      issuer: `https://${host}`,
      providerOverrides: {
        logoutUrl: `https://${host}/v2/logout`,
      },
    }
  },

  /**
   * Okta provider configuration.
   */
  okta: (domain: string): Pick<BezzieConfig, 'issuer'> => ({
    issuer: `https://${trimTrailingSlashes(domain)}/oauth2/default`,
  }),

  /**
   * Keycloak provider configuration. `realm` is URL-encoded for you, so pass
   * it as Keycloak shows it, not already encoded.
   */
  keycloak: (baseUrl: string, realm: string): Pick<BezzieConfig, 'issuer'> => ({
    issuer: `${trimTrailingSlashes(baseUrl)}/realms/${encodeURIComponent(realm)}`,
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
   * your app's own Content-Security-Policy with {@link buildCsp}. See
   * {@link CspContributions}.
   *
   * Uses the instance's discovery cache (an hour; the last good document is
   * kept for up to a day if a refresh fails). Throws `DiscoveryError` only
   * when there is no usable document (none fetched yet, as on a new isolate
   * during an outage, or the last one more than a day past its hour): catch
   * it and serve your own policy.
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
 * Authorization request parameters `loginParams` can't pass from the
 * browser, stored lowercase and matched case-insensitively. They would
 * change the client, the redirect, the PKCE, state or DPoP binding, how
 * the response comes back, which tokens or claims are issued (`scope`,
 * `audience`, `resource`, `claims`, `authorization_details`,
 * `include_granted_scopes`), replace the request as a whole (`request`,
 * `request_uri`, `registration`), sign the browser in with someone else's
 * credential (Okta's `sessionToken`), or ask for checks bezzie doesn't make
 * on the way back (`max_age`: `auth_time` isn't verified; `id_token_hint`:
 * the browser never holds an ID token). `returnTo` is bezzie's own
 * `/auth/login` parameter.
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
  'dpop_jkt',
  'audience',
  'resource',
  'claims',
  'authorization_details',
  'include_granted_scopes',
  'request',
  'request_uri',
  'registration',
  'sessiontoken',
  'max_age',
  'id_token_hint',
  'returnto',
])

const LOGIN_PARAM_NAME = /^[A-Za-z0-9_.-]+$/

/**
 * Checks `loginParams` and returns a frozen copy, so changing the caller's
 * array afterwards can't add a name that skipped these checks.
 */
function validateLoginParams(names: unknown): readonly string[] {
  if (!Array.isArray(names)) {
    throw new ConfigError('config_invalid', 'Bezzie: loginParams must be an array of parameter names')
  }
  const seen = new Set<string>()
  const copy: string[] = []
  // An index loop, not for...of, so a hole in a sparse array is caught.
  for (let i = 0; i < names.length; i++) {
    const name: unknown = names[i]
    if (typeof name !== 'string' || !LOGIN_PARAM_NAME.test(name)) {
      throw new ConfigError('config_invalid', `Bezzie: loginParams has an invalid parameter name: ${JSON.stringify(name)}`)
    }
    const key = name.toLowerCase()
    if (RESERVED_LOGIN_PARAMS.has(key)) {
      throw new ConfigError('config_invalid', `Bezzie: loginParams can't include ${name}: bezzie sets or relies on it`)
    }
    if (seen.has(key)) {
      throw new ConfigError('config_invalid', `Bezzie: loginParams lists ${name} twice (names are matched case-insensitively)`)
    }
    seen.add(key)
    copy.push(name)
  }
  return Object.freeze(copy)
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

  checkConfig(config)

  if (config.defaultReturnTo !== undefined) {
    if (!isSafeRelativePath(config.defaultReturnTo)) {
      throw new ConfigError('config_invalid', 'Bezzie: defaultReturnTo must be a relative path starting with / (not //), with no backslashes or control characters')
    }
  }

  const loginParams = config.loginParams === undefined ? undefined : validateLoginParams(config.loginParams)

  // SessionAdapterFactory keeps its original constraint so existing custom factories still type-check.
  const adapter: SessionAdapter<TUser> = config.adapter<TUser & Record<string, unknown>>()
  if (adapter instanceof CloudflareKVAdapter) checkKvTtls(config)
  const resolvedConfig: ResolvedBezzieConfig<TUser> = { ...config, adapter, loginParams }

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
    rateLimiter: (options: RateLimiterOptions) => {
      checkRateLimitNumbers('rateLimiter: ', options?.limit, options?.windowSeconds)
      return createRateLimiter(adapterRateLimitStore(resolvedConfig.adapter), options)
    },
    endSession: (c: Context, options?: EndSessionOptions) => endSession(c, resolvedConfig, cache, options),
    cache,
  } as Bezzie<TUser> & { cache: DiscoveryCache }
}

export { createBezzie, middleware, optionalMiddleware }
export { cloudflareKVAdapter, cloudflareRateLimitStore } from './adapters/cloudflare-kv.js'
export type { CloudflareKVBinding, CloudflareRateLimitBinding } from './adapters/cloudflare-kv.js'
export { redisAdapter } from './adapters/redis.js'
export { memoryAdapter } from './adapters/memory.js'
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
} from './middleware.js'
export type { SessionAdapter, SessionAdapterFactory, PKCEState, Session, StoredSession, RateLimitRecord } from './session.js'
export { CloudflareKVAdapter, RedisAdapter, MemoryAdapter } from './session.js'
export type { CspContributions, CspPolicy } from './csp.js'
export { buildCsp } from './csp.js'
export type { EndSessionOptions } from './teardown.js'
export type { CallbackErrorCode } from './routes.js'
export type { RateLimiterOptions, RateLimitStore } from './ratelimit.js'
export { adapterRateLimitStore } from './ratelimit.js'
export {
  BezzieError,
  DiscoveryError,
  CallbackError,
  TokenExchangeError,
  RefreshError,
  SessionStoreError,
  ConfigError,
} from './errors.js'
export type { BezzieErrorCode, BezzieErrorOptions } from './errors.js'
