import type { MiddlewareHandler, Context } from 'hono'
import { getCookie } from 'hono/cookie'
import { sessionCookieName } from './teardown.js'
import * as oauth from 'oauth4webapi'
import { getAuthorizationServer, type DiscoveryCache } from './discovery.js'
import { CloudflareKVAdapter, isSessionRecord, type Session, type SessionAdapter } from './session.js'
import { reportHookError } from './hook-errors.js'
import type { ResolvedBezzieConfig } from './index.js'
import { DiscoveryError } from './errors.js'

/**
 * Hono context variables provided by Bezzie middleware.
 * These are what downstream route handlers read from `c.var`.
 */
/**
 * Hono context variables guaranteed to be present in routes protected by `middleware()`.
 */
export type AuthenticatedVariables<TUser extends object = Record<string, unknown>> = {
  /**
   * The authenticated user's information.
   */
  user: Session<TUser>['user']
  /**
   * The current OAuth access token.
   */
  accessToken: string
}

/**
 * Hono context variables that may be present in routes using `optionalMiddleware()`.
 */
export type OptionalVariables<TUser extends object = Record<string, unknown>> = {
  /**
   * The authenticated user's information, if a valid session exists.
   */
  user?: Session<TUser>['user']
  /**
   * The current OAuth access token, if a valid session exists.
   */
  accessToken?: string
}

/**
 * Alias for `AuthenticatedVariables` — the common case for protected routes.
 */
export type Variables<TUser extends object = Record<string, unknown>> = AuthenticatedVariables<TUser>

/**
 * Context passed to the `onLogin` lifecycle hook.
 */
export interface LoginHookContext<TUser extends object = Record<string, unknown>> {
  user: Session<TUser>['user']
  sessionId: string
  tokens: { accessToken: string; expiresAt: number }
  isNewSession: boolean
  c: Context
}

/**
 * Context passed to the `onRefresh` lifecycle hook.
 */
export interface RefreshHookContext<TUser extends object = Record<string, unknown>> {
  user: Session<TUser>['user']
  sessionId: string
  previousExpiresAt: number
  newExpiresAt: number
  c: Context
}

/**
 * Context passed to the `onLogout` lifecycle hook.
 */
export interface LogoutHookContext<TUser extends object = Record<string, unknown>> {
  user: Session<TUser>['user']
  sessionId: string
  c: Context
}

/**
 * Context passed to the `onError` hook when a non-fatal lifecycle hook throws.
 */
export interface HookErrorContext {
  hook: 'onLogin' | 'onRefresh' | 'onLogout'
  c: Context
}

type AuthResult<TUser extends object = Record<string, unknown>> =
  | { type: 'authenticated'; user: Session<TUser>['user']; accessToken: string }
  | { type: 'unauthenticated' }
  | { type: 'expired' }

const REFRESH_RACE_RETRY_DELAY_MS = 250

/**
 * After an `invalid_grant` on refresh, look for a session that a concurrent
 * request has already refreshed (its access token differs from the one this
 * request started with, and has not expired). Checks immediately, then once
 * more after a short delay, since the winning request may not have written
 * yet and eventually consistent stores (Cloudflare KV) can lag. Returns null
 * if none appears.
 */
async function findConcurrentlyRefreshedSession<TUser extends object>(
  store: SessionAdapter<TUser>,
  sessionId: string,
  staleAccessToken: string
): Promise<Session<TUser> | null> {
  for (let attempt = 0; attempt < 2; attempt++) {
    if (attempt > 0) {
      await new Promise((resolve) => setTimeout(resolve, REFRESH_RACE_RETRY_DELAY_MS))
    }
    const latest = await store.get(`session:${sessionId}`)
    if (
      isSessionRecord<TUser>(latest) &&
      latest.accessToken !== staleAccessToken &&
      latest.expiresAt > Date.now() / 1000
    ) {
      return latest
    }
  }
  return null
}

let warnedJwtValidationFallback = false
let warnedJwtDiscoveryFallback = false

async function authenticate<TUser extends object = Record<string, unknown>>(
  c: Context,
  config: ResolvedBezzieConfig<TUser>,
  cache: DiscoveryCache
): Promise<AuthResult<TUser>> {
  const sessionStore = config.adapter

  // 1. Read the sessionId cookie from the request
  const sessionId = getCookie(c, sessionCookieName(config))

  // 2. If no cookie → unauthenticated
  if (!sessionId) {
    return { type: 'unauthenticated' }
  }

  // 3. Look up the session in KV using SessionStore
  let session = await sessionStore.get(`session:${sessionId}`)

  // 4. Anything that isn't a well-formed session → unauthenticated. An
  // allow-list, not a check for the other record types: corrupt JSON or a
  // record from another app sharing the namespace must not authenticate.
  if (!isSessionRecord<TUser>(session)) {
    return { type: 'unauthenticated' }
  }

  // 4.5 Check for absolute session expiry: 90 days, or sooner once the
  // session is past sessionTtlSeconds from login (the cookie's lifetime). The
  // record can still be readable after that: a KV delete lags, or the app
  // lowered sessionTtlSeconds since the session was created.
  const MAX_SESSION_AGE = 90 * 24 * 60 * 60 // 90 days
  const sessionTtl = config.sessionTtlSeconds ?? 30 * 24 * 60 * 60
  const sessionAge = Math.floor(Date.now() / 1000) - session.createdAt
  if (sessionAge > MAX_SESSION_AGE || sessionAge >= sessionTtl) {
    await sessionStore.delete(`session:${sessionId}`)
    return { type: 'expired' }
  }

  // Discovery is fetched only by the branches below that talk to the IdP
  // (refresh, JWT validation), each inside its own try. Fetching it up front
  // would turn an IdP outage into a 500 for every signed-in request, even
  // ones holding a perfectly good access token.

  // 5. Check if the access token is expired (with configurable buffer)
  const nowSeconds = Date.now() / 1000
  if (session.expiresAt < nowSeconds + (config.refreshBufferSeconds ?? 60)) {
    if (!session.refreshToken) {
      // Nothing to refresh with (the provider issued no refresh token, e.g.
      // `offline_access` was not granted). Inside the refresh buffer the access
      // token is still usable, but once it has actually expired the session
      // is dead: keeping it "authenticated" for the rest of its KV lifetime
      // would only hand upstreams a token they will reject.
      if (session.expiresAt <= nowSeconds) {
        await sessionStore.delete(`session:${sessionId}`)
        return { type: 'unauthenticated' }
      }
    } else {
      try {
        // 6. If expired → use oauth4webapi to perform a refresh token grant.
        // A discovery failure lands in the catch below like any other
        // transient error: session kept, this request unauthenticated.
        const as = await getAuthorizationServer(config, cache)
        const client: oauth.Client = { client_id: config.clientId }
        const clientAuth = oauth.ClientSecretPost(config.clientSecret)

        const response = await oauth.refreshTokenGrantRequest(as, client, clientAuth, session.refreshToken, { signal: AbortSignal.timeout(5000) })
        const result = await oauth.processRefreshTokenResponse(as, client, response)

        // The refresh can take seconds. If the session was ended meanwhile
        // (logout, auth.endSession(), e.g. account deletion), writing it back
        // would bring it back to life under the same cookie. Re-read it and
        // drop the new tokens if it is gone.
        const current = await sessionStore.get(`session:${sessionId}`)
        if (!isSessionRecord<TUser>(current)) {
          return { type: 'unauthenticated' }
        }

        // A new object, so `session` is only replaced once the write has
        // succeeded: if `set` throws, the catch below still sees the old
        // tokens.
        const refreshed: Session<TUser> = {
          ...session,
          accessToken: result.access_token,
          refreshToken: result.refresh_token ?? session.refreshToken,
          expiresAt: Math.floor(Date.now() / 1000) + (result.expires_in || 3600),
        }

        // Keep the stored session's lifetime in step with the cookie, which
        // was set once at login and is not re-issued here: store it only for
        // what is left of the session TTL, not a fresh full TTL. Otherwise
        // every refresh would extend the record past the cookie, for as long
        // as anyone holding the session id keeps using it. A whole number of
        // seconds, at most the TTL, and at least KV's 60-second minimum on KV.
        const minTtl = sessionStore instanceof CloudflareKVAdapter ? 60 : 1
        const left = Math.floor(session.createdAt + sessionTtl - Math.floor(Date.now() / 1000))
        const remainingTtl = Math.min(sessionTtl, Math.max(minTtl, left))
        await sessionStore.set(`session:${sessionId}`, refreshed, remainingTtl)

        const previousExpiresAt = session.expiresAt
        session = refreshed

        if (config.onRefresh) {
          try {
            await config.onRefresh({
              user: session.user,
              sessionId,
              previousExpiresAt,
              newExpiresAt: session.expiresAt,
              c,
            })
          } catch (hookErr) {
            // Never throws, so a failing onError can't turn this good refresh
            // into a 401 via the catch below.
            await reportHookError(config.onError, hookErr, 'onRefresh', c)
          }
        }
      } catch (err) {
        if (err instanceof oauth.ResponseBodyError && err.error === 'invalid_grant') {
          // The refresh token was rejected. Usually that means it is genuinely
          // dead (revoked, expired), but with rotating refresh tokens it can
          // also mean a concurrent request already redeemed it and stored a
          // fresh session. There is no cross-request lock, so look for that
          // before giving up.
          const refreshedSession = await findConcurrentlyRefreshedSession(sessionStore, sessionId, session.accessToken)
          if (!refreshedSession) {
            // Truly failed
            await sessionStore.delete(`session:${sessionId}`)
            return { type: 'unauthenticated' }
          }
          session = refreshedSession
        } else {
          // Timeout, network error, IdP 5xx, misconfiguration, or a storage
          // failure while saving the new tokens. None of these say the user's
          // refresh token is bad, so keep the session — deleting it would log
          // out everyone whose token expires during an IdP blip — and fail
          // only this request.
          console.warn('Bezzie: token refresh failed (session kept, request unauthenticated):', err instanceof Error ? err.message : String(err))
          return { type: 'unauthenticated' }
        }
      }
    }
  }

  // 8. Validate the JWT using JWKS (only if audience is set and validation is enabled)
  if (config.validateAccessToken !== false && config.audience) {
    try {
      // We need a Request object that has the Authorization header for validateJwtAccessToken
      const mockReq = new Request(c.req.raw.url, {
        headers: {
          Authorization: `Bearer ${session.accessToken}`,
        },
      })

      // S10: validateJwtAccessToken verifies the JWT signature via JWKS and
      // asserts the standard claims — `iss` matches the authorization server,
      // `aud` matches `config.audience` (passed as the third argument, the
      // expectedAudience parameter), and `exp`/`nbf`/`iat` are within bounds.
      const as = await getAuthorizationServer(config, cache)
      await oauth.validateJwtAccessToken(as, mockReq, config.audience, {
        [oauth.jwksCache]: cache.jwksCache,
        signal: AbortSignal.timeout(5000),
      })
    } catch (err) {
      // 9. If JWT invalid → fallback to opaque token (pass through)
      // This allows Bezzie to work with providers that issue opaque access tokens
      // or if the JWT is not verifiable for some reason, but we still have a valid session.
      // Logged once per isolate: with opaque tokens this fails on every request.
      // A discovery failure has its own flag, so an IdP blip on an isolate's
      // first request can't silence a real validation failure later.
      if (err instanceof DiscoveryError) {
        if (!warnedJwtDiscoveryFallback) {
          warnedJwtDiscoveryFallback = true
          console.warn(
            'Bezzie: OIDC discovery failed, skipping the JWT access token check (falling back to session trust; further failures are not logged):',
            err.message
          )
        }
      } else if (!warnedJwtValidationFallback) {
        warnedJwtValidationFallback = true
        console.warn(
          'Bezzie: JWT access token validation failed (falling back to session trust; further failures are not logged):',
          err instanceof Error ? err.message : String(err)
        )
      }
    }
  }

  return { type: 'authenticated', user: session.user, accessToken: session.accessToken }
}

/**
 * Hono env for routes behind `middleware()`: just bezzie's variables.
 */
export type AuthenticatedEnv<TUser extends object = Record<string, unknown>> = { Variables: AuthenticatedVariables<TUser> }

/**
 * Hono env for routes behind `optionalMiddleware()`: just bezzie's variables.
 */
export type OptionalEnv<TUser extends object = Record<string, unknown>> = { Variables: OptionalVariables<TUser> }

export function middleware<TUser extends object = Record<string, unknown>>(
  config: ResolvedBezzieConfig<TUser>,
  cache: DiscoveryCache
): MiddlewareHandler<AuthenticatedEnv<TUser>> {
  return async (c, next) => {
    const result = await authenticate(c, config, cache)

    if (result.type === 'unauthenticated') {
      return c.text('Unauthorized', 401)
    }

    if (result.type === 'expired') {
      return c.redirect(config.loginPath ?? config.routes?.login ?? '/auth/login')
    }

    // Attach the user and accessToken to Hono context
    c.set('user', result.user)
    c.set('accessToken', result.accessToken)

    // Call next()
    await next()
  }
}

/**
 * Middleware that sets user context if a session exists but always calls next().
 */
export function optionalMiddleware<TUser extends object = Record<string, unknown>>(
  config: ResolvedBezzieConfig<TUser>,
  cache: DiscoveryCache
): MiddlewareHandler<OptionalEnv<TUser>> {
  return async (c, next) => {
    const result = await authenticate(c, config, cache)

    if (result.type === 'authenticated') {
      // Attach the user and accessToken to Hono context
      c.set('user', result.user)
      c.set('accessToken', result.accessToken)
    }

    // Always call next()
    await next()
  }
}
