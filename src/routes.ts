import { Hono, type Context, type Next } from 'hono'
import { getCookie, setCookie, deleteCookie } from 'hono/cookie'
import * as oauth from 'oauth4webapi'
import { getAuthorizationServer, type DiscoveryCache } from './discovery.js'
import type { Session, PKCEState } from './session.js'
import type { ResolvedBezzieConfig } from './index.js'
import { adapterRateLimitStore, checkRateLimit, describeWait, getClientIp, warnNoClientIp } from './ratelimit.js'
import { isSafeRelativePath } from './redirect.js'
import { endLocalSession, revokeRefreshToken, sessionCookieName as getSessionCookieName } from './teardown.js'

// Messages for the provider errors a user can act on. A Map, not an object
// literal: `error` comes from the query string, and an object would answer
// `?error=toString` from Object.prototype.
const CALLBACK_ERROR_MESSAGES = new Map<string, string>([
  ['access_denied', 'Access was denied.'],
  ['temporarily_unavailable', 'The provider is temporarily unavailable. Please try again.'],
  ['server_error', 'The provider returned a server error.'],
])

// OIDC errors (Core 3.1.2.6) that mean the provider needs the user to
// interact, which is what a prompt=none login reports when there is no
// usable IdP session.
const INTERACTION_ERRORS = new Set([
  'login_required',
  'interaction_required',
  'consent_required',
  'account_selection_required',
])

/**
 * The `auth_error` codes a failed `/auth/callback` can send to the app. More
 * may be added in a minor release, so handle an unknown one as
 * `authentication_failed`.
 */
export type CallbackErrorCode =
  // From the provider.
  | 'access_denied'
  | 'temporarily_unavailable'
  | 'server_error'
  | 'login_required'
  | 'interaction_required'
  | 'consent_required'
  | 'account_selection_required'
  // From bezzie.
  | 'expired_state'
  | 'provider_unavailable'
  | 'login_rejected'
  | 'authentication_failed'

/**
 * The code for a provider's `error` value. It comes from the query string, so
 * anything not listed becomes `authentication_failed`: a page only ever sees
 * documented codes.
 */
function providerErrorCode(error: string): CallbackErrorCode {
  return CALLBACK_ERROR_MESSAGES.has(error) || INTERACTION_ERRORS.has(error)
    ? (error as CallbackErrorCode)
    : 'authentication_failed'
}

/**
 * Adds `auth_error=<error>` to a safe relative path, keeping its query and
 * fragment. Plain string work, not `new URL()`: URL parsing normalizes dot
 * segments, so `/.//evil.example` would come back as `//evil.example`, which
 * a browser follows off-site.
 */
function withAuthError(path: string, error: string): string {
  const hashAt = path.indexOf('#')
  const beforeHash = hashAt === -1 ? path : path.slice(0, hashAt)
  const hash = hashAt === -1 ? '' : path.slice(hashAt)
  const queryAt = beforeHash.indexOf('?')
  const pathname = queryAt === -1 ? beforeHash : beforeHash.slice(0, queryAt)
  // Drop an auth_error left over from an earlier attempt, so the page reads
  // this one rather than the first of two.
  const kept = queryAt === -1
    ? []
    : beforeHash.slice(queryAt + 1).split('&').filter((part) => part !== '' && part !== 'auth_error' && !part.startsWith('auth_error='))
  kept.push(`auth_error=${encodeURIComponent(error)}`)
  return `${pathname}?${kept.join('&')}${hash}`
}

// The longest loginParams value passed to the provider, as for returnTo.
const MAX_LOGIN_PARAM_LENGTH = 2048

export function authRoutes<TUser extends object = Record<string, unknown>>(
  config: ResolvedBezzieConfig<TUser>,
  cache: DiscoveryCache
) {
  const router = new Hono()
  const sessionStore = config.adapter
  const secure = config.secureCookies !== false
  const pkceCookieName = secure ? '__Host-pkce-csrf' : 'pkce-csrf'
  const sessionCookieName = getSessionCookieName(config)

  // Every response from this router carries either single-use OAuth flow
  // material (state, code, cookies) or a session cookie. None of it is ever
  // safe to cache or frame, and that is not a choice the consuming app gets
  // to make — so these are unconditional, with no config surface. Registered
  // first so it wraps every downstream response, including the rate-limit
  // 429 and the error-path c.text(...) returns below.
  //
  // The CSP line merges into whatever policy is already on the response
  // rather than replacing it outright — an app-wide CSP set via middleware
  // mounted before this router (the common case) must survive here, not get
  // wiped by frame-ancestors alone. frame-ancestors itself is still forced
  // to 'none' unconditionally (any existing frame-ancestors directive from
  // the app is dropped and replaced), since that's the one thing here with
  // no config surface. Note this can't defend against an app that sets its
  // own CSP via middleware wrapping *outside* this router and does so
  // unconditionally after calling next() — that runs after this middleware
  // in Hono's onion model and can still clobber it. An app merging its own
  // CSP the same way (read-then-append, not blind `.set()`) is unaffected.
  router.use('*', async (c, next) => {
    await next()
    // A request that matches no bezzie route falls through to the app's own
    // handler, which may return a Response with immutable headers (fetch(),
    // ASSETS.fetch(), Response.redirect()). Copy it before mutating, but only
    // then, so ordinary responses (and e.g. WebSocket upgrades) are untouched.
    try {
      c.res.headers.set('Cache-Control', 'no-store')
    } catch {
      c.res = new Response(c.res.body, c.res)
      c.res.headers.set('Cache-Control', 'no-store')
    }
    c.res.headers.set('X-Content-Type-Options', 'nosniff')
    c.res.headers.set('X-Frame-Options', 'DENY')

    // Several CSP headers read back as one value joined by ", " (a comma can't
    // appear inside a policy). Each is enforced on its own, so force
    // frame-ancestors 'none' into every one rather than treat the joined
    // value as a single policy, which would lose the later ones.
    const policies = (c.res.headers.get('Content-Security-Policy') ?? '')
      .split(',')
      .map((policy) =>
        policy
          .split(';')
          .map((directive) => directive.trim())
          .filter((directive) => directive.length > 0 && !/^frame-ancestors(?:\s|$)/i.test(directive))
      )
      .filter((directives) => directives.length > 0)
    if (policies.length === 0) policies.push([])
    for (const directives of policies) directives.push("frame-ancestors 'none'")
    c.res.headers.set('Content-Security-Policy', policies.map((directives) => directives.join('; ')).join(', '))
  })

  // Flood and quota protection (not brute-force protection — see README
  // security section) on /login and /callback specifically: those are the
  // routes that perform an adapter write (the PKCE state) for every
  // unauthenticated request. /logout only reads/deletes an existing session
  // and is not the DoS vector this defends against, so it is left
  // unlimited. Fails open on any counter-store error.
  if (config.rateLimit?.enabled !== false) {
    const rateLimitAmount = config.rateLimit?.limit ?? 10
    const rateLimitWindowSeconds = config.rateLimit?.windowSeconds ?? 120
    const trustProxyHeaders = config.rateLimit?.trustProxyHeaders ?? false
    const rateLimitStore = config.rateLimit?.store ?? adapterRateLimitStore(config.adapter)
    // Namespaced by limit/window so this never collides with a differently
    // configured limiter sharing the same adapter (e.g. auth.rateLimiter()
    // on the app's own routes).
    const bucketPrefix = `auth:${rateLimitAmount}:${rateLimitWindowSeconds}`

    const rateLimitMiddleware = async (c: Context, next: Next) => {
      const ip = getClientIp(c, trustProxyHeaders)
      if (!ip) {
        // No trustworthy IP to key on — skip limiting rather than lumping
        // every such client into one shared bucket (see getClientIp).
        warnNoClientIp()
        return next()
      }
      const allowed = await checkRateLimit(rateLimitStore, `${bucketPrefix}:${ip}`, rateLimitAmount, rateLimitWindowSeconds)
      if (!allowed) {
        c.header('Retry-After', String(rateLimitWindowSeconds))
        return c.text(`Too many sign-in attempts. Please wait ${describeWait(rateLimitWindowSeconds)} and try again.`, 429)
      }
      return next()
    }

    router.use(config.routes?.login ?? '/login', rateLimitMiddleware)
    router.use(config.routes?.callback ?? '/callback', rateLimitMiddleware)
  }

  router.get(config.routes?.login ?? '/login', async (c) => {
    // Discover first: if the provider is unreachable there is nothing to
    // redirect to, so don't write PKCE state or set a cookie for a login that
    // can't start. A 502, like /callback and /logout, not an unhandled throw.
    let as: oauth.AuthorizationServer
    try {
      as = await getAuthorizationServer(config, cache)
    } catch (err) {
      console.error('Bezzie: OIDC discovery failed during login:', err instanceof Error ? err.message : String(err))
      return c.text('Authentication provider unavailable', 502)
    }
    if (!as.authorization_endpoint) {
      return c.text('Missing authorization_endpoint', 500)
    }
    let authorizationUrl: URL
    try {
      authorizationUrl = new URL(as.authorization_endpoint)
    } catch {
      return c.text('Invalid authorization_endpoint', 500)
    }

    const code_verifier = oauth.generateRandomCodeVerifier()
    const code_challenge = await oauth.calculatePKCECodeChallenge(code_verifier)
    // oauth.generateRandomState() uses crypto.getRandomValues — cryptographically random,
    // not sequential or time-based. Safe to use as an anti-CSRF state value.
    const state = oauth.generateRandomState()
    const csrfToken = oauth.generateRandomState()
    // S8: OIDC nonce — bound to this login flow, verified in /callback against
    // the `nonce` claim of the returned ID token to prevent replay.
    const nonce = oauth.generateRandomState()

    // Only ever store a returnTo that would pass the redirect check in
    // /callback, so unsafe or oversized values never reach the adapter.
    const requestedReturnTo = c.req.query('returnTo')
    const returnTo = isSafeRelativePath(requestedReturnTo) ? requestedReturnTo : undefined

    // Store state, codeVerifier, csrfToken, and nonce in adapter
    await config.adapter.set(`pkce:${state}`, { _type: 'pkce', codeVerifier: code_verifier, returnTo, csrfToken, nonce } as PKCEState, config.pkceStateTtlSeconds ?? 600) // 10 minutes

    // Bind the PKCE state to the user's browser session via a short-lived cookie
    // to prevent login-CSRF (S4).
    setCookie(c, pkceCookieName, csrfToken, {
      httpOnly: true,
      secure,
      sameSite: 'Lax', // Must be Lax — Strict blocks cross-site redirects from the IdP
      path: '/',
      maxAge: config.pkceStateTtlSeconds ?? 600, // lives as long as the PKCE state it guards
    })

    authorizationUrl.searchParams.set('client_id', config.clientId)
    authorizationUrl.searchParams.set('response_type', 'code')
    authorizationUrl.searchParams.set('redirect_uri', `${config.baseUrl}${config.routes?.callback ?? '/auth/callback'}`)
    authorizationUrl.searchParams.set('scope', (config.scopes ?? ['openid', 'profile', 'email', 'offline_access']).join(' '))
    authorizationUrl.searchParams.set('state', state)
    authorizationUrl.searchParams.set('code_challenge', code_challenge)
    authorizationUrl.searchParams.set('code_challenge_method', 'S256')
    authorizationUrl.searchParams.set('nonce', nonce)
    if (config.audience) {
      authorizationUrl.searchParams.set('audience', config.audience)
    }
    // Pass through only the query parameters the app listed. createBezzie()
    // has already rejected any that bezzie sets, so none can override them.
    // Never override a parameter the provider's authorization_endpoint
    // already carries (compared case-insensitively, as some providers read
    // query names that way), and drop over-long values rather than build a
    // redirect proxies or the provider may refuse.
    const endpointParamNames = new Set(
      Array.from(new URL(as.authorization_endpoint).searchParams.keys(), (key) => key.toLowerCase())
    )
    for (const name of config.loginParams ?? []) {
      const value = c.req.query(name)
      if (value !== undefined && value.length <= MAX_LOGIN_PARAM_LENGTH && !endpointParamNames.has(name.toLowerCase())) {
        authorizationUrl.searchParams.set(name, value)
      }
    }

    if (!secure) {
      const requestUrl = new URL(c.req.url)
      if (requestUrl.hostname !== 'localhost' && requestUrl.hostname !== '127.0.0.1') {
        console.warn('Bezzie: secureCookies is disabled on a non-localhost host. This is insecure — cookies will not have the Secure flag or __Host- prefix. Do not use this in production.')
      }
    }

    return c.redirect(authorizationUrl.toString())
  })

  /**
   * Where to send the browser with `auth_error`. returnTo can be up to the
   * length limit already; if adding the error pushes it over, fall back to
   * defaultReturnTo, then to '/'. The error is always kept: a page that starts
   * logins by itself needs it to stop. Skips bezzie's own login and callback,
   * which would start another login or fail again rather than show the error.
   */
  const authErrorTarget = (c: Context, error: CallbackErrorCode, returnTo?: string): string => {
    const ownPaths = [c.req.path, config.routes?.login ?? '/auth/login']
    return [returnTo, config.defaultReturnTo]
      .filter((path): path is string =>
        isSafeRelativePath(path) && !ownPaths.includes(new URL(path, config.baseUrl).pathname))
      .map((path) => withAuthError(path, error))
      .find((path) => isSafeRelativePath(path)) ?? `/?auth_error=${error}`
  }

  /**
   * Ends a failed callback: a plain-text page, or with `redirectOnCallbackError`
   * a redirect into the app. Pass `returnTo` only once the CSRF cookie has
   * shown that this browser started the login.
   */
  const failCallback = (
    c: Context,
    page: { text: string; status: 400 | 500 | 502 },
    error: CallbackErrorCode,
    returnTo?: string
  ): Response =>
    config.redirectOnCallbackError === true
      ? c.redirect(authErrorTarget(c, error, returnTo))
      : c.text(page.text, page.status)

  router.get(config.routes?.callback ?? '/callback', async (c) => {
    const error = c.req.query('error')
    if (error) {
      // If the error answers a login this browser started (its state is
      // stored and the CSRF cookie matches), that login is over: spend its
      // PKCE state and cookie now rather than leave them for their TTL.
      // Best effort: a store error here still gives the 400 below.
      let returnTo: string | undefined
      let ownLogin = false
      const errorState = c.req.query('state')
      const cookieCsrfToken = getCookie(c, pkceCookieName)
      if (errorState && cookieCsrfToken) {
        try {
          const stored = await config.adapter.get(`pkce:${errorState}`) as PKCEState | null
          if (stored?._type === 'pkce' && stored.csrfToken && stored.csrfToken === cookieCsrfToken) {
            ownLogin = true
            returnTo = stored.returnTo
            deleteCookie(c, pkceCookieName, { path: '/', secure, httpOnly: true, sameSite: 'Lax' })
            await config.adapter.delete(`pkce:${errorState}`)
          }
        } catch (err) {
          console.error('Bezzie: could not clean up PKCE state after a callback error:', err instanceof Error ? err.message : String(err))
        }
      }
      // A silent login (prompt=none) that needs the user to interact is not a
      // failure the user should see as an error page: send them back to where
      // the login started, with the reason, so the app can offer a normal login.
      if (ownLogin && INTERACTION_ERRORS.has(error)) {
        return c.redirect(authErrorTarget(c, providerErrorCode(error), returnTo))
      }
      return failCallback(
        c,
        { text: CALLBACK_ERROR_MESSAGES.get(error) ?? 'Authentication failed.', status: 400 },
        providerErrorCode(error),
        returnTo
      )
    }
    const fail = (text: string, status: 400 | 500 | 502, error: CallbackErrorCode, returnTo?: string) =>
      failCallback(c, { text, status }, error, returnTo)
    const state = c.req.query('state')
    const code = c.req.query('code')

    if (!state || !code) {
      return fail('Missing state or code', 400, 'authentication_failed')
    }

    const stored = await config.adapter.get(`pkce:${state}`) as PKCEState
    if (!stored) {
      return fail('Invalid or expired state', 400, 'expired_state')
    }
    const { codeVerifier, returnTo, csrfToken: storedCsrfToken, nonce: storedNonce } = stored

    if (!codeVerifier || codeVerifier.length < 43) {
      return fail('Invalid PKCE state', 400, 'authentication_failed')
    }

    // Login-CSRF protection (S4): the cookie set at /login must match the
    // csrfToken stored alongside the PKCE state in KV.
    const cookieCsrfToken = getCookie(c, pkceCookieName)
    if (!cookieCsrfToken || !storedCsrfToken || cookieCsrfToken !== storedCsrfToken) {
      // `expired_state`: usually the cookie has expired (KV can return the state
      // a little past its TTL) or a newer login has replaced it.
      return fail('Invalid CSRF token', 400, 'expired_state')
    }

    await config.adapter.delete(`pkce:${state}`)

    // Clear the CSRF cookie now that it has served its purpose.
    deleteCookie(c, pkceCookieName, {
      path: '/',
      secure,
      httpOnly: true,
      sameSite: 'Lax',
    })

    // The PKCE state and CSRF cookie are already spent at this point, so a
    // failure from here on needs a clean response (the user just starts the
    // login again) rather than an unhandled exception.
    let as: oauth.AuthorizationServer
    try {
      as = await getAuthorizationServer(config, cache)
    } catch (err) {
      console.error('Bezzie: OIDC discovery failed during callback:', err instanceof Error ? err.message : String(err))
      return fail('Authentication provider unavailable', 502, 'provider_unavailable', returnTo)
    }

    const client: oauth.Client = { client_id: config.clientId }
    const clientAuth = oauth.ClientSecretPost(config.clientSecret)

    let callbackParams: URLSearchParams
    try {
      callbackParams = oauth.validateAuthResponse(
        as,
        client,
        new URL(c.req.url).searchParams,
        oauth.skipStateCheck, // bezzie validates state via KV lookup above
      )
    } catch (err) {
      console.error('Bezzie: authorization response rejected:', err instanceof Error ? err.message : String(err))
      return fail('Authentication failed', 400, 'authentication_failed', returnTo)
    }

    let response: Response
    try {
      response = await oauth.authorizationCodeGrantRequest(
        as,
        client,
        clientAuth,
        callbackParams,
        `${config.baseUrl}${config.routes?.callback ?? '/auth/callback'}`,
        codeVerifier,
        { signal: AbortSignal.timeout(5000) },
      )
    } catch (err) {
      console.error('Bezzie: token request failed:', err instanceof Error ? err.message : String(err))
      return fail('Authentication provider unavailable', 502, 'provider_unavailable', returnTo)
    }

    let result: oauth.TokenEndpointResponse
    try {
      // S8: pass expectedNonce so oauth4webapi verifies the ID token `nonce`
      // claim matches the value we sent in the authorization request.
      result = await oauth.processAuthorizationCodeResponse(as, client, response, {
        expectedNonce: storedNonce,
      })
    } catch (err) {
      if (err instanceof oauth.ResponseBodyError) {
        // Log only the OAuth error code and message: the error object's
        // `cause` can carry the whole token response.
        console.error('Bezzie: OAuth 2.0 token exchange error:', err.error, err.message)
        return fail('OAuth 2.0 error', 400, 'authentication_failed', returnTo)
      }
      // Message only: oauth4webapi puts the token response, or the ID token's
      // claims and the expected nonce, in the error's `cause`.
      console.error(
        'Bezzie: processAuthorizationCodeResponse failed (possible nonce mismatch):',
        err instanceof Error ? err.message : String(err)
      )
      // A 5xx from the token endpoint lands here too, as a malformed response.
      const reason = response.status >= 500 ? 'provider_unavailable' : 'authentication_failed'
      return fail('Invalid ID token', 400, reason, returnTo)
    }

    const { access_token, refresh_token, expires_in, id_token } = result
    const claims = oauth.getValidatedIdTokenClaims(result)

    if (!claims) {
      console.error('Bezzie: id_token missing from token response')
      return fail('Authentication failed', 500, 'authentication_failed', returnTo)
    }

    if (!refresh_token) {
      console.warn('Bezzie: refresh_token is missing from the token response. offline_access may not be enabled or supported by the provider.')
    }

    const sessionId = Array.from(crypto.getRandomValues(new Uint8Array(16)))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('')

    let mappedUser: { sub: string; email?: string } & TUser

    if (config.mapClaims) {
      try {
        const mapped = await config.mapClaims(claims)
        mappedUser = {
          ...mapped,
          sub: (claims as { sub: string }).sub,
          email: (claims as { email?: string }).email,
        } as { sub: string; email?: string } & TUser
      } catch (err) {
        // mapClaims threw — abort login, clean up
        deleteCookie(c, sessionCookieName, {
          path: '/',
          secure,
          httpOnly: true,
          sameSite: 'Lax',
        })
        console.error(
          'Bezzie: mapClaims threw, aborting login:',
          err instanceof Error ? err.message : String(err)
        )
        return fail('Login failed', 500, 'login_rejected', returnTo)
      }
    } else {
      mappedUser = {
        ...claims,
        sub: claims.sub,
        email: claims.email as string | undefined,
      } as unknown as { sub: string; email?: string } & TUser
    }

    const session: Session<TUser> = {
      _type: 'session',
      accessToken: access_token,
      refreshToken: refresh_token,
      idToken: id_token,
      expiresAt: Math.floor(Date.now() / 1000) + (expires_in || 3600),
      createdAt: Math.floor(Date.now() / 1000),
      user: mappedUser,
    }

    // Prevent session fixation (S11): if the user already had a session cookie,
    // remove its KV entry before minting a fresh session.
    const existingSessionId = getCookie(c, sessionCookieName)
    if (existingSessionId) {
      await sessionStore.delete(`session:${existingSessionId}`)
    }

    // TTL for session in KV. Set to 30 days as per bug fix 3.
    await sessionStore.set(`session:${sessionId}`, session, config.sessionTtlSeconds ?? 30 * 24 * 60 * 60)

    // The session cookie is set only after onLogin succeeds, so a failed
    // login's 500 never carries the new session id.
    if (config.onLogin) {
      try {
        await config.onLogin({
          user: session.user,
          sessionId,
          tokens: { accessToken: access_token, expiresAt: session.expiresAt },
          isNewSession: true,
          c,
        })
      } catch (err) {
        // onLogin errors bubble — abort login, clean up session
        await sessionStore.delete(`session:${sessionId}`)
        deleteCookie(c, sessionCookieName, {
          path: '/',
          secure,
          httpOnly: true,
          sameSite: 'Lax',
        })
        console.error(
          'Bezzie: onLogin hook threw, aborting login:',
          err instanceof Error ? err.message : String(err)
        )
        return fail('Login failed', 500, 'login_rejected', returnTo)
      }
    }

    // SameSite=Lax is required here: the callback 302 is the tail of a cross-site
    // navigation chain from the IdP, so browsers will not attach Strict cookies on
    // the follow-up request. Lax still protects against CSRF on unsafe methods.
    setCookie(c, sessionCookieName, sessionId, {
      httpOnly: true,
      secure,
      sameSite: 'Lax',
      path: '/',
      maxAge: config.sessionTtlSeconds ?? 30 * 24 * 60 * 60, // 30 days, matches KV session TTL
    })

    if (isSafeRelativePath(returnTo)) {
      return c.redirect(returnTo)
    }

    return c.redirect(config.defaultReturnTo ?? '/')
  })

  router.post(config.routes?.logout ?? '/logout', async (c) => {
    // Shared with auth.endSession(): delete the session, run onLogout, clear
    // the cookie. Done before anything that talks to the IdP, so a discovery
    // failure below can never leave the browser holding a live session.
    const { user, idToken, refreshToken } = await endLocalSession(c, config)

    // No live session, so nothing to revoke and no IdP session this app knows
    // of. Don't send the browser to the IdP's logout either: a cross-site
    // form POST arrives without the SameSite=Lax cookie and lands here, and
    // following it would let any site sign the user out at the IdP.
    if (!user) {
      return c.redirect('/')
    }

    let as: oauth.AuthorizationServer
    try {
      as = await getAuthorizationServer(config, cache)
    } catch (err) {
      // Signed out of this app, but the refresh token can't be revoked and the
      // IdP's own session can't be ended, so the next login on this browser
      // could sign straight back in as the same user (a risk on a shared
      // computer). Say so rather than redirecting home as if all went well.
      console.error('Bezzie: OIDC discovery failed during logout (local session cleared, IdP session not ended):', err instanceof Error ? err.message : String(err))
      return c.text(
        'You have been signed out of this app, but we could not reach your sign-in provider to sign you out there too. ' +
          'If this is a shared computer, sign out at your provider or close the browser.',
        502
      )
    }

    await revokeRefreshToken(config, as, refreshToken)

    let logoutUrl: URL
    if (config.providerOverrides?.logoutUrl) {
      logoutUrl = new URL(config.providerOverrides.logoutUrl)
      logoutUrl.searchParams.set('client_id', config.clientId)
      logoutUrl.searchParams.set('returnTo', config.baseUrl)
      if (idToken) {
        logoutUrl.searchParams.set('id_token_hint', idToken)
      }
    } else if (as.end_session_endpoint) {
      logoutUrl = new URL(as.end_session_endpoint)
      logoutUrl.searchParams.set('client_id', config.clientId)
      logoutUrl.searchParams.set('post_logout_redirect_uri', config.baseUrl)
      if (idToken) {
        logoutUrl.searchParams.set('id_token_hint', idToken)
      }
    } else {
      // If no endpoint found, we just redirect to base URL
      return c.redirect('/')
    }

    return c.redirect(logoutUrl.toString())
  })

  return router
}
