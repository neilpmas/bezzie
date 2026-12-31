# Bezzie

**Your BFF's BFF.** OAuth for Cloudflare Workers + Hono, done the safe way.

If you followed Auth0's SPA guide, your access token lives in the browser — in memory, in a Web Worker, or in localStorage. Any script that runs on your page can reach it. That's not a criticism of Auth0; it's just the default SPA pattern, and it's the one OAuth 2.0 for Browser-Based Applications ([RFC 10017](https://www.rfc-editor.org/rfc/rfc10017), part of BCP 212) now recommends against.

Bezzie moves the OAuth flow into your Cloudflare Worker. Tokens stay server-side in KV. The browser gets an `HttpOnly; Secure; SameSite=Lax` session cookie — unreadable by JavaScript, unavailable to XSS. Your frontend code gets simpler, not more complicated.

```typescript
app.route('/auth', auth.routes())       // login, callback, logout
app.use('/api/*', auth.middleware())    // protect routes — user available as c.var.user
```

[![npm version](https://img.shields.io/npm/v/bezzie)](https://www.npmjs.com/package/bezzie)
[![npm downloads](https://img.shields.io/npm/dw/bezzie)](https://www.npmjs.com/package/bezzie)
[![license](https://img.shields.io/npm/l/bezzie)](https://github.com/neilpmas/bezzie/blob/main/LICENSE)
[![GitHub](https://img.shields.io/badge/github-neilpmas%2Fbezzie-blue)](https://github.com/neilpmas/bezzie)

---

## Get started in 5 minutes

**1. Install:**
```sh
npm install bezzie
```

**2. Add a KV namespace to `wrangler.toml`:**
```toml
[[kv_namespaces]]
binding = "SESSION_KV"
id = "<your-kv-namespace-id>"
```

**3. Add your client secret:**
```sh
wrangler secret put AUTH0_CLIENT_SECRET
```

**4. Wire it up:**
```typescript
import { createBezzie, providers, cloudflareKVAdapter } from 'bezzie'

const auth = createBezzie({
  ...providers.auth0('your-tenant.auth0.com'),
  clientId: 'xxx',
  clientSecret: env.AUTH0_CLIENT_SECRET,
  adapter: cloudflareKVAdapter(env.SESSION_KV),
  baseUrl: 'https://app.yourproject.com',
})

app.route('/auth', auth.routes())
app.use('/api/*', auth.middleware())
```

**5. Protect a route:**
```typescript
app.get('/api/me', (c) => c.json(c.var.user))
```

Done. Your app now has RFC 10017-aligned BFF auth.

---

## Demo

See the full BFF flow in action: [bezzie-demo.neilmason.dev](https://bezzie-demo.neilmason.dev)

Source: [github.com/neilpmas/bezzie-demo](https://github.com/neilpmas/bezzie-demo)

---

## Why

There's no open source library for this specific combination (BFF OAuth on Cloudflare Workers). The closest alternatives are Duende BFF (.NET) and `@auth0/nextjs-auth0` — both tied to specific frameworks and neither running at the edge.

Your frontend can be any SPA. The BFF layer is a Hono app: `hono` is a required peer dependency, 4.13.16 or later or any 5.x, and the test suite runs against both majors. Bezzie is Workers-native and ships with adapters for Cloudflare KV, Redis (including Upstash), and in-memory storage. The test suite runs only on Cloudflare Workers. CI also installs the packed package into a plain Node project, type-checks it there without Cloudflare's types, makes one request through it, and loads it with `require()` from CommonJS (Node 22 or later), so it loads on Node; full runs on Node and Bun aren't tested.

---

## Usage

```typescript
import { createBezzie, providers, cloudflareKVAdapter } from 'bezzie'

const auth = createBezzie({
  ...providers.auth0('your-tenant.auth0.com'),
  clientId: 'xxx',
  clientSecret: env.AUTH0_CLIENT_SECRET,
  audience: 'https://api.yourproject.com',
  adapter: cloudflareKVAdapter(env.SESSION_KV),
  baseUrl: 'https://app.yourproject.com',
})

// Mount auth routes
app.route('/auth', auth.routes())

// Protect API routes
app.use('/api/*', auth.middleware())
```

This gives you:

| Route | Description |
|---|---|
| `GET /auth/login` | Redirects to provider, initiates Authorization Code + PKCE flow. Supports `?returnTo=/path` query param for post-login redirect; falls back to `defaultReturnTo` (default `/`). Passes through any query parameters listed in `loginParams`. |
| `GET /auth/callback` | Exchanges code for tokens, stores session in KV, sets cookie. A failed sign-in ends on a plain error page, or back in your app with [`redirectOnCallbackError`](#when-a-sign-in-fails). |
| `POST /auth/logout` | Clears session, clears cookie, revokes the refresh token, redirects to provider logout. If the provider can't be reached, the local session is still cleared and it returns a 502 explaining that the user is still signed in at the provider. With no live session it redirects to `/` without contacting the provider (clearing the cookie if one was sent). So a user whose session here has already ended, for example after the 90-day limit, isn't signed out at the provider by this: on a shared computer, signing in again may not ask for a password. |

---

## Passing Parameters to the Provider

To send provider options with the sign-in redirect, list them in `loginParams`. `/auth/login` then copies those query parameters onto the authorization URL; anything not listed is ignored. For example, a "Create an account" button that opens Auth0's sign-up screen:

```typescript
const auth = createBezzie({
  ...providers.auth0('your-tenant.auth0.com'),
  // ...
  loginParams: ['screen_hint', 'prompt', 'login_hint'],
})
```

```html
<a href="/auth/login?screen_hint=signup&returnTo=/welcome">Create an account</a>
<a href="/auth/login?prompt=select_account">Switch account</a>
```

Values are passed as given (the first one, if repeated, up to 2048 characters) and checked by the provider; `returnTo` works as before. A parameter already on the provider's authorization URL is never overridden, whatever its case. Names are letters, digits, `_`, `.` and `-`. The query on `/auth/login` must use the name exactly as listed; the reserved-name and duplicate checks ignore case.

**You list names, not values.** The values come from the browser, and anyone can send a link that sets them. So:
- Listing `prompt` also allows `prompt=none`, a silent login. If the user is signed in at the provider it works like any login. If not, the provider answers `login_required` (or `interaction_required`, `consent_required`, `account_selection_required`), and `/auth/callback` sends the browser back to the login's `returnTo` (or `defaultReturnTo`) with `?auth_error=<code>` added, so the page can offer a normal sign-in. Any other provider error is a plain 400 page, unless you set [`redirectOnCallbackError`](#when-a-sign-in-fails).
- Bezzie doesn't check what parameters like `organization`, `connection`, `idp`, `kc_idp_hint`, `hd`, `acr_values` or `kc_action` did. If you list one, check the matching claim (`org_id`, `hd`, `acr`) in `mapClaims`, or restrict it at the provider.

Parameters that would change the client, the redirect, the PKCE, state or DPoP binding, what tokens or claims are issued, or the request as a whole can't be listed, and `createBezzie()` throws a `ConfigError` if you try: `client_id`, `client_secret`, `redirect_uri`, `response_type`, `response_mode`, `scope`, `state`, `nonce`, `code_challenge`, `code_challenge_method`, `dpop_jkt`, `audience`, `resource`, `claims`, `authorization_details`, `include_granted_scopes`, `request`, `request_uri`, `registration`, `sessionToken` (Okta), `max_age`, `id_token_hint` and `returnTo`. Use `scopes` and `audience` in the config for those. `max_age` is reserved because bezzie doesn't verify `auth_time`, so a browser-supplied value would only look like a check.

## When a sign-in fails

By default a sign-in that fails at `/auth/callback` ends on a plain-text error page: someone who cancels at the provider sees only "Access was denied." To bring them back to your app instead:

```ts
createBezzie({
  // ...
  redirectOnCallbackError: true,
})
```

The browser is then redirected with `auth_error=<code>` added to the query. If this browser started the login, it goes to that login's `returnTo`. Without one, or if bezzie can't tell (the login expired, or was started in another browser), it goes to `defaultReturnTo`, or `/`. It never goes to bezzie's own login or callback route.

| `auth_error` | Meaning |
|---|---|
| `access_denied` | The user cancelled, or the provider refused them |
| `login_required`, `interaction_required`, `consent_required`, `account_selection_required` | A silent login (`prompt=none`) needs the user. These redirect even with the option off, if this browser started the login |
| `temporarily_unavailable`, `server_error` | The provider reported a problem on its side |
| `provider_unavailable` | Bezzie couldn't reach the provider, or it answered with a server error |
| `expired_state` | The login can't be finished in this browser any more: it took longer than `pkceStateTtlSeconds`, a newer login replaced it, it was started in another browser, or its callback URL was opened again |
| `login_rejected` | Your `mapClaims` or `onLogin` threw. Trying again won't usually help |
| `authentication_failed` | Anything else, including any other provider error |

TypeScript apps can import the list as the `CallbackErrorCode` type. A minor release may add codes, so handle one you don't know as `authentication_failed`.

In your app:

- **Any page that starts a login by itself must check for `auth_error` first** and show a "Try again" link instead, or a login that keeps failing loops. That includes every protected page that sends signed-out users to `/auth/login?returnTo=...`.
- **Check whether the user is signed in before showing an error.** Going back to an old callback URL gives `expired_state` even with a live session.
- **Treat the code as a hint, and match it against the list.** Anyone can send a link with `?auth_error=...` in it, so never show the value itself.

Some failures are not redirected. Rate limiting still answers 429, `/auth/login` still answers 502 if it can't reach the provider, and an error thrown by your session adapter goes to your app's error handler (unless bezzie was only cleaning up after a provider error).

## Ending a Session from Your Own Route

`/auth/logout` is for a user clicking "Log out": it ends the session and redirects to the provider. Sometimes one of your own routes needs to end the session itself, with no redirect, e.g. account deletion. Until the browser posts to `/auth/logout`, the session would otherwise stay live, and a background request could recreate data for the deleted user.

Use `auth.endSession(c)`:

```typescript
app.delete('/api/account', auth.middleware(), async (c) => {
  await deleteAccount(c.var.user.sub)
  await auth.endSession(c) // delete the session, clear the cookie, revoke the refresh token
  return c.json({ deleted: true })
})
```

It deletes the session from your adapter, runs `onLogout`, and clears the session cookie, using the same cookie name as `middleware()` (including a custom `cookieName`). By default it also tries to revoke the refresh token at the provider; pass `{ revoke: false }` to skip that. It resolves to `true` if there was a session to end, is a no-op without one, and never throws if the provider is unreachable.

It does not end the provider's own sign-in session; send the user through `/auth/logout` if you need that. Return your response with `c.json()`, `c.text()` and so on rather than `new Response(...)`, so the cookie-clearing header is kept.

---

## Optional Authentication

Use `auth.optionalMiddleware()` for public pages that should show user state when logged in but not block anonymous visitors. It populates `c.var.user` and `c.var.accessToken` if a valid session exists and always calls `next()`.

```typescript
app.use('/*', auth.optionalMiddleware())
```

---

## Accessing User Identity

After `auth.middleware()` (or `auth.optionalMiddleware()` when a session exists), downstream handlers can access the user identity and the current access token via `c.var`:

```typescript
app.get('/api/me', (c) => {
  const user = c.var.user
  const token = c.var.accessToken
  return c.json({ user })
})
```

## Calling the Middleware from Your Own

To decide per request whether to require a session, call the handler from your own middleware. Pass your app's Hono env as the type argument: Hono's `Context` only accepts the exact env a handler was typed for, so any env other than exactly bezzie's needs it, including one that only adds `Bindings`.

```typescript
import type { AuthenticatedVariables } from 'bezzie'

type AppEnv = {
  Bindings: Env
  Variables: AuthenticatedVariables<MyUser> & { requestId: string }
}
const app = new Hono<AppEnv>()
const auth = createBezzie<MyUser>({ /* ... */ })
const signedIn = auth.middleware<AppEnv>()

app.use('/api/*', async (c, next) => {
  if (c.req.path === '/api/health') return next()
  return signedIn(c, next)
})
```

The env must include bezzie's variables with bezzie's types: `AuthenticatedVariables<MyUser>`, or `OptionalVariables<MyUser>` for `auth.optionalMiddleware<AppEnv>()` (keep `user` and `accessToken` optional there). Routes you skip, like `/api/health` above, are still typed as having `c.var.user`, but it isn't set: don't read it there. Mounting directly with `app.use(path, auth.middleware())` needs no type argument.

## Forwarding Upstream

The `accessToken` on the context is intended for the app to forward to an upstream service (e.g., a Spring Boot API or any other microservice), since Bezzie doesn't mutate request headers directly.

```typescript
// Headers the upstream may see. Never forward the browser's Cookie (it holds
// the session ID), Host, or an Authorization header the browser sent.
const FORWARDED_HEADERS = ['accept', 'accept-language', 'content-type']

app.all('/api/proxy/*', async (c) => {
  const url = new URL(c.req.url)
  const target = `https://api.upstream.com${url.pathname}${url.search}`

  const headers = new Headers()
  for (const name of FORWARDED_HEADERS) {
    const value = c.req.header(name)
    if (value) headers.set(name, value)
  }
  headers.set('authorization', `Bearer ${c.var.accessToken}`)

  return fetch(target, {
    method: c.req.method,
    headers,
    body: c.req.raw.body,
  })
})
```

Build the upstream request from a list of headers you choose rather than copying the browser's. Copying them all would send the session cookie to the upstream service.

---

## How It Works

### System context

```mermaid
C4Context
  title System Context — Bezzie

  Person(user, "User", "Browser application user")
  System(bezzie, "Cloudflare Worker (bezzie)", "BFF: owns the OAuth flow, issues session cookies to the browser")
  System_Ext(idp, "Identity Provider", "Auth0 / Okta / Keycloak / Google — issues tokens")
  System_Ext(upstream, "Upstream API", "Your backend — trusts Bearer tokens forwarded by the Worker")

  Rel(user, bezzie, "HTTPS requests + session cookie")
  Rel(bezzie, idp, "OIDC discovery, token exchange, token refresh")
  Rel(bezzie, upstream, "Proxied requests with Authorization: Bearer")
  Rel(idp, user, "Redirect back after login")
```

### Containers

```mermaid
C4Container
  title Container — bezzie deployment

  Person(user, "User")
  Container(spa, "React SPA", "Cloudflare Pages", "Public landing page + protected dashboard")
  Container(worker, "Cloudflare Worker", "Hono + bezzie", "BFF: auth routes + request middleware + token management")
  ContainerDb(kv, "Cloudflare KV", "KVNamespace", "Stores sessions and PKCE state")
  System_Ext(idp, "Identity Provider", "Auth0 / Okta / Keycloak")
  System_Ext(upstream, "Upstream API", "Backend services")

  Rel(user, spa, "HTTPS")
  Rel(spa, worker, "API calls + __Host-session cookie")
  Rel(worker, kv, "Session read / write / delete")
  Rel(worker, idp, "OIDC discovery + token exchange + token refresh + JWKS")
  Rel(worker, upstream, "Authorization: Bearer {accessToken}")
```

### Per-request flow

1. Browser sends request to BFF with session cookie
2. BFF looks up session in KV, retrieves access token
3. BFF validates JWT (via JWKS, using Web Crypto API)
4. If expired, BFF uses refresh token to get a new one and updates KV
5. BFF forwards request upstream with `Authorization: Bearer <token>`

---

## Adapters

Bezzie supports multiple session storage backends:

### Cloudflare KV
Recommended for production on Cloudflare Workers.
```typescript
import { cloudflareKVAdapter } from 'bezzie'
// ...
adapter: cloudflareKVAdapter(env.SESSION_KV)
```

**Write cost:** every unauthenticated `GET /login` writes one PKCE-state entry to KV. The [free tier](https://developers.cloudflare.com/kv/platform/pricing/) allows 1,000 writes/day — plan your KV usage (or upgrade tiers) with that in mind for public-facing apps. Rate limiting is on by default to bound the *burst rate* of an unauthenticated flood; it is not a hard daily cap against a sustained one — see [Security](#security) for the actual numbers and how to pair it with edge-level protection for a hard guarantee.

### Redis (Upstash)
Good for cross-region session consistency. Works with [Upstash Redis](https://upstash.com) (recommended for Cloudflare Workers) and any Redis client with `get`/`set`/`del` methods.

```typescript
import { redisAdapter } from 'bezzie'
import { Redis } from '@upstash/redis/cloudflare'

adapter: redisAdapter(new Redis({
  url: env.UPSTASH_REDIS_REST_URL,
  token: env.UPSTASH_REDIS_REST_TOKEN,
}))
```

### Memory
Useful for local development and testing. Do not use in production.
```typescript
import { memoryAdapter } from 'bezzie'
// ...
adapter: memoryAdapter()
```

---

## Configuration

| Option | Type | Default | Description |
|---|---|---|---|
| `issuer` | `string` | *required* | Your OIDC provider issuer URL (e.g. `https://tenant.auth0.com`) |
| `clientId` | `string` | *required* | OAuth client ID |
| `clientSecret` | `string` | *required* | OAuth client secret — keep in Workers secrets |
| `adapter` | `SessionAdapterFactory` | *required* | Session adapter factory (e.g. `cloudflareKVAdapter(env.SESSION_KV)`) |
| `baseUrl` | `string` | *required* | Base URL of your application (used for callback and redirects), e.g. `https://app.example.com`. No trailing slash. |
| `audience` | `string` | — | API audience identifier |
| `scopes` | `string[]` | `['openid', 'profile', 'email', 'offline_access']` | OAuth scopes to request. Replaces the default list entirely, and must include `openid`. |
| `loginParams` | `string[]` | — | Query parameters `/auth/login` passes through to the authorization URL, e.g. `['screen_hint', 'prompt', 'login_hint']`. See [Passing Parameters to the Provider](#passing-parameters-to-the-provider). |
| `routes` | `object` | `{ login: '/login', callback: '/callback', logout: '/logout' }` | Custom route paths for auth routes. See [Custom route paths](#custom-route-paths) before changing them |
| `cookieName` | `string` | `'__Host-session'` (`'session'` with `secureCookies: false`) | Name of the session cookie. Can't start with `__Host-` or `__Secure-` when `secureCookies` is `false`. |
| `secureCookies` | `boolean` | `true` | When `false`, drops the `Secure` flag and `__Host-` prefix from bezzie's default cookie names — for plain-HTTP localhost development. Never disable in production. |
| `defaultReturnTo` | `string` | `'/'` | Post-login redirect when no `?returnTo` query param is given. Must be a relative path. |
| `redirectOnCallbackError` | `boolean` | `false` | Send the browser back to the app with `?auth_error=<code>` when a sign-in fails at `/auth/callback`, instead of a plain error page. See [When a sign-in fails](#when-a-sign-in-fails). |
| `sessionTtlSeconds` | `number` | `2592000` (30 days) | Session TTL in seconds (at most 400 days), counted from login. A token refresh doesn't extend it. |
| `pkceStateTtlSeconds` | `number` | `600` (10 minutes) | How long a started login can be completed, in seconds (at most 400 days). The login's CSRF cookie lasts as long. |
| `refreshBufferSeconds` | `number` | `60` | Seconds before access token expiry to trigger a refresh |
| `validateAccessToken` | `boolean` | `true` | Whether to check the access token JWT against the IdP's JWKS. Diagnostic only: a failed check (including opaque tokens) is logged once and the session is still trusted, so your upstream APIs must validate the token themselves |
| `mapClaims` | `(claims) => TUser` | — | Map raw ID token claims to your user type. Throw to abort login. |
| `providerOverrides` | `object` | — | Hard overrides for provider values (`logoutUrl`, `tokenEndpoint`) |
| `onLogin` | `(ctx) => void` | — | Called after session is created. Throw to abort login. The session cookie is set only after it returns. |
| `onRefresh` | `(ctx) => void` | — | Called after token refresh. Errors routed to `onError`. |
| `onLogout` | `(ctx) => void` | — | Called after the session is deleted, by `/auth/logout` or `auth.endSession()`. Errors routed to `onError`. |
| `onError` | `(err, ctx) => void` | `console.error` | Handler for non-fatal hook errors. Awaited. If it throws or rejects, that is logged too: it can't fail the refresh or logout. |
| `rateLimit` | `object` | `{ enabled: true, limit: 10, windowSeconds: 120, trustProxyHeaders: false }` (+ optional `store`) | Flood/quota protection on `/login` and `/callback`. See [Security](#security). |

`createBezzie()` checks the config and throws a `ConfigError` at startup rather than failing on a later request. Beyond the required options, it rejects:
- a `baseUrl` that isn't an http(s) URL, has a query, fragment, credentials, whitespace or backslashes, or ends with a slash
- an invalid `cookieName`, or a `__Host-`/`__Secure-` one with `secureCookies: false`
- `routes` paths that aren't paths starting with `/` or that contain `?` or `#`, and a `loginPath` that isn't a relative path
- `providerOverrides` URLs that aren't https strings
- `sessionTtlSeconds` that isn't a whole number from 1 to 34,560,000 (400 days, the browser cookie limit), and `pkceStateTtlSeconds` that isn't one either (it is also the login CSRF cookie's lifetime); with the Cloudflare KV adapter, either one below 60 (KV's minimum)
- `refreshBufferSeconds` that isn't a finite number, 0 or more
- `rateLimit.limit` and `windowSeconds` that aren't whole numbers, 1 or more, unless `rateLimit.enabled` is `false` (`NaN` would silently turn rate limiting off). `auth.rateLimiter()` checks its `limit` and `windowSeconds` the same way.
- `scopes` without `openid`
- an adapter instance where a factory is expected

### Custom route paths

`routes` sets the paths inside `auth.routes()`, but bezzie also uses two of them as full URLs: `baseUrl + routes.callback` is the `redirect_uri` sent to the provider, and `routes.login` is where `auth.middleware()` redirects a session past its 90-day limit. With the usual `app.route('/auth', auth.routes())` mount these don't line up: `routes: { callback: '/cb' }` listens at `/auth/cb` but sends `redirect_uri=https://app.example.com/cb`.

So either keep the default routes under `/auth`, or mount the router at the root and give each path in full:

```typescript
const auth = createBezzie({
  // ...
  routes: { login: '/auth/signin', callback: '/auth/cb', logout: '/auth/signout' },
})
app.route('/', auth.routes())
```

Mounted at the root, the router's security headers (`Cache-Control: no-store`, `X-Frame-Options: DENY`, `frame-ancestors 'none'`; see [Response headers](#response-headers)) also apply to app routes registered after it, so register your own routes first. The exception is a catch-all such as an SPA fallback (`app.get('*', …)`): registered first, it would answer `/auth/*` before bezzie, so register it after `auth.routes()`, where it gets those headers too.

---

## Cloudflare Setup

Add a KV namespace to your `wrangler.toml`:

```toml
[[kv_namespaces]]
binding = "SESSION_KV"
id = "<your-kv-namespace-id>"
```

Add your client secret as a Workers secret:

```sh
wrangler secret put AUTH0_CLIENT_SECRET
```

---

## Security

See also [SECURITY.md](SECURITY.md) and [THREAT_MODEL.md](THREAT_MODEL.md) for the full threat model.

### Response headers

Every response from `/login`, `/callback`, and `/logout` — success and error paths alike — unconditionally carries:

```
Cache-Control: no-store
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Content-Security-Policy: frame-ancestors 'none'
```

These aren't configurable: every one of these responses carries single-use OAuth flow material or a session cookie, and none of it is ever safe to cache or frame. (Bezzie does not currently support silent-authentication-in-an-iframe flows — if that changes, frame denial on `/login` specifically may need to become configurable.)

The `Content-Security-Policy` line merges `frame-ancestors 'none'` into whatever policy your own middleware already set, rather than replacing it — if you have an app-wide CSP mounted before `auth.routes()`, it survives on these routes too. `frame-ancestors` itself is always forced to `'none'` here regardless of what you set, since that one has no config surface.

### CSP contribution helper

A consuming app that sets its own Content-Security-Policy needs to allow the OAuth redirect to the IdP — commonly `form-action`. Bezzie already knows the real endpoints from OIDC discovery, so it hands you the fragments to merge into your own policy rather than owning your CSP:

```typescript
import { buildCsp, createBezzie, DiscoveryError } from 'bezzie'

const auth = createBezzie({ /* ... */ }) // once, not per request: it holds the discovery cache

const policy = {
  'default-src': ["'self'"],
  'script-src': ["'self'"],
  'connect-src': ["'self'"], // your app's own fetch/XHR calls
  'form-action': ["'self'"], // same-origin forms, e.g. a Logout button posting to /auth/logout
}

app.use('*', async (c, next) => {
  let header: string
  try {
    // { 'form-action': ['https://tenant.auth0.com'], 'connect-src': [], 'frame-src': [] }
    header = buildCsp(policy, await auth.cspContributions())
    // default-src 'self'; script-src 'self'; connect-src 'self'; form-action 'self' https://tenant.auth0.com
  } catch (err) {
    if (!(err instanceof DiscoveryError)) throw err
    // IdP unreachable: sign-in can't work anyway, but the rest of the app can.
    console.warn('CSP: no bezzie contributions:', err.message)
    header = buildCsp(policy)
  }
  c.header('Content-Security-Policy', header)
  await next()
})
```

`buildCsp(policy, contributions)` unions the sources per directive and removes duplicates, keeping your directive order; `contributions` is optional. An empty contribution never adds or replaces anything, so bezzie's empty `connect-src` leaves yours alone (spreading `contributions` over your policy would wipe it). Empty-string sources are skipped, and a directive with no sources is kept as a bare name (`'upgrade-insecure-requests': []`). `'none'` is dropped from any directive that has other sources. It throws a `TypeError` for a value that isn't an array of strings, a source containing whitespace, `;`, `,`, control or non-ASCII characters, an invalid directive name, or two directives whose names differ only in case (browsers would ignore the second). The `CspPolicy` type describes the policy argument.

`cspContributions()` uses the instance's OIDC discovery cache, which lasts an hour per isolate: most requests make no call to the IdP, but the first request on a new isolate, and the first after the hour, wait for discovery (concurrent requests share one fetch). If a refresh fails, bezzie keeps using the last good document for up to a day and waits 30 seconds before trying again. With no document at all, such as on a new isolate during an outage, it throws a `DiscoveryError`, at once for those 30 seconds rather than after the 5-second timeout. Catch it as above rather than failing every page.

`connect-src` and `frame-src` come back empty — in a correct BFF setup, browser-side code never talks to the IdP directly (the token exchange happens server-side, in `/callback`), so there's nothing to add there by default.

**Keep `'self'` in `form-action`.** The contribution lists only the IdP's origin, because that's all bezzie knows about. A `form-action` that names only the IdP blocks your *own* same-origin forms. The classic symptom is a Logout button (`<form method="POST" action="/auth/logout">`) that appears to do nothing: the browser sends the request, receives bezzie's redirect to the IdP, and the policy stops it following. Add `'self'` as in the example above.

**Serving your pages from Workers static assets?** The policy has to reach the HTML response itself, and two things can stop it:
- `c.header(...)` only reaches responses Hono builds. A response returned straight from `env.ASSETS.fetch()` is raw, so set the header on it explicitly after `next()` (copy it with `new Response(res.body, res)` first, since its headers are immutable).
- A path that matches a real file, such as `/` serving `index.html`, is served by the asset layer without running your Worker at all. Set `run_worker_first` in `wrangler.toml` so those requests pass through it. Use an array that covers everything except your static folders, for example `run_worker_first = ["/*", "!/assets/*"]`; a bare `["/"]` makes every other path skip the Worker, which breaks `/auth/*` and your API.

**Also set `Referrer-Policy: strict-origin-when-cross-origin`** (or stricter) on your app's own responses. Bezzie can't do this for you — it never serves your HTML — but it matters here specifically: `/callback?code=...&state=...` contains a single-use authorization code, and a loose referrer policy can leak that URL to third-party subresources loaded during the redirect.

### Rate limiting on auth routes — bounds burst rate, not brute-force protection, not a hard daily cap

Every unauthenticated `GET /login` writes to your session adapter (the PKCE state). Without any limiting, a trivial unauthenticated loop against `/login` would exhaust Cloudflare KV's free-tier 1,000 writes/day in seconds. Bezzie rate-limits `/login` and `/callback` by client IP to bound that burst, on by default:

```typescript
createBezzie({
  // ...
  rateLimit: {
    enabled: true,            // default
    limit: 10,                // requests per window per IP
    windowSeconds: 120,
    trustProxyHeaders: false, // see below
  },
})
```

**Be clear-eyed about what this does and doesn't guarantee.** At the defaults, one IP sustaining exactly the allowed rate for a full day can still drive roughly 7,200 requests — and each allowed request costs up to two adapter writes (this counter, plus the PKCE state), so up to ~14,000 writes/day from a single determined source. That's still well over a 1,000/day free-tier budget. What this bounds is a *burst* — the difference between "exhausted in seconds" and "would take a sustained, easily-detectable effort over hours." It is **not** a hard daily cap. For an actual guarantee, pair it with edge-level protection — [Cloudflare's own Rate Limiting rules](https://developers.cloudflare.com/waf/rate-limiting-rules/) bound the same traffic before it reaches your Worker at all, without touching your adapter's write quota.

It fails open — a counter-store error is logged and the request proceeds, because an auth library that can't authenticate anyone during a storage incident is a worse outage than the flood it defends against. A per-isolate in-memory counter sits in front of the adapter-backed one, so a flood hitting a single isolate is caught for free and never reaches your adapter's write quota.

**Counter store (`rateLimit.store`):** by default the cross-isolate counters live in your session adapter, which is portable and needs no extra setup — but hot counters are a weak fit for eventually consistent stores like Cloudflare KV (reads are edge-cached, and a flood hammers one key). On Workers, back the limiter with Cloudflare's [Rate Limiting binding](https://developers.cloudflare.com/workers/runtime-apis/bindings/rate-limit/) instead, which is built for exactly this:

```toml
# wrangler.toml
[[ratelimits]]
name = "AUTH_RATE_LIMITER"
namespace_id = "1001"
simple = { limit = 10, period = 60 }
```

```typescript
import { createBezzie, cloudflareRateLimitStore } from 'bezzie'

createBezzie({
  // ...
  rateLimit: {
    store: cloudflareRateLimitStore(env.AUTH_RATE_LIMITER),
    limit: 10,
    windowSeconds: 60,
  },
})
```

The binding's limit and period (10 or 60 seconds) come from `wrangler.toml`, so bezzie's own `limit`/`windowSeconds` are ignored by that store. The in-memory pre-filter and the `Retry-After` header still use bezzie's values, so **set `limit` and `windowSeconds` to match the binding** (as above) or they'll contradict it. Login is keyed on client IP, which Cloudflare advises against because NAT/CGNAT users share one; size the binding's limit with that in mind. Counting is per Cloudflare location and deliberately permissive, not an accurate accounting system. Any object with a `hit(bucket, limit, windowSeconds): Promise<boolean>` method works as a store (Durable Objects, Upstash, etc.), and `auth.rateLimiter({ store })` takes one per limiter. `rateLimit.store` applies only to bezzie's own `/login` and `/callback`; `auth.rateLimiter()` keeps using the session adapter unless you pass its own `store`, so a fixed-policy binding sized for login can't silently cap your API routes.

**IP derivation and `trustProxyHeaders`:** on Cloudflare Workers, `CF-Connecting-IP` is always trusted (Cloudflare's edge sets it; a client can't forge it). On other runtimes (such as Node or Bun) it is **not** trusted by default, because a client can send that header itself — set `trustProxyHeaders: true` there if, and only if, you run behind Cloudflare or a proxy that sets it and strips client-supplied values. `X-Real-IP`/`X-Forwarded-For` are only consulted when `trustProxyHeaders: true`, under the same condition, since otherwise a client can set them itself to defeat the limiter entirely. IPv6 clients are limited by their /64 prefix, because a single subscriber or VPS normally controls a whole /64 and could otherwise rotate addresses to dodge the limit. When no trustworthy IP can be found, bezzie skips limiting for that request rather than grouping every such client into one shared bucket (which would otherwise cap your *entire app's* login rate globally).

**This is not credential-stuffing or brute-force protection.** With a hosted IdP (Auth0, Okta, Google, Keycloak), the actual password submission happens on the IdP's own login page — bezzie never sees it, and rate-limiting `/login` does nothing to slow a password-guessing attack against it. Brute-force defense is the IdP's job (e.g. Auth0 Attack Protection, Okta ThreatInsight).

The same limiter is exported for your own routes, keyed on the authenticated user (falling back to IP) rather than IP alone — identity-keying is materially stronger, since IP-only limits break down behind NAT/CGNAT. Each `rateLimiter()` call gets its own counter namespace, so mounting several with different limits never lets one's traffic count against another's:

```typescript
app.use('/api/*', auth.middleware())
app.use('/api/*', auth.rateLimiter({ limit: 100, windowSeconds: 60 }))
```

---

## Alternatives

| | Bezzie | Auth.js (NextAuth) | Lucia | Roll your own (oauth4webapi) |
|---|---|---|---|---|
| BFF pattern (tokens never in browser) | ✅ | ✅ (some adapters) | ❌ | You decide |
| Cloudflare Workers native | ✅ | ⚠️ Edge adapter | ⚠️ | ✅ |
| Hono integration | ✅ | ❌ | ❌ | ✅ |
| OIDC discovery | ✅ | ✅ | ❌ | ✅ |
| Token refresh | ✅ | ✅ | Manual | Manual |
| Pluggable session storage | ✅ (KV, Redis, Memory) | ✅ | ✅ | Manual |
| Zero Node.js deps | ✅ | ❌ | ✅ | ✅ |

---

## Stack

| Component | Choice |
|---|---|
| Runtime | Cloudflare Workers |
| Router | Hono |
| OAuth | `oauth4webapi` (spec-compliant, no Node.js deps) |
| Session storage | Cloudflare KV, Redis (including Upstash) or in-memory, via pluggable adapters |

---

## Status

Stable. The current release is on [npm](https://www.npmjs.com/package/bezzie) (see the version badge at the top).

---

## Changelog

See [CHANGELOG.md](CHANGELOG.md) for release history.

---

## License

MIT
