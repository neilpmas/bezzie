import { ConfigError } from './errors.js'
import { isSafeRelativePath } from './redirect.js'
import type { BezzieConfig } from './index.js'

// RFC 6265 cookie-name: an RFC 7230 token. Same set Hono's setCookie accepts.
const COOKIE_NAME = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/

// Browsers cap a cookie's Max-Age at 400 days, and Hono's setCookie throws
// above it, which would turn every /callback (session cookie) or /login
// (CSRF cookie) into a 500.
const MAX_COOKIE_SECONDS = 400 * 24 * 60 * 60
// Workers KV rejects a TTL that doesn't fit in a signed 32-bit integer.
const MAX_TTL_SECONDS = 2_147_483_647

function fail(message: string): never {
  throw new ConfigError('config_invalid', `Bezzie: ${message}`)
}

/**
 * Checks the parts of the config that would otherwise fail later, at request
 * time, or not visibly at all (a NaN window turns rate limiting off). Each one
 * needs a misconfiguration, so failing at startup costs a correct app nothing.
 */
export function checkConfig<TUser extends object>(config: BezzieConfig<TUser>): void {
  if (typeof config.adapter !== 'function') {
    fail('adapter must be an adapter factory such as memoryAdapter() or cloudflareKVAdapter(env.KV), not an adapter instance')
  }
  for (const key of ['routes', 'providerOverrides', 'rateLimit'] as const) {
    const value: unknown = config[key]
    if (value !== undefined && value !== null && typeof value !== 'object') {
      fail(`${key} must be an object`)
    }
  }

  checkIssuer(config.issuer)
  checkBaseUrl(config.baseUrl)
  checkCookieName(config.cookieName, config.secureCookies !== false)
  checkPaths(config)

  for (const key of ['logoutUrl', 'tokenEndpoint'] as const) {
    const value = config.providerOverrides?.[key]
    if (value !== undefined) checkHttpsUrl(`providerOverrides.${key}`, value)
  }

  wholeSeconds('sessionTtlSeconds', config.sessionTtlSeconds, MAX_COOKIE_SECONDS)
  // Also the login CSRF cookie's Max-Age, so the same 400-day cap.
  wholeSeconds('pkceStateTtlSeconds', config.pkceStateTtlSeconds, MAX_COOKIE_SECONDS)
  if (config.refreshBufferSeconds !== undefined &&
      !(Number.isFinite(config.refreshBufferSeconds) && config.refreshBufferSeconds >= 0)) {
    fail('refreshBufferSeconds must be a finite number of seconds, 0 or more')
  }
  // Only read when rate limiting is on, so a disabled block can hold anything.
  if (config.rateLimit?.enabled !== false) {
    checkRateLimitNumbers('rateLimit.', config.rateLimit?.limit, config.rateLimit?.windowSeconds)
  }

  checkScopes(config.scopes)
}

/**
 * The same checks for `auth.rateLimiter()`, which an app builds at startup.
 */
/**
 * Removes trailing `/` characters. A loop rather than `replace(/\/+$/, '')`,
 * whose backtracking takes quadratic time on a long run of slashes followed
 * by anything else (CodeQL js/polynomial-redos).
 */
export function trimTrailingSlashes(value: string): string {
  let end = value.length
  while (end > 0 && value.charCodeAt(end - 1) === 47 /* '/' */) end--
  return value.slice(0, end)
}

export function checkRateLimitNumbers(prefix: string, limit: unknown, windowSeconds: unknown): void {
  // A whole number of requests: 0.5 would still let one through per window.
  wholeNumber(`${prefix}limit`, limit, Number.MAX_SAFE_INTEGER)
  // Whole seconds, because it is sent as Retry-After, and small enough to be
  // a KV TTL (1e308 overflowed the window arithmetic and disabled limiting).
  wholeSeconds(`${prefix}windowSeconds`, windowSeconds, MAX_TTL_SECONDS)
}

/**
 * KV's minimum TTL is 60 seconds. Only known once the adapter is built.
 */
export function checkKvTtls<TUser extends object>(config: BezzieConfig<TUser>): void {
  for (const key of ['sessionTtlSeconds', 'pkceStateTtlSeconds'] as const) {
    const value = config[key]
    if (value !== undefined && value < 60) {
      fail(`${key} must be at least 60 with the Cloudflare KV adapter (KV's minimum TTL)`)
    }
  }
}

function wholeSeconds(name: string, value: unknown, max: number): void {
  if (value !== undefined && !(Number.isInteger(value) && (value as number) >= 1 && (value as number) <= max)) {
    fail(`${name} must be a whole number of seconds from 1 to ${max}`)
  }
}

function wholeNumber(name: string, value: unknown, max: number): void {
  if (value !== undefined && !(Number.isInteger(value) && (value as number) >= 1 && (value as number) <= max)) {
    fail(`${name} must be a whole number, 1 or more`)
  }
}

function checkIssuer(issuer: unknown): void {
  if (typeof issuer !== 'string') fail('issuer must be a string')
  let url: URL
  try {
    url = new URL(issuer)
  } catch {
    fail('issuer must be a valid URL')
  }
  if (url.protocol !== 'https:') fail('issuer must start with https://')
}

// ASCII whitespace and control characters, which URL parsing strips or
// rewrites but string concatenation (baseUrl + callback path) keeps.
// eslint-disable-next-line no-control-regex
const UNSAFE_URL_CHARS = /[\u0000- \u007f\\]/

function checkBaseUrl(baseUrl: unknown): void {
  if (typeof baseUrl !== 'string') fail('baseUrl must be a string such as https://app.example.com')
  let url: URL
  try {
    url = new URL(baseUrl)
  } catch {
    fail('baseUrl must be an absolute URL such as https://app.example.com')
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    fail('baseUrl must be an http:// or https:// URL')
  }
  // bezzie appends paths to baseUrl as a string, so check the string itself:
  // URL parsing drops an empty "?" or "#" and stray whitespace.
  // (An empty "user:@" has no username or password once parsed.)
  if (baseUrl.includes('?') || baseUrl.includes('#') || UNSAFE_URL_CHARS.test(baseUrl) ||
      url.username || url.password || /^[a-z][a-z0-9+.-]*:\/\/[^/]*@/i.test(baseUrl)) {
    fail('baseUrl must not have a query, fragment, credentials, whitespace or backslashes')
  }
  // A trailing slash would make the redirect URI https://app.example.com//auth/callback.
  if (baseUrl.endsWith('/')) {
    fail(`baseUrl must not end with a slash: use ${JSON.stringify(trimTrailingSlashes(baseUrl))}`)
  }
}

function checkCookieName(name: unknown, secure: boolean): void {
  if (name === undefined) return
  if (typeof name !== 'string' || !COOKIE_NAME.test(name)) {
    fail(`cookieName ${JSON.stringify(name)} is not a valid cookie name (letters, digits and !#$%&'*+.^_\`|~- only)`)
  }
  // Browsers drop these prefixed cookies without the Secure flag, which
  // secureCookies: false removes, so the session would never come back.
  if (!secure && /^__(host|secure)-/i.test(name)) {
    fail(`cookieName ${name} needs the Secure flag, but secureCookies is false: drop the prefix for local HTTP development`)
  }
}

function checkPaths<TUser extends object>(config: BezzieConfig<TUser>): void {
  // Registered as Hono routes and, for callback, sent in the redirect URI:
  // a "?" or "#" would never match a request (and a fragment isn't allowed
  // in a redirect URI).
  for (const key of ['login', 'callback', 'logout'] as const) {
    const value: unknown = config.routes?.[key]
    if (value !== undefined && (!isSafeRelativePath(value) || value.includes('?') || value.includes('#'))) {
      fail(`routes.${key} must be a path starting with / (not //), with no query, fragment, backslashes or control characters`)
    }
  }
  // Where middleware() redirects a session past its 90-day limit, so an
  // absolute URL here would send users to another site.
  if (config.loginPath !== undefined && !isSafeRelativePath(config.loginPath)) {
    fail('loginPath must be a path starting with / (not //), with no backslashes or control characters')
  }
}

function checkHttpsUrl(name: string, value: unknown): void {
  // oauth4webapi needs a string; a URL object would pass new URL() and then
  // fail at request time.
  if (typeof value !== 'string') fail(`${name} must be a string`)
  let url: URL
  try {
    url = new URL(value)
  } catch {
    fail(`${name} must be an absolute https:// URL`)
  }
  if (url.protocol !== 'https:') {
    fail(`${name} must be an https:// URL`)
  }
}

function checkScopes(scopes: unknown): void {
  if (scopes === undefined) return
  if (!Array.isArray(scopes)) fail('scopes must be an array of strings')
  const tokens: string[] = []
  // An index loop, not .some(), so a hole in a sparse array is caught.
  for (let i = 0; i < scopes.length; i++) {
    const scope: unknown = scopes[i]
    if (typeof scope !== 'string') fail('scopes must be an array of strings')
    // The list is sent space-joined, so ['openid profile'] has always worked.
    tokens.push(...scope.split(/\s+/))
  }
  if (!tokens.includes('openid')) {
    fail("scopes must include 'openid': bezzie needs the ID token to sign the user in")
  }
}
