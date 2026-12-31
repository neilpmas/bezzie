import * as oauth from 'oauth4webapi'
import { DiscoveryError } from './errors.js'

/**
 * Minimal config shape that discovery needs — it only reads `issuer` and
 * `providerOverrides.tokenEndpoint`. Accepting this interface (rather than
 * `BezzieConfig`) avoids a generic parameter that has no bearing on discovery.
 */
interface DiscoveryConfig {
  issuer: string
  providerOverrides?: {
    tokenEndpoint?: string
  }
}

/** How long a discovery document is used before it is fetched again. */
export const DISCOVERY_TTL_MS = 60 * 60 * 1000
/**
 * How long past its TTL the last good document is still used when a refresh
 * fails. Discovery documents rarely change, and an IdP that can't serve one
 * usually can't issue tokens either, so this mostly keeps the parts that
 * don't need the IdP (CSP contributions, logout URLs, JWT checks against
 * cached keys) working through an outage.
 */
export const DISCOVERY_STALE_MS = 24 * 60 * 60 * 1000
/**
 * After a failed fetch, how long to wait before trying again. Until then
 * callers get the stale copy, or the same error, at once, instead of each
 * waiting out the 5 s timeout against an IdP that is down.
 */
export const DISCOVERY_RETRY_MS = 30 * 1000

export interface DiscoveryCache {
  cachedAS: oauth.AuthorizationServer | null
  cacheExpiresAt: number
  jwksCache: oauth.JWKSCacheInput
  /**
   * The fetch in progress, shared by callers that arrive while it runs. It
   * belongs to the request that started it: on Workers, if that request ends
   * first (say, the client goes away), its promise may never settle, or the
   * runtime rejects it for the others waiting on it. So it is trusted only
   * until {@link DISCOVERY_INFLIGHT_MAX_MS} after it started, and a caller
   * still waiting then, or handed the runtime's error, makes its own fetch.
   */
  inflight?: { promise: Promise<oauth.AuthorizationServer>; startedAt: number } | null
  /**
   * The last failure, and when the next fetch may be tried. Only the message
   * is kept: the error's cause can hold the provider's Response, which
   * shouldn't outlive the request that fetched it.
   */
  failure?: { message: string; failedAt: number; retryAt: number } | null
}

/** The discovery fetch times out at 5 s; a shared fetch older than this is abandoned. */
export const DISCOVERY_INFLIGHT_MAX_MS = 6 * 1000

export function createDiscoveryCache(): DiscoveryCache {
  return { cachedAS: null, cacheExpiresAt: 0, jwksCache: {}, inflight: null, failure: null }
}

function usableStale(cache: DiscoveryCache, now: number): oauth.AuthorizationServer | null {
  return cache.cachedAS && now < cache.cacheExpiresAt + DISCOVERY_STALE_MS ? cache.cachedAS : null
}

const TIMED_OUT = Symbol('timed out')

/** Waits for `promise`, but no longer than `ms`. */
async function within<T>(promise: Promise<T>, ms: number): Promise<T | typeof TIMED_OUT> {
  let timer: ReturnType<typeof setTimeout> | undefined
  try {
    return await Promise.race([
      promise,
      new Promise<typeof TIMED_OUT>((resolve) => { timer = setTimeout(() => resolve(TIMED_OUT), ms) }),
    ])
  } finally {
    if (timer !== undefined) clearTimeout(timer)
  }
}

/**
 * Returns the provider's discovery document, fetching it at most once an hour
 * per cache. Concurrent callers share one fetch. If a refresh fails, the last
 * good document is used for up to {@link DISCOVERY_STALE_MS} past its TTL, and
 * no new fetch is tried for {@link DISCOVERY_RETRY_MS}. Throws
 * {@link DiscoveryError} only when there is no usable copy: none was ever
 * fetched, or the last one is more than a day past its TTL.
 */
export async function getAuthorizationServer(
  config: DiscoveryConfig,
  cache: DiscoveryCache
): Promise<oauth.AuthorizationServer> {
  const now = Date.now()
  if (cache.cachedAS && now < cache.cacheExpiresAt) {
    return cache.cachedAS
  }
  const shared = cache.inflight
  if (shared) {
    const deadline = shared.startedAt + DISCOVERY_INFLIGHT_MAX_MS
    if (now >= shared.startedAt && now < deadline) {
      try {
        const result = await within(shared.promise, deadline - now)
        if (result !== TIMED_OUT) return result
      } catch (error) {
        // Discovery's own failures are always a DiscoveryError. Anything else
        // is the runtime saying the request that owned this fetch has ended.
        if (error instanceof DiscoveryError) throw error
      }
    }
    // Abandoned, dead, or from a clock that went backwards: fetch afresh.
    if (cache.inflight === shared) cache.inflight = null
    // `await`, or workerd reports an unhandled rejection if this fails at once.
    return await getAuthorizationServer(config, cache)
  }
  // A clock that went backwards (now < failedAt) ends the pause rather than
  // stretching it.
  if (cache.failure && now >= cache.failure.failedAt && now < cache.failure.retryAt) {
    const stale = usableStale(cache, now)
    if (stale) return stale
    throw new DiscoveryError(cache.failure.message)
  }

  const promise = fetchAuthorizationServer(config).then(
    (as) => {
      cache.cachedAS = as
      cache.cacheExpiresAt = Date.now() + DISCOVERY_TTL_MS
      cache.failure = null
      return as
    },
    (error: DiscoveryError) => {
      const failedAt = Date.now()
      cache.failure = { message: error.message, failedAt, retryAt: failedAt + DISCOVERY_RETRY_MS }
      const stale = usableStale(cache, failedAt)
      if (!stale) throw error
      console.warn(
        `Bezzie: OIDC discovery refresh failed, using the last good document (retrying in ${DISCOVERY_RETRY_MS / 1000} s):`,
        error.message
      )
      return stale
    }
  )
  const entry = { promise, startedAt: now }
  cache.inflight = entry
  try {
    return await promise
  } finally {
    if (cache.inflight === entry) cache.inflight = null
  }
}

async function fetchAuthorizationServer(config: DiscoveryConfig): Promise<oauth.AuthorizationServer> {
  let response: Response | undefined
  try {
    const issuer = new URL(config.issuer)
    response = await oauth.discoveryRequest(issuer, { signal: AbortSignal.timeout(5000) })
    const as = await oauth.processDiscoveryResponse(issuer, response)
    return config.providerOverrides?.tokenEndpoint
      ? { ...as, token_endpoint: config.providerOverrides.tokenEndpoint }
      : as
  } catch (err) {
    // A non-200 answer is rejected without its body being read: release it.
    if (response && !response.bodyUsed) {
      response.body?.cancel().catch(() => {})
    }
    throw new DiscoveryError(
      `Bezzie: OIDC discovery failed for ${config.issuer}: ${err instanceof Error ? err.message : String(err)}`,
      { cause: err }
    )
  }
}
