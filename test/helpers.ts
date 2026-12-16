import type { SessionAdapter, SessionAdapterFactory } from '../src'

/**
 * Wraps an existing adapter instance as a `SessionAdapterFactory`, so a test
 * can keep a handle on the same instance to read/write it directly.
 * `TUser` only exists at the type level, so the cast has no runtime effect.
 */
export function adapterFactory<T extends object>(adapter: SessionAdapter<T>): SessionAdapterFactory {
  return <TUser extends Record<string, unknown>>() => adapter as unknown as SessionAdapter<TUser>
}

/**
 * Empties a bezzie instance's discovery cache, including a shared fetch in
 * progress and the pause after a failure, so one test's discovery result or
 * failure can't reach the next.
 */
export function resetDiscoveryCache(auth: object): void {
  const cache = (auth as { cache: import('../src/discovery').DiscoveryCache }).cache
  cache.cachedAS = null
  cache.cacheExpiresAt = 0
  cache.inflight = null
  cache.failure = null
}
