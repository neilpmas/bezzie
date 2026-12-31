import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import {
  getAuthorizationServer,
  createDiscoveryCache,
  DISCOVERY_TTL_MS,
  DISCOVERY_STALE_MS,
  DISCOVERY_RETRY_MS,
  DISCOVERY_INFLIGHT_MAX_MS,
} from '../src/discovery'
import { DiscoveryError } from '../src'
import * as oauth from 'oauth4webapi'
import type { BezzieConfig } from '../src'
import { memoryAdapter } from '../src'

vi.mock('oauth4webapi', async () => {
  const actual = await vi.importActual('oauth4webapi')
  return {
    ...actual,
    discoveryRequest: vi.fn(),
    processDiscoveryResponse: vi.fn(),
  }
})

describe('Discovery', () => {
  const issuer = 'https://test.auth0.com'
  const config: BezzieConfig = {
    issuer,
    clientId: 'test-client-id',
    clientSecret: 'test-client-secret',
    adapter: memoryAdapter(),
    baseUrl: 'https://app.test.com',
  }

  beforeEach(() => {
    vi.clearAllMocks()
  })

  it('throws a custom error if discoveryRequest fails', async () => {
    const cache = createDiscoveryCache()
    vi.mocked(oauth.discoveryRequest).mockRejectedValue(new Error('Network error'))

    await expect(getAuthorizationServer(config, cache)).rejects.toThrow(
      `Bezzie: OIDC discovery failed for ${issuer}: Network error`
    )
  })

  it('throws a custom error if processDiscoveryResponse fails', async () => {
    const cache = createDiscoveryCache()
    vi.mocked(oauth.discoveryRequest).mockResolvedValue({} as Response)
    vi.mocked(oauth.processDiscoveryResponse).mockRejectedValue(new Error('Invalid metadata'))

    await expect(getAuthorizationServer(config, cache)).rejects.toThrow(
      `Bezzie: OIDC discovery failed for ${issuer}: Invalid metadata`
    )
  })

  it('handles non-Error objects in catch block', async () => {
    const cache = createDiscoveryCache()
    vi.mocked(oauth.discoveryRequest).mockRejectedValue('something went wrong')

    await expect(getAuthorizationServer(config, cache)).rejects.toThrow(
      `Bezzie: OIDC discovery failed for ${issuer}: something went wrong`
    )
  })

  describe('caching through an outage', () => {
    const as = (n: number) => ({ issuer: `${issuer}/`, token_endpoint: `${issuer}/token-${n}` }) as oauth.AuthorizationServer
    let now: number
    let warn: ReturnType<typeof vi.spyOn>

    beforeEach(() => {
      now = 1_000_000_000_000
      vi.spyOn(Date, 'now').mockImplementation(() => now)
      warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
      vi.mocked(oauth.discoveryRequest).mockResolvedValue({} as Response)
    })

    afterEach(() => {
      vi.restoreAllMocks()
    })

    it('shares one fetch between concurrent callers', async () => {
      const cache = createDiscoveryCache()
      let resolve!: (v: oauth.AuthorizationServer) => void
      vi.mocked(oauth.processDiscoveryResponse).mockReturnValue(new Promise((r) => { resolve = r }))

      const calls = Array.from({ length: 5 }, () => getAuthorizationServer(config, cache))
      resolve(as(1))
      const results = await Promise.all(calls)

      expect(oauth.discoveryRequest).toHaveBeenCalledTimes(1)
      expect(new Set(results).size).toBe(1)
      expect(results[0]).toEqual(as(1))
      expect(cache.inflight).toBeNull()
    })

    it('concurrent callers share a failure too, with nothing cached', async () => {
      const cache = createDiscoveryCache()
      vi.mocked(oauth.discoveryRequest).mockRejectedValue(new Error('down'))

      const results = await Promise.allSettled(Array.from({ length: 3 }, () => getAuthorizationServer(config, cache)))

      expect(oauth.discoveryRequest).toHaveBeenCalledTimes(1)
      expect(results.every((r) => r.status === 'rejected' && r.reason instanceof DiscoveryError)).toBe(true)
    })

    it('uses the last good document when a refresh fails, and logs it', async () => {
      const cache = createDiscoveryCache()
      vi.mocked(oauth.processDiscoveryResponse).mockResolvedValueOnce(as(1))
      expect(await getAuthorizationServer(config, cache)).toEqual(as(1))

      now += DISCOVERY_TTL_MS + 1
      vi.mocked(oauth.discoveryRequest).mockRejectedValueOnce(new Error('down'))
      expect(await getAuthorizationServer(config, cache)).toEqual(as(1))

      expect(oauth.discoveryRequest).toHaveBeenCalledTimes(2)
      expect(warn).toHaveBeenCalledTimes(1)
      expect(String(warn.mock.calls[0][0])).toContain('using the last good document')
    })

    it('waits before retrying after a failure, serving the stale copy meanwhile', async () => {
      const cache = createDiscoveryCache()
      vi.mocked(oauth.processDiscoveryResponse).mockResolvedValueOnce(as(1))
      await getAuthorizationServer(config, cache)
      now += DISCOVERY_TTL_MS + 1
      vi.mocked(oauth.discoveryRequest).mockRejectedValueOnce(new Error('down'))
      await getAuthorizationServer(config, cache)

      now += DISCOVERY_RETRY_MS - 1
      expect(await getAuthorizationServer(config, cache)).toEqual(as(1))
      expect(oauth.discoveryRequest).toHaveBeenCalledTimes(2)

      now += 1
      vi.mocked(oauth.processDiscoveryResponse).mockResolvedValueOnce(as(2))
      expect(await getAuthorizationServer(config, cache)).toEqual(as(2))
      expect(oauth.discoveryRequest).toHaveBeenCalledTimes(3)
      expect(cache.failure).toBeNull()
    })

    it('with nothing cached, throws a new error with the same message until the retry time, then tries again', async () => {
      const cache = createDiscoveryCache()
      vi.mocked(oauth.discoveryRequest).mockRejectedValueOnce(new Error('down'))
      const first = await getAuthorizationServer(config, cache).catch((e: unknown) => e)
      expect(first).toBeInstanceOf(DiscoveryError)

      now += DISCOVERY_RETRY_MS - 1
      const second = await getAuthorizationServer(config, cache).catch((e: unknown) => e)
      expect(second).toBeInstanceOf(DiscoveryError)
      expect(second).not.toBe(first)
      expect((second as Error).message).toBe((first as Error).message)
      // Nothing from the first request's failure (its cause chain) is kept.
      expect((second as Error).cause).toBeUndefined()
      expect(oauth.discoveryRequest).toHaveBeenCalledTimes(1)

      now += 1
      vi.mocked(oauth.processDiscoveryResponse).mockResolvedValueOnce(as(1))
      expect(await getAuthorizationServer(config, cache)).toEqual(as(1))
      expect(oauth.discoveryRequest).toHaveBeenCalledTimes(2)
    })

    it('a clock that goes backwards ends the retry pause instead of stretching it', async () => {
      const cache = createDiscoveryCache()
      vi.mocked(oauth.discoveryRequest).mockRejectedValueOnce(new Error('down'))
      await getAuthorizationServer(config, cache).catch(() => {})

      now -= 60 * 60 * 1000
      vi.mocked(oauth.processDiscoveryResponse).mockResolvedValueOnce(as(1))
      expect(await getAuthorizationServer(config, cache)).toEqual(as(1))
      expect(oauth.discoveryRequest).toHaveBeenCalledTimes(2)
    })

    it('stops using the stale copy once it is too old', async () => {
      const cache = createDiscoveryCache()
      vi.mocked(oauth.processDiscoveryResponse).mockResolvedValueOnce(as(1))
      await getAuthorizationServer(config, cache)

      now += DISCOVERY_TTL_MS + DISCOVERY_STALE_MS
      vi.mocked(oauth.discoveryRequest).mockRejectedValueOnce(new Error('down'))
      await expect(getAuthorizationServer(config, cache)).rejects.toBeInstanceOf(DiscoveryError)
      expect(warn).not.toHaveBeenCalled()
    })

    it('keeps the token endpoint override on a refreshed document', async () => {
      const cache = createDiscoveryCache()
      const overridden = { ...config, providerOverrides: { tokenEndpoint: 'https://override.example/token' } }
      vi.mocked(oauth.processDiscoveryResponse).mockResolvedValueOnce(as(1)).mockResolvedValueOnce(as(2))
      expect((await getAuthorizationServer(overridden, cache)).token_endpoint).toBe('https://override.example/token')

      now += DISCOVERY_TTL_MS + 1
      const refreshed = await getAuthorizationServer(overridden, cache)
      expect(oauth.discoveryRequest).toHaveBeenCalledTimes(2)
      expect(refreshed.token_endpoint).toBe('https://override.example/token')
    })

    it('concurrent callers during a failed refresh all get the stale copy, with one warning', async () => {
      const cache = createDiscoveryCache()
      vi.mocked(oauth.processDiscoveryResponse).mockResolvedValueOnce(as(1))
      await getAuthorizationServer(config, cache)
      now += DISCOVERY_TTL_MS + 1
      vi.mocked(oauth.discoveryRequest).mockRejectedValueOnce(new Error('down'))

      const results = await Promise.all(Array.from({ length: 4 }, () => getAuthorizationServer(config, cache)))
      expect(results.every((r) => r === results[0])).toBe(true)
      expect(results[0]).toEqual(as(1))
      expect(oauth.discoveryRequest).toHaveBeenCalledTimes(2)
      expect(warn).toHaveBeenCalledTimes(1)
      expect(cache.inflight).toBeNull()
    })

    it('a failed refresh does not extend the stale window', async () => {
      const cache = createDiscoveryCache()
      vi.mocked(oauth.processDiscoveryResponse).mockResolvedValueOnce(as(1))
      await getAuthorizationServer(config, cache)
      const expiresAt = cache.cacheExpiresAt
      vi.mocked(oauth.discoveryRequest).mockRejectedValue(new Error('down'))
      for (let i = 0; i < 3; i++) {
        now += DISCOVERY_TTL_MS
        await getAuthorizationServer(config, cache)
      }
      expect(cache.cacheExpiresAt).toBe(expiresAt)
    })

    it('abandons a shared fetch that has not settled after the deadline (its request was cancelled)', async () => {
      const cache = createDiscoveryCache()
      // The first caller's fetch never settles, as when its request is torn down.
      vi.mocked(oauth.discoveryRequest).mockReturnValueOnce(new Promise<Response>(() => {}))
      void getAuthorizationServer(config, cache)
      await Promise.resolve()
      expect(cache.inflight).not.toBeNull()

      now += DISCOVERY_INFLIGHT_MAX_MS
      vi.mocked(oauth.processDiscoveryResponse).mockResolvedValueOnce(as(1))
      expect(await getAuthorizationServer(config, cache)).toEqual(as(1))
      expect(oauth.discoveryRequest).toHaveBeenCalledTimes(2)
    })

    it('a caller waiting on a shared fetch stops waiting at the deadline and fetches itself', async () => {
      vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
      try {
        const cache = createDiscoveryCache()
        vi.mocked(oauth.discoveryRequest).mockReturnValueOnce(new Promise<Response>(() => {}))
        void getAuthorizationServer(config, cache)
        await Promise.resolve()

        vi.mocked(oauth.processDiscoveryResponse).mockResolvedValueOnce(as(1))
        const follower = getAuthorizationServer(config, cache)
        await vi.advanceTimersByTimeAsync(DISCOVERY_INFLIGHT_MAX_MS)
        expect(await follower).toEqual(as(1))
        expect(oauth.discoveryRequest).toHaveBeenCalledTimes(2)
      } finally {
        vi.useRealTimers()
      }
    })

    // On Workers, a request waiting on another request's promise is rejected by
    // the runtime, with an error of its own, when that other request ends first.
    const crossRequestError = () =>
      new Error('This promise was created by a request that has since ended, so it can never settle.')

    it('fetches itself when the shared fetch rejects because its request ended', async () => {
      const cache = createDiscoveryCache()
      cache.inflight = { promise: Promise.reject(crossRequestError()), startedAt: now }
      vi.mocked(oauth.processDiscoveryResponse).mockResolvedValueOnce(as(1))

      expect(await getAuthorizationServer(config, cache)).toEqual(as(1))
      expect(oauth.discoveryRequest).toHaveBeenCalledTimes(1)
      expect(cache.inflight).toBeNull()
      expect(cache.failure).toBeNull()
    })

    it('callers left waiting on a dead shared fetch share one new fetch', async () => {
      const cache = createDiscoveryCache()
      let kill!: (error: Error) => void
      cache.inflight = { promise: new Promise((_, reject) => { kill = reject }), startedAt: now }
      vi.mocked(oauth.processDiscoveryResponse).mockResolvedValueOnce(as(1))

      const waiting = Promise.all(Array.from({ length: 5 }, () => getAuthorizationServer(config, cache)))
      kill(crossRequestError())

      expect(await waiting).toEqual(Array.from({ length: 5 }, () => as(1)))
      expect(oauth.discoveryRequest).toHaveBeenCalledTimes(1)
      expect(cache.inflight).toBeNull()
    })

    it('throws a DiscoveryError when the fetch that replaces a dead one fails too', async () => {
      const cache = createDiscoveryCache()
      cache.inflight = { promise: Promise.reject(crossRequestError()), startedAt: now }
      vi.mocked(oauth.discoveryRequest).mockRejectedValueOnce(new Error('down'))

      await expect(getAuthorizationServer(config, cache)).rejects.toBeInstanceOf(DiscoveryError)
      expect(oauth.discoveryRequest).toHaveBeenCalledTimes(1)
      expect(cache.inflight).toBeNull()
    })

    it('serves the stale copy when a refresh dies with its request and the retry fails too', async () => {
      const cache = createDiscoveryCache()
      vi.mocked(oauth.processDiscoveryResponse).mockResolvedValueOnce(as(1))
      await getAuthorizationServer(config, cache)

      now += DISCOVERY_TTL_MS + 1
      cache.inflight = { promise: Promise.reject(crossRequestError()), startedAt: now }
      vi.mocked(oauth.discoveryRequest).mockRejectedValueOnce(new Error('down'))

      expect(await getAuthorizationServer(config, cache)).toEqual(as(1))
      expect(oauth.discoveryRequest).toHaveBeenCalledTimes(2)
      expect(cache.failure).not.toBeNull()
      expect(warn).toHaveBeenCalledTimes(1)
    })

    it('leaves no unhandled rejection when the retry fails at once', async () => {
      const cache = createDiscoveryCache()
      let kill!: (error: Error) => void
      cache.inflight = { promise: new Promise((_, reject) => { kill = reject }), startedAt: now }
      const waiting = getAuthorizationServer(config, cache).catch((error: unknown) => error)

      // Another caller gives up on the shared fetch first, and its own fails.
      now += DISCOVERY_INFLIGHT_MAX_MS
      vi.mocked(oauth.discoveryRequest).mockRejectedValueOnce(new Error('down'))
      await expect(getAuthorizationServer(config, cache)).rejects.toBeInstanceOf(DiscoveryError)

      const unhandled: unknown[] = []
      const onUnhandled = (event: PromiseRejectionEvent) => {
        event.preventDefault()
        unhandled.push(event.reason)
      }
      globalThis.addEventListener('unhandledrejection', onUnhandled)
      try {
        kill(crossRequestError())
        expect(await waiting).toBeInstanceOf(DiscoveryError)
        await new Promise((resolve) => setTimeout(resolve, 0))
      } finally {
        globalThis.removeEventListener('unhandledrejection', onUnhandled)
      }
      expect(unhandled).toEqual([])
    })

    it('passes on a DiscoveryError from the shared fetch without fetching again', async () => {
      const cache = createDiscoveryCache()
      const error = new DiscoveryError('down')
      cache.inflight = { promise: Promise.reject(error), startedAt: now }

      await expect(getAuthorizationServer(config, cache)).rejects.toBe(error)
      expect(oauth.discoveryRequest).not.toHaveBeenCalled()
    })

    it('cancels the unread body of a failed (non-200) discovery response', async () => {
      const cache = createDiscoveryCache()
      const response = new Response('<h1>503</h1>', { status: 503 })
      vi.mocked(oauth.discoveryRequest).mockResolvedValueOnce(response)
      vi.mocked(oauth.processDiscoveryResponse).mockRejectedValueOnce(new Error('unexpected HTTP status'))

      await expect(getAuthorizationServer(config, cache)).rejects.toBeInstanceOf(DiscoveryError)
      // A cancelled body can no longer be read.
      await expect(response.text()).rejects.toThrow()
    })

    it('an invalid issuer is a DiscoveryError, not a TypeError', async () => {
      const cache = createDiscoveryCache()
      await expect(getAuthorizationServer({ ...config, issuer: 'not a url' }, cache)).rejects.toBeInstanceOf(DiscoveryError)
    })
  })
})
