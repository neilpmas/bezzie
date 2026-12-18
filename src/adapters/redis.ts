import { Session } from '../session.js'
import { SessionAdapter, SessionAdapterFactory, PKCEState, RateLimitRecord } from './types.js'

export interface RedisClient {
  /**
   * Resolves to the stored string, or to the already-parsed value for clients
   * that deserialize JSON themselves (Upstash does by default).
   */
  get(key: string): Promise<unknown>
  set(key: string, value: string, options?: { ex?: number }): Promise<unknown>
  del(key: string): Promise<unknown>
}

/**
 * Redis-backed session adapter.
 *
 * Compatible with any Redis client that implements the {@link RedisClient} interface,
 * including [Upstash Redis](https://upstash.com) — the recommended choice for Cloudflare Workers
 * because it communicates over HTTP rather than TCP.
 *
 * @example
 * ```typescript
 * import { redisAdapter } from 'bezzie'
 * import { Redis } from '@upstash/redis/cloudflare'
 *
 * adapter: redisAdapter(new Redis({
 *   url: env.UPSTASH_REDIS_REST_URL,
 *   token: env.UPSTASH_REDIS_REST_TOKEN,
 * }))
 * ```
 */
export class RedisAdapter<TUser extends object = Record<string, unknown>>
  implements SessionAdapter<TUser>
{
  constructor(private redis: RedisClient) {}

  async get(sessionId: string): Promise<Session<TUser> | PKCEState | RateLimitRecord | null> {
    const stored = await this.redis.get(sessionId)
    if (stored === null || stored === undefined || stored === '') return null
    // Upstash's client parses JSON on read by default (automaticDeserialization),
    // so the value may already be an object; other clients return the string.
    const value = typeof stored === 'string' ? JSON.parse(stored) : stored
    return value as Session<TUser> | PKCEState | RateLimitRecord
  }

  async set(
    sessionId: string,
    session: Session<TUser> | PKCEState | RateLimitRecord,
    ttlSeconds: number
  ): Promise<void> {
    await this.redis.set(sessionId, JSON.stringify(session), { ex: ttlSeconds })
  }

  async delete(sessionId: string): Promise<void> {
    await this.redis.del(sessionId)
  }
}

/**
 * Creates a Redis-backed session adapter factory.
 *
 * Accepts any client that satisfies the {@link RedisClient} interface, including
 * [Upstash Redis](https://upstash.com) (`@upstash/redis/cloudflare`) — recommended for
 * Cloudflare Workers because it uses the Upstash REST API over HTTP rather than a TCP socket.
 *
 * @example
 * ```typescript
 * import { redisAdapter } from 'bezzie'
 * import { Redis } from '@upstash/redis/cloudflare'
 *
 * adapter: redisAdapter(new Redis({
 *   url: env.UPSTASH_REDIS_REST_URL,
 *   token: env.UPSTASH_REDIS_REST_TOKEN,
 * }))
 * ```
 */
export function redisAdapter(client: RedisClient): SessionAdapterFactory {
  return <TUser extends Record<string, unknown> = Record<string, unknown>>(): SessionAdapter<TUser> =>
    new RedisAdapter<TUser>(client)
}
