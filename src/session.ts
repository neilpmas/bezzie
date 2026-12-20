/**
 * Represents a user session.
 */
export interface Session<TUser extends object = Record<string, unknown>> {
  /**
   * Internal type discriminant.
   */
  _type: 'session'
  /**
   * OAuth access token.
   */
  accessToken: string
  /**
   * OAuth refresh token.
   */
  refreshToken?: string
  /**
   * OAuth ID token.
   */
  idToken?: string
  /**
   * Expiration time of the access token as a Unix timestamp (seconds).
   */
  expiresAt: number
  /**
   * Creation time of the session as a Unix timestamp (seconds).
   */
  createdAt: number
  /**
   * User information from the ID token or userinfo endpoint.
   */
  user: {
    /**
     * Unique identifier for the user.
     */
    sub: string
    /**
     * User's email address.
     */
    email?: string
  } & TUser
}

/**
 * Alias for {@link Session} intended for consumers that want to type the
 * shape of session data as it is persisted by a {@link SessionAdapter}.
 *
 * `Session<TUser>` describes the runtime session object. `StoredSession<TUser>`
 * is the same shape — the alias exists so callers can write intent-revealing
 * types like `adapter.get(id) as StoredSession<MyUser> | null`.
 */
export type StoredSession<TUser extends object = Record<string, unknown>> = Session<TUser>

/**
 * True if a value read from the adapter under a `session:` key is a session
 * bezzie can use: an allow-list, so anything else under that key (corrupt
 * JSON, a record from another app sharing the namespace) is not one.
 * @internal
 */
export function isSessionRecord<TUser extends object>(value: unknown): value is Session<TUser> {
  if (typeof value !== 'object' || value === null) return false
  const v = value as Record<string, unknown>
  const user = v.user as Record<string, unknown> | null | undefined
  return (
    v._type === 'session' &&
    typeof v.accessToken === 'string' &&
    (v.refreshToken === undefined || typeof v.refreshToken === 'string') &&
    (v.idToken === undefined || typeof v.idToken === 'string') &&
    Number.isFinite(v.createdAt) &&
    Number.isFinite(v.expiresAt) &&
    typeof user === 'object' &&
    user !== null &&
    typeof user.sub === 'string'
  )
}

export * from './adapters/index.js'
