import { getAuthorizationServer, type DiscoveryCache } from './discovery.js'
import type { ResolvedBezzieConfig } from './index.js'

/**
 * CSP directive fragments the OAuth flow needs, keyed by directive name.
 * Origins only (no paths) — merge these into the app's own
 * Content-Security-Policy. Bezzie does not own the app's CSP: it has its own
 * `script-src`, `style-src`, `img-src`, nonces, and report endpoints, so this
 * returns fragments for the app to merge rather than a finished policy
 * string.
 */
export type CspContributions = Record<string, string[]>

/**
 * Returns the CSP directive fragments bezzie's OAuth flow needs, derived
 * from OIDC discovery. Reuses the existing {@link DiscoveryCache} — calling
 * this does not trigger an extra discovery round trip.
 *
 * - `form-action` — the load-bearing directive. Covers the
 *   `authorization_endpoint` origin (the redirect target of `/auth/login`)
 *   and the logout origin, `providerOverrides.logoutUrl` when set, otherwise
 *   `end_session_endpoint`. A strict `form-action 'self'` app-wide policy is
 *   a common hardening default and it breaks the login redirect without
 *   this.
 * - `connect-src` / `frame-src` — empty by default. In a correct BFF
 *   architecture, browser-side code never talks to the IdP directly (the
 *   token exchange happens server-side in the callback handler, which is
 *   not subject to the browser's CSP at all), and bezzie does not use
 *   silent-auth iframes. Returning origins here on the assumption a consumer
 *   might need them would make every consumer's CSP weaker than it needs to
 *   be for no reason.
 */
export async function cspContributions<TUser extends object = Record<string, unknown>>(
  config: ResolvedBezzieConfig<TUser>,
  cache: DiscoveryCache
): Promise<CspContributions> {
  const as = await getAuthorizationServer(config, cache)

  const formActionOrigins = new Set<string>()

  if (as.authorization_endpoint) {
    formActionOrigins.add(new URL(as.authorization_endpoint).origin)
  }

  if (config.providerOverrides?.logoutUrl) {
    formActionOrigins.add(new URL(config.providerOverrides.logoutUrl).origin)
  } else if (as.end_session_endpoint) {
    formActionOrigins.add(new URL(as.end_session_endpoint).origin)
  }

  return {
    'form-action': Array.from(formActionOrigins),
    'connect-src': [],
    'frame-src': [],
  }
}

/**
 * A Content-Security-Policy as directive name → source list, e.g.
 * `{ 'default-src': ["'self'"], 'upgrade-insecure-requests': [] }`.
 */
export type CspPolicy = Record<string, readonly string[]>

// CSP Level 3 grammar: a directive name is ALPHA / DIGIT / "-"; a source is
// VCHAR (0x21-0x7E) without ";" or ",", which would start another directive
// or policy. This also rules out whitespace, control and non-ASCII
// characters.
const DIRECTIVE_NAME = /^[A-Za-z0-9-]+$/
const SOURCE = /^[\x21-\x2b\x2d-\x3a\x3c-\x7e]+$/

const isNone = (source: string) => source.toLowerCase() === "'none'"

function readDirectives(value: unknown, argument: string): Array<[string, string[]]> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new TypeError(`Bezzie: buildCsp ${argument} must be an object of directive name to source array`)
  }
  const seen = new Set<string>()
  return Object.entries(value).map(([name, sources]): [string, string[]] => {
    if (!DIRECTIVE_NAME.test(name)) {
      throw new TypeError(`Bezzie: invalid CSP directive name in ${argument}: ${JSON.stringify(name)}`)
    }
    // Browsers keep the first of two same-named directives and ignore the
    // rest, so merging them would make the policy looser than written.
    const key = name.toLowerCase()
    if (seen.has(key)) {
      throw new TypeError(`Bezzie: duplicate CSP directive in ${argument}: ${JSON.stringify(name)}`)
    }
    seen.add(key)
    if (!Array.isArray(sources)) {
      throw new TypeError(`Bezzie: CSP directive ${name} in ${argument} must be an array of strings`)
    }
    const valid: string[] = []
    // An index loop, not forEach, so holes in a sparse array are caught.
    for (let i = 0; i < sources.length; i++) {
      const source: unknown = sources[i]
      if (typeof source !== 'string') {
        throw new TypeError(`Bezzie: CSP directive ${name} in ${argument} must be an array of strings`)
      }
      if (source === '') continue
      if (!SOURCE.test(source)) {
        throw new TypeError(`Bezzie: invalid CSP source in ${name}: ${JSON.stringify(source)}`)
      }
      valid.push(source)
    }
    return [name, valid]
  })
}

/**
 * Merges bezzie's {@link CspContributions} into the app's own policy and
 * returns the `Content-Security-Policy` header value.
 *
 * - Unions sources per directive and removes duplicates. Spreading
 *   `contributions` over the policy would instead let bezzie's empty
 *   `connect-src` replace the app's.
 * - Keeps the app's directive order, then adds directives only bezzie
 *   contributes. Directive names match case-insensitively; the app's
 *   spelling is kept.
 * - Skips empty contributions and empty-string sources, so they never add
 *   or change a directive. A policy directive with no sources is kept as a
 *   bare name (`upgrade-insecure-requests`).
 * - Drops `'none'` (any case) from a directive that has other sources,
 *   since `'none'` combined with sources is not a valid source list.
 * - Throws a `TypeError` for a value that isn't an array of strings, a
 *   directive name that isn't letters, digits and `-`, a source with
 *   whitespace, `;`, `,`, control or non-ASCII characters, or two
 *   directives in one argument whose names differ only in case.
 *
 * Pure: no discovery call, and neither argument is changed.
 *
 * @example
 * const header = buildCsp(
 *   { 'default-src': ["'self'"], 'form-action': ["'self'"] },
 *   await auth.cspContributions(),
 * )
 * c.header('Content-Security-Policy', header)
 */
export function buildCsp(policy: CspPolicy, contributions: CspPolicy = {}): string {
  const merged = new Map<string, { name: string; sources: string[] }>()

  for (const [name, sources] of readDirectives(policy, 'policy')) {
    merged.set(name.toLowerCase(), { name, sources })
  }
  for (const [name, sources] of readDirectives(contributions, 'contributions')) {
    const existing = merged.get(name.toLowerCase())
    if (existing) {
      existing.sources.push(...sources)
    } else if (sources.length > 0) {
      merged.set(name.toLowerCase(), { name, sources })
    }
  }

  return Array.from(merged.values())
    .map(({ name, sources }) => {
      const unique = [...new Set(sources)]
      const others = unique.filter((source) => !isNone(source))
      // Only 'none' (in one or more spellings): keep one.
      return [name, ...(others.length > 0 ? others : unique.slice(0, 1))].join(' ')
    })
    .join('; ')
}
