# Changelog

## [1.9.0](https://github.com/neilpmas/bezzie/compare/v1.8.3...v1.9.0) (2026-12-31)


### Features

* add redirectOnCallbackError to return failed sign-ins to the app ([7c511c9](https://github.com/neilpmas/bezzie/commit/7c511c9fe8d7f5b26229c17b053e7c2814e62324))
* add redirectOnCallbackError to return failed sign-ins to the app ([74eb524](https://github.com/neilpmas/bezzie/commit/74eb524eff19427ebb0bf1a376de1f56da2879e6))

## [1.8.3](https://github.com/neilpmas/bezzie/compare/v1.8.2...v1.8.3) (2026-12-31)


### Bug Fixes

* refetch discovery when the request that started it has ended ([4c9a000](https://github.com/neilpmas/bezzie/commit/4c9a0000015a9c55d758038aeac3da452956bc1b))
* refetch discovery when the request that started it has ended ([1ae545b](https://github.com/neilpmas/bezzie/commit/1ae545b7038da90a68f560bc844cd37583005421))

## [1.8.2](https://github.com/neilpmas/bezzie/compare/v1.8.1...v1.8.2) (2026-12-20)


### Bug Fixes

* harden session handling ([c085aa8](https://github.com/neilpmas/bezzie/commit/c085aa8410bc8fdf705bd3cd7d008c23190687cc))
* harden session handling ([7a83508](https://github.com/neilpmas/bezzie/commit/7a835083455f3578426d699e35d15e5efacdc2e0))
* session hardening review fixes ([b13318d](https://github.com/neilpmas/bezzie/commit/b13318d6ad6cfa9fff1b61bc9f5d907ac163bf5b))

## [1.8.1](https://github.com/neilpmas/bezzie/compare/v1.8.0...v1.8.1) (2026-12-18)


### Bug Fixes

* check the config in createBezzie() and fail at startup ([2f250de](https://github.com/neilpmas/bezzie/commit/2f250de447b77efe410b9ab36cfb47a9fb33b9c3))
* check the config in createBezzie() and fail at startup ([0379e17](https://github.com/neilpmas/bezzie/commit/0379e17f2bcf6b159100ec5612cac47ecbd9b9a8))
* make the published package load in plain Node ([0365efa](https://github.com/neilpmas/bezzie/commit/0365efa0e40001a6220b7a1d211397f494f2f586))
* make the published package load in plain Node ([42a6836](https://github.com/neilpmas/bezzie/commit/42a68362d751e015b2e91d3326d93af3e3ccc46d))
* trim trailing slashes without a regex ([a016935](https://github.com/neilpmas/bezzie/commit/a01693503e00b2b7df0c7ba07f5ac4f58cd750ae))

## [1.8.0](https://github.com/neilpmas/bezzie/compare/v1.7.0...v1.8.0) (2026-12-17)


### Features

* support Hono 5 ([312b76e](https://github.com/neilpmas/bezzie/commit/312b76eb5368eb39afc0bf3637b8acc4516ed53d))
* support Hono 5 (peer range ^4.13.16 || ^5.0.0) ([de1b146](https://github.com/neilpmas/bezzie/commit/de1b146bf08aff121418b154c381559c4df78b88)), refs [#319](https://github.com/neilpmas/bezzie/issues/319)

## [1.7.0](https://github.com/neilpmas/bezzie/compare/v1.6.0...v1.7.0) (2026-12-16)


### Features

* **callback:** clean up on provider errors, redirect prompt=none ([d032a0e](https://github.com/neilpmas/bezzie/commit/d032a0e383c67f9a7d2aa34c3c34090072665e19))


### Bug Fixes

* discovery through an IdP outage; /callback error handling and prompt=none ([8a2a01b](https://github.com/neilpmas/bezzie/commit/8a2a01b083013caa831993e1e870e5c6e7311ef6))
* **discovery:** share one fetch, keep the last good document ([c3fee74](https://github.com/neilpmas/bezzie/commit/c3fee74e28804f8625f345564387626621774aa8))

## [1.6.0](https://github.com/neilpmas/bezzie/compare/v1.5.0...v1.6.0) (2026-12-16)


### Features

* add buildCsp() to merge cspContributions() into the app's policy ([3228d87](https://github.com/neilpmas/bezzie/commit/3228d87d5b35d90fcad60b6cd1c2852b1e0d19eb))
* add buildCsp() to merge cspContributions() into the app's policy ([df0ae6d](https://github.com/neilpmas/bezzie/commit/df0ae6d926f342b22b71dd9fcfe433fc5d3443ea)), refs [#305](https://github.com/neilpmas/bezzie/issues/305)
* make middleware() generic over the app's Hono env ([cbd4f23](https://github.com/neilpmas/bezzie/commit/cbd4f23c083636f3330fbe6672c2079242433f3b))
* make middleware() generic over the app's Hono env ([e2bd03c](https://github.com/neilpmas/bezzie/commit/e2bd03cda87fdbef222243290cbf545cf13cb81e)), refs [#304](https://github.com/neilpmas/bezzie/issues/304)
* pass chosen authorization parameters through /auth/login ([e264bcc](https://github.com/neilpmas/bezzie/commit/e264bcc68af0dee803b328edfe2d72fee76de459))
* pass chosen authorization parameters through /auth/login ([1ae890b](https://github.com/neilpmas/bezzie/commit/1ae890b4ed74e275074d2190656ce7326a681c5b)), refs [#303](https://github.com/neilpmas/bezzie/issues/303)


### Bug Fixes

* address review of generic middleware env ([a3271d8](https://github.com/neilpmas/bezzie/commit/a3271d8dd11f60d66e7ffcba5bc9357563045b4b))
* **deps:** require hono ^4.13.16 ([a911279](https://github.com/neilpmas/bezzie/commit/a911279dfd09a7204f9f5299023b41bb65dbbcc6))
* keep the JWT-check warning for real failures; parse authorization_endpoint before any write ([cfa90f6](https://github.com/neilpmas/bezzie/commit/cfa90f60d21becf3af3d71f6fadf7af97c2ff5fe))
* **middleware:** keep sessions working during IdP outages; don't revive ended sessions ([85fcfd6](https://github.com/neilpmas/bezzie/commit/85fcfd6a5c604fe84fc07d7d3684afa16b6e189a))
* pre-1.6.0 review fixes (IdP outage, refresh vs logout, log hygiene, hono floor) ([f63ec0e](https://github.com/neilpmas/bezzie/commit/f63ec0e09f007d347238cc816ee74b4d503a5cda))
* **redis:** accept clients that return already-parsed values ([67fe5d8](https://github.com/neilpmas/bezzie/commit/67fe5d8b0056119809d071c182e23e0265c0ce0b))
* **routes:** no tokens in callback logs, per-policy CSP merge, discover before /login state ([1c2cab0](https://github.com/neilpmas/bezzie/commit/1c2cab05b72a7eeb21924236dedb9f5c710e7229))
* tighten loginParams after review ([f344a56](https://github.com/neilpmas/bezzie/commit/f344a56397d79df5d49ae27e2943fd6eb904cd2c))

## [1.5.0](https://github.com/neilpmas/bezzie/compare/v1.4.2...v1.5.0) (2026-11-13)


### Features

* add auth.endSession(c) and surface IdP failure on logout ([270ed61](https://github.com/neilpmas/bezzie/commit/270ed617aadeafb809ad4782dd66dba996ef0d04))
* add auth.endSession(c) and surface IdP failure on logout ([b2960f3](https://github.com/neilpmas/bezzie/commit/b2960f39437f6d50a975a334bb0cfae069718372)), closes [#259](https://github.com/neilpmas/bezzie/issues/259)


### Bug Fixes

* don't 500 when an unmatched /auth/* path falls through to an immutable response ([f24c0c4](https://github.com/neilpmas/bezzie/commit/f24c0c49b483a84c5cbcdc16fbb80228d475b3e5)), closes [#252](https://github.com/neilpmas/bezzie/issues/252)

## [1.4.2](https://github.com/neilpmas/bezzie/compare/v1.4.1...v1.4.2) (2026-10-18)


### Bug Fixes

* end expired sessions without refresh tokens and stop deleting sessions on transient refresh errors ([35f91ee](https://github.com/neilpmas/bezzie/commit/35f91ee58c708d387367b7a4a4fae8028833ebae))
* harden rate limiter client IP handling and bound in-memory counters ([789b3f1](https://github.com/neilpmas/bezzie/commit/789b3f117c2be4233177e8df192dc9e6db63ae12))
* reject backslash and control-character returnTo open redirects ([de8ba5e](https://github.com/neilpmas/bezzie/commit/de8ba5e501e84f7ff0de8dcd9077b72fb3c462f5))
* reject backslash and control-character returnTo open redirects ([0fb3cff](https://github.com/neilpmas/bezzie/commit/0fb3cff59926e510c8a662e015a14ba694dd37bf))
* return clean errors when discovery or the token request fails in callback and logout ([5f93d87](https://github.com/neilpmas/bezzie/commit/5f93d872672f031cf4f7096957aeea4aef1220a9))

## [1.4.1](https://github.com/neilpmas/bezzie/compare/v1.4.0...v1.4.1) (2026-09-30)


### Bug Fixes

* accept interface types for the TUser generic ([a860065](https://github.com/neilpmas/bezzie/commit/a860065941374e4ea2b025d14a43df3b3b5cf80a))
* say what happened and how long to wait when rate limited ([2031b40](https://github.com/neilpmas/bezzie/commit/2031b4047c8de1a4bf444aca1149d690907c2e81))
* say what happened and how long to wait when rate limited ([8121729](https://github.com/neilpmas/bezzie/commit/8121729f981cd66bb1d30f4f85ff6ad841bb4849))

## [1.4.0](https://github.com/neilpmas/bezzie/compare/v1.3.0...v1.4.0) (2026-09-30)


### Features

* pluggable rate-limit store, with a Cloudflare Rate Limiting binding store ([cf1cfa3](https://github.com/neilpmas/bezzie/commit/cf1cfa32fccda937513e04aa72edcead87fba9cd))
* pluggable rate-limit store, with a Cloudflare Rate Limiting binding store ([0f05c25](https://github.com/neilpmas/bezzie/commit/0f05c254183efac790a93b14571bf71d86ea89d4))

## [1.3.0](https://github.com/neilpmas/bezzie/compare/v1.2.0...v1.3.0) (2026-09-13)


### Features

* harden auth routes — security headers, CSP helper, rate limiting ([ba0c331](https://github.com/neilpmas/bezzie/commit/ba0c3310e10bd9b99ea542ae6a53d056d2cc5972))

## [1.2.0](https://github.com/neilpmas/bezzie/compare/v1.1.0...v1.2.0) (2026-06-20)


### Features

* add defaultReturnTo config option ([173f51a](https://github.com/neilpmas/bezzie/commit/173f51a6a680170074d993510f0182bafbc52849))
* add defaultReturnTo config option ([3125452](https://github.com/neilpmas/bezzie/commit/3125452ab7fddd0e274d737e7a07cf0f3dd517b2))

## [1.1.0](https://github.com/neilpmas/bezzie/compare/v1.0.2...v1.1.0) (2026-06-19)


### Features

* add secureCookies config option for local HTTP development ([c527cac](https://github.com/neilpmas/bezzie/commit/c527cac08354f8de3e477c72d73bf1879b0b4447))
* add secureCookies config option for local HTTP development ([f8ec146](https://github.com/neilpmas/bezzie/commit/f8ec146f24b49a647c1828b30b2098771def2a69))


### Bug Fixes

* change session cookie from SameSite=Strict to SameSite=Lax ([0fa0891](https://github.com/neilpmas/bezzie/commit/0fa0891932ca8698a8665ea1574c5d0d5f0104f2))
* change session cookie from SameSite=Strict to SameSite=Lax ([948af2a](https://github.com/neilpmas/bezzie/commit/948af2aeed88c2091e6ee5d4da09505a0a5a7189))

## [1.0.2](https://github.com/neilpmas/bezzie/compare/v1.0.1...v1.0.2) (2026-05-06)


### Documentation

* fix status to v1.0.1 stable, add version/license/github badges ([9873ace](https://github.com/neilpmas/bezzie/commit/9873ace8e47294149cbffd24a1417b5256ab6f29))

## [1.0.1](https://github.com/neilpmas/bezzie/compare/v1.0.0...v1.0.1) (2026-04-24)


### Bug Fixes

* use SameSite=Lax on __Host-pkce-csrf cookie ([919c964](https://github.com/neilpmas/bezzie/commit/919c96404fb90ac42bd5a534467836d8882ac476))

## [1.0.0](https://github.com/neilpmas/bezzie/compare/v0.2.2...v1.0.0) (2026-04-23)


### ⚠ BREAKING CHANGES

* BezzieConfig.adapter now takes SessionAdapterFactory instead of SessionAdapter<TUser>. Update: cloudflareKVAdapter(kv) — no change needed. new MemoryAdapter() → memoryAdapter(). new RedisAdapter(client) → redisAdapter(client).
* providerHints, cloudflareKV, and Bezzie.cache are removed.

### Features

* add `routes` config option to customize internal auth route paths ([658e3d1](https://github.com/neilpmas/bezzie/commit/658e3d16c452095508b3c0fac1743da3b8c1596c))
* add `routes` config option to customize internal auth route paths ([c0cb815](https://github.com/neilpmas/bezzie/commit/c0cb81551e1b1721990c274c3a3e06b6248627a9))
* add lifecycle hooks — onLogin, onLogout, onRefresh, onError (A6) ([f25eb66](https://github.com/neilpmas/bezzie/commit/f25eb66709efc1410528d779b1650ccbd87e792b))
* add lifecycle hooks — onLogin, onLogout, onRefresh, onError (A6) ([0d4b0af](https://github.com/neilpmas/bezzie/commit/0d4b0af5f91376cce296877165503edbd945cc50))
* add mapClaims option for runtime claim validation (C3) ([1523e25](https://github.com/neilpmas/bezzie/commit/1523e257884771826dce359527b81db27ef686eb))
* breaking API changes before v1.0.0 (A2, A3, A4, C10) ([a81d0a3](https://github.com/neilpmas/bezzie/commit/a81d0a339b11ed05f7ca2e89d96f105e7fc2514f))
* typed error classes and adapter factory inference (C11, C4) ([06f3494](https://github.com/neilpmas/bezzie/commit/06f34941db3f238828869696f463acf22d5c731e))
* Upstash docs, npm keywords, SECURITY.md, GitHub topics (A5, T1, T3, T5) ([08ec2e2](https://github.com/neilpmas/bezzie/commit/08ec2e21473e2d328a91b8622a5bb97c85acd403))


### Bug Fixes

* batch 2 review items (S8, S12, S10, S13, C6, C8, T2, C13) ([d88354d](https://github.com/neilpmas/bezzie/commit/d88354dd4300afd6b770d2e598c3fcfefec73389))
* batch 2 review items (S8, S12, S10, S13, C6, C8, T2, C13) ([34fc6d5](https://github.com/neilpmas/bezzie/commit/34fc6d576f0810d5d826f2e17d343f1b1d25d34d))
* final batch — providers typing, HTTP warning, docs (C1, T4, S6, … ([2111722](https://github.com/neilpmas/bezzie/commit/211172275a0ab8a35ced2ac9e988821808cfe47c))
* final batch — providers typing, HTTP warning, docs (C1, T4, S6, T6, S15, S2) ([febd24f](https://github.com/neilpmas/bezzie/commit/febd24f513e6d80a735881b2bf16a3ca179dc88f))
* **security:** S5 log JWT failures, S3 PKCE guard, C12 fetch timeouts, S14 session: prefix, S11 session fixation ([8e5dd14](https://github.com/neilpmas/bezzie/commit/8e5dd1443126037846fe47adae42db51e08f6834))
* **security:** S5 log JWT failures, S3 PKCE guard, C12 fetch timeouts… ([a40de3f](https://github.com/neilpmas/bezzie/commit/a40de3ffd4921d822b332f5e75f9479794f6d789))

## [0.2.2](https://github.com/neilpmas/bezzie/compare/v0.2.1...v0.2.2) (2026-04-23)


### Bug Fixes

* **security:** bind PKCE state to pre-login CSRF cookie (S4) ([b1f3ba3](https://github.com/neilpmas/bezzie/commit/b1f3ba31ff178ef750958ec0c6de8c6b7eae8427))
* **security:** bind PKCE state to pre-login CSRF cookie (S4) ([80b4aa2](https://github.com/neilpmas/bezzie/commit/80b4aa2defb91ac436ca56c188d2ade34b50f7d4))

## [0.2.1](https://github.com/neilpmas/bezzie/compare/v0.2.0...v0.2.1) (2026-04-18)


### Bug Fixes

* move publish step into release-please workflow ([6d96a0b](https://github.com/neilpmas/bezzie/commit/6d96a0bc84d0782020490fb8e373ab9ec5a8c1f5))
* move publish step into release-please workflow ([afb3d2f](https://github.com/neilpmas/bezzie/commit/afb3d2fb9479b0c4ffee6ea87212378bfca044f0))

## [0.2.0](https://github.com/neilpmas/bezzie/compare/v0.1.7...v0.2.0) (2026-04-18)


### Features

* add release script for automated versioning and GitHub release creation ([f076162](https://github.com/neilpmas/bezzie/commit/f076162118ae1d6875ac9d252add98802fd01a8b))
* add release script for automated versioning and GitHub release creation ([d26be01](https://github.com/neilpmas/bezzie/commit/d26be01f400de9f69e1158c04ed63a6136692ae9))
* automated releases with release-please ([cc4892e](https://github.com/neilpmas/bezzie/commit/cc4892e4e6b99c11d69f012cd1bd95682ac0154d))
* automated releases with release-please ([1c46575](https://github.com/neilpmas/bezzie/commit/1c4657570de3cf5ae647be02a9930337a46b79b7))

## Unreleased

### Added
- `defaultReturnTo` config option — sets the default redirect path after login when no `?returnTo` query parameter is provided (defaults to `/`)
- `secureCookies` config option — when `false`, drops the `Secure` flag and `__Host-` prefix from all cookies for plain HTTP local development
- CSRF cookie validation tests for `/callback` and `SameSite=Lax` assertion for `/login`
- Subpath exports for adapters (`/cloudflare`, `/redis`, `/memory`) to support tree-shaking
- `routes` config option to allow consumers to override the default internal auth route paths
- Automated releases via `release-please`
- `optionalMiddleware()` — middleware that sets user context if a session exists but always calls next()
- `sideEffects: false` in `package.json` for better tree-shaking
- `engines` field in `package.json` to specify Node.js >= 18 as the minimum runtime

### Fixed
- Session cookie now uses `SameSite=Lax` instead of `Strict` — fixes users appearing logged out after IdP redirect because browsers block Strict cookies on cross-site navigation chains
- Suppressed "Void function return value is used" IDE warnings in `test/routes.test.ts`
- Callback handler now uses `validateAuthResponse()` before exchanging code (required for `oauth4webapi` v3)
- OIDC discovery errors in `src/discovery.ts` are now caught and re-thrown with more descriptive messages
- The `error` query parameter in the callback route is now mapped to fixed error messages instead of being returned directly in the response body
- Session ID now uses 128-bit entropy (was 122-bit from randomUUID)

### Changed
- Updated GitHub Actions in `publish.yml` to use `v4`
- `middleware()` now falls back to the original access token if JWT validation fails (enabling opaque token support)
- `Session` and `Variables` are now generic, allowing for strongly-typed custom user data via `createBezzie<TUser>()`
- `Session` and `PKCEState` now include a `_type` discriminant field to simplify type checking and improve reliability of session identification
- `deleteCookie` now mirrors all cookie flags from the original set call
- Bumped TypeScript to 6.0.2 to align with latest language features and performance improvements.
