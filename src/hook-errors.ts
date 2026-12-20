import type { Context } from 'hono'
import type { HookErrorContext } from './middleware.js'

/**
 * Sends an error thrown by a non-fatal hook (`onRefresh`, `onLogout`) to
 * `onError`, or logs it. Never throws: an `onError` that throws, or returns a
 * promise that rejects, is logged too, so it can't undo the work the hook ran
 * after (a stored refresh, a cleared cookie).
 */
export function reportHookError(
  onError: ((err: unknown, ctx: HookErrorContext) => void) | undefined,
  err: unknown,
  hook: HookErrorContext['hook'],
  c: Context
): void {
  const describe = (e: unknown) => (e instanceof Error ? e.message : String(e))
  if (!onError) {
    console.error(`Bezzie: ${hook} hook threw:`, describe(err))
    return
  }
  const onErrorFailed = (e: unknown) => console.error(`Bezzie: onError threw while handling a ${hook} error:`, describe(e))
  try {
    const result: unknown = onError(err, { hook, c })
    if (result && typeof (result as PromiseLike<unknown>).then === 'function') {
      ;(result as PromiseLike<unknown>).then(undefined, onErrorFailed)
    }
  } catch (e) {
    onErrorFailed(e)
  }
}
