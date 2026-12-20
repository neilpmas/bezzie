import type { Context } from 'hono'
import type { HookErrorContext } from './middleware.js'

/** A message for the log that can't itself throw, whatever was thrown. */
function describe(e: unknown): string {
  try {
    return e instanceof Error ? e.message : String(e)
  } catch {
    return '[an error that could not be converted to a string]'
  }
}

/**
 * Sends an error thrown by a non-fatal hook (`onRefresh`, `onLogout`) to
 * `onError` and awaits it, or logs it. Never rejects: an `onError` that
 * throws or rejects is logged too, so it can't undo the work the hook ran
 * after (a stored refresh, a cleared cookie).
 */
export async function reportHookError(
  onError: ((err: unknown, ctx: HookErrorContext) => Promise<void> | void) | undefined,
  err: unknown,
  hook: HookErrorContext['hook'],
  c: Context
): Promise<void> {
  if (!onError) {
    console.error(`Bezzie: ${hook} hook threw:`, describe(err))
    return
  }
  try {
    await onError(err, { hook, c })
  } catch (e) {
    console.error(`Bezzie: onError threw while handling a ${hook} error:`, describe(e))
  }
}
