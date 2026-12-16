import { useEffect } from 'react'
import axios from 'axios'
import { userApi } from './client'

// The server session has an idle timeout that only POST /auth/refresh slides; plain API
// requests (including background polling) do not. Refreshing on real user input keeps an
// active operator signed in, while an idle tab still times out. The server caps every
// refresh at the absolute session lifetime.

/** Minimum gap between two refresh calls. Must stay well below auth.session_ttl. */
export const REFRESH_MIN_INTERVAL_MS = 60_000

const ACTIVITY_EVENTS = ['pointerdown', 'pointermove', 'keydown', 'wheel', 'scroll', 'touchstart'] as const

/**
 * Returns an activity handler that calls refresh at most once per minInterval and stops
 * for good once the endpoint is absent (auth disabled → 404/405). A 401 is handled by the
 * shared axios interceptor (redirect to login).
 */
export function createKeepAlive(
  refresh: () => Promise<unknown>,
  now: () => number = Date.now,
  minInterval: number = REFRESH_MIN_INTERVAL_MS,
) {
  // Start one interval back so the first interaction after a page load refreshes at once.
  let lastRefresh = now() - minInterval
  let inFlight = false
  let disabled = false

  return function onActivity() {
    if (disabled || inFlight || now() - lastRefresh < minInterval) return
    inFlight = true
    lastRefresh = now()
    refresh()
      .catch((err: unknown) => {
        const status = axios.isAxiosError(err) ? err.response?.status : undefined
        if (status === 404 || status === 405) disabled = true
      })
      .finally(() => {
        inFlight = false
      })
  }
}

/** Keeps the admin UI session alive while the user interacts with the page. */
export function useSessionKeepAlive() {
  useEffect(() => {
    const onActivity = createKeepAlive(userApi.refreshSession)
    const opts: AddEventListenerOptions = { capture: true, passive: true }
    for (const ev of ACTIVITY_EVENTS) document.addEventListener(ev, onActivity, opts)
    return () => {
      for (const ev of ACTIVITY_EVENTS) document.removeEventListener(ev, onActivity, opts)
    }
  }, [])
}
