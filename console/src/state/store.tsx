/** Session, data fetching and notifications.
 *
 * `useResource` is about sixty lines and covers what this console needs:
 * fetch on mount, share one in-flight request between components, cache the
 * result, and refetch on demand. A query library would add a dependency and a
 * lot of behaviour nothing here asks for.
 */

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react'

import { api, logout as endSession, onSessionExpired, type Me, type Permission } from '../lib/api'

/* ---------------- session ---------------- */

type Session = {
  user: Me | null
  /** False until the first `/me` has answered, so nothing renders on a guess. */
  ready: boolean
  signedIn: boolean
  /** Whether the signed-in member's role grants this. Hides what they cannot use;
   *  the server enforces it regardless. */
  can: (permission: Permission) => boolean
  adopt: (me: Me) => void
  /** Re-read `/me`, after something that changes it such as enrolling two-factor. */
  refresh: () => Promise<void>
  signOut: () => Promise<void>
}

const SessionContext = createContext<Session | null>(null)

export function SessionProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<Me | null>(null)
  const [ready, setReady] = useState(false)

  useEffect(() => {
    // The cookie is HttpOnly, so the only way to learn whether one is present
    // and still valid is to ask. Until that answers, the app shows nothing
    // rather than flashing the sign-in page at someone already signed in.
    let live = true
    api<Me>('/api/v1/auth/me', { anonymous: true })
      .then((me) => live && setUser(me))
      .catch(() => live && setUser(null))
      .finally(() => live && setReady(true))
    return () => void (live = false)
  }, [])

  useEffect(() => {
    // A session that expires mid-visit drops you back to sign-in rather than
    // leaving a shell full of failing requests on screen.
    return onSessionExpired(() => {
      clearCache()
      setUser(null)
    })
  }, [])

  const value = useMemo<Session>(
    () => ({
      user,
      ready,
      signedIn: Boolean(user),
      can: (permission) => Boolean(user?.permissions.includes(permission)),
      adopt: (next) => {
        clearCache()
        setUser(next)
      },
      refresh: async () => {
        setUser(await api<Me>('/api/v1/auth/me'))
      },
      signOut: async () => {
        // Cleared locally even if the call fails, because a user who pressed
        // sign out on a shared machine must not stay signed in on screen.
        try {
          await endSession()
        } finally {
          clearCache()
          setUser(null)
        }
      },
    }),
    [user, ready],
  )

  return <SessionContext value={value}>{children}</SessionContext>
}

export function useSession(): Session {
  const value = useContext(SessionContext)
  if (!value) throw new Error('useSession needs a SessionProvider above it')
  return value
}

/* ---------------- resources ---------------- */

type Entry = { data?: unknown; error?: unknown; at: number; inflight?: Promise<unknown> }

const cache = new Map<string, Entry>()
const watchers = new Map<string, Set<() => void>>()

function notify(key: string) {
  watchers.get(key)?.forEach((fn) => fn())
}

// Advanced on every clear. A request remembers the generation it started in, so
// an answer meant for the previous session is dropped rather than cached.
let generation = 0
// The latest request per key. Only its answer is stored: a forced read issued
// after a write must not lose to a read that started before it.
const latest = new Map<string, number>()
let tickets = 0
/** Forgets every read, for a session change (and between tests). */
export function clearCache() {
  generation += 1
  cache.clear()
}

function load(key: string, path: string, force: boolean): Promise<unknown> {
  const entry = cache.get(key)
  if (!force && entry?.inflight) return entry.inflight
  if (!force && entry && 'data' in entry) return Promise.resolve(entry.data)

  const started = generation
  const ticket = ++tickets
  latest.set(key, ticket)
  const current = () => started === generation && latest.get(key) === ticket
  const inflight = api<unknown>(path)
    .then((data) => {
      if (current()) {
        cache.set(key, { data, at: Date.now() })
        notify(key)
      }
      return data
    })
    .catch((error: unknown) => {
      if (current()) {
        cache.set(key, { error, at: Date.now() })
        notify(key)
      }
      throw error
    })

  cache.set(key, { ...entry, at: Date.now(), inflight })
  return inflight
}

export type Resource<T> = {
  data: T | undefined
  /** Null when the last read succeeded or has not finished. */
  error: unknown
  loading: boolean
  /** True while refreshing data that is already on screen. */
  refreshing: boolean
  reload: () => void
}

/**
 * Read a GET endpoint. Pass `null` to skip the request, which is how a page
 * waits for a route parameter without breaking the rules of hooks.
 */
export function useResource<T>(path: string | null): Resource<T> {
  const [, bump] = useState(0)
  const rerender = useCallback(() => bump((n) => n + 1), [])
  const key = path ?? ''

  useEffect(() => {
    if (!path) return
    let set = watchers.get(key)
    if (!set) watchers.set(key, (set = new Set()))
    set.add(rerender)
    // Swallowed because the rejection is already stored on the cache entry and
    // rendered from there; rethrowing would only produce an unhandled warning.
    load(key, path, false).catch(() => {})
    return () => {
      set?.delete(rerender)
      if (set?.size === 0) watchers.delete(key)
    }
  }, [key, path, rerender])

  const entry = path ? cache.get(key) : undefined
  const settled = Boolean(entry && ('data' in entry || 'error' in entry))

  return {
    data: entry?.data as T | undefined,
    // Normalised to null rather than left undefined, so that `error !== null`
    // reads the same here as it does on `useAction`. Two conventions for "no
    // error" is how a page ends up rendering an error banner over data that
    // loaded perfectly.
    error: entry && 'error' in entry ? entry.error : null,
    loading: Boolean(path) && !settled,
    refreshing: Boolean(entry?.inflight) && settled,
    reload: useCallback(() => {
      if (path) load(key, path, true).catch(() => {})
    }, [key, path]),
  }
}

/**
 * Refetch everything under a path, without taking it off the screen first.
 *
 * Matching is by substring, so invalidating a collection also matches every
 * detail under it. A watched key is re-read rather than deleted: `load` keeps
 * the existing entry beside the new `inflight`, so `data` stays readable (a
 * saved policy keeps its title on screen while it refetches) and `refreshing`
 * turns true. The key is the path, so re-requesting it needs no bookkeeping.
 *
 * A key nobody is watching is dropped outright. There is no component to
 * refetch it, and keeping it would serve a stale entry to whoever mounts next.
 */
export function invalidate(fragment: string) {
  for (const key of [...cache.keys()]) {
    if (!key.includes(fragment)) continue
    const listeners = watchers.get(key)
    if (!listeners || listeners.size === 0) {
      cache.delete(key)
      continue
    }
    load(key, key, true).catch(() => {})
  }
}

/** Wraps a write so a component gets pending state and errors without repeating itself. */
export function useAction<Args extends unknown[], Result>(
  run: (...args: Args) => Promise<Result>,
) {
  const [pending, setPending] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const alive = useRef(true)
  useEffect(() => {
    // Set again on mount: StrictMode runs this effect twice in development, and
    // the first cleanup would otherwise leave every later result ignored.
    alive.current = true
    return () => {
      alive.current = false
    }
  }, [])

  const call = useCallback(
    async (...args: Args): Promise<Result | undefined> => {
      setPending(true)
      setError(null)
      try {
        return await run(...args)
      } catch (failure) {
        if (alive.current) setError(failure)
        return undefined
      } finally {
        if (alive.current) setPending(false)
      }
    },
    [run],
  )

  return { call, pending, error, clearError: useCallback(() => setError(null), []) }
}

/* ---------------- notifications ---------------- */

export type Toast = { id: number; tone: 'ok' | 'bad' | 'info'; text: string }

const ToastContext = createContext<((tone: Toast['tone'], text: string) => void) | null>(null)

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([])
  const next = useRef(0)

  const push = useCallback((tone: Toast['tone'], text: string) => {
    const id = ++next.current
    setToasts((current) => [...current, { id, tone, text }])
    setTimeout(() => setToasts((current) => current.filter((t) => t.id !== id)), 4200)
  }, [])

  return (
    <ToastContext value={push}>
      {children}
      <div
        className="pointer-events-none fixed right-4 bottom-4 z-50 flex w-[min(22rem,calc(100vw-2rem))] flex-col gap-2"
        // Announced without stealing focus from whatever the reader is doing.
        role="status"
        aria-live="polite"
      >
        {toasts.map((toast) => (
          <div
            key={toast.id}
            className={`rise pointer-events-auto rounded-lg border px-3.5 py-2.5 text-sm shadow-lg backdrop-blur ${
              toast.tone === 'bad'
                ? 'border-bad-line bg-bad-bg text-bad'
                : toast.tone === 'ok'
                  ? 'border-ok-line bg-ok-bg text-ok'
                  : 'border-info-line bg-info-bg text-info'
            }`}
          >
            {toast.text}
          </div>
        ))}
      </div>
    </ToastContext>
  )
}

export function useToast() {
  const push = useContext(ToastContext)
  if (!push) throw new Error('useToast needs a ToastProvider above it')
  return push
}
