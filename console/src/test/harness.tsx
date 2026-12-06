/** A fake API and a page rendered the way the app mounts it, for component tests. */

import { render } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { ReactNode } from 'react'
import { createMemoryRouter, Outlet, RouterProvider, type RouteObject } from 'react-router-dom'
import { vi } from 'vitest'

import type { Me, Permission } from '../lib/api'
import { SessionProvider, ToastProvider } from '../state/store'

export type Call = { method: string; path: string; body: unknown }
export type Reply = { status: number; body?: unknown }
type Route = Reply | ((call: Call) => Reply | Promise<Reply>)

export const ok = (body: unknown): Reply => ({ status: 200, body })
export const conflict = (message: string): Reply => ({
  status: 409,
  body: { error: { code: 'CONFLICT', message } },
})

/** A promise the test settles by hand, to hold a response in flight. */
export function deferred<T>() {
  let resolve!: (value: T) => void
  const promise = new Promise<T>((done) => {
    resolve = done
  })
  return { promise, resolve }
}

/**
 * Stubs `fetch`. Routes are keyed `"METHOD /path?query"`; a function route sees
 * each call, so it can answer differently the second time or hold the answer.
 * Anything unrouted answers 404, which fails loudly in the page under test.
 */
export function mockApi(routes: Record<string, Route>) {
  const calls: Call[] = []
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL, init: RequestInit = {}) => {
      const path = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
      const method = (init.method ?? 'GET').toUpperCase()
      const body = typeof init.body === 'string' ? (JSON.parse(init.body) as unknown) : undefined
      const call = { method, path, body }
      calls.push(call)
      const route = routes[`${method} ${path}`]
      const reply = !route
        ? { status: 404, body: { error: { code: 'NOT_FOUND', message: `No mock for ${method} ${path}` } } }
        : typeof route === 'function'
          ? await route(call)
          : route
      if (reply.status === 204) return new Response(null, { status: 204 })
      return new Response(JSON.stringify(reply.body ?? null), {
        status: reply.status,
        headers: { 'content-type': 'application/json' },
      })
    }),
  )
  return {
    calls,
    to: (method: string, path: string) => calls.filter((c) => c.method === method && c.path === path),
  }
}

export function member(permissions: Permission[], extra: Partial<Me> = {}): Me {
  return {
    member: { id: 'm-1', username: 'asha', role: 'admin', totp_enabled: true },
    organization: { id: 'org-1', name: 'Acme Lending', slug: 'acme' },
    permissions,
    totp_required: false,
    applications: [{ id: 'app-1', name: 'Lending', slug: 'lending' }],
    ...extra,
  }
}

/** Renders routes under the session, toasts and the outlet context the shell provides. */
export function renderRoutes(routes: RouteObject[], url: string, wrap?: (ui: ReactNode) => ReactNode) {
  const router = createMemoryRouter(
    [{ element: <Outlet context={{ openMenu: () => {}, application: null }} />, children: routes }],
    { initialEntries: [url] },
  )
  const tree = (
    <SessionProvider>
      <ToastProvider>
        <RouterProvider router={router} />
      </ToastProvider>
    </SessionProvider>
  )
  render(wrap ? wrap(tree) : tree)
  return { router, user: userEvent.setup() }
}
