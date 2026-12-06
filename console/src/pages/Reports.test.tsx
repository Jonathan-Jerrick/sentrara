import { act, screen } from '@testing-library/react'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'

import type { ExportRow } from '../lib/api'
import { member, mockApi, ok, renderRoutes } from '../test/harness'
import Reports from './Reports'

const pack: ExportRow = {
  id: 'x-1',
  kind: 'evidence',
  format: 'zip',
  since: '2026-11-01T00:00:00Z',
  until: '2026-11-30T23:59:59Z',
  status: 'queued',
  requested_by: 'asha',
  created_at: '2026-11-30T10:00:00Z',
  ready_at: null,
  downloaded_at: null,
  expires_at: null,
  rows: null,
  size: null,
  sha256: null,
  proof: {},
}

beforeEach(() => {
  // Advancing with real time too, so Testing Library's own waiting still works.
  vi.useFakeTimers({ shouldAdvanceTime: true })
})
afterEach(() => {
  vi.useRealTimers()
})

test('a queued evidence pack turns into a download without a reload, then checking stops', async () => {
  const api = mockApi({
    'GET /api/v1/auth/me': ok(member(['reports.read'])),
    'GET /api/v1/exports': () =>
      ok([{ ...pack, status: api.to('GET', '/api/v1/exports').length > 1 ? 'ready' : 'queued' }]),
  })
  renderRoutes([{ path: '/app/reports', element: <Reports /> }], '/app/reports')

  expect(await screen.findByText('Building')).toBeInTheDocument()
  await act(() => vi.advanceTimersByTimeAsync(3000))
  expect(await screen.findByRole('button', { name: 'Download once' })).toBeInTheDocument()

  const reads = api.to('GET', '/api/v1/exports').length
  await act(() => vi.advanceTimersByTimeAsync(30_000))
  expect(api.to('GET', '/api/v1/exports')).toHaveLength(reads)
})

test('a pack that never leaves the queue is checked a bounded number of times', async () => {
  const api = mockApi({
    'GET /api/v1/auth/me': ok(member(['reports.read'])),
    'GET /api/v1/exports': ok([pack]),
  })
  renderRoutes([{ path: '/app/reports', element: <Reports /> }], '/app/reports')

  expect(await screen.findByText('Building')).toBeInTheDocument()
  await act(() => vi.advanceTimersByTimeAsync(60 * 60_000))
  const reads = api.to('GET', '/api/v1/exports').length
  expect(reads).toBeGreaterThan(1)
  expect(reads).toBeLessThanOrEqual(41)
})
