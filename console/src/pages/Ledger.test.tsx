import { screen } from '@testing-library/react'
import { expect, test } from 'vitest'

import type { ChainResult } from '../lib/api'
import { member, mockApi, ok, renderRoutes } from '../test/harness'
import Ledger from './Ledger'

const holds: ChainResult = {
  valid: true,
  checked: 12,
  records: 12,
  from_seq: 1,
  head_seq: 12,
  anchor: null,
  head: 'a'.repeat(64),
  checkpoints: [],
  checkpoints_valid: true,
  last_signed_seq: null,
}

test('a check resumed from the last full walk says which records each one covered', async () => {
  const at = new Date(Date.now() - 20 * 60_000).toISOString()
  mockApi({
    'GET /api/v1/auth/me': ok(member(['audit.read'])),
    'GET /api/v1/ledger/verify': ok({
      ...holds,
      checked: 34,
      records: 34,
      from_seq: 6201,
      head_seq: 6234,
      anchor: { through_seq: 6200, checked_at: at },
    }),
  })
  renderRoutes([{ path: '/app/ledger', element: <Ledger /> }], '/app/ledger')

  expect(await screen.findByRole('heading', { name: 'The chain holds' })).toBeInTheDocument()
  expect(
    screen.getByText(/Records through #6,200 were walked in full 20m ago and still end on the same hash; 34 newer records checked now\./),
  ).toBeInTheDocument()
})

test('a walk from the first record says it checked them all', async () => {
  mockApi({
    'GET /api/v1/auth/me': ok(member(['audit.read'])),
    'GET /api/v1/ledger/verify': ok(holds),
  })
  renderRoutes([{ path: '/app/ledger', element: <Ledger /> }], '/app/ledger')

  expect(await screen.findByRole('heading', { name: 'The chain holds' })).toBeInTheDocument()
  expect(screen.getByText(/All 12 records checked now\./)).toBeInTheDocument()
})

test('a chain that hashes but fails a checkpoint is not shown as holding', async () => {
  const mark = { seq: 50, at: '2026-12-01T00:00:00Z', signed: true, algorithm: 'ed25519' }
  mockApi({
    'GET /api/v1/auth/me': ok(member(['audit.read'])),
    'GET /api/v1/ledger/verify': ok({
      ...holds,
      checked: 40,
      records: 40,
      head_seq: 40,
      checkpoints: [{ ...mark, signature_valid: true, row_present: false, row_matches: false }],
      checkpoints_valid: false,
    }),
  })
  renderRoutes([{ path: '/app/ledger', element: <Ledger /> }], '/app/ledger')

  expect(await screen.findByRole('heading', { name: 'A checkpoint does not match the chain' })).toBeInTheDocument()
  expect(screen.queryByText('The chain holds')).not.toBeInTheDocument()
})
