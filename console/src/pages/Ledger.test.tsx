import { screen } from '@testing-library/react'
import { expect, test } from 'vitest'

import type { ChainResult } from '../lib/api'
import { member, mockApi, ok, renderRoutes } from '../test/harness'
import Ledger from './Ledger'

const holds: ChainResult = {
  valid: true,
  checked: 5000,
  records: 5000,
  truncated: true,
  unchecked: 1234,
  head: 'a'.repeat(64),
  checkpoints: [],
  checkpoints_valid: true,
  last_signed_seq: null,
}

test('a walk that stopped at its limit says which records it did not check', async () => {
  mockApi({
    'GET /api/v1/auth/me': ok(member(['audit.read'])),
    'GET /api/v1/ledger/verify?limit=5000': ok(holds),
  })
  renderRoutes([{ path: '/app/ledger', element: <Ledger /> }], '/app/ledger')

  expect(await screen.findByRole('heading', { name: 'The first 5,000 records hold' })).toBeInTheDocument()
  expect(screen.getByText(/1,234 later records not checked: one check walks at most 5,000/)).toBeInTheDocument()
  expect(screen.queryByText('The chain holds')).not.toBeInTheDocument()
})

test('a complete walk still says the chain holds', async () => {
  mockApi({
    'GET /api/v1/auth/me': ok(member(['audit.read'])),
    'GET /api/v1/ledger/verify?limit=5000': ok({ ...holds, checked: 12, records: 12, truncated: false, unchecked: 0 }),
  })
  renderRoutes([{ path: '/app/ledger', element: <Ledger /> }], '/app/ledger')

  expect(await screen.findByRole('heading', { name: 'The chain holds' })).toBeInTheDocument()
  expect(screen.queryByText(/not checked/)).not.toBeInTheDocument()
})

test('a chain that hashes but fails a checkpoint is not shown as holding', async () => {
  const mark = { seq: 50, at: '2026-12-01T00:00:00Z', signed: true, algorithm: 'ed25519' }
  mockApi({
    'GET /api/v1/auth/me': ok(member(['audit.read'])),
    'GET /api/v1/ledger/verify?limit=5000': ok({
      ...holds,
      checked: 40,
      records: 40,
      truncated: false,
      unchecked: 0,
      checkpoints: [{ ...mark, signature_valid: true, row_present: false, row_matches: false }],
      checkpoints_valid: false,
    }),
  })
  renderRoutes([{ path: '/app/ledger', element: <Ledger /> }], '/app/ledger')

  expect(await screen.findByRole('heading', { name: 'A checkpoint does not match the chain' })).toBeInTheDocument()
  expect(screen.queryByText('The chain holds')).not.toBeInTheDocument()
})
