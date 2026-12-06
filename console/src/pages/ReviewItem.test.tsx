import { screen } from '@testing-library/react'
import { expect, test } from 'vitest'

import type { ReviewDetail, ReviewItem as Item } from '../lib/api'
import { member, mockApi, ok, renderRoutes } from '../test/harness'
import ReviewItem from './ReviewItem'

function item(id: string, source: Item['source']): Item {
  return {
    id,
    call_id: 'c-1234567890',
    application_id: 'app-1',
    application: 'Lending',
    source,
    status: 'open',
    outcome_at_call: 'blocked',
    policy_id: null,
    policy: null,
    policy_version: null,
    rules: [],
    detectors: [],
    dispute_id: null,
    dispute_reason: null,
    created_at: '2026-11-30T10:00:00Z',
    reason: null,
    reviewer: null,
    decided_at: null,
  }
}

function detail(self: Item, other: Item): ReviewDetail {
  return {
    ...self,
    related: [other],
    evidence: {
      call: null,
      detectors: [],
      findings: [],
      partially_checked: null,
      rule: null,
      documents: null,
      grounding: null,
      proposal: null,
      customer_pattern: null,
      customer_suspension: null,
    },
  }
}

test("following a 'Same call' link starts the next item's decision fresh", async () => {
  const flag = item('r-a', 'flag')
  const dispute = item('r-b', 'dispute')
  const api = mockApi({
    'GET /api/v1/auth/me': ok(member(['review.read', 'review.decide'])),
    'GET /api/v1/review/items/r-a': ok(detail(flag, dispute)),
    'GET /api/v1/review/items/r-b': ok(detail(dispute, flag)),
    'POST /api/v1/review/items/r-a/decision': ok(null),
  })
  const { user } = renderRoutes([{ path: '/app/review/:id', element: <ReviewItem /> }], '/app/review/r-a')

  // Over to B and back: A is cached by then, so its page appears without the
  // loading state in between, which is when a decision could carry over.
  await user.click(await screen.findByRole('link', { name: 'Customer dispute' }))
  await user.click(await screen.findByRole('button', { name: 'Overturn' }))
  await user.selectOptions(screen.getByLabelText('Reason'), 'detector_error')
  await user.click(screen.getByRole('link', { name: 'Flagged by a rule' }))

  await screen.findByRole('link', { name: 'Customer dispute' })
  expect(screen.getByRole('button', { name: 'Confirm', pressed: true })).toBeInTheDocument()
  expect(screen.getByLabelText('Reason')).toHaveValue('correct')

  const submit = screen.getAllByRole('button', { name: 'Confirm' }).find((b) => b.getAttribute('type') === 'submit')
  await user.click(submit!)
  expect(api.to('POST', '/api/v1/review/items/r-a/decision')[0]?.body).toEqual({
    decision: 'confirm',
    reason: 'correct',
  })
})
