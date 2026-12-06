import { screen } from '@testing-library/react'
import { expect, test } from 'vitest'

import type { Application, Connection, ProviderState } from '../lib/api'
import { conflict, member, mockApi, ok, renderRoutes } from '../test/harness'
import ApplicationSettings from './ApplicationSettings'

const connection: Connection = {
  provider: 'openai',
  label: 'OpenAI',
  key_hint: 'sk-…abcd',
  default_model: 'gpt-4o-mini',
  verified: true,
  detail: '',
  checked_at: null,
  notes: '',
  demo: false,
  processing_note: 'Prompts are processed in the United States.',
  zero_data_retention: false,
  zdr_confirmed_at: null,
  key_revision: 'rev-1',
}

const application: Application = {
  id: 'app-1',
  name: 'Lending',
  slug: 'lending',
  use_case: 'customer_facing',
  latency_budget_ms: 800,
  allowed_models: [],
  topic_scope: [],
  topic_examples: [],
  never_redact_words: [],
  monthly_budget_usd: 100,
  default_monthly_allowance_tokens: 100000,
  history_token_budget: 2000,
  max_answer_tokens: 800,
  cache_enabled: false,
  trim_history: false,
  dedupe_documents: false,
  cap_answer_length: false,
  default_reasoning_effort: false,
  customer_rpm_limit: 0,
  key_rate_limit_rpm: 600,
  max_key_rate_limit_rpm: 6000,
  top_up_limit_tokens: 10000,
  stream_window_chars: 200,
  require_customer_id: false,
  created_at: '2026-11-01T00:00:00Z',
  connection,
  live_keys: 0,
}

test('zero data retention names the key it was confirmed for, and a replaced key refuses', async () => {
  let reads = 0
  const refusal = 'The provider key changed since you opened this page. Check the new key before confirming.'
  const api = mockApi({
    'GET /api/v1/auth/me': ok(member(['applications.read', 'applications.write'])),
    'GET /api/v1/applications/app-1': ok(application),
    'GET /api/v1/applications/app-1/provider': () => {
      reads += 1
      const state: ProviderState = {
        connection: { ...connection, key_revision: `rev-${reads}`, key_hint: `sk-…${reads}${reads}${reads}${reads}` },
        providers: [{ id: 'openai', label: 'OpenAI', notes: '', needs_key: true }],
      }
      return ok(state)
    },
    'PUT /api/v1/applications/app-1/provider/zero-data-retention': conflict(refusal),
  })
  const { user } = renderRoutes(
    [{ path: '/app/a/:applicationId/settings', element: <ApplicationSettings /> }],
    '/app/a/app-1/settings',
  )

  await user.click(await screen.findByRole('checkbox', { name: /Zero Data Retention is on at the provider/ }))

  expect(api.to('PUT', '/api/v1/applications/app-1/provider/zero-data-retention')[0]?.body).toEqual({
    zero_data_retention: true,
    key_revision: 'rev-1',
  })
  expect(await screen.findByText(refusal)).toBeInTheDocument()
  expect(await screen.findByText('sk-…2222')).toBeInTheDocument()
})
