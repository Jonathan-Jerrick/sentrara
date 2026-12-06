import { screen } from '@testing-library/react'
import { expect, test } from 'vitest'

import type { Connection } from '../lib/api'
import { member, mockApi, ok, renderRoutes } from '../test/harness'
import Connect from './Connect'

function connection(extra: Partial<Connection>): Connection {
  return {
    provider: 'openai',
    label: 'OpenAI',
    key_hint: 'sk-…abcd',
    default_model: 'gpt-4.1-mini',
    verified: true,
    detail: '',
    checked_at: null,
    notes: '',
    demo: false,
    processing_note: '',
    zero_data_retention: false,
    zdr_confirmed_at: null,
    key_revision: 'r1',
    ...extra,
  }
}

function open(current: Connection | null) {
  mockApi({
    'GET /api/v1/auth/me': ok(member(['applications.read'])),
    'GET /api/v1/applications/app-1': ok({ id: 'app-1', name: 'Bot', connection: current, live_keys: 0 }),
  })
  renderRoutes([{ path: '/app/a/:applicationId/connect', element: <Connect /> }], '/app/a/app-1/connect')
}

test("the snippet names the application's own provider and model", async () => {
  open(connection({}))
  expect(await screen.findByText(/model="openai\/gpt-4\.1-mini"/)).toBeInTheDocument()
  expect(screen.queryByText(/groq/)).not.toBeInTheDocument()
})

test('without a default model or a connection, the snippet says what to fill in', async () => {
  open(connection({ provider: 'groq', default_model: '' }))
  expect(await screen.findByText(/model="groq\/your-model"/)).toBeInTheDocument()
})

test('before a provider is connected, the snippet names no provider', async () => {
  open(null)
  expect(await screen.findByText(/model="your-provider\/your-model"/)).toBeInTheDocument()
})
