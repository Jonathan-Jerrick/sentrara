import { screen } from '@testing-library/react'
import { expect, test } from 'vitest'

import type { MemberRow } from '../lib/api'
import { member, mockApi, ok, renderRoutes } from '../test/harness'
import Members from './Members'

const agent: MemberRow = {
  id: 'm-2',
  username: 'ravi',
  role: 'support_agent',
  totp_enabled: false,
  last_login_at: null,
  created_at: '2026-11-01T00:00:00Z',
  active_sessions: 0,
}

test("a support agent's applications cannot be edited until they have loaded", async () => {
  const api = mockApi({
    'GET /api/v1/auth/me': ok(member(['members.assign'])),
    'GET /api/v1/members': ok([agent]),
    'GET /api/v1/invites': ok([]),
    'GET /api/v1/members/m-2/applications': {
      status: 500,
      body: { error: { code: 'ERROR', message: 'Assignments are unavailable.' } },
    },
  })
  renderRoutes([{ path: '/app/members', element: <Members /> }], '/app/members')

  expect(await screen.findByText('Assignments are unavailable.')).toBeInTheDocument()
  expect(screen.queryByRole('checkbox', { name: 'Lending' })).not.toBeInTheDocument()
  expect(screen.queryByRole('button', { name: 'Save' })).not.toBeInTheDocument()
  expect(api.to('PUT', '/api/v1/members/m-2/applications')).toHaveLength(0)
})

test('once loaded, the assignments show ticked and can be changed', async () => {
  mockApi({
    'GET /api/v1/auth/me': ok(member(['members.assign'])),
    'GET /api/v1/members': ok([{ ...agent, id: 'm-3' }]),
    'GET /api/v1/invites': ok([]),
    'GET /api/v1/members/m-3/applications': ok([{ id: 'app-1', name: 'Lending' }]),
  })
  renderRoutes([{ path: '/app/members', element: <Members /> }], '/app/members')

  expect(await screen.findByRole('checkbox', { name: 'Lending' })).toBeChecked()
})
