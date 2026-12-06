import { screen, waitFor } from '@testing-library/react'
import { expect, test } from 'vitest'

import { member, mockApi, ok, renderRoutes, type Reply } from '../test/harness'
import NewApplication from './NewApplication'

test('a failed reload after creating recovers on retry without creating a second application', async () => {
  let reads = 0
  const offline: Reply = { status: 503, body: { error: { code: 'DATABASE_UNAVAILABLE', message: 'Try again shortly.' } } }
  const api = mockApi({
    'GET /api/v1/auth/me': () => {
      reads += 1
      // The first read signs in; the one after creating fails once.
      return reads === 2 ? offline : ok(member(['applications.write']))
    },
    'POST /api/v1/applications': ok({ id: 'app-new', name: 'Support Bot' }),
  })
  const { user } = renderRoutes(
    [
      { path: '/app/applications/new', element: <NewApplication /> },
      { path: '/app/a/:applicationId/settings', element: <p>Settings opened</p> },
    ],
    '/app/applications/new',
  )

  await user.type(await screen.findByLabelText('Name'), 'Support Bot')
  await user.click(screen.getByRole('button', { name: 'Create' }))
  expect(await screen.findByText(/Support Bot was created, but the console could not load it yet/)).toBeInTheDocument()

  await user.click(screen.getByRole('button', { name: 'Try again' }))
  expect(await screen.findByText('Settings opened')).toBeInTheDocument()
  await waitFor(() => expect(api.to('POST', '/api/v1/applications')).toHaveLength(1))
})
