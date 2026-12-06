import { screen } from '@testing-library/react'
import { expect, test } from 'vitest'

import type { PolicyTemplate } from '../lib/api'
import { conflict, member, mockApi, ok, renderRoutes } from '../test/harness'
import Policies from './Policies'

const starter: PolicyTemplate = {
  name: 'lending-topics',
  display_name: 'Stay on lending',
  summary: 'Flags questions about anything but loans.',
  definition: { rules: [] },
  topics: { scope: ['loans'], examples: ['What is my EMI?'] },
}

test('topics someone added meanwhile are kept, and the refusal reads as a note', async () => {
  const api = mockApi({
    'GET /api/v1/auth/me': ok(member(['policies.read', 'policies.write', 'applications.write'])),
    'GET /api/v1/policies?application_id=app-1': ok([]),
    'GET /api/v1/policies/templates': ok([starter]),
    'POST /api/v1/policies': ok({ id: 'p-new' }),
    // Empty when read, filled by someone else before the write lands.
    'GET /api/v1/applications/app-1': ok({ id: 'app-1', topic_scope: [] }),
    'PATCH /api/v1/applications/app-1': conflict('This application already has topics; they were left as they are.'),
  })
  const { user } = renderRoutes(
    [
      { path: '/app/a/:applicationId/policies', element: <Policies /> },
      { path: '/app/a/:applicationId/policies/:id', element: <p>Editor opened</p> },
    ],
    '/app/a/app-1/policies',
  )

  await user.click(await screen.findByRole('button', { name: 'Add in shadow mode' }))

  expect(await screen.findByText('Editor opened')).toBeInTheDocument()
  expect(api.to('PATCH', '/api/v1/applications/app-1')[0]?.body).toEqual({
    topic_scope: ['loans'],
    topic_examples: ['What is my EMI?'],
    topics_if_empty: true,
  })
  expect(screen.getByText('This application already has topics; they were left as they are')).toBeInTheDocument()
})
