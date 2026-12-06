import { act, screen } from '@testing-library/react'
import { expect, test } from 'vitest'

import { deferred, mockApi, ok, renderRoutes, type Call, type Reply } from '../test/harness'
import ResetPassword from './ResetPassword'

const PREVIEW = '/api/v1/auth/password-reset/preview'
const COMPLETE = '/api/v1/auth/password-reset/complete'
// A made-up value typed into the form, not a credential.
const typed = 'twelve chars or more'

test('a new link in the address bar starts over for its own token', async () => {
  const second = deferred<Reply>()
  const api = mockApi({
    [`POST ${PREVIEW}`]: (call: Call) =>
      (call.body as { token: string }).token === 'tok-a'
        ? ok({ organization: 'Acme Lending', username: 'alice', expires_at: '2026-12-02T00:00:00Z' })
        : second.promise,
    [`POST ${COMPLETE}`]: { status: 204 },
  })
  const { router, user } = renderRoutes([{ path: '/reset', element: <ResetPassword /> }], '/reset#tok-a')

  expect(await screen.findByText('alice')).toBeInTheDocument()
  await user.type(screen.getByLabelText('New password'), 'typed for alice')
  await act(() => router.navigate('/reset#tok-b'))

  expect(screen.queryByText('alice')).not.toBeInTheDocument()
  expect(screen.queryByRole('button', { name: 'Set password' })).not.toBeInTheDocument()
  expect(screen.getByText('Checking the link')).toBeInTheDocument()

  second.resolve(ok({ organization: 'Acme Lending', username: 'bob', expires_at: '2026-12-02T00:00:00Z' }))
  expect(await screen.findByText('bob')).toBeInTheDocument()
  expect(screen.getByLabelText('New password')).toHaveValue('')
  await user.type(screen.getByLabelText('New password'), typed)
  await user.click(screen.getByRole('button', { name: 'Set password' }))

  expect(await screen.findByText('Password changed')).toBeInTheDocument()
  expect(api.to('POST', COMPLETE).map((call) => call.body)).toEqual([
    { token: 'tok-b', password: typed },
  ])
})
