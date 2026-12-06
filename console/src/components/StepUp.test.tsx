import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expect, test } from 'vitest'

import { withStepUp, type ApiError } from '../lib/api'
import { deferred, mockApi, type Reply } from '../test/harness'
import { StepUp } from './StepUp'

const stepUpRequired: ApiError = { status: 403, code: 'STEP_UP_REQUIRED', message: 'Code needed.' }

function guarded(result: string) {
  let tries = 0
  return withStepUp(() => {
    tries += 1
    if (tries === 1) throw stepUpRequired
    return Promise.resolve(result)
  })
}

test('a code check that ends after its prompt was cancelled leaves the next prompt open', async () => {
  const firstCheck = deferred<Reply>()
  let checks = 0
  mockApi({
    'POST /api/v1/auth/step-up': () => {
      checks += 1
      return checks === 1 ? firstCheck.promise : { status: 204 }
    },
  })
  const user = userEvent.setup()
  render(<StepUp />)

  // Its refusal is checked below; attached now so the rejection is never unhandled.
  const first = expect(guarded('first')).rejects.toMatchObject({ code: 'STEP_UP_REQUIRED' })
  await user.type(await screen.findByLabelText('Code from the app'), '123456')
  await user.click(screen.getByRole('button', { name: 'Confirm' }))
  await user.click(screen.getByRole('button', { name: 'Cancel' }))
  await first

  const second = guarded('second')
  await screen.findByRole('dialog')
  firstCheck.resolve({ status: 204 })
  await new Promise((resolve) => setTimeout(resolve, 0))
  expect(screen.getByRole('dialog')).toBeInTheDocument()

  await user.type(screen.getByLabelText('Code from the app'), '654321')
  await user.click(screen.getByRole('button', { name: 'Confirm' }))
  await expect(second).resolves.toBe('second')
  expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
})
