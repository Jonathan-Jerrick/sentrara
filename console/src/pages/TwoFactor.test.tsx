import { screen } from '@testing-library/react'
import { StrictMode } from 'react'
import { expect, test } from 'vitest'

import { member, mockApi, ok, renderRoutes } from '../test/harness'
import TwoFactor from './TwoFactor'

// Made-up enrolment keys, numbered by request, so the test can tell them apart.
const keyFor = (n: number) => `TESTKEY${n}`

test('setting up asks the server once, so the key on screen is the one it kept', async () => {
  let setups = 0
  mockApi({
    'GET /api/v1/auth/me': ok(
      member([], { member: { id: 'm-1', username: 'asha', role: 'admin', totp_enabled: false } }),
    ),
    'POST /api/v1/auth/totp/setup': () => {
      setups += 1
      return ok({ otpauth_uri: 'otpauth://totp/x', secret: keyFor(setups), qr_svg: '<svg/>' })
    },
  })
  renderRoutes([{ path: '/app/two-factor', element: <TwoFactor /> }], '/app/two-factor', (ui) => (
    <StrictMode>{ui}</StrictMode>
  ))

  expect(await screen.findByText(keyFor(1))).toBeInTheDocument()
  await new Promise((resolve) => setTimeout(resolve, 20))
  expect(setups).toBe(1)
  expect(screen.queryByText(keyFor(2))).not.toBeInTheDocument()
})
