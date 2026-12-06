import { act, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expect, test } from 'vitest'

import { deferred, member, mockApi, ok, type Reply } from '../test/harness'
import { invalidate, SessionProvider, useResource, useSession } from './store'

function Things() {
  const things = useResource<{ owner: string }>('/api/v1/things')
  const { adopt } = useSession()
  return (
    <>
      <p>{things.data ? `owner ${things.data.owner}` : 'nothing yet'}</p>
      <button onClick={() => adopt(member([]))}>switch</button>
    </>
  )
}

test('a response that lands after the cache was cleared does not refill it', async () => {
  const stale = deferred<Reply>()
  let reads = 0
  mockApi({
    'GET /api/v1/auth/me': ok(member([])),
    'GET /api/v1/things': () => {
      reads += 1
      return reads === 1 ? stale.promise : ok({ owner: 'next session' })
    },
  })
  const user = userEvent.setup()
  const first = render(
    <SessionProvider>
      <Things />
    </SessionProvider>,
  )

  await user.click(screen.getByRole('button', { name: 'switch' }))
  stale.resolve(ok({ owner: 'previous session' }))
  await new Promise((resolve) => setTimeout(resolve, 0))
  expect(screen.queryByText('owner previous session')).not.toBeInTheDocument()

  first.unmount()
  render(
    <SessionProvider>
      <Things />
    </SessionProvider>,
  )
  expect(await screen.findByText('owner next session')).toBeInTheDocument()
  expect(reads).toBe(2)
})

test('a failure that lands after the cache was cleared is not kept either', async () => {
  const stale = deferred<Reply>()
  let reads = 0
  mockApi({
    'GET /api/v1/auth/me': ok(member([])),
    'GET /api/v1/things?failing': () => {
      reads += 1
      return reads === 1 ? stale.promise : ok({ owner: 'next session' })
    },
  })
  function Failing() {
    const things = useResource<{ owner: string }>('/api/v1/things?failing')
    const { adopt } = useSession()
    return (
      <>
        <p>{things.error !== null ? 'failed' : things.data ? `owner ${things.data.owner}` : 'nothing yet'}</p>
        <button onClick={() => adopt(member([]))}>switch</button>
      </>
    )
  }
  const user = userEvent.setup()
  const first = render(
    <SessionProvider>
      <Failing />
    </SessionProvider>,
  )

  await user.click(screen.getByRole('button', { name: 'switch' }))
  stale.resolve({ status: 500, body: { error: { code: 'ERROR', message: 'boom' } } })
  await new Promise((resolve) => setTimeout(resolve, 0))
  expect(screen.queryByText('failed')).not.toBeInTheDocument()

  first.unmount()
  render(
    <SessionProvider>
      <Failing />
    </SessionProvider>,
  )
  expect(await screen.findByText('owner next session')).toBeInTheDocument()
})

test('an invalidation while a read is pending fetches again, and the answer from before the write never wins', async () => {
  const before = deferred<Reply>()
  const after = deferred<Reply>()
  let reads = 0
  mockApi({
    'GET /api/v1/auth/me': ok(member([])),
    'GET /api/v1/things?written': () => {
      reads += 1
      return reads === 1 ? before.promise : after.promise
    },
  })
  function Written() {
    const things = useResource<{ owner: string }>('/api/v1/things?written')
    return <p>{things.data ? `owner ${things.data.owner}` : 'nothing yet'}</p>
  }
  render(
    <SessionProvider>
      <Written />
    </SessionProvider>,
  )

  await screen.findByText('nothing yet')
  // A write lands while the first read is still out; its invalidation must
  // not just wait for that read.
  act(() => invalidate('/api/v1/things'))
  expect(reads).toBe(2)
  after.resolve(ok({ owner: 'after the write' }))
  expect(await screen.findByText('owner after the write')).toBeInTheDocument()
  before.resolve(ok({ owner: 'before the write' }))
  await new Promise((resolve) => setTimeout(resolve, 0))
  expect(screen.getByText('owner after the write')).toBeInTheDocument()
})
