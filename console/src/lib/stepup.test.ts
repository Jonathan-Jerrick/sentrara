import assert from 'node:assert/strict'
import { test } from 'vitest'

import { onStepUpRequired, withStepUp, type ApiError } from './api'

const stepUpRequired: ApiError = {
  status: 403,
  code: 'STEP_UP_REQUIRED',
  message: 'Enter a code from your authenticator app to confirm this.',
}

test('a sensitive action asks for a code once, then repeats the request', async () => {
  let asked = 0
  let tries = 0
  const off = onStepUpRequired(() => {
    asked += 1
    return Promise.resolve(true)
  })
  const result = await withStepUp(() => {
    tries += 1
    if (tries === 1) throw stepUpRequired
    return Promise.resolve('done')
  })
  off()
  assert.equal(result, 'done')
  assert.equal(asked, 1)
  assert.equal(tries, 2)
})

test('cancelling the prompt gives back the refusal and does not retry', async () => {
  let tries = 0
  const off = onStepUpRequired(() => Promise.resolve(false))
  await assert.rejects(
    withStepUp(() => {
      tries += 1
      throw stepUpRequired
    }),
    (error: unknown) => (error as { code: string }).code === 'STEP_UP_REQUIRED',
  )
  off()
  assert.equal(tries, 1)
})

test('any other refusal is not a prompt', async () => {
  let asked = 0
  const off = onStepUpRequired(() => {
    asked += 1
    return Promise.resolve(true)
  })
  const refusal: ApiError = { status: 403, code: 'INSUFFICIENT_SCOPE', message: 'no' }
  await assert.rejects(
    withStepUp(() => {
      throw refusal
    }),
  )
  off()
  assert.equal(asked, 0)
})

test('requests refused together share one prompt, and each repeats once it is answered', async () => {
  let asked = 0
  let answer: (ok: boolean) => void = () => {}
  const off = onStepUpRequired(() => {
    asked += 1
    return new Promise<boolean>((resolve) => {
      answer = resolve
    })
  })
  const tries = { first: 0, second: 0 }
  const attempt = (name: keyof typeof tries) => () => {
    tries[name] += 1
    if (tries[name] === 1) throw stepUpRequired
    return Promise.resolve(name)
  }
  const both = Promise.all([withStepUp(attempt('first')), withStepUp(attempt('second'))])
  await new Promise((resolve) => setTimeout(resolve, 0))
  answer(true)
  assert.deepEqual(await both, ['first', 'second'])
  off()
  assert.equal(asked, 1)
  assert.deepEqual(tries, { first: 2, second: 2 })
})
