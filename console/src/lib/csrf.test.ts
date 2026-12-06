import assert from 'node:assert/strict'
import { afterEach, test, vi } from 'vitest'

import { api } from './api'

const refusal = (code: string) =>
  new Response(JSON.stringify({ error: { code, message: 'refused' } }), { status: 403 })

function setToken(value: string) {
  document.cookie = `sentrara_csrf=${value}; path=/`
}

afterEach(() => setToken('gone; max-age=0'))

const write = (path: string) => api(path, { method: 'POST', body: '{}' })
const code = (expected: string) => (error: unknown) => (error as { code: string }).code === expected

test('a write refused because a parallel response replaced the token goes once more with the new one', async () => {
  setToken('first')
  const sent: string[] = []
  vi.stubGlobal('fetch', (_: string, init: RequestInit) => {
    sent.push(new Headers(init.headers).get('x-csrf-token') ?? '')
    if (sent.length === 1) {
      setToken('second') // another response set its own token meanwhile
      return Promise.resolve(refusal('CSRF_FAILED'))
    }
    return Promise.resolve(new Response(JSON.stringify({ ok: true }), { status: 200 }))
  })
  assert.deepEqual(await write('/api/v1/invites/accept'), { ok: true })
  assert.deepEqual(sent, ['first', 'second'])
})

test('a refusal with the same token still held is not retried', async () => {
  setToken('only')
  let calls = 0
  vi.stubGlobal('fetch', () => {
    calls += 1
    return Promise.resolve(refusal('CSRF_FAILED'))
  })
  await assert.rejects(write('/api/v1/invites/accept'), code('CSRF_FAILED'))
  assert.equal(calls, 1)
})

test('any other refusal is not retried, even when the token changed', async () => {
  setToken('before')
  let calls = 0
  vi.stubGlobal('fetch', () => {
    calls += 1
    setToken('after')
    return Promise.resolve(refusal('INSUFFICIENT_SCOPE'))
  })
  await assert.rejects(write('/api/v1/members'), code('INSUFFICIENT_SCOPE'))
  assert.equal(calls, 1)
})
