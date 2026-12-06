import assert from 'node:assert/strict'
import { afterEach, test, vi } from 'vitest'

import { backlogLine, bucketLabel, localDay, money, plural, simulatorWord } from './format'

const at = '2026-11-27T10:30:00Z'

test('a day label keeps the whole date in a day-first locale', () => {
  assert.equal(bucketLabel(at, 'day', 'en-IN', 'Asia/Kolkata'), '27 Nov')
})

test('a day label keeps the whole date in a month-first locale', () => {
  assert.equal(bucketLabel(at, 'day', 'en-US', 'UTC'), 'Nov 27')
})

test('an hour label is the time of day', () => {
  assert.equal(bucketLabel(at, 'hour', 'en-GB', 'Asia/Kolkata'), '16:00')
})

test('the backlog line says when nothing waits, and how old the oldest is', () => {
  assert.equal(backlogLine({ waiting: 0, oldest_age_s: null }), 'Nothing waiting to be written')
  assert.equal(backlogLine({ waiting: 3, oldest_age_s: 12.4 }), '3 waiting to be written, oldest 12 s')
  assert.equal(backlogLine({ waiting: 1200, oldest_age_s: 400 }), '1,200 waiting to be written, oldest 7 min')
})

test('money has one rule: cents from a cent up, two significant figures below', () => {
  assert.equal(money(0), '$0')
  assert.equal(money(0.01), '$0.01')
  assert.equal(money(0.00996), '$0.01')
  assert.equal(money(0.0079), '$0.0079')
  assert.equal(money(0.00016), '$0.00016')
  assert.equal(money(0.000000153), '$0.00000015')
  assert.equal(money(0.5), '$0.50')
  assert.equal(money(1234.5), '$1,234.50')
})

test('a count names one thing in the singular', () => {
  assert.equal(plural(1, 'record'), '1 record')
  assert.equal(plural(0, 'record'), '0 records')
  assert.equal(plural(1200, 'call'), '1,200 calls')
})

test('the simulator reads as one word, and a pause shows before the simulator notices', () => {
  const by = { by: 'demo-admin', at: at }
  assert.equal(simulatorWord({ state: 'running' }), 'Running')
  assert.equal(simulatorWord({ state: 'running', paused_by: by }), 'Pausing…')
  assert.equal(simulatorWord({ state: 'paused', reason: 'paused by demo-admin', paused_by: by }), 'Paused')
  assert.equal(simulatorWord({ state: 'paused', reason: 'paused by demo-admin' }), 'Resuming…')
  assert.equal(simulatorWord({ state: 'paused', reason: 'daily cap reached' }), 'Paused')
  assert.equal(simulatorWord({ state: 'off' }), 'Off')
})

afterEach(() => vi.useRealTimers())

test('a date input defaults to the local day, not the UTC one', () => {
  // Local wall-clock times: past midnight east of UTC, late evening west of it.
  for (const [hour, minute] of [[1, 40], [23, 30]]) {
    vi.useFakeTimers({ now: new Date(2026, 11, 5, hour, minute) })
    assert.equal(localDay(), '2026-12-05')
    assert.equal(localDay(-30), '2026-11-05')
  }
})
