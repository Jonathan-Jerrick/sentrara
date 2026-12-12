import { expect, test } from 'vitest'

import { renderRoutes } from '../test/harness'
import Landing from './Landing'

test('the landing page claims no latency figure', () => {
  // Public numbers must be measured; none of ours is a per-call latency.
  renderRoutes([{ path: '/', element: <Landing /> }], '/')
  expect(document.body.textContent).not.toMatch(/\d\s*ms\b|latency/i)
})
