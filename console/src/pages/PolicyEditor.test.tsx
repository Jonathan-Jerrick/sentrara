import { act, screen, waitFor } from '@testing-library/react'
import { expect, test, vi } from 'vitest'

import type { Permission, Policy, Preview, Revision, Rule } from '../lib/api'
import { invalidate } from '../state/store'
import { conflict, deferred, member, mockApi, ok, renderRoutes, type Reply } from '../test/harness'
import PolicyEditor from './PolicyEditor'

const WRITER: Permission[] = ['policies.read', 'policies.write', 'policies.approve']
const PREVIEW = '/api/v1/policies/preview'

const routes = [
  { path: '/app/policies/new', element: <PolicyEditor /> },
  { path: '/app/policies/:id', element: <PolicyEditor /> },
  { path: '/app/a/:applicationId/policies/new', element: <PolicyEditor /> },
  { path: '/app/a/:applicationId/policies/:id', element: <PolicyEditor /> },
]

function rule(id: string, extra: Partial<Rule> = {}): Rule {
  return {
    id,
    description: '',
    action: 'flag',
    when: { type: 'signal', signal: 'secret.*', where: 'prompt', min_count: 1 },
    ...extra,
  }
}

function policy(id: string, extra: Partial<Policy> = {}): Policy {
  return {
    id,
    name: `p-${id}`,
    display_name: `Policy ${id}`,
    mode: 'shadow',
    version: 1,
    application_id: null,
    locked: false,
    definition: { rules: [rule('r1')] },
    author_id: null,
    author: 'asha',
    enforced_version: null,
    approved_by: null,
    approved_at: null,
    requested_by: null,
    requested_at: null,
    approved_single: false,
    can_approve: false,
    approval_blocker: null,
    approves_as_single: false,
    topics_missing: [],
    created_at: '2026-11-01T00:00:00Z',
    updated_at: '2026-11-01T00:00:00Z',
    ...extra,
  }
}

function revision(version: number, rules: Rule[]): Revision {
  return {
    version,
    mode: 'shadow',
    note: '',
    author: 'asha',
    approved_by: null,
    approved_at: null,
    approval_note: '',
    single_approver: false,
    enforcing: false,
    created_at: '2026-11-01T00:00:00Z',
    definition: { rules },
  }
}

function replay(examined: number): Preview {
  return {
    examined,
    window_days: 30,
    truncated: false,
    would_block: 0,
    would_flag: 1,
    unaffected: examined - 1,
    by_rule: [],
    samples: [],
  }
}

/** A policy the API serves, with the editor's other reads answered. */
function served(...policies: Policy[]) {
  const routesFor: Record<string, Reply> = {}
  for (const p of policies) {
    routesFor[`GET /api/v1/policies/${p.id}`] = ok(p)
    routesFor[`GET /api/v1/policies/${p.id}/revisions`] = ok([revision(p.version, p.definition.rules)])
  }
  return routesFor
}

test('opening another policy shows that policy, not the draft of the last one', async () => {
  mockApi({
    'GET /api/v1/auth/me': ok(member(WRITER)),
    [`POST ${PREVIEW}`]: ok(replay(10)),
    ...served(policy('pa'), policy('pb', { definition: { rules: [rule('only-in-b')] } })),
  })
  const { router, user } = renderRoutes(routes, '/app/policies/pa')

  await user.type(await screen.findByDisplayValue('Policy pa'), ' edited')
  await act(() => router.navigate('/app/policies/pb'))

  expect(await screen.findByDisplayValue('Policy pb')).toBeInTheDocument()
  expect(screen.getByLabelText('Rule name')).toHaveValue('only-in-b')
  expect(screen.queryByDisplayValue('Policy pa edited')).not.toBeInTheDocument()
})

test('every application in scope replays against every application', async () => {
  const api = mockApi({
    'GET /api/v1/auth/me': ok(member(WRITER)),
    [`POST ${PREVIEW}`]: ok(replay(10)),
  })
  const { user } = renderRoutes(routes, '/app/a/app-1/policies/new')
  const replays = () => api.to('POST', PREVIEW).map((call) => (call.body as { application_id: string | null }).application_id)

  await waitFor(() => expect(replays()).toEqual(['app-1']))
  await user.click(await screen.findByRole('button', { name: 'Every application' }))
  await waitFor(() => expect(replays()).toEqual(['app-1', null]))
})

test('only the latest replay may show its result', async () => {
  const first = deferred<Reply>()
  const second = deferred<Reply>()
  const api = mockApi({
    'GET /api/v1/auth/me': ok(member(WRITER)),
    [`POST ${PREVIEW}`]: () => (api.to('POST', PREVIEW).length === 1 ? first.promise : second.promise),
    ...served(policy('pr')),
  })
  const { user } = renderRoutes(routes, '/app/policies/pr')

  await waitFor(() => expect(api.to('POST', PREVIEW)).toHaveLength(1))
  await user.type(screen.getByLabelText('Rule name'), 'x')
  await waitFor(() => expect(api.to('POST', PREVIEW)).toHaveLength(2))

  second.resolve(ok(replay(222)))
  expect(await screen.findByText('/ 222')).toBeInTheDocument()
  first.resolve(ok(replay(111)))
  await new Promise((resolve) => setTimeout(resolve, 0))
  expect(screen.getByText('/ 222')).toBeInTheDocument()
  expect(screen.queryByText('/ 111')).not.toBeInTheDocument()
})

test("removing a rule leaves the next rule's exceptions as that rule had them", async () => {
  mockApi({
    'GET /api/v1/auth/me': ok(member(WRITER)),
    [`POST ${PREVIEW}`]: ok(replay(10)),
    ...served(
      policy('pk', {
        definition: { rules: [rule('first'), rule('second', { unless: { models: ['model-b'] } })] },
      }),
    ),
  })
  const { user } = renderRoutes(routes, '/app/policies/pk')

  const models = await screen.findByLabelText('Except these models')
  await user.clear(models)
  await user.type(models, 'model-b, typed')
  // Renaming keeps the rule's editor: what was typed is still there.
  const names = screen.getAllByLabelText('Rule name')
  await user.type(names[1]!, '-renamed')
  expect(screen.getByLabelText('Except these models')).toHaveValue('model-b, typed')

  await user.click(screen.getByRole('button', { name: 'Remove first' }))
  expect(screen.getByLabelText('Rule name')).toHaveValue('second-renamed')
  expect(screen.getByLabelText('Except these models')).toHaveValue('model-b, typed')
})

test('approving sends the version on screen, and a newer one is shown when refused', async () => {
  let reads = 0
  const api = mockApi({
    'GET /api/v1/auth/me': ok(member(WRITER)),
    [`POST ${PREVIEW}`]: ok(replay(10)),
    'GET /api/v1/policies/pv': () => {
      reads += 1
      const waiting = { mode: 'awaiting_approval' as const, can_approve: true }
      const shown = reads === 1 ? { version: 3 } : { version: 4, definition: { rules: [rule('added-in-v4')] } }
      return ok(policy('pv', { ...waiting, ...shown }))
    },
    'GET /api/v1/policies/pv/revisions': ok([revision(3, [rule('r1')])]),
    'POST /api/v1/policies/pv/approve': conflict(
      'This policy changed since you opened it. Review the current revision before approving.',
    ),
  })
  const { user } = renderRoutes(routes, '/app/policies/pv')

  await user.click(await screen.findByRole('button', { name: 'Approve and enforce' }))

  expect(api.to('POST', '/api/v1/policies/pv/approve')[0]?.body).toEqual({ note: '', version: 3 })
  expect(
    await screen.findByText('This policy changed since you opened it. Review the current revision before approving.'),
  ).toBeInTheDocument()
  expect(await screen.findByText('p-pv, version 4')).toBeInTheDocument()
  expect(await screen.findByDisplayValue('added-in-v4')).toBeInTheDocument()
})

test('restoring a revision puts its rules in the editor', async () => {
  vi.spyOn(window, 'confirm').mockReturnValue(true)
  let restored = false
  const current = policy('ps', { version: 2, definition: { rules: [rule('current-rule')] } })
  const after = policy('ps', { version: 3, definition: { rules: [rule('old-rule')] } })
  mockApi({
    'GET /api/v1/auth/me': ok(member(WRITER)),
    [`POST ${PREVIEW}`]: ok(replay(10)),
    'GET /api/v1/policies/ps': () => ok(restored ? after : current),
    'GET /api/v1/policies/ps/revisions': ok([revision(2, [rule('current-rule')]), revision(1, [rule('old-rule')])]),
    'POST /api/v1/policies/ps/revisions/1/restore': () => {
      restored = true
      return ok(after)
    },
  })
  const { user } = renderRoutes(routes, '/app/policies/ps')

  expect(await screen.findByDisplayValue('current-rule')).toBeInTheDocument()
  await user.click(await screen.findByRole('button', { name: 'Restore' }))

  expect(await screen.findByDisplayValue('old-rule')).toBeInTheDocument()
  expect(screen.queryByDisplayValue('current-rule')).not.toBeInTheDocument()
})

test('a background refresh leaves unsaved edits alone', async () => {
  let reads = 0
  mockApi({
    'GET /api/v1/auth/me': ok(member(WRITER)),
    [`POST ${PREVIEW}`]: ok(replay(10)),
    'GET /api/v1/policies/pe': () => {
      reads += 1
      return ok(policy('pe', { version: reads, display_name: `Policy pe v${reads}` }))
    },
    'GET /api/v1/policies/pe/revisions': ok([revision(1, [rule('r1')])]),
  })
  const { user } = renderRoutes(routes, '/app/policies/pe')

  await user.type(await screen.findByDisplayValue('Policy pe v1'), ' edited')
  act(() => invalidate('/api/v1/policies/pe'))

  expect(await screen.findByText('p-pe, version 2')).toBeInTheDocument()
  expect(screen.getByDisplayValue('Policy pe v1 edited')).toBeInTheDocument()
})

test('a policy with no rules opens with none, not a rule it never had', async () => {
  mockApi({
    'GET /api/v1/auth/me': ok(member(WRITER)),
    [`POST ${PREVIEW}`]: ok(replay(10)),
    ...served(policy('pe', { definition: { rules: [] } })),
  })
  renderRoutes(routes, '/app/policies/pe')

  expect(await screen.findByText('No rules yet. A policy needs at least one to be saved.')).toBeInTheDocument()
})

test('a save names the revision it was opened from, and a stale save says so and keeps nothing', async () => {
  let reads = 0
  const stale = 'Someone saved version 4 of this policy after you opened version 3. Your changes were not saved: load the latest version, then make them again.'
  const api = mockApi({
    'GET /api/v1/auth/me': ok(member(WRITER)),
    [`POST ${PREVIEW}`]: ok(replay(10)),
    'GET /api/v1/policies/pc': () => {
      reads += 1
      return ok(
        reads === 1
          ? policy('pc', { version: 3 })
          : policy('pc', { version: 4, display_name: 'Renamed by someone', definition: { rules: [rule('theirs')] } }),
      )
    },
    'GET /api/v1/policies/pc/revisions': ok([revision(3, [rule('r1')])]),
    'PATCH /api/v1/policies/pc': conflict(stale),
  })
  const { user } = renderRoutes(routes, '/app/policies/pc')

  await user.type(await screen.findByDisplayValue('Policy pc'), ' mine')
  await user.click(screen.getByRole('button', { name: 'Save revision' }))

  expect(api.to('PATCH', '/api/v1/policies/pc')[0]?.body).toMatchObject({ version: 3, display_name: 'Policy pc mine' })
  expect(await screen.findByText(stale)).toBeInTheDocument()
  await user.click(screen.getByRole('button', { name: 'Load the latest version' }))

  expect(await screen.findByDisplayValue('Renamed by someone')).toBeInTheDocument()
  expect(screen.getByDisplayValue('theirs')).toBeInTheDocument()
  expect(screen.queryByText(stale)).not.toBeInTheDocument()
})

test('a second save names the revision the first one made', async () => {
  let saves = 0
  const api = mockApi({
    'GET /api/v1/auth/me': ok(member(WRITER)),
    [`POST ${PREVIEW}`]: ok(replay(10)),
    ...served(policy('pn', { version: 1 })),
    'PATCH /api/v1/policies/pn': () => {
      saves += 1
      return ok(policy('pn', { version: 1 + saves }))
    },
  })
  const { user } = renderRoutes(routes, '/app/policies/pn')

  const name = await screen.findByDisplayValue('Policy pn')
  await user.type(name, ' a')
  await user.click(screen.getByRole('button', { name: 'Save revision' }))
  await waitFor(() => expect(api.to('PATCH', '/api/v1/policies/pn')).toHaveLength(1))
  await user.type(name, 'b')
  await user.click(screen.getByRole('button', { name: 'Save revision' }))

  await waitFor(() => expect(api.to('PATCH', '/api/v1/policies/pn')).toHaveLength(2))
  expect(api.to('PATCH', '/api/v1/policies/pn').map((call) => (call.body as { version: number }).version)).toEqual([1, 2])
})
