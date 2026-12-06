import { useState } from 'react'
import { Link } from 'react-router-dom'

import { Page, PageHead } from '../components/Shell'
import { ErrorState, Field, Notice, Panel, SkeletonRows, Spinner, Table } from '../components/ui'
import { api, isApiError, ROLE_LABEL, type SessionRow } from '../lib/api'
import { ago, fullTime } from '../lib/format'
import { useAction, useResource, useSession, useToast } from '../state/store'
import { useShell } from './shell-context'

/** Your own account: role, two-factor, and every place you are signed in. */
export default function Account() {
  const { openMenu } = useShell()
  const { user } = useSession()
  const toast = useToast()
  const sessions = useResource<SessionRow[]>('/api/v1/auth/sessions')

  const end = useAction(async (id: string) => {
    await api(`/api/v1/auth/sessions/${id}`, { method: 'DELETE' })
    sessions.reload()
    toast('ok', 'Session ended')
  })

  return (
    <>
      <PageHead title="Account" description={user?.member.username} onMenu={openMenu} />
      <Page>
        <div className="flex flex-col gap-5">
          <Panel title="You">
            <dl className="grid grid-cols-1 gap-x-6 gap-y-3 text-sm sm:grid-cols-[10rem_1fr]">
              <dt className="text-ink-2">Username</dt>
              <dd className="font-medium">{user?.member.username}</dd>
              <dt className="text-ink-2">Organisation</dt>
              <dd>{user?.organization.name}</dd>
              <dt className="text-ink-2">Role</dt>
              <dd>{user ? ROLE_LABEL[user.member.role] : ''}</dd>
              <dt className="text-ink-2">Two-factor</dt>
              <dd>
                {user?.member.totp_enabled ? (
                  <span className="chip border-ok-line bg-ok-bg text-ok">on</span>
                ) : (
                  <span className="flex flex-wrap items-center gap-3">
                    <span className="chip text-ink-3">off</span>
                    <Link to="/app/two-factor" className="text-ink underline underline-offset-4">
                      Turn it on
                    </Link>
                  </span>
                )}
              </dd>
            </dl>
          </Panel>

          <Panel
            title="Where you are signed in"
            description="End any session you do not recognise. It stops working on its next request."
            bodyClass=""
          >
            {sessions.error !== null && (
              <div className="p-4">
                <ErrorState error={sessions.error} onRetry={sessions.reload} />
              </div>
            )}
            {end.error !== null && (
              <div className="p-4">
                <ErrorState error={end.error} />
              </div>
            )}
            <Table
              head={
                <>
                  <th className="head-cell">Browser</th>
                  <th className="head-cell">Address</th>
                  <th className="head-cell">Signed in</th>
                  <th className="head-cell">Last active</th>
                  <th className="head-cell" />
                </>
              }
            >
              {sessions.loading ? (
                <SkeletonRows rows={2} cols={5} />
              ) : (
                <tbody>
                  {(sessions.data ?? []).map((row) => (
                    <tr key={row.id} className="border-b border-line last:border-0">
                      <td className="cell max-w-[22rem] truncate text-ink-2" title={row.user_agent}>
                        {row.user_agent || 'Unknown'}
                        {row.current && <span className="ml-2 chip">this one</span>}
                      </td>
                      <td className="cell font-mono text-[12px] text-ink-2">{row.ip || '—'}</td>
                      <td className="cell text-ink-2" title={fullTime(row.created_at)}>
                        {ago(row.created_at)}
                      </td>
                      <td className="cell text-ink-2" title={fullTime(row.last_seen_at)}>
                        {ago(row.last_seen_at)}
                      </td>
                      <td className="cell text-right">
                        {!row.current && (
                          <button
                            className="btn btn-sm btn-ghost"
                            onClick={() => void end.call(row.id)}
                            disabled={end.pending}
                          >
                            End
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              )}
            </Table>
          </Panel>

          <ChangePassword onDone={sessions.reload} />

          <Notice>To end this session, sign out from the sidebar.</Notice>
        </div>
      </Page>
    </>
  )
}

function ChangePassword({ onDone }: { onDone: () => void }) {
  const toast = useToast()
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')

  const change = useAction(async () => {
    await api('/api/v1/auth/password', {
      method: 'POST',
      body: JSON.stringify({ current_password: current, new_password: next }),
    })
    setCurrent('')
    setNext('')
    onDone()
    toast('ok', 'Password changed. Your other sessions have been signed out.')
  })

  const fieldError = (param: string) =>
    isApiError(change.error) && change.error.param === param ? change.error.message : undefined

  return (
    <Panel title="Password" description="Changing it signs out every other session.">
      <form
        className="grid grid-cols-1 max-w-xl gap-3 sm:grid-cols-2"
        onSubmit={(event) => {
          event.preventDefault()
          void change.call()
        }}
      >
        {change.error !== null && !fieldError('current_password') && !fieldError('password') && (
          <div className="sm:col-span-2">
            <ErrorState error={change.error} />
          </div>
        )}
        <Field label="Current password" htmlFor="current" error={fieldError('current_password')}>
          <input
            id="current"
            className="input"
            type="password"
            autoComplete="current-password"
            value={current}
            onChange={(event) => setCurrent(event.target.value)}
            required
          />
        </Field>
        <Field
          label="New password"
          htmlFor="next"
          hint="At least 12 characters."
          error={fieldError('password') ?? fieldError('new_password')}
        >
          <input
            id="next"
            className="input"
            type="password"
            autoComplete="new-password"
            value={next}
            onChange={(event) => setNext(event.target.value)}
            required
          />
        </Field>
        <div>
          <button
            className="btn btn-primary"
            type="submit"
            disabled={change.pending || !current || next.length < 12}
          >
            {change.pending && <Spinner />}
            Change password
          </button>
        </div>
      </form>
    </Panel>
  )
}
