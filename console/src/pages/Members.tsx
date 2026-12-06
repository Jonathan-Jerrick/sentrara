import { useState } from 'react'

import { IconPlus, IconTrash } from '../components/Icons'
import { Page, PageHead } from '../components/Shell'
import {
  Copy,
  ErrorState,
  Field,
  Notice,
  Panel,
  SkeletonRows,
  Spinner,
  Table,
} from '../components/ui'
import {
  api,
  ROLE_LABEL,
  type AssignedApplication,
  type CreatedInvite,
  type InviteRow,
  type MemberRow,
  type Role,
  type SessionRow,
} from '../lib/api'
import { ago, fullTime } from '../lib/format'
import { useAction, useResource, useSession, useToast } from '../state/store'
import { useShell } from './shell-context'

const ROLES = Object.keys(ROLE_LABEL) as Role[]

/**
 * Members, roles and invites.
 *
 * Owner and Admin can invite; only an Owner can change a role, remove someone,
 * or invite another Owner. Invites are links to copy and send: nothing is emailed.
 */
export default function Members() {
  const { openMenu } = useShell()
  const { user, can } = useSession()
  const toast = useToast()
  const members = useResource<MemberRow[]>('/api/v1/members')
  const invites = useResource<InviteRow[]>('/api/v1/invites')
  const manage = can('members.manage')
  const [watching, setWatching] = useState<{ id: string; username: string } | null>(null)
  const isOwner = user?.member.role === 'owner'

  const [inviting, setInviting] = useState(false)
  const [role, setRole] = useState<Role>('developer')
  const [link, setLink] = useState<string | null>(null)
  const [reset, setReset] = useState<{ username: string; link: string } | null>(null)

  const invite = useAction(async () => {
    const created = await api<CreatedInvite>('/api/v1/invites', {
      method: 'POST',
      body: JSON.stringify({ role }),
    })
    // In the fragment, so the token never reaches a server log on the way in.
    setLink(`${window.location.origin}/invite#${created.token}`)
    setInviting(false)
    invites.reload()
  })

  const revokeInvite = useAction(async (id: string) => {
    await api(`/api/v1/invites/${id}`, { method: 'DELETE' })
    invites.reload()
  })

  const changeRole = useAction(async (id: string, next: Role) => {
    await api(`/api/v1/members/${id}`, { method: 'PATCH', body: JSON.stringify({ role: next }) })
    members.reload()
    toast('ok', 'Role changed')
  })

  const remove = useAction(async (id: string) => {
    await api(`/api/v1/members/${id}`, { method: 'DELETE' })
    members.reload()
    toast('ok', 'Member removed and signed out')
  })

  const resetTwoFactor = useAction(async (id: string) => {
    await api(`/api/v1/members/${id}/two-factor/reset`, { method: 'POST' })
    members.reload()
    toast('ok', 'Two-factor reset. They are signed out and must set it up again.')
  })

  const resetLink = useAction(async (id: string, username: string) => {
    const created = await api<{ token: string; expires_at: string }>(
      `/api/v1/members/${id}/password-reset`,
      { method: 'POST' },
    )
    setReset({ username, link: `${window.location.origin}/reset#${created.token}` })
  })

  // Owner and Admin recover others; only an Owner recovers an Owner; nobody themselves.
  const recoverable = (row: MemberRow) =>
    can('members.recover') && row.id !== user?.member.id && (row.role !== 'owner' || isOwner)

  const pending = (invites.data ?? []).filter((row) => row.status === 'pending')

  return (
    <>
      <PageHead
        title="Members"
        description={user?.organization.name}
        onMenu={openMenu}
        actions={
          <button className="btn btn-sm btn-primary" onClick={() => setInviting((v) => !v)}>
            <IconPlus size={14} />
            Invite
          </button>
        }
      />
      <Page>
        <div className="flex flex-col gap-5">
          {link && (
            <Panel title="Invite link">
              <Notice tone="warn">
                Copy this now and send it yourself. It works once, and it is not shown again.
              </Notice>
              <div className="mt-2 flex items-center gap-2 rounded-lg border border-line bg-canvas px-3 py-2.5">
                <code className="scroll-x flex-1 font-mono text-[13px]">{link}</code>
                <Copy text={link} />
              </div>
            </Panel>
          )}

          {reset && (
            <Panel title={`Password reset link for ${reset.username}`}>
              <Notice tone="warn">
                Copy this now and send it to them yourself. It works once, for one hour, and is not
                shown again.
              </Notice>
              <div className="mt-2 flex items-center gap-2 rounded-lg border border-line bg-canvas px-3 py-2.5">
                <code className="scroll-x flex-1 font-mono text-[13px]">{reset.link}</code>
                <Copy text={reset.link} />
              </div>
            </Panel>
          )}

          {inviting && (
            <Panel title="Invite someone">
              <form
                className="flex flex-wrap items-end gap-3"
                onSubmit={(event) => {
                  event.preventDefault()
                  void invite.call()
                }}
              >
                {invite.error !== null && (
                  <div className="w-full">
                    <ErrorState error={invite.error} />
                  </div>
                )}
                <Field label="Role" htmlFor="invite-role">
                  <select
                    id="invite-role"
                    className="input cursor-pointer"
                    value={role}
                    onChange={(event) => setRole(event.target.value as Role)}
                  >
                    {ROLES.filter((r) => r !== 'owner' || isOwner).map((r) => (
                      <option key={r} value={r}>
                        {ROLE_LABEL[r]}
                      </option>
                    ))}
                  </select>
                </Field>
                <button className="btn btn-primary" type="submit" disabled={invite.pending}>
                  {invite.pending && <Spinner />}
                  Create link
                </button>
                <button type="button" className="btn btn-ghost" onClick={() => setInviting(false)}>
                  Cancel
                </button>
              </form>
            </Panel>
          )}

          <Panel title="People" bodyClass="">
            {members.error !== null && (
              <div className="p-4">
                <ErrorState error={members.error} onRetry={members.reload} />
              </div>
            )}
            {[changeRole, remove, resetTwoFactor, resetLink].some((a) => a.error !== null) && (
              <div className="p-4">
                <ErrorState
                  error={
                    changeRole.error ?? remove.error ?? resetTwoFactor.error ?? resetLink.error
                  }
                />
              </div>
            )}
            <Table
              head={
                <>
                  <th className="head-cell">Member</th>
                  <th className="head-cell">Role</th>
                  <th className="head-cell">Two-factor</th>
                  <th className="head-cell">Last sign-in</th>
                  <th className="head-cell">Sessions</th>
                  <th className="head-cell" />
                </>
              }
            >
              {members.loading ? (
                <SkeletonRows rows={3} cols={6} />
              ) : (
                <tbody>
                  {(members.data ?? []).map((row) => {
                    const self = row.id === user?.member.id
                    return (
                      <tr key={row.id} className="border-b border-line last:border-0">
                        <td className="cell font-medium">
                          {row.username}
                          {self && <span className="ml-2 chip">you</span>}
                        </td>
                        <td className="cell">
                          {manage && !self ? (
                            <select
                              className="input max-w-[12rem] cursor-pointer py-1"
                              value={row.role}
                              aria-label={`Role for ${row.username}`}
                              disabled={changeRole.pending}
                              onChange={(event) => void changeRole.call(row.id, event.target.value as Role)}
                            >
                              {ROLES.map((r) => (
                                <option key={r} value={r}>
                                  {ROLE_LABEL[r]}
                                </option>
                              ))}
                            </select>
                          ) : (
                            ROLE_LABEL[row.role]
                          )}
                        </td>
                        <td className="cell">
                          <span
                            className={`chip ${row.totp_enabled ? 'border-ok-line bg-ok-bg text-ok' : 'text-ink-3'}`}
                          >
                            {row.totp_enabled ? 'on' : 'off'}
                          </span>
                        </td>
                        <td className="cell text-ink-2">{row.last_login_at ? ago(row.last_login_at) : 'never'}</td>
                        <td className="cell tabular text-ink-2">
                          {manage && row.active_sessions > 0 ? (
                            <button
                              className="btn btn-sm btn-ghost tabular"
                              aria-expanded={watching?.id === row.id}
                              onClick={() =>
                                setWatching(watching?.id === row.id ? null : { id: row.id, username: row.username })
                              }
                            >
                              {row.active_sessions} · {watching?.id === row.id ? 'hide' : 'show'}
                            </button>
                          ) : (
                            row.active_sessions
                          )}
                        </td>
                        <td className="cell text-right whitespace-nowrap">
                          {recoverable(row) && (
                            <>
                              {row.totp_enabled && (
                                <button
                                  className="btn btn-sm btn-ghost"
                                  disabled={resetTwoFactor.pending}
                                  onClick={() => {
                                    if (
                                      window.confirm(
                                        `Reset two-factor for ${row.username}? They are signed out and must set it up again.`,
                                      )
                                    ) {
                                      void resetTwoFactor.call(row.id)
                                    }
                                  }}
                                >
                                  Reset two-factor
                                </button>
                              )}
                              <button
                                className="btn btn-sm btn-ghost"
                                disabled={resetLink.pending}
                                onClick={() => void resetLink.call(row.id, row.username)}
                              >
                                Reset link
                              </button>
                            </>
                          )}
                          {manage && !self && (
                            <button
                              className="btn btn-sm btn-ghost"
                              disabled={remove.pending}
                              onClick={() => {
                                if (window.confirm(`Remove ${row.username}? They are signed out at once.`)) {
                                  void remove.call(row.id)
                                }
                              }}
                            >
                              <IconTrash size={14} />
                              Remove
                            </button>
                          )}
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              )}
            </Table>
          </Panel>

          {manage && watching && (
            <MemberSessions
              key={watching.id}
              member={watching}
              self={watching.id === user?.member.id}
              onChanged={members.reload}
            />
          )}

          {can('members.assign') &&
            (members.data ?? []).some((row) => row.role === 'support_agent') && (
              <Panel
                title="Support agents' applications"
                description="A Support agent sees only the applications ticked here: their dashboards and customers. Any other application looks to them as if it does not exist."
              >
                <div className="flex flex-col divide-y divide-line">
                  {(members.data ?? [])
                    .filter((row) => row.role === 'support_agent')
                    .map((row) => (
                      <Assignments key={row.id} member={row} />
                    ))}
                </div>
              </Panel>
            )}

          <Panel title="Pending invites" bodyClass="">
            {revokeInvite.error !== null && (
              <div className="p-4">
                <ErrorState error={revokeInvite.error} />
              </div>
            )}
            <Table
              head={
                <>
                  <th className="head-cell">Role</th>
                  <th className="head-cell">Invited by</th>
                  <th className="head-cell">Expires</th>
                  <th className="head-cell" />
                </>
              }
            >
              <tbody>
                {pending.length === 0 && (
                  <tr>
                    <td className="cell text-ink-2" colSpan={4}>
                      None waiting.
                    </td>
                  </tr>
                )}
                {pending.map((row) => (
                  <tr key={row.id} className="border-b border-line last:border-0">
                    <td className="cell">{ROLE_LABEL[row.role]}</td>
                    <td className="cell text-ink-2">{row.created_by ?? '—'}</td>
                    <td className="cell text-ink-2" title={fullTime(row.expires_at)}>
                      {fullTime(row.expires_at)}
                    </td>
                    <td className="cell text-right">
                      {(row.role !== 'owner' || isOwner) && (
                        <button
                          className="btn btn-sm btn-ghost"
                          onClick={() => void revokeInvite.call(row.id)}
                          disabled={revokeInvite.pending}
                        >
                          Revoke
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </Table>
          </Panel>
        </div>
      </Page>
    </>
  )
}

function Assignments({ member }: { member: MemberRow }) {
  const { user } = useSession()
  const toast = useToast()
  const url = `/api/v1/members/${member.id}/applications`
  const assigned = useResource<AssignedApplication[]>(url)
  const [chosen, setChosen] = useState<Set<string> | null>(null)
  // Saving replaces every assignment, so the boxes stay hidden (see below) until
  // the current ones have loaded; an empty guess would save as "none".
  const current = chosen ?? new Set((assigned.data ?? []).map((a) => a.id))
  const applications = user?.applications ?? []

  const save = useAction(async () => {
    await api<AssignedApplication[]>(url, {
      method: 'PUT',
      body: JSON.stringify({ application_ids: [...current] }),
    })
    setChosen(null)
    assigned.reload()
    toast('ok', `Saved for ${member.username}`)
  })

  const flip = (id: string) => {
    const next = new Set(current)
    if (next.has(id)) next.delete(id)
    else next.add(id)
    setChosen(next)
  }

  return (
    <div className="flex flex-col gap-2 py-3 first:pt-0 last:pb-0">
      <div className="text-sm font-medium">{member.username}</div>
      {assigned.error !== null && <ErrorState error={assigned.error} onRetry={assigned.reload} />}
      {save.error !== null && <ErrorState error={save.error} />}
      {assigned.loading ? (
        <div className="shimmer h-5 w-48 rounded" />
      ) : !assigned.data ? null : applications.length === 0 ? (
        <p className="text-sm text-ink-3">No applications yet.</p>
      ) : (
        <div className="flex flex-wrap items-center gap-x-5 gap-y-2">
          {applications.map((application) => (
            <label key={application.id} className="flex cursor-pointer items-center gap-2 text-sm">
              <input
                type="checkbox"
                className="size-4 cursor-pointer accent-[var(--action)]"
                checked={current.has(application.id)}
                onChange={() => flip(application.id)}
              />
              {application.name}
            </label>
          ))}
          <button
            className="btn btn-sm"
            disabled={save.pending || chosen === null}
            onClick={() => void save.call()}
          >
            {save.pending && <Spinner />}
            Save
          </button>
        </div>
      )}
    </div>
  )
}

/** One member's active sessions, for the Owner, who may end any of them. */
function MemberSessions({
  member,
  self,
  onChanged,
}: {
  member: { id: string; username: string }
  self: boolean
  onChanged: () => void
}) {
  const toast = useToast()
  const sessions = useResource<SessionRow[]>(`/api/v1/members/${member.id}/sessions`)
  const end = useAction(async (id: string) => {
    await api(`/api/v1/auth/sessions/${id}`, { method: 'DELETE' })
    sessions.reload()
    onChanged()
    toast('ok', 'Session ended')
  })
  return (
    <Panel
      title={`Sessions of ${member.username}`}
      description="Ending a session signs that browser out on its next request. Your own are also on the Account page."
      bodyClass=""
    >
      {(sessions.error ?? end.error) !== null && (
        <div className="p-4">
          <ErrorState error={sessions.error ?? end.error} onRetry={sessions.reload} />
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
        {sessions.loading && !sessions.data ? (
          <SkeletonRows rows={2} cols={5} />
        ) : (
          <tbody>
            {(sessions.data ?? []).length === 0 && (
              <tr>
                <td colSpan={5} className="cell text-ink-3">
                  No active sessions.
                </td>
              </tr>
            )}
            {(sessions.data ?? []).map((row) => (
              <tr key={row.id} className="border-b border-line last:border-0">
                <td className="cell max-w-[22rem] truncate text-ink-2" title={row.user_agent}>
                  {row.user_agent || 'Unknown'}
                  {self && row.current && <span className="ml-2 chip">this one</span>}
                </td>
                <td className="cell font-mono text-[12px] text-ink-2">{row.ip || '—'}</td>
                <td className="cell text-ink-2" title={fullTime(row.created_at)}>
                  {ago(row.created_at)}
                </td>
                <td className="cell text-ink-2" title={fullTime(row.last_seen_at)}>
                  {ago(row.last_seen_at)}
                </td>
                <td className="cell text-right">
                  {!(self && row.current) && (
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
  )
}
