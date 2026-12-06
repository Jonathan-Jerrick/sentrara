import { Link } from 'react-router-dom'

import { IconCheck } from '../components/Icons'
import { Page, PageHead } from '../components/Shell'
import { ErrorState, Notice, Panel, Spinner } from '../components/ui'
import { api, type SetupChecklist } from '../lib/api'
import { invalidate, useAction, useResource, useSession, useToast } from '../state/store'
import { useShell } from './shell-context'

/** The five steps to a first policy in shadow, each read from what exists. */
export default function Setup() {
  const { openMenu } = useShell()
  const toast = useToast()
  const { user } = useSession()
  const checklist = useResource<SetupChecklist>('/api/v1/setup')
  const data = checklist.data
  const first = data?.first_application_id ?? user?.applications[0]?.id ?? null
  const call = useAction(async () => {
    const result = await api<{ status: number; outcome: string | null }>(
      `/api/v1/applications/${first}/test-call`,
      { method: 'POST' },
    )
    invalidate('/api/v1/setup')
    toast(result.status === 200 ? 'ok' : 'bad', `Test call answered ${result.status} (${result.outcome ?? 'no outcome'})`)
  })

  const action: Record<string, React.ReactNode> = {
    application: (
      <Link className="btn btn-sm" to="/app/new">
        Create an application
      </Link>
    ),
    provider: first ? (
      <Link className="btn btn-sm" to={`/app/a/${first}/settings`}>
        Open Settings
      </Link>
    ) : null,
    test_call: first ? (
      <button className="btn btn-sm btn-primary" disabled={call.pending} onClick={() => void call.call()}>
        {call.pending && <Spinner />}
        Send a test call
      </button>
    ) : null,
    policy: (
      <Link className="btn btn-sm" to={first ? `/app/a/${first}/policies` : '/app/policies'}>
        Open Policies
      </Link>
    ),
    team: (
      <Link className="btn btn-sm" to="/app/members">
        Invite someone
      </Link>
    ),
  }

  return (
    <>
      <PageHead title="Setup checklist" onMenu={openMenu} />
      <Page>
        <div className="flex flex-col gap-4">
          {checklist.error !== null && <ErrorState error={checklist.error} onRetry={checklist.reload} />}
          {!data ? (
            checklist.error === null && <Spinner label="Checking" />
          ) : (
            <>
              {data.done && <Notice>Every step is done. The checklist no longer shows on the Overview.</Notice>}
              <Panel>
                <ol className="flex flex-col divide-y divide-line">
                  {data.steps.map((step, index) => (
                    <li key={step.key} className="flex flex-wrap items-center justify-between gap-3 py-3">
                      <span className="flex items-center gap-3 text-sm">
                        <span
                          aria-hidden="true"
                          className={`grid size-7 shrink-0 place-items-center rounded-full border text-xs tabular ${
                            step.done ? 'border-ok-line bg-ok-bg text-ok' : 'border-line-2 text-ink-2'
                          }`}
                        >
                          {step.done ? <IconCheck size={14} /> : index + 1}
                        </span>
                        <span>
                          {step.label}
                          <span className="block text-xs text-ink-3">{step.done ? 'Done' : 'To do'}</span>
                        </span>
                      </span>
                      {!step.done && action[step.key]}
                    </li>
                  ))}
                </ol>
              </Panel>
              <p className="text-[13px] text-ink-3">
                The test call uses a test key made for it and revoked straight after; it is answered by the mock
                provider, never a real one.
              </p>
              {call.error !== null && <ErrorState error={call.error} />}
            </>
          )}
        </div>
      </Page>
    </>
  )
}
