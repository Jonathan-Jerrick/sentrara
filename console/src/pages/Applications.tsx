import { Link } from 'react-router-dom'

import { IconPlus } from '../components/Icons'
import { Page, PageHead } from '../components/Shell'
import { DemoTag, Empty, ErrorState, Panel } from '../components/ui'
import type { Application } from '../lib/api'
import { ago } from '../lib/format'
import { useResource, useSession } from '../state/store'
import { useShell } from './shell-context'

const USE_CASE: Record<string, string> = {
  customer_facing: 'Customer-facing',
  internal: 'Internal',
  decision_support: 'Decision support',
}

/**
 * The organisation's applications.
 *
 * Roles that may read application settings see the provider and key state;
 * roles that only see dashboards (Viewer, Privacy officer) get the names they
 * can open, which `/me` already carries.
 */
export default function Applications() {
  const { openMenu } = useShell()
  const { user, can } = useSession()
  const detailed = useResource<Application[]>(can('applications.read') ? '/api/v1/applications' : null)
  const summaries = user?.applications ?? []
  const nothing = !can('applications.read') && !can('dashboards.read')

  return (
    <>
      <PageHead
        title="Applications"
        description={user?.organization.name}
        onMenu={openMenu}
        actions={
          can('applications.write') && (
            <Link to="/app/new" className="btn btn-sm btn-primary">
              <IconPlus size={14} />
              New application
            </Link>
          )
        }
      />
      <Page>
        {nothing && (
          <Panel>
            <Empty title="Nothing here for your role yet">
              Your account settings are under Account.
            </Empty>
          </Panel>
        )}

        {detailed.error !== null && <ErrorState error={detailed.error} onRetry={detailed.reload} />}

        {!nothing && summaries.length === 0 && user?.member.role === 'support_agent' && (
          <Panel>
            <Empty title="No applications assigned to you">
              An Owner or Admin assigns Support agents to applications under Members. Until then
              there are no customers for you to look up.
            </Empty>
          </Panel>
        )}

        {!nothing && summaries.length === 0 && user?.member.role !== 'support_agent' && (
          <Panel>
            <Empty
              title="No applications yet"
              action={
                can('applications.write') && (
                  <Link to="/app/new" className="btn btn-primary">
                    Create the first one
                  </Link>
                )
              }
            >
              An application is one AI feature, such as a customer support bot. It gets its own
              provider key, API keys, budget and policies.
            </Empty>
          </Panel>
        )}

        {summaries.length > 0 && (
          <ul className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            {summaries.map((summary) => {
              const detail = detailed.data?.find((a) => a.id === summary.id)
              return (
                <li key={summary.id} className="min-w-0">
                  <Link
                    to={`/app/a/${summary.id}`}
                    className="panel block p-4 transition-colors duration-150 hover:border-ink-3"
                  >
                    <div className="flex items-center justify-between gap-3">
                      <span className="truncate text-[15px] font-semibold">{summary.name}</span>
                      {detail && (
                        <span className="flex shrink-0 items-center gap-1.5">
                          {detail.connection?.demo && (
                            <DemoTag title="Answered by the demo model, with no provider account" />
                          )}
                          <span className="chip">{USE_CASE[detail.use_case]}</span>
                        </span>
                      )}
                    </div>
                    {detail ? (
                      <div className="mt-3 flex flex-wrap gap-x-4 gap-y-1 text-[13px] text-ink-2 tabular">
                        <span>
                          {detail.connection
                            ? detail.connection.demo
                              ? detail.connection.label
                              : `${detail.connection.label} · ${detail.connection.key_hint}`
                            : 'No provider key'}
                        </span>
                        <span>
                          {detail.live_keys} {detail.live_keys === 1 ? 'API key' : 'API keys'}
                        </span>
                        <span>created {ago(detail.created_at)}</span>
                      </div>
                    ) : (
                      <div className="mt-3 text-[13px] text-ink-3">{summary.slug}</div>
                    )}
                  </Link>
                </li>
              )
            })}
          </ul>
        )}
      </Page>
    </>
  )
}
