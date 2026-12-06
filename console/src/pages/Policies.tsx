import { Link, useNavigate } from 'react-router-dom'

import { IconPlus } from '../components/Icons'
import { Page, PageHead } from '../components/Shell'
import {
  Empty,
  ErrorState,
  LockedTag,
  ModeChip,
  Panel,
  SkeletonRows,
  Spinner,
  Table,
} from '../components/ui'
import { api, isApiError, type Application, type Policy, type PolicyTemplate } from '../lib/api'
import { ago } from '../lib/format'
import { invalidate, useAction, useResource, useSession, useToast } from '../state/store'

import { usePolicyRoutes, useShell } from './shell-context'

export default function Policies() {
  const { openMenu } = useShell()
  const { to, applicationId, inApplication } = usePolicyRoutes()
  const { can } = useSession()
  const navigate = useNavigate()
  const toast = useToast()
  // Inside an application: the organisation's policies plus its own. At
  // organisation level: only the ones that cover every application.
  const policies = useResource<Policy[]>(
    inApplication
      ? `/api/v1/policies?application_id=${applicationId}`
      : '/api/v1/policies?organisation_only=true',
  )
  const templates = useResource<PolicyTemplate[]>('/api/v1/policies/templates')
  const writable = can('policies.write')

  // The topic guard reads the application's topics, not the policy's, and its
  // thresholds were measured with these. Set only where none exist yet, so a
  // template never overwrites topics someone wrote. The read is a shortcut; the
  // server makes the real check, since topics can arrive between read and write.
  async function applyTopics(topics: NonNullable<PolicyTemplate['topics']>) {
    const path = `/api/v1/applications/${applicationId}`
    const kept = 'This application already has topics; they were left as they are'
    const current = await api<Application>(path)
    if (current.topic_scope.length > 0) {
      toast('info', kept)
      return
    }
    if (!can('applications.write')) {
      toast('info', 'An Owner or Admin needs to add the topics under Settings')
      return
    }
    try {
      await api<Application>(path, {
        method: 'PATCH',
        body: JSON.stringify({
          topic_scope: topics.scope,
          topic_examples: topics.examples,
          topics_if_empty: true,
        }),
      })
    } catch (failure) {
      if (isApiError(failure) && failure.status === 409) {
        toast('info', kept)
        return
      }
      throw failure
    }
    invalidate(path)
    toast('ok', `Added ${topics.scope.length} topics and ${topics.examples.length} example questions`)
  }

  const { call: addTemplate, pending, error } = useAction(async (template: PolicyTemplate) => {
    const created = await api<Policy>('/api/v1/policies', {
      method: 'POST',
      body: JSON.stringify({
        application_id: inApplication ? applicationId : null,
        name: template.name,
        display_name: template.display_name,
        // Always shadow. A starter rule that blocks real traffic on the day it
        // is added teaches people to distrust the whole feature.
        mode: 'shadow',
        definition: template.definition,
        note: 'added from a starter',
      }),
    })
    invalidate('/api/v1/policies')
    toast('ok', `Added "${template.display_name}" in shadow mode`)
    if (template.topics && inApplication) await applyTopics(template.topics)
    void navigate(to(created.id))
  })

  const existing = new Set((policies.data ?? []).map((policy) => policy.name))
  const starters = (templates.data ?? []).filter((template) => !existing.has(template.name))

  return (
    <>
      <PageHead
        title={inApplication ? 'Policies' : 'Organisation policies'}
        description={
          inApplication
            ? undefined
            : 'Cover every application. Locked ones change only here.'
        }
        onMenu={openMenu}
        actions={
          writable && (
            <Link className="btn btn-sm btn-primary" to={to('new')}>
              <IconPlus size={15} />
              New policy
            </Link>
          )
        }
      />

      <Page>
        <div className="flex flex-col gap-4">
          {policies.error !== null && (
            <ErrorState error={policies.error} onRetry={policies.reload} />
          )}
          {error !== null && <ErrorState error={error} />}

          <Panel bodyClass="">
            <Table
              head={
                <>
                  <th className="head-cell">Policy</th>
                  <th className="head-cell">State</th>
                  <th className="head-cell text-right">Rules</th>
                  <th className="head-cell text-right">Version</th>
                  <th className="head-cell text-right">Changed</th>
                </>
              }
            >
              {policies.loading ? (
                <SkeletonRows rows={3} cols={5} />
              ) : (
                <tbody>
                  {(policies.data ?? []).length === 0 ? (
                    <tr>
                      <td colSpan={5}>
                        <Empty title="No policies yet" />
                      </td>
                    </tr>
                  ) : (
                    (policies.data ?? []).map((policy) => (
                      <tr
                        key={policy.id}
                        className="cursor-pointer border-b border-line transition-colors duration-150 last:border-0 hover:bg-panel-2"
                        tabIndex={0}
                        role="link"
                        onClick={() => void navigate(to(policy.id))}
                        onKeyDown={(event) => {
                          if (event.key === 'Enter' || event.key === ' ') {
                            event.preventDefault()
                            void navigate(to(policy.id))
                          }
                        }}
                      >
                        <td className="cell">
                          <div className="flex flex-wrap items-center gap-2 font-medium">
                            {policy.display_name}
                            {policy.locked && <LockedTag />}
                          </div>
                          <div className="font-mono text-xs text-ink-3">
                            {policy.name}
                            {inApplication && policy.application_id === null && ' · organisation'}
                          </div>
                        </td>
                        <td className="cell">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <ModeChip mode={policy.mode} />
                            {policy.enforced_version !== null &&
                              policy.enforced_version !== policy.version && (
                                <span className="text-xs text-ink-2">
                                  v{policy.enforced_version} enforcing
                                </span>
                              )}
                          </div>
                        </td>
                        <td className="cell text-right font-mono text-[13px]">
                          {policy.definition.rules.length}
                        </td>
                        <td className="cell text-right font-mono text-[13px] text-ink-2">
                          v{policy.version}
                        </td>
                        <td className="cell text-right text-[13px] whitespace-nowrap text-ink-2">
                          {ago(policy.updated_at)}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              )}
            </Table>
          </Panel>

          {starters.length > 0 && (
            <Panel
              title="Start from one of these"
              >
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                {starters.map((template) => (
                  <article
                    key={template.name}
                    className="flex flex-col gap-3 rounded-lg border border-line bg-panel-2 p-4"
                  >
                    <div className="flex-1">
                      <h3 className="text-sm font-semibold">{template.display_name}</h3>
                      <p className="mt-1 text-[13px] text-ink-2">{template.summary}</p>
                    </div>
                    <button
                      className="btn btn-sm self-start"
                      disabled={pending}
                      onClick={() => void addTemplate(template)}
                    >
                      {pending && <Spinner />}
                      Add in shadow mode
                    </button>
                  </article>
                ))}
              </div>
            </Panel>
          )}
        </div>
      </Page>
    </>
  )
}
