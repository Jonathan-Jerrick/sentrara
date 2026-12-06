import { useEffect, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'

import { IconRefresh, IconSearch } from '../components/Icons'
import { Page, PageHead } from '../components/Shell'
import {
  DemoTag,
  PartialTag,
  partiallyChecked,
  Empty,
  ErrorState,
  Panel,
  SkeletonRows,
  Spinner,
  Status,
  Table,
} from '../components/ui'
import type { Call, CallPage, Traffic } from '../lib/api'
import { ago, count, fullTime, money, ms } from '../lib/format'
import { useResource } from '../state/store'

import { useApplicationRoutes, useShell } from './shell-context'

const PER_PAGE = 50

export function CallRow({ call }: { call: Call }) {
  const navigate = useNavigate()
  const { to } = useApplicationRoutes()
  const open = () => {
    void navigate(to(`calls/${call.call_id}`))
  }
  // A provider rejection is not an allowed call, however clean its text scored.
  const outcome = call.status === 'ok' ? call.outcome : call.status

  return (
    <tr
      className="cursor-pointer border-b border-line transition-colors duration-150 last:border-0 hover:bg-panel-2"
      tabIndex={0}
      role="link"
      onClick={open}
      onKeyDown={(event) => {
        if (event.key === 'Enter' || event.key === ' ') {
          event.preventDefault()
          open()
        }
      }}
    >
      <td className="cell whitespace-nowrap text-ink-2" title={fullTime(call.created_at)}>
        {ago(call.created_at)}
      </td>
      <td className="cell">
        <span className="flex flex-wrap items-center gap-1.5">
          <span className="font-mono text-[13px]">{call.model}</span>
          {call.demo && <DemoTag />}
        </span>
      </td>
      <td className="cell">
        <span className="flex flex-wrap items-center gap-1.5">
          <Status value={outcome} />
          {partiallyChecked(call.signals).length > 0 && (
            <PartialTag detectors={partiallyChecked(call.signals)} />
          )}
          {call.shadow_outcome === 'blocked' && call.status !== 'blocked' && (
            <span
              className="chip border-info-line bg-info-bg text-info"
              title="A policy in shadow mode would have stopped this"
            >
              would block
            </span>
          )}
        </span>
      </td>
      <td className="cell text-right font-mono text-[13px]">
        {count(call.tokens_in)}
        <span className="text-ink-3"> / </span>
        {count(call.tokens_out)}
      </td>
      <td className="cell text-right font-mono text-[13px] text-ink-2">{ms(call.latency_ms)}</td>
      <td
        className="cell text-right font-mono text-[13px]"
        title={call.demo ? 'Demo pricing' : undefined}
      >
        {money(call.cost_usd)}
      </td>
    </tr>
  )
}

export default function Calls() {
  const { openMenu } = useShell()
  const { api: endpoint } = useApplicationRoutes()
  const [params, setParams] = useSearchParams()

  const outcome = params.get('outcome') ?? ''
  const shadow = params.get('shadow_outcome') ?? ''
  const model = params.get('model') ?? ''
  const traffic = (params.get('traffic') ?? '') as Traffic | ''
  const offset = Math.max(0, Number(params.get('offset') ?? 0))

  // Kept as local state so typing stays responsive, then pushed to the URL on
  // a pause. The URL is the source of truth for the query itself.
  const [modelDraft, setModelDraft] = useState(model)
  useEffect(() => {
    setModelDraft(model)
  }, [model])
  useEffect(() => {
    if (modelDraft === model) return
    const timer = setTimeout(() => setFilter('model', modelDraft.trim()), 350)
    return () => clearTimeout(timer)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [modelDraft])

  const query = new URLSearchParams({ limit: String(PER_PAGE), offset: String(offset) })
  // Not an outcome of its own: any outcome, with a check that did not finish.
  if (outcome === 'partially_checked') query.set('partially_checked', 'true')
  else if (outcome) query.set('outcome', outcome)
  if (shadow) query.set('shadow_outcome', shadow)
  if (model) query.set('model', model)
  if (traffic) query.set('traffic', traffic)

  const page = useResource<CallPage>(endpoint(`/calls?${query}`))
  const calls = page.data?.items ?? []
  const total = page.data?.total ?? 0
  const filtered = Boolean(outcome || shadow || model || traffic)

  function setFilter(key: string, value: string) {
    const next = new URLSearchParams(params)
    if (value) next.set(key, value)
    else next.delete(key)
    // Changing a filter invalidates the page you were on.
    next.delete('offset')
    setParams(next, { replace: true })
  }

  function move(by: number) {
    const next = new URLSearchParams(params)
    const target = Math.max(0, offset + by)
    if (target) next.set('offset', String(target))
    else next.delete('offset')
    setParams(next)
  }

  return (
    <>
      <PageHead
        title="Calls"
        description={page.data ? `${count(total)} recorded` : undefined}
        onMenu={openMenu}
        actions={
          <button className="btn btn-sm" onClick={page.reload} disabled={page.refreshing}>
            {page.refreshing ? <Spinner /> : <IconRefresh size={14} />}
            Refresh
          </button>
        }
      />

      <Page>
        <div className="flex flex-col gap-4">
          {page.error !== null && <ErrorState error={page.error} onRetry={page.reload} />}

          <div className="flex flex-wrap items-end gap-3">
            <div className="flex flex-col gap-1.5">
              <label className="label" htmlFor="f-outcome">
                Outcome
              </label>
              <select
                id="f-outcome"
                className="input w-44 cursor-pointer"
                value={outcome}
                onChange={(event) => setFilter('outcome', event.target.value)}
              >
                <option value="">Any</option>
                <option value="allowed">Allowed</option>
                <option value="flagged">Flagged</option>
                <option value="redacted">Redacted</option>
                <option value="blocked">Blocked</option>
                <option value="refused">Refused</option>
                <option value="partially_checked">Partially checked</option>
              </select>
            </div>

            <div className="flex flex-col gap-1.5">
              <label className="label" htmlFor="f-shadow">
                Shadow verdict
              </label>
              <select
                id="f-shadow"
                className="input w-56 cursor-pointer"
                value={shadow}
                onChange={(event) => setFilter('shadow_outcome', event.target.value)}
              >
                <option value="">Any</option>
                <option value="blocked">Would have been blocked</option>
                <option value="flagged">Would have been flagged</option>
                <option value="allowed">Untouched</option>
              </select>
            </div>

            <div className="flex flex-col gap-1.5">
              <label className="label" htmlFor="f-traffic">
                Traffic
              </label>
              <select
                id="f-traffic"
                className="input w-44 cursor-pointer"
                value={traffic}
                onChange={(event) => setFilter('traffic', event.target.value)}
              >
                <option value="">All</option>
                <option value="real">Real provider</option>
                <option value="demo">Demo model</option>
              </select>
            </div>

            <div className="flex min-w-[12rem] flex-1 flex-col gap-1.5">
              <label className="label" htmlFor="f-model">
                Model
              </label>
              <div className="relative">
                <IconSearch
                  size={15}
                  className="pointer-events-none absolute top-1/2 left-3 -translate-y-1/2 text-ink-3"
                />
                <input
                  id="f-model"
                  className="input pl-9 font-mono"
                  placeholder="model id"
                  value={modelDraft}
                  onChange={(event) => setModelDraft(event.target.value)}
                />
              </div>
            </div>

            {filtered && (
              <button
                className="btn btn-ghost"
                onClick={() => setParams(new URLSearchParams(), { replace: true })}
              >
                Clear
              </button>
            )}
          </div>

          <Panel bodyClass="">
            <Table
              head={
                <>
                  <th className="head-cell">When</th>
                  <th className="head-cell">Model</th>
                  <th className="head-cell">Outcome</th>
                  <th className="head-cell text-right">Tokens in / out</th>
                  <th className="head-cell text-right">Latency</th>
                  <th className="head-cell text-right">Cost</th>
                </>
              }
            >
              {page.loading ? (
                <SkeletonRows rows={8} cols={6} />
              ) : (
                <tbody>
                  {calls.length === 0 ? (
                    <tr>
                      <td colSpan={6}>
                        <Empty
                          title={filtered ? 'Nothing matches those filters' : 'No calls recorded'}
                          action={
                            filtered && (
                              <button
                                className="btn btn-sm"
                                onClick={() => setParams(new URLSearchParams(), { replace: true })}
                              >
                                Clear filters
                              </button>
                            )
                          }
                        >
                          {filtered
                            ? 'Try widening the outcome or clearing the model.'
                            : 'Point an OpenAI-compatible client at the gateway and calls show up here.'}
                        </Empty>
                      </td>
                    </tr>
                  ) : (
                    calls.map((call) => <CallRow key={call.call_id} call={call} />)
                  )}
                </tbody>
              )}
            </Table>
          </Panel>

          {calls.length > 0 && (
            <div className="flex flex-wrap items-center justify-between gap-3">
              <span className="text-[13px] text-ink-2">
                {offset + 1} to {offset + calls.length} of {count(total)}
              </span>
              <div className="flex gap-2">
                <button
                  className="btn btn-sm"
                  disabled={offset === 0}
                  onClick={() => move(-PER_PAGE)}
                >
                  Previous
                </button>
                <button
                  className="btn btn-sm"
                  disabled={offset + calls.length >= total}
                  onClick={() => move(PER_PAGE)}
                >
                  Next
                </button>
              </div>
            </div>
          )}
        </div>
      </Page>
    </>
  )
}
