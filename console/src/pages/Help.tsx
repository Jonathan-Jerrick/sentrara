import { useState } from 'react'

import { IconBan, IconCheck } from '../components/Icons'
import { Page, PageHead } from '../components/Shell'
import { ErrorState, Panel, Spinner } from '../components/ui'
import { api, type SimulatorStatus, type SystemStatus } from '../lib/api'
import { detectorName } from '../lib/findings'
import { ago, backlogLine, count, fullTime, ms, plural, simulatorWord } from '../lib/format'
import { ARTICLES, CHANGELOG } from '../lib/help'
import { useAction, useResource, useSession, useToast } from '../state/store'
import { useShell } from './shell-context'

function State({
  label,
  up,
  detail,
  word,
}: {
  label: string
  up: boolean
  detail?: string
  /** Shown instead of "up" / "not up" when the label is itself the state. */
  word?: string | null
}) {
  return (
    <li className="flex items-start gap-2.5 py-2 text-[13px]">
      <span
        aria-hidden="true"
        className={`mt-0.5 grid size-5 shrink-0 place-items-center rounded-full border ${
          up ? 'border-ok-line bg-ok-bg text-ok' : 'border-bad-line bg-bad-bg text-bad'
        }`}
      >
        {up ? <IconCheck size={12} /> : <IconBan size={12} />}
      </span>
      <span className="min-w-0">
        <span className="font-medium">{label}</span>
        {word !== null && <span> {word ?? (up ? 'up' : 'not up')}</span>}
        {detail && <span className="block text-xs text-ink-3">{detail}</span>}
      </span>
    </li>
  )
}

/** The traffic simulator: what it is doing, and pause or resume for an Owner or Admin. */
function Simulator({ current, onChanged }: { current: SimulatorStatus; onChanged: () => void }) {
  const { can } = useSession()
  const toast = useToast()
  const held = Boolean(current.paused_by)
  const toggle = useAction(async () => {
    await api(`/api/v1/status/simulator/${held ? 'resume' : 'pause'}`, { method: 'POST' })
    onChanged()
    toast('ok', held ? 'Simulator resumed' : 'Simulator paused')
  })
  const word = simulatorWord(current)
  return (
    <Panel
      title="Traffic simulator"
      description={`Simulated customers of the demo lender on ${current.application ?? 'Demo traffic'}, answered only by the demo model. Its calls are marked Demo.`}
      action={
        can('applications.write') &&
        current.state !== 'off' && (
          <button className="btn btn-sm" onClick={() => void toggle.call()} disabled={toggle.pending}>
            {toggle.pending && <Spinner />}
            {held ? 'Resume' : 'Pause'}
          </button>
        )
      }
    >
      {toggle.error !== null && <ErrorState error={toggle.error} />}
      <ul className="divide-y divide-line">
        <State
          label={word}
          word={null}
          up={word === 'Running'}
          detail={
            current.state === 'off'
              ? 'Not running. Locally it starts with the compose profile "simulator".'
              : [
                  // The pause line below says who; the simulator's own reason repeats it.
                  held && current.reason?.startsWith('paused by') ? null : current.reason,
                  held && current.paused_by
                    ? `Paused by ${current.paused_by.by}, ${fullTime(current.paused_by.at)}`
                    : null,
                  current.conversations_today !== undefined
                    ? `${count(current.conversations_today)} of ${count(current.daily_cap ?? 0)} conversations today, ${plural(current.calls_today ?? 0, 'call')}`
                    : null,
                ]
                  .filter(Boolean)
                  .join('; ')
          }
        />
        {current.last_error && (
          <li className="py-2 text-[13px] text-ink-2">
            Last error: {current.last_error}
            {current.last_error_at && (
              <span className="block text-xs text-ink-3">{fullTime(current.last_error_at)}</span>
            )}
          </li>
        )}
      </ul>
    </Panel>
  )
}

/** Status of every part, how-to articles and the changelog. */
export default function Help() {
  const { openMenu } = useShell()
  const status = useResource<SystemStatus>('/api/v1/status')
  const [open, setOpen] = useState<string | null>(ARTICLES[0]?.slug ?? null)
  const s = status.data

  return (
    <>
      <PageHead title="Help and status" onMenu={openMenu} />
      <Page>
        <div className="flex flex-col gap-4">
          <Panel
            title="Status"
            description={s ? `Checked ${fullTime(s.checked_at)}` : undefined}
            action={
              <button className="btn btn-sm" onClick={status.reload} disabled={status.refreshing}>
                {status.refreshing && <Spinner />}
                Check again
              </button>
            }
          >
            {status.error !== null ? (
              <ErrorState error={status.error} onRetry={status.reload} />
            ) : !s ? (
              <Spinner label="Checking" />
            ) : (
              <div className="grid grid-cols-1 gap-x-8 md:grid-cols-2">
                <ul className="divide-y divide-line">
                  <State
                    label="Gateway"
                    up={s.gateway.status === 'up'}
                    detail={`${s.gateway.status === 'up' ? 'Taking calls' : 'Refusing calls: recording is unavailable'}; version ${s.gateway.version}${
                      s.gateway.unexpected_restarts_24h
                        ? `; ${plural(s.gateway.unexpected_restarts_24h, 'unexpected restart')} in 24 hours, last ${ago(s.gateway.last_unexpected_restart_at ?? s.checked_at)}`
                        : ''
                    }`}
                  />
                  <State
                    label="Worker"
                    up={s.worker.status === 'up'}
                    detail={
                      s.worker.heartbeat_age_s !== undefined
                        ? `Last heartbeat ${s.worker.heartbeat_age_s}s ago`
                        : `No heartbeat (${s.worker.status})`
                    }
                  />
                  <State
                    label="Redis"
                    up={s.redis.status === 'up'}
                    detail={
                      s.queue
                        ? `${ms(s.redis.ping_ms ?? null)} ping; ${backlogLine(s.queue)}`
                        : undefined
                    }
                  />
                  <State label="Postgres" up={s.postgres.status === 'up'} detail={s.postgres.ms !== undefined ? `${ms(s.postgres.ms)} to answer` : undefined} />
                  {(['ledger', 'audit'] as const).map((chain) => {
                    const check = s.chains[chain]
                    return (
                      <State
                        key={chain}
                        label={chain === 'ledger' ? 'Ledger chain' : 'Audit log chain'}
                        up={Boolean(check?.valid)}
                        detail={
                          check
                            ? `${check.valid ? 'Verified' : 'Did not verify'} ${fullTime(check.checked_at)}, ${plural(check.records, 'record')}${check.last_signed_seq ? `, signed through ${count(check.last_signed_seq)}` : ''}`
                            : 'Not checked yet; the worker checks every hour'
                        }
                      />
                    )
                  })}
                </ul>
                <ul className="divide-y divide-line">
                  {s.detectors.map((d) => (
                    <State
                      key={d.detector}
                      label={detectorName(d.detector)}
                      up={d.status === 'up'}
                      detail={`${plural(d.runs_last_hour, 'run')} in the last hour${d.failed_last_hour ? `, ${count(d.failed_last_hour)} failed` : ''}`}
                    />
                  ))}
                </ul>
              </div>
            )}
          </Panel>

          {s?.simulator && <Simulator current={s.simulator} onChanged={status.reload} />}

          <Panel title="How to">
            <ul className="flex flex-col divide-y divide-line">
              {ARTICLES.map((article) => {
                const expanded = open === article.slug
                return (
                  <li key={article.slug} className="py-1">
                    <button
                      className="flex w-full cursor-pointer items-center justify-between gap-3 py-2 text-left text-sm font-medium"
                      aria-expanded={expanded}
                      aria-controls={`article-${article.slug}`}
                      onClick={() => setOpen(expanded ? null : article.slug)}
                    >
                      {article.title}
                      <span className="text-xs text-ink-3">{expanded ? 'Hide' : 'Read'}</span>
                    </button>
                    {expanded && (
                      <div id={`article-${article.slug}`} className="pb-3">
                        <ol className="ml-5 list-decimal space-y-1.5 text-[13px] text-ink-2">
                          {article.steps.map((step) => (
                            <li key={step}>{step}</li>
                          ))}
                        </ol>
                        {article.note && <p className="mt-2 text-[13px] text-ink-3">{article.note}</p>}
                      </div>
                    )}
                  </li>
                )
              })}
            </ul>
          </Panel>

          <Panel title="Changelog">
            <ol className="flex flex-col gap-4">
              {CHANGELOG.map((release) => (
                <li key={release.version}>
                  <h3 className="text-sm font-semibold">
                    {release.version} <span className="font-normal text-ink-3">· {release.date}</span>
                  </h3>
                  <ul className="mt-1 ml-5 list-disc space-y-1 text-[13px] text-ink-2">
                    {release.changes.map((change) => (
                      <li key={change}>{change}</li>
                    ))}
                  </ul>
                </li>
              ))}
            </ol>
          </Panel>
        </div>
      </Page>
    </>
  )
}
