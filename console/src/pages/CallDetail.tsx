import { useState } from 'react'
import { Link, useParams } from 'react-router-dom'

import { Page, PageHead } from '../components/Shell'
import {
  Copy,
  DemoTag,
  ErrorState,
  Field,
  Loading,
  Notice,
  Panel,
  PartialTag,
  partiallyChecked,
  Spinner,
  Status,
  Table,
} from '../components/ui'
import {
  api,
  DISPUTE_REASON_LABEL,
  REFUSAL_LABEL,
  SOURCE_LABEL,
  type CallDetail as Detail,
  type DisputeReason,
  type GroundingCheck,
} from '../lib/api'
import {
  ago,
  count,
  familyOf,
  fullTime,
  money,
  ms,
  shortHash,
  suspensionLine,
} from '../lib/format'
import { invalidate, useAction, useResource, useSession, useToast } from '../state/store'

import { useApplicationRoutes, useShell } from './shell-context'
import { detectorName, findingName } from '../lib/findings'

/** Credentials are the severe family, so they are the default and the gentler
 *  families are the exceptions. */
function findingStyle(kind: string): string {
  switch (familyOf(kind)) {
    case 'pii':
      return 'border-warn-line bg-warn-bg text-warn'
    case 'quality':
      return 'border-info-line bg-info-bg text-info'
    default:
      return 'border-bad-line bg-bad-bg text-bad'
  }
}

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-baseline justify-between gap-4 border-b border-line py-2 last:border-0">
      <dt className="text-[13px] text-ink-2">{label}</dt>
      <dd className="min-w-0 text-right text-[13px] break-words">{children}</dd>
    </div>
  )
}

const GROUNDING_STATUS: Record<GroundingCheck['status'], string> = {
  checked: 'Checked',
  skipped_too_long: 'Not checked: the documents and answer were too long',
  skipped_busy: 'Not checked: the checker was busy',
  failed: 'Not checked: the checker could not run',
}

/** Shown once the check, which runs after the answer has gone, has been recorded. */
function Grounding({ check }: { check: GroundingCheck }) {
  const unsupported = check.score !== null && check.score < 0.5
  const result =
    check.status !== 'checked'
      ? GROUNDING_STATUS[check.status]
      : unsupported
        ? 'Not supported by the documents'
        : 'Supported'
  return (
    <Panel title="Checked against documents">
      <dl>
        <Row label="Result">{result}</Row>
        {check.score !== null && (
          <Row label="Score">
            <span className="font-mono">{check.score.toFixed(3)}</span>
            <span className="text-ink-3"> · below 0.5 is unsupported</span>
          </Row>
        )}
        {check.sentences_checked > 0 && (
          <Row label="Unsupported sentences">
            <span className="font-mono">
              {check.unsupported_sentences} of {check.sentences_checked}
            </span>
          </Row>
        )}
        {check.outcome === 'flagged' && <Row label="Policy">flagged</Row>}
        <Row label="Model">
          <span className="font-mono text-[13px]">{check.model_version}</span>
        </Row>
      </dl>
    </Panel>
  )
}

const DISPUTE_STATE: Record<string, string> = {
  open: 'Open, waiting for review',
  upheld: 'Upheld: the call was handled wrongly',
  rejected: 'Rejected: the call was handled correctly',
}

/** Disputes and reports on this call. Support files them here; the queue itself is not theirs. */
function Disputes({ call, path, canFile }: { call: Detail; path: string; canFile: boolean }) {
  const toast = useToast()
  const [reason, setReason] = useState<DisputeReason>('own_account_number')
  const open = call.disputes.some((d) => d.status === 'open')
  const reported = call.reviews.some((r) => r.source === 'quality_report' && r.status === 'open')

  const file = useAction(async (kind: 'disputes' | 'quality-reports') => {
    await api(`${path}/${kind}`, {
      method: 'POST',
      body: JSON.stringify(kind === 'disputes' ? { reason } : {}),
    })
    invalidate(path)
    toast('ok', kind === 'disputes' ? 'Dispute filed for review' : 'Sent for review')
  })

  return (
    <Panel title="Disputes and reviews">
      <div className="flex flex-col gap-4">
        {call.disputes.length === 0 && call.reviews.length === 0 && (
          <p className="text-sm text-ink-2">Nobody has disputed or reported this call.</p>
        )}
        {call.disputes.map((dispute) => (
          <div key={dispute.id} className="flex flex-wrap items-baseline justify-between gap-2 text-sm">
            <span>
              <strong>{DISPUTE_STATE[dispute.status]}</strong>
              <span className="block text-xs text-ink-2">
                {DISPUTE_REASON_LABEL[dispute.reason]}, filed by{' '}
                {dispute.filed_by === 'support' ? 'support' : 'the customer'}
              </span>
            </span>
            <span className="text-xs text-ink-3" title={fullTime(dispute.created_at)}>
              {ago(dispute.created_at)}
            </span>
          </div>
        ))}
        {call.reviews
          .filter((review) => review.source !== 'dispute')
          .map((review) => (
            <div key={review.source} className="text-sm">
              {SOURCE_LABEL[review.source]}: <span className="text-ink-2">{review.status}</span>
            </div>
          ))}

        {canFile && (
          <div className="flex flex-col gap-3 border-t border-line pt-4 sm:flex-row sm:items-end">
            {call.customer_id && !open && (
              <>
                <div className="min-w-0 sm:w-72">
                  <Field label="Customer's reason" htmlFor="dispute-reason">
                    <select
                      id="dispute-reason"
                      className="input cursor-pointer"
                      value={reason}
                      onChange={(event) => setReason(event.target.value as DisputeReason)}
                    >
                      {(Object.keys(DISPUTE_REASON_LABEL) as DisputeReason[]).map((code) => (
                        <option key={code} value={code}>
                          {DISPUTE_REASON_LABEL[code]}
                        </option>
                      ))}
                    </select>
                  </Field>
                </div>
                <button className="btn" disabled={file.pending} onClick={() => void file.call('disputes')}>
                  {file.pending && <Spinner />}
                  File a dispute for the customer
                </button>
              </>
            )}
            {!reported && (
              <button className="btn" disabled={file.pending} onClick={() => void file.call('quality-reports')}>
                Report a poor answer
              </button>
            )}
          </div>
        )}
        {file.error !== null && <ErrorState error={file.error} />}
      </div>
    </Panel>
  )
}

export default function CallDetail() {
  const { id } = useParams()
  const { openMenu } = useShell()
  const { to, api: endpoint } = useApplicationRoutes()
  const { can } = useSession()
  const call = useResource<Detail>(id ? endpoint(`/calls/${id}`) : null)

  const data = call.data
  const findings = Object.entries(data?.signals?.findings ?? {})
  const policies = Object.entries(data?.signals?.policies ?? {})

  // What this gateway added against what the provider took.
  const providerMs = data ? Math.max(0, data.latency_ms - data.overhead_ms) : 0
  const share = data && data.latency_ms ? (data.overhead_ms / data.latency_ms) * 100 : 0
  const outcome = data ? (data.status === 'ok' ? data.outcome : data.status) : null
  // Detectors that did not run because no loaded rule reads what they find.
  const skipped = (why: string) =>
    Object.entries(data?.detectors ?? {}).flatMap(([side, results]) =>
      Object.entries(results)
        .filter(([, result]) => (result as { skipped?: string }).skipped === why)
        .map(([name]) => `${detectorName(name)} (${side === 'prompt' ? 'request' : 'answer'})`),
    )
  const notNeeded = skipped('not needed')
  // A newest message too long to check, refused before any model read it.
  const unread = skipped('refused unread')
  const customerLink = data?.customer && can('customers.read') ? to(`customers/${data.customer}`) : null

  return (
    <>
      <PageHead
        title="Call"
        crumb={{ label: 'Calls', to: to('calls') }}
        description={data ? fullTime(data.created_at) : undefined}
        onMenu={openMenu}
        actions={data && <Copy text={data.call_id} label="Copy id" />}
      />

      <Page>
        {call.error !== null ? (
          <ErrorState error={call.error} onRetry={call.reload} />
        ) : !data ? (
          <Loading label="Loading call" />
        ) : (
          <div className="flex flex-col gap-4">
            <Panel bodyClass="p-5">
              <div className="flex flex-wrap items-center gap-2">
                <Status value={outcome} />
                {data.shadow_outcome &&
                  data.shadow_outcome !== 'allowed' &&
                  data.status !== 'blocked' && (
                    <span className="chip border-info-line bg-info-bg text-info">
                      shadow: would {data.shadow_outcome === 'blocked' ? 'block' : 'flag'}
                    </span>
                  )}
                {partiallyChecked(data.signals).length > 0 && (
                  <PartialTag detectors={partiallyChecked(data.signals)} />
                )}
                <span className="font-mono text-[13px] text-ink-2">{data.model}</span>
                {data.demo && <DemoTag />}
              </div>
              {(data.suspension || data.status === 'refused') && (
                <div className="mt-3">
                  <Notice
                    tone={data.suspension ? 'bad' : 'info'}
                    action={
                      customerLink && (
                        <Link className="btn btn-sm" to={customerLink}>
                          Open customer
                        </Link>
                      )
                    }
                  >
                    {data.error_code === 'suspended_by_policy' && data.suspension
                      ? `This call suspended the customer. ${suspensionLine(data.suspension)}.`
                      : data.suspension
                        ? `Customer ${suspensionLine(data.suspension).replace(/^Suspended/, 'suspended')}.`
                        : `Refused: ${REFUSAL_LABEL[data.error_code ?? ''] ?? data.error_code ?? 'refused'}.`}
                  </Notice>
                </div>
              )}
              {partiallyChecked(data.signals).length > 0 && (
                <p className="mt-3 text-sm text-ink-2">
                  Not every check finished on this call: {partiallyChecked(data.signals).join(', ')}{' '}
                  ran out of time or found no free capacity. What they would have found is unknown.
                </p>
              )}

              <div className="mt-5 grid gap-5 sm:grid-cols-2 xl:grid-cols-4">
                <div>
                  <div className="text-[11px] font-semibold tracking-[0.06em] text-ink-3 uppercase">
                    Total
                  </div>
                  <div className="font-mono text-xl tabular">{ms(data.latency_ms)}</div>
                </div>
                <div>
                  <div className="text-[11px] font-semibold tracking-[0.06em] text-ink-3 uppercase">
                    Provider
                  </div>
                  <div className="font-mono text-xl text-ink-2 tabular">{ms(providerMs)}</div>
                </div>
                <div>
                  <div className="text-[11px] font-semibold tracking-[0.06em] text-ink-3 uppercase">
                    This gateway
                  </div>
                  <div className="font-mono text-xl tabular">{ms(data.overhead_ms)}</div>
                  <div className="text-xs text-ink-3">{share.toFixed(1)}% of the call</div>
                </div>
                <div>
                  <div className="text-[11px] font-semibold tracking-[0.06em] text-ink-3 uppercase">
                    First token
                  </div>
                  <div className="font-mono text-xl text-ink-2 tabular">{ms(data.ttft_ms)}</div>
                </div>
              </div>

              {/* The bar makes the ratio obvious without needing the numbers read. */}
              <div className="mt-4 flex h-1.5 overflow-hidden rounded-full bg-panel-2">
                <span className="bg-ink-3" style={{ width: `${100 - share}%` }} />
                <span className="bg-ok" style={{ width: `${Math.max(share, 0.6)}%` }} />
              </div>
            </Panel>

            {data.grounding && <Grounding check={data.grounding} />}

            {(data.disputes.length > 0 || data.reviews.length > 0 || can('disputes.file')) && (
              <Disputes call={data} path={endpoint(`/calls/${data.call_id}`)} canFile={can('disputes.file')} />
            )}

            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              <Panel title="Cost">
                <dl>
                  <Row label="Tokens in">
                    <span className="font-mono">{count(data.tokens_in)}</span>
                  </Row>
                  <Row label="Tokens out">
                    <span className="font-mono">{count(data.tokens_out)}</span>
                  </Row>
                  <Row label="Charged">
                    <span className="font-mono">{money(data.cost_usd)}</span>
                    {data.demo && <span className="text-ink-3"> · demo pricing</span>}
                  </Row>
                  <Row label="Provider">{data.provider}</Row>
                  {data.customer_id && (
                    <Row label="Customer">
                      {customerLink ? (
                        <Link className="font-mono underline underline-offset-4" to={customerLink}>
                          {data.customer_id}
                        </Link>
                      ) : (
                        <span className="font-mono">{data.customer_id}</span>
                      )}
                    </Row>
                  )}
                  {data.is_test && <Row label="Key">test</Row>}
                  {data.session_id && (
                    <Row label="Session">
                      <span className="font-mono">{data.session_id}</span>
                    </Row>
                  )}
                </dl>
              </Panel>

              <Panel title="What the scanner found">
                {notNeeded.length > 0 && (
                  <p className="mb-3 text-xs text-ink-3">Not run, no rule needs it: {notNeeded.join(', ')}.</p>
                )}
                {unread.length > 0 && (
                  <p className="mb-3 text-xs text-ink-3">
                    Not run, the message was refused as too long to check: {unread.join(', ')}.
                  </p>
                )}
                {findings.length === 0 ? (
                  <p className="text-sm text-ink-2">Nothing found.</p>
                ) : (
                  <div className="flex flex-col gap-2.5">
                    {findings.map(([kind, places]) => (
                      <div key={kind} className="flex items-center justify-between gap-3">
                        <span className={`chip ${findingStyle(kind)}`}>{findingName(kind)}</span>
                        <span className="text-xs text-ink-2">
                          {Object.entries(places)
                            .map(([where, n]) => `${n} in ${where}`)
                            .join(', ')}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </Panel>
            </div>

            {policies.length > 0 && (
              <Panel title="Policy verdicts" bodyClass="">
                <Table
                  head={
                    <>
                      <th className="head-cell">Policy</th>
                      <th className="head-cell">Mode at the time</th>
                      <th className="head-cell">Verdict</th>
                      <th className="head-cell">Rules matched</th>
                    </>
                  }
                >
                  <tbody>
                    {policies.map(([name, verdict]) => (
                      <tr key={name} className="border-b border-line last:border-0">
                        <td className="cell font-mono text-[13px]">{name}</td>
                        <td className="cell text-[13px] text-ink-2">
                          {verdict.mode}, version {verdict.version}
                        </td>
                        <td className="cell">
                          <Status value={verdict.outcome} />
                        </td>
                        <td className="cell font-mono text-xs">
                          {verdict.matched.length ? verdict.matched.join(', ') : '—'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </Table>
              </Panel>
            )}

            <Panel title="Content">
              <p className="text-sm text-ink-2">
                No one can read what was said: the text is checked in memory and never stored.
                These fingerprints prove the record has not been altered without revealing it.
              </p>
              <dl className="mt-3">
                <Row label="Request sha256">
                  <span className="font-mono text-xs">{shortHash(data.prompt_sha256)}</span>
                </Row>
                <Row label="Answer sha256">
                  <span className="font-mono text-xs">
                    {data.response_sha256
                      ? shortHash(data.response_sha256)
                      : data.status === 'blocked'
                        ? 'none, stopped before the provider'
                        : 'none'}
                  </span>
                </Row>
              </dl>
            </Panel>

            <Panel title="Position in the ledger">
              <dl>
                <Row label="Sequence">
                  <span className="font-mono">#{data.seq}</span>
                </Row>
                <Row label="Previous hash">
                  <span className="font-mono text-xs">{shortHash(data.prev_hash)}</span>
                </Row>
                <Row label="This row">
                  <span className="font-mono text-xs">{shortHash(data.row_hash)}</span>
                </Row>
                <Row label="Hash rule">
                  <span className="font-mono">v{data.hash_version}</span>
                </Row>
              </dl>
              {can('audit.read') && (
                <Link to="/app/ledger" className="btn btn-sm mt-4 self-start">
                  Check the chain
                </Link>
              )}
            </Panel>
          </div>
        )}
      </Page>
    </>
  )
}
