import { IconBan, IconCheck, IconRefresh } from '../components/Icons'
import { Page, PageHead } from '../components/Shell'
import { ErrorState, Loading, Panel, Spinner } from '../components/ui'
import type { ChainResult } from '../lib/api'
import { count, plural, shortHash } from '../lib/format'
import { useResource } from '../state/store'

import { useShell } from './shell-context'

// The server walks the chain oldest first and stops here, so a longer chain is
// only partly checked and the page has to say so.
const LIMIT = 5000

export default function Ledger() {
  const { openMenu } = useShell()
  // One chain for the whole organisation, across all its applications.
  const chain = useResource<ChainResult>(`/api/v1/ledger/verify?limit=${LIMIT}`)
  const result = chain.data
  // The rows hash in sequence, and every signed checkpoint still matches them:
  // a chain cut short and rehashed passes the first and fails the second.
  const intact = result?.valid === true
  const valid = intact && result?.checkpoints_valid !== false
  const partial = result?.truncated === true

  return (
    <>
      <PageHead
        title="Ledger"
        description="The organisation's hash chain and signed checkpoints"
        onMenu={openMenu}
        actions={
          <button className="btn btn-sm" onClick={chain.reload} disabled={chain.refreshing}>
            {chain.refreshing ? <Spinner /> : <IconRefresh size={14} />}
            Check again
          </button>
        }
      />

      <Page>
        <div className="flex flex-col gap-4">
          {chain.error !== null && <ErrorState error={chain.error} onRetry={chain.reload} />}

          {!result ? (
            <Panel>
              <Loading label="Walking the chain" />
            </Panel>
          ) : (
            <Panel>
              <div className="flex gap-4">
                <span
                  aria-hidden="true"
                  className={`grid size-10 shrink-0 place-items-center rounded-xl border ${
                    valid ? 'border-ok-line bg-ok-bg text-ok' : 'border-bad-line bg-bad-bg text-bad'
                  }`}
                >
                  {valid ? <IconCheck size={19} /> : <IconBan size={19} />}
                </span>

                <div className="min-w-0 flex-1">
                  <h2 className={`text-lg font-semibold ${valid ? 'text-ok' : 'text-bad'}`}>
                    {!intact
                      ? 'The chain is broken'
                      : !valid
                        ? 'A checkpoint does not match the chain'
                        : partial
                        ? `The first ${count(result.checked)} records hold`
                        : 'The chain holds'}
                  </h2>
                  <p className="mt-1 text-sm text-ink-2">
                    {!intact
                      ? result.reason
                      : !valid
                        ? 'The records hash in sequence, but a signed checkpoint no longer matches them: records were removed or rewritten after it was signed.'
                        : `${plural(result.checked, 'record')} checked. Nothing altered. ${result.last_signed_seq ? `Signed through record ${count(result.last_signed_seq)}; later records are held by the chain until the next checkpoint, and every export signs its own last row.` : 'No checkpoint yet (one is signed every 50 records); exports sign their own last row.'}`}
                  </p>
                  {partial && (
                    <p className="mt-2 text-sm text-warn">
                      {plural(result.unchecked ?? 0, 'later record')} not checked: one check walks
                      at most {count(LIMIT)}, oldest first.
                    </p>
                  )}

                  {!valid && result.broken_at && (
                    <div className="mt-4 flex flex-col gap-3">
                      <p className="text-sm">
                        First break at sequence{' '}
                        <span className="font-mono">#{result.seq}</span>
                      </p>
                      <p className="text-sm text-ink-2">
                        Call <span className="font-mono">{result.broken_at}</span>
                      </p>
                      <dl className="flex flex-col gap-1 font-mono text-xs text-ink-2">
                        <div className="flex gap-2">
                          <dt className="w-20 text-ink-3">Expected</dt>
                          <dd>{shortHash(result.expected)}</dd>
                        </div>
                        <div className="flex gap-2">
                          <dt className="w-20 text-ink-3">Found</dt>
                          <dd>{shortHash(result.found)}</dd>
                        </div>
                      </dl>
                    </div>
                  )}

                  {valid && result.head && (
                    <p className="mt-3 font-mono text-xs text-ink-3">
                      Head {shortHash(result.head)}
                    </p>
                  )}
                </div>
              </div>
            </Panel>
          )}

          {result && (
            <Panel title="Checkpoints">
              {result.checkpoints.length === 0 ? (
                <p className="text-sm text-ink-2">Signed every 50 records. None yet.</p>
              ) : (
                <div className="flex flex-col gap-3">
                  <p className={`text-sm ${result.checkpoints_valid ? 'text-ok' : 'text-bad'}`}>
                    {result.checkpoints_valid
                      ? `All ${count(result.checkpoints.length)} checkpoints${partial ? ' in the records checked' : ''} match the chain.`
                      : 'A checkpoint no longer matches the chain it was taken over.'}
                  </p>
                  <ul className="flex flex-wrap gap-1.5">
                    {result.checkpoints.slice(-24).map((mark) => {
                      const ok = mark.signature_valid && mark.row_present && mark.row_matches
                      return (
                        <li
                          key={mark.seq}
                          className={`chip ${
                            ok
                              ? 'border-ok-line bg-ok-bg text-ok'
                              : 'border-bad-line bg-bad-bg text-bad'
                          }`}
                          title={
                            ok
                              ? `Sequence ${mark.seq} verified`
                              : !mark.row_present
                                ? `The record at sequence ${mark.seq} is gone`
                                : !mark.row_matches
                                  ? `The record at sequence ${mark.seq} no longer hashes the same`
                                  : `The signature at sequence ${mark.seq} does not verify`
                          }
                        >
                          #{mark.seq}
                        </li>
                      )
                    })}
                  </ul>
                </div>
              )}
            </Panel>
          )}

        </div>
      </Page>
    </>
  )
}
