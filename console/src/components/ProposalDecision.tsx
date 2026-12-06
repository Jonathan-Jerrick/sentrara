import { useState } from 'react'

import { api, DISMISS_REASON_LABEL, type DismissReason } from '../lib/api'
import { useAction, useToast } from '../state/store'
import { ErrorState, Field, Spinner } from './ui'

/** Confirm or dismiss a suspension a policy proposed. `base` is the proposal's
 * route under its application's customer. */
export function ProposalDecision({
  base,
  hours,
  onDone,
}: {
  base: string
  hours: number
  onDone: () => void
}) {
  const toast = useToast()
  const [reason, setReason] = useState<DismissReason>('ordinary_complaint')
  const confirm = useAction(async () => {
    await api(`${base}/confirm`, { method: 'POST' })
    onDone()
    toast('ok', `Customer suspended for ${hours} hours`)
  })
  const dismiss = useAction(async () => {
    await api(`${base}/dismiss`, { method: 'POST', body: JSON.stringify({ reason }) })
    onDone()
    toast('ok', 'Proposal dismissed; the count starts again')
  })
  const busy = confirm.pending || dismiss.pending
  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
        <button
          type="button"
          className="btn btn-primary self-start sm:self-auto"
          disabled={busy}
          onClick={() => void confirm.call()}
        >
          {confirm.pending && <Spinner />}
          Confirm: suspend for {hours} hours
        </button>
        <Field label="Or dismiss it, because" htmlFor={`${base}-dismiss`}>
          <select
            id={`${base}-dismiss`}
            className="input cursor-pointer"
            value={reason}
            onChange={(event) => setReason(event.target.value as DismissReason)}
          >
            {(Object.keys(DISMISS_REASON_LABEL) as DismissReason[]).map((code) => (
              <option key={code} value={code}>
                {DISMISS_REASON_LABEL[code]}
              </option>
            ))}
          </select>
        </Field>
        <button
          type="button"
          className="btn self-start sm:self-auto"
          disabled={busy}
          onClick={() => void dismiss.call()}
        >
          {dismiss.pending && <Spinner />}
          Dismiss
        </button>
      </div>
      {confirm.error !== null && <ErrorState error={confirm.error} />}
      {dismiss.error !== null && <ErrorState error={dismiss.error} />}
    </div>
  )
}
