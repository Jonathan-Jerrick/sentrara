import { useEffect, useRef, useState } from 'react'

import { confirmCode, errorText, onStepUpRequired } from '../lib/api'
import { Field, Spinner } from './ui'

/** One prompt on screen, and everyone waiting on its answer. */
type Challenge = { waiting: ((ok: boolean) => void)[] }

/** The inline two-factor prompt for sensitive actions. The API answers 403
 * STEP_UP_REQUIRED; `api()` opens this, and on a good code repeats the action
 * the person already asked for, so they never start it again. */
export function StepUp() {
  const [pending, setPending] = useState<Challenge | null>(null)
  const [code, setCode] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const input = useRef<HTMLInputElement>(null)
  // Read after an await, where the rendered `pending` may already be stale.
  const open = useRef<Challenge | null>(null)

  useEffect(() => {
    return onStepUpRequired(
      () =>
        new Promise<boolean>((resolve) => {
          // A second ask while the prompt is up joins it rather than replacing
          // it, so the first caller is not left waiting forever.
          if (open.current) {
            open.current.waiting.push(resolve)
            return
          }
          const challenge = { waiting: [resolve] }
          open.current = challenge
          setCode('')
          setError(null)
          setBusy(false)
          setPending(challenge)
        }),
    )
  }, [])

  useEffect(() => {
    if (pending) input.current?.focus()
  }, [pending])

  if (!pending) return null

  // Only the prompt still on screen may settle or close; a check that finishes
  // after its prompt was cancelled must not close the one that replaced it.
  const close = (challenge: Challenge, ok: boolean) => {
    if (open.current !== challenge) return
    open.current = null
    challenge.waiting.forEach((resolve) => resolve(ok))
    setPending(null)
  }

  const submit = async () => {
    const challenge = pending
    setBusy(true)
    setError(null)
    try {
      await confirmCode(code.replace(/\s/g, ''))
      close(challenge, true)
    } catch (failure) {
      if (open.current !== challenge) return
      setError(errorText(failure))
      setCode('')
      input.current?.focus()
    } finally {
      if (open.current === null || open.current === challenge) setBusy(false)
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center px-4 pt-[16vh]">
      <div className="absolute inset-0 bg-black/55" onClick={() => close(pending, false)} aria-hidden="true" />
      <form
        className="rise panel relative flex w-full max-w-sm flex-col gap-4 p-5 shadow-2xl"
        role="dialog"
        aria-modal="true"
        aria-labelledby="step-up-title"
        onKeyDown={(event) => {
          if (event.key === 'Escape') close(pending, false)
        }}
        onSubmit={(event) => {
          event.preventDefault()
          void submit()
        }}
      >
        <div>
          <h2 id="step-up-title" className="text-base font-semibold">
            Confirm it's you
          </h2>
          <p className="mt-1 text-sm text-ink-2">
            This action changes who holds access or where data goes, so it needs a code from your
            authenticator app. One code covers the next ten minutes.
          </p>
        </div>
        <Field label="Code from the app" htmlFor="step-up-code" error={error ?? undefined}>
          <input
            ref={input}
            id="step-up-code"
            className="input font-mono tracking-[0.3em]"
            inputMode="numeric"
            autoComplete="one-time-code"
            maxLength={7}
            value={code}
            onChange={(event) => setCode(event.target.value)}
            required
          />
        </Field>
        <div className="flex justify-end gap-2">
          <button type="button" className="btn" onClick={() => close(pending, false)}>
            Cancel
          </button>
          <button type="submit" className="btn btn-primary" disabled={busy || code.trim().length < 6}>
            {busy && <Spinner />}
            Confirm
          </button>
        </div>
      </form>
    </div>
  )
}
