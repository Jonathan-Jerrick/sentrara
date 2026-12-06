import { useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'

import { ThemeToggle, Wordmark } from '../components/Shell'
import { Code, ErrorState, Field, Loading, Spinner } from '../components/ui'
import { api, type Me, type TotpSetup } from '../lib/api'
import { useAction, useSession } from '../state/store'

/**
 * Setting up an authenticator app. Required for Owner, Admin and Privacy officer
 * before anything else works; optional for everyone else.
 *
 * The QR arrives as SVG drawn on the server and is shown through an <img> with a
 * data URI, so it is inert markup rather than HTML injected into the page.
 */
export default function TwoFactor() {
  const navigate = useNavigate()
  const { user, adopt, signOut } = useSession()
  const [setup, setSetup] = useState<TotpSetup | null>(null)
  const [setupError, setSetupError] = useState<unknown>(null)
  const [code, setCode] = useState('')

  const enabled = Boolean(user?.member.totp_enabled)
  // Each setup request replaces the key the server holds, so a second one (the
  // StrictMode re-run of this effect, say) would leave a QR on screen the server
  // no longer accepts. The request is made once and shared instead.
  const request = useRef<Promise<TotpSetup> | null>(null)

  useEffect(() => {
    if (enabled) {
      request.current = null
      return
    }
    let live = true
    request.current ??= api<TotpSetup>('/api/v1/auth/totp/setup', { method: 'POST' })
    request.current.then(
      (result) => {
        if (live) setSetup(result)
      },
      (failure: unknown) => {
        if (live) setSetupError(failure)
      },
    )
    return () => {
      live = false
    }
  }, [enabled])

  const verify = useAction(async () => {
    const me = await api<Me>('/api/v1/auth/totp/verify', {
      method: 'POST',
      body: JSON.stringify({ code: code.trim() }),
    })
    adopt(me)
    void navigate('/app', { replace: true })
  })

  return (
    <div className="grid min-h-full place-items-center px-4 py-10">
      <div className="w-full max-w-[30rem]">
        <div className="mb-5 flex items-center justify-between">
          <Wordmark className="text-[15px]" />
          <ThemeToggle />
        </div>

        <div className="panel p-6">
          <h1 className="text-xl font-semibold">Set up two-factor</h1>
          {enabled ? (
            <p className="mt-2 text-sm text-ink-2">Two-factor is already on for this account.</p>
          ) : (
            <>
              <p className="mt-1 text-sm text-ink-2">
                {user?.totp_required
                  ? 'Your role needs a code from an authenticator app at every sign-in.'
                  : 'Add a code from an authenticator app to every sign-in.'}{' '}
                Scan this with Google Authenticator, 1Password, Authy or similar.
              </p>

              {setupError !== null && (
                <div className="mt-4">
                  <ErrorState error={setupError} />
                </div>
              )}
              {!setup && setupError === null && <Loading label="Preparing" />}

              {setup && (
                <div className="mt-5 flex flex-col gap-4">
                  <div className="self-center rounded-lg bg-white p-2">
                    <img
                      src={`data:image/svg+xml;charset=utf-8,${encodeURIComponent(setup.qr_svg)}`}
                      alt="QR code for your authenticator app"
                      width={200}
                      height={200}
                    />
                  </div>
                  <div>
                    <div className="label mb-1.5">Or enter this key by hand</div>
                    <Code>{setup.secret}</Code>
                  </div>

                  <form
                    className="flex flex-col gap-3"
                    onSubmit={(event) => {
                      event.preventDefault()
                      void verify.call()
                    }}
                  >
                    {verify.error !== null && <ErrorState error={verify.error} />}
                    <Field label="Code from the app" htmlFor="code">
                      <input
                        id="code"
                        className="input font-mono tracking-[0.3em]"
                        inputMode="numeric"
                        autoComplete="one-time-code"
                        maxLength={7}
                        value={code}
                        onChange={(event) => setCode(event.target.value)}
                        required
                        autoFocus
                      />
                    </Field>
                    <button
                      className="btn btn-primary"
                      type="submit"
                      disabled={verify.pending || code.trim().length < 6}
                    >
                      {verify.pending && <Spinner />}
                      Turn on two-factor
                    </button>
                  </form>
                </div>
              )}
            </>
          )}
        </div>

        <div className="mt-4 flex justify-center gap-4 text-sm">
          {(enabled || !user?.totp_required) && (
            <button className="text-ink-2 underline underline-offset-4" onClick={() => void navigate('/app')}>
              Back to the console
            </button>
          )}
          <button
            className="text-ink-2 underline underline-offset-4"
            onClick={() => {
              // signOut clears the session here even when the server call
              // fails, so the page moves on either way.
              void signOut()
                .catch(() => undefined)
                .then(() => navigate('/login', { replace: true }))
            }}
          >
            Sign out
          </button>
        </div>
      </div>
    </div>
  )
}
