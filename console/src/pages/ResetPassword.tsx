import { useEffect, useState } from 'react'
import { Link, useLocation } from 'react-router-dom'

import { ThemeToggle, Wordmark } from '../components/Shell'
import { ErrorState, Field, Loading, Notice, Spinner } from '../components/ui'
import { api, isApiError } from '../lib/api'
import { useAction } from '../state/store'

type Preview = { organization: string; username: string; expires_at: string }

/**
 * Setting a new password from a link an Owner or Admin sent: `/reset#<token>`.
 *
 * The token is in the fragment, which never reaches a server, and is posted in a
 * request body. Every session ends, so the next step is signing in, with a code
 * if two-factor is on.
 */
export default function ResetPassword() {
  const location = useLocation()
  const token = location.hash.replace(/^#/, '')
  // Keyed by the token: another link pasted into the address bar starts over,
  // so a password can only be sent with the token whose preview is on screen.
  return <ResetForm key={token} token={token} />
}

function ResetForm({ token }: { token: string }) {
  const [preview, setPreview] = useState<Preview | null>(null)
  const [previewError, setPreviewError] = useState<unknown>(null)
  const [password, setPassword] = useState('')
  const [done, setDone] = useState(false)

  useEffect(() => {
    if (!token) return
    let live = true
    // A read first, so the CSRF cookie exists before the first write.
    api('/api/v1/auth/me', { anonymous: true })
      .catch(() => undefined)
      .then(() =>
        api<Preview>('/api/v1/auth/password-reset/preview', {
          method: 'POST',
          body: JSON.stringify({ token }),
          anonymous: true,
        }),
      )
      .then((result) => live && setPreview(result))
      .catch((failure) => live && setPreviewError(failure))
    return () => void (live = false)
  }, [token])

  const { call, pending, error } = useAction(async () => {
    await api('/api/v1/auth/password-reset/complete', {
      method: 'POST',
      body: JSON.stringify({ token, password }),
      anonymous: true,
    })
    setPassword('')
    setDone(true)
  })

  const fieldError = isApiError(error) && error.param === 'password' ? error.message : undefined

  return (
    <div className="grid min-h-full place-items-center px-4 py-10">
      <div className="w-full max-w-[28rem]">
        <div className="mb-5 flex items-center justify-between">
          <Link to="/">
            <Wordmark className="text-[15px]" />
          </Link>
          <ThemeToggle />
        </div>

        <div className="panel p-6">
          {!token && <ErrorState error={{ message: 'This link has no reset token in it.' }} />}
          {token && !preview && previewError === null && <Loading label="Checking the link" />}
          {previewError !== null && (
            <>
              <h1 className="text-xl font-semibold">Link not valid</h1>
              <div className="mt-4">
                <ErrorState error={previewError} />
              </div>
            </>
          )}

          {preview && done && (
            <>
              <h1 className="text-xl font-semibold">Password changed</h1>
              <div className="mt-4">
                <Notice>Every session for {preview.username} has been signed out.</Notice>
              </div>
              <Link to="/login" className="btn btn-primary mt-4">
                Sign in
              </Link>
            </>
          )}

          {preview && !done && (
            <>
              <h1 className="text-xl font-semibold">New password</h1>
              <p className="mt-1 text-sm text-ink-2">
                For <span className="font-medium text-ink">{preview.username}</span> at{' '}
                {preview.organization}.
              </p>
              <form
                className="mt-5 flex flex-col gap-4"
                onSubmit={(event) => {
                  event.preventDefault()
                  void call()
                }}
              >
                {error !== null && !fieldError && <ErrorState error={error} />}
                <Field
                  label="New password"
                  htmlFor="password"
                  hint="At least 12 characters."
                  error={fieldError}
                >
                  <input
                    id="password"
                    className="input"
                    type="password"
                    autoComplete="new-password"
                    value={password}
                    onChange={(event) => setPassword(event.target.value)}
                    required
                    autoFocus
                  />
                </Field>
                <button
                  className="btn btn-primary"
                  type="submit"
                  disabled={pending || password.length < 12}
                >
                  {pending && <Spinner />}
                  Set password
                </button>
              </form>
            </>
          )}
        </div>
      </div>
    </div>
  )
}
