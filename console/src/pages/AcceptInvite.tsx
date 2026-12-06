import { useEffect, useState } from 'react'
import { Link, useLocation, useNavigate } from 'react-router-dom'

import { ThemeToggle, Wordmark } from '../components/Shell'
import { ErrorState, Field, Loading, Spinner } from '../components/ui'
import { api, isApiError, ROLE_LABEL, type InvitePreview, type Me } from '../lib/api'
import { useAction, useSession } from '../state/store'

/**
 * Joining through an invite link: `/invite#<token>`.
 *
 * The token is in the fragment, which browsers never send to a server, so it
 * does not land in an access log or a Referer header. It is posted to the API in
 * a request body instead.
 */
export default function AcceptInvite() {
  const navigate = useNavigate()
  const location = useLocation()
  const { adopt } = useSession()
  const token = location.hash.replace(/^#/, '')

  const [preview, setPreview] = useState<InvitePreview | null>(null)
  const [previewError, setPreviewError] = useState<unknown>(null)
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')

  useEffect(() => {
    if (!token) return
    let live = true
    // A read first, so the CSRF cookie exists before the first write.
    api('/api/v1/auth/me', { anonymous: true })
      .catch(() => undefined)
      .then(() =>
        api<InvitePreview>('/api/v1/auth/invites/preview', {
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
    const me = await api<Me>('/api/v1/auth/invites/accept', {
      method: 'POST',
      body: JSON.stringify({ token, username: username.trim(), password }),
      anonymous: true,
    })
    adopt(me)
    void navigate(me.totp_required ? '/app/two-factor' : '/app', { replace: true })
  })

  const fieldError = (param: string) =>
    isApiError(error) && error.param === param ? error.message : undefined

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
          {!token && <ErrorState error={{ message: 'This link has no invite in it.' }} />}
          {token && !preview && previewError === null && <Loading label="Checking the invite" />}
          {previewError !== null && (
            <>
              <h1 className="text-xl font-semibold">Invite not valid</h1>
              <div className="mt-4">
                <ErrorState error={previewError} />
              </div>
            </>
          )}

          {preview && (
            <>
              <h1 className="text-xl font-semibold">Join {preview.organization}</h1>
              <p className="mt-1 text-sm text-ink-2">
                You are invited as <span className="font-medium text-ink">{ROLE_LABEL[preview.role]}</span>.
                Choose a username and password.
              </p>

              <form
                className="mt-5 flex flex-col gap-4"
                onSubmit={(event) => {
                  event.preventDefault()
                  void call()
                }}
              >
                {error !== null && !fieldError('username') && !fieldError('password') && (
                  <ErrorState error={error} />
                )}
                <Field label="Username" htmlFor="username" error={fieldError('username')}>
                  <input
                    id="username"
                    className="input"
                    autoComplete="username"
                    autoCapitalize="none"
                    spellCheck={false}
                    value={username}
                    onChange={(event) => setUsername(event.target.value)}
                    required
                    autoFocus
                  />
                </Field>
                <Field
                  label="Password"
                  htmlFor="password"
                  hint="At least 12 characters."
                  error={fieldError('password')}
                >
                  <input
                    id="password"
                    className="input"
                    type="password"
                    autoComplete="new-password"
                    value={password}
                    onChange={(event) => setPassword(event.target.value)}
                    required
                  />
                </Field>
                <button
                  className="btn btn-primary"
                  type="submit"
                  disabled={pending || username.trim().length < 3 || password.length < 12}
                >
                  {pending && <Spinner />}
                  Join
                </button>
              </form>
            </>
          )}
        </div>
      </div>
    </div>
  )
}
