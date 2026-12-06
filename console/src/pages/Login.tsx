import { useState } from 'react'
import { Link, useLocation, useNavigate } from 'react-router-dom'

import { ThemeToggle, Wordmark } from '../components/Shell'
import { ErrorState, Field, Spinner } from '../components/ui'
import { isApiError, login } from '../lib/api'
import { useAction, useSession } from '../state/store'

/**
 * Username and password, then a code for members with two-factor on.
 *
 * The server answers a correct password for such a member with TOTP_REQUIRED
 * rather than a session, and this page then asks for the code and resubmits all
 * three. The password stays in component state for that one step only.
 */
export default function Login() {
  const navigate = useNavigate()
  const location = useLocation()
  const { adopt } = useSession()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const [askCode, setAskCode] = useState(false)

  const from = (location.state as { from?: string } | null)?.from ?? null

  const { call, pending, error, clearError } = useAction(async () => {
    try {
      const me = await login({
        username: username.trim(),
        password,
        code: askCode ? code.trim() : undefined,
      })
      adopt(me)
      void navigate(me.totp_required ? '/app/two-factor' : (from ?? '/app'), { replace: true })
    } catch (failure) {
      if (isApiError(failure) && failure.code === 'TOTP_REQUIRED') {
        setAskCode(true)
        return
      }
      throw failure
    }
  })

  return (
    <div className="grid min-h-full place-items-center px-4 py-10">
      <div className="w-full max-w-[26rem]">
        <div className="mb-5 flex items-center justify-between">
          <Link to="/">
            <Wordmark className="text-[15px]" />
          </Link>
          <ThemeToggle />
        </div>

        <div className="panel p-6">
          <h1 className="text-xl font-semibold">{askCode ? 'Two-factor code' : 'Sign in'}</h1>
          <p className="mt-1 text-sm text-ink-2">
            {askCode
              ? 'Enter the 6-digit code from your authenticator app.'
              : 'Use the username and password you set when you joined.'}
          </p>

          <form
            className="mt-5 flex flex-col gap-4"
            onSubmit={(event) => {
              event.preventDefault()
              void call()
            }}
          >
            {error !== null && <ErrorState error={error} />}

            {askCode ? (
              <Field label="Code" htmlFor="code">
                <input
                  id="code"
                  className="input font-mono tracking-[0.3em]"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  pattern="[0-9 ]*"
                  maxLength={7}
                  value={code}
                  onChange={(event) => setCode(event.target.value)}
                  required
                  autoFocus
                />
              </Field>
            ) : (
              <>
                <Field label="Username" htmlFor="username">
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
                <Field label="Password" htmlFor="password">
                  <input
                    id="password"
                    className="input"
                    type="password"
                    autoComplete="current-password"
                    value={password}
                    onChange={(event) => setPassword(event.target.value)}
                    required
                  />
                </Field>
              </>
            )}

            <button
              className="btn btn-primary"
              type="submit"
              disabled={pending || (askCode ? code.trim().length < 6 : !username.trim() || !password)}
            >
              {pending && <Spinner />}
              {askCode ? 'Verify' : 'Sign in'}
            </button>

            {askCode && (
              <button
                type="button"
                className="btn btn-ghost"
                onClick={() => {
                  setAskCode(false)
                  setCode('')
                  clearError()
                }}
              >
                Back
              </button>
            )}
          </form>
        </div>

        <p className="mt-4 text-center text-sm text-ink-2">
          New company?{' '}
          <Link to="/signup" className="font-medium text-ink underline underline-offset-4">
            Create an organisation
          </Link>
        </p>
      </div>
    </div>
  )
}
