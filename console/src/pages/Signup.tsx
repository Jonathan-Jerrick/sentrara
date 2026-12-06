import { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'

import { ThemeToggle, Wordmark } from '../components/Shell'
import { ErrorState, Field, Spinner } from '../components/ui'
import { isApiError, signup } from '../lib/api'
import { useAction, useSession } from '../state/store'

/** A new company signs up; the person signing up becomes its Owner. */
export default function Signup() {
  const navigate = useNavigate()
  const { adopt } = useSession()
  const [organization, setOrganization] = useState('')
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')

  const ready = organization.trim().length >= 2 && username.trim().length >= 3 && password.length >= 12

  const { call, pending, error } = useAction(async () => {
    const me = await signup({
      organization_name: organization.trim(),
      username: username.trim(),
      password,
    })
    adopt(me)
    // Owners must set up two-factor before anything else.
    void navigate('/app/two-factor', { replace: true })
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
          <h1 className="text-xl font-semibold">Create an organisation</h1>
          <p className="mt-1 text-sm text-ink-2">
            You become its Owner. You will set up two-factor next, then invite your team.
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

            <Field label="Organisation name" htmlFor="organization">
              <input
                id="organization"
                className="input"
                autoComplete="organization"
                value={organization}
                onChange={(event) => setOrganization(event.target.value)}
                required
                autoFocus
              />
            </Field>

            <Field
              label="Username"
              htmlFor="username"
              hint="Lowercase letters, numbers, hyphens and underscores."
              error={fieldError('username')}
            >
              <input
                id="username"
                className="input"
                autoComplete="username"
                autoCapitalize="none"
                spellCheck={false}
                value={username}
                onChange={(event) => setUsername(event.target.value)}
                required
              />
            </Field>

            <Field
              label="Password"
              htmlFor="password"
              hint="At least 12 characters. A few plain words work well."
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

            <button className="btn btn-primary" type="submit" disabled={pending || !ready}>
              {pending && <Spinner />}
              Create organisation
            </button>
          </form>
        </div>

        <p className="mt-4 text-center text-sm text-ink-2">
          Already a member?{' '}
          <Link to="/login" className="font-medium text-ink underline underline-offset-4">
            Sign in
          </Link>
        </p>
      </div>
    </div>
  )
}
