import { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'

import { Page, PageHead } from '../components/Shell'
import { ErrorState, Field, Notice, Panel, Spinner } from '../components/ui'
import { api, type Application, type UseCase } from '../lib/api'
import { useAction, useSession } from '../state/store'
import { useShell } from './shell-context'

/** Name and use case. The provider key and API keys are set on the next screen. */
export default function NewApplication() {
  const { openMenu } = useShell()
  const navigate = useNavigate()
  const { refresh } = useSession()
  const [name, setName] = useState('')
  const [useCase, setUseCase] = useState<UseCase>('customer_facing')
  // Set once the application exists. A retry after a failed `/me` only reloads
  // the session; it must never create a second application.
  const [createdId, setCreatedId] = useState<string | null>(null)

  const { call, pending, error } = useAction(async () => {
    let id = createdId
    if (id === null) {
      const created = await api<Application>('/api/v1/applications', {
        method: 'POST',
        body: JSON.stringify({ name: name.trim(), use_case: useCase }),
      })
      id = created.id
      setCreatedId(id)
    }
    // `/me` lists the applications the sidebar can switch between.
    await refresh()
    void navigate(`/app/a/${id}/settings`, { replace: true })
  })

  return (
    <>
      <PageHead
        title="New application"
        crumb={{ label: 'Applications', to: '/app' }}
        onMenu={openMenu}
      />
      <Page>
        <Panel className="max-w-xl">
          <form
            className="flex flex-col gap-4"
            onSubmit={(event) => {
              event.preventDefault()
              void call()
            }}
          >
            {error !== null &&
              (createdId === null ? (
                <ErrorState error={error} />
              ) : (
                <Notice tone="warn">
                  {name.trim()} was created, but the console could not load it yet. Try again to open it.
                </Notice>
              ))}
            <Field label="Name" htmlFor="name" hint="For example, Customer Support Bot.">
              <input
                id="name"
                className="input"
                value={name}
                onChange={(event) => setName(event.target.value)}
                readOnly={createdId !== null}
                required
                autoFocus
              />
            </Field>
            <Field label="Use" htmlFor="use-case">
              <select
                id="use-case"
                className="input cursor-pointer"
                value={useCase}
                disabled={createdId !== null}
                onChange={(event) => setUseCase(event.target.value as UseCase)}
              >
                <option value="customer_facing">Customer-facing</option>
                <option value="internal">Internal</option>
                <option value="decision_support">Decision support</option>
              </select>
            </Field>
            <div className="flex gap-2">
              <button className="btn btn-primary" type="submit" disabled={pending || !name.trim()}>
                {pending && <Spinner />}
                {createdId === null ? 'Create' : 'Try again'}
              </button>
              <Link to="/app" className="btn btn-ghost">
                Cancel
              </Link>
            </div>
          </form>
        </Panel>
      </Page>
    </>
  )
}
