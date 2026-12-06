import { useOutletContext, useParams } from 'react-router-dom'

import type { ApplicationSummary } from '../lib/api'

/** What the shell hands down: the drawer it owns, and the application in the URL, if any. */
export type ShellContext = { openMenu: () => void; application: ApplicationSummary | null }

export function useShell(): ShellContext {
  return useOutletContext<ShellContext>()
}

/**
 * The application id from the route, and the paths under it.
 *
 * The id lives in the URL rather than a store, so a pasted link opens the same
 * application for whoever is allowed to see it, and switching is a navigation.
 */
export function useApplicationRoutes() {
  const { applicationId = '' } = useParams<{ applicationId: string }>()
  return {
    applicationId,
    to: (sub = '') => (sub ? `/app/a/${applicationId}/${sub}` : `/app/a/${applicationId}`),
    api: (sub: string) => `/api/v1/applications/${applicationId}${sub}`,
  }
}

/**
 * Policies open at organisation level (`/app/policies`) or inside an
 * application. Inside one, writes carry `from_application`, which the API uses
 * to refuse changes to a locked organisation policy.
 */
export function usePolicyRoutes() {
  const { applicationId, to } = useApplicationRoutes()
  const inApplication = applicationId !== ''
  return {
    applicationId,
    inApplication,
    to: (sub = '') => (inApplication ? to(sub ? `policies/${sub}` : 'policies') : sub ? `/app/policies/${sub}` : '/app/policies'),
    callTo: (callId: string, application: string) => `/app/a/${application}/calls/${callId}`,
    write: (path: string) =>
      inApplication ? `${path}${path.includes('?') ? '&' : '?'}from_application=${applicationId}` : path,
  }
}
