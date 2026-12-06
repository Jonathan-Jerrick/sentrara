import map from './routes.json'
import type { Permission } from './api'

export type RouteEntry = {
  path: string
  label: string
  icon: string
  permission: Permission
  end?: boolean
  endpoints: string[]
}

/** The sidebar's pages, shared with the tests that check them against the API. */
export const APPLICATION_ROUTES = map.application as RouteEntry[]
export const ORGANIZATION_ROUTES = map.organization as RouteEntry[]
