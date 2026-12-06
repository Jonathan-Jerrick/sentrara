import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import {
  Link,
  NavLink,
  Navigate,
  Outlet,
  useLocation,
  useNavigate,
  useParams,
} from 'react-router-dom'

import { ROLE_LABEL, type ApplicationSummary, type Permission } from '../lib/api'
import { APPLICATION_ROUTES, ORGANIZATION_ROUTES, type RouteEntry } from '../lib/routes'
import { useSession } from '../state/store'
import { useTheme } from '../state/theme'
import { ErrorState, Loading } from './ui'
import {
  IconActivity,
  IconBell,
  IconCheck,
  IconCoins,
  IconFile,
  IconGauge,
  IconHelp,
  IconLock,
  IconSend,
  IconPerson,
  IconChevron,
  IconClose,
  IconCog,
  IconExit,
  IconGrid,
  IconKey,
  IconLink,
  IconList,
  IconMark,
  IconMenu,
  IconMoon,
  IconPlug,
  IconFlask,
  IconInbox,
  IconRows,
  IconSearch,
  IconShield,
  IconSun,
  IconUsers,
} from './Icons'

type NavItem = {
  to: string
  label: string
  icon: (props: { size?: number; className?: string }) => React.ReactElement
  /** Match this path exactly, so the overview does not stay lit on every child. */
  end?: boolean
}

type NavGroup = { heading: string | null; items: NavItem[] }

const ICONS: Record<string, NavItem['icon']> = {
  activity: IconActivity,
  rows: IconRows,
  person: IconPerson,
  shield: IconShield,
  flask: IconFlask,
  plug: IconPlug,
  cog: IconCog,
  check: IconCheck,
  grid: IconGrid,
  coins: IconCoins,
  inbox: IconInbox,
  gauge: IconGauge,
  bell: IconBell,
  send: IconSend,
  lock: IconLock,
  list: IconList,
  link: IconLink,
  file: IconFile,
  users: IconUsers,
  help: IconHelp,
}

/** Only what the member's role can open, from the one route map the tests check
 *  against the API. The server refuses the rest anyway. */
function navigation(can: (p: Permission) => boolean, applicationId: string | null): NavGroup[] {
  const groups: NavGroup[] = []
  const item = (to: string, route: RouteEntry): NavItem => ({
    to,
    label: route.label,
    icon: ICONS[route.icon] ?? IconList,
    end: route.end,
  })
  if (applicationId) {
    const items = APPLICATION_ROUTES.filter((r) => can(r.permission)).map((r) =>
      item(r.path ? `/app/a/${applicationId}/${r.path}` : `/app/a/${applicationId}`, r),
    )
    if (items.length) groups.push({ heading: null, items })
  }
  const org = ORGANIZATION_ROUTES.filter((r) => can(r.permission)).map((r) => item(r.path, r))
  if (org.length) groups.push({ heading: 'Organisation', items: org })
  return groups
}

export function RequireSession() {
  const { signedIn, ready, user } = useSession()
  const location = useLocation()

  // Nothing renders until `/me` has answered. Redirecting on the initial null
  // would bounce a signed-in user to the sign-in page on every hard refresh.
  if (!ready) return <Loading label="Loading" />

  if (!signedIn) return <Navigate to="/login" replace state={{ from: location.pathname }} />
  // The server refuses everything else until two-factor is on, so go straight there.
  if (user?.totp_required && location.pathname !== '/app/two-factor') {
    return <Navigate to="/app/two-factor" replace />
  }
  return <Outlet />
}

export function Wordmark({ className = '' }: { className?: string }) {
  return (
    <span className={`flex items-center gap-2 font-semibold tracking-tight ${className}`}>
      <span className="grid size-6 shrink-0 place-items-center rounded-md bg-action text-action-ink">
        <IconMark size={13} />
      </span>
      Sentrara
    </span>
  )
}

export function ThemeToggle() {
  const { theme, toggle } = useTheme()
  return (
    <button
      type="button"
      className="btn btn-sm btn-ghost"
      onClick={toggle}
      aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
    >
      {theme === 'dark' ? <IconSun size={16} /> : <IconMoon size={16} />}
    </button>
  )
}

function ApplicationSwitcher({
  current,
  all,
}: {
  current: ApplicationSummary | null
  all: ApplicationSummary[]
}) {
  const [open, setOpen] = useState(false)
  const box = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (!open) return
    const away = (event: MouseEvent) => {
      if (!box.current?.contains(event.target as Node)) setOpen(false)
    }
    document.addEventListener('mousedown', away)
    return () => document.removeEventListener('mousedown', away)
  }, [open])

  if (all.length === 0) return null

  return (
    <div className="relative" ref={box}>
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="flex w-full cursor-pointer items-center gap-2 rounded-lg border border-line-2 px-2.5 py-2 text-left text-[13px] transition-colors duration-150 hover:border-ink-3"
        aria-haspopup="menu"
        aria-expanded={open}
      >
        <span className={`min-w-0 flex-1 truncate font-medium ${current ? 'text-ink' : 'text-ink-3'}`}>
          {current?.name ?? 'Choose an application'}
        </span>
        <IconChevron size={13} className="shrink-0 text-ink-3" />
      </button>

      {open && (
        <div
          className="rise panel absolute top-full right-0 left-0 z-30 mt-1 overflow-hidden py-1 shadow-xl"
          role="menu"
        >
          {all.map((application) => (
            <Link
              key={application.id}
              to={`/app/a/${application.id}`}
              onClick={() => setOpen(false)}
              className={`block truncate px-3 py-2 text-[13px] ${
                application.id === current?.id ? 'bg-raised text-ink' : 'text-ink-2 hover:bg-panel-2'
              }`}
              role="menuitem"
            >
              {application.name}
            </Link>
          ))}
        </div>
      )}
    </div>
  )
}

function NavLinks({ groups, onNavigate }: { groups: NavGroup[]; onNavigate?: () => void }) {
  return (
    <nav className="flex flex-col gap-0.5" aria-label="Main">
      {groups.map((group, index) => (
        <div key={group.heading ?? index} className="flex flex-col gap-0.5">
          {group.heading && (
            <span className="px-2.5 pt-4 pb-1 text-[11px] font-semibold tracking-[0.08em] text-ink-3 uppercase">
              {group.heading}
            </span>
          )}
          {group.items.map(({ to, label, icon: Icon, end }) => (
            <NavLink
              key={to}
              to={to}
              end={end}
              onClick={onNavigate}
              className={({ isActive }) =>
                `flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-sm font-medium transition-colors duration-150 ${
                  isActive ? 'bg-raised text-ink' : 'text-ink-2 hover:bg-panel-2 hover:text-ink'
                }`
              }
            >
              <Icon size={16} />
              {label}
            </NavLink>
          ))}
        </div>
      ))}
    </nav>
  )
}

export function Shell() {
  const { user, can, signOut } = useSession()
  const navigate = useNavigate()
  const location = useLocation()
  const { applicationId = null } = useParams<{ applicationId: string }>()
  const [drawerOpen, setDrawerOpen] = useState(false)
  const [paletteOpen, setPaletteOpen] = useState(false)

  const applications = useMemo(() => user?.applications ?? [], [user])
  const application = applicationId
    ? (applications.find((a) => a.id === applicationId) ?? null)
    : null
  const groups = useMemo(() => navigation(can, application?.id ?? null), [can, application])

  // Any navigation closes the drawer, including the browser back button.
  useEffect(() => {
    setDrawerOpen(false)
  }, [location.pathname])

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault()
        setPaletteOpen((open) => !open)
      }
      if (event.key === 'Escape') {
        setPaletteOpen(false)
        setDrawerOpen(false)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  if (applicationId && !application) {
    // Not one of this organisation's, or not one this role can open. The
    // server would answer 404 either way, so say the same here.
    return (
      <div className="mx-auto w-full max-w-md px-4 py-16">
        <ErrorState error={{ message: 'No such application.' }} />
        <Link to="/app" className="btn btn-ghost mt-4">
          Back to applications
        </Link>
      </div>
    )
  }

  const sidebar = (onNavigate?: () => void) => (
    <>
      <div className="mb-2 px-0.5">
        <div className="truncate text-[13px] font-medium text-ink">{user?.organization.name}</div>
        <div className="truncate text-xs text-ink-3">
          {user?.member.username} · {user ? ROLE_LABEL[user.member.role] : ''}
        </div>
      </div>
      <ApplicationSwitcher current={application} all={applications} />
      <button
        type="button"
        onClick={() => {
          onNavigate?.()
          setPaletteOpen(true)
        }}
        className="mt-2 mb-1 flex cursor-pointer items-center gap-2 rounded-lg border border-line-2 px-2.5 py-1.5 text-[13px] text-ink-3 transition-colors duration-150 hover:border-ink-3 hover:text-ink-2"
      >
        <IconSearch size={14} />
        <span className="flex-1 text-left">Jump to</span>
        <kbd className="rounded border border-line-2 px-1 font-mono text-[10px]">⌘K</kbd>
      </button>
      <NavLinks groups={groups} onNavigate={onNavigate} />
      <div className="mt-auto flex flex-col gap-0.5 pt-4">
        <NavLink
          to="/app/account"
          onClick={onNavigate}
          className={({ isActive }) =>
            `flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-sm font-medium transition-colors duration-150 ${
              isActive ? 'bg-raised text-ink' : 'text-ink-2 hover:bg-panel-2 hover:text-ink'
            }`
          }
        >
          <IconKey size={16} />
          Account
        </NavLink>
        <button
          type="button"
          className="flex cursor-pointer items-center gap-2.5 rounded-lg px-2.5 py-2 text-sm font-medium text-ink-2 transition-colors duration-150 hover:bg-panel-2 hover:text-ink"
          onClick={() => {
            // signOut clears the session here even when the server call fails,
            // so the page moves on either way.
            void signOut()
              .catch(() => undefined)
              .then(() => navigate('/login', { replace: true }))
          }}
        >
          <IconExit size={16} />
          Sign out
        </button>
      </div>
    </>
  )

  return (
    <div className="flex min-h-full">
      <aside className="sticky top-0 hidden h-screen w-[248px] shrink-0 flex-col gap-1 border-r border-line bg-panel px-3 py-4 lg:flex">
        <Link to="/app" className="px-0.5 py-1 text-[15px]">
          <Wordmark />
        </Link>
        <div className="mt-3" />
        {sidebar()}
      </aside>

      {drawerOpen && (
        <div className="fixed inset-0 z-40 lg:hidden">
          <div
            className="absolute inset-0 bg-black/55"
            onClick={() => setDrawerOpen(false)}
            aria-hidden="true"
          />
          <aside className="rise absolute inset-y-0 left-0 flex w-[268px] flex-col gap-1 border-r border-line bg-panel px-3 py-4">
            <div className="flex items-center justify-between px-0.5 py-1">
              <Wordmark className="text-[15px]" />
              <button
                className="btn btn-sm btn-ghost"
                onClick={() => setDrawerOpen(false)}
                aria-label="Close menu"
              >
                <IconClose size={17} />
              </button>
            </div>
            <div className="mt-3" />
            {sidebar(() => setDrawerOpen(false))}
          </aside>
        </div>
      )}

      <div className="flex min-w-0 flex-1 flex-col">
        <Outlet context={{ openMenu: () => setDrawerOpen(true), application }} />
      </div>

      {paletteOpen && <Palette groups={groups} onClose={() => setPaletteOpen(false)} />}
    </div>
  )
}

type Command = { label: string; hint: string; run: () => void }

function Palette({ groups, onClose }: { groups: NavGroup[]; onClose: () => void }) {
  const navigate = useNavigate()
  const [query, setQuery] = useState('')
  const [cursor, setCursor] = useState(0)
  const inputRef = useRef<HTMLInputElement>(null)

  useEffect(() => {
    inputRef.current?.focus()
  }, [])

  const commands = useMemo<Command[]>(() => {
    const go = (path: string) => () => {
      void navigate(path)
      onClose()
    }
    const base: Command[] = groups.flatMap((group) =>
      group.items.map((item) => ({
        label: item.label,
        hint: group.heading ?? 'This application',
        run: go(item.to),
      })),
    )
    base.push({ label: 'Account', hint: 'Sessions and two-factor', run: go('/app/account') })

    // A pasted call id jumps straight to that call in the open application.
    const calls = groups[0]?.items.find((item) => item.label === 'Calls')
    const trimmed = query.trim()
    if (calls && /^[0-9a-f-]{8,36}$/i.test(trimmed)) {
      base.unshift({
        label: `Open call ${trimmed.slice(0, 8)}`,
        hint: 'By id',
        run: go(`${calls.to}/${trimmed}`),
      })
    }
    return base
  }, [groups, navigate, onClose, query])

  const matches = useMemo(() => {
    const needle = query.trim().toLowerCase()
    if (!needle) return commands
    return commands.filter(
      (c) => c.label.toLowerCase().includes(needle) || c.hint.toLowerCase().includes(needle),
    )
  }, [commands, query])

  useEffect(() => {
    setCursor(0)
  }, [query])

  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center px-4 pt-[12vh]">
      <div className="absolute inset-0 bg-black/55" onClick={onClose} aria-hidden="true" />
      <div
        className="rise panel relative w-full max-w-lg overflow-hidden shadow-2xl"
        role="dialog"
        aria-modal="true"
        aria-label="Jump to"
      >
        <div className="flex items-center gap-2.5 border-b border-line px-4">
          <IconSearch size={16} className="text-ink-3" />
          <input
            ref={inputRef}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'ArrowDown') {
                e.preventDefault()
                setCursor((c) => Math.min(c + 1, matches.length - 1))
              }
              if (e.key === 'ArrowUp') {
                e.preventDefault()
                setCursor((c) => Math.max(c - 1, 0))
              }
              if (e.key === 'Enter') matches[cursor]?.run()
            }}
            placeholder="Search pages, or paste a call id"
            className="w-full bg-transparent py-3.5 text-sm outline-none placeholder:text-ink-3"
            aria-label="Search"
          />
        </div>
        <ul className="max-h-80 overflow-y-auto py-1.5">
          {matches.length === 0 && (
            <li className="px-4 py-6 text-center text-sm text-ink-3">Nothing matches that.</li>
          )}
          {matches.map((command, index) => (
            <li key={command.label}>
              <button
                type="button"
                onMouseEnter={() => setCursor(index)}
                onClick={command.run}
                className={`flex w-full cursor-pointer items-center justify-between gap-3 px-4 py-2 text-left text-sm ${
                  index === cursor ? 'bg-raised text-ink' : 'text-ink-2'
                }`}
              >
                {command.label}
                <span className="text-xs text-ink-3">{command.hint}</span>
              </button>
            </li>
          ))}
        </ul>
      </div>
    </div>
  )
}

export function PageHead({
  title,
  crumb,
  description,
  actions,
  onMenu,
}: {
  title: string
  crumb?: { label: string; to: string }
  description?: ReactNode
  actions?: ReactNode
  onMenu?: () => void
}) {
  return (
    <header className="sticky top-0 z-20 border-b border-line bg-canvas/85 px-4 py-3 backdrop-blur-md sm:px-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex min-w-0 items-center gap-2.5">
          {onMenu && (
            <button
              className="btn btn-sm btn-ghost lg:hidden"
              onClick={onMenu}
              aria-label="Open menu"
            >
              <IconMenu size={18} />
            </button>
          )}
          <div className="min-w-0">
            {crumb && (
              <Link
                to={crumb.to}
                className="text-xs text-ink-3 transition-colors duration-150 hover:text-ink-2"
              >
                {crumb.label}
              </Link>
            )}
            <h1 className="truncate text-[17px] font-semibold">{title}</h1>
            {description && <p className="truncate text-[13px] text-ink-2">{description}</p>}
          </div>
        </div>
        <div className="flex items-center gap-2">
          {actions}
          <ThemeToggle />
        </div>
      </div>
    </header>
  )
}

export function Page({ children }: { children: ReactNode }) {
  return <div className="w-full max-w-[1180px] px-4 py-6 pb-20 sm:px-6">{children}</div>
}
