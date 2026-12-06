import type { SimulatorStatus } from './api'

/** Display helpers.
 *
 * Cost needs the most care. These calls run to fractions of a cent, so two
 * fixed decimals turns every row into "$0.00" and the page quietly tells the
 * reader the product is free.
 */

/** One rule everywhere: a cent or more in cents ($0.01, $12.34); under a cent,
 * two significant figures ($0.0079, $0.00016). Rounded first, so 0.00996 is a cent. */
export function money(usd: number): string {
  if (!usd) return '$0'
  const rounded = Number(usd.toPrecision(2))
  if (Math.abs(rounded) >= 0.01) {
    return `$${usd.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`
  }
  // toFixed rather than toPrecision, which switches to "1.5e-7" for tiny amounts.
  const digits = Math.min(20, 1 - Math.floor(Math.log10(Math.abs(rounded))))
  return `$${usd.toFixed(digits)}`
}

export function ms(value: number | null | undefined): string {
  if (value === null || value === undefined) return '—'
  if (value < 1) return `${value.toFixed(2)} ms`
  if (value < 1000) return `${Math.round(value)} ms`
  return `${(value / 1000).toFixed(2)} s`
}

export function count(value: number): string {
  return value.toLocaleString()
}

/** "1 record", "2 records". */
export function plural(value: number, noun: string, many = `${noun}s`): string {
  return `${count(value)} ${value === 1 ? noun : many}`
}

export function ago(iso: string): string {
  const seconds = Math.floor((Date.now() - new Date(iso).getTime()) / 1000)
  if (seconds < 45) return 'just now'
  // Rounded up, because anything past the "just now" cutoff but under a minute
  // otherwise reads as "0m ago".
  if (seconds < 3600) return `${Math.max(1, Math.floor(seconds / 60))}m ago`
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`
  if (seconds < 604800) return `${Math.floor(seconds / 86400)}d ago`
  return new Date(iso).toLocaleDateString(undefined, { month: 'short', day: 'numeric' })
}

export function fullTime(iso: string): string {
  return new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'medium' })
}

/** A date input's value, `offset` days from today, in the reader's own calendar.
 * Not `toISOString()`, which gives the UTC date: in India before 05:30 that is
 * yesterday, and a range ending "today" missed everything since midnight. */
export function localDay(offset = 0): string {
  const d = new Date()
  d.setDate(d.getDate() + offset)
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`
}

export function shortHash(hash: string | null | undefined): string {
  return hash ? `${hash.slice(0, 10)}…${hash.slice(-6)}` : '—'
}

export function familyOf(kind: string): string {
  return kind.split('.')[0] ?? kind
}

/** "Suspended until 25 Nov, 15:11 by Stop prompt injection". */
export function suspensionLine(suspension: {
  until: string
  policy?: string | null
  member?: string | null
}): string {
  const until = new Date(suspension.until).toLocaleString(undefined, {
    day: 'numeric',
    month: 'short',
    hour: '2-digit',
    minute: '2-digit',
  })
  const by = suspension.policy ?? suspension.member ?? null
  return `Suspended until ${until}${by ? ` by ${by}` : ''}`
}

/** Rupees with Indian digit grouping (1,23,456.78). */
export function rupees(value: number): string {
  return `₹${value.toLocaleString('en-IN', { maximumFractionDigits: value < 100 ? 2 : 0 })}`
}

export function percent(value: number | null | undefined, digits = 1): string {
  if (value === null || value === undefined) return '—'
  return `${(value * 100).toFixed(digits)}%`
}

/** The worker's backlog: records the gateway handed over that are not yet in the ledger. */
export function backlogLine(queue: { waiting: number; oldest_age_s: number | null }): string {
  if (!queue.waiting) return 'Nothing waiting to be written'
  const age = queue.oldest_age_s ?? 0
  const oldest = age < 90 ? `${Math.round(age)} s` : `${Math.round(age / 60)} min`
  return `${count(queue.waiting)} waiting to be written, oldest ${oldest}`
}

/**
 * A chart bucket's label, in the reader's own locale: "27 Nov" or "Nov 27", "14:00".
 * The chart prints it whole; a label cut to a fixed width reads as one letter
 * in locales that put the day first.
 */
export function bucketLabel(
  at: string,
  bucket: 'hour' | 'day',
  locale?: string,
  timeZone?: string,
): string {
  const date = new Date(at)
  return bucket === 'hour'
    ? date.toLocaleTimeString(locale, { hour: '2-digit', minute: '2-digit', timeZone })
    : date.toLocaleDateString(locale, { month: 'short', day: 'numeric', timeZone })
}

const SIMULATOR_STATE: Record<SimulatorStatus['state'], string> = {
  running: 'Running',
  paused: 'Paused',
  failing: 'Failing',
  starting: 'Starting',
  off: 'Off',
}

/** One word for the simulator. An Admin's pause or resume shows at once, as
 * "Pausing…" or "Resuming…", until the simulator's next status says it took. */
export function simulatorWord(current: SimulatorStatus): string {
  const held = Boolean(current.paused_by)
  const heldByAdmin = current.state === 'paused' && Boolean(current.reason?.startsWith('paused by'))
  if (held && current.state !== 'paused' && current.state !== 'off') return 'Pausing…'
  if (!held && heldByAdmin) return 'Resuming…'
  return SIMULATOR_STATE[current.state]
}
