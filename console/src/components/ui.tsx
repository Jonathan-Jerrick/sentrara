import { useEffect, useState, type ReactNode } from 'react'

import { IconAlert, IconBan, IconCheck, IconCopy } from './Icons'
import { detectorName } from '../lib/findings'
import { MODE_NAME } from '../lib/labels'

export function Panel({
  children,
  title,
  description,
  action,
  className = '',
  bodyClass = 'p-5',
}: {
  children?: ReactNode
  title?: ReactNode
  description?: ReactNode
  action?: ReactNode
  className?: string
  bodyClass?: string
}) {
  return (
    <section className={`panel ${className}`}>
      {(title || action) && (
        <header className="flex flex-wrap items-start justify-between gap-3 border-b border-line px-5 py-3.5">
          <div className="min-w-0">
            {typeof title === 'string' ? (
              <h2 className="text-[15px] font-semibold">{title}</h2>
            ) : (
              title
            )}
            {description && <p className="mt-0.5 text-[13px] text-ink-2">{description}</p>}
          </div>
          {action}
        </header>
      )}
      <div className={bodyClass}>{children}</div>
    </section>
  )
}

export function Metric({
  label,
  value,
  hint,
  loading,
  tone,
}: {
  label: string
  value: ReactNode
  hint?: ReactNode
  loading?: boolean
  tone?: 'warn' | 'bad'
}) {
  return (
    <div className="panel p-4">
      <div className="text-[11px] font-semibold tracking-[0.06em] text-ink-3 uppercase">
        {label}
      </div>
      {loading ? (
        <div className="shimmer mt-2 h-7 w-24 rounded" />
      ) : (
        <div
          className={`mt-1 font-mono text-[26px] leading-tight font-semibold tracking-tight tabular ${
            tone === 'bad' ? 'text-bad' : tone === 'warn' ? 'text-warn' : ''
          }`}
        >
          {value}
        </div>
      )}
      {hint && <div className="mt-0.5 text-xs text-ink-3">{hint}</div>}
    </div>
  )
}

/* One hue at three weights. `allowed` carries no colour because nothing
   happened, `flagged` is outlined, and `blocked` is filled, which is the only
   place on a row that ever gets a solid fill. */
const TONE: Record<string, string> = {
  allowed: 'border-ok-line bg-ok-bg text-ok',
  ok: 'border-ok-line bg-ok-bg text-ok',
  flagged: 'border-warn-line bg-warn-bg text-warn',
  // Something was taken out and the rest went through: stronger than a flag,
  // short of a block.
  redacted: 'border-warn bg-warn-bg text-warn',
  blocked: 'border-transparent bg-action text-action-ink',
  // A provider failure is not a verdict, so it stays neutral and says so.
  error: 'border-line-2 bg-raised text-ink-2',
  // Stopped by a limit (rate, allowance, budget, suspension), not by content.
  refused: 'border-line-2 bg-raised text-ink-2',
}

/** Status as a word plus a colour, so colour is never the only signal. */
export function Status({ value }: { value: string | null | undefined }) {
  if (!value) return <span className="text-ink-3">&mdash;</span>
  const Icon =
    value === 'blocked' || value === 'error' || value === 'refused'
      ? IconBan
      : value === 'flagged' || value === 'redacted'
        ? IconAlert
        : IconCheck
  return (
    <span className={`chip ${TONE[value] ?? 'border-line bg-panel-2 text-ink-2'}`}>
      <Icon size={12} />
      {value}
    </span>
  )
}

export function ModeChip({ mode }: { mode: string }) {
  // Enforcing is the only state that can stop a call, so it is the only one
  // that gets the filled treatment. Waiting for approval is outlined, because
  // it asks someone to act.
  const style =
    mode === 'enforce'
      ? 'border-transparent bg-action text-action-ink'
      : mode === 'shadow'
        ? 'border-warn-line bg-warn-bg text-warn'
        : mode === 'awaiting_approval'
          ? 'border-warn bg-panel text-warn'
          : 'border-line bg-panel-2 text-ink-3'
  return <span className={`chip ${style}`}>{MODE_NAME[mode] ?? mode}</span>
}

/** An organisation policy an application cannot change. */
export function LockedTag() {
  return (
    <span
      className="chip border-line-2 bg-raised text-ink-2"
      title="Only an Admin or Owner can change it, from Organisation policies"
    >
      locked
    </span>
  )
}

/** Some check did not finish on this call; the detectors are in the title. */
export function PartialTag({ detectors }: { detectors: string[] }) {
  return (
    <span
      className="chip border-warn-line bg-warn-bg text-warn"
      title={`Did not finish: ${detectors.map(detectorName).join(', ')}`}
    >
      partially checked
    </span>
  )
}

export function partiallyChecked(signals: { partially_checked?: Record<string, string[]> }): string[] {
  return [...new Set(Object.values(signals.partially_checked ?? {}).flat())].sort()
}

/** A call, or a total, the demo model answered. Its cost is demo pricing. */
export function DemoTag({ title = 'Answered by the demo model, at demo pricing' }: { title?: string }) {
  return (
    <span className="chip border-line bg-panel-2 text-ink-3" title={title}>
      Demo
    </span>
  )
}

export function Empty({
  title,
  children,
  action,
}: {
  title: string
  children?: ReactNode
  action?: ReactNode
}) {
  return (
    <div className="px-5 py-12 text-center">
      <h3 className="text-[15px] font-semibold">{title}</h3>
      {children && <p className="mx-auto mt-1.5 max-w-[46ch] text-sm text-ink-2">{children}</p>}
      {action && <div className="mt-4 flex justify-center">{action}</div>}
    </div>
  )
}

export function Spinner({ label }: { label?: string }) {
  return (
    <span
      className="spin inline-block size-4 shrink-0 rounded-full border-2 border-line-2 border-t-ink align-[-3px]"
      role={label ? 'status' : undefined}
      aria-label={label}
      aria-hidden={label ? undefined : true}
    />
  )
}

export function Loading({ label = 'Loading' }: { label?: string }) {
  return (
    <div className="flex items-center gap-2.5 py-6 text-sm text-ink-2">
      <Spinner label={label} />
      {label}
    </div>
  )
}

/** Placeholder rows sized like the real ones so nothing shifts on arrival. */
export function SkeletonRows({ rows = 5, cols = 5 }: { rows?: number; cols?: number }) {
  return (
    <tbody aria-hidden="true">
      {Array.from({ length: rows }, (_, r) => (
        <tr key={r} className="border-b border-line last:border-0">
          {Array.from({ length: cols }, (_, c) => (
            <td className="cell" key={c}>
              <div className="shimmer h-3.5 rounded" style={{ width: `${45 + ((r + c) % 4) * 14}%` }} />
            </td>
          ))}
        </tr>
      ))}
    </tbody>
  )
}

export function Notice({
  tone = 'info',
  children,
  action,
}: {
  tone?: 'info' | 'warn' | 'bad'
  children: ReactNode
  action?: ReactNode
}) {
  const style =
    tone === 'bad'
      ? 'border-bad-line bg-bad-bg text-bad'
      : tone === 'warn'
        ? 'border-warn-line bg-warn-bg text-warn'
        : 'border-info-line bg-info-bg text-info'
  const Icon = tone === 'info' ? IconAlert : tone === 'warn' ? IconAlert : IconBan
  return (
    <div
      className={`flex flex-wrap items-center gap-x-3 gap-y-2 rounded-lg border px-3.5 py-2.5 text-sm ${style}`}
      role={tone === 'bad' ? 'alert' : 'status'}
    >
      <Icon size={16} />
      <span className="min-w-0 flex-1">{children}</span>
      {action}
    </div>
  )
}

export function ErrorState({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  const message =
    typeof error === 'object' && error !== null && 'message' in error
      ? String(error.message)
      : 'Something went wrong.'
  return (
    <Notice
      tone="bad"
      action={
        onRetry && (
          <button className="btn btn-sm" onClick={onRetry}>
            Try again
          </button>
        )
      }
    >
      {message}
    </Notice>
  )
}

export function Field({
  label,
  hint,
  error,
  htmlFor,
  children,
}: {
  label: string
  hint?: ReactNode
  error?: string
  htmlFor: string
  children: ReactNode
}) {
  return (
    <div className="flex flex-col gap-1.5">
      <label className="label" htmlFor={htmlFor}>
        {label}
      </label>
      {children}
      {/* Validation sits under the field it belongs to, not in a banner at the
          top of the form. */}
      {error ? (
        <span className="text-xs text-bad">{error}</span>
      ) : (
        hint && <span className="text-xs text-ink-3">{hint}</span>
      )}
    </div>
  )
}

export function Copy({ text, label = 'Copy', className = '' }: { text: string; label?: string; className?: string }) {
  const [done, setDone] = useState(false)

  useEffect(() => {
    if (!done) return
    const timer = setTimeout(() => setDone(false), 1600)
    return () => clearTimeout(timer)
  }, [done])

  return (
    <button
      type="button"
      className={`btn btn-sm btn-ghost ${className}`}
      onClick={() => {
        // Rejects when the page is not focused or not on a secure origin. The
        // label stays put in that case instead of claiming success.
        navigator.clipboard?.writeText(text).then(
          () => setDone(true),
          () => setDone(false),
        )
      }}
    >
      {done ? <IconCheck size={14} /> : <IconCopy size={14} />}
      {done ? 'Copied' : label}
    </button>
  )
}

export function Code({ children, copy = true }: { children: string; copy?: boolean }) {
  return (
    <div className="relative">
      {/* Focusable, so a keyboard can scroll it when it is wider than its box. */}
      <pre
        tabIndex={0}
        className="scroll-x rounded-lg border border-line bg-canvas px-4 py-3.5 font-mono text-[13px] leading-relaxed"
      >
        {children}
      </pre>
      {copy && <Copy text={children} className="absolute top-2 right-2" />}
    </div>
  )
}

export function Segmented<T extends string>({
  options,
  value,
  onChange,
  label,
  disabled = false,
}: {
  options: { value: T; label: string; danger?: boolean }[]
  value: T
  onChange: (value: T) => void
  label: string
  disabled?: boolean
}) {
  return (
    <div className="inline-flex rounded-lg border border-line-2 p-0.5" role="group" aria-label={label}>
      {options.map((option) => {
        const active = option.value === value
        return (
          <button
            key={option.value}
            type="button"
            aria-pressed={active}
            disabled={disabled}
            onClick={() => onChange(option.value)}
            className={`cursor-pointer rounded-md px-3 py-1.5 text-[13px] font-medium transition-colors duration-150 ${
              active
                ? option.danger
                  ? 'bg-bad text-white'
                  : 'bg-action text-action-ink'
                : 'text-ink-2 hover:bg-panel-2 hover:text-ink'
            }`}
          >
            {option.label}
          </button>
        )
      })}
    </div>
  )
}

/** One bar showing how a set of calls splits across the three verdicts. */
export function SplitBar({
  blocked,
  flagged,
  clean,
}: {
  blocked: number
  flagged: number
  clean: number
}) {
  const total = blocked + flagged + clean || 1
  const width = (n: number) => `${(n / total) * 100}%`
  return (
    <div
      className="flex h-2 overflow-hidden rounded-full bg-panel-2"
      role="img"
      aria-label={`${blocked} blocked, ${flagged} flagged, ${clean} untouched`}
    >
      {/* Solid, then washed, then nothing: the same three weights the chips
          use, so the bar and the rows below it read as one system. */}
      <span className="bg-action" style={{ width: width(blocked) }} />
      <span className="bg-warn/40" style={{ width: width(flagged) }} />
      <span className="bg-line-2" style={{ width: width(clean) }} />
    </div>
  )
}

export function Table({ head, children }: { head: ReactNode; children: ReactNode }) {
  return (
    // Focusable, so a keyboard can scroll a table wider than the screen.
    <div className="scroll-x" tabIndex={0}>
      <table className="w-full border-collapse text-sm">
        <thead>
          <tr>{head}</tr>
        </thead>
        {children}
      </table>
    </div>
  )
}
