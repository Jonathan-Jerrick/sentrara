/** Charts, drawn by hand.
 *
 * No charting library. The Content-Security-Policy this runs under blocks
 * external scripts, and everything here is bars and a meter — shapes that cost
 * more to configure in a library than to draw.
 *
 * Two rules from the wider design system carry through:
 *
 * Severity is intensity of one hue, never a second hue, and never colour on its
 * own. Every value is also written as a number, so nothing here depends on
 * telling red from grey.
 *
 * Two measures of different scale get two charts. Calls and cost on one plot
 * with two y-axes would let either line be made to look like it crosses the
 * other by choosing the scales, which is the most common way a dashboard
 * misleads the person reading it.
 */

import type { ReactNode } from 'react'

/** Plot heights in pixels, and bars sized in pixels against them.
 *
 * Not percentages. A percentage height resolves against the element's immediate
 * parent, and the parent here is a flex column laying out a value, a bar and a
 * label, which has no height of its own, so every bar would compute to zero.
 * Pixels have no such dependency.
 */
const PLOT = 104
const TRACK = 88

/** Bars never round to nothing: a zero-count bucket that renders as no bar at
 *  all is indistinguishable from a bucket that is missing entirely. */
const FLOOR = 3

function barHeight(value: number, peak: number, track = TRACK): number {
  if (peak <= 0) return FLOOR
  return Math.max(Math.round((value / peak) * track), FLOOR)
}

type Weight = 'none' | 'low' | 'high'

/** The three weights of the one hue, as the rest of the console uses them. */
const FILL: Record<Weight, string> = {
  none: 'var(--ok)',
  low: 'var(--warn-line)',
  high: 'var(--action)',
}

function Frame({ title, note, children }: { title: string; note?: string; children: ReactNode }) {
  return (
    <section className="panel flex flex-col gap-3 p-4">
      <header>
        <h3 className="text-[13px] font-medium text-ink">{title}</h3>
        {note && <p className="mt-0.5 text-xs text-ink-3">{note}</p>}
      </header>
      {children}
    </section>
  )
}

/* ---------------- meter ---------------- */

/**
 * One ratio against a limit. A meter, not a pie of two slices.
 *
 * Renders nothing when there is no cap: a bar sitting at 0% would read as a
 * ceiling of nothing rather than as no ceiling at all.
 */
export function Meter({
  title,
  used,
  cap,
  fraction,
  format,
}: {
  title: string
  used: number
  cap: number
  fraction: number | null
  format: (value: number) => string
}) {
  if (fraction === null) {
    return (
      <Frame title={title} note="No cap">
        <p className="font-mono text-2xl text-ink">{format(used)}</p>
      </Frame>
    )
  }

  const pct = Math.min(1, fraction)
  // Only the last stretch turns red. A meter that is red from the start has
  // nothing left to say when it actually matters.
  const weight: Weight = fraction >= 0.9 ? 'high' : fraction >= 0.6 ? 'low' : 'none'

  return (
    <Frame title={title} note={`${format(used)} of ${format(cap)} this month`}>
      <div className="flex flex-col gap-2">
        <div
          className="h-2.5 w-full overflow-hidden rounded-full bg-raised"
          role="meter"
          aria-valuenow={Math.round(fraction * 100)}
          aria-valuemin={0}
          aria-valuemax={100}
          aria-label={`${title}: ${Math.round(fraction * 100)} percent of the monthly cap used`}
        >
          <div
            className="h-full rounded-full transition-[width] duration-300"
            style={{ width: `${Math.max(pct * 100, 1)}%`, background: FILL[weight] }}
          />
        </div>
        <p className="font-mono text-xs text-ink-2">
          {Math.round(fraction * 100)}% used
          {fraction >= 1 && (
            <span className="ml-2 text-bad">· cap reached, calls are being refused</span>
          )}
        </p>
      </div>
    </Frame>
  )
}

/* ---------------- histogram ---------------- */

/**
 * Fixed buckets, drawn even when empty.
 *
 * Intensity rises with the bucket, which is the same ramp the rest of the
 * console uses for severity: the low buckets are "nothing happened" and carry
 * no colour at all.
 */
export function Histogram({
  title,
  note,
  data,
}: {
  title: string
  note?: string
  data: { bucket: string; calls: number }[]
}) {
  const peak = Math.max(1, ...data.map((row) => row.calls))
  const weightFor = (index: number): Weight => (index >= 3 ? 'high' : index === 2 ? 'low' : 'none')

  return (
    <Frame title={title} note={note}>
      <div className="flex items-end gap-2" style={{ height: PLOT }}>
        {data.map((row, index) => (
          <div
            key={row.bucket}
            className="flex flex-1 flex-col items-center justify-end gap-1"
            title={`${row.calls} calls with risk ${row.bucket}`}
          >
            <span className="font-mono text-[11px] text-ink-2">{row.calls}</span>
            <div
              className="w-full rounded-t"
              style={{
                height: barHeight(row.calls, peak),
                background: FILL[weightFor(index)],
                opacity: row.calls === 0 ? 0.3 : 1,
              }}
            />
          </div>
        ))}
      </div>
      <div className="flex gap-2">
        {data.map((row) => (
          <span key={row.bucket} className="flex-1 text-center font-mono text-[10px] text-ink-3">
            {row.bucket}
          </span>
        ))}
      </div>
    </Frame>
  )
}

/* ---------------- time series ---------------- */

/**
 * One measure over time. One series, so no legend — the title names it.
 *
 * Columns rather than a line: seven daily points joined by a line implies a
 * continuous quantity between them, and "calls on Tuesday" is not continuous
 * with "calls on Wednesday".
 */
export function Series({
  title,
  note,
  data,
  format,
}: {
  title: string
  note?: string
  data: { label: string; value: number }[]
  format: (value: number) => string
}) {
  const peak = Math.max(...data.map((row) => row.value), 0)

  if (data.length === 0) {
    return (
      <Frame title={title} note={note}>
        <p className="py-6 text-center text-xs text-ink-3">Nothing recorded yet.</p>
      </Frame>
    )
  }

  return (
    <Frame title={title} note={note}>
      <div className="flex items-end gap-1.5" style={{ height: PLOT }}>
        {data.map((row, index) => (
          <div
            key={index}
            className="group flex flex-1 items-end"
            style={{ height: PLOT }}
            title={`${row.label}: ${format(row.value)}`}
          >
            <div
              className="w-full rounded-t bg-ink-3 transition-colors duration-150 group-hover:bg-action"
              style={{ height: barHeight(row.value, peak, PLOT) }}
            />
          </div>
        ))}
      </div>
      <div className="flex gap-1.5">
        {data.map((row, index) => (
          <span
            key={index}
            className="min-w-0 flex-1 truncate text-center font-mono text-[10px] text-ink-3"
          >
            {/* Every other label past a fortnight, so 30 days still fit a phone. */}
            {data.length <= 14 || index % 2 === 0 ? row.label : ''}
          </span>
        ))}
      </div>
      <p className="font-mono text-[11px] text-ink-3">peak {format(peak)}</p>
    </Frame>
  )
}

/* ---------------- ranked bars ---------------- */

/**
 * A ranked list with a bar behind each row.
 *
 * One series, so one colour for every bar. Colouring them differently would
 * imply the categories relate to each other in some way, which a ranking does
 * not say.
 */
export function Ranked({
  title,
  note,
  data,
  empty,
  format = (value: number) => value.toLocaleString(),
}: {
  title: string
  note?: string
  data: { label: string; value: number; tone?: Weight }[]
  empty: string
  format?: (value: number) => string
}) {
  const peak = Math.max(1, ...data.map((row) => row.value))

  return (
    <Frame title={title} note={note}>
      {data.length === 0 ? (
        <p className="py-4 text-center text-xs text-ink-3">{empty}</p>
      ) : (
        <ul className="flex flex-col gap-2">
          {data.map((row, index) => (
            <li key={index} className="flex flex-col gap-1">
              <div className="flex items-baseline justify-between gap-3">
                <span className="truncate font-mono text-xs text-ink-2">{row.label}</span>
                <span className="font-mono text-xs text-ink tabular">{format(row.value)}</span>
              </div>
              <div className="h-1.5 w-full overflow-hidden rounded-full bg-raised">
                <div
                  className="h-full rounded-full"
                  style={{
                    width: `${Math.max((row.value / peak) * 100, 1)}%`,
                    background: FILL[row.tone ?? 'none'],
                  }}
                />
              </div>
            </li>
          ))}
        </ul>
      )}
    </Frame>
  )
}

/* ---------------- coverage ---------------- */

/**
 * How much traffic was scanned with every detector working.
 *
 * The ramp runs the opposite way to every other tile here, and that is the
 * whole reason this is not the spend `Meter` with different copy. Everywhere
 * else a rising number is the bad one, so intensity rises with the value. Here
 * a rising number is the good one, and the red belongs at the bottom of the
 * scale. Reusing the meter would have drawn full coverage in the alarm weight.
 *
 * Empty is not zero. An application with no calls has nothing unscanned, so it
 * reads as full rather than as a total outage.
 */
export function Coverage({
  calls,
  fullyScanned,
  degradedCalls,
}: {
  calls: number
  fullyScanned: number
  degradedCalls: number
}) {
  const fraction = calls > 0 ? fullyScanned / calls : 1
  const weight: Weight = fraction >= 0.99 ? 'none' : fraction >= 0.9 ? 'low' : 'high'
  const pct = Math.round(fraction * 100)

  return (
    <Frame
      title="Detector coverage"
      note={
        calls === 0
          ? 'No calls yet — nothing has gone unscanned.'
          : `${fullyScanned} of ${calls} calls scanned with every detector up`
      }
    >
      <div className="flex flex-col gap-2">
        <div
          className="h-2.5 w-full overflow-hidden rounded-full bg-raised"
          role="meter"
          aria-valuenow={pct}
          aria-valuemin={0}
          aria-valuemax={100}
          aria-label={`Detector coverage: ${pct} percent of calls scanned with every detector working`}
        >
          <div
            className="h-full rounded-full transition-[width] duration-300"
            style={{ width: `${Math.max(fraction * 100, 1)}%`, background: FILL[weight] }}
          />
        </div>
        <p className="font-mono text-xs text-ink-2">
          {pct}% fully scanned
          {degradedCalls > 0 && (
            <span className="ml-2 text-bad">
              · {degradedCalls} scored with a detector down
            </span>
          )}
        </p>
      </div>
    </Frame>
  )
}

/* ---------------- outcomes ---------------- */

/**
 * Part-to-whole across three states.
 *
 * These are statuses, not categories, so each carries its own word and its own
 * weight of the hue. A 2px gap keeps adjacent segments from reading as one.
 */
export function Outcomes({
  allowed,
  flagged,
  redacted,
  blocked,
  refused = 0,
}: {
  allowed: number
  flagged: number
  redacted: number
  blocked: number
  refused?: number
}) {
  const total = allowed + flagged + redacted + blocked + refused
  const segments = [
    { label: 'allowed', value: allowed, fill: 'var(--ok)' },
    { label: 'flagged', value: flagged, fill: 'var(--warn-line)' },
    { label: 'redacted', value: redacted, fill: 'var(--warn)' },
    { label: 'blocked', value: blocked, fill: 'var(--action)' },
    // A limit, not a verdict on content: neutral.
    { label: 'refused', value: refused, fill: 'var(--ink-3)' },
  ]

  return (
    <Frame title="Outcomes" note={total === 0 ? 'Nothing recorded yet.' : `${total} calls`}>
      <div className="flex h-2.5 w-full gap-[2px] overflow-hidden rounded-full bg-raised">
        {total > 0 &&
          segments
            .filter((segment) => segment.value > 0)
            .map((segment) => (
              <div
                key={segment.label}
                style={{ width: `${(segment.value / total) * 100}%`, background: segment.fill }}
                title={`${segment.value} ${segment.label}`}
              />
            ))}
      </div>
      <ul className="flex flex-wrap gap-x-5 gap-y-1.5">
        {segments.map((segment) => (
          <li key={segment.label} className="flex items-center gap-2 text-xs">
            <span
              className="size-2 shrink-0 rounded-full"
              style={{ background: segment.fill }}
              aria-hidden
            />
            <span className="text-ink-2">{segment.label}</span>
            <span className="font-mono text-ink">{segment.value}</span>
          </li>
        ))}
      </ul>
    </Frame>
  )
}
