import { Link } from 'react-router-dom'

import { IconBan, IconCheck, IconEye, IconLink, IconShield } from '../components/Icons'
import { ThemeToggle, Wordmark } from '../components/Shell'

/* The front door.
 *
 * No code on this page. Someone deciding whether this is worth an account is
 * not reading a snippet, and a wall of Python here makes the product look like
 * a library rather than something you sign in to. The integration lives one
 * screen inside, on Connect, where it is the thing you actually came for.
 *
 * The hero visual is a drawn approximation of the call list rather than a
 * screenshot: it survives a redesign, weighs nothing, and reads at any width. */

function Eyebrow({ children }: { children: string }) {
  return (
    <p className="text-[12px] font-semibold tracking-[0.14em] text-accent uppercase">{children}</p>
  )
}

/** A drawn stand-in for the call list. Decorative, so screen readers skip it. */
function ProductVisual() {
  const rows = [
    { model: 'gpt-oss-20b', verdict: 'blocked', tokens: '1,204', cost: '$0.0004' },
    { model: 'gpt-oss-20b', verdict: 'flagged', tokens: '892', cost: '$0.0003' },
    { model: 'gpt-oss-120b', verdict: 'allowed', tokens: '2,140', cost: '$0.0011' },
    { model: 'gpt-oss-20b', verdict: 'allowed', tokens: '640', cost: '$0.0002' },
    { model: 'qwen3.8-27b', verdict: 'allowed', tokens: '1,455', cost: '$0.0007' },
  ]

  return (
    <div aria-hidden="true" className="panel overflow-hidden shadow-2xl">
      <div className="flex items-center gap-2 border-b border-line bg-panel-2 px-4 py-3">
        <span className="size-2.5 rounded-full bg-action" />
        <span className="size-2.5 rounded-full bg-line-2" />
        <span className="size-2.5 rounded-full bg-line-2" />
        <span className="ml-2 text-[12px] text-ink-3">Calls</span>
      </div>

      <div className="grid grid-cols-3 gap-px border-b border-line bg-line">
        {[
          { label: 'Calls today', value: '4,182' },
          { label: 'Spend', value: '$1.94' },
          { label: 'Added latency', value: '4 ms' },
        ].map((metric) => (
          <div key={metric.label} className="bg-panel px-4 py-3.5">
            <div className="text-[10px] font-semibold tracking-[0.1em] text-ink-3 uppercase">
              {metric.label}
            </div>
            <div className="mt-1 font-mono text-lg font-semibold">{metric.value}</div>
          </div>
        ))}
      </div>

      <div className="divide-y divide-line">
        {rows.map((row, index) => (
          <div key={index} className="flex items-center gap-3 px-4 py-3 text-[13px]">
            <span className="w-14 shrink-0 text-ink-3">just now</span>
            <span className="min-w-0 flex-1 truncate font-mono text-ink-2">{row.model}</span>
            <span
              className={`chip shrink-0 ${
                row.verdict === 'blocked'
                  ? 'border-transparent bg-action text-action-ink'
                  : row.verdict === 'flagged'
                    ? 'border-warn-line bg-warn-bg text-warn'
                    : 'border-ok-line bg-ok-bg text-ok'
              }`}
            >
              {row.verdict}
            </span>
            <span className="hidden w-16 shrink-0 text-right font-mono text-ink-2 sm:block">
              {row.tokens}
            </span>
            <span className="w-16 shrink-0 text-right font-mono">{row.cost}</span>
          </div>
        ))}
      </div>
    </div>
  )
}

const FEATURES = [
  {
    icon: IconEye,
    title: 'Every call, including the ones that failed',
    body: 'Prompt, answer, tokens, cost and time to first token. Calls that errored and calls your user abandoned halfway are recorded too, because you paid for those as well.',
  },
  {
    icon: IconShield,
    title: 'Try a rule before it blocks anyone',
    body: 'Write a rule and leave it in shadow. It reads every call and writes down the verdict it would have reached, while your traffic carries on untouched.',
  },
  {
    icon: IconBan,
    title: 'Catch a leaked key on the way out',
    body: 'Credentials, private keys and card numbers are matched in the prompt before it leaves your network. What matched is counted, never stored.',
  },
  {
    icon: IconLink,
    title: 'A record that can be checked',
    body: 'Each row carries the hash of the row before it, and the head is signed with a key the database never sees. You can verify the whole chain from the console.',
  },
]

const STEPS = [
  {
    title: 'Create an organisation and an application',
    body: 'Invite your team, then add the application\'s provider key. We check it against the provider before saving it, and encrypt it before it is stored.',
  },
  {
    title: 'Change one line',
    body: 'Point your existing client at the address we give you. Same SDK, same request, same response, same streaming behaviour.',
  },
  {
    title: 'Watch it fill',
    body: 'Calls appear as they happen, scored and searchable. Nothing is blocked until you write a rule and decide to turn it on.',
  },
]

export default function Landing() {
  return (
    <div className="min-h-full">
      <header className="sticky top-0 z-30 border-b border-line bg-canvas/80 backdrop-blur-md">
        <nav className="mx-auto flex max-w-[1140px] items-center justify-between gap-4 px-5 py-3.5">
          <Wordmark className="text-[15px]" />
          <div className="flex items-center gap-2">
            <ThemeToggle />
            <Link className="btn btn-sm btn-ghost" to="/login">
              Sign in
            </Link>
            <Link className="btn btn-sm btn-primary" to="/signup">
              Get started
            </Link>
          </div>
        </nav>
      </header>

      <main className="mx-auto w-full max-w-[1140px] px-5">
        <section className="grid grid-cols-1 items-center gap-14 py-20 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.05fr)] lg:py-28">
          <div>
            <span className="inline-flex items-center gap-2 rounded-full border border-line bg-panel px-3 py-1 text-xs text-ink-2">
              <span className="size-1.5 rounded-full bg-action" />
              Free, and you bring your own provider key
            </span>

            {/* `text-balance` rather than a hard break: at a fluid size the
                break lands in a different place at every width, and a manual
                one orphans a word as soon as the clamp moves. */}
            <h1 className="mt-6 text-[clamp(2.4rem,5vw,3.5rem)] leading-[1.05] font-semibold tracking-[-0.03em] text-balance">
              Know what your app sends to its model.
            </h1>

            <p className="mt-6 max-w-[46ch] text-lg leading-relaxed text-ink-2">
              Every call recorded and scored. Guardrails you test against real traffic before they
              block anything. On your own key.
            </p>

            <div className="mt-8 flex flex-wrap gap-3">
              <Link className="btn btn-primary" to="/signup">
                Create an account
              </Link>
              <Link className="btn" to="/login">
                Sign in
              </Link>
            </div>

            <p className="mt-5 text-[13px] text-ink-3">No card, no seat count, no sales call.</p>
          </div>

          <ProductVisual />
        </section>

        <section className="grid grid-cols-1 gap-px overflow-hidden rounded-xl border border-line bg-line sm:grid-cols-3">
          {[
            { value: 'Under 10 ms', label: 'added to a call, measured' },
            { value: 'Your key', label: 'your provider, your bill' },
            { value: 'Nothing blocked', label: 'until you write a rule' },
          ].map((stat) => (
            <div key={stat.value} className="bg-panel px-6 py-7">
              <div className="text-2xl font-semibold tracking-tight">{stat.value}</div>
              <div className="mt-1 text-sm text-ink-2">{stat.label}</div>
            </div>
          ))}
        </section>

        <section className="py-24">
          <Eyebrow>What you get</Eyebrow>
          <h2 className="mt-3 max-w-[20ch] text-[clamp(1.75rem,3.4vw,2.5rem)] leading-[1.1] font-semibold tracking-[-0.025em] text-balance">
            A flight recorder for the traffic you cannot see.
          </h2>

          <div className="mt-12 grid gap-x-12 gap-y-11 sm:grid-cols-2">
            {FEATURES.map(({ icon: Icon, title, body }) => (
              <article key={title}>
                <span className="mb-4 grid size-9 place-items-center rounded-lg border border-line bg-panel text-accent">
                  <Icon size={17} />
                </span>
                <h3 className="text-[17px] font-semibold tracking-[-0.015em]">{title}</h3>
                <p className="mt-2 max-w-[46ch] text-[15px] leading-relaxed text-ink-2">{body}</p>
              </article>
            ))}
          </div>
        </section>

        <section className="border-t border-line py-24">
          <Eyebrow>Getting started</Eyebrow>
          <h2 className="mt-3 max-w-[22ch] text-[clamp(1.75rem,3.4vw,2.5rem)] leading-[1.1] font-semibold tracking-[-0.025em] text-balance">
            Three steps, and none of them change your code.
          </h2>

          <ol className="mt-12 grid gap-10 sm:grid-cols-3">
            {STEPS.map((step, index) => (
              <li key={step.title}>
                <div className="flex items-baseline gap-3">
                  <span className="font-mono text-sm text-accent">0{index + 1}</span>
                  <h3 className="text-[17px] font-semibold tracking-[-0.015em]">{step.title}</h3>
                </div>
                <p className="mt-2.5 text-[15px] leading-relaxed text-ink-2">{step.body}</p>
              </li>
            ))}
          </ol>
        </section>

        <section className="border-t border-line py-24">
          <div className="grid grid-cols-1 gap-12 lg:grid-cols-[minmax(0,1fr)_minmax(0,0.85fr)]">
            <div>
              <Eyebrow>Shadow mode</Eyebrow>
              <h2 className="mt-3 text-[clamp(1.75rem,3.4vw,2.5rem)] leading-[1.1] font-semibold tracking-[-0.025em] text-balance">
                Why the rules start switched off.
              </h2>
              <p className="mt-6 max-w-[52ch] text-[15px] leading-relaxed text-ink-2">
                A filter that blocks the wrong request once gets switched off that afternoon. So a
                rule starts in shadow: it records the verdict it would have reached while the call
                goes through. Read a week of those, then enforce.
              </p>
            </div>

            <div aria-hidden="true" className="panel divide-y divide-line self-start">
              <div className="px-5 py-4">
                <div className="text-[11px] font-semibold tracking-[0.1em] text-ink-3 uppercase">
                  Last 7 days
                </div>
                <div className="mt-2 flex items-baseline gap-2">
                  <span className="font-mono text-3xl font-semibold">38</span>
                  <span className="text-sm text-ink-2">of 4,182 calls</span>
                </div>
                <div className="mt-1 text-sm text-ink-2">this rule would have stopped</div>
                <div className="mt-4 flex h-2 overflow-hidden rounded-full bg-panel-2">
                  <span className="bg-action" style={{ width: '2%' }} />
                  <span className="bg-warn/40" style={{ width: '7%' }} />
                  <span className="flex-1 bg-line-2" />
                </div>
              </div>
              {[
                { label: 'Would block', value: '38', tone: 'action' },
                { label: 'Would flag', value: '291', tone: 'warn' },
                { label: 'Untouched', value: '3,853', tone: 'ink' },
              ].map((row) => (
                <div key={row.label} className="flex items-center gap-3 px-5 py-3 text-sm">
                  <span
                    className={`size-2 shrink-0 rounded-full ${
                      row.tone === 'action'
                        ? 'bg-action'
                        : row.tone === 'warn'
                          ? 'bg-warn/40'
                          : 'bg-line-2'
                    }`}
                  />
                  <span className="flex-1 text-ink-2">{row.label}</span>
                  <span className="font-mono">{row.value}</span>
                </div>
              ))}
            </div>
          </div>
        </section>

        <section className="border-t border-line py-24">
          <div className="panel flex flex-col items-start gap-6 p-9 sm:p-12">
            <h2 className="max-w-[24ch] text-[clamp(1.6rem,3vw,2.25rem)] leading-[1.12] font-semibold tracking-[-0.025em] text-balance">
              Point one client at it and watch the first call land.
            </h2>
            <div className="flex flex-wrap items-center gap-3">
              <Link className="btn btn-primary" to="/signup">
                Create an account
              </Link>
              <span className="flex items-center gap-2 text-sm text-ink-2">
                <IconCheck size={15} className="text-accent" />
                Takes about a minute
              </span>
            </div>
          </div>
        </section>
      </main>

      <footer className="border-t border-line">
        <div className="mx-auto flex max-w-[1140px] flex-wrap items-center justify-between gap-4 px-5 py-8 text-[13px] text-ink-3">
          <Wordmark className="text-[13px] text-ink-2" />
          <span>Your prompts go to your provider on your key, and nowhere else.</span>
        </div>
      </footer>
    </div>
  )
}
