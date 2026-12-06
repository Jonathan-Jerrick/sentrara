import { useState, type ReactNode } from 'react'
import { Link } from 'react-router-dom'

import { IconCheck } from '../components/Icons'
import { Page, PageHead } from '../components/Shell'
import { Code, ErrorState, Panel } from '../components/ui'
import type { ApiKeyRow, Application, CallPage, Connection } from '../lib/api'
import { CONSOLE, GATEWAY, type Endpoint } from '../lib/apiReference'
import { useResource, useSession } from '../state/store'

import { useApplicationRoutes, useShell } from './shell-context'

const LANGUAGES = ['python', 'typescript', 'curl'] as const
type Language = (typeof LANGUAGES)[number]

/** The application's own provider and model, prefixed so the call names exactly
 * the connection it will use. */
function snippetModel(connection: Connection | null): string {
  if (connection === null) return 'your-provider/your-model'
  return `${connection.provider}/${connection.default_model || 'your-model'}`
}

function snippet(language: Language, base: string, key: string, model: string): string {
  if (language === 'python') {
    return `from openai import OpenAI

client = OpenAI(
    api_key="${key}",   # your Sentrara key
    base_url="${base}",
)

response = client.chat.completions.create(
    model="${model}",
    messages=[{"role": "user", "content": "hello"}],
    user="cust_10482",  # your customer's id
)
print(response.choices[0].message.content)`
  }
  if (language === 'typescript') {
    return `import OpenAI from 'openai'

const client = new OpenAI({
  apiKey: '${key}',   // your Sentrara key
  baseURL: '${base}',
})

const response = await client.chat.completions.create({
  model: '${model}',
  messages: [{ role: 'user', content: 'hello' }],
  user: 'cust_10482', // your customer's id
})
console.log(response.choices[0].message.content)`
  }
  return `curl ${base}/chat/completions \\
  -H "Authorization: Bearer ${key}" \\
  -H "Content-Type: application/json" \\
  -d '{
    "model": "${model}",
    "messages": [{"role": "user", "content": "hello"}],
    "user": "cust_10482"
  }'`
}

function Step({
  index,
  title,
  done,
  children,
}: {
  index: number
  title: string
  done: boolean
  children: ReactNode
}) {
  return (
    <div className="flex gap-4">
      <div className="flex flex-col items-center">
        <span
          className={`grid size-7 shrink-0 place-items-center rounded-full border text-[13px] font-semibold ${
            done ? 'border-ok-line bg-ok-bg text-ok' : 'border-line-2 text-ink-3'
          }`}
          aria-hidden="true"
        >
          {done ? <IconCheck size={14} /> : index}
        </span>
        {/* The rail ties the steps together without needing a heavier component. */}
        <span className="mt-1 w-px flex-1 bg-line" />
      </div>
      <div className="min-w-0 flex-1 pb-7">
        <h3 className="text-sm font-semibold">
          {title}
          {done && <span className="ml-2 text-xs font-normal text-ok">done</span>}
        </h3>
        <div className="mt-2.5">{children}</div>
      </div>
    </div>
  )
}

export default function Connect() {
  const { openMenu } = useShell()
  const { to, api: endpoint } = useApplicationRoutes()
  const { can } = useSession()
  const application = useResource<Application>(endpoint(''))
  const calls = useResource<CallPage>(can('dashboards.read') ? endpoint('/calls?limit=1') : null)
  const keys = useResource<ApiKeyRow[]>(can('keys.manage') ? endpoint('/keys') : null)
  const [language, setLanguage] = useState<Language>('python')

  const base = `${window.location.origin}/v1`
  const connection = application.data?.connection ?? null
  const firstCall = calls.data?.items?.[0]
  // Only the prefix survives creation, so the snippet shows which key to use
  // rather than pretending it can hand the whole thing back.
  const live = (keys.data ?? []).find((row) => !row.revoked_at && row.mode === 'live')
  const keyText = live ? `${live.key_prefix}…` : 'sentrara_live_…'
  const hasKey = (application.data?.live_keys ?? 0) > 0

  return (
    <>
      <PageHead title="Connect" description="Point your backend at the gateway" onMenu={openMenu} />

      <Page>
        <div className="flex flex-col gap-4">
          {application.error !== null && (
            <ErrorState error={application.error} onRetry={application.reload} />
          )}

          <Panel title="Getting started">
            <div className="flex flex-col">
              <Step index={1} title="Connect the provider key" done={Boolean(connection)}>
                <p className="text-sm text-ink-2">
                  {connection
                    ? `${connection.label} · ${connection.key_hint}`
                    : 'Your own key for Groq, OpenAI or another provider. Calls go out on it.'}
                </p>
                <Link to={to('settings')} className="btn btn-sm mt-2 self-start">
                  {connection ? 'Manage' : 'Add the key'}
                </Link>
              </Step>

              <Step index={2} title="Mint an API key" done={hasKey}>
                <p className="text-sm text-ink-2">
                  Test keys work the same way and stay out of the dashboard.
                </p>
                {can('keys.manage') && (
                  <Link to={to('settings')} className="btn btn-sm mt-2 self-start">
                    Keys
                  </Link>
                )}
              </Step>

              <Step index={3} title="Point your client at the gateway" done={Boolean(firstCall)}>
                <div className="mb-3 inline-flex rounded-lg border border-line-2 p-0.5">
                  {LANGUAGES.map((option) => (
                    <button
                      key={option}
                      type="button"
                      aria-pressed={language === option}
                      onClick={() => setLanguage(option)}
                      className={`cursor-pointer rounded-md px-3 py-1.5 text-[13px] font-medium transition-colors duration-150 ${
                        language === option
                          ? 'bg-action text-action-ink'
                          : 'text-ink-2 hover:bg-panel-2 hover:text-ink'
                      }`}
                    >
                      {option}
                    </button>
                  ))}
                </div>
                <Code copy={false}>{snippet(language, base, keyText, snippetModel(connection))}</Code>
              </Step>

              <Step index={4} title="Make a call" done={Boolean(firstCall)}>
                {firstCall ? (
                  <Link to={to(`calls/${firstCall.call_id}`)} className="btn btn-sm self-start">
                    See the call
                  </Link>
                ) : (
                  <p className="text-sm text-ink-2">Waiting for the first call.</p>
                )}
              </Step>
            </div>
          </Panel>

          <Panel title="Optional headers">
            <Code copy={false}>{`x-sentrara-user      your customer's id (or OpenAI's \`user\` field)
x-sentrara-session   the conversation it belongs to
idempotency-key          your own id for a call you may retry`}</Code>
          </Panel>

          <Panel title="Documents">
            <div className="flex flex-col gap-3 text-sm text-ink-2">
              <Code copy={false}>{`"sentrara": {"context": [{"id": "fees#1", "text": "..."}]}`}</Code>
              <p>
                The passages your app retrieved, in the request body. Sentrara checks the answer
                against them and takes them out before forwarding: <strong>context is checked, never
                forwarded</strong>. For the model to read them, put the same passages in your messages
                too, word for word (usually the system message); the check then compares the answer with
                what the model read.
              </p>
            </div>
          </Panel>

          <Panel title="What comes back">
            <div className="flex flex-col gap-3 text-sm text-ink-2">
              <Code copy={false}>{`x-sentrara-call-id   the recorded call, on every answer and every refusal
x-sentrara-outcome   allowed, flagged, redacted, blocked or refused
x-sentrara-cache     hit, miss or bypass, when the answer cache is on`}</Code>
              <p>
                On a streamed answer these headers are sent before the answer exists, so they describe
                the request. The answer can still be stopped part-way: the stream then ends with{' '}
                <code className="font-mono text-[13px]">finish_reason: "content_filter"</code> and the
                call is recorded as blocked. Check the finish reason, not only the headers.
              </p>
              <p>
                Show your customer their usage with{' '}
                <code className="font-mono text-[13px]">GET /v1/customers/&#123;id&#125;/usage</code>, called
                with this application's key.
              </p>
            </div>
          </Panel>

          <Panel title="Receiving webhooks">
            <div className="flex flex-col gap-3 text-sm text-ink-2">
              <p>
                Events are POSTed to the endpoints you add under Webhooks, signed with that endpoint's secret.
                Check every one before acting on it: the signature proves it came from Sentrara, the
                timestamp that it is not an old request sent again.
              </p>
              <Code>{WEBHOOK_CHECK}</Code>
              <p>
                A failed delivery is retried with backoff for about a day. Answer with any 2xx within five
                seconds; the same event id can arrive twice, so handle each id once.
              </p>
            </div>
          </Panel>

          <Panel title="API reference">
            <div className="flex flex-col gap-4 text-sm text-ink-2">
              <Endpoints
                title="Your app, with an application key"
                rows={GATEWAY}
              />
              <Endpoints
                title="This website's API, with your session and the X-CSRF-Token header on writes"
                rows={CONSOLE}
              />
              <p>
                A chat request body over 256 KB is refused with 413, and each key may have two requests over
                32 KB in flight at once (429 past that, with retry-after).
              </p>
            </div>
          </Panel>
        </div>
      </Page>
    </>
  )
}

function Endpoints({ title, rows }: { title: string; rows: Endpoint[] }) {
  return (
    <div className="min-w-0">
      <h3 className="mb-1.5 text-xs font-medium uppercase tracking-wide text-ink-3">{title}</h3>
      <ul className="divide-y divide-line">
        {rows.map((row) => (
          <li key={`${row.method} ${row.path}`} className="flex flex-col gap-0.5 py-1.5 sm:flex-row sm:gap-3">
            <code className="shrink-0 font-mono text-[13px] text-ink break-all sm:w-[26rem]">
              {row.method} {row.path}
            </code>
            <span>{row.what}</span>
          </li>
        ))}
      </ul>
    </div>
  )
}

const WEBHOOK_CHECK = `import hashlib, hmac, json, time

REPLAY_WINDOW_S = 300

def verified_event(headers, body: bytes, secret: str) -> dict:
    """The event, or ValueError. \`body\` is the raw request body, unparsed."""
    timestamp = headers["X-Sentrara-Timestamp"]
    if abs(time.time() - int(timestamp)) > REPLAY_WINDOW_S:
        raise ValueError("too old: refuse it, it may be a replay")
    expected = hmac.new(secret.encode(), timestamp.encode() + b"." + body,
                        hashlib.sha256).hexdigest()
    given = headers["X-Sentrara-Signature"].removeprefix("v1=")
    if not hmac.compare_digest(expected, given):
        raise ValueError("bad signature")
    return json.loads(body)   # then skip it if you have seen its "id" before`
