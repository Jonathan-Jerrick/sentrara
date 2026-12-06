import { useEffect, useState, type ReactNode } from 'react'
import { useNavigate } from 'react-router-dom'

import { IconPlus, IconRefresh, IconTrash } from '../components/Icons'
import { Page, PageHead } from '../components/Shell'
import {
  Copy,
  DemoTag,
  ErrorState,
  Field,
  Loading,
  Notice,
  Panel,
  Segmented,
  SkeletonRows,
  Spinner,
  Table,
} from '../components/ui'
import {
  api,
  isApiError,
  type ApiKeyRow,
  type Application,
  type Connection,
  type MintedKey,
  type ProviderState,
  type ApplicationSavings,
} from '../lib/api'
import { ago, fullTime } from '../lib/format'
import { useAction, useResource, useSession, useToast } from '../state/store'
import { useApplicationRoutes, useShell } from './shell-context'

const list = (raw: string) =>
  raw
    .split(/[\n,]/)
    .map((item) => item.trim())
    .filter(Boolean)

export default function ApplicationSettings() {
  const { openMenu } = useShell()
  const { api: endpoint } = useApplicationRoutes()
  const { can } = useSession()
  const application = useResource<Application>(endpoint(''))

  return (
    <>
      <PageHead
        title="Settings"
        description={application.data?.name}
        onMenu={openMenu}
      />
      <Page>
        {application.loading && <Loading label="Loading application" />}
        {application.error !== null && (
          <ErrorState error={application.error} onRetry={application.reload} />
        )}
        {application.data && (
          <div className="flex flex-col gap-5">
            <General application={application.data} editable={can('applications.write')} />
            <Provider editable={can('applications.write')} />
            {can('keys.manage') && <Keys />}
            {can('applications.write') && <Delete application={application.data} />}
          </div>
        )}
      </Page>
    </>
  )
}

/* ---------------- general ---------------- */

/** How often the ceiling cut an answer off, beside the setting that does it. */
function CutOff() {
  const { can } = useSession()
  const { api: endpoint } = useApplicationRoutes()
  const savings = useResource<ApplicationSavings>(can('savings.read') ? endpoint('/savings?days=30') : null)
  const data = savings.data
  if (!data || data.answered === 0) return null
  return (
    <p className={`mt-1.5 text-xs ${data.cut_off ? 'text-warn' : 'text-ink-3'}`}>
      Last 30 days: {Math.round((data.cut_off_rate ?? 0) * 100)}% of answers cut off by this ceiling (
      {data.cut_off} of {data.answered}).
    </p>
  )
}

function Row({ label, hint, children }: { label: string; hint?: string; children: ReactNode }) {
  return (
    <div className="grid grid-cols-1 gap-2 border-t border-line py-3.5 first:border-0 sm:grid-cols-[14rem_1fr] sm:items-center">
      <div>
        <div className="text-sm font-medium">{label}</div>
        {hint && <div className="text-xs text-ink-3">{hint}</div>}
      </div>
      <div>{children}</div>
    </div>
  )
}

function General({ application, editable }: { application: Application; editable: boolean }) {
  const { api: endpoint } = useApplicationRoutes()
  const { refresh } = useSession()
  const toast = useToast()
  const [form, setForm] = useState(() => draft(application))

  useEffect(() => {
    setForm(draft(application))
  }, [application])

  const save = useAction(async () => {
    await api<Application>(endpoint(''), {
      method: 'PATCH',
      body: JSON.stringify({
        name: form.name.trim(),
        use_case: form.use_case,
        monthly_budget_usd: Number(form.monthly_budget_usd),
        default_monthly_allowance_tokens: Number(form.default_monthly_allowance_tokens),
        history_token_budget: Number(form.history_token_budget),
        max_answer_tokens: Number(form.max_answer_tokens),
        latency_budget_ms: Number(form.latency_budget_ms),
        cache_enabled: form.cache_enabled,
        trim_history: form.trim_history,
        dedupe_documents: form.dedupe_documents,
        cap_answer_length: form.cap_answer_length,
        default_reasoning_effort: form.default_reasoning_effort,
        customer_rpm_limit: Number(form.customer_rpm_limit),
        key_rate_limit_rpm: Number(form.key_rate_limit_rpm),
        top_up_limit_tokens: Number(form.top_up_limit_tokens),
        stream_window_chars: Number(form.stream_window_chars),
        require_customer_id: form.require_customer_id,
        allowed_models: list(form.allowed_models),
        topic_scope: list(form.topic_scope),
        topic_examples: list(form.topic_examples),
        never_redact_words: list(form.never_redact_words),
      }),
    })
    await refresh()
    toast('ok', 'Saved')
  })

  const set = (key: keyof ReturnType<typeof draft>) => (value: string | boolean) =>
    setForm((current) => ({ ...current, [key]: value }))

  const toggle = (key: OptimisationKey, label: string) => (
    <Segmented
      label={label}
      value={form[key] ? 'on' : 'off'}
      onChange={(value) => editable && set(key)(value === 'on')}
      options={[
        { value: 'off', label: 'Off' },
        { value: 'on', label: 'On' },
      ]}
    />
  )

  // Named after its row, like the text fields below: the row's heading is not a <label>.
  const number = (
    key: keyof ReturnType<typeof draft>,
    label: string,
    props: { min: number; max: number; step?: string },
  ) => (
    <input
      className="input max-w-[12rem] tabular"
      type="number"
      aria-label={label}
      disabled={!editable}
      value={String(form[key])}
      onChange={(event) => set(key)(event.target.value)}
      {...props}
    />
  )

  return (
    <Panel title="Application" description={editable ? undefined : 'Read only for your role.'}>
      <form
        onSubmit={(event) => {
          event.preventDefault()
          void save.call()
        }}
      >
        {save.error !== null && <ErrorState error={save.error} />}
        <Row label="Name">
          <input
            className="input"
            disabled={!editable}
            value={form.name}
            onChange={(event) => set('name')(event.target.value)}
            aria-label="Name"
          />
        </Row>
        <Row label="Use">
          <select
            className="input max-w-[16rem] cursor-pointer"
            disabled={!editable}
            value={form.use_case}
            onChange={(event) => set('use_case')(event.target.value)}
            aria-label="Use"
          >
            <option value="customer_facing">Customer-facing</option>
            <option value="internal">Internal</option>
            <option value="decision_support">Decision support</option>
          </select>
        </Row>
        <Row label="Monthly budget, USD" hint="Calls are refused once it is spent. 0 means no ceiling.">
          {number('monthly_budget_usd', 'Monthly budget, USD', { min: 0, max: 1_000_000, step: '0.01' })}
        </Row>
        <Row label="Allowance per customer" hint="Tokens a month, by default.">
          {number('default_monthly_allowance_tokens', 'Allowance per customer', { min: 0, max: 100_000_000 })}
        </Row>
        <Row label="History budget" hint="Tokens of earlier turns kept per request.">
          {number('history_token_budget', 'History budget', { min: 0, max: 1_000_000 })}
        </Row>
        <Row
          label="Require a customer id"
          hint="Refuse a call without your customer's id (400 customer_required). Without one, allowances, suspensions, history rules and disputes cannot apply."
        >
          {toggle('require_customer_id', 'Require a customer id')}
        </Row>
        <Row label="Requests per customer" hint="Per minute. 0 means no limit.">
          {number('customer_rpm_limit', 'Requests per customer', { min: 0, max: 100_000 })}
        </Row>
        <Row
          label="Requests per key"
          hint={`Per minute, for each of this application's keys; a key over it gets 429 with retry-after. At most ${application.max_key_rate_limit_rpm.toLocaleString('en-IN')}.`}
        >
          {number('key_rate_limit_rpm', 'Requests per key', { min: 1, max: application.max_key_rate_limit_rpm })}
        </Row>
        <Row label="Support top-up limit" hint="Tokens per customer per month a Support agent may grant.">
          {number('top_up_limit_tokens', 'Support top-up limit', { min: 0, max: 100_000_000 })}
        </Row>
        <Row label="Answer length ceiling" hint="Tokens.">
          {number('max_answer_tokens', 'Answer length ceiling', { min: 0, max: 100_000 })}
          <CutOff />
        </Row>
        <Row label="Latency budget" hint="Milliseconds.">
          {number('latency_budget_ms', 'Latency budget', { min: 50, max: 10_000 })}
        </Row>
        <Row
          label="Stream scan window"
          hint="Characters of a streamed answer held back and checked before release, unless a sentence ends first. Larger adds delay."
        >
          {number('stream_window_chars', 'Stream scan window', { min: 20, max: 4000 })}
        </Row>
        <div className="border-t border-line pt-4 pb-1 text-[13px] font-semibold text-ink-2">
          Token savings
        </div>
        <Row
          label="Answer cache"
          hint="An identical question with identical documents gets the stored answer for 24 hours. Never for prompts with personal data."
        >
          {toggle('cache_enabled', 'Answer cache')}
        </Row>
        <Row label="Trim history" hint="Drop the oldest turns beyond the history budget. The system prompt stays.">
          {toggle('trim_history', 'Trim history')}
        </Row>
        <Row label="Remove repeated documents" hint="A passage sent twice in one request is sent once.">
          {toggle('dedupe_documents', 'Remove repeated documents')}
        </Row>
        <Row label="Cap answer length" hint="Sets the answer length ceiling when the app sends none or a larger one.">
          {toggle('cap_answer_length', 'Cap answer length')}
        </Row>
        <Row label="Low reasoning effort" hint="For reasoning models, when the app did not choose an effort.">
          {toggle('default_reasoning_effort', 'Low reasoning effort')}
        </Row>
        <Row label="Allowed models" hint="One per line. Empty allows any.">
          <textarea
            className="input min-h-[4.5rem] font-mono text-[13px]"
            disabled={!editable}
            value={form.allowed_models}
            onChange={(event) => set('allowed_models')(event.target.value)}
            aria-label="Allowed models"
          />
        </Row>
        <Row label="Topics in scope" hint="One per line. Empty turns the topic guard off.">
          <textarea
            className="input min-h-[4.5rem]"
            disabled={!editable}
            value={form.topic_scope}
            onChange={(event) => set('topic_scope')(event.target.value)}
            aria-label="Topics in scope"
          />
        </Row>
        <Row
          label="Example questions"
          hint="One per line: questions your customers really ask. The guard compares each message with these as well as the topics."
        >
          <textarea
            className="input min-h-[6rem]"
            disabled={!editable}
            value={form.topic_examples}
            onChange={(event) => set('topic_examples')(event.target.value)}
            aria-label="Example questions"
          />
        </Row>
        <Row
          label="Never redact"
          hint="One per line: product, branch or brand names the name and address recogniser must leave alone."
        >
          <textarea
            className="input min-h-[4.5rem]"
            disabled={!editable}
            value={form.never_redact_words}
            onChange={(event) => set('never_redact_words')(event.target.value)}
            aria-label="Never redact"
          />
        </Row>
        {editable && (
          <div className="border-t border-line pt-4">
            <button className="btn btn-primary" type="submit" disabled={save.pending || !form.name.trim()}>
              {save.pending && <Spinner />}
              Save
            </button>
          </div>
        )}
      </form>
    </Panel>
  )
}

type OptimisationKey =
  | 'cache_enabled'
  | 'trim_history'
  | 'dedupe_documents'
  | 'cap_answer_length'
  | 'default_reasoning_effort'
  | 'require_customer_id'

function draft(application: Application) {
  return {
    name: application.name,
    use_case: application.use_case,
    monthly_budget_usd: String(application.monthly_budget_usd),
    default_monthly_allowance_tokens: String(application.default_monthly_allowance_tokens),
    history_token_budget: String(application.history_token_budget),
    max_answer_tokens: String(application.max_answer_tokens),
    latency_budget_ms: String(application.latency_budget_ms),
    cache_enabled: application.cache_enabled,
    trim_history: application.trim_history,
    dedupe_documents: application.dedupe_documents,
    cap_answer_length: application.cap_answer_length,
    default_reasoning_effort: application.default_reasoning_effort,
    customer_rpm_limit: String(application.customer_rpm_limit),
    key_rate_limit_rpm: String(application.key_rate_limit_rpm),
    top_up_limit_tokens: String(application.top_up_limit_tokens),
    stream_window_chars: String(application.stream_window_chars),
    require_customer_id: application.require_customer_id,
    allowed_models: application.allowed_models.join('\n'),
    topic_scope: application.topic_scope.join('\n'),
    topic_examples: application.topic_examples.join('\n'),
    never_redact_words: application.never_redact_words.join('\n'),
  }
}

/* ---------------- provider ---------------- */

function ConnectionState({ connection }: { connection: Connection }) {
  if (connection.demo) {
    return (
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-sm">
        <span className="font-medium">{connection.label}</span>
        <DemoTag />
        <span className="text-ink-2">No key needed. Calls count like real ones, at demo pricing.</span>
      </div>
    )
  }
  return (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-sm">
      <span className="font-medium">{connection.label}</span>
      <span className="font-mono text-[13px] text-ink-2">{connection.key_hint}</span>
      <span
        className={`chip ${
          connection.verified ? 'border-ok-line bg-ok-bg text-ok' : 'border-warn-line bg-warn-bg text-warn'
        }`}
      >
        {connection.verified ? 'key works' : 'not verified'}
      </span>
      {connection.checked_at && (
        <span className="text-xs text-ink-3" title={fullTime(connection.checked_at)}>
          checked {ago(connection.checked_at)}
        </span>
      )}
    </div>
  )
}

/** Where a provider outside India processes prompts, and whether Zero Data Retention is on. */
function Retention({
  connection,
  editable,
  onChanged,
}: {
  connection: Connection
  editable: boolean
  onChanged: () => void
}) {
  const { api: endpoint } = useApplicationRoutes()
  const toast = useToast()
  const save = useAction(async (on: boolean) => {
    try {
      await api<Connection>(endpoint('/provider/zero-data-retention'), {
        method: 'PUT',
        body: JSON.stringify({ zero_data_retention: on, key_revision: connection.key_revision }),
      })
    } catch (failure) {
      // 409: the key was replaced since this page loaded. The refusal shows
      // beside the current key, which is what a new confirmation would be about.
      if (isApiError(failure) && failure.status === 409) onChanged()
      throw failure
    }
    onChanged()
    toast('ok', on ? 'Recorded: Zero Data Retention is on' : 'Recorded: Zero Data Retention is off')
  })
  return (
    <div className="flex max-w-2xl flex-col gap-2 border-t border-line pt-4">
      <h3 className="text-[13px] font-semibold">Data processed outside India</h3>
      <p className="text-[13px] leading-relaxed text-ink-2">{connection.processing_note}</p>
      {save.error !== null && <ErrorState error={save.error} />}
      <label className="flex cursor-pointer items-start gap-2 text-[13px]">
        <input
          type="checkbox"
          className="mt-0.5"
          checked={connection.zero_data_retention}
          disabled={!editable || save.pending}
          onChange={(event) => void save.call(event.target.checked)}
        />
        <span>
          Zero Data Retention is on at the provider
          <span className="block text-xs text-ink-3">
            {connection.zero_data_retention && connection.zdr_confirmed_at
              ? `Confirmed ${ago(connection.zdr_confirmed_at)}. Recorded in the audit log and stated in the evidence pack. Replacing the key clears it.`
              : 'Tick only after turning it on in the provider’s own settings. Sentrara cannot check it.'}
          </span>
        </span>
      </label>
    </div>
  )
}

function Provider({ editable }: { editable: boolean }) {
  const { api: endpoint } = useApplicationRoutes()
  const toast = useToast()
  const state = useResource<ProviderState>(endpoint('/provider'))
  const [provider, setProvider] = useState('groq')
  const [key, setKey] = useState('')
  const [model, setModel] = useState('')

  const chosen = state.data?.providers.find((option) => option.id === provider)
  const needsKey = chosen?.needs_key ?? true

  const connect = useAction(async () => {
    const result = await api<Connection>(endpoint('/provider'), {
      method: 'PUT',
      body: JSON.stringify({
        provider,
        ...(needsKey ? { api_key: key.trim() } : {}),
        default_model: model.trim(),
      }),
    })
    // Cleared at once: an upstream key has no reason to sit in a form field.
    setKey('')
    state.reload()
    if (result.demo) toast('ok', 'Now answering from the demo model')
    else toast(result.verified ? 'ok' : 'info', result.verified ? 'Key saved and verified' : 'Key saved, not verified')
  })

  const check = useAction(async () => {
    const result = await api<Connection>(endpoint('/provider/check'), { method: 'POST' })
    state.reload()
    toast(result.verified ? 'ok' : 'bad', result.verified ? 'The key works' : result.detail || 'The key did not work')
  })

  const connection = state.data?.connection

  return (
    <Panel
      title="Provider key"
      description="Encrypted at rest and decrypted only for a call that has passed its checks."
      action={
        editable &&
        connection &&
        !connection.demo && (
          <button className="btn btn-sm" onClick={() => void check.call()} disabled={check.pending}>
            {check.pending ? <Spinner /> : <IconRefresh size={14} />}
            Check
          </button>
        )
      }
    >
      {state.loading && <Loading label="Loading" />}
      {state.error !== null && <ErrorState error={state.error} onRetry={state.reload} />}
      {state.data && (
        <div className="flex flex-col gap-4">
          {connection ? (
            <>
              <ConnectionState connection={connection} />
              {!connection.verified && connection.detail && (
                <Notice tone="warn">{connection.detail}</Notice>
              )}
              {connection.processing_note && (
                <Retention connection={connection} editable={editable} onChanged={state.reload} />
              )}
            </>
          ) : (
            <Notice tone="warn">No provider key yet. Calls to this application will be refused.</Notice>
          )}
          {check.error !== null && <ErrorState error={check.error} />}

          {editable && (
            <form
              className="grid grid-cols-1 max-w-2xl gap-3 border-t border-line pt-4 sm:grid-cols-2"
              onSubmit={(event) => {
                event.preventDefault()
                void connect.call()
              }}
            >
              {connect.error !== null && (
                <div className="sm:col-span-2">
                  <ErrorState error={connect.error} />
                </div>
              )}
              <Field label="Provider" htmlFor="provider">
                <select
                  id="provider"
                  className="input cursor-pointer"
                  value={provider}
                  onChange={(event) => setProvider(event.target.value)}
                >
                  {state.data.providers.map((option) => (
                    <option key={option.id} value={option.id}>
                      {option.label}
                    </option>
                  ))}
                </select>
              </Field>
              <Field label="Default model" htmlFor="model" hint="Optional.">
                <input
                  id="model"
                  className="input font-mono text-[13px]"
                  placeholder="openai/gpt-oss-20b"
                  value={model}
                  onChange={(event) => setModel(event.target.value)}
                />
              </Field>
              <div className="sm:col-span-2">
                {needsKey ? (
                  <Field label={connection && !connection.demo ? 'Replace the key' : 'API key'} htmlFor="provider-key">
                    <input
                      id="provider-key"
                      className="input font-mono"
                      type="password"
                      autoComplete="off"
                      placeholder="gsk_… or sk-…"
                      value={key}
                      onChange={(event) => setKey(event.target.value)}
                      required
                    />
                  </Field>
                ) : (
                  <Notice>{chosen?.notes}</Notice>
                )}
              </div>
              <div>
                <button
                  className="btn btn-primary"
                  type="submit"
                  disabled={
                    connect.pending ||
                    (needsKey ? key.trim().length < 8 : Boolean(connection?.demo))
                  }
                >
                  {connect.pending && <Spinner />}
                  {needsKey
                    ? connect.pending
                      ? 'Checking the key'
                      : 'Save key'
                    : connection?.demo
                      ? 'Already on the demo model'
                      : 'Use the demo model'}
                </button>
              </div>
            </form>
          )}
        </div>
      )}
    </Panel>
  )
}

/* ---------------- API keys ---------------- */

function Keys() {
  const { api: endpoint } = useApplicationRoutes()
  const toast = useToast()
  const keys = useResource<ApiKeyRow[]>(endpoint('/keys'))
  const [shown, setShown] = useState<MintedKey | null>(null)
  const [adding, setAdding] = useState(false)
  const [name, setName] = useState('backend')
  const [mode, setMode] = useState<'live' | 'test'>('live')
  const [days, setDays] = useState('')
  const [allow, setAllow] = useState('')

  const mint = useAction(async () => {
    const result = await api<MintedKey>(endpoint('/keys'), {
      method: 'POST',
      body: JSON.stringify({
        name: name.trim() || 'default',
        mode,
        expires_in_days: days ? Number(days) : null,
        ip_allowlist: list(allow),
      }),
    })
    setShown(result)
    setAdding(false)
    keys.reload()
  })

  const rotate = useAction(async (id: string) => {
    const result = await api<MintedKey>(endpoint(`/keys/${id}/rotate`), { method: 'POST' })
    setShown(result)
    keys.reload()
    toast('ok', 'New key minted. The old one keeps working for 24 hours.')
  })

  const revoke = useAction(async (id: string) => {
    await api(endpoint(`/keys/${id}`), { method: 'DELETE' })
    keys.reload()
    toast('ok', 'Key revoked')
  })

  const now = Date.now()
  const state = (row: ApiKeyRow) =>
    row.revoked_at
      ? 'revoked'
      : row.expires_at && Date.parse(row.expires_at) <= now
        ? 'expired'
        : 'active'

  return (
    <Panel
      title="API keys"
      description="What your backend sends to the gateway. Shown once, stored only as a hash."
      bodyClass=""
      action={
        <button className="btn btn-sm" onClick={() => setAdding((v) => !v)}>
          <IconPlus size={14} />
          New key
        </button>
      }
    >
      {shown && (
        <div className="border-b border-line p-4">
          <Notice tone="warn">Copy this now. It is not shown again.</Notice>
          <div className="mt-2 flex items-center gap-2 rounded-lg border border-line bg-canvas px-3 py-2.5">
            <code className="scroll-x flex-1 font-mono text-[13px]">{shown.api_key}</code>
            <Copy text={shown.api_key} />
          </div>
        </div>
      )}

      {adding && (
        <form
          className="grid grid-cols-1 gap-3 border-b border-line p-4 sm:grid-cols-2"
          onSubmit={(event) => {
            event.preventDefault()
            void mint.call()
          }}
        >
          {mint.error !== null && (
            <div className="sm:col-span-2">
              <ErrorState error={mint.error} />
            </div>
          )}
          <Field label="Name" htmlFor="key-name">
            <input id="key-name" className="input" value={name} onChange={(e) => setName(e.target.value)} />
          </Field>
          <div className="flex flex-col gap-1.5">
            <span className="label">Kind</span>
            <Segmented
              label="Kind"
              value={mode}
              onChange={setMode}
              options={[
                { value: 'live', label: 'Live' },
                { value: 'test', label: 'Test' },
              ]}
            />
          </div>
          <Field label="Expires after (days)" htmlFor="key-days" hint="Empty for no expiry.">
            <input
              id="key-days"
              className="input max-w-[10rem] tabular"
              type="number"
              min={1}
              max={3650}
              value={days}
              onChange={(e) => setDays(e.target.value)}
            />
          </Field>
          <Field label="Allowed addresses" htmlFor="key-ips" hint="IPs or CIDR ranges, comma separated. Empty allows any.">
            <input
              id="key-ips"
              className="input font-mono text-[13px]"
              placeholder="203.0.113.0/24"
              value={allow}
              onChange={(e) => setAllow(e.target.value)}
            />
          </Field>
          <div className="flex gap-2 sm:col-span-2">
            <button className="btn btn-primary" type="submit" disabled={mint.pending}>
              {mint.pending && <Spinner />}
              Mint key
            </button>
            <button type="button" className="btn btn-ghost" onClick={() => setAdding(false)}>
              Cancel
            </button>
          </div>
        </form>
      )}

      {keys.error !== null && (
        <div className="p-4">
          <ErrorState error={keys.error} onRetry={keys.reload} />
        </div>
      )}
      {(rotate.error !== null || revoke.error !== null) && (
        <div className="p-4">
          <ErrorState error={rotate.error ?? revoke.error} />
        </div>
      )}

      <Table
        head={
          <>
            <th className="head-cell">Key</th>
            <th className="head-cell">Kind</th>
            <th className="head-cell">Expires</th>
            <th className="head-cell">Last used</th>
            <th className="head-cell">Addresses</th>
            <th className="head-cell" />
          </>
        }
      >
        {keys.loading ? (
          <SkeletonRows rows={2} cols={6} />
        ) : (
          <tbody>
            {(keys.data ?? []).length === 0 && (
              <tr>
                <td className="cell text-ink-2" colSpan={6}>
                  No keys yet.
                </td>
              </tr>
            )}
            {(keys.data ?? []).map((row) => {
              const status = state(row)
              return (
                <tr key={row.id} className="border-b border-line last:border-0">
                  <td className="cell">
                    <div className="font-medium">{row.name}</div>
                    <div className="font-mono text-[12px] text-ink-3">{row.key_prefix}…</div>
                  </td>
                  <td className="cell">
                    <span className="chip">{row.mode}</span>
                    {status !== 'active' && <span className="ml-1.5 chip text-ink-3">{status}</span>}
                  </td>
                  <td className="cell text-ink-2 tabular" title={row.expires_at ? fullTime(row.expires_at) : undefined}>
                    {row.expires_at ? fullTime(row.expires_at) : 'never'}
                  </td>
                  <td className="cell text-ink-2">{row.last_used_at ? ago(row.last_used_at) : 'never'}</td>
                  <td className="cell font-mono text-[12px] text-ink-2">
                    {row.ip_allowlist.length ? row.ip_allowlist.join(', ') : 'any'}
                  </td>
                  <td className="cell text-right whitespace-nowrap">
                    {status === 'active' && (
                      <>
                        <button
                          className="btn btn-sm btn-ghost"
                          onClick={() => void rotate.call(row.id)}
                          disabled={rotate.pending}
                          title="A new key; this one keeps working for 24 hours"
                        >
                          <IconRefresh size={14} />
                          Rotate
                        </button>
                        <button
                          className="btn btn-sm btn-ghost"
                          onClick={() => void revoke.call(row.id)}
                          disabled={revoke.pending}
                        >
                          <IconTrash size={14} />
                          Revoke
                        </button>
                      </>
                    )}
                  </td>
                </tr>
              )
            })}
          </tbody>
        )}
      </Table>
    </Panel>
  )
}

/* ---------------- delete ---------------- */

function Delete({ application }: { application: Application }) {
  const { api: endpoint } = useApplicationRoutes()
  const navigate = useNavigate()
  const { refresh } = useSession()
  const [typed, setTyped] = useState('')
  const [arming, setArming] = useState(false)

  const remove = useAction(async () => {
    await api(endpoint(''), { method: 'DELETE' })
    await refresh()
    void navigate('/app', { replace: true })
  })

  return (
    <Panel title="Delete this application">
      <div className="flex flex-col gap-3">
        <p className="text-sm text-ink-2">
          Its keys, provider connection and policies go. Recorded calls stay in the ledger.
        </p>
        {remove.error !== null && <ErrorState error={remove.error} />}
        {!arming ? (
          <div>
            <button className="btn btn-danger" onClick={() => setArming(true)}>
              Delete application
            </button>
          </div>
        ) : (
          <div className="flex flex-wrap items-end gap-3">
            <div className="min-w-[14rem]">
              <Field label={`Type "${application.name}" to confirm`} htmlFor="confirm">
                <input
                  id="confirm"
                  className="input"
                  value={typed}
                  onChange={(event) => setTyped(event.target.value)}
                  autoFocus
                />
              </Field>
            </div>
            <button
              className="btn btn-danger"
              disabled={remove.pending || typed !== application.name}
              onClick={() => void remove.call()}
            >
              {remove.pending && <Spinner />}
              Delete
            </button>
            <button className="btn btn-ghost" onClick={() => setArming(false)}>
              Cancel
            </button>
          </div>
        )}
      </div>
    </Panel>
  )
}
