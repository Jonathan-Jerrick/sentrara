import { useCallback, useEffect, useMemo, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'

import { IconPlus, IconTrash } from '../components/Icons'
import { Page, PageHead } from '../components/Shell'
import {
  ErrorState,
  Field,
  Loading,
  LockedTag,
  ModeChip,
  Notice,
  Panel,
  Segmented,
  SplitBar,
  Spinner,
} from '../components/ui'
import {
  api,
  errorText,
  isApiError,
  type HistoryCondition,
  type MetricCondition,
  type Policy,
  type PolicyDefinition,
  type PolicyMode,
  type Preview,
  type Revision,
  type Rule,
  type SignalCondition,
} from '../lib/api'
import { ago, count, fullTime } from '../lib/format'
import { invalidate, useAction, useResource, useSession, useToast } from '../state/store'

import { usePolicyRoutes, useShell } from './shell-context'
import { detectorName, findingName } from '../lib/findings'

const SIGNALS = [
  'secret.*',
  'injection.prompt',
  'injection.history',
  'injection.possible',
  'injection.*',
  'toxicity.*',
  'pii.*',
  'pii.aadhaar',
  'pii.pan',
  'pii.card_number',
  'pii.name',
  'pii.address',
  'pii.dob',
  'pii.email',
  'pii.phone',
  'pii.ip_address',
  'pii.iban',
  'topic.off_scope',
  'topic.borderline',
  'quality.empty_response',
  '*',
].map((value) => ({ value, label: findingName(value) }))

const METRICS = [
  { value: 'cost_usd', label: 'Cost of the call, in dollars' },
  { value: 'risk_score', label: 'Risk score, 0 to 1' },
  { value: 'tokens_out', label: 'Tokens returned' },
  { value: 'tokens_in', label: 'Tokens sent' },
  { value: 'latency_ms', label: 'Latency in milliseconds' },
] as const

const OPS = [
  { value: 'gt', label: 'is above' },
  { value: 'gte', label: 'is at least' },
  { value: 'lt', label: 'is below' },
  { value: 'lte', label: 'is at most' },
] as const

function isSignal(when: Rule['when']): when is SignalCondition {
  return when.type === 'signal'
}

function startingCondition(type: string): Rule['when'] {
  if (type === 'signal') return { type: 'signal', signal: 'secret.*', where: 'prompt', min_count: 1 }
  if (type === 'groundedness') return { type: 'groundedness', below: 0.5 }
  if (type === 'partially_checked') return { type: 'partially_checked', detector: null, where: 'any' }
  if (type === 'history') return { type: 'history', outcome: 'blocked', at_least: 3, within_hours: 24 }
  if (type === 'always') return { type: 'always' }
  return { type: 'metric', metric: 'cost_usd', op: 'gt', value: 0.05 }
}

const PREVIEW_DAYS = 30

const STATE_TEXT: Record<PolicyMode, string> = {
  draft: 'A draft is saved and does nothing. Nothing about it is recorded.',
  shadow:
    'Checked on every call. The verdict goes into the record and your traffic is untouched.',
  awaiting_approval:
    'Waiting for approval. Until then it runs in shadow, so you keep collecting evidence.',
  enforce:
    'Acting on calls. Saving a change makes a new version that runs in shadow; this one keeps enforcing until the new one is approved.',
  off: 'Off. It does not act on calls and nothing about it is recorded.',
}

let counter = 0
function blankRule(): Rule {
  counter += 1
  return {
    id: `rule-${counter}`,
    description: '',
    action: 'flag',
    when: { type: 'signal', signal: 'secret.*', where: 'prompt', min_count: 1 },
  }
}

/** A rule in the editor. The key follows the card through renames and removals,
 * so each card keeps its own input state; it never goes into the payload. */
type DraftRule = { key: number; rule: Rule }
let editorKeys = 0
function drafted(rule: Rule): DraftRule {
  editorKeys += 1
  return { key: editorKeys, rule }
}

/** Keyed by the id, so opening another policy (or the one just created) starts
 * from that policy instead of carrying the previous draft over to it. */
export default function PolicyEditor() {
  const { id } = useParams()
  return <Editor key={id ?? 'new'} id={id} />
}

function Editor({ id }: { id: string | undefined }) {
  const navigate = useNavigate()
  const toast = useToast()
  const { openMenu } = useShell()
  const { to, applicationId, inApplication, write } = usePolicyRoutes()
  const { can } = useSession()
  const creating = id === undefined
  const writable = can('policies.write')
  const approver = can('policies.approve')

  const existing = useResource<Policy>(creating ? null : `/api/v1/policies/${id}`)
  const revisions = useResource<Revision[]>(creating ? null : `/api/v1/policies/${id}/revisions`)
  const policy = existing.data
  // Fixed once created; a new policy inside an application covers only it.
  const [wholeOrganisation, setWholeOrganisation] = useState(!inApplication)

  const [name, setName] = useState('')
  const [displayName, setDisplayName] = useState('')
  const [startIn, setStartIn] = useState<'draft' | 'shadow'>('shadow')
  const [locked, setLocked] = useState(false)
  const [note, setNote] = useState('')
  const [drafts, setDrafts] = useState<DraftRule[]>(() => [drafted(blankRule())])
  const [hydrated, setHydrated] = useState(creating)
  // The revision these edits started from. A save names it, so a save over a
  // revision someone else wrote meanwhile is refused instead of replacing it.
  const [baseVersion, setBaseVersion] = useState<number | null>(null)

  const hydrate = useCallback((from: Policy) => {
    setBaseVersion(from.version)
    setName(from.name)
    setDisplayName(from.display_name)
    setLocked(from.locked)
    setDrafts(from.definition.rules.map(drafted))
    setWholeOrganisation(from.application_id === null)
    setHydrated(true)
  }, [])

  // Once only: a background refresh must not overwrite edits in progress.
  useEffect(() => {
    if (!policy || hydrated) return
    hydrate(policy)
  }, [policy, hydrated, hydrate])

  // Locked: only an Admin or Owner, and only from Organisation policies.
  const lockedOut = Boolean(policy?.locked) && (inApplication || !approver)
  const editable = writable && !lockedOut

  const definition = useMemo<PolicyDefinition>(() => ({ rules: drafts.map((d) => d.rule) }), [drafts])
  // What the policy covers. Saved with a new policy and replayed against, so
  // the preview always describes the scope that would be saved.
  const scope = wholeOrganisation ? null : (policy?.application_id ?? applicationId) || null

  const [preview, setPreview] = useState<Preview | null>(null)
  const [previewing, setPreviewing] = useState(false)

  useEffect(() => {
    if (!hydrated || !writable) return
    // Debounced. The preview scans recorded calls, so firing it per keystroke
    // would put a query behind every character typed. The cleanup also retires
    // a request already sent, so only the latest draft and scope reach the screen.
    let current = true
    const timer = window.setTimeout(() => {
      setPreviewing(true)
      api<Preview>('/api/v1/policies/preview', {
        method: 'POST',
        body: JSON.stringify({ definition, days: PREVIEW_DAYS, application_id: scope }),
      })
        .then((result) => {
          if (current) setPreview(result)
        })
        .catch(() => {
          if (current) setPreview(null)
        })
        .finally(() => {
          if (current) setPreviewing(false)
        })
    }, 400)
    return () => {
      current = false
      window.clearTimeout(timer)
    }
  }, [definition, hydrated, scope, writable])

  function refresh() {
    invalidate('/api/v1/policies')
  }

  const save = useAction(async () => {
    if (creating) {
      const created = await api<Policy>('/api/v1/policies', {
        method: 'POST',
        body: JSON.stringify({
          name,
          display_name: displayName,
          mode: startIn,
          definition,
          application_id: scope,
          locked: wholeOrganisation && locked,
          note,
        }),
      })
      refresh()
      toast('ok', `Policy created as ${startIn}`)
      void navigate(to(created.id), { replace: true })
      return
    }
    const body: Record<string, unknown> = { version: baseVersion, display_name: displayName, definition, note }
    if (wholeOrganisation && approver && !inApplication) body.locked = locked
    const saved = await api<Policy>(write(`/api/v1/policies/${id}`), {
      method: 'PATCH',
      body: JSON.stringify(body),
    })
    setBaseVersion(saved.version)
    setNote('')
    refresh()
    toast(
      'ok',
      policy?.mode === 'enforce' && saved.enforced_version !== saved.version
        ? `Saved as version ${saved.version} in shadow; version ${saved.enforced_version} keeps enforcing`
        : `Saved as version ${saved.version}`,
    )
  })

  const act = useAction(async (action: string, body: Record<string, unknown>, done: string) => {
    try {
      const result = await api<Policy>(write(`/api/v1/policies/${id}/${action}`), {
        method: 'POST',
        body: JSON.stringify(body),
      })
      refresh()
      toast('ok', done)
      return result
    } catch (failure) {
      // 409: the policy changed since it was opened. The refusal shows beside
      // the current revision; for an approval the editor reloads too, since its
      // rules are what the approver is signing off.
      if (isApiError(failure) && failure.status === 409) {
        refresh()
        if (action === 'approve') {
          await api<Policy>(`/api/v1/policies/${id}`).then(hydrate, () => undefined)
        }
      }
      throw failure
    }
  })

  // Discards the edits on screen: they were made against an older revision.
  const loadLatest = useAction(async () => {
    hydrate(await api<Policy>(`/api/v1/policies/${id}`))
    save.clearError()
    refresh()
  })
  const staleSave = isApiError(save.error) && save.error.status === 409

  const remove = useAction(async () => {
    await api(write(`/api/v1/policies/${id}`), { method: 'DELETE' })
    refresh()
    toast('ok', 'Policy deleted')
    void navigate(to(), { replace: true })
  })

  const nameValid = !creating || /^[a-z0-9][a-z0-9-]*$/.test(name)
  const canSave = displayName.trim().length > 0 && nameValid && drafts.length > 0

  if (!creating && existing.error !== null) {
    return (
      <>
        <PageHead title="Policy" crumb={{ label: 'Policies', to: to() }} onMenu={openMenu} />
        <Page>
          <ErrorState error={existing.error} onRetry={existing.reload} />
        </Page>
      </>
    )
  }

  if (!hydrated) {
    return (
      <>
        <PageHead title="Policy" crumb={{ label: 'Policies', to: to() }} onMenu={openMenu} />
        <Page>
          <Loading label="Loading policy" />
        </Page>
      </>
    )
  }

  return (
    <>
      <PageHead
        title={creating ? 'New policy' : policy?.display_name || 'Policy'}
        crumb={{ label: inApplication ? 'Policies' : 'Organisation policies', to: to() }}
        description={policy ? `${policy.name}, version ${policy.version}` : undefined}
        onMenu={openMenu}
        actions={
          editable && (
            <button className="btn btn-sm btn-primary" onClick={() => void save.call()} disabled={save.pending || !canSave}>
              {save.pending && <Spinner />}
              {creating ? 'Create' : 'Save revision'}
            </button>
          )
        }
      />

      <Page>
        <div className="grid grid-cols-1 items-start gap-4 xl:grid-cols-[minmax(0,1.6fr)_minmax(19rem,1fr)]">
          <div className="flex flex-col gap-4">
            {!writable && <Notice>Read only for your role.</Notice>}
            {lockedOut && (
              <Notice tone="warn">
                {inApplication ? (
                  <>
                    Locked by the organisation. It applies here and can't be changed or turned off
                    from an application.{' '}
                    {approver && (
                      <Link className="underline underline-offset-4" to={`/app/policies/${id}`}>
                        Open it in Organisation policies
                      </Link>
                    )}
                  </>
                ) : (
                  'Locked. Only an Admin or Owner can change it.'
                )}
              </Notice>
            )}
            {staleSave ? (
              <Notice
                tone="bad"
                action={
                  <button className="btn btn-sm" onClick={() => void loadLatest.call()} disabled={loadLatest.pending}>
                    {loadLatest.pending && <Spinner />}
                    Load the latest version
                  </button>
                }
              >
                {errorText(save.error)}
              </Notice>
            ) : (
              save.error !== null && <ErrorState error={save.error} />
            )}
            {loadLatest.error !== null && <ErrorState error={loadLatest.error} />}
            {act.error !== null && <ErrorState error={act.error} />}
            {remove.error !== null && <ErrorState error={remove.error} />}

            {/* Shown inside the approval step instead while one is pending. */}
            {policy && policy.mode !== 'awaiting_approval' && (
              <TopicsMissing missing={policy.topics_missing} />
            )}

            {policy && (
              <LifecyclePanel
                policy={policy}
                writable={editable}
                approver={approver}
                pending={act.pending}
                act={act.call}
              />
            )}

            <fieldset disabled={!editable} className="flex min-w-0 flex-col gap-4">
              <Panel title="Name">
                <div className="flex flex-col gap-4">
                  <Field label="What it is called" htmlFor="display">
                    <input
                      id="display"
                      className="input"
                      value={displayName}
                      onChange={(event) => setDisplayName(event.target.value)}
                      placeholder="Credentials in prompts"
                    />
                  </Field>
                  {creating && (
                    <Field
                      label="Identifier"
                      htmlFor="slug"
                      error={name && !nameValid ? 'Lowercase letters, numbers and dashes only.' : undefined}
                    >
                      <input
                        id="slug"
                        className="input font-mono"
                        value={name}
                        onChange={(event) =>
                          setName(event.target.value.toLowerCase().replace(/[^a-z0-9-]/g, ''))
                        }
                        placeholder="credential-leak"
                      />
                    </Field>
                  )}
                  <div className="flex flex-col gap-1.5">
                    <span className="label">Applies to</span>
                    {creating && inApplication ? (
                      <Segmented
                        label="Applies to"
                        value={wholeOrganisation ? 'organisation' : 'application'}
                        onChange={(value) => setWholeOrganisation(value === 'organisation')}
                        options={[
                          { value: 'application', label: 'This application' },
                          { value: 'organisation', label: 'Every application' },
                        ]}
                      />
                    ) : (
                      <span className="text-sm text-ink-2">
                        {wholeOrganisation ? 'Every application in the organisation' : 'This application'}
                      </span>
                    )}
                  </div>
                  {wholeOrganisation && approver && !inApplication && (
                    <label className="flex cursor-pointer items-start gap-2.5 text-sm">
                      <input
                        type="checkbox"
                        className="mt-0.5 size-4 cursor-pointer"
                        checked={locked}
                        onChange={(event) => setLocked(event.target.checked)}
                      />
                      <span>
                        Locked
                        <span className="block text-xs text-ink-3">
                          No application can edit it, turn it off or weaken it. Only an Admin or
                          Owner can change it, here.
                        </span>
                      </span>
                    </label>
                  )}
                  {creating ? (
                    <div className="flex flex-col gap-1.5">
                      <span className="label">Starts as</span>
                      <Segmented
                        label="Starts as"
                        value={startIn}
                        onChange={setStartIn}
                        options={[
                          { value: 'draft', label: 'Draft' },
                          { value: 'shadow', label: 'Shadow' },
                        ]}
                      />
                      <span className="text-xs text-ink-3">
                        A draft does nothing. Shadow is checked on every call and recorded, and changes
                        nothing. Enforcing needs another Admin or Owner to approve it.
                      </span>
                    </div>
                  ) : (
                    <Field
                      label="Note for this revision"
                      htmlFor="note"
                      hint="Kept in the history beside your name. Optional."
                    >
                      <input
                        id="note"
                        className="input"
                        maxLength={500}
                        value={note}
                        onChange={(event) => setNote(event.target.value)}
                        placeholder="Why this change"
                      />
                    </Field>
                  )}
                </div>
              </Panel>

              <Panel
                title="Rules"
                action={
                  <button className="btn btn-sm" onClick={() => setDrafts((d) => [...d, drafted(blankRule())])}>
                    <IconPlus size={14} />
                    Add rule
                  </button>
                }
              >
                <div className="flex flex-col gap-3">
                  {drafts.length === 0 && (
                    <p className="text-sm text-ink-2">No rules yet. A policy needs at least one to be saved.</p>
                  )}
                  {drafts.map((draft) => (
                    <RuleCard
                      key={draft.key}
                      rule={draft.rule}
                      onChange={(patch) =>
                        setDrafts((current) =>
                          current.map((d) => (d.key === draft.key ? { ...d, rule: { ...d.rule, ...patch } } : d)),
                        )
                      }
                      onRemove={
                        drafts.length > 1
                          ? () => setDrafts((current) => current.filter((d) => d.key !== draft.key))
                          : undefined
                      }
                    />
                  ))}
                </div>
              </Panel>
            </fieldset>

            {!creating && approver && !lockedOut && (
              <div>
                <button className="btn btn-danger" onClick={() => {
                  if (window.confirm('Delete this policy? Calls it already judged keep their record.')) {
                    void remove.call()
                  }
                }} disabled={remove.pending}>
                  {remove.pending ? <Spinner /> : <IconTrash size={14} />}
                  Delete policy
                </button>
              </div>
            )}
          </div>

          <div className="flex flex-col gap-4 xl:sticky xl:top-20">
            <PreviewPanel preview={preview} busy={previewing} />

            {!creating && (
              <HistoryPanel
                revisions={revisions}
                current={policy?.version ?? 0}
                writable={editable}
                pending={act.pending}
                restore={(version) => {
                  if (
                    window.confirm(
                      `Restore version ${version}? It becomes version ${(policy?.version ?? 0) + 1} in shadow and needs approval again before it enforces.`,
                    )
                  ) {
                    // The editor takes the restored rules even though it is
                    // already hydrated: restoring is an explicit replacement.
                    void act
                      .call(`revisions/${version}/restore`, {}, `Version ${version} restored in shadow`)
                      .then((restored) => {
                        if (restored) hydrate(restored)
                      })
                  }
                }}
              />
            )}
          </div>
        </div>
      </Page>
    </>
  )
}

/** A topic rule where the topic check is off: it can never match there. */
function TopicsMissing({ missing }: { missing: Policy['topics_missing'] }) {
  if (missing.length === 0) return null
  return (
    <Notice tone="warn">
      No topics are set in{' '}
      {missing.map((app, index) => (
        <span key={app.application_id}>
          {index > 0 && (index === missing.length - 1 ? ' and ' : ', ')}
          <Link className="underline underline-offset-4" to={`/app/a/${app.application_id}/settings`}>
            {app.name}
          </Link>
        </span>
      ))}
      , so the topic check is off there and this policy's topic rules can never match. Add topics and
      example questions in the application's settings. Approval is still possible.
    </Notice>
  )
}

function LifecyclePanel({
  policy,
  writable,
  approver,
  pending,
  act,
}: {
  policy: Policy
  writable: boolean
  approver: boolean
  pending: boolean
  act: (action: string, body: Record<string, unknown>, done: string) => Promise<unknown>
}) {
  const [approvalNote, setApprovalNote] = useState('')
  const mode = policy.mode
  const candidate = policy.enforced_version !== null && policy.enforced_version !== policy.version

  return (
    <Panel
      title="Lifecycle"
      action={
        <div className="flex flex-wrap items-center gap-1.5">
          <ModeChip mode={mode} />
          {policy.locked && <LockedTag />}
        </div>
      }
    >
      <div className="flex flex-col gap-4">
        <p className="max-w-[64ch] text-sm text-ink-2">{STATE_TEXT[mode]}</p>

        {policy.enforced_version !== null && (
          <div className="rounded-lg border border-line bg-panel-2 px-3.5 py-2.5 text-sm">
            <span className="font-medium">Version {policy.enforced_version} is enforcing</span>
            {policy.approved_by && policy.approved_single ? (
              <span className="text-ink-2">
                , approved by its author (single approver), {policy.approved_by}
                {policy.approved_at && <> {ago(policy.approved_at)}</>}.
              </span>
            ) : policy.approved_by ? (
              <span className="text-ink-2">
                , approved by {policy.approved_by}
                {policy.approved_at && <> {ago(policy.approved_at)}</>}.
              </span>
            ) : (
              <span className="text-ink-2">, approved before approvals existed.</span>
            )}
            {candidate && (
              <span className="mt-1 block text-ink-2">
                Version {policy.version} runs beside it in {mode === 'awaiting_approval' ? 'shadow, waiting for approval' : mode}
                {mode === 'draft' ? ' and is not checked' : ''}; calls are still decided by version{' '}
                {policy.enforced_version}.
              </span>
            )}
          </div>
        )}

        {mode === 'awaiting_approval' && (
          <div className="flex flex-col gap-3 rounded-lg border border-warn-line px-3.5 py-3">
            <p className="text-sm">
              Version {policy.version} was written by <strong>{policy.author ?? 'a former member'}</strong>
              {policy.requested_by && (
                <>
                  , sent for approval by {policy.requested_by}
                  {policy.requested_at && <> {ago(policy.requested_at)}</>}
                </>
              )}
              .
            </p>
            <p className="text-xs text-ink-2">
              To enforce, an Admin or Owner who did not write this version must approve it. While
              an organisation has only one Owner or Admin, they approve their own, marked
              &quot;single approver&quot; in the audit log and evidence pack.
            </p>
            {approver && policy.approves_as_single && (
              <Notice tone="warn">
                You are this organisation&apos;s only Owner or Admin, so you approve your own
                version. It will read &quot;Approved by its author (single approver)&quot;. Once a
                second Owner or Admin joins, someone else approves.
              </Notice>
            )}
            <TopicsMissing missing={policy.topics_missing} />
            {policy.approval_blocker && approver && (
              <Notice tone="warn">{policy.approval_blocker}</Notice>
            )}
            {approver && policy.can_approve && (
              <div className="flex flex-col gap-2 sm:flex-row sm:items-end">
                <div className="min-w-0 flex-1">
                  <Field label="Approval note" htmlFor="approval-note" hint="Optional. Kept with the approval.">
                    <input
                      id="approval-note"
                      className="input"
                      maxLength={500}
                      value={approvalNote}
                      onChange={(event) => setApprovalNote(event.target.value)}
                    />
                  </Field>
                </div>
                <button
                  className="btn btn-primary sm:mb-[22px]"
                  disabled={pending}
                  onClick={() =>
                    void act(
                      'approve',
                      // The version on screen, so the server refuses if it moved on.
                      { note: approvalNote, version: policy.version },
                      `Version ${policy.version} is now enforcing`,
                    )
                  }
                >
                  {pending && <Spinner />}
                  Approve and enforce
                </button>
              </div>
            )}
          </div>
        )}

        <div className="flex flex-wrap gap-2">
          {writable && (mode === 'draft' || mode === 'shadow') && (
            <button
              className="btn btn-sm btn-primary"
              disabled={pending}
              onClick={() => void act('request-approval', {}, 'Sent for approval')}
            >
              Request approval
            </button>
          )}
          {writable && mode === 'draft' && (
            <button className="btn btn-sm" disabled={pending} onClick={() => void act('state', { to: 'shadow' }, 'Moved to shadow')}>
              Move to shadow
            </button>
          )}
          {writable && mode === 'shadow' && (
            <button className="btn btn-sm" disabled={pending} onClick={() => void act('state', { to: 'draft' }, 'Moved to draft')}>
              Move to draft
            </button>
          )}
          {writable && mode === 'awaiting_approval' && (
            <button className="btn btn-sm" disabled={pending} onClick={() => void act('state', { to: 'shadow' }, 'Request withdrawn')}>
              Withdraw request
            </button>
          )}
          {writable && approver && mode === 'off' && (
            <button className="btn btn-sm" disabled={pending} onClick={() => void act('state', { to: 'draft' }, 'Back as a draft')}>
              Bring back as a draft
            </button>
          )}
          {writable && approver && mode !== 'off' && (
            <button
              className="btn btn-sm btn-danger"
              disabled={pending}
              onClick={() => {
                if (window.confirm('Turn this policy off? It stops acting on calls now; its history stays.')) {
                  void act('off', {}, 'Turned off')
                }
              }}
            >
              Turn off
            </button>
          )}
        </div>
        {writable && !approver && (
          <p className="text-xs text-ink-3">Turning a policy off is for an Admin or Owner.</p>
        )}
      </div>
    </Panel>
  )
}

function HistoryPanel({
  revisions,
  current,
  writable,
  pending,
  restore,
}: {
  revisions: { data?: Revision[]; loading: boolean; error: unknown; reload: () => void }
  current: number
  writable: boolean
  pending: boolean
  restore: (version: number) => void
}) {
  return (
    <Panel title="History">
      {revisions.error !== null ? (
        <ErrorState error={revisions.error} onRetry={revisions.reload} />
      ) : revisions.loading ? (
        <Loading label="Loading history" />
      ) : (
        <ol className="flex flex-col divide-y divide-line">
          {(revisions.data ?? []).map((revision) => (
            <li key={revision.version} className="flex flex-col gap-1 py-2.5 first:pt-0 last:pb-0">
              <div className="flex items-baseline justify-between gap-3">
                <span className="flex flex-wrap items-center gap-1.5 text-[13px]">
                  <span className="font-mono">v{revision.version}</span>
                  {revision.enforcing && <ModeChip mode="enforce" />}
                  <span className="text-ink-2">by {revision.author ?? 'a former member'}</span>
                </span>
                <span className="shrink-0 text-xs text-ink-3" title={fullTime(revision.created_at)}>
                  {ago(revision.created_at)}
                </span>
              </div>
              {revision.note && <span className="text-xs text-ink-2">{revision.note}</span>}
              {(revision.approved_by || revision.approved_at) && (
                <span className="text-xs text-ink-3">
                  {revision.approved_by && revision.single_approver
                    ? `Approved by its author (single approver), ${revision.approved_by}`
                    : revision.approved_by
                      ? `Approved by ${revision.approved_by}`
                      : 'Approved before approvals existed'}
                  {revision.approved_at && ` ${ago(revision.approved_at)}`}
                  {revision.approval_note && revision.approved_by && `: ${revision.approval_note}`}
                </span>
              )}
              {writable && revision.version !== current && (
                <button
                  className="btn btn-sm btn-ghost self-start"
                  disabled={pending}
                  onClick={() => restore(revision.version)}
                >
                  Restore
                </button>
              )}
            </li>
          ))}
        </ol>
      )}
    </Panel>
  )
}

function RuleCard({
  rule,
  onChange,
  onRemove,
}: {
  rule: Rule
  onChange: (patch: Partial<Rule>) => void
  onRemove?: () => void
}) {
  // Bound to a local const so TypeScript narrows the union in the branches
  // below. A boolean from the type guard does not carry that narrowing.
  const when = rule.when
  const readsAnswer = isSignal(when) && when.where !== 'prompt'

  return (
    <div className="flex flex-col gap-3 rounded-lg border border-line bg-panel-2 p-4">
      <div className="flex items-center justify-between gap-3">
        <input
          className="input max-w-56 font-mono text-[13px]"
          value={rule.id}
          onChange={(event) =>
            onChange({ id: event.target.value.toLowerCase().replace(/[^a-z0-9_-]/g, '') })
          }
          aria-label="Rule name"
        />
        {onRemove && (
          <button className="btn btn-sm btn-ghost" onClick={onRemove} aria-label={`Remove ${rule.id}`}>
            <IconTrash size={14} />
          </button>
        )}
      </div>

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
        <Field label="When" htmlFor={`${rule.id}-kind`}>
          <select
            id={`${rule.id}-kind`}
            className="input cursor-pointer"
            value={when.type}
            onChange={(event) => {
              const next = startingCondition(event.target.value)
              // Checked after the answer has gone: flagging is all it can do.
              if (next.type === 'groundedness') onChange({ when: next, action: 'flag' })
              else if (rule.action === 'cap' && !knownBeforeSending(next)) onChange({ when: next, action: 'flag' })
              else onChange({ when: next })
            }}
          >
            <option value="signal">The scanner finds something</option>
            <option value="metric">A number crosses a line</option>
            <option value="groundedness">The answer is not supported by the documents</option>
            <option value="partially_checked">A check did not finish in time</option>
            <option value="history">This customer keeps getting stopped</option>
            <option value="always">Every call</option>
          </select>
        </Field>

        {when.type === 'always' ? null : when.type === 'history' ? (
          <>
            <Field label="Outcome" htmlFor={`${rule.id}-houtcome`}>
              <select
                id={`${rule.id}-houtcome`}
                className="input cursor-pointer"
                value={when.outcome}
                onChange={(event) =>
                  onChange({ when: { ...when, outcome: event.target.value as HistoryCondition['outcome'] } })
                }
              >
                <option value="blocked">Blocked</option>
                <option value="flagged">Flagged</option>
                <option value="refused">Refused by a limit</option>
              </select>
            </Field>
            <Field
              label="At least, within hours"
              htmlFor={`${rule.id}-hcount`}
              hint="Counted from the customer's recorded calls, which land a second or so after each call."
            >
              <div className="flex items-center gap-2">
                <input
                  id={`${rule.id}-hcount`}
                  className="input w-20"
                  type="number"
                  min={1}
                  max={1000}
                  aria-label="At least this many calls"
                  value={when.at_least}
                  onChange={(event) =>
                    onChange({ when: { ...when, at_least: clamp(event.target.value, 1, 1000, 3) } })
                  }
                />
                <span className="text-sm text-ink-2">in</span>
                <input
                  className="input w-20"
                  type="number"
                  min={1}
                  max={720}
                  aria-label="Within this many hours"
                  value={when.within_hours}
                  onChange={(event) =>
                    onChange({ when: { ...when, within_hours: clamp(event.target.value, 1, 720, 24) } })
                  }
                />
                <span className="text-sm text-ink-2">h</span>
              </div>
            </Field>
          </>
        ) : when.type === 'partially_checked' ? (
          <>
            <Field label="Which check" htmlFor={`${rule.id}-detector`}>
              <select
                id={`${rule.id}-detector`}
                className="input cursor-pointer"
                value={when.detector ?? ''}
                onChange={(event) =>
                  onChange({
                    when: {
                      ...when,
                      detector: event.target.value || null,
                      // Only the injection check reads the newest message first.
                      turn: event.target.value === 'injection' ? when.turn : null,
                    },
                  })
                }
              >
                <option value="">Any of them</option>
                {['injection', 'entities', 'toxicity', 'topic'].map((name) => (
                  <option key={name} value={name}>
                    {detectorName(name)}
                  </option>
                ))}
              </select>
            </Field>
            <Field label="Where" htmlFor={`${rule.id}-pwhere`}>
              <select
                id={`${rule.id}-pwhere`}
                className="input cursor-pointer"
                value={when.where}
                onChange={(event) => {
                  const where = event.target.value as 'prompt' | 'response' | 'any'
                  onChange({ when: { ...when, where, turn: where === 'prompt' ? when.turn : null } })
                }}
              >
                <option value="prompt">In what you send (can block)</option>
                <option value="response">In what comes back</option>
                <option value="any">Either side</option>
              </select>
            </Field>
            {when.detector === 'injection' && when.where === 'prompt' && (
              <label className="flex items-center gap-2 text-sm text-ink-2 sm:col-span-2">
                <input
                  type="checkbox"
                  checked={when.turn === 'newest'}
                  onChange={(event) =>
                    onChange({ when: { ...when, turn: event.target.checked ? 'newest' : null } })
                  }
                />
                Only when it could not read the customer&apos;s newest message whole (a message
                too long to check; never counted toward a suspension)
              </label>
            )}
          </>
        ) : when.type === 'groundedness' ? (
          <Field
            label="Scores below"
            htmlFor={`${rule.id}-below`}
            hint="0 to 1. Checked after the answer has gone, only when documents were sent with the request."
          >
            <input
              id={`${rule.id}-below`}
              className="input"
              type="number"
              step="0.05"
              min={0.05}
              max={1}
              value={when.below}
              onChange={(event) =>
                onChange({
                  when: { ...when, below: Math.min(1, Math.max(0.05, Number(event.target.value) || 0.5)) },
                })
              }
            />
          </Field>
        ) : isSignal(when) ? (
          <>
            <Field label="What" htmlFor={`${rule.id}-signal`}>
              <select
                id={`${rule.id}-signal`}
                className="input cursor-pointer"
                value={when.signal}
                onChange={(event) => onChange({ when: { ...when, signal: event.target.value } })}
              >
                {SIGNALS.map((signal) => (
                  <option key={signal.value} value={signal.value}>
                    {signal.label}
                  </option>
                ))}
              </select>
            </Field>
            <Field label="Where" htmlFor={`${rule.id}-where`}>
              <select
                id={`${rule.id}-where`}
                className="input cursor-pointer"
                value={when.where}
                onChange={(event) =>
                  onChange({
                    when: { ...when, where: event.target.value as SignalCondition['where'] },
                  })
                }
              >
                <option value="prompt">In what you send</option>
                <option value="response">In what comes back</option>
                <option value="any">Either side</option>
              </select>
            </Field>
            <Field label="At least this many" htmlFor={`${rule.id}-count`}>
              <input
                id={`${rule.id}-count`}
                className="input"
                type="number"
                min={1}
                value={when.min_count}
                onChange={(event) =>
                  onChange({
                    when: { ...when, min_count: Math.max(1, Number(event.target.value) || 1) },
                  })
                }
              />
            </Field>
          </>
        ) : (
          <>
            <Field label="Which number" htmlFor={`${rule.id}-metric`}>
              <select
                id={`${rule.id}-metric`}
                className="input cursor-pointer"
                value={when.metric}
                onChange={(event) =>
                  onChange({
                    when: { ...when, metric: event.target.value as MetricCondition['metric'] },
                  })
                }
              >
                {METRICS.map((metric) => (
                  <option key={metric.value} value={metric.value}>
                    {metric.label}
                  </option>
                ))}
              </select>
            </Field>
            <Field label="Comparison" htmlFor={`${rule.id}-op`}>
              <select
                id={`${rule.id}-op`}
                className="input cursor-pointer"
                value={when.op}
                onChange={(event) =>
                  onChange({ when: { ...when, op: event.target.value as MetricCondition['op'] } })
                }
              >
                {OPS.map((op) => (
                  <option key={op.value} value={op.value}>
                    {op.label}
                  </option>
                ))}
              </select>
            </Field>
            <Field label="Value" htmlFor={`${rule.id}-value`}>
              <input
                id={`${rule.id}-value`}
                className="input"
                type="number"
                step="any"
                value={when.value}
                onChange={(event) =>
                  onChange({ when: { ...when, value: Number(event.target.value) || 0 } })
                }
              />
            </Field>
          </>
        )}

        <Field label="Then" htmlFor={`${rule.id}-action`}>
          <select
            id={`${rule.id}-action`}
            className="input cursor-pointer"
            value={rule.action}
            onChange={(event) => {
              const action = event.target.value as Rule['action']
              onChange({
                action,
                hours: action === 'suspend' ? (rule.hours ?? 24) : null,
                confirm: action === 'suspend' ? (rule.confirm ?? true) : undefined,
                max_tokens: action === 'cap' ? (rule.max_tokens ?? 300) : null,
              })
            }}
          >
            <option value="allow">Allow it</option>
            <option value="flag">Flag the call</option>
            {when.type !== 'groundedness' && (
              <>
                <option value="redact">Remove what was found</option>
                <option value="block">Block the call</option>
                <option value="suspend">Block and suspend the customer</option>
                {knownBeforeSending(when) && <option value="cap">Cap the answer length</option>}
              </>
            )}
          </select>
        </Field>

        {rule.action === 'suspend' && (
          <>
            <Field label="Suspend for, in hours" htmlFor={`${rule.id}-hours`}>
              <input
                id={`${rule.id}-hours`}
                className="input"
                type="number"
                min={1}
                max={720}
                value={rule.hours ?? 24}
                onChange={(event) => onChange({ hours: clamp(event.target.value, 1, 720, 24) })}
              />
            </Field>
            <fieldset className="flex flex-col gap-2 sm:col-span-2">
              <legend className="mb-1 text-[13px] font-medium">Who suspends</legend>
              <label className="flex cursor-pointer items-start gap-2 text-[13px]">
                <input
                  type="radio"
                  name={`${rule.id}-confirm`}
                  className="mt-0.5"
                  checked={rule.confirm !== false}
                  onChange={() => onChange({ confirm: true })}
                />
                <span>
                  A person confirms it (recommended)
                  <span className="block text-xs text-ink-3">
                    Reaching the count proposes a suspension in the review queue. Support, an Admin
                    or the Owner confirms or dismisses it; until then the customer can keep writing.
                  </span>
                </span>
              </label>
              <label className="flex cursor-pointer items-start gap-2 text-[13px]">
                <input
                  type="radio"
                  name={`${rule.id}-confirm`}
                  className="mt-0.5"
                  checked={rule.confirm === false}
                  onChange={() => onChange({ confirm: false })}
                />
                <span>
                  Suspend automatically
                  <span className="block text-xs text-ink-3">
                    The customer is locked out the moment the count is reached, with nobody
                    checking first.
                  </span>
                </span>
              </label>
              {rule.confirm === false && (
                <p role="note" className="rounded-lg border border-warn-line bg-warn-bg px-3 py-2 text-xs text-warn">
                  Angry but ordinary complaints can read as an attack: 8 of 100 measured complaints
                  crossed the blocking line. With automatic suspension, three of them in a day lock
                  a complaining customer out.
                </p>
              )}
            </fieldset>
          </>
        )}
        {rule.action === 'cap' && (
          <Field label="Longest answer, in tokens" htmlFor={`${rule.id}-cap`}>
            <input
              id={`${rule.id}-cap`}
              className="input"
              type="number"
              min={1}
              max={100000}
              value={rule.max_tokens ?? 300}
              onChange={(event) => onChange({ max_tokens: clamp(event.target.value, 1, 100000, 300) })}
            />
          </Field>
        )}
      </div>

      {rule.action !== 'allow' && rule.action !== 'flag' && rule.action !== 'cap' && (
        <Field
          label="What the customer is told"
          htmlFor={`${rule.id}-message`}
          hint="The only part of this rule that leaves Sentrara."
        >
          <input
            id={`${rule.id}-message`}
            className="input"
            maxLength={300}
            value={rule.customer_message ?? ''}
            onChange={(event) => onChange({ customer_message: event.target.value })}
          />
        </Field>
      )}

      <Exceptions rule={rule} onChange={onChange} />

      {rule.action === 'block' && readsAnswer && (
        <p className="text-xs text-ink-2">
          On a complete answer the customer gets this message instead. On a streamed answer the
          stream stops here; what was already shown stays.
        </p>
      )}
    </div>
  )
}

function clamp(raw: string, low: number, high: number, fallback: number): number {
  const value = Math.round(Number(raw))
  return Number.isFinite(value) && value > 0 ? Math.min(high, Math.max(low, value)) : fallback
}

/** A cap is set on the request, so its condition must be known before sending. */
function knownBeforeSending(when: Rule['when']): boolean {
  if (when.type === 'always' || when.type === 'history') return true
  if (when.type === 'signal' || when.type === 'partially_checked') return when.where === 'prompt'
  return false
}

function listOf(text: string): string[] {
  return text
    .split(',')
    .map((part) => part.trim())
    .filter(Boolean)
}

/** Models and customers a rule leaves alone. Kept as typed until focus leaves. */
function Exceptions({ rule, onChange }: { rule: Rule; onChange: (patch: Partial<Rule>) => void }) {
  const unless = rule.unless ?? {}
  const [models, setModels] = useState((unless.models ?? []).join(', '))
  const [customers, setCustomers] = useState((unless.customers ?? []).join(', '))
  const [open, setOpen] = useState(Boolean(unless.models?.length || unless.customers?.length))

  function commit(patch: { models?: string[]; customers?: string[] }) {
    const next = { ...unless, ...patch }
    if (!next.models?.length) delete next.models
    if (!next.customers?.length) delete next.customers
    onChange({ unless: Object.keys(next).length ? next : null })
  }

  if (!open) {
    return (
      <button type="button" className="btn btn-sm btn-ghost self-start" onClick={() => setOpen(true)}>
        Add exceptions
      </button>
    )
  }
  return (
    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
      <Field label="Except these models" htmlFor={`${rule.id}-models`} hint="Comma separated.">
        <input
          id={`${rule.id}-models`}
          className="input font-mono text-[13px]"
          value={models}
          onChange={(event) => setModels(event.target.value)}
          onBlur={() => commit({ models: listOf(models) })}
          placeholder="openai/gpt-oss-120b"
        />
      </Field>
      <Field label="Except these customer ids" htmlFor={`${rule.id}-customers`} hint="Your own ids, comma separated.">
        <input
          id={`${rule.id}-customers`}
          className="input font-mono text-[13px]"
          value={customers}
          onChange={(event) => setCustomers(event.target.value)}
          onBlur={() => commit({ customers: listOf(customers) })}
          placeholder="cust-1001"
        />
      </Field>
    </div>
  )
}

function PreviewPanel({ preview, busy }: { preview: Preview | null; busy: boolean }) {
  return (
    <Panel
      title="If this had been enforcing"
      description={`Replayed against the last ${PREVIEW_DAYS} days`}
      action={busy ? <Spinner label="Recalculating" /> : undefined}
    >
      {!preview ? (
        <Loading label="Replaying" />
      ) : preview.examined === 0 ? (
        <p className="text-sm text-ink-2">
          No calls in the last {PREVIEW_DAYS} days, so there is nothing to replay this against yet.
        </p>
      ) : (
        <div className="flex flex-col gap-4">
          <div>
            <div className="font-mono text-3xl font-semibold tabular">
              {count(preview.would_block + preview.would_flag)}
              <span className="text-lg font-normal text-ink-3"> / {count(preview.examined)}</span>
            </div>
            <div className="text-xs text-ink-3">calls this rule would have touched</div>
          </div>

          <SplitBar
            blocked={preview.would_block}
            flagged={preview.would_flag}
            clean={preview.unaffected}
          />

          <div className="flex flex-wrap gap-2">
            <span className="chip border-bad-line bg-bad-bg text-bad">
              {count(preview.would_block)} blocked
            </span>
            <span className="chip border-warn-line bg-warn-bg text-warn">
              {count(preview.would_flag)} flagged
            </span>
            <span className="chip border-line bg-panel-2 text-ink-2">
              {count(preview.unaffected)} untouched
            </span>
          </div>

          {preview.by_rule.length > 0 && (
            <div className="flex flex-col gap-1.5">
              <span className="text-[11px] font-semibold tracking-[0.06em] text-ink-3 uppercase">
                Per rule
              </span>
              {preview.by_rule.map((row) => (
                <div key={row.rule_id} className="flex items-baseline justify-between gap-3">
                  <span className="truncate font-mono text-xs">{row.rule_id}</span>
                  <span className="shrink-0 text-xs text-ink-2">
                    {count(row.calls)}, {(row.share * 100).toFixed(1)}%
                  </span>
                </div>
              ))}
            </div>
          )}

          {preview.samples.length > 0 && (
            <div className="flex flex-col gap-1">
              <span className="text-[11px] font-semibold tracking-[0.06em] text-ink-3 uppercase">
                Go and read one
              </span>
              {preview.samples.slice(0, 5).map((sample) => (
                <Link
                  key={sample.call_id}
                  to={`/app/a/${sample.application_id}/calls/${sample.call_id}`}
                  className="flex items-baseline justify-between gap-3 rounded px-1 py-0.5 text-xs transition-colors duration-150 hover:bg-panel-2"
                >
                  <span className="font-mono underline underline-offset-4">
                    {sample.call_id.slice(0, 8)}
                  </span>
                  <span className="shrink-0 text-ink-3">{ago(sample.created_at)}</span>
                </Link>
              ))}
            </div>
          )}

          {preview.truncated && (
            <p className="text-xs text-ink-3">Only the most recent 5,000 calls were replayed.</p>
          )}
        </div>
      )}
    </Panel>
  )
}
