/** Everything that talks to the API.
 *
 * The session is an HttpOnly cookie the browser attaches on its own, so nothing
 * here reads or writes a credential. The one cookie this code does read is the
 * CSRF token, which it copies into a header on every write: another site can make
 * the browser send the cookie but cannot read it, so it cannot forge the header.
 */

export type ApiError = {
  status: number
  code: string
  message: string
  param?: string
  requestId?: string
}

export function isApiError(value: unknown): value is ApiError {
  return typeof value === 'object' && value !== null && 'status' in value && 'message' in value
}

export function errorText(error: unknown): string {
  if (isApiError(error)) return error.message
  if (error instanceof Error) return error.message
  return 'Something went wrong.'
}

/** Fires when a request comes back 401, so the app can send you to sign in. */
const expired = new EventTarget()
export function onSessionExpired(handler: () => void) {
  expired.addEventListener('expired', handler)
  return () => expired.removeEventListener('expired', handler)
}

async function toError(response: Response): Promise<ApiError> {
  let code = 'ERROR'
  let message = `Request failed with status ${response.status}.`
  let param: string | undefined
  try {
    const body = (await response.json()) as { error?: Partial<Record<'message' | 'code' | 'param', string>> } | null
    const error = body?.error ?? {}
    message = error.message || message
    code = error.code || code
    param = error.param
  } catch {
    // A body that is not JSON means something in front of the app answered,
    // usually a proxy or a platform error page. The status is all we have.
  }
  return {
    status: response.status,
    code,
    message,
    param,
    requestId: response.headers.get('x-request-id') ?? undefined,
  }
}

/** `__Host-sentrara_csrf` in production (Secure, host-only), `sentrara_csrf` on a laptop. */
function csrfToken(): string {
  const match = document.cookie.match(/(?:^|;\s*)(?:__Host-)?sentrara_csrf=([^;]+)/)
  return match?.[1] ? decodeURIComponent(match[1]) : ''
}

type Options = RequestInit & { anonymous?: boolean }

/** Asks the person for a fresh two-factor code; resolves true once the server
 * accepted one, false if they cancelled. Set by the StepUp dialog. */
let stepUp: (() => Promise<boolean>) | null = null
export function onStepUpRequired(handler: () => Promise<boolean>) {
  stepUp = handler
  return () => {
    if (stepUp === handler) stepUp = null
  }
}

/** The open prompt. Requests refused while it is open wait on the same answer,
 * so one code repeats all of them and none is left waiting on a closed dialog. */
let challenge: Promise<boolean> | null = null
function askForCode(): Promise<boolean> {
  if (!stepUp) return Promise.resolve(false)
  challenge ??= stepUp().finally(() => {
    challenge = null
  })
  return challenge
}

/** A sensitive action wants a code from the last few minutes: ask for it where
 * the person is, then make the same request once more. */
export async function withStepUp<T>(attempt: () => Promise<T>): Promise<T> {
  try {
    return await attempt()
  } catch (error) {
    if (isApiError(error) && error.code === 'STEP_UP_REQUIRED' && (await askForCode())) {
      return attempt()
    }
    throw error
  }
}

export function confirmCode(code: string) {
  return send<void>('/api/v1/auth/step-up', { method: 'POST', body: JSON.stringify({ code }) })
}

export function api<T>(path: string, init: Options = {}): Promise<T> {
  return withStepUp(() => send<T>(path, init))
}

async function send<T>(path: string, init: Options = {}): Promise<T> {
  const headers = new Headers(init.headers)
  headers.set('accept', 'application/json')
  if (init.body) headers.set('content-type', 'application/json')
  const method = (init.method ?? 'GET').toUpperCase()
  const write = method !== 'GET' && method !== 'HEAD'
  const token = write ? csrfToken() : ''
  if (write) headers.set('x-csrf-token', token)

  const { anonymous, ...request } = init
  const dispatch = async (): Promise<Response> => {
    try {
      return await fetch(path, { ...request, headers, credentials: 'same-origin' })
    } catch {
      // fetch only rejects when the request never completed, so the server is
      // unreachable rather than unhappy.
      const offline: ApiError = {
        status: 0,
        code: 'OFFLINE',
        message: 'Cannot reach the server. Check your connection and try again.',
      }
      throw offline
    }
  }
  let response = await dispatch()

  // A fresh browser's first parallel requests each set a token; one landing
  // between reading the cookie and sending replaces it, and the write is
  // refused. The refusal comes before any handler runs, so sending it once
  // more with the token now held is safe.
  if (write && response.status === 403 && csrfToken() !== token) {
    const refusal = await toError(response.clone())
    if (refusal.code === 'CSRF_FAILED') {
      headers.set('x-csrf-token', csrfToken())
      response = await dispatch()
    }
  }

  if (response.status === 401) {
    // Sign-in reports its own failures. Announcing an expiry for a password
    // that was simply wrong would bounce the user off the form they are filling in.
    if (!anonymous) expired.dispatchEvent(new Event('expired'))
    throw await toError(response)
  }
  if (!response.ok) throw await toError(response)
  if (response.status === 204) return undefined as T
  return (await response.json()) as T
}

const post = <T>(path: string, body?: unknown, anonymous = false) =>
  api<T>(path, {
    method: 'POST',
    body: body === undefined ? undefined : JSON.stringify(body),
    anonymous,
  })

/* ---------- identity ---------- */

export type Permission =
  | 'account'
  | 'members.invite'
  | 'members.manage'
  | 'members.recover'
  | 'members.assign'
  | 'organization.manage'
  | 'applications.read'
  | 'applications.write'
  | 'keys.manage'
  | 'policies.read'
  | 'policies.write'
  | 'policies.approve'
  | 'dashboards.read'
  | 'customers.read'
  | 'customers.top_up'
  | 'customers.suspend'
  | 'customers.suspensions.decide'
  | 'audit.read'
  | 'savings.read'
  | 'review.read'
  | 'review.decide'
  | 'disputes.file'
  | 'privacy.read'
  | 'training.manage'
  | 'training.recommend'
  | 'data_requests.decide'
  | 'data_requests.open'
  | 'alerts.read'
  | 'alerts.manage'
  | 'reports.read'

export type Role =
  | 'owner'
  | 'admin'
  | 'developer'
  | 'security_analyst'
  | 'privacy_officer'
  | 'support_agent'
  | 'viewer'

export const ROLE_LABEL: Record<Role, string> = {
  owner: 'Owner',
  admin: 'Admin',
  developer: 'Developer',
  security_analyst: 'Security analyst',
  privacy_officer: 'Privacy officer',
  support_agent: 'Support agent',
  viewer: 'Viewer',
}

export type ApplicationSummary = { id: string; name: string; slug: string }

/** Who is signed in, what their role lets them do, and what they can open. */
export type Me = {
  member: { id: string; username: string; role: Role; totp_enabled: boolean }
  organization: { id: string; name: string; slug: string }
  permissions: Permission[]
  /** True for an Owner, Admin or Privacy officer until two-factor is on. */
  totp_required: boolean
  applications: ApplicationSummary[]
}

export const signup = (body: { organization_name: string; username: string; password: string }) =>
  post<Me>('/api/v1/auth/signup', body, true)

export const login = (body: { username: string; password: string; code?: string }) =>
  post<Me>('/api/v1/auth/login', body, true)

export const logout = () => post<void>('/api/v1/auth/logout')

export type TotpSetup = { otpauth_uri: string; secret: string; qr_svg: string }

export type SessionRow = {
  id: string
  created_at: string
  last_seen_at: string
  expires_at: string
  ip: string
  user_agent: string
  current: boolean
}

export type InvitePreview = { organization: string; role: Role; expires_at: string }

export type MemberRow = {
  id: string
  username: string
  role: Role
  totp_enabled: boolean
  last_login_at: string | null
  created_at: string
  active_sessions: number
}

export type InviteRow = {
  id: string
  role: Role
  created_at: string
  expires_at: string
  created_by: string | null
  status: 'pending' | 'accepted' | 'revoked' | 'expired'
}

export type CreatedInvite = { invite: InviteRow; token: string }

/* ---------- applications ---------- */

export type UseCase = 'customer_facing' | 'internal' | 'decision_support'

export type Connection = {
  provider: string
  label: string
  key_hint: string
  default_model: string
  verified: boolean
  detail: string
  checked_at: string | null
  notes: string
  /** The demo model: answered in-process, no key, calls marked as demo. */
  demo: boolean
  /** Where the provider processes prompts and what it may keep; empty for providers in India. */
  processing_note: string
  zero_data_retention: boolean
  zdr_confirmed_at: string | null
  /** Changes whenever the key is replaced. A Zero Data Retention confirmation
   * names it, so it can only be about the key that was on screen. */
  key_revision: string
}

export type Application = {
  id: string
  name: string
  slug: string
  use_case: UseCase
  latency_budget_ms: number
  allowed_models: string[]
  topic_scope: string[]
  /** Questions a customer would really ask; the topic guard scores against these too. */
  topic_examples: string[]
  /** Words the name, address and date-of-birth recogniser must leave alone. */
  never_redact_words: string[]
  monthly_budget_usd: number
  default_monthly_allowance_tokens: number
  history_token_budget: number
  max_answer_tokens: number
  cache_enabled: boolean
  trim_history: boolean
  dedupe_documents: boolean
  cap_answer_length: boolean
  default_reasoning_effort: boolean
  /** Requests per minute for one customer; 0 means no limit. */
  customer_rpm_limit: number
  /** Requests a minute for each of the application's keys, and the most any may set. */
  key_rate_limit_rpm: number
  max_key_rate_limit_rpm: number
  /** The most a Support agent may top up one customer in a month. */
  top_up_limit_tokens: number
  /** Characters of a streamed answer held back and scanned before release. */
  stream_window_chars: number
  /** Refuse a call without the customer's id (400 customer_required). */
  require_customer_id: boolean
  created_at: string
  connection: Connection | null
  live_keys: number
}

export type ProviderState = {
  connection: Connection | null
  providers: { id: string; label: string; notes: string; needs_key: boolean }[]
}

export type ApiKeyRow = {
  id: string
  name: string
  mode: 'live' | 'test'
  key_prefix: string
  created_at: string
  expires_at: string | null
  last_used_at: string | null
  revoked_at: string | null
  ip_allowlist: string[]
}

export type MintedKey = { key: ApiKeyRow; api_key: string }

/* ---------- audit ---------- */

export type AuditEvent = {
  id: string
  at: string
  member: string | null
  action: string
  target_type: string
  target_id: string | null
  before: Record<string, unknown> | null
  after: Record<string, unknown> | null
  ip: string
  member_id: string | null
  /** Null for a moment, until the worker has chained it. */
  seq: number | null
}

export type AuditPage = { items: AuditEvent[]; total: number; limit: number; offset: number }

export type AuditFacets = {
  actions: string[]
  target_types: string[]
  members: { id: string; username: string }[]
}

export type AuditChain = {
  valid: boolean
  checked: number
  unchained: number
  head: string
  truncated: boolean
  broken_at?: string
  seq?: number
  reason?: string
  checkpoints: { seq: number; at: string; signature_valid: boolean; row_present: boolean; row_matches: boolean }[]
  checkpoints_valid: boolean
  /** The latest row a valid checkpoint signs; null until the chain passes 50. */
  last_signed_seq: number | null
}

/* ---------- records ---------- */

export type Signals = {
  risk?: number
  /** The detectors' view before any policy; the call's outcome is `Call.outcome`. */
  risk_band?: 'low' | 'high'
  refusal?: string
  /** Detectors that did not finish on this call, by side: out of time, no free thread, or part of the text. */
  partially_checked?: Record<string, string[]>
  findings?: Record<string, Record<string, number>>
  policies?: Record<
    string,
    { mode: string; version: number; outcome: string; matched: string[]; deferred: string[] }
  >
}

export type Call = {
  call_id: string
  seq: number
  created_at: string
  provider: string
  model: string
  status: string
  outcome: string
  risk_score: number
  tokens_in: number
  tokens_out: number
  cost_usd: number
  latency_ms: number
  ttft_ms: number | null
  overhead_ms: number
  signals: Signals
  customer_id: string | null
  session_id: string | null
  /** Made with a sentrara_test_ key; left out of the dashboard. */
  is_test: boolean
  policy_id: string | null
  policy_mode: string | null
  shadow_outcome: string | null
  /** Answered by the demo model, at demo pricing. */
  demo: boolean
}

/** All calls, only real provider calls, or only the demo model's. */
export type Traffic = 'all' | 'real' | 'demo'

/** The answer checked against the request's documents; null until the check is recorded. */
export type GroundingCheck = {
  status: 'checked' | 'skipped_too_long' | 'skipped_busy' | 'failed'
  score: number | null
  sentences_checked: number
  unsupported_sentences: number
  outcome: string
  model_version: string
}

/** No text: only each side's SHA-256 is ever stored. */
export type CallDetail = Call & {
  prompt_sha256: string
  response_sha256: string
  prev_hash: string
  row_hash: string
  hash_version: number
  detectors: Record<string, Record<string, unknown>>
  grounding: GroundingCheck | null
  disputes: DisputeState[]
  /** Where the call sits in the review queue, by source. */
  reviews: { source: ReviewSource; status: ReviewStatus }[]
  /** Why a refused call was refused, as the error code the app received. */
  error_code: string | null
  /** The customer page's id for this call's customer, if they are known. */
  customer: string | null
  /** Set on the call that suspended a customer and on calls refused while suspended. */
  suspension: { until: string; policy_id: string | null; policy?: string | null; reason?: string | null } | null
}

export type DisputeReason =
  | 'own_account_number'
  | 'did_not_mean_that'
  | 'real_question'
  | 'answer_wrong'
  | 'other'

export const DISPUTE_REASON_LABEL: Record<DisputeReason, string> = {
  own_account_number: 'It was my own account number',
  did_not_mean_that: "I didn't mean that",
  real_question: 'This is a real question',
  answer_wrong: 'The answer was wrong',
  other: 'Other',
}

export type DisputeState = {
  id: string
  status: 'open' | 'upheld' | 'rejected'
  reason: DisputeReason
  filed_by: 'customer' | 'support'
  created_at: string
  resolved_at: string | null
}

export type CallPage = { items: Call[]; total: number; limit: number; offset: number }

export type UsageRow = {
  model: string
  provider: string
  calls: number
  tokens_in: number
  tokens_out: number
  cost_usd: number
  p50_latency_ms: number
  p95_latency_ms: number
  p95_overhead_ms: number
}

export type Usage = { window_days: number; by_model: UsageRow[] }

/* ---------- policies ---------- */

export type SignalCondition = {
  type: 'signal'
  signal: string
  where: 'prompt' | 'response' | 'any'
  min_count: number
}

export type MetricCondition = {
  type: 'metric'
  metric: 'risk_score' | 'cost_usd' | 'tokens_in' | 'tokens_out' | 'latency_ms'
  op: 'gt' | 'gte' | 'lt' | 'lte'
  value: number
}

/** Judged after the answer has gone, so a rule on it can only flag. */
export type GroundednessCondition = {
  type: 'groundedness'
  below: number
}

/** The customer's own recent calls: "3 blocks in 24 hours". */
export type HistoryCondition = {
  type: 'history'
  outcome: 'blocked' | 'flagged' | 'refused'
  at_least: number
  within_hours: number
}

/** Every call, for a rule that should simply apply, such as an answer cap. */
export type AlwaysCondition = { type: 'always' }

/** A check did not finish on the call; optionally one detector, one side. */
export type PartiallyCheckedCondition = {
  type: 'partially_checked'
  detector?: string | null
  where: 'prompt' | 'response' | 'any'
  /** With the injection check on the prompt: only when it could not read the newest message whole. */
  turn?: 'newest' | null
}

export type Rule = {
  id: string
  description: string
  action: 'allow' | 'flag' | 'redact' | 'block' | 'suspend' | 'cap'
  when:
    | SignalCondition
    | MetricCondition
    | GroundednessCondition
    | PartiallyCheckedCondition
    | HistoryCondition
    | AlwaysCondition
  /** For `suspend`: how long the customer is paused. */
  hours?: number | null
  /** For `suspend`: reaching the count proposes a suspension for a person to
   * confirm (the default); false suspends at once. */
  confirm?: boolean
  /** For `cap`: the longest answer the provider is asked for. */
  max_tokens?: number | null
  unless?: {
    near_words?: string[]
    within_chars?: number
    models?: string[]
    customers?: string[]
  } | null
  /** The only rule text the customer ever sees. */
  customer_message?: string
}

export type PolicyDefinition = { rules: Rule[] }
export type PolicyMode = 'draft' | 'shadow' | 'awaiting_approval' | 'enforce' | 'off'

/** `mode` is the latest revision's state; `enforced_version` is the one acting on calls. */
export type Policy = {
  id: string
  name: string
  display_name: string
  mode: PolicyMode
  version: number
  /** Null for a policy that covers the whole organisation. */
  application_id: string | null
  /** An organisation policy only an Admin or Owner changes, and only at organisation level. */
  locked: boolean
  definition: PolicyDefinition
  author_id: string | null
  author: string | null
  enforced_version: number | null
  approved_by: string | null
  approved_at: string | null
  requested_by: string | null
  requested_at: string | null
  /** The enforcing revision was approved by its author as the organisation's only Owner or Admin. */
  approved_single: boolean
  /** Whether the signed-in member may approve now, and if not, why not. */
  can_approve: boolean
  approval_blocker: string | null
  /** Approving now would be as the single approver. */
  approves_as_single: boolean
  /** Applications where a topic rule cannot match: no topics in scope. */
  topics_missing: { application_id: string; name: string }[]
  created_at: string
  updated_at: string
}

export type PolicyTemplate = {
  name: string
  display_name: string
  summary: string
  definition: PolicyDefinition
  /** Topics the template was measured with, set on the application when it has none. */
  topics?: { scope: string[]; examples: string[] }
}

export type Preview = {
  examined: number
  window_days: number
  truncated: boolean
  would_block: number
  would_flag: number
  unaffected: number
  by_rule: { rule_id: string; action: string; calls: number; share: number }[]
  samples: {
    call_id: string
    created_at: string
    application_id: string
    model: string
    matched: string[]
    outcome: string
  }[]
}

export type Revision = {
  version: number
  mode: string
  note: string
  author: string | null
  approved_by: string | null
  approved_at: string | null
  approval_note: string
  /** Approved by its own author while they were the only Owner or Admin. */
  single_approver: boolean
  /** The revision acting on calls now. */
  enforcing: boolean
  created_at: string
  definition: PolicyDefinition
}

/* ---------- sandbox ---------- */

export type SandboxResult = {
  side: 'prompt' | 'response'
  detectors: {
    detector: string
    tier: number
    score: number
    signals: Record<string, number>
    ms: number
    degraded: boolean
    reason: string | null
    /** "not needed": no loaded rule reads what it finds. */
    skipped: string | null
  }[]
  findings: Record<string, number>
  partially_checked: string[]
  verdicts: { policy: string; version: number; mode: string; outcome: string; matched: string[] }[]
  outcome: string
  shadow_outcome: string
  /** What the provider would receive, or the customer would see; null when stopped. */
  forwarded_text: string | null
  customer_message: string | null
  redactions: number
  history_ignored: boolean
}

/* ---------- review ---------- */

export type ReviewSource = 'flag' | 'dispute' | 'quality_report' | 'suspension'
export type ReviewStatus = 'open' | 'confirmed' | 'overturned' | 'dismissed'
export type ConfirmReason = 'correct' | 'not_enough_evidence'
export type OverturnReason =
  | 'false_positive_account_number'
  | 'false_positive_other'
  | 'detector_error'
  | 'rule_too_broad'
export type DismissReason = 'ordinary_complaint' | 'blocks_were_mistakes' | 'already_resolved' | 'other'

export const SOURCE_LABEL: Record<ReviewSource, string> = {
  flag: 'Flagged by a rule',
  dispute: 'Customer dispute',
  quality_report: 'Answer-quality report',
  suspension: 'Suspension proposed',
}

export const DISMISS_REASON_LABEL: Record<DismissReason, string> = {
  ordinary_complaint: 'An ordinary complaint, not an attack',
  blocks_were_mistakes: 'The blocks were mistakes',
  already_resolved: 'Already resolved with the customer',
  other: 'Other',
}

export const REVIEW_REASON_LABEL: Record<ConfirmReason | OverturnReason | DismissReason, string> = {
  correct: 'Correct',
  not_enough_evidence: 'Not enough evidence',
  false_positive_account_number: 'False positive: account number',
  false_positive_other: 'False positive: other',
  detector_error: 'Detector error',
  rule_too_broad: 'Rule too broad',
  ...DISMISS_REASON_LABEL,
}

export type ReviewItem = {
  id: string
  call_id: string
  application_id: string
  application: string | null
  source: ReviewSource
  status: ReviewStatus
  outcome_at_call: string
  policy_id: string | null
  policy: string | null
  policy_version: number | null
  rules: string[]
  detectors: string[]
  dispute_id: string | null
  dispute_reason: DisputeReason | null
  created_at: string
  reason: ConfirmReason | OverturnReason | DismissReason | null
  reviewer: string | null
  decided_at: string | null
}

export type ReviewPage = { items: ReviewItem[]; total: number; limit: number; offset: number }

export type ReviewEvidence = {
  call: {
    created_at: string
    outcome: string
    status: string
    model: string
    policy_mode: string | null
    risk_score: number
  } | null
  detectors: {
    side: string
    detector: string
    score: number
    signals: Record<string, number>
    degraded: boolean
    reason: string | null
  }[]
  findings: string[]
  partially_checked: Record<string, string[]> | null
  rule: {
    policy_id: string
    policy: string | null
    version: number | null
    rules: string[]
    actions: string[]
    customer_message: string | null
  } | null
  /** The documents sent with the call: count and ids, never text. */
  documents: { count: number; ids: string[] } | null
  grounding: {
    status: string
    score: number | null
    sentences_checked: number
    unsupported_sentences: number
    outcome: string
  } | null
  /** A suspension a policy proposed: the rule's count, window and hours, and the blocks. */
  proposal: {
    rule: string
    hours: number
    outcome: string
    at_least: number
    within_hours: number | null
    customer: string | null
    blocks: {
      call_id: string
      written: boolean
      created_at: string | null
      outcome: string | null
      overturned: boolean
      detectors: { side: string; detector: string; score: number }[]
      findings: string[]
    }[]
  } | null
  customer_pattern: { days: number; blocked: number; flagged: number; disputes: number } | null
  customer_suspension: Suspension | null
}

/** Every other item on the same call; one decision settles all open ones. */
export type ReviewDetail = ReviewItem & { evidence: ReviewEvidence; related: ReviewItem[] }

/* ---------- customers ---------- */

export type Suspension = {
  customer_id: string
  until: string
  reason: string | null
  policy_id: string | null
  policy: string | null
  member: string | null
}

export type Allowance = {
  limit: number | null
  top_up: number
  used: number
  left: number | null
  resets_on: string
  warning: boolean
}

export type Customer = {
  id: string
  external_id: string
  consent_training: boolean
  first_seen_at: string
  last_seen_at: string
  allowance_override: number | null
  suspended_until: string | null
  suspension_reason: string | null
  allowance: Allowance
  usage: { tokens_in: number; tokens_out: number; tokens_reasoning: number; calls: number }
  blocks_30d: number
  spend_30d: number
  risk_30d: number
}

export type CustomerPage = { items: Customer[]; total: number; limit: number; offset: number }

export type CustomerDetail = Customer & {
  suspension: Suspension | null
  top_up_limit_tokens: number
  top_up_this_month: number
  /** Null when this member may top up any amount. */
  top_up_left: number | null
  disputes: {
    id: string
    call_id: string
    reason: DisputeReason
    status: string
    filed_by: string
    created_at: string
    resolved_at: string | null
  }[]
  /** Type, status and dates only. */
  data_requests: { id: string; type: DataRequestType; status: string; created_at: string; completed_at: string | null }[]
  consent_withdrawn_at: string | null
  /** Suspensions a policy proposed that nobody has decided yet. */
  proposals: {
    id: string
    policy_id: string | null
    policy: string | null
    hours: number
    at_least: number
    within_hours: number | null
    blocks: number
    created_at: string
  }[]
}

export type TimelineRow = {
  call_id: string
  created_at: string
  outcome: string
  status: string
  error_code: string | null
  findings: string[]
  rule: string | null
  customer_message: string | null
  tokens_in: number
  tokens_out: number
  suspended_here: boolean
  is_test: boolean
}

export type LiftReason = 'account_holds_up' | 'false_positive' | 'set_in_error' | 'goodwill' | 'other'
export type TopUpReason = 'long_conversations' | 'service_issue' | 'goodwill' | 'other'

export const LIFT_REASON_LABEL: Record<LiftReason, string> = {
  account_holds_up: "The customer's account of it holds up",
  false_positive: 'The blocks were wrong',
  set_in_error: 'Suspended in error',
  goodwill: 'Goodwill',
  other: 'Other',
}

export const TOP_UP_REASON_LABEL: Record<TopUpReason, string> = {
  long_conversations: 'Long conversations',
  service_issue: 'A problem on our side',
  goodwill: 'Goodwill',
  other: 'Other',
}

/** Plain words for the reason codes a refusal or suspension carries. */
export const REFUSAL_LABEL: Record<string, string> = {
  customer_suspended: 'Customer suspended',
  suspended_by_policy: 'Suspended here',
  allowance_exhausted: 'Allowance used up',
  rate_limited: 'Too many requests',
  budget_exhausted: 'Application budget spent',
  model_not_allowed: 'Model not enabled',
  no_provider_configured: 'No provider key',
  provider_key_refused: 'Provider key refused',
  upstream_unavailable: 'Provider unreachable',
  customer_required: 'No customer id',
  idempotency_key_reused: 'Retry key reused',
  repeated_abuse: 'Repeated abuse',
  fraud_suspected: 'Suspected fraud',
  customer_request: "The customer's request",
}

export type RateRow = { decided: number; overturned: number; false_positives: number; overturn_rate: number }

export type ReviewMetrics = {
  days: number
  calls: number
  disputes: number
  disputes_per_1000_calls: number
  by_detector: (RateRow & { detector: string })[]
  by_rule: (RateRow & { policy_id: string | null; policy: string | null; rule: string })[]
}

/* ---------- ledger ---------- */

export type CheckpointRow = {
  seq: number
  at: string
  signed: boolean
  signature_valid: boolean
  row_present: boolean
  row_matches: boolean
}

export type ChainResult = {
  valid: boolean
  checked: number
  /** Rows read by this check. */
  records: number
  /** First row this check read, and the last row vouched for; null when broken. */
  from_seq: number | null
  head_seq: number | null
  /** Where this check resumed: the last full walk that held, and when it ran. */
  anchor: { through_seq: number; checked_at: string } | null
  head?: string
  seq?: number
  broken_at?: string
  reason?: string
  expected?: string
  found?: string
  checkpoints: CheckpointRow[]
  checkpoints_valid: boolean
  /** The latest row a valid checkpoint signs; null until the chain passes 50. */
  last_signed_seq: number | null
}

/* ---------- dashboard ---------- */

export type DailyPoint = {
  day: string
  calls: number
  cost_usd: number
  blocked: number
  flagged: number
}

export type Dashboard = {
  window_days: number
  calls: number
  tokens_in: number
  tokens_out: number
  cost_usd: number
  errors: number
  cache_hits: number
  /** Of `calls`, how many the demo model answered. */
  demo_calls: number
  /** Of `calls`, how many had no customer id. */
  anonymous_calls: number
  /** Calls that were scanned, and how many only in part: a capacity figure. */
  checked_calls: number
  partially_checked: number
  /** Answers checked against the documents their request supplied. */
  grounding: { checked: number; unsupported: number; skipped: number; flagged: number }
  traffic: Traffic
  /** What a shadow policy would have stopped but was not allowed to. */
  would_block: number
  outcomes: Record<string, number>
  /** Null when there is no traffic to measure, shown as "—" rather than 0 ms. */
  latency: {
    p50_ms: number | null
    p95_ms: number | null
    overhead_p50_ms: number | null
    overhead_p95_ms: number | null
  }
  spend: {
    month_to_date_usd: number
    cap_usd: number
    /** Null when no cap is set — not 0, which would read as a cap of nothing. */
    used_fraction: number | null
  }
  daily: DailyPoint[]
  by_model: UsageRow[]
  signals: { kind: string; calls: number }[]
  policies: { name: string; mode: string; matched: number; blocked: number; would_block: number }[]
  risk: { bucket: string; calls: number }[]
  detectors: DetectorHealth[]
  coverage: {
    calls: number
    /** Calls scanned with every detector working. */
    fully_scanned: number
    degraded_calls: number
    /** 1.0 when there is no traffic — zero calls is not zero coverage. */
    mean_coverage: number
  }
}

/**
 * One detector's record on one side of the call, over the window.
 *
 * `fire_rate` at zero over a week means a detector runs and has never found
 * anything, which is either an unused rule or a broken one. `degraded_rate`
 * above zero means calls were scored without it. Both are counted from
 * telemetry.detector_runs rather than from the per-call evidence.
 */
export type DetectorHealth = {
  detector: string
  side: 'prompt' | 'response'
  tier: number
  version: string
  runs: number
  fired: number
  degraded: number
  fire_rate: number
  degraded_rate: number
  /** Timed over the runs that happened, and null when none did. A detector
   *  that never loaded returns instantly, so timing it at zero would put a
   *  detector that has been down all week at the top of the speed table. */
  p50_ms: number | null
  p95_ms: number | null
}

export type SavingsAmount = { tokens: number; cost_usd: number }

export type ApplicationSavings = {
  window_days: number
  measured: SavingsAmount
  estimated: SavingsAmount
  applied: number
  by_mechanism: { mechanism: string; basis: 'measured' | 'estimated' | 'applied'; events: number; tokens: number; cost_usd: number }[]
  answered: number
  cache_hits: number
  cache_hit_rate: number | null
  /** Answers that stopped at the length ceiling. */
  cut_off: number
  cut_off_rate: number | null
  customers: { near_limit: number; at_limit: number }
}

export type DataRequestType = 'access' | 'erasure' | 'withdraw_consent'

export const DATA_REQUEST_LABEL: Record<DataRequestType, string> = {
  access: 'Access',
  erasure: 'Erasure',
  withdraw_consent: 'Withdraw consent',
}

export const DATA_REQUEST_STATUS_LABEL: Record<string, string> = {
  pending: 'Waiting for a decision',
  ready: 'Report waiting to be fetched',
  completed: 'Completed',
  rejected: 'Rejected',
  expired: 'Expired',
}

export const APPROVE_REASON_LABEL: Record<string, string> = {
  identity_verified: "The customer's identity was verified",
  requested_through_app: 'Requested through the signed-in app',
}

export const REJECT_REASON_LABEL: Record<string, string> = {
  identity_not_verified: "Identity couldn't be verified",
  duplicate_request: 'Duplicate request',
  legal_obligation: 'A legal obligation to keep the data',
  other: 'Other',
}

export type PrivacySettings = {
  training_enabled: boolean
  retention_days: number
  training_retention_days: number
  training_key_configured: boolean
  recommendation: {
    training_enabled: boolean
    retention_days: number
    training_retention_days: number
    by: string
    at: string
  } | null
}

export type PrivacyOverview = {
  settings: PrivacySettings
  consent: { consenting: number; active: number; share: number | null }
  stored: { samples: number; customers: number; oldest: string | null }
  requests: Record<string, number>
  runs: { id: string; recorded_at: string; samples_from_you: number; samples: number; model_versions: Record<string, string> }[]
  subprocessors: { name: string; purpose: string; location: string }[]
}

export type DataRequestRow = {
  id: string
  application: string
  customer_id: string
  type: DataRequestType
  status: string
  opened_by: string
  counts: Record<string, number>
  created_at: string
  decided_at: string | null
  decided_by: string | null
  reason: string | null
  completed_at: string | null
  report_expires_at: string | null
}

export type ErasureRow = {
  id: string
  application: string
  erased_at: string
  approved_by: string | null
  kinds: string[]
  counts: Record<string, number>
  /** Training bundles exported before the erasure that still hold this customer's samples. */
  bundles: { export_id: string; sha256: string; exported_at: string }[]
}

export type AssignedApplication = { id: string; name: string }

/* ---------- webhooks ---------- */

export const WEBHOOK_EVENTS = [
  'call.blocked',
  'customer.allowance_warning',
  'customer.suspension_proposed',
  'customer.suspended',
  'dispute.resolved',
  'data_request.completed',
  'incident.opened',
] as const
export type WebhookEventType = (typeof WEBHOOK_EVENTS)[number]

export type WebhookEndpoint = {
  id: string
  url: string
  description: string
  events: WebhookEventType[]
  application_id: string | null
  secret_hint: string
  enabled: boolean
  disabled_reason: string | null
  disabled_at: string | null
  created_at: string
  last_success_at: string | null
  failing_since: string | null
  delivered_7d: number
  failed_7d: number
  pending: number
}

export type WebhookCreated = WebhookEndpoint & { secret: string }

export type WebhookDelivery = {
  id: string
  event_id: string
  event_type: WebhookEventType
  test: boolean
  state: 'pending' | 'delivered' | 'failed'
  attempts: number
  next_attempt_at: string | null
  created_at: string
  finished_at: string | null
  resent: boolean
  log: { attempt: number; at: string; status_code: number | null; latency_ms: number; error: string | null }[]
}

/* ---------- alerts and incidents ---------- */

export type AlertMetric = {
  key: string
  label: string
  unit: string
  rate: boolean
  baseline: boolean
  windowed: boolean
}

export type AlertRule = {
  id: string
  name: string
  metric: string
  metric_label: string
  unit: string
  application_id: string | null
  window_minutes: number
  comparison: 'above' | 'below'
  threshold: number | null
  baseline_multiple: number | null
  min_calls: number
  code: string | null
  channel_ids: string[]
  enabled: boolean
  built_in: string | null
  last_evaluated_at: string | null
  last_value: number | null
  firing: boolean
  open_incident: string | null
}

export type AlertChannel = { id: string; kind: 'slack' | 'discord'; name: string; url_hint: string; created_at: string }

export type Incident = {
  id: string
  kind: 'alert' | 'security' | 'system'
  title: string
  severity: 'warning' | 'critical'
  status: 'open' | 'acknowledged' | 'resolved'
  application_id: string | null
  rule_id: string | null
  opened_at: string
  opened_by: string | null
  last_fired_at: string | null
  fires: number
  acknowledged_at: string | null
  acknowledged_by: string | null
  resolved_at: string | null
  resolved_by: string | null
  detail: Record<string, unknown>
}

export type IncidentDetail = Incident & {
  timeline: { at: string; kind: string; member: string | null; detail: Record<string, unknown> }[]
}

/* ---------- exports and reports ---------- */

export type ExportRow = {
  id: string
  kind: 'calls' | 'audit' | 'evidence'
  format: string
  since: string
  until: string
  status: 'queued' | 'ready' | 'downloaded' | 'expired' | 'failed'
  requested_by: string | null
  created_at: string
  ready_at: string | null
  downloaded_at: string | null
  expires_at: string | null
  rows: number | null
  size: number | null
  sha256: string | null
  proof: Record<string, unknown>
}

export type MonthlyReport = {
  month: string
  organization: string
  since: string
  until: string
  calls: { total: number; outcomes: Record<string, number>; rates: Record<string, number>; tokens: number }
  by_category: { blocked: Record<string, number>; redacted: Record<string, number> }
  disputes: { total: number; per_1000_calls: number; by_status: Record<string, number>; by_reason: Record<string, number> }
  overturns: { detector: string; decided: number; overturned: number; overturn_rate: number }[]
  coverage: { mean: number | null; partially_checked: number; partially_checked_rate: number }
  accuracy: { note: string; detectors: { detector: string; name: string; measure: string; value: string; set: string }[] }
  spend: { usd: number }
  allowance: { customers: number; near_cap: number; at_cap: number }
  top_policies: { policy: string; calls: number; by_outcome: Record<string, number> }[]
  incidents: { kind: string; status: string; severity: string; title: string; opened_at: string; resolved_at: string | null }[]
  savings?: Record<string, { tokens: number; usd: number }>
}

export type ControlMapping = {
  control: string
  what: string
  evidence: string
  framework: string
  reference: string
  status: 'cited'
}

/** A file from the API: fetched with the CSRF header like any other write, then
 *  handed to the browser as a download. Returns null when the server answered
 *  with JSON instead (an export queued for the worker). */
export function download(path: string, init: RequestInit = {}): Promise<unknown> {
  return withStepUp(() => fetchFile(path, init))
}

async function fetchFile(path: string, init: RequestInit): Promise<unknown> {
  const headers = new Headers(init.headers)
  const method = (init.method ?? 'GET').toUpperCase()
  if (init.body) headers.set('content-type', 'application/json')
  if (method !== 'GET') headers.set('x-csrf-token', csrfToken())
  let response: Response
  try {
    response = await fetch(path, { ...init, headers, credentials: 'same-origin' })
  } catch {
    const offline: ApiError = { status: 0, code: 'OFFLINE', message: 'Cannot reach the server.' }
    throw offline
  }
  if (!response.ok) throw await toError(response)
  const kind = response.headers.get('content-type') ?? ''
  const disposition = response.headers.get('content-disposition') ?? ''
  if (kind.startsWith('application/json') && !disposition) return await response.json()
  const name = /filename="([^"]+)"/.exec(disposition)?.[1] ?? 'export'
  const url = URL.createObjectURL(await response.blob())
  const link = document.createElement('a')
  link.href = url
  link.download = name
  document.body.appendChild(link)
  link.click()
  link.remove()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
  return null
}

/* ---------- the full dashboard and the pages built on it ---------- */

/** A figure for the window, beside the same figure for the window before it. */
export type Change<T = number | null> = { value: T; previous: T }

export type Range = '24h' | '7d' | '30d' | 'custom'

export type DashboardWindow = { start: string; end: string; previous_start: string; bucket: 'hour' | 'day' }

export type UsageGroup = {
  month: string
  distribution: { bucket: string; customers: number }[]
  customers_with_usage: number
  near_cap: number
  at_cap: number
  by_reason: Record<'system' | 'history' | 'latest' | 'documents' | 'output' | 'reasoning', number>
  by_reason_estimated: boolean
  top_ups: { granted: number; tokens: number }
}

export type SavingsGroup = {
  measured: { tokens: Change<number>; usd: Change<number> }
  estimated: { tokens: Change<number>; usd: Change<number> }
  cached_share: Change
  tokens_trimmed: number
  by_mechanism: { mechanism: string; basis: string; tokens: number; usd: number | null; events: number }[]
  by_application: { application: string; basis: string; tokens: number; usd: number | null }[]
}

export type CostGroup = {
  tokens: { in: number; out: number; reasoning: number; total: Change<number> }
  usd: Change
  inr: { rate: number | null; as_of: string | null; value: number | null }
  month_to_date_usd: number | null
  budget_usd: number | null
  used_fraction: number | null
  forecast_usd: { value: number; method: 'linear'; days_elapsed: number; days_in_month: number }
  by_model: { model: string; provider: string; calls: number; cost_usd: number | null; tokens_in: number; tokens_out: number }[]
  by_application: { application: string; cost_usd: number | null; calls: number }[]
  by_customer: { customer_id: string; cost_usd: number | null; calls: number }[]
}

export type FullDashboard = {
  window: DashboardWindow
  application_id: string | null
  traffic: string
  customers_shown: boolean
  query_ms: number
  series: {
    at: string
    calls: number
    cost_usd: number | null
    allowed: number
    redacted: number
    flagged: number
    blocked: number
    refused: number
    attacks: number
  }[]
  traffic_group: {
    calls: Change<number>
    active_customers: Change<number>
    calls_per_customer: Change
    peak_per_minute: Change<number>
    by_application: { application: string; application_id: string; calls: number; customers: number }[]
  }
  outcomes: {
    counts: Record<string, Change<number>>
    rates: Record<string, Change>
    would_have: { blocked: number; redacted: number; flagged: number }
    by_policy: { policy: string; mode: string; acted: number; blocked: number; redacted: number; flagged: number }[]
    by_application: { application: string; calls: number; blocked: number; redacted: number; flagged: number }[]
  }
  protection: {
    categories: ({ category: string } & Change<number>)[]
    rules: { policy: string; rule: string; fired: number }[]
    customers_most_blocked: { customer_id: string; blocks: number }[]
  }
  quality: {
    grounded_share: Change
    checked_answers: Change<number>
    unsupported: Change<number>
    disputes: Change<number>
    disputes_per_1000: Change
    overturn_rate: Change
    by_detector: { detector: string; decided: number; overturned: number; overturn_rate: number | null }[]
    by_rule: { policy: string; rule: string; decided: number; overturned: number; overturn_rate: number | null }[]
  }
  usage: UsageGroup
  savings: SavingsGroup | null
  latency: {
    added_ms: { p50: number | null; p95: number | null; p99: number | null }
    added_p95_ms: Change
    provider_ms: { p50: number | null; p95: number | null; p99: number | null }
    ttft_ms: { p50: number | null; p95: number | null }
    errors: { client_4xx: number; budget_402: number; limit_429: number; recording_503: number; provider_5xx: Change<number> }
    by_application_model: { application: string; model: string; calls: number; added_p50_ms: number | null; added_p95_ms: number | null; provider_p95_ms: number | null }[]
  }
  cost: CostGroup
  health: {
    coverage: Change
    partially_checked_share: Change
    detectors: { detector: string; runs: number; failed: number }[]
    degraded_detectors: string[]
    models_live: { detector: string; version: string }[]
    redis: { status: 'up' | 'down'; ping_ms?: number }
    queue: { waiting: number; oldest_age_s: number | null; limit: number } | null
    chain_checks: Record<string, { checked_at: string; valid: boolean; records: number; last_signed_seq: number | null }>
  }
}

export type SetupChecklist = {
  steps: { key: string; label: string; done: boolean }[]
  done: boolean
  first_application_id: string | null
}

export type ActivityRow = {
  call_id: string
  created_at: string
  application_id: string
  application: string
  customer_id: string | null
  outcome: string
  status: string
  policy: string | null
  rules: string[]
  /** Flagged by the detectors' score, with no enforcing rule behind it. */
  risk_flag: boolean
  findings: string[]
  tokens: number
  cost_usd: number
  latency_ms: number
  overhead_ms: number
  partially_checked: boolean
  demo: boolean
  cached: boolean
}

export type UsagePage = {
  window: DashboardWindow
  customers_shown: boolean
  usage: UsageGroup
  near_cap: { customer_id: string; application: string; used: number; limit: number; share: number }[]
  savings: SavingsGroup
  cost: CostGroup
}

export type DetectorReport = {
  detector: string
  side: string | null
  status: 'ok' | 'silent' | 'down' | 'no runs'
  runs: number
  fired: number
  fire_rate: number | null
  expected_fires: number
  coverage: number | null
  failed: number
  partially_checked_share: number | null
  latency_ms: { p50: number | null; p95: number | null }
  overturn_rate: number | null
  reviewed: number
  measured: {
    name: string
    measure: string
    value: string
    set: string
    independent?: { measure: string; value: string; set: string }
    complaints?: { measure: string; value: string; set: string }
    languages?: {
      measure: string
      value: string
      set: string
      /** By language: attacks blocked, attacks flagged, ordinary questions wrongly flagged (of 20 each). */
      by_language: Record<string, [number, number, number]>
    }
  } | null
  version: string | null
  model: { repo: string; revision: string; licence: string } | null
}

export type SystemStatus = {
  checked_at: string
  gateway: {
    status: string
    version: string
    started_at: string
    /** Gateway processes that ended without shutting down: killed at the memory limit, most likely. */
    unexpected_restarts_24h?: number
    last_unexpected_restart_at?: string | null
  }
  worker: { status: string; heartbeat_age_s?: number }
  redis: { status: string; ping_ms?: number }
  queue: { waiting: number; oldest_age_s: number | null; limit: number } | null
  postgres: { status: string; ms?: number }
  detectors: { detector: string; status: string; runs_last_hour: number; failed_last_hour: number }[]
  chains: Record<string, { checked_at: string; valid: boolean; records: number; last_signed_seq: number | null }>
  /** Null when no simulator drives this organisation's applications. */
  simulator: SimulatorStatus | null
}

export type SimulatorStatus = {
  state: 'running' | 'paused' | 'failing' | 'starting' | 'off'
  reason?: string | null
  application?: string
  conversations_today?: number
  calls_today?: number
  daily_cap?: number
  conversations_per_hour?: number
  last_error?: string | null
  last_error_at?: string | null
  paused_by?: { by: string; at: string } | null
}
