-- The schema as pg_dump prints it, without partitions, grants or owners:
-- versions/0001_baseline.py adds the partitions, env.py applies app/db/grants.py.

CREATE SCHEMA audit;

CREATE SCHEMA governance;

CREATE SCHEMA identity;

CREATE SCHEMA ledger;

CREATE SCHEMA operations;

CREATE SCHEMA privacy;

CREATE SCHEMA telemetry;

CREATE FUNCTION audit.guard_chained() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
    IF OLD.seq IS NOT NULL AND (
        NEW.id, NEW.organization_id, NEW.seq, NEW.at, NEW.member_id, NEW.action,
        NEW.target_type, NEW.target_id, NEW.before, NEW.after, NEW.ip,
        NEW.prev_hash, NEW.row_hash, NEW.hash_version
    ) IS DISTINCT FROM (
        OLD.id, OLD.organization_id, OLD.seq, OLD.at, OLD.member_id, OLD.action,
        OLD.target_type, OLD.target_id, OLD.before, OLD.after, OLD.ip,
        OLD.prev_hash, OLD.row_hash, OLD.hash_version
    ) THEN
        RAISE EXCEPTION 'a chained audit event can change only its subjects'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END $$;

CREATE FUNCTION ledger.create_month(first_day date) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
    part text := format('call_records_%s', to_char(first_day, 'YYYY_MM'));
BEGIN
    IF first_day <> date_trunc('month', first_day)::date THEN
        RAISE EXCEPTION 'not the first day of a month: %', first_day;
    END IF;
    -- Months ahead are created a few at a time; thousands at once is not maintenance.
    IF first_day > (now() + interval '2 years')::date THEN
        RAISE EXCEPTION 'too far ahead: %', first_day;
    END IF;
    IF to_regclass('ledger.' || part) IS NOT NULL THEN
        RETURN false;
    END IF;
    EXECUTE format(
        'CREATE TABLE ledger.%I PARTITION OF ledger.call_records FOR VALUES FROM (%L) TO (%L)',
        part, first_day, (first_day + interval '1 month')::date
    );
    RETURN true;
END $$;

CREATE FUNCTION ledger.drop_month(part text) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $_$
DECLARE
    bound text;
    lower_bound timestamptz;
    upper_bound timestamptz;
    kept boolean;
BEGIN
    IF part !~ '^call_records_[0-9]{4}_[0-9]{2}$' THEN
        RAISE EXCEPTION 'not a monthly call-record partition: %', part;
    END IF;
    SELECT pg_get_expr(c.relpartbound, c.oid) INTO bound
    FROM pg_inherits i
    JOIN pg_class c ON c.oid = i.inhrelid
    JOIN pg_class p ON p.oid = i.inhparent
    JOIN pg_namespace n ON n.oid = p.relnamespace
    WHERE n.nspname = 'ledger' AND p.relname = 'call_records' AND c.relname = part;
    IF bound IS NULL THEN
        RETURN false;
    END IF;
    lower_bound := substring(bound from 'FROM \(''([^'']+)''\)')::timestamptz;
    upper_bound := substring(bound from 'TO \(''([^'']+)''\)')::timestamptz;
    IF upper_bound > now() THEN
        RAISE EXCEPTION 'partition % is not over yet', part;
    END IF;
    -- The same rule as the worker's, checked again here so the worker's word is not enough.
    SELECT EXISTS (
        SELECT 1
        FROM ledger.call_records r
        JOIN identity.organizations o ON o.id = r.organization_id
        WHERE r.created_at >= lower_bound AND r.created_at < upper_bound
        GROUP BY r.organization_id, o.retention_days
        HAVING o.retention_days = 0
            OR max(r.created_at) >= now() - make_interval(days => o.retention_days)
    ) INTO kept;
    IF kept THEN
        RAISE EXCEPTION 'partition % still holds records inside retention', part;
    END IF;
    EXECUTE format('DROP TABLE ledger.%I', part);
    RETURN true;
END $_$;

CREATE TABLE audit.checkpoints (
    id uuid NOT NULL,
    organization_id uuid NOT NULL,
    at timestamp with time zone DEFAULT now() NOT NULL,
    seq bigint NOT NULL,
    head_hash character varying(64) NOT NULL,
    algorithm character varying(16) DEFAULT 'ed25519'::character varying NOT NULL,
    signature character varying(128)
);

CREATE TABLE audit.events (
    id uuid NOT NULL,
    organization_id uuid NOT NULL,
    member_id uuid,
    action character varying(64) NOT NULL,
    target_type character varying(32) NOT NULL,
    target_id character varying(64),
    before jsonb,
    after jsonb,
    ip character varying(64) DEFAULT ''::character varying NOT NULL,
    at timestamp with time zone DEFAULT now() NOT NULL,
    ingest bigint NOT NULL,
    subjects jsonb,
    seq bigint,
    prev_hash character varying(64),
    row_hash character varying(64),
    hash_version smallint
);

ALTER TABLE audit.events ALTER COLUMN ingest ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME audit.events_ingest_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);

CREATE TABLE governance.disputes (
    id uuid NOT NULL,
    organization_id uuid NOT NULL,
    application_id uuid NOT NULL,
    call_id uuid NOT NULL,
    customer_id character varying(200) NOT NULL,
    reason character varying(32) NOT NULL,
    filed_by character varying(16) NOT NULL,
    filed_by_member uuid,
    status character varying(16) DEFAULT 'open'::character varying NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    resolved_at timestamp with time zone,
    resolution_notified_at timestamp with time zone,
    is_test boolean DEFAULT false NOT NULL,
    demo boolean DEFAULT false NOT NULL,
    CONSTRAINT ck_disputes_filed_by CHECK ((filed_by IN ('customer', 'support'))),
    CONSTRAINT ck_disputes_reason CHECK ((reason IN ('own_account_number', 'did_not_mean_that', 'real_question', 'answer_wrong', 'other'))),
    CONSTRAINT ck_disputes_status CHECK ((status IN ('open', 'upheld', 'rejected')))
);

CREATE TABLE governance.policies (
    id uuid NOT NULL,
    organization_id uuid NOT NULL,
    application_id uuid,
    name character varying(64) NOT NULL,
    display_name character varying(200) NOT NULL,
    mode character varying(24) DEFAULT 'shadow'::character varying NOT NULL,
    definition jsonb NOT NULL,
    version integer DEFAULT 1 NOT NULL,
    locked boolean DEFAULT false NOT NULL,
    author_id uuid,
    approved_by uuid,
    approved_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    enforced_version integer,
    enforced_definition jsonb,
    requested_by uuid,
    requested_at timestamp with time zone,
    CONSTRAINT ck_policies_mode CHECK ((mode IN ('draft', 'shadow', 'awaiting_approval', 'enforce', 'off')))
);

CREATE TABLE governance.policy_revisions (
    id uuid NOT NULL,
    organization_id uuid NOT NULL,
    policy_id uuid NOT NULL,
    version integer NOT NULL,
    mode character varying(24) NOT NULL,
    definition jsonb NOT NULL,
    note text DEFAULT ''::text NOT NULL,
    author_id uuid,
    approved_by uuid,
    approved_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    approval_note text DEFAULT ''::text NOT NULL,
    single_approver boolean DEFAULT false NOT NULL
);

CREATE TABLE governance.review_items (
    id uuid NOT NULL,
    organization_id uuid NOT NULL,
    application_id uuid NOT NULL,
    call_id uuid NOT NULL,
    source character varying(16) NOT NULL,
    status character varying(16) DEFAULT 'open'::character varying NOT NULL,
    dispute_id uuid,
    raised_by uuid,
    customer_id character varying(200),
    outcome_at_call character varying(16) NOT NULL,
    policy_id uuid,
    policy_version integer,
    rules text[] DEFAULT '{}'::text[] NOT NULL,
    detectors text[] DEFAULT '{}'::text[] NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    reason character varying(40),
    reviewer_id uuid,
    decided_at timestamp with time zone,
    is_test boolean DEFAULT false NOT NULL,
    demo boolean DEFAULT false NOT NULL,
    proposal jsonb,
    CONSTRAINT ck_review_items_reason CHECK (((reason IS NULL) OR (reason IN ('correct', 'not_enough_evidence', 'false_positive_account_number', 'false_positive_other', 'detector_error', 'rule_too_broad', 'ordinary_complaint', 'blocks_were_mistakes', 'already_resolved', 'other')))),
    CONSTRAINT ck_review_items_source CHECK ((source IN ('flag', 'dispute', 'quality_report', 'suspension'))),
    CONSTRAINT ck_review_items_status CHECK ((status IN ('open', 'confirmed', 'overturned', 'dismissed')))
);

CREATE TABLE identity.account_locks (
    member_id uuid NOT NULL,
    organization_id uuid NOT NULL,
    window_started_at timestamp with time zone DEFAULT now() NOT NULL,
    failures integer DEFAULT 0 NOT NULL,
    locked_until timestamp with time zone,
    level integer DEFAULT 0 NOT NULL,
    last_locked_at timestamp with time zone,
    hour_started_at timestamp with time zone DEFAULT now() NOT NULL,
    hour_failures integer DEFAULT 0 NOT NULL,
    incident_at timestamp with time zone
);

CREATE TABLE identity.allowance_top_ups (
    id uuid NOT NULL,
    organization_id uuid NOT NULL,
    application_id uuid NOT NULL,
    end_user_id uuid NOT NULL,
    month date NOT NULL,
    tokens integer NOT NULL,
    reason character varying(200) DEFAULT ''::character varying NOT NULL,
    granted_by uuid,
    at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ck_allowance_top_ups_tokens CHECK ((tokens > 0))
);

CREATE TABLE identity.api_keys (
    id uuid NOT NULL,
    organization_id uuid NOT NULL,
    application_id uuid NOT NULL,
    name character varying(200) NOT NULL,
    mode character varying(8) DEFAULT 'live'::character varying NOT NULL,
    key_hash character varying(64) NOT NULL,
    key_prefix character varying(32) NOT NULL,
    expires_at timestamp with time zone,
    ip_allowlist text[] DEFAULT '{}'::text[] NOT NULL,
    last_used_at timestamp with time zone,
    revoked_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ck_api_keys_mode CHECK ((mode IN ('live', 'test')))
);

CREATE TABLE identity.applications (
    id uuid NOT NULL,
    organization_id uuid NOT NULL,
    name character varying(200) NOT NULL,
    slug character varying(64) NOT NULL,
    use_case character varying(24) DEFAULT 'customer_facing'::character varying NOT NULL,
    latency_budget_ms integer DEFAULT 250 NOT NULL,
    allowed_models text[] DEFAULT '{}'::text[] NOT NULL,
    topic_scope text[] DEFAULT '{}'::text[] NOT NULL,
    monthly_budget_usd numeric(10,4) DEFAULT 5 NOT NULL,
    default_monthly_allowance_tokens integer DEFAULT 50000 NOT NULL,
    history_token_budget integer DEFAULT 4000 NOT NULL,
    max_answer_tokens integer DEFAULT 600 NOT NULL,
    cache_enabled boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    customer_rpm_limit integer DEFAULT 60 NOT NULL,
    top_up_limit_tokens integer DEFAULT 10000 NOT NULL,
    stream_window_chars integer DEFAULT 200 NOT NULL,
    trim_history boolean DEFAULT true NOT NULL,
    dedupe_documents boolean DEFAULT true NOT NULL,
    cap_answer_length boolean DEFAULT true NOT NULL,
    default_reasoning_effort boolean DEFAULT true NOT NULL,
    topic_examples text[] DEFAULT '{}'::text[] NOT NULL,
    never_redact_words text[] DEFAULT '{}'::text[] NOT NULL,
    require_customer_id boolean DEFAULT true NOT NULL,
    key_rate_limit_rpm integer DEFAULT 600 NOT NULL,
    CONSTRAINT ck_applications_allowance CHECK ((default_monthly_allowance_tokens >= 0)),
    CONSTRAINT ck_applications_answer CHECK ((max_answer_tokens >= 0)),
    CONSTRAINT ck_applications_budget CHECK ((monthly_budget_usd >= (0)::numeric)),
    CONSTRAINT ck_applications_customer_rpm CHECK ((customer_rpm_limit >= 0)),
    CONSTRAINT ck_applications_history CHECK ((history_token_budget >= 0)),
    CONSTRAINT ck_applications_key_rate CHECK ((key_rate_limit_rpm > 0)),
    CONSTRAINT ck_applications_latency CHECK ((latency_budget_ms > 0)),
    CONSTRAINT ck_applications_stream_window CHECK (((stream_window_chars >= 20) AND (stream_window_chars <= 4000))),
    CONSTRAINT ck_applications_top_up_limit CHECK ((top_up_limit_tokens >= 0)),
    CONSTRAINT ck_applications_use_case CHECK ((use_case IN ('customer_facing', 'internal', 'decision_support')))
);

CREATE TABLE identity.end_users (
    id uuid NOT NULL,
    organization_id uuid NOT NULL,
    application_id uuid NOT NULL,
    external_id character varying(200) NOT NULL,
    consent_training boolean DEFAULT false NOT NULL,
    allowance_override integer,
    suspended_until timestamp with time zone,
    suspension_reason character varying(200),
    first_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    last_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    suspended_by_policy_id uuid,
    suspended_by_member_id uuid,
    history_since jsonb DEFAULT '{}'::jsonb NOT NULL,
    consent_withdrawn_at timestamp with time zone,
    CONSTRAINT ck_end_users_allowance CHECK (((allowance_override IS NULL) OR (allowance_override >= 0)))
);

CREATE TABLE identity.invites (
    id uuid NOT NULL,
    organization_id uuid NOT NULL,
    role character varying(24) NOT NULL,
    token_hash character varying(64) NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    created_by uuid,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    accepted_at timestamp with time zone,
    accepted_by uuid,
    revoked_at timestamp with time zone,
    CONSTRAINT ck_invites_role CHECK ((role IN ('owner', 'admin', 'developer', 'security_analyst', 'privacy_officer', 'support_agent', 'viewer')))
);

CREATE TABLE identity.login_failures (
    member_id uuid NOT NULL,
    ip character varying(64) NOT NULL,
    organization_id uuid NOT NULL,
    failures integer DEFAULT 0 NOT NULL,
    locked_until timestamp with time zone,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE identity.member_applications (
    member_id uuid NOT NULL,
    application_id uuid NOT NULL,
    organization_id uuid NOT NULL,
    assigned_by uuid,
    assigned_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE identity.member_sessions (
    id uuid NOT NULL,
    organization_id uuid NOT NULL,
    member_id uuid NOT NULL,
    token_hash character varying(64) NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    last_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    ip character varying(64) DEFAULT ''::character varying NOT NULL,
    user_agent character varying(400) DEFAULT ''::character varying NOT NULL,
    revoked_at timestamp with time zone,
    stepped_up_at timestamp with time zone
);

CREATE TABLE identity.members (
    id uuid NOT NULL,
    organization_id uuid NOT NULL,
    username character varying(39) NOT NULL,
    password_hash character varying(255) NOT NULL,
    role character varying(24) NOT NULL,
    status character varying(16) DEFAULT 'active'::character varying NOT NULL,
    totp_secret_ciphertext text,
    totp_secret_nonce character varying(64),
    totp_enabled boolean DEFAULT false NOT NULL,
    totp_last_step bigint,
    last_login_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    totp_enforced boolean DEFAULT false NOT NULL,
    CONSTRAINT ck_members_password_hash CHECK (((password_hash)::text <> ''::text)),
    CONSTRAINT ck_members_role CHECK ((role IN ('owner', 'admin', 'developer', 'security_analyst', 'privacy_officer', 'support_agent', 'viewer'))),
    CONSTRAINT ck_members_status CHECK ((status IN ('active', 'removed')))
);

CREATE TABLE identity.organizations (
    id uuid NOT NULL,
    name character varying(200) NOT NULL,
    slug character varying(64) NOT NULL,
    retention_days integer DEFAULT 365 NOT NULL,
    training_enabled boolean DEFAULT false NOT NULL,
    training_retention_days integer DEFAULT 180 NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    privacy_recommendation jsonb,
    inr_per_usd numeric(10,4),
    inr_rate_as_of date,
    CONSTRAINT ck_organizations_retention CHECK ((retention_days >= 0)),
    CONSTRAINT ck_organizations_training_retention CHECK ((training_retention_days >= 0))
);

CREATE TABLE identity.password_resets (
    id uuid NOT NULL,
    organization_id uuid NOT NULL,
    member_id uuid NOT NULL,
    token_hash character varying(64) NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    created_by uuid,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    used_at timestamp with time zone
);

CREATE TABLE identity.provider_connections (
    id uuid NOT NULL,
    organization_id uuid NOT NULL,
    application_id uuid NOT NULL,
    provider character varying(32) NOT NULL,
    base_url character varying(400) DEFAULT ''::character varying NOT NULL,
    default_model character varying(128) DEFAULT ''::character varying NOT NULL,
    ciphertext text NOT NULL,
    nonce character varying(64) NOT NULL,
    key_hint character varying(64) DEFAULT ''::character varying NOT NULL,
    last_check jsonb,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    zero_data_retention boolean DEFAULT false NOT NULL,
    zdr_confirmed_by uuid,
    zdr_confirmed_at timestamp with time zone
);

CREATE TABLE ledger.call_records (
    call_id uuid NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    organization_id uuid NOT NULL,
    application_id uuid NOT NULL,
    api_key_id uuid,
    is_test boolean DEFAULT false NOT NULL,
    seq bigint NOT NULL,
    route character varying(64) DEFAULT 'chat.completions'::character varying NOT NULL,
    provider character varying(32) NOT NULL,
    model character varying(128) NOT NULL,
    status character varying(16) DEFAULT 'ok'::character varying NOT NULL,
    tokens_in integer DEFAULT 0 NOT NULL,
    tokens_out integer DEFAULT 0 NOT NULL,
    cost_usd numeric(14,8) DEFAULT 0 NOT NULL,
    latency_ms numeric(10,2) DEFAULT 0 NOT NULL,
    ttft_ms numeric(10,2),
    overhead_ms numeric(10,2) DEFAULT 0 NOT NULL,
    prompt_sha256 character varying(64) NOT NULL,
    response_sha256 character varying(64) DEFAULT ''::character varying NOT NULL,
    risk_score numeric(5,4) DEFAULT 0 NOT NULL,
    outcome character varying(16) DEFAULT 'allowed'::character varying NOT NULL,
    signals jsonb DEFAULT '{}'::jsonb NOT NULL,
    policy_id uuid,
    policy_mode character varying(16),
    shadow_outcome character varying(16),
    customer_id character varying(200),
    session_id character varying(128),
    idempotency_key character varying(128),
    error_code character varying(64),
    cache_hit boolean DEFAULT false NOT NULL,
    detectors jsonb DEFAULT '{}'::jsonb NOT NULL,
    prev_hash character varying(64) NOT NULL,
    row_hash character varying(64) NOT NULL,
    hash_version integer DEFAULT 2 NOT NULL,
    tokens_reasoning integer DEFAULT 0 NOT NULL,
    redactions integer DEFAULT 0 NOT NULL,
    consent_training boolean DEFAULT false NOT NULL,
    usage_by_reason jsonb DEFAULT '{}'::jsonb NOT NULL,
    finish_reason character varying(32),
    policy_version integer,
    CONSTRAINT ck_call_records_outcome CHECK ((outcome IN ('allowed', 'flagged', 'redacted', 'blocked', 'refused'))),
    CONSTRAINT ck_call_records_status CHECK ((status IN ('ok', 'error', 'blocked', 'refused')))
)
PARTITION BY RANGE (created_at);

CREATE TABLE ledger.chain_trims (
    id uuid NOT NULL,
    organization_id uuid NOT NULL,
    trimmed_at timestamp with time zone DEFAULT now() NOT NULL,
    before_seq bigint NOT NULL,
    prev_hash character varying(64) NOT NULL,
    records integer NOT NULL
);

CREATE TABLE ledger.checkpoints (
    id uuid NOT NULL,
    organization_id uuid NOT NULL,
    at timestamp with time zone DEFAULT now() NOT NULL,
    seq bigint NOT NULL,
    head_hash character varying(64) NOT NULL,
    record_count integer NOT NULL,
    signed boolean DEFAULT false NOT NULL,
    algorithm character varying(16) DEFAULT 'ed25519'::character varying NOT NULL,
    signature character varying(128)
);

CREATE TABLE operations.alert_channels (
    id uuid NOT NULL,
    organization_id uuid NOT NULL,
    kind character varying(16) NOT NULL,
    name character varying(80) NOT NULL,
    url_ciphertext text NOT NULL,
    url_hint character varying(48) NOT NULL,
    created_by uuid,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ck_alert_channels_kind CHECK ((kind IN ('slack', 'discord')))
);

CREATE TABLE operations.alert_rules (
    id uuid NOT NULL,
    organization_id uuid NOT NULL,
    application_id uuid,
    name character varying(120) NOT NULL,
    metric character varying(40) NOT NULL,
    params jsonb NOT NULL,
    window_minutes integer NOT NULL,
    comparison character varying(8) NOT NULL,
    threshold numeric(16,6),
    baseline_multiple numeric(8,3),
    min_calls integer NOT NULL,
    channel_ids uuid[] NOT NULL,
    enabled boolean NOT NULL,
    built_in character varying(32),
    created_by uuid,
    last_evaluated_at timestamp with time zone,
    last_value numeric(20,6),
    last_firing boolean NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ck_alert_rules_comparison CHECK ((comparison IN ('above', 'below'))),
    CONSTRAINT ck_alert_rules_one_bar CHECK (((threshold IS NULL) <> (baseline_multiple IS NULL))),
    CONSTRAINT ck_alert_rules_window CHECK (((window_minutes >= 1) AND (window_minutes <= 1440)))
);

CREATE TABLE operations.chain_checks (
    id uuid NOT NULL,
    organization_id uuid NOT NULL,
    chain character varying(8) NOT NULL,
    checked_at timestamp with time zone DEFAULT now() NOT NULL,
    valid boolean NOT NULL,
    records integer NOT NULL,
    last_signed_seq bigint,
    reason character varying(200),
    CONSTRAINT ck_chain_checks_chain CHECK ((chain IN ('ledger', 'audit')))
);

CREATE TABLE operations.exports (
    id uuid NOT NULL,
    organization_id uuid NOT NULL,
    application_id uuid,
    kind character varying(16) NOT NULL,
    format character varying(8) NOT NULL,
    from_at timestamp with time zone NOT NULL,
    to_at timestamp with time zone NOT NULL,
    status character varying(16) NOT NULL,
    requested_by uuid,
    with_audit boolean NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    ready_at timestamp with time zone,
    downloaded_at timestamp with time zone,
    expires_at timestamp with time zone,
    rows integer,
    size integer,
    sha256 character varying(64),
    filename character varying(120),
    archive bytea,
    proof jsonb NOT NULL,
    error character varying(64),
    CONSTRAINT ck_exports_kind CHECK ((kind IN ('calls', 'audit', 'evidence'))),
    CONSTRAINT ck_exports_status CHECK ((status IN ('queued', 'ready', 'downloaded', 'expired', 'failed')))
);

CREATE TABLE operations.incident_events (
    id uuid NOT NULL,
    organization_id uuid NOT NULL,
    incident_id uuid NOT NULL,
    at timestamp with time zone DEFAULT now() NOT NULL,
    kind character varying(24) NOT NULL,
    member_id uuid,
    detail jsonb NOT NULL
);

CREATE TABLE operations.incidents (
    id uuid NOT NULL,
    organization_id uuid NOT NULL,
    application_id uuid,
    rule_id uuid,
    kind character varying(16) NOT NULL,
    title character varying(200) NOT NULL,
    severity character varying(16) NOT NULL,
    status character varying(16) NOT NULL,
    opened_at timestamp with time zone DEFAULT now() NOT NULL,
    opened_by uuid,
    last_fired_at timestamp with time zone,
    fires integer NOT NULL,
    acknowledged_at timestamp with time zone,
    acknowledged_by uuid,
    resolved_at timestamp with time zone,
    resolved_by uuid,
    detail jsonb NOT NULL,
    CONSTRAINT ck_incidents_kind CHECK ((kind IN ('alert', 'security', 'system'))),
    CONSTRAINT ck_incidents_status CHECK ((status IN ('open', 'acknowledged', 'resolved')))
);

CREATE TABLE operations.webhook_attempts (
    id uuid NOT NULL,
    organization_id uuid NOT NULL,
    delivery_id uuid NOT NULL,
    attempt integer NOT NULL,
    at timestamp with time zone DEFAULT now() NOT NULL,
    status_code integer,
    latency_ms integer NOT NULL,
    error character varying(32)
);

CREATE TABLE operations.webhook_deliveries (
    id uuid NOT NULL,
    organization_id uuid NOT NULL,
    event_id uuid NOT NULL,
    endpoint_id uuid NOT NULL,
    state character varying(16) NOT NULL,
    attempts integer NOT NULL,
    next_attempt_at timestamp with time zone,
    last_status integer,
    last_error character varying(32),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    finished_at timestamp with time zone,
    resent_by uuid,
    CONSTRAINT ck_webhook_deliveries_state CHECK ((state IN ('pending', 'delivered', 'failed')))
);

CREATE TABLE operations.webhook_endpoints (
    id uuid NOT NULL,
    organization_id uuid NOT NULL,
    application_id uuid,
    url character varying(2048) NOT NULL,
    description character varying(200) NOT NULL,
    events text[] NOT NULL,
    secret_ciphertext text NOT NULL,
    secret_hint character varying(24) NOT NULL,
    enabled boolean NOT NULL,
    disabled_reason character varying(64),
    disabled_at timestamp with time zone,
    created_by uuid,
    last_success_at timestamp with time zone,
    failing_since timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE operations.webhook_events (
    id uuid NOT NULL,
    organization_id uuid NOT NULL,
    application_id uuid,
    type character varying(48) NOT NULL,
    is_test boolean NOT NULL,
    customer_id character varying(200),
    payload jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE privacy.data_keys (
    end_user_id uuid NOT NULL,
    organization_id uuid NOT NULL,
    application_id uuid NOT NULL,
    wrapped_key text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE privacy.data_requests (
    id uuid NOT NULL,
    organization_id uuid NOT NULL,
    application_id uuid NOT NULL,
    end_user_id uuid,
    customer_id character varying(200) NOT NULL,
    type character varying(24) NOT NULL,
    status character varying(16) NOT NULL,
    opened_by character varying(16) NOT NULL,
    opened_by_member uuid,
    counts jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    decided_at timestamp with time zone,
    decided_by uuid,
    reason character varying(40),
    completed_at timestamp with time zone,
    report_ciphertext text,
    report_key character varying(16),
    report_expires_at timestamp with time zone,
    delivered_at timestamp with time zone,
    CONSTRAINT ck_data_requests_opened_by CHECK ((opened_by IN ('application', 'support', 'privacy'))),
    CONSTRAINT ck_data_requests_reason CHECK (((reason IS NULL) OR (reason IN ('identity_verified', 'requested_through_app', 'identity_not_verified', 'duplicate_request', 'legal_obligation', 'other')))),
    CONSTRAINT ck_data_requests_status CHECK ((status IN ('pending', 'ready', 'completed', 'rejected', 'expired'))),
    CONSTRAINT ck_data_requests_type CHECK ((type IN ('access', 'erasure', 'withdraw_consent')))
);

CREATE TABLE privacy.erasures (
    id uuid NOT NULL,
    organization_id uuid NOT NULL,
    application_id uuid NOT NULL,
    data_request_id uuid,
    erased_at timestamp with time zone DEFAULT now() NOT NULL,
    approved_by uuid,
    kinds text[] NOT NULL,
    counts jsonb NOT NULL,
    bundles jsonb DEFAULT '[]'::jsonb NOT NULL
);

CREATE TABLE privacy.training_export_customers (
    export_id uuid NOT NULL,
    end_user_id uuid NOT NULL,
    organization_id uuid NOT NULL,
    erased_at timestamp with time zone
);

CREATE TABLE privacy.training_exports (
    id uuid NOT NULL,
    exported_at timestamp with time zone DEFAULT now() NOT NULL,
    bundle_sha256 character varying(64) NOT NULL,
    since timestamp with time zone NOT NULL,
    samples integer NOT NULL
);

CREATE TABLE privacy.training_run_organizations (
    run_id uuid NOT NULL,
    organization_id uuid NOT NULL,
    samples integer NOT NULL
);

CREATE TABLE privacy.training_runs (
    id uuid NOT NULL,
    recorded_at timestamp with time zone DEFAULT now() NOT NULL,
    bundle_sha256 character varying(64) NOT NULL,
    samples integer NOT NULL,
    counts jsonb NOT NULL,
    metrics jsonb NOT NULL,
    model_versions jsonb NOT NULL
);

CREATE TABLE privacy.training_samples (
    id uuid NOT NULL,
    organization_id uuid NOT NULL,
    application_id uuid NOT NULL,
    end_user_id uuid NOT NULL,
    call_id uuid NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    ciphertext text NOT NULL,
    labels jsonb NOT NULL
);

CREATE TABLE telemetry.customer_usage (
    end_user_id uuid NOT NULL,
    month date NOT NULL,
    is_test boolean NOT NULL,
    organization_id uuid NOT NULL,
    application_id uuid NOT NULL,
    tokens_in bigint DEFAULT 0 NOT NULL,
    tokens_out bigint DEFAULT 0 NOT NULL,
    tokens_reasoning bigint DEFAULT 0 NOT NULL,
    calls integer DEFAULT 0 NOT NULL,
    cost_usd numeric(14,8) DEFAULT 0 NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    tokens_system bigint DEFAULT 0 NOT NULL,
    tokens_history bigint DEFAULT 0 NOT NULL,
    tokens_latest bigint DEFAULT 0 NOT NULL,
    tokens_documents bigint DEFAULT 0 NOT NULL
);

CREATE TABLE telemetry.detector_runs (
    id uuid NOT NULL,
    organization_id uuid NOT NULL,
    application_id uuid NOT NULL,
    call_id uuid NOT NULL,
    at timestamp with time zone DEFAULT now() NOT NULL,
    detector character varying(64) NOT NULL,
    version character varying(128) DEFAULT ''::character varying NOT NULL,
    tier smallint DEFAULT 0 NOT NULL,
    side character varying(16) NOT NULL,
    latency_ms numeric(10,2) DEFAULT 0 NOT NULL,
    score numeric(5,4),
    signals integer DEFAULT 0 NOT NULL,
    degraded boolean DEFAULT false NOT NULL,
    reason character varying(400),
    CONSTRAINT ck_detector_runs_side CHECK ((side IN ('prompt', 'response')))
);

CREATE TABLE telemetry.grounding_checks (
    call_id uuid NOT NULL,
    organization_id uuid NOT NULL,
    application_id uuid NOT NULL,
    at timestamp with time zone DEFAULT now() NOT NULL,
    is_test boolean DEFAULT false NOT NULL,
    status character varying(24) NOT NULL,
    score numeric(5,4),
    sentences_checked integer DEFAULT 0 NOT NULL,
    unsupported_sentences integer DEFAULT 0 NOT NULL,
    model_version character varying(128) NOT NULL,
    outcome character varying(16) DEFAULT 'allowed'::character varying NOT NULL,
    shadow_outcome character varying(16),
    policy_id uuid,
    CONSTRAINT ck_grounding_checks_score CHECK (((score IS NULL) OR ((score >= (0)::numeric) AND (score <= (1)::numeric)))),
    CONSTRAINT ck_grounding_checks_status CHECK ((status IN ('checked', 'skipped_too_long', 'skipped_busy', 'failed')))
);

CREATE TABLE telemetry.recording_refusals (
    id uuid NOT NULL,
    organization_id uuid NOT NULL,
    application_id uuid NOT NULL,
    call_id uuid NOT NULL,
    is_test boolean NOT NULL,
    at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE telemetry.savings_events (
    id uuid NOT NULL,
    organization_id uuid NOT NULL,
    application_id uuid NOT NULL,
    call_id uuid NOT NULL,
    at timestamp with time zone DEFAULT now() NOT NULL,
    is_test boolean DEFAULT false NOT NULL,
    mechanism character varying(32) NOT NULL,
    basis character varying(16) NOT NULL,
    tokens integer DEFAULT 0 NOT NULL,
    cost_usd numeric(14,8) DEFAULT 0 NOT NULL,
    CONSTRAINT ck_savings_events_basis CHECK ((basis IN ('measured', 'estimated', 'applied'))),
    CONSTRAINT ck_savings_events_mechanism CHECK ((mechanism IN ('cache', 'history_trim', 'duplicate_documents', 'answer_ceiling', 'reasoning_effort', 'refusal'))),
    CONSTRAINT ck_savings_events_tokens CHECK ((tokens >= 0))
);

ALTER TABLE ONLY audit.checkpoints
    ADD CONSTRAINT checkpoints_pkey PRIMARY KEY (id);

ALTER TABLE ONLY audit.events
    ADD CONSTRAINT events_pkey PRIMARY KEY (id);

ALTER TABLE ONLY audit.checkpoints
    ADD CONSTRAINT uq_audit_checkpoints_org_seq UNIQUE (organization_id, seq);

ALTER TABLE ONLY audit.events
    ADD CONSTRAINT uq_audit_events_org_seq UNIQUE (organization_id, seq);

ALTER TABLE ONLY governance.disputes
    ADD CONSTRAINT disputes_pkey PRIMARY KEY (id);

ALTER TABLE ONLY governance.policies
    ADD CONSTRAINT policies_pkey PRIMARY KEY (id);

ALTER TABLE ONLY governance.policy_revisions
    ADD CONSTRAINT policy_revisions_pkey PRIMARY KEY (id);

ALTER TABLE ONLY governance.review_items
    ADD CONSTRAINT review_items_pkey PRIMARY KEY (id);

ALTER TABLE ONLY governance.policies
    ADD CONSTRAINT uq_policies_org_name UNIQUE (organization_id, name);

ALTER TABLE ONLY governance.policy_revisions
    ADD CONSTRAINT uq_policy_revisions_version UNIQUE (policy_id, version);

ALTER TABLE ONLY identity.account_locks
    ADD CONSTRAINT account_locks_pkey PRIMARY KEY (member_id);

ALTER TABLE ONLY identity.allowance_top_ups
    ADD CONSTRAINT allowance_top_ups_pkey PRIMARY KEY (id);

ALTER TABLE ONLY identity.api_keys
    ADD CONSTRAINT api_keys_key_hash_key UNIQUE (key_hash);

ALTER TABLE ONLY identity.api_keys
    ADD CONSTRAINT api_keys_pkey PRIMARY KEY (id);

ALTER TABLE ONLY identity.applications
    ADD CONSTRAINT applications_pkey PRIMARY KEY (id);

ALTER TABLE ONLY identity.end_users
    ADD CONSTRAINT end_users_pkey PRIMARY KEY (id);

ALTER TABLE ONLY identity.invites
    ADD CONSTRAINT invites_pkey PRIMARY KEY (id);

ALTER TABLE ONLY identity.invites
    ADD CONSTRAINT invites_token_hash_key UNIQUE (token_hash);

ALTER TABLE ONLY identity.login_failures
    ADD CONSTRAINT login_failures_pkey PRIMARY KEY (member_id, ip);

ALTER TABLE ONLY identity.member_applications
    ADD CONSTRAINT member_applications_pkey PRIMARY KEY (member_id, application_id);

ALTER TABLE ONLY identity.member_sessions
    ADD CONSTRAINT member_sessions_pkey PRIMARY KEY (id);

ALTER TABLE ONLY identity.member_sessions
    ADD CONSTRAINT member_sessions_token_hash_key UNIQUE (token_hash);

ALTER TABLE ONLY identity.members
    ADD CONSTRAINT members_pkey PRIMARY KEY (id);

ALTER TABLE ONLY identity.organizations
    ADD CONSTRAINT organizations_pkey PRIMARY KEY (id);

ALTER TABLE ONLY identity.password_resets
    ADD CONSTRAINT password_resets_pkey PRIMARY KEY (id);

ALTER TABLE ONLY identity.password_resets
    ADD CONSTRAINT password_resets_token_hash_key UNIQUE (token_hash);

ALTER TABLE ONLY identity.provider_connections
    ADD CONSTRAINT provider_connections_pkey PRIMARY KEY (id);

ALTER TABLE ONLY identity.applications
    ADD CONSTRAINT uq_applications_id_org UNIQUE (id, organization_id);

ALTER TABLE ONLY identity.applications
    ADD CONSTRAINT uq_applications_org_slug UNIQUE (organization_id, slug);

ALTER TABLE ONLY identity.end_users
    ADD CONSTRAINT uq_end_users_application_ext UNIQUE (application_id, external_id);

ALTER TABLE ONLY identity.members
    ADD CONSTRAINT uq_members_id_org UNIQUE (id, organization_id);

ALTER TABLE ONLY identity.members
    ADD CONSTRAINT uq_members_username UNIQUE (username);

ALTER TABLE ONLY identity.organizations
    ADD CONSTRAINT uq_organizations_slug UNIQUE (slug);

ALTER TABLE ONLY identity.provider_connections
    ADD CONSTRAINT uq_provider_connections_application UNIQUE (application_id);

ALTER TABLE ONLY ledger.call_records
    ADD CONSTRAINT uq_call_records_org_seq UNIQUE (organization_id, seq, created_at);

ALTER TABLE ONLY ledger.call_records
    ADD CONSTRAINT call_records_pkey PRIMARY KEY (call_id, created_at);

ALTER TABLE ONLY ledger.chain_trims
    ADD CONSTRAINT chain_trims_pkey PRIMARY KEY (id);

ALTER TABLE ONLY ledger.checkpoints
    ADD CONSTRAINT checkpoints_pkey PRIMARY KEY (id);

ALTER TABLE ONLY operations.alert_channels
    ADD CONSTRAINT alert_channels_pkey PRIMARY KEY (id);

ALTER TABLE ONLY operations.alert_rules
    ADD CONSTRAINT alert_rules_pkey PRIMARY KEY (id);

ALTER TABLE ONLY operations.chain_checks
    ADD CONSTRAINT chain_checks_pkey PRIMARY KEY (id);

ALTER TABLE ONLY operations.exports
    ADD CONSTRAINT exports_pkey PRIMARY KEY (id);

ALTER TABLE ONLY operations.incident_events
    ADD CONSTRAINT incident_events_pkey PRIMARY KEY (id);

ALTER TABLE ONLY operations.incidents
    ADD CONSTRAINT incidents_pkey PRIMARY KEY (id);

ALTER TABLE ONLY operations.webhook_attempts
    ADD CONSTRAINT webhook_attempts_pkey PRIMARY KEY (id);

ALTER TABLE ONLY operations.webhook_deliveries
    ADD CONSTRAINT webhook_deliveries_pkey PRIMARY KEY (id);

ALTER TABLE ONLY operations.webhook_endpoints
    ADD CONSTRAINT webhook_endpoints_pkey PRIMARY KEY (id);

ALTER TABLE ONLY operations.webhook_events
    ADD CONSTRAINT webhook_events_pkey PRIMARY KEY (id);

ALTER TABLE ONLY privacy.data_keys
    ADD CONSTRAINT data_keys_pkey PRIMARY KEY (end_user_id);

ALTER TABLE ONLY privacy.data_requests
    ADD CONSTRAINT data_requests_pkey PRIMARY KEY (id);

ALTER TABLE ONLY privacy.erasures
    ADD CONSTRAINT erasures_pkey PRIMARY KEY (id);

ALTER TABLE ONLY privacy.training_export_customers
    ADD CONSTRAINT training_export_customers_pkey PRIMARY KEY (export_id, end_user_id);

ALTER TABLE ONLY privacy.training_exports
    ADD CONSTRAINT training_exports_pkey PRIMARY KEY (id);

ALTER TABLE ONLY privacy.training_run_organizations
    ADD CONSTRAINT training_run_organizations_pkey PRIMARY KEY (run_id, organization_id);

ALTER TABLE ONLY privacy.training_runs
    ADD CONSTRAINT training_runs_pkey PRIMARY KEY (id);

ALTER TABLE ONLY privacy.training_samples
    ADD CONSTRAINT training_samples_pkey PRIMARY KEY (id);

ALTER TABLE ONLY privacy.training_exports
    ADD CONSTRAINT uq_training_exports_bundle UNIQUE (bundle_sha256);

ALTER TABLE ONLY privacy.training_runs
    ADD CONSTRAINT uq_training_runs_bundle UNIQUE (bundle_sha256);

ALTER TABLE ONLY telemetry.customer_usage
    ADD CONSTRAINT customer_usage_pkey PRIMARY KEY (end_user_id, month, is_test);

ALTER TABLE ONLY telemetry.detector_runs
    ADD CONSTRAINT detector_runs_pkey PRIMARY KEY (id);

ALTER TABLE ONLY telemetry.grounding_checks
    ADD CONSTRAINT grounding_checks_pkey PRIMARY KEY (call_id);

ALTER TABLE ONLY telemetry.recording_refusals
    ADD CONSTRAINT recording_refusals_pkey PRIMARY KEY (id);

ALTER TABLE ONLY telemetry.savings_events
    ADD CONSTRAINT savings_events_pkey PRIMARY KEY (id);

CREATE INDEX ix_audit_events_org_at ON audit.events USING btree (organization_id, at DESC);

CREATE INDEX ix_audit_events_unchained ON audit.events USING btree (organization_id, ingest) WHERE (seq IS NULL);

CREATE INDEX ix_disputes_app_created ON governance.disputes USING btree (application_id, created_at DESC);

CREATE INDEX ix_policies_org_app_mode ON governance.policies USING btree (organization_id, application_id, mode);

CREATE INDEX ix_review_items_org_status ON governance.review_items USING btree (organization_id, status, created_at DESC);

CREATE UNIQUE INDEX uq_disputes_open_call ON governance.disputes USING btree (call_id) WHERE ((status)::text = 'open'::text);

CREATE UNIQUE INDEX uq_review_items_open_call_source ON governance.review_items USING btree (call_id, source) WHERE ((status)::text = 'open'::text);

CREATE UNIQUE INDEX uq_review_items_open_proposal ON governance.review_items USING btree (application_id, customer_id, policy_id) WHERE (((source)::text = 'suspension'::text) AND ((status)::text = 'open'::text));

CREATE INDEX ix_allowance_top_ups_end_user_month ON identity.allowance_top_ups USING btree (end_user_id, month);

CREATE INDEX ix_api_keys_application_active ON identity.api_keys USING btree (application_id, revoked_at);

CREATE INDEX ix_invites_org ON identity.invites USING btree (organization_id);

CREATE INDEX ix_member_applications_application ON identity.member_applications USING btree (application_id);

CREATE INDEX ix_member_sessions_member_active ON identity.member_sessions USING btree (member_id, revoked_at);

CREATE INDEX ix_members_org_status ON identity.members USING btree (organization_id, status);

CREATE INDEX ix_password_resets_member ON identity.password_resets USING btree (member_id);

CREATE INDEX ix_call_records_app_created ON ONLY ledger.call_records USING btree (application_id, created_at DESC);

CREATE INDEX ix_call_records_idempotency ON ONLY ledger.call_records USING btree (application_id, idempotency_key) WHERE (idempotency_key IS NOT NULL);

CREATE INDEX ix_call_records_app_model ON ONLY ledger.call_records USING btree (application_id, model, created_at DESC);

CREATE INDEX ix_call_records_app_outcome ON ONLY ledger.call_records USING btree (application_id, outcome, created_at DESC);

CREATE INDEX ix_call_records_session ON ONLY ledger.call_records USING btree (application_id, session_id);

CREATE INDEX ix_call_records_customer ON ONLY ledger.call_records USING btree (organization_id, application_id, customer_id, created_at DESC);

CREATE INDEX ix_chain_trims_org_seq ON ledger.chain_trims USING btree (organization_id, before_seq);

CREATE INDEX ix_checkpoints_org_at ON ledger.checkpoints USING btree (organization_id, at DESC);

CREATE INDEX ix_alert_channels_org ON operations.alert_channels USING btree (organization_id);

CREATE INDEX ix_chain_checks_org_chain_at ON operations.chain_checks USING btree (organization_id, chain, checked_at DESC);

CREATE INDEX ix_exports_org_created ON operations.exports USING btree (organization_id, created_at DESC);

CREATE INDEX ix_exports_queued ON operations.exports USING btree (created_at) WHERE ((status)::text = 'queued'::text);

CREATE INDEX ix_incident_events_incident ON operations.incident_events USING btree (incident_id, at);

CREATE INDEX ix_incidents_org_opened ON operations.incidents USING btree (organization_id, opened_at DESC);

CREATE INDEX ix_webhook_attempts_delivery ON operations.webhook_attempts USING btree (delivery_id, attempt);

CREATE INDEX ix_webhook_attempts_org_at ON operations.webhook_attempts USING btree (organization_id, at DESC);

CREATE INDEX ix_webhook_deliveries_due ON operations.webhook_deliveries USING btree (next_attempt_at) WHERE ((state)::text = 'pending'::text);

CREATE INDEX ix_webhook_deliveries_endpoint ON operations.webhook_deliveries USING btree (endpoint_id, created_at DESC);

CREATE INDEX ix_webhook_endpoints_org ON operations.webhook_endpoints USING btree (organization_id);

CREATE INDEX ix_webhook_events_customer ON operations.webhook_events USING btree (organization_id, customer_id);

CREATE INDEX ix_webhook_events_org_at ON operations.webhook_events USING btree (organization_id, created_at DESC);

CREATE UNIQUE INDEX uq_alert_rules_built_in ON operations.alert_rules USING btree (organization_id, built_in) WHERE (built_in IS NOT NULL);

CREATE UNIQUE INDEX uq_incidents_open_rule ON operations.incidents USING btree (rule_id) WHERE (((status)::text <> 'resolved'::text) AND (rule_id IS NOT NULL));

CREATE INDEX ix_data_requests_app_customer ON privacy.data_requests USING btree (application_id, customer_id);

CREATE INDEX ix_data_requests_org_status ON privacy.data_requests USING btree (organization_id, status, created_at DESC);

CREATE INDEX ix_erasures_org_at ON privacy.erasures USING btree (organization_id, erased_at DESC);

CREATE INDEX ix_training_export_customers_end_user ON privacy.training_export_customers USING btree (end_user_id);

CREATE INDEX ix_training_samples_end_user ON privacy.training_samples USING btree (end_user_id);

CREATE INDEX ix_training_samples_org_created ON privacy.training_samples USING btree (organization_id, created_at);

CREATE INDEX ix_customer_usage_app_month ON telemetry.customer_usage USING btree (application_id, month);

CREATE INDEX ix_detector_runs_app_at ON telemetry.detector_runs USING btree (application_id, at DESC);

CREATE INDEX ix_detector_runs_app_detector ON telemetry.detector_runs USING btree (application_id, detector, at DESC);

CREATE INDEX ix_detector_runs_degraded ON telemetry.detector_runs USING btree (application_id, detector, at DESC) WHERE degraded;

CREATE INDEX ix_grounding_checks_app_at ON telemetry.grounding_checks USING btree (application_id, at DESC);

CREATE INDEX ix_grounding_checks_org_at ON telemetry.grounding_checks USING btree (organization_id, at DESC);

CREATE INDEX ix_recording_refusals_org_at ON telemetry.recording_refusals USING btree (organization_id, at DESC);

CREATE INDEX ix_savings_events_app_at ON telemetry.savings_events USING btree (application_id, at DESC);

CREATE INDEX ix_savings_events_org_at ON telemetry.savings_events USING btree (organization_id, at DESC);

CREATE TRIGGER guard_chained BEFORE UPDATE ON audit.events FOR EACH ROW EXECUTE FUNCTION audit.guard_chained();

ALTER TABLE ONLY audit.checkpoints
    ADD CONSTRAINT checkpoints_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES identity.organizations(id) ON DELETE CASCADE;

ALTER TABLE ONLY audit.events
    ADD CONSTRAINT events_member_id_fkey FOREIGN KEY (member_id) REFERENCES identity.members(id) ON DELETE SET NULL;

ALTER TABLE ONLY audit.events
    ADD CONSTRAINT events_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES identity.organizations(id) ON DELETE CASCADE;

ALTER TABLE ONLY governance.disputes
    ADD CONSTRAINT disputes_filed_by_member_fkey FOREIGN KEY (filed_by_member) REFERENCES identity.members(id) ON DELETE SET NULL;

ALTER TABLE ONLY governance.disputes
    ADD CONSTRAINT disputes_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES identity.organizations(id) ON DELETE CASCADE;

ALTER TABLE ONLY governance.disputes
    ADD CONSTRAINT fk_disputes_application FOREIGN KEY (application_id, organization_id) REFERENCES identity.applications(id, organization_id) ON DELETE CASCADE;

ALTER TABLE ONLY governance.policies
    ADD CONSTRAINT fk_policies_application FOREIGN KEY (application_id, organization_id) REFERENCES identity.applications(id, organization_id) ON DELETE CASCADE;

ALTER TABLE ONLY governance.review_items
    ADD CONSTRAINT fk_review_items_application FOREIGN KEY (application_id, organization_id) REFERENCES identity.applications(id, organization_id) ON DELETE CASCADE;

ALTER TABLE ONLY governance.policies
    ADD CONSTRAINT policies_approved_by_fkey FOREIGN KEY (approved_by) REFERENCES identity.members(id) ON DELETE SET NULL;

ALTER TABLE ONLY governance.policies
    ADD CONSTRAINT policies_author_id_fkey FOREIGN KEY (author_id) REFERENCES identity.members(id) ON DELETE SET NULL;

ALTER TABLE ONLY governance.policies
    ADD CONSTRAINT policies_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES identity.organizations(id) ON DELETE CASCADE;

ALTER TABLE ONLY governance.policies
    ADD CONSTRAINT policies_requested_by_fkey FOREIGN KEY (requested_by) REFERENCES identity.members(id) ON DELETE SET NULL;

ALTER TABLE ONLY governance.policy_revisions
    ADD CONSTRAINT policy_revisions_approved_by_fkey FOREIGN KEY (approved_by) REFERENCES identity.members(id) ON DELETE SET NULL;

ALTER TABLE ONLY governance.policy_revisions
    ADD CONSTRAINT policy_revisions_author_id_fkey FOREIGN KEY (author_id) REFERENCES identity.members(id) ON DELETE SET NULL;

ALTER TABLE ONLY governance.policy_revisions
    ADD CONSTRAINT policy_revisions_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES identity.organizations(id) ON DELETE CASCADE;

ALTER TABLE ONLY governance.policy_revisions
    ADD CONSTRAINT policy_revisions_policy_id_fkey FOREIGN KEY (policy_id) REFERENCES governance.policies(id) ON DELETE CASCADE;

ALTER TABLE ONLY governance.review_items
    ADD CONSTRAINT review_items_dispute_id_fkey FOREIGN KEY (dispute_id) REFERENCES governance.disputes(id) ON DELETE SET NULL;

ALTER TABLE ONLY governance.review_items
    ADD CONSTRAINT review_items_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES identity.organizations(id) ON DELETE CASCADE;

ALTER TABLE ONLY governance.review_items
    ADD CONSTRAINT review_items_raised_by_fkey FOREIGN KEY (raised_by) REFERENCES identity.members(id) ON DELETE SET NULL;

ALTER TABLE ONLY governance.review_items
    ADD CONSTRAINT review_items_reviewer_id_fkey FOREIGN KEY (reviewer_id) REFERENCES identity.members(id) ON DELETE SET NULL;

ALTER TABLE ONLY identity.account_locks
    ADD CONSTRAINT account_locks_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES identity.organizations(id) ON DELETE CASCADE;

ALTER TABLE ONLY identity.allowance_top_ups
    ADD CONSTRAINT allowance_top_ups_end_user_id_fkey FOREIGN KEY (end_user_id) REFERENCES identity.end_users(id) ON DELETE CASCADE;

ALTER TABLE ONLY identity.allowance_top_ups
    ADD CONSTRAINT allowance_top_ups_granted_by_fkey FOREIGN KEY (granted_by) REFERENCES identity.members(id) ON DELETE SET NULL;

ALTER TABLE ONLY identity.allowance_top_ups
    ADD CONSTRAINT allowance_top_ups_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES identity.organizations(id) ON DELETE CASCADE;

ALTER TABLE ONLY identity.api_keys
    ADD CONSTRAINT api_keys_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES identity.organizations(id) ON DELETE CASCADE;

ALTER TABLE ONLY identity.applications
    ADD CONSTRAINT applications_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES identity.organizations(id) ON DELETE CASCADE;

ALTER TABLE ONLY identity.end_users
    ADD CONSTRAINT end_users_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES identity.organizations(id) ON DELETE CASCADE;

ALTER TABLE ONLY identity.end_users
    ADD CONSTRAINT end_users_suspended_by_member_id_fkey FOREIGN KEY (suspended_by_member_id) REFERENCES identity.members(id) ON DELETE SET NULL;

ALTER TABLE ONLY identity.end_users
    ADD CONSTRAINT end_users_suspended_by_policy_id_fkey FOREIGN KEY (suspended_by_policy_id) REFERENCES governance.policies(id) ON DELETE SET NULL;

ALTER TABLE ONLY identity.account_locks
    ADD CONSTRAINT fk_account_locks_member FOREIGN KEY (member_id, organization_id) REFERENCES identity.members(id, organization_id) ON DELETE CASCADE;

ALTER TABLE ONLY identity.allowance_top_ups
    ADD CONSTRAINT fk_allowance_top_ups_application FOREIGN KEY (application_id, organization_id) REFERENCES identity.applications(id, organization_id) ON DELETE CASCADE;

ALTER TABLE ONLY identity.api_keys
    ADD CONSTRAINT fk_api_keys_application FOREIGN KEY (application_id, organization_id) REFERENCES identity.applications(id, organization_id) ON DELETE CASCADE;

ALTER TABLE ONLY identity.end_users
    ADD CONSTRAINT fk_end_users_application FOREIGN KEY (application_id, organization_id) REFERENCES identity.applications(id, organization_id) ON DELETE CASCADE;

ALTER TABLE ONLY identity.login_failures
    ADD CONSTRAINT fk_login_failures_member FOREIGN KEY (member_id, organization_id) REFERENCES identity.members(id, organization_id) ON DELETE CASCADE;

ALTER TABLE ONLY identity.member_applications
    ADD CONSTRAINT fk_member_applications_application FOREIGN KEY (application_id, organization_id) REFERENCES identity.applications(id, organization_id) ON DELETE CASCADE;

ALTER TABLE ONLY identity.member_applications
    ADD CONSTRAINT fk_member_applications_member FOREIGN KEY (member_id, organization_id) REFERENCES identity.members(id, organization_id) ON DELETE CASCADE;

ALTER TABLE ONLY identity.member_sessions
    ADD CONSTRAINT fk_member_sessions_member FOREIGN KEY (member_id, organization_id) REFERENCES identity.members(id, organization_id) ON DELETE CASCADE;

ALTER TABLE ONLY identity.password_resets
    ADD CONSTRAINT fk_password_resets_member FOREIGN KEY (member_id, organization_id) REFERENCES identity.members(id, organization_id) ON DELETE CASCADE;

ALTER TABLE ONLY identity.provider_connections
    ADD CONSTRAINT fk_provider_connections_application FOREIGN KEY (application_id, organization_id) REFERENCES identity.applications(id, organization_id) ON DELETE CASCADE;

ALTER TABLE ONLY identity.invites
    ADD CONSTRAINT invites_accepted_by_fkey FOREIGN KEY (accepted_by) REFERENCES identity.members(id) ON DELETE SET NULL;

ALTER TABLE ONLY identity.invites
    ADD CONSTRAINT invites_created_by_fkey FOREIGN KEY (created_by) REFERENCES identity.members(id) ON DELETE SET NULL;

ALTER TABLE ONLY identity.invites
    ADD CONSTRAINT invites_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES identity.organizations(id) ON DELETE CASCADE;

ALTER TABLE ONLY identity.login_failures
    ADD CONSTRAINT login_failures_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES identity.organizations(id) ON DELETE CASCADE;

ALTER TABLE ONLY identity.member_applications
    ADD CONSTRAINT member_applications_assigned_by_fkey FOREIGN KEY (assigned_by) REFERENCES identity.members(id) ON DELETE SET NULL;

ALTER TABLE ONLY identity.member_applications
    ADD CONSTRAINT member_applications_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES identity.organizations(id) ON DELETE CASCADE;

ALTER TABLE ONLY identity.member_sessions
    ADD CONSTRAINT member_sessions_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES identity.organizations(id) ON DELETE CASCADE;

ALTER TABLE ONLY identity.members
    ADD CONSTRAINT members_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES identity.organizations(id) ON DELETE CASCADE;

ALTER TABLE ONLY identity.password_resets
    ADD CONSTRAINT password_resets_created_by_fkey FOREIGN KEY (created_by) REFERENCES identity.members(id) ON DELETE SET NULL;

ALTER TABLE ONLY identity.password_resets
    ADD CONSTRAINT password_resets_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES identity.organizations(id) ON DELETE CASCADE;

ALTER TABLE ONLY identity.provider_connections
    ADD CONSTRAINT provider_connections_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES identity.organizations(id) ON DELETE CASCADE;

ALTER TABLE ONLY identity.provider_connections
    ADD CONSTRAINT provider_connections_zdr_confirmed_by_fkey FOREIGN KEY (zdr_confirmed_by) REFERENCES identity.members(id) ON DELETE SET NULL;

ALTER TABLE ONLY ledger.chain_trims
    ADD CONSTRAINT chain_trims_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES identity.organizations(id) ON DELETE CASCADE;

ALTER TABLE ONLY ledger.checkpoints
    ADD CONSTRAINT checkpoints_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES identity.organizations(id) ON DELETE CASCADE;

ALTER TABLE ONLY operations.alert_channels
    ADD CONSTRAINT alert_channels_created_by_fkey FOREIGN KEY (created_by) REFERENCES identity.members(id) ON DELETE SET NULL;

ALTER TABLE ONLY operations.alert_channels
    ADD CONSTRAINT alert_channels_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES identity.organizations(id) ON DELETE CASCADE;

ALTER TABLE ONLY operations.alert_rules
    ADD CONSTRAINT alert_rules_created_by_fkey FOREIGN KEY (created_by) REFERENCES identity.members(id) ON DELETE SET NULL;

ALTER TABLE ONLY operations.alert_rules
    ADD CONSTRAINT alert_rules_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES identity.organizations(id) ON DELETE CASCADE;

ALTER TABLE ONLY operations.chain_checks
    ADD CONSTRAINT chain_checks_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES identity.organizations(id) ON DELETE CASCADE;

ALTER TABLE ONLY operations.exports
    ADD CONSTRAINT exports_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES identity.organizations(id) ON DELETE CASCADE;

ALTER TABLE ONLY operations.exports
    ADD CONSTRAINT exports_requested_by_fkey FOREIGN KEY (requested_by) REFERENCES identity.members(id) ON DELETE SET NULL;

ALTER TABLE ONLY operations.alert_rules
    ADD CONSTRAINT fk_alert_rules_application FOREIGN KEY (application_id, organization_id) REFERENCES identity.applications(id, organization_id) ON DELETE CASCADE;

ALTER TABLE ONLY operations.webhook_endpoints
    ADD CONSTRAINT fk_webhook_endpoints_application FOREIGN KEY (application_id, organization_id) REFERENCES identity.applications(id, organization_id) ON DELETE CASCADE;

ALTER TABLE ONLY operations.incident_events
    ADD CONSTRAINT incident_events_incident_id_fkey FOREIGN KEY (incident_id) REFERENCES operations.incidents(id) ON DELETE CASCADE;

ALTER TABLE ONLY operations.incident_events
    ADD CONSTRAINT incident_events_member_id_fkey FOREIGN KEY (member_id) REFERENCES identity.members(id) ON DELETE SET NULL;

ALTER TABLE ONLY operations.incident_events
    ADD CONSTRAINT incident_events_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES identity.organizations(id) ON DELETE CASCADE;

ALTER TABLE ONLY operations.incidents
    ADD CONSTRAINT incidents_acknowledged_by_fkey FOREIGN KEY (acknowledged_by) REFERENCES identity.members(id) ON DELETE SET NULL;

ALTER TABLE ONLY operations.incidents
    ADD CONSTRAINT incidents_opened_by_fkey FOREIGN KEY (opened_by) REFERENCES identity.members(id) ON DELETE SET NULL;

ALTER TABLE ONLY operations.incidents
    ADD CONSTRAINT incidents_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES identity.organizations(id) ON DELETE CASCADE;

ALTER TABLE ONLY operations.incidents
    ADD CONSTRAINT incidents_resolved_by_fkey FOREIGN KEY (resolved_by) REFERENCES identity.members(id) ON DELETE SET NULL;

ALTER TABLE ONLY operations.incidents
    ADD CONSTRAINT incidents_rule_id_fkey FOREIGN KEY (rule_id) REFERENCES operations.alert_rules(id) ON DELETE SET NULL;

ALTER TABLE ONLY operations.webhook_attempts
    ADD CONSTRAINT webhook_attempts_delivery_id_fkey FOREIGN KEY (delivery_id) REFERENCES operations.webhook_deliveries(id) ON DELETE CASCADE;

ALTER TABLE ONLY operations.webhook_attempts
    ADD CONSTRAINT webhook_attempts_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES identity.organizations(id) ON DELETE CASCADE;

ALTER TABLE ONLY operations.webhook_deliveries
    ADD CONSTRAINT webhook_deliveries_endpoint_id_fkey FOREIGN KEY (endpoint_id) REFERENCES operations.webhook_endpoints(id) ON DELETE CASCADE;

ALTER TABLE ONLY operations.webhook_deliveries
    ADD CONSTRAINT webhook_deliveries_event_id_fkey FOREIGN KEY (event_id) REFERENCES operations.webhook_events(id) ON DELETE CASCADE;

ALTER TABLE ONLY operations.webhook_deliveries
    ADD CONSTRAINT webhook_deliveries_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES identity.organizations(id) ON DELETE CASCADE;

ALTER TABLE ONLY operations.webhook_deliveries
    ADD CONSTRAINT webhook_deliveries_resent_by_fkey FOREIGN KEY (resent_by) REFERENCES identity.members(id) ON DELETE SET NULL;

ALTER TABLE ONLY operations.webhook_endpoints
    ADD CONSTRAINT webhook_endpoints_created_by_fkey FOREIGN KEY (created_by) REFERENCES identity.members(id) ON DELETE SET NULL;

ALTER TABLE ONLY operations.webhook_endpoints
    ADD CONSTRAINT webhook_endpoints_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES identity.organizations(id) ON DELETE CASCADE;

ALTER TABLE ONLY operations.webhook_events
    ADD CONSTRAINT webhook_events_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES identity.organizations(id) ON DELETE CASCADE;

ALTER TABLE ONLY privacy.data_keys
    ADD CONSTRAINT data_keys_end_user_id_fkey FOREIGN KEY (end_user_id) REFERENCES identity.end_users(id) ON DELETE CASCADE;

ALTER TABLE ONLY privacy.data_keys
    ADD CONSTRAINT data_keys_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES identity.organizations(id) ON DELETE CASCADE;

ALTER TABLE ONLY privacy.data_requests
    ADD CONSTRAINT data_requests_decided_by_fkey FOREIGN KEY (decided_by) REFERENCES identity.members(id) ON DELETE SET NULL;

ALTER TABLE ONLY privacy.data_requests
    ADD CONSTRAINT data_requests_end_user_id_fkey FOREIGN KEY (end_user_id) REFERENCES identity.end_users(id) ON DELETE SET NULL;

ALTER TABLE ONLY privacy.data_requests
    ADD CONSTRAINT data_requests_opened_by_member_fkey FOREIGN KEY (opened_by_member) REFERENCES identity.members(id) ON DELETE SET NULL;

ALTER TABLE ONLY privacy.data_requests
    ADD CONSTRAINT data_requests_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES identity.organizations(id) ON DELETE CASCADE;

ALTER TABLE ONLY privacy.erasures
    ADD CONSTRAINT erasures_approved_by_fkey FOREIGN KEY (approved_by) REFERENCES identity.members(id) ON DELETE SET NULL;

ALTER TABLE ONLY privacy.erasures
    ADD CONSTRAINT erasures_data_request_id_fkey FOREIGN KEY (data_request_id) REFERENCES privacy.data_requests(id) ON DELETE SET NULL;

ALTER TABLE ONLY privacy.erasures
    ADD CONSTRAINT erasures_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES identity.organizations(id) ON DELETE CASCADE;

ALTER TABLE ONLY privacy.data_keys
    ADD CONSTRAINT fk_data_keys_application FOREIGN KEY (application_id, organization_id) REFERENCES identity.applications(id, organization_id) ON DELETE CASCADE;

ALTER TABLE ONLY privacy.data_requests
    ADD CONSTRAINT fk_data_requests_application FOREIGN KEY (application_id, organization_id) REFERENCES identity.applications(id, organization_id) ON DELETE CASCADE;

ALTER TABLE ONLY privacy.training_samples
    ADD CONSTRAINT fk_training_samples_application FOREIGN KEY (application_id, organization_id) REFERENCES identity.applications(id, organization_id) ON DELETE CASCADE;

ALTER TABLE ONLY privacy.training_export_customers
    ADD CONSTRAINT training_export_customers_export_id_fkey FOREIGN KEY (export_id) REFERENCES privacy.training_exports(id) ON DELETE CASCADE;

ALTER TABLE ONLY privacy.training_export_customers
    ADD CONSTRAINT training_export_customers_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES identity.organizations(id) ON DELETE CASCADE;

ALTER TABLE ONLY privacy.training_run_organizations
    ADD CONSTRAINT training_run_organizations_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES identity.organizations(id) ON DELETE CASCADE;

ALTER TABLE ONLY privacy.training_run_organizations
    ADD CONSTRAINT training_run_organizations_run_id_fkey FOREIGN KEY (run_id) REFERENCES privacy.training_runs(id) ON DELETE CASCADE;

ALTER TABLE ONLY privacy.training_samples
    ADD CONSTRAINT training_samples_end_user_id_fkey FOREIGN KEY (end_user_id) REFERENCES identity.end_users(id) ON DELETE CASCADE;

ALTER TABLE ONLY privacy.training_samples
    ADD CONSTRAINT training_samples_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES identity.organizations(id) ON DELETE CASCADE;

ALTER TABLE ONLY telemetry.customer_usage
    ADD CONSTRAINT fk_customer_usage_end_user FOREIGN KEY (end_user_id) REFERENCES identity.end_users(id) ON DELETE CASCADE;

ALTER TABLE ONLY telemetry.recording_refusals
    ADD CONSTRAINT recording_refusals_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES identity.organizations(id) ON DELETE CASCADE;
