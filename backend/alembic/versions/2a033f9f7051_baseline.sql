CREATE EXTENSION IF NOT EXISTS pg_trgm WITH SCHEMA public;

CREATE FUNCTION public.web_addresses_detection() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
        BEGIN
            NEW.has_detection := COALESCE(NEW.tech IS NOT NULL OR NEW.extra LIKE '%"fingerprints"%' OR NEW.extra LIKE '%"nuclei"%', false);
            RETURN NEW;
        END
        $$;

CREATE TABLE public.actions (
    id integer NOT NULL,
    kind character varying(32) NOT NULL,
    service_id integer NOT NULL,
    requested_by integer,
    status character varying(16) NOT NULL,
    result text,
    error text,
    finished_at timestamp with time zone,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.actions_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.actions_id_seq OWNED BY public.actions.id;

CREATE TABLE public.agent_debug_logs (
    id integer NOT NULL,
    agent_id integer NOT NULL,
    project_id integer NOT NULL,
    at timestamp with time zone NOT NULL,
    line text NOT NULL
);

CREATE SEQUENCE public.agent_debug_logs_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.agent_debug_logs_id_seq OWNED BY public.agent_debug_logs.id;

CREATE TABLE public.agent_jobs (
    id integer NOT NULL,
    project_id integer NOT NULL,
    kind character varying(16) NOT NULL,
    status character varying(20) DEFAULT 'queued'::character varying NOT NULL,
    priority integer DEFAULT 0 NOT NULL,
    title character varying(300) NOT NULL,
    target_id integer,
    mission_id integer,
    vuln_id integer,
    owner_id integer,
    agent_id integer,
    connection character varying(128),
    model character varying(128),
    wait_reason text,
    wake_at timestamp with time zone,
    steer text,
    paused_by character varying(128),
    queued_at timestamp with time zone NOT NULL,
    started_at timestamp with time zone,
    finished_at timestamp with time zone,
    lease_until timestamp with time zone,
    tokens integer DEFAULT 0 NOT NULL,
    cost double precision DEFAULT '0'::double precision NOT NULL,
    parent_id integer,
    role character varying(32),
    model_reason text,
    brief text,
    result text,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.agent_jobs_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.agent_jobs_id_seq OWNED BY public.agent_jobs.id;

CREATE TABLE public.agent_missions (
    id integer NOT NULL,
    project_id integer NOT NULL,
    session_id integer NOT NULL,
    owner_id integer,
    goal text NOT NULL,
    status character varying(16) DEFAULT 'running'::character varying NOT NULL,
    reason text,
    report text,
    max_turns integer NOT NULL,
    max_tokens integer NOT NULL,
    turns_used integer DEFAULT 0 NOT NULL,
    tokens_used integer DEFAULT 0 NOT NULL,
    errors integer DEFAULT 0 NOT NULL,
    idle integer DEFAULT 0 NOT NULL,
    deadline timestamp with time zone NOT NULL,
    next_run_at timestamp with time zone NOT NULL,
    last_turn_at timestamp with time zone,
    finished_at timestamp with time zone,
    lease_owner character varying(36),
    lease_until timestamp with time zone,
    in_turn boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    kind character varying(16) DEFAULT 'mission'::character varying NOT NULL,
    target_id integer,
    scan_gen integer,
    blocked_since timestamp with time zone,
    started_at timestamp with time zone,
    last_error text,
    last_error_at timestamp with time zone,
    retry_of_id integer,
    journal text,
    service_id integer,
    repository_id integer,
    service_port integer,
    service_protocol character varying(8),
    by_hand boolean,
    max_minutes integer,
    passes integer DEFAULT 1 NOT NULL,
    pass_no integer DEFAULT 1 NOT NULL,
    pass_state text
);

CREATE SEQUENCE public.agent_missions_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.agent_missions_id_seq OWNED BY public.agent_missions.id;

CREATE TABLE public.agent_questions (
    id integer NOT NULL,
    project_id integer NOT NULL,
    task_id integer NOT NULL,
    mission_id integer NOT NULL,
    question text NOT NULL,
    options text DEFAULT '[]'::text NOT NULL,
    status character varying(12) DEFAULT 'open'::character varying NOT NULL,
    answer text,
    draft text,
    draft_by character varying(200),
    settled_by_id integer,
    settled_at timestamp with time zone,
    told boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.agent_questions_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.agent_questions_id_seq OWNED BY public.agent_questions.id;

CREATE TABLE public.agent_sessions (
    id integer NOT NULL,
    project_id integer NOT NULL,
    opened_by_id integer,
    title character varying(200),
    last_at timestamp with time zone,
    closed boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    target_id integer,
    turbo boolean DEFAULT false NOT NULL,
    turbo_by_id integer
);

CREATE SEQUENCE public.agent_sessions_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.agent_sessions_id_seq OWNED BY public.agent_sessions.id;

CREATE TABLE public.agent_tasks (
    id integer NOT NULL,
    agent_id integer,
    project_id integer NOT NULL,
    requested_by integer,
    kind character varying(32) NOT NULL,
    args text,
    status character varying(16) DEFAULT 'queued'::character varying NOT NULL,
    output text,
    stderr text,
    summary text,
    exit_code integer,
    error text,
    import_as character varying(32),
    import_result text,
    claimed_at timestamp with time zone,
    started_at timestamp with time zone,
    finished_at timestamp with time zone,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    region character varying(32),
    attempts integer DEFAULT 0 NOT NULL,
    priority integer DEFAULT 0 NOT NULL,
    queue_pos bigint,
    interruptions integer DEFAULT 0 NOT NULL,
    oom_kills integer DEFAULT 0 NOT NULL,
    oom_agent_id integer,
    cancel_requested_at timestamp with time zone,
    cancel_acked_at timestamp with time zone,
    browser_validation_state character varying(24),
    browser_visit_path character varying(512),
    import_state character varying(16),
    mission_id integer,
    ipv6_wait_until timestamp with time zone,
    job_id integer
);

CREATE SEQUENCE public.agent_tasks_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.agent_tasks_id_seq OWNED BY public.agent_tasks.id;

CREATE TABLE public.agent_turns (
    id integer NOT NULL,
    session_id integer NOT NULL,
    seq integer NOT NULL,
    role character varying(16) NOT NULL,
    content text NOT NULL,
    author_id integer,
    text text,
    steps text,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.agent_turns_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.agent_turns_id_seq OWNED BY public.agent_turns.id;

CREATE TABLE public.agents (
    id integer NOT NULL,
    project_id integer NOT NULL,
    name character varying(128) NOT NULL,
    callback_key_hash character varying(128) NOT NULL,
    call_in_key_hash character varying(128),
    call_in_url character varying(300),
    platform character varying(32),
    arch character varying(16),
    version character varying(32),
    hostname character varying(255),
    privileged boolean DEFAULT false NOT NULL,
    tools text,
    status character varying(16) DEFAULT 'offline'::character varying NOT NULL,
    last_seen timestamp with time zone,
    last_ip character varying(45),
    notes text,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    public_key character varying(64),
    enroll_token_hash character varying(128),
    enroll_expires_at timestamp with time zone,
    enroll_used_at timestamp with time zone,
    connection_mode character varying(16) DEFAULT 'callback'::character varying NOT NULL,
    target_os character varying(16),
    priority integer DEFAULT 100 NOT NULL,
    regions character varying(255),
    outbound_ip character varying(45),
    interfaces text,
    kex_public_key character varying(64),
    capacity integer,
    capacity_reason character varying(300),
    missing_tools text,
    retired_at timestamp with time zone,
    retired_reason character varying(300),
    retired_cleanup text,
    outbound_ip_source character varying(32),
    outbound_ip_note text,
    host_platform character varying(32),
    host_platform_source text,
    container character varying(32),
    parallel_override integer,
    debug boolean DEFAULT false NOT NULL,
    scan_countries character varying(512),
    proxy_enabled boolean DEFAULT false NOT NULL,
    public_name character varying(253),
    public_name_note character varying(300),
    can_bind_privileged boolean,
    bind_note character varying(300),
    cpu_idle double precision,
    mem_free double precision,
    disk_free double precision,
    pressure_history text,
    last_dispatch text,
    cloud_account_id integer,
    cloud_instance_id character varying(128),
    cloud_region character varying(32),
    cloud_eip_alloc_id character varying(128),
    cloud_state character varying(16),
    cloud_note character varying(500),
    cloud_ip_cycled_at timestamp with time zone,
    cloud_ip_cycles integer DEFAULT 0 NOT NULL,
    runner_kinds text,
    no_runner_kinds text,
    cloud_eip_leaked text,
    cloud_cycle_failures integer DEFAULT 0 NOT NULL,
    cloud_cycle_failed_at timestamp with time zone,
    boot_id character varying(64),
    boot_count integer DEFAULT 0 NOT NULL,
    last_boot_at timestamp with time zone,
    unclean_exits integer DEFAULT 0 NOT NULL,
    last_exit text,
    interrupted_tasks integer DEFAULT 0 NOT NULL,
    last_interrupted_at timestamp with time zone,
    proxy_allowed boolean,
    host_shell boolean,
    autoscaled boolean DEFAULT false NOT NULL,
    drain_requested_at timestamp with time zone,
    paused_at timestamp with time zone,
    welcome_enabled boolean DEFAULT true NOT NULL,
    welcome_port integer DEFAULT 9443 NOT NULL,
    ip_hold_at timestamp with time zone,
    ip_hold_reason text,
    cloud_setup_note character varying(500),
    cloud_provider character varying(16),
    ipv6_ok boolean,
    outbound_ipv6 character varying(45),
    ipv6_note text
);

CREATE SEQUENCE public.agents_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.agents_id_seq OWNED BY public.agents.id;

CREATE TABLE public.api_keys (
    id integer NOT NULL,
    user_id integer NOT NULL,
    name character varying(128) NOT NULL,
    prefix character varying(12) NOT NULL,
    key_hash character varying(255) NOT NULL,
    last_used_at timestamp with time zone,
    revoked boolean NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    bypass_approvals boolean DEFAULT false NOT NULL
);

CREATE SEQUENCE public.api_keys_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.api_keys_id_seq OWNED BY public.api_keys.id;

CREATE TABLE public.approval_rules (
    id integer NOT NULL,
    project_id integer,
    name character varying(200) NOT NULL,
    pattern_type character varying(16) NOT NULL,
    pattern text NOT NULL,
    effect character varying(16) DEFAULT 'require'::character varying NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    created_by_id integer,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    mission_id integer
);

CREATE SEQUENCE public.approval_rules_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.approval_rules_id_seq OWNED BY public.approval_rules.id;

CREATE TABLE public.approvals (
    id integer NOT NULL,
    project_id integer,
    session_id integer,
    tool_name character varying(128) NOT NULL,
    subject text NOT NULL,
    command text,
    subject_key character varying(64) NOT NULL,
    rule_id integer,
    status character varying(16) DEFAULT 'pending'::character varying NOT NULL,
    decided_by character varying(16),
    decided_by_user_id integer,
    decided_at timestamp with time zone,
    note text,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    ran_at timestamp with time zone,
    preview text,
    requested_by_id integer,
    min_role character varying(16) DEFAULT 'user'::character varying NOT NULL,
    poc_id integer
);

CREATE SEQUENCE public.approvals_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.approvals_id_seq OWNED BY public.approvals.id;

CREATE TABLE public.audit_events (
    id integer NOT NULL,
    at timestamp with time zone NOT NULL,
    source character varying(16) NOT NULL,
    action character varying(64) NOT NULL,
    username character varying(128),
    user_id integer,
    ip character varying(64),
    method character varying(8),
    path character varying(512),
    status integer,
    ms integer,
    project_code character varying(64),
    detail text
);

CREATE SEQUENCE public.audit_events_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.audit_events_id_seq OWNED BY public.audit_events.id;

CREATE TABLE public.autoscale_clouds (
    id integer NOT NULL,
    policy_id integer NOT NULL,
    provider character varying(16) NOT NULL,
    enabled boolean DEFAULT false NOT NULL,
    account_id integer,
    share integer DEFAULT 0 NOT NULL,
    cap integer,
    regions character varying(600),
    instance_type character varying(64)
);

CREATE SEQUENCE public.autoscale_clouds_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.autoscale_clouds_id_seq OWNED BY public.autoscale_clouds.id;

CREATE TABLE public.autoscale_leases (
    key character varying(80) NOT NULL,
    token character varying(32) NOT NULL,
    taken_at timestamp with time zone NOT NULL,
    expires_at timestamp with time zone NOT NULL
);

CREATE TABLE public.autoscale_policies (
    id integer NOT NULL,
    project_id integer,
    inherit boolean DEFAULT false NOT NULL,
    enabled boolean DEFAULT false NOT NULL,
    mode character varying(8) DEFAULT 'auto'::character varying NOT NULL,
    min_ghosts integer DEFAULT 1 NOT NULL,
    max_ghosts integer,
    hours double precision DEFAULT '0.25'::double precision NOT NULL,
    recycle_stale boolean DEFAULT true NOT NULL,
    server_url character varying(300),
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.autoscale_policies_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.autoscale_policies_id_seq OWNED BY public.autoscale_policies.id;

CREATE TABLE public.autoscale_states (
    project_id integer NOT NULL,
    clouds text,
    decisions text
);

CREATE TABLE public.binaries (
    id integer NOT NULL,
    project_id integer NOT NULL,
    name character varying(255) NOT NULL,
    size integer DEFAULT 0 NOT NULL,
    sha256 character varying(64),
    sha1 character varying(40),
    md5 character varying(32),
    created_by character varying(128),
    status character varying(12) DEFAULT 'uploading'::character varying NOT NULL,
    detail text,
    requested_by character varying(128),
    requested_at timestamp with time zone,
    started_at timestamp with time zone,
    finished_at timestamp with time zone,
    seconds integer,
    attempts integer DEFAULT 0 NOT NULL,
    ticket_hash character varying(64),
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.binaries_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.binaries_id_seq OWNED BY public.binaries.id;

CREATE TABLE public.binary_parts (
    binary_id integer NOT NULL,
    kind character varying(12) NOT NULL,
    n integer NOT NULL,
    sealed bytea NOT NULL
);

CREATE TABLE public.browser_jobs (
    id integer NOT NULL,
    project_id integer NOT NULL,
    agent_id integer,
    requested_by integer,
    kind character varying(16) NOT NULL,
    state character varying(16) NOT NULL,
    origin character varying(400) NOT NULL,
    note character varying(1000),
    owner_token_hash character varying(128),
    account_id integer,
    closed_at timestamp with time zone,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    recording_kind character varying(16),
    allow_invalid_tls boolean DEFAULT false NOT NULL,
    trace_sealed bytea,
    trace_nonce character varying(64),
    trace_key_version integer,
    trace_events integer,
    trace_bytes integer,
    trace_at timestamp with time zone,
    trace_dropped integer,
    replay_task_id integer
);

CREATE SEQUENCE public.browser_jobs_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.browser_jobs_id_seq OWNED BY public.browser_jobs.id;

CREATE TABLE public.browser_sessions (
    id integer NOT NULL,
    project_id integer NOT NULL,
    target_id integer,
    agent_id integer,
    identity character varying(64) DEFAULT 'anon'::character varying NOT NULL,
    state character varying(16) DEFAULT 'requested'::character varying NOT NULL,
    opened_by_id integer,
    opened_by_name character varying(100),
    lock_holder_id integer,
    lock_expires_at timestamp with time zone,
    last_at timestamp with time zone,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.browser_sessions_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.browser_sessions_id_seq OWNED BY public.browser_sessions.id;

CREATE TABLE public.categories (
    id integer NOT NULL,
    name character varying(80) NOT NULL,
    slug character varying(80) NOT NULL,
    color character varying(16),
    description text,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.categories_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.categories_id_seq OWNED BY public.categories.id;

CREATE TABLE public.cloud_accounts (
    id integer NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    project_id integer,
    provider character varying(16) DEFAULT 'aws'::character varying NOT NULL,
    access_key_id character varying(128),
    secret_key_sealed text,
    region character varying(32) DEFAULT 'us-east-1'::character varying NOT NULL,
    instance_type character varying(64) DEFAULT 't3.small'::character varying NOT NULL,
    ami_id character varying(255),
    subnet_id character varying(255),
    security_group_id character varying(255),
    key_name character varying(128),
    ghost_image character varying(255) DEFAULT 'cr0n1cx/ghost:develop'::character varying NOT NULL,
    server_url character varying(300),
    max_instances integer DEFAULT 10 NOT NULL,
    rotate_minutes integer DEFAULT 10 NOT NULL,
    ghost_insecure boolean DEFAULT false NOT NULL,
    ghost_auto_update boolean DEFAULT true NOT NULL,
    autoscale_enabled boolean DEFAULT false NOT NULL,
    autoscale_hours double precision DEFAULT '0.25'::double precision NOT NULL,
    autoscale_regions character varying(600),
    autoscale_min integer DEFAULT 1 NOT NULL,
    autoscale_max integer,
    autoscale_recycle_stale boolean DEFAULT true NOT NULL,
    ghost_memory_limit_mib integer,
    provider_config text,
    failures_cleared_at timestamp with time zone,
    ghost_ipv6 boolean DEFAULT false NOT NULL
);

CREATE SEQUENCE public.cloud_accounts_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.cloud_accounts_id_seq OWNED BY public.cloud_accounts.id;

CREATE TABLE public.credentials (
    id integer NOT NULL,
    project_id integer NOT NULL,
    host character varying(255),
    service character varying(128),
    port integer,
    username character varying(255),
    secret text,
    kind character varying(16) NOT NULL,
    source character varying(500),
    validated character varying(16) NOT NULL,
    notes text,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.credentials_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.credentials_id_seq OWNED BY public.credentials.id;

CREATE TABLE public.cve_records (
    id character varying(32) NOT NULL,
    published timestamp with time zone,
    modified timestamp with time zone,
    summary text,
    cvss_score double precision,
    cvss_vector character varying(128),
    severity character varying(16),
    cpes text,
    products text,
    kev boolean,
    kev_added timestamp with time zone,
    kev_due timestamp with time zone,
    epss double precision,
    epss_percentile double precision,
    cpe_ranges text
);

CREATE TABLE public.decepticon_files (
    id integer NOT NULL,
    project_id integer NOT NULL,
    engagement character varying(120) NOT NULL,
    path character varying(700) NOT NULL,
    path_hash character varying(64) NOT NULL,
    sha256 character varying(64) NOT NULL,
    size integer NOT NULL,
    note character varying(200) NOT NULL,
    content bytea NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.decepticon_files_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.decepticon_files_id_seq OWNED BY public.decepticon_files.id;

CREATE TABLE public.decepticon_links (
    project_id integer NOT NULL,
    enabled boolean DEFAULT false NOT NULL,
    token_hash character varying(64),
    token_prefix character varying(16),
    last_sync_at timestamp with time zone,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE TABLE public.discovered_assets (
    id integer NOT NULL,
    project_id integer NOT NULL,
    kind character varying(8) NOT NULL,
    value text NOT NULL,
    value_hash character varying(64) NOT NULL,
    provider character varying(32),
    source character varying(24) NOT NULL,
    reason character varying(500),
    barred boolean DEFAULT false NOT NULL,
    seen_near text,
    task_id integer,
    asset_id integer,
    file_id integer,
    asset_url text,
    file_path text,
    page_url text,
    match_offset integer,
    match_text character varying(200),
    first_seen timestamp with time zone NOT NULL,
    last_seen timestamp with time zone NOT NULL,
    times_seen integer NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    moved_at timestamp with time zone,
    moved_by character varying(128),
    moved_reason text,
    target_id integer,
    scope_entry_id integer
);

CREATE SEQUENCE public.discovered_assets_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.discovered_assets_id_seq OWNED BY public.discovered_assets.id;

CREATE TABLE public.dns_records (
    id integer NOT NULL,
    target_id integer NOT NULL,
    rtype character varying(12) NOT NULL,
    name character varying(255) NOT NULL,
    value text NOT NULL,
    value_sha character varying(64) NOT NULL,
    ttl integer,
    first_seen timestamp with time zone NOT NULL,
    last_seen timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.dns_records_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.dns_records_id_seq OWNED BY public.dns_records.id;

CREATE TABLE public.domain_candidates (
    id integer NOT NULL,
    project_id integer NOT NULL,
    name character varying(255) NOT NULL,
    root_domain character varying(255) NOT NULL,
    source character varying(16) NOT NULL,
    score integer NOT NULL,
    reason character varying(500),
    state character varying(16) NOT NULL,
    times_seen integer NOT NULL,
    decided_by integer,
    decided_at timestamp with time zone,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.domain_candidates_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.domain_candidates_id_seq OWNED BY public.domain_candidates.id;

CREATE TABLE public.domain_searches (
    id integer NOT NULL,
    project_id integer NOT NULL,
    domain character varying(255) NOT NULL,
    runs integer NOT NULL,
    last_run_at timestamp with time zone,
    candidates_found integer NOT NULL,
    known_at_last_run integer NOT NULL,
    requested_by integer,
    note text,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.domain_searches_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.domain_searches_id_seq OWNED BY public.domain_searches.id;

CREATE TABLE public.events (
    id integer NOT NULL,
    target_id integer NOT NULL,
    at timestamp with time zone NOT NULL,
    kind character varying(16) NOT NULL,
    summary text NOT NULL,
    detail text,
    actor character varying(128),
    user_id integer,
    source character varying(255)
);

CREATE SEQUENCE public.events_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.events_id_seq OWNED BY public.events.id;

CREATE TABLE public.exploits (
    id integer NOT NULL,
    title text NOT NULL,
    path character varying(512),
    author character varying(255),
    published character varying(32),
    platform character varying(64),
    type character varying(32),
    port integer,
    verified boolean DEFAULT false NOT NULL,
    cves text
);

CREATE TABLE public.exploration_anchors (
    id integer NOT NULL,
    project_id integer NOT NULL,
    node_id integer NOT NULL,
    target_id integer NOT NULL,
    service_id integer,
    web_id integer,
    endpoint text,
    endpoint_hash character varying(64),
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.exploration_anchors_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.exploration_anchors_id_seq OWNED BY public.exploration_anchors.id;

CREATE TABLE public.exploration_edges (
    id integer NOT NULL,
    project_id integer NOT NULL,
    src_id integer NOT NULL,
    dst_id integer NOT NULL,
    edge_type character varying(16) NOT NULL,
    created_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.exploration_edges_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.exploration_edges_id_seq OWNED BY public.exploration_edges.id;

CREATE TABLE public.exploration_nodes (
    id integer NOT NULL,
    project_id integer NOT NULL,
    session_id integer,
    node_type character varying(16) NOT NULL,
    title character varying(1000) NOT NULL,
    detail text,
    outcome character varying(16),
    source character varying(16) DEFAULT 'assistant'::character varying NOT NULL,
    actor character varying(128),
    logbook_id integer,
    vuln_id integer,
    task_id integer,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.exploration_nodes_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.exploration_nodes_id_seq OWNED BY public.exploration_nodes.id;

CREATE TABLE public.facts (
    id integer NOT NULL,
    project_id integer NOT NULL,
    kind character varying(8) NOT NULL,
    subject character varying(200) NOT NULL,
    body text NOT NULL,
    source character varying(64),
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.facts_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.facts_id_seq OWNED BY public.facts.id;

CREATE TABLE public.feed_state (
    source character varying(32) NOT NULL,
    last_success_at timestamp with time zone,
    last_attempt_at timestamp with time zone,
    cursor character varying(64),
    records integer DEFAULT 0 NOT NULL,
    error character varying(500),
    running boolean DEFAULT false NOT NULL
);

CREATE TABLE public.finding_evidence_quotes (
    id integer NOT NULL,
    vuln_id integer NOT NULL,
    quote text NOT NULL,
    present boolean,
    checked_at timestamp with time zone,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.finding_evidence_quotes_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.finding_evidence_quotes_id_seq OWNED BY public.finding_evidence_quotes.id;

CREATE TABLE public.finding_files (
    id integer NOT NULL,
    vuln_id integer NOT NULL,
    key character varying(64) NOT NULL,
    asset_id integer,
    url text NOT NULL,
    path text NOT NULL,
    main boolean DEFAULT false NOT NULL,
    code text DEFAULT ''::text NOT NULL,
    seen_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.finding_files_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.finding_files_id_seq OWNED BY public.finding_files.id;

CREATE TABLE public.finding_secrets (
    id integer NOT NULL,
    vuln_id integer NOT NULL,
    secret text NOT NULL,
    detector character varying(128),
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    asset_url text,
    path text,
    line integer,
    secret_enc text,
    enc_alg character varying(64),
    enc_key_id character varying(64),
    validation_status character varying(16),
    validator character varying(128),
    validation_contacted text,
    validation_message character varying(500),
    validated_at timestamp with time zone,
    validation_requested_at timestamp with time zone,
    validation_requested_by character varying(200)
);

CREATE SEQUENCE public.finding_secrets_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.finding_secrets_id_seq OWNED BY public.finding_secrets.id;

CREATE TABLE public.finding_sweeps (
    id integer NOT NULL,
    project_id integer NOT NULL,
    target_id integer NOT NULL,
    scanner character varying(64) NOT NULL,
    at timestamp with time zone NOT NULL,
    manifest character varying(32)
);

CREATE SEQUENCE public.finding_sweeps_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.finding_sweeps_id_seq OWNED BY public.finding_sweeps.id;

CREATE TABLE public.finding_traffic (
    id integer NOT NULL,
    vuln_id integer NOT NULL,
    web_address_id integer NOT NULL,
    role character varying(8) DEFAULT 'proof'::character varying NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.finding_traffic_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.finding_traffic_id_seq OWNED BY public.finding_traffic.id;

CREATE TABLE public.ghost_blocks (
    id integer NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    agent_id integer NOT NULL,
    project_id integer NOT NULL,
    host character varying(255) NOT NULL,
    waf character varying(64),
    status integer,
    evidence character varying(500),
    hits integer DEFAULT 1 NOT NULL,
    first_seen timestamp with time zone NOT NULL,
    last_seen timestamp with time zone NOT NULL,
    cleared_at timestamp with time zone
);

CREATE SEQUENCE public.ghost_blocks_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.ghost_blocks_id_seq OWNED BY public.ghost_blocks.id;

CREATE TABLE public.ghost_ip_history (
    id integer NOT NULL,
    agent_id integer,
    project_id integer NOT NULL,
    ghost_name character varying(128),
    ip character varying(45) NOT NULL,
    source character varying(64),
    allocated_at timestamp with time zone NOT NULL,
    released_at timestamp with time zone
);

CREATE SEQUENCE public.ghost_ip_history_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.ghost_ip_history_id_seq OWNED BY public.ghost_ip_history.id;

CREATE TABLE public.groups (
    id integer NOT NULL,
    name character varying(64) NOT NULL,
    description text,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.groups_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.groups_id_seq OWNED BY public.groups.id;

CREATE TABLE public.health_samples (
    id integer NOT NULL,
    service character varying(32) NOT NULL,
    at timestamp with time zone NOT NULL,
    ok integer DEFAULT 0 NOT NULL,
    errors integer DEFAULT 0 NOT NULL,
    latency_ms double precision
);

CREATE SEQUENCE public.health_samples_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.health_samples_id_seq OWNED BY public.health_samples.id;

CREATE TABLE public.implants (
    id integer NOT NULL,
    target_id integer NOT NULL,
    framework character varying(32) NOT NULL,
    implant_id character varying(128) NOT NULL,
    listener character varying(255),
    "user" character varying(255),
    domain character varying(255),
    process character varying(255),
    pid integer,
    arch character varying(32),
    integrity character varying(16),
    internal_ip character varying(45),
    external_ip character varying(45),
    os character varying(255),
    first_seen timestamp with time zone,
    last_seen timestamp with time zone,
    active boolean,
    note text,
    extra text,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.implants_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.implants_id_seq OWNED BY public.implants.id;

CREATE TABLE public.import_jobs (
    id integer NOT NULL,
    project_id integer NOT NULL,
    requested_by integer,
    filename character varying(300) NOT NULL,
    fmt character varying(32) NOT NULL,
    mode character varying(8) NOT NULL,
    status character varying(16) NOT NULL,
    rows_done integer DEFAULT 0 NOT NULL,
    rows_total integer,
    hosts_seen integer DEFAULT 0 NOT NULL,
    started_at timestamp with time zone,
    finished_at timestamp with time zone,
    error text,
    result text,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    origin character varying(8)
);

CREATE SEQUENCE public.import_jobs_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.import_jobs_id_seq OWNED BY public.import_jobs.id;

CREATE TABLE public.intel_files (
    id integer NOT NULL,
    target_id integer NOT NULL,
    path character varying(512) NOT NULL,
    body text NOT NULL,
    revision integer NOT NULL,
    deleted_at timestamp with time zone,
    updated_by character varying(255) NOT NULL,
    source character varying(32) NOT NULL,
    origin_key character varying(100),
    origin_hash character varying(64),
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    CONSTRAINT ck_intel_files_root_agents_reserved CHECK ((NOT (((path)::text = 'AGENTS.md'::text) OR starts_with((path)::text, 'AGENTS.md/'::text))))
);

CREATE SEQUENCE public.intel_files_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.intel_files_id_seq OWNED BY public.intel_files.id;

CREATE TABLE public.intel_links (
    id integer NOT NULL,
    file_id integer NOT NULL,
    kind character varying(16) NOT NULL,
    ref_id integer NOT NULL,
    CONSTRAINT ck_intel_links_kind CHECK ((kind IN ('finding', 'web', 'logbook', 'poc', 'intel-file')))
);

CREATE SEQUENCE public.intel_links_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.intel_links_id_seq OWNED BY public.intel_links.id;

CREATE TABLE public.intel_revisions (
    id integer NOT NULL,
    file_id integer NOT NULL,
    revision integer NOT NULL,
    path character varying(512) NOT NULL,
    body text NOT NULL,
    operation character varying(16) NOT NULL,
    actor character varying(255) NOT NULL,
    source character varying(32) NOT NULL,
    reason text NOT NULL,
    created_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.intel_revisions_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.intel_revisions_id_seq OWNED BY public.intel_revisions.id;

CREATE TABLE public.job_goals (
    id integer NOT NULL,
    project_id integer NOT NULL,
    job_id integer NOT NULL,
    title character varying(500) NOT NULL,
    status character varying(8) DEFAULT 'open'::character varying NOT NULL,
    evidence text,
    set_by character varying(128) NOT NULL,
    met_by character varying(128),
    met_at timestamp with time zone,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.job_goals_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.job_goals_id_seq OWNED BY public.job_goals.id;

CREATE TABLE public.known_software (
    id integer NOT NULL,
    project_id integer NOT NULL,
    name character varying(255) NOT NULL,
    name_key character varying(64) NOT NULL,
    document text NOT NULL,
    revision integer DEFAULT 1 NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.known_software_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.known_software_id_seq OWNED BY public.known_software.id;

CREATE TABLE public.legacy_report_renders (
    id integer CONSTRAINT report_renders_id_not_null NOT NULL,
    report_id integer CONSTRAINT report_renders_report_id_not_null NOT NULL,
    fmt character varying(8) CONSTRAINT report_renders_fmt_not_null NOT NULL,
    data bytea CONSTRAINT report_renders_data_not_null NOT NULL,
    bytes integer CONSTRAINT report_renders_bytes_not_null NOT NULL,
    rendered_at timestamp with time zone CONSTRAINT report_renders_rendered_at_not_null NOT NULL
);

CREATE TABLE public.llm_call_contents (
    id integer NOT NULL,
    llm_call_id integer NOT NULL,
    system text,
    input text,
    output text,
    truncated boolean DEFAULT false NOT NULL,
    withheld text,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.llm_call_contents_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.llm_call_contents_id_seq OWNED BY public.llm_call_contents.id;

CREATE TABLE public.llm_calls (
    id integer NOT NULL,
    project_id integer,
    session_id integer,
    user_id integer,
    kind character varying(32) DEFAULT 'chat'::character varying NOT NULL,
    label character varying(200),
    provider character varying(16) DEFAULT ''::character varying NOT NULL,
    model character varying(128) DEFAULT ''::character varying NOT NULL,
    prompt_tokens integer DEFAULT 0 NOT NULL,
    completion_tokens integer DEFAULT 0 NOT NULL,
    cache_read_tokens integer DEFAULT 0 NOT NULL,
    cache_write_tokens integer DEFAULT 0 NOT NULL,
    total_tokens integer DEFAULT 0 NOT NULL,
    turns integer DEFAULT 0 NOT NULL,
    stop_reason character varying(32),
    duration_ms integer,
    started_at timestamp with time zone,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    job_id integer,
    connection character varying(128),
    cost double precision
);

CREATE SEQUENCE public.llm_calls_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.llm_calls_id_seq OWNED BY public.llm_calls.id;

CREATE TABLE public.llm_connections (
    id integer NOT NULL,
    name character varying(128) NOT NULL,
    provider character varying(16) NOT NULL,
    model character varying(128) NOT NULL,
    base_url text,
    token text,
    token_enc text,
    enc_alg character varying(32),
    enc_key_id character varying(64),
    enabled boolean DEFAULT true NOT NULL,
    price_in double precision,
    price_out double precision,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.llm_connections_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.llm_connections_id_seq OWNED BY public.llm_connections.id;

CREATE TABLE public.llm_profiles (
    id integer NOT NULL,
    project_id integer NOT NULL,
    priority integer DEFAULT 0 NOT NULL,
    name character varying(128) NOT NULL,
    provider character varying(16) NOT NULL,
    model character varying(128) NOT NULL,
    token text,
    base_url text,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.llm_profiles_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.llm_profiles_id_seq OWNED BY public.llm_profiles.id;

CREATE TABLE public.magic_links (
    id integer NOT NULL,
    user_id integer NOT NULL,
    token_hash character varying(255) NOT NULL,
    purpose character varying(16) NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    used_at timestamp with time zone,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.magic_links_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.magic_links_id_seq OWNED BY public.magic_links.id;

CREATE TABLE public.mcp_servers (
    id integer NOT NULL,
    slug character varying(20) NOT NULL,
    name character varying(80) NOT NULL,
    url character varying(500) NOT NULL,
    enabled boolean DEFAULT false NOT NULL,
    agents json NOT NULL,
    header character varying(64) NOT NULL,
    secret text NOT NULL,
    secret_enc text,
    enc_alg character varying(64),
    enc_key_id character varying(64),
    tools json,
    tools_at timestamp with time zone,
    last_ok_at timestamp with time zone,
    last_error_at timestamp with time zone,
    last_error character varying(500),
    latency_ms integer,
    created_by_id integer,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.mcp_servers_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.mcp_servers_id_seq OWNED BY public.mcp_servers.id;

CREATE TABLE public.nuclei_template_cves (
    cve_id character varying(32) NOT NULL,
    path character varying(255)
);

CREATE TABLE public.pocs (
    id integer NOT NULL,
    target_id integer NOT NULL,
    title character varying(500) NOT NULL,
    status character varying(32) NOT NULL,
    path character varying(1000),
    exit_code integer,
    notes text,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    vuln_id integer,
    template text,
    target_url text,
    validated_at timestamp with time zone,
    verdict text,
    needs_secret boolean DEFAULT false NOT NULL,
    language character varying(8) DEFAULT 'nuclei'::character varying NOT NULL,
    approved_by_id integer,
    approved_at timestamp with time zone,
    approved_sha256 character varying(64),
    retest_of_id integer,
    retest_verdict character varying(32),
    retested_at timestamp with time zone,
    held boolean DEFAULT false NOT NULL,
    auto_approved boolean DEFAULT false NOT NULL
);

CREATE SEQUENCE public.pocs_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.pocs_id_seq OWNED BY public.pocs.id;

CREATE TABLE public.port_scan_coverage (
    id integer NOT NULL,
    target_id integer NOT NULL,
    protocol character varying(8) NOT NULL,
    technique character varying(16) NOT NULL,
    port_lo integer NOT NULL,
    port_hi integer NOT NULL,
    scanned_at timestamp with time zone NOT NULL,
    source character varying(64)
);

CREATE SEQUENCE public.port_scan_coverage_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.port_scan_coverage_id_seq OWNED BY public.port_scan_coverage.id;

CREATE TABLE public.project_acls (
    id integer NOT NULL,
    project_id integer NOT NULL,
    user_id integer,
    group_id integer,
    role character varying(16) NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    CONSTRAINT ck_acl_exactly_one_subject CHECK ((((user_id IS NOT NULL) AND (group_id IS NULL)) OR ((user_id IS NULL) AND (group_id IS NOT NULL))))
);

CREATE SEQUENCE public.project_acls_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.project_acls_id_seq OWNED BY public.project_acls.id;

CREATE TABLE public.project_category_links (
    id integer NOT NULL,
    project_id integer NOT NULL,
    category_id integer NOT NULL
);

CREATE SEQUENCE public.project_category_links_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.project_category_links_id_seq OWNED BY public.project_category_links.id;

CREATE TABLE public.project_contacts (
    id integer NOT NULL,
    project_id integer NOT NULL,
    name character varying(255) NOT NULL,
    email character varying(255),
    phone character varying(64),
    title character varying(255),
    primary_contact boolean NOT NULL,
    notes text,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.project_contacts_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.project_contacts_id_seq OWNED BY public.project_contacts.id;

CREATE TABLE public.project_mcp_servers (
    project_id integer NOT NULL,
    server_id integer NOT NULL,
    allowed_by_id integer,
    allowed_at timestamp with time zone NOT NULL
);

CREATE TABLE public.project_scope (
    id integer NOT NULL,
    project_id integer NOT NULL,
    kind character varying(16) NOT NULL,
    value character varying(255) NOT NULL,
    included boolean NOT NULL,
    notes text,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    country character varying(2),
    include_subdomains boolean DEFAULT false NOT NULL
);

CREATE SEQUENCE public.project_scope_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.project_scope_id_seq OWNED BY public.project_scope.id;

CREATE TABLE public.project_slack_members (
    id integer NOT NULL,
    project_id integer NOT NULL,
    user_id integer NOT NULL,
    handle character varying(128),
    slack_user_id character varying(32),
    confirmed_at timestamp with time zone,
    declined_at timestamp with time zone,
    invite_result text,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.project_slack_members_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.project_slack_members_id_seq OWNED BY public.project_slack_members.id;

CREATE TABLE public.project_templates (
    id integer NOT NULL,
    name character varying(120) NOT NULL,
    slug character varying(120) NOT NULL,
    description text,
    body text DEFAULT '{}'::text NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.project_templates_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.project_templates_id_seq OWNED BY public.project_templates.id;

CREATE TABLE public.projects (
    id integer NOT NULL,
    code character varying(64) NOT NULL,
    name character varying(255) NOT NULL,
    client character varying(255),
    description text,
    status character varying(16) NOT NULL,
    slack_token text,
    slack_channel character varying(128),
    slack_delivery character varying(16) NOT NULL,
    agent_provider character varying(16),
    agent_anthropic_token text,
    agent_openai_token text,
    agent_model character varying(128),
    slack_private boolean,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    codename character varying(64),
    ghost_mode character varying(16) DEFAULT 'mesh'::character varying CONSTRAINT projects_jaws_mode_not_null NOT NULL,
    slack_channel_id character varying(32),
    slack_channel_checked_at timestamp with time zone,
    slack_channel_error character varying(300),
    ghost_max_parallel integer DEFAULT 0 CONSTRAINT projects_jaws_max_parallel_not_null NOT NULL,
    auto_amass boolean DEFAULT false NOT NULL,
    auto_resolve_ips boolean DEFAULT false NOT NULL,
    auto_reverse_dns boolean DEFAULT false NOT NULL,
    auto_nmap character varying(16) DEFAULT 'off'::character varying NOT NULL,
    url_wordlist text,
    auto_web character varying(16) DEFAULT 'off'::character varying NOT NULL,
    user_agent character varying(200),
    scan_countries character varying(512),
    auto_nuclei character varying(16) DEFAULT 'off'::character varying NOT NULL,
    engagement_starts_at timestamp with time zone,
    engagement_ends_at timestamp with time zone,
    max_impact character varying(16) DEFAULT 'destructive'::character varying NOT NULL,
    auto_vhost boolean DEFAULT false NOT NULL,
    auto_httpx boolean DEFAULT false NOT NULL,
    kitchen_sink boolean DEFAULT false NOT NULL,
    agent_local_base_url text,
    agent_local_token text,
    auto_poc character varying(16) DEFAULT 'off'::character varying NOT NULL,
    target_color_legend text,
    validate_secrets boolean DEFAULT true NOT NULL,
    nmap_aggressive boolean DEFAULT true NOT NULL,
    ghost_kind_limits text,
    ghost_post_install text,
    noise_profile character varying(16) DEFAULT 'balanced'::character varying NOT NULL,
    autonomy_max_cycles integer DEFAULT 0 NOT NULL,
    user_agent_random boolean DEFAULT false NOT NULL,
    slack_verbosity character varying(16),
    autonomy_fire_probes boolean DEFAULT false NOT NULL,
    auto_version_confirm boolean DEFAULT true NOT NULL,
    next_report_number integer DEFAULT 1 NOT NULL,
    ghost_proxy_policy jsonb,
    slack_disabled boolean DEFAULT false NOT NULL,
    agentic_testing boolean DEFAULT false NOT NULL,
    agentic_auto_approve boolean DEFAULT false NOT NULL,
    agentic_by_id integer,
    agentic_auto_by_id integer,
    agentic_auto_edit boolean DEFAULT false NOT NULL,
    trash_retention_days integer,
    auto_triage boolean DEFAULT true NOT NULL,
    auto_params boolean DEFAULT false NOT NULL,
    auto_graphql boolean DEFAULT false NOT NULL,
    auto_shares boolean DEFAULT false NOT NULL,
    auto_xss boolean DEFAULT false NOT NULL,
    auto_jwt character varying(16) DEFAULT 'off'::character varying NOT NULL,
    scan_cursor character varying(160),
    auto_repo_scan boolean DEFAULT false NOT NULL,
    auto_source_checks boolean DEFAULT false NOT NULL,
    llm_connection_id integer,
    agent_max_jobs integer,
    agent_token_limit bigint,
    agent_cost_limit double precision,
    agentic_lead boolean DEFAULT false NOT NULL
);

CREATE SEQUENCE public.projects_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.projects_id_seq OWNED BY public.projects.id;

CREATE TABLE public.proxy_connections (
    id integer NOT NULL,
    project_id integer,
    agent_id integer,
    grant_id integer,
    host character varying(253) NOT NULL,
    port integer NOT NULL,
    outcome character varying(24) NOT NULL,
    reason character varying(300),
    at timestamp with time zone NOT NULL,
    closed_at timestamp with time zone,
    bytes_up bigint,
    bytes_down bigint,
    tls_sni character varying(253),
    transport character varying(16),
    asset_key character varying(253)
);

CREATE SEQUENCE public.proxy_connections_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.proxy_connections_id_seq OWNED BY public.proxy_connections.id;

CREATE TABLE public.proxy_grants (
    id integer NOT NULL,
    agent_id integer NOT NULL,
    project_id integer NOT NULL,
    username character varying(64) NOT NULL,
    password_hash character varying(128) NOT NULL,
    created_by integer,
    note character varying(300),
    revoked_at timestamp with time zone,
    expires_at timestamp with time zone,
    last_used_at timestamp with time zone,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.proxy_grants_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.proxy_grants_id_seq OWNED BY public.proxy_grants.id;

CREATE TABLE public.report_blobs (
    id integer NOT NULL,
    sha256 character varying(64) NOT NULL,
    mime character varying(120) NOT NULL,
    size integer NOT NULL,
    ciphertext bytea NOT NULL,
    nonce character varying(64),
    key_version integer,
    created_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.report_blobs_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.report_blobs_id_seq OWNED BY public.report_blobs.id;

CREATE TABLE public.report_events (
    id integer NOT NULL,
    report_id integer NOT NULL,
    kind character varying(16) NOT NULL,
    revision integer,
    actor character varying(200),
    recipient character varying(200),
    channel character varying(40),
    at timestamp with time zone NOT NULL,
    detail text
);

CREATE SEQUENCE public.report_events_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.report_events_id_seq OWNED BY public.report_events.id;

CREATE TABLE public.report_files (
    id integer NOT NULL,
    revision_id integer NOT NULL,
    blob_id integer NOT NULL,
    path character varying(255) NOT NULL,
    kind character varying(16) NOT NULL,
    caption character varying(500),
    "position" integer DEFAULT 0 NOT NULL,
    created_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.report_files_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.report_files_id_seq OWNED BY public.report_files.id;

CREATE TABLE public.report_pack_revisions (
    id integer NOT NULL,
    pack_id integer NOT NULL,
    revision integer NOT NULL,
    manifest jsonb NOT NULL,
    documents jsonb NOT NULL,
    sha256 character varying(64) NOT NULL,
    note text,
    author character varying(200),
    created_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.report_pack_revisions_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.report_pack_revisions_id_seq OWNED BY public.report_pack_revisions.id;

CREATE TABLE public.report_packs (
    id integer NOT NULL,
    project_id integer,
    slug character varying(60) NOT NULL,
    name character varying(200) NOT NULL,
    builtin boolean DEFAULT false NOT NULL,
    archived_at timestamp with time zone,
    created_by integer,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.report_packs_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.report_packs_id_seq OWNED BY public.report_packs.id;

CREATE SEQUENCE public.report_renders_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.report_renders_id_seq OWNED BY public.legacy_report_renders.id;

CREATE TABLE public.report_revision_targets (
    id integer NOT NULL,
    revision_id integer NOT NULL,
    target_id integer,
    label text NOT NULL
);

CREATE SEQUENCE public.report_revision_targets_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.report_revision_targets_id_seq OWNED BY public.report_revision_targets.id;

CREATE TABLE public.report_revisions (
    id integer NOT NULL,
    report_id integer NOT NULL,
    revision integer NOT NULL,
    title character varying(300) NOT NULL,
    markdown text DEFAULT ''::text NOT NULL,
    sha256 character varying(64) NOT NULL,
    pack_revision_id integer,
    author character varying(200),
    source character varying(16) DEFAULT 'edit'::character varying NOT NULL,
    change_note text,
    created_at timestamp with time zone NOT NULL,
    severity character varying(16),
    CONSTRAINT ck_report_revision_severity CHECK ((severity IN ('critical', 'high', 'medium', 'low', 'info')))
);

CREATE SEQUENCE public.report_revisions_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.report_revisions_id_seq OWNED BY public.report_revisions.id;

CREATE TABLE public.reports (
    id integer NOT NULL,
    project_id integer NOT NULL,
    kind character varying(16),
    fmt character varying(8),
    title character varying(300) NOT NULL,
    status character varying(16),
    requested_by integer,
    started_at timestamp with time zone,
    finished_at timestamp with time zone,
    error text,
    content text,
    size_bytes integer,
    summary text,
    emailed_to character varying(255),
    email_error character varying(500),
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    archived_at timestamp with time zone,
    pack_revision_id integer,
    slug character varying(120),
    revision integer DEFAULT 0 NOT NULL,
    created_by integer,
    number integer,
    "position" integer
);

CREATE SEQUENCE public.reports_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.reports_id_seq OWNED BY public.reports.id;

CREATE TABLE public.repositories (
    id integer NOT NULL,
    project_id integer NOT NULL,
    target_id integer,
    provider character varying(16) NOT NULL,
    url character varying(1000) NOT NULL,
    url_key character varying(64) NOT NULL,
    owner character varying(255),
    name character varying(255) NOT NULL,
    visibility character varying(16) DEFAULT 'unknown'::character varying NOT NULL,
    default_branch character varying(255),
    access character varying(24) NOT NULL,
    notes text,
    found_by_vuln_id integer,
    authorized_basis character varying(16),
    authorized_by character varying(128),
    authorized_at timestamp with time zone,
    cred_kind character varying(16),
    cred_username character varying(255),
    cred_sealed text,
    credential_id integer,
    cred_host character varying(300),
    ssh_host_key text,
    ref character varying(255),
    full_history boolean DEFAULT false NOT NULL,
    status character varying(16) DEFAULT 'new'::character varying NOT NULL,
    status_detail text,
    commit character varying(64),
    committed_at timestamp with time zone,
    commits integer,
    snapshot character varying(40),
    size_bytes bigint DEFAULT '0'::bigint NOT NULL,
    file_count integer DEFAULT 0 NOT NULL,
    skipped text,
    pulled_at timestamp with time zone,
    created_by character varying(128),
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.repositories_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.repositories_id_seq OWNED BY public.repositories.id;

CREATE TABLE public.repository_checks (
    id integer NOT NULL,
    project_id integer NOT NULL,
    slug character varying(80) NOT NULL,
    definition text,
    state character varying(8) DEFAULT 'on'::character varying NOT NULL,
    from_vuln_id integer,
    created_by character varying(128),
    reviewed_by character varying(128),
    created_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.repository_checks_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.repository_checks_id_seq OWNED BY public.repository_checks.id;

CREATE TABLE public.repository_dependencies (
    id integer NOT NULL,
    repository_id integer NOT NULL,
    key character varying(64) NOT NULL,
    ecosystem character varying(16) NOT NULL,
    name character varying(255) NOT NULL,
    version character varying(128) NOT NULL,
    file_path character varying(1024) NOT NULL,
    advisories text
);

CREATE SEQUENCE public.repository_dependencies_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.repository_dependencies_id_seq OWNED BY public.repository_dependencies.id;

CREATE TABLE public.repository_leads (
    id integer NOT NULL,
    repository_id integer NOT NULL,
    kind character varying(8) NOT NULL,
    key character varying(64) NOT NULL,
    value character varying(1000) NOT NULL,
    detail character varying(64),
    file_path character varying(1024) NOT NULL,
    line_number integer,
    commit character varying(64),
    state character varying(12) DEFAULT 'new'::character varying NOT NULL,
    target_id integer,
    decided_by character varying(128)
);

CREATE SEQUENCE public.repository_leads_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.repository_leads_id_seq OWNED BY public.repository_leads.id;

CREATE TABLE public.repository_links (
    id integer NOT NULL,
    repository_id integer NOT NULL,
    target_id integer,
    software_id integer,
    created_by character varying(128),
    created_at timestamp with time zone NOT NULL,
    CONSTRAINT ck_repolink_one CHECK (((target_id IS NULL) <> (software_id IS NULL)))
);

CREATE SEQUENCE public.repository_links_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.repository_links_id_seq OWNED BY public.repository_links.id;

CREATE TABLE public.repository_pulls (
    id integer NOT NULL,
    repository_id integer NOT NULL,
    via character varying(8) NOT NULL,
    source character varying(255),
    source_ip character varying(64),
    task_id integer,
    ref character varying(255),
    full_history boolean DEFAULT false NOT NULL,
    status character varying(16) DEFAULT 'queued'::character varying NOT NULL,
    error text,
    commit character varying(64),
    previous_commit character varying(64),
    changed_files integer,
    size_bytes bigint,
    requested_by character varying(128),
    then_scan character varying(64),
    created_at timestamp with time zone NOT NULL,
    finished_at timestamp with time zone
);

CREATE SEQUENCE public.repository_pulls_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.repository_pulls_id_seq OWNED BY public.repository_pulls.id;

CREATE TABLE public.repository_review_candidates (
    id integer NOT NULL,
    review_id integer NOT NULL,
    key character varying(64) NOT NULL,
    path character varying(1024) NOT NULL,
    line integer NOT NULL,
    quote text NOT NULL,
    title character varying(300) NOT NULL,
    detail text NOT NULL,
    severity character varying(16) DEFAULT 'medium'::character varying NOT NULL,
    cvss_vector character varying(128),
    fix text,
    slugs text DEFAULT '[]'::text NOT NULL,
    passes text DEFAULT '[]'::text NOT NULL,
    verdict character varying(12),
    reason text,
    vuln_id integer
);

CREATE SEQUENCE public.repository_review_candidates_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.repository_review_candidates_id_seq OWNED BY public.repository_review_candidates.id;

CREATE TABLE public.repository_review_units (
    id integer NOT NULL,
    review_id integer NOT NULL,
    kind character varying(8) NOT NULL,
    slug character varying(80) NOT NULL,
    pass_no integer DEFAULT 1 NOT NULL,
    files text DEFAULT '[]'::text NOT NULL,
    digest character varying(64),
    candidate_id integer,
    vuln_id integer,
    status character varying(8) DEFAULT 'queued'::character varying NOT NULL,
    attempts integer DEFAULT 0 NOT NULL,
    tokens integer DEFAULT 0 NOT NULL,
    detail text
);

CREATE SEQUENCE public.repository_review_units_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.repository_review_units_id_seq OWNED BY public.repository_review_units.id;

CREATE TABLE public.repository_reviews (
    id integer NOT NULL,
    repository_id integer NOT NULL,
    commit character varying(64),
    status character varying(16) DEFAULT 'planning'::character varying NOT NULL,
    detail text,
    changed_only boolean DEFAULT false NOT NULL,
    fresh boolean DEFAULT false NOT NULL,
    passes integer DEFAULT 1 NOT NULL,
    token_cap bigint DEFAULT '0'::bigint NOT NULL,
    tokens_used bigint DEFAULT '0'::bigint NOT NULL,
    estimate text,
    skipped text,
    coverage text,
    model character varying(160),
    requested_by character varying(128),
    confirmed_by character varying(128),
    created_at timestamp with time zone NOT NULL,
    started_at timestamp with time zone,
    finished_at timestamp with time zone
);

CREATE SEQUENCE public.repository_reviews_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.repository_reviews_id_seq OWNED BY public.repository_reviews.id;

CREATE TABLE public.repository_scans (
    id integer NOT NULL,
    repository_id integer NOT NULL,
    tool character varying(16) NOT NULL,
    commit character varying(64),
    changed_only boolean DEFAULT false NOT NULL,
    history boolean DEFAULT false NOT NULL,
    status character varying(16) DEFAULT 'queued'::character varying NOT NULL,
    detail text,
    files integer,
    findings integer,
    new_findings integer,
    requested_by character varying(128),
    created_at timestamp with time zone NOT NULL,
    started_at timestamp with time zone,
    finished_at timestamp with time zone
);

CREATE SEQUENCE public.repository_scans_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.repository_scans_id_seq OWNED BY public.repository_scans.id;

CREATE TABLE public.run_manifests (
    manifest character varying(32) NOT NULL,
    scanner character varying(64) NOT NULL,
    detail text NOT NULL,
    first_seen_at timestamp with time zone NOT NULL
);

CREATE TABLE public.scan_candidates (
    id integer NOT NULL,
    project_id integer NOT NULL,
    kind character varying(32) NOT NULL,
    subject_key character varying(64) NOT NULL,
    url text NOT NULL,
    web_id integer,
    token character varying(16),
    queued_at timestamp with time zone,
    task_id integer,
    looked_at timestamp with time zone,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.scan_candidates_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.scan_candidates_id_seq OWNED BY public.scan_candidates.id;

CREATE TABLE public.service_health (
    service character varying(32) NOT NULL,
    last_ok_at timestamp with time zone,
    last_error_at timestamp with time zone,
    last_error character varying(500),
    last_detail character varying(300),
    ok_count integer DEFAULT 0 NOT NULL,
    error_count integer DEFAULT 0 NOT NULL
);

CREATE TABLE public.services (
    id integer NOT NULL,
    target_id integer NOT NULL,
    port integer NOT NULL,
    protocol character varying(8) NOT NULL,
    state character varying(16) NOT NULL,
    name character varying(128),
    product character varying(255),
    version character varying(128),
    extrainfo character varying(255),
    tunnel character varying(32),
    method character varying(32),
    confidence integer,
    cpe text,
    reason character varying(64),
    scripts text,
    banner text,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    notes text
);

CREATE SEQUENCE public.services_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.services_id_seq OWNED BY public.services.id;

CREATE TABLE public.settings (
    key character varying(64) NOT NULL,
    value text,
    updated_by integer,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE TABLE public.shell_exchanges (
    id integer NOT NULL,
    session_id integer NOT NULL,
    seq integer NOT NULL,
    command text,
    output text,
    actor_id integer,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.shell_exchanges_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.shell_exchanges_id_seq OWNED BY public.shell_exchanges.id;

CREATE TABLE public.shell_listeners (
    id integer NOT NULL,
    project_id integer NOT NULL,
    agent_id integer NOT NULL,
    protocol character varying(3) DEFAULT 'tcp'::character varying NOT NULL,
    port integer NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    state character varying(16) DEFAULT 'pending'::character varying NOT NULL,
    state_detail character varying(300),
    state_at timestamp with time zone,
    note character varying(300),
    created_by_id integer,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.shell_listeners_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.shell_listeners_id_seq OWNED BY public.shell_listeners.id;

CREATE TABLE public.shell_sessions (
    id integer NOT NULL,
    project_id integer NOT NULL,
    target_id integer,
    agent_id integer,
    peer character varying(64),
    listen_port integer,
    state character varying(16) DEFAULT 'open'::character varying NOT NULL,
    last_seen_at timestamp with time zone,
    closed_at timestamp with time zone,
    label character varying(200),
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    probe character varying(16) DEFAULT 'pending'::character varying NOT NULL,
    probe_note character varying(200),
    encrypted boolean DEFAULT false NOT NULL,
    kind character varying(16) DEFAULT 'reverse'::character varying NOT NULL,
    jail_cidrs character varying(2000)
);

CREATE SEQUENCE public.shell_sessions_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.shell_sessions_id_seq OWNED BY public.shell_sessions.id;

CREATE TABLE public.skill_calls (
    id integer NOT NULL,
    slug character varying(64) NOT NULL,
    via character varying(8) NOT NULL,
    found boolean NOT NULL,
    project_id integer,
    at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.skill_calls_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.skill_calls_id_seq OWNED BY public.skill_calls.id;

CREATE TABLE public.skill_entries (
    slug character varying(64) NOT NULL,
    files json,
    for_agent boolean DEFAULT true NOT NULL,
    for_mcp boolean DEFAULT true NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE TABLE public.slack_report_threads (
    id integer NOT NULL,
    channel character varying(32) NOT NULL,
    thread_ts character varying(32) NOT NULL,
    report_id integer NOT NULL,
    created_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.slack_report_threads_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.slack_report_threads_id_seq OWNED BY public.slack_report_threads.id;

CREATE TABLE public.software_cleanups (
    id integer NOT NULL,
    project_id integer NOT NULL,
    run character varying(32) NOT NULL,
    kind character varying(16) NOT NULL,
    count integer NOT NULL,
    data text NOT NULL,
    created_by character varying(128) NOT NULL,
    created_at timestamp with time zone NOT NULL,
    restored_at timestamp with time zone
);

CREATE SEQUENCE public.software_cleanups_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.software_cleanups_id_seq OWNED BY public.software_cleanups.id;

CREATE TABLE public.tags (
    id integer NOT NULL,
    entity_type character varying(8) NOT NULL,
    entity_id integer NOT NULL,
    target_id integer,
    vuln_id integer,
    service_id integer,
    tag character varying(200) NOT NULL,
    created_by_id integer,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.tags_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.tags_id_seq OWNED BY public.tags.id;

CREATE TABLE public.takeovers (
    id integer NOT NULL,
    project_id integer NOT NULL,
    target_id integer,
    hostname character varying(253) NOT NULL,
    cname character varying(253) NOT NULL,
    cname_chain text,
    provider character varying(64) NOT NULL,
    claimable boolean DEFAULT true NOT NULL,
    verdict character varying(16) DEFAULT 'candidate'::character varying NOT NULL,
    evidence text,
    state character varying(32) DEFAULT 'needs_investigating'::character varying NOT NULL,
    note text,
    seen_at timestamp with time zone,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.takeovers_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.takeovers_id_seq OWNED BY public.takeovers.id;

CREATE TABLE public.target_address_links (
    id integer NOT NULL,
    target_id integer NOT NULL,
    address_id integer NOT NULL
);

CREATE SEQUENCE public.target_address_links_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.target_address_links_id_seq OWNED BY public.target_address_links.id;

CREATE TABLE public.target_addresses (
    id integer NOT NULL,
    project_id integer NOT NULL,
    address character varying(45) NOT NULL,
    version integer DEFAULT 4 NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    geo_country character varying(2),
    geo_country_name character varying(80),
    geo_subdivision character varying(80),
    geo_city character varying(120),
    geo_latitude double precision,
    geo_longitude double precision,
    geo_accuracy_km integer,
    geo_asn integer,
    geo_org character varying(160),
    geo_at timestamp with time zone
);

CREATE SEQUENCE public.target_addresses_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.target_addresses_id_seq OWNED BY public.target_addresses.id;

CREATE TABLE public.target_credentials (
    id integer NOT NULL,
    target_id integer NOT NULL,
    credential_id integer NOT NULL
);

CREATE SEQUENCE public.target_credentials_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.target_credentials_id_seq OWNED BY public.target_credentials.id;

CREATE TABLE public.target_leases (
    id integer NOT NULL,
    target_id integer NOT NULL,
    job_id integer NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.target_leases_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.target_leases_id_seq OWNED BY public.target_leases.id;

CREATE TABLE public.target_logbook (
    id integer NOT NULL,
    target_id integer NOT NULL,
    project_id integer NOT NULL,
    author_user_id integer,
    source character varying(16) DEFAULT 'manual'::character varying NOT NULL,
    actor character varying(128),
    action character varying(200) NOT NULL,
    outcome character varying(16) NOT NULL,
    technique character varying(64),
    detail text,
    port integer,
    url text,
    web_id integer,
    task_id integer,
    vuln_id integer,
    poc_id integer,
    tags text,
    auto_key character varying(64),
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    hands_on_minutes integer,
    CONSTRAINT ck_target_logbook_hands_on_minutes CHECK ((hands_on_minutes >= 0))
);

CREATE SEQUENCE public.target_logbook_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.target_logbook_id_seq OWNED BY public.target_logbook.id;

CREATE TABLE public.target_origins (
    id integer NOT NULL,
    project_id integer NOT NULL,
    target_id integer NOT NULL,
    source character varying(16) NOT NULL,
    asset_id integer,
    file_id integer,
    asset_url text,
    file_path text,
    page_url text,
    origin_hash character varying(64) NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.target_origins_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.target_origins_id_seq OWNED BY public.target_origins.id;

CREATE TABLE public.target_shares (
    id integer NOT NULL,
    target_id integer NOT NULL,
    project_id integer NOT NULL,
    shared_by_id integer,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.target_shares_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.target_shares_id_seq OWNED BY public.target_shares.id;

CREATE TABLE public.target_waf_observations (
    id integer NOT NULL,
    target_id integer NOT NULL,
    project_id integer NOT NULL,
    endpoint text NOT NULL,
    web_address_id integer,
    product character varying(255),
    observed_result character varying(16),
    source character varying(16) DEFAULT 'observation'::character varying NOT NULL,
    observed_at timestamp with time zone,
    raised_by_id integer,
    recorded_by character varying(128),
    note text,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.target_waf_observations_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.target_waf_observations_id_seq OWNED BY public.target_waf_observations.id;

CREATE TABLE public.targets (
    id integer NOT NULL,
    project_id integer NOT NULL,
    host character varying(255) NOT NULL,
    alive boolean,
    hacked boolean NOT NULL,
    os character varying(255),
    os_accuracy integer,
    mac_address character varying(32),
    mac_vendor character varying(128),
    hostnames text,
    extra text,
    notes text,
    tags text,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    kind character varying(16) DEFAULT 'host'::character varying NOT NULL,
    provider character varying(32),
    dns_record_types text,
    color character varying(16),
    observed_waf character varying(255),
    reachability character varying(16) DEFAULT 'unknown'::character varying NOT NULL,
    waf_notes text,
    mission_id integer
);

CREATE SEQUENCE public.targets_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.targets_id_seq OWNED BY public.targets.id;

CREATE TABLE public.task_resource_samples (
    id integer NOT NULL,
    task_id integer NOT NULL,
    agent_id integer,
    cpu_seconds double precision,
    mem_peak_bytes bigint,
    net_bytes bigint,
    duration_seconds double precision,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.task_resource_samples_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.task_resource_samples_id_seq OWNED BY public.task_resource_samples.id;

CREATE TABLE public.test_account_secrets (
    id integer NOT NULL,
    account_id integer NOT NULL,
    name character varying(120) NOT NULL,
    origin character varying(16) NOT NULL,
    sealed bytea NOT NULL,
    nonce character varying(64),
    key_version integer,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.test_account_secrets_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.test_account_secrets_id_seq OWNED BY public.test_account_secrets.id;

CREATE TABLE public.test_accounts (
    id integer NOT NULL,
    project_id integer NOT NULL,
    label character varying(200) NOT NULL,
    origin character varying(400) NOT NULL,
    kind character varying(16) NOT NULL,
    target_id integer,
    flow text,
    signup_flow text,
    origins text,
    state character varying(24) NOT NULL,
    state_detail character varying(1000),
    checked_at timestamp with time zone,
    last_agent_id integer,
    retired_at timestamp with time zone,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    allow_invalid_tls boolean DEFAULT false NOT NULL,
    candidate_task_id integer,
    candidate_sealed bytea,
    candidate_nonce character varying(64),
    candidate_key_version integer
);

CREATE SEQUENCE public.test_accounts_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.test_accounts_id_seq OWNED BY public.test_accounts.id;

CREATE TABLE public.test_session_handles (
    id integer NOT NULL,
    session_id integer NOT NULL,
    agent_id integer,
    project_id integer NOT NULL,
    user_id integer,
    token_hash character varying(64) NOT NULL,
    redeemed_at timestamp with time zone,
    expires_at timestamp with time zone NOT NULL,
    created_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.test_session_handles_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.test_session_handles_id_seq OWNED BY public.test_session_handles.id;

CREATE TABLE public.test_sessions (
    id integer NOT NULL,
    account_id integer NOT NULL,
    project_id integer NOT NULL,
    state character varying(16) NOT NULL,
    agent_id integer,
    sealed bytea NOT NULL,
    nonce character varying(64),
    key_version integer,
    expires_at timestamp with time zone,
    obtained_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.test_sessions_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.test_sessions_id_seq OWNED BY public.test_sessions.id;

CREATE TABLE public.tool_call_days (
    day date NOT NULL,
    tool character varying(128) NOT NULL,
    agent character varying(16) NOT NULL,
    calls integer NOT NULL,
    failed integer NOT NULL
);

CREATE TABLE public.tool_confirmations (
    id integer NOT NULL,
    token_hash character varying(64) NOT NULL,
    user_id integer NOT NULL,
    project_id integer,
    call_hash character varying(64) NOT NULL,
    fingerprint character varying(64) NOT NULL,
    preview text NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    used_at timestamp with time zone
);

CREATE SEQUENCE public.tool_confirmations_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.tool_confirmations_id_seq OWNED BY public.tool_confirmations.id;

CREATE TABLE public.tool_policies (
    name character varying(128) NOT NULL,
    require_approval boolean NOT NULL,
    updated_by_id integer,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    enabled boolean DEFAULT true NOT NULL
);

CREATE TABLE public.trash_items (
    id integer NOT NULL,
    project_id integer NOT NULL,
    kind character varying(16) NOT NULL,
    root_id integer NOT NULL,
    name text NOT NULL,
    parent_id integer,
    parent_name text,
    state character varying(12) DEFAULT 'trashed'::character varying NOT NULL,
    deleted_at timestamp with time zone DEFAULT now() NOT NULL,
    deleted_by_id integer,
    deleted_by character varying(128),
    via character varying(16) NOT NULL,
    via_detail character varying(200),
    reason text,
    closed_out boolean DEFAULT false NOT NULL,
    note character varying(300),
    counts jsonb DEFAULT '{}'::jsonb NOT NULL,
    lost jsonb DEFAULT '{}'::jsonb NOT NULL,
    size_bytes bigint DEFAULT '0'::bigint NOT NULL,
    error text
);

CREATE SEQUENCE public.trash_items_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.trash_items_id_seq OWNED BY public.trash_items.id;

CREATE TABLE public.trash_rows (
    id bigint NOT NULL,
    item_id integer NOT NULL,
    tbl character varying(80) NOT NULL,
    pk bigint NOT NULL,
    data json NOT NULL
);

CREATE SEQUENCE public.trash_rows_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.trash_rows_id_seq OWNED BY public.trash_rows.id;

CREATE TABLE public.user_groups (
    user_id integer NOT NULL,
    group_id integer NOT NULL
);

CREATE TABLE public.user_slack_identities (
    id integer NOT NULL,
    user_id integer NOT NULL,
    workspace_key character varying(64) NOT NULL,
    handle character varying(128),
    slack_user_id character varying(32),
    confirmed_at timestamp with time zone,
    declined_at timestamp with time zone,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.user_slack_identities_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.user_slack_identities_id_seq OWNED BY public.user_slack_identities.id;

CREATE TABLE public.users (
    id integer NOT NULL,
    username character varying(64) NOT NULL,
    email character varying(255),
    full_name character varying(255),
    password_hash character varying(255),
    google_sub character varying(64),
    avatar_url character varying(512),
    is_active boolean NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    slack_handle character varying(128),
    last_login_at timestamp with time zone
);

CREATE SEQUENCE public.users_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.users_id_seq OWNED BY public.users.id;

CREATE TABLE public.version_matches (
    vuln_id integer NOT NULL,
    cve_id character varying(32) NOT NULL,
    product_key character varying(128) NOT NULL,
    product character varying(255) NOT NULL,
    version character varying(64) NOT NULL,
    endpoint text,
    confirm_target text,
    confirm_state character varying(16),
    confirm_task_id integer,
    confirm_at timestamp with time zone,
    confirm_detail text,
    closed_reason text,
    adopted_by character varying(64),
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE TABLE public.vulns (
    id integer NOT NULL,
    target_id integer NOT NULL,
    title character varying(1000) NOT NULL,
    severity character varying(16) NOT NULL,
    status character varying(32) NOT NULL,
    port integer,
    protocol character varying(8),
    description text,
    external_id character varying(128),
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    remediation text,
    remediation_source character varying(16),
    remediation_attempts integer DEFAULT 0 NOT NULL,
    remediation_error character varying(500),
    triage character varying(24) DEFAULT 'needs_investigating'::character varying NOT NULL,
    scanner character varying(64),
    first_seen_at timestamp with time zone,
    last_seen_at timestamp with time zone,
    found_by_manifest character varying(32),
    asset_id integer,
    poc_requested_at timestamp with time zone,
    poc_request_mode character varying(16),
    file_path character varying(1024),
    line_number integer,
    poe_level character varying(16) DEFAULT 'none'::character varying NOT NULL,
    verification_status character varying(16) DEFAULT 'unverified'::character varying NOT NULL,
    verified_at timestamp with time zone,
    severity_source character varying(16) DEFAULT 'scanner'::character varying NOT NULL,
    scanner_severity character varying(16),
    severity_reason text,
    triage_note text,
    triage_by character varying(128),
    triage_at timestamp with time zone,
    slack_tp_announced_at timestamp with time zone,
    mission_id integer,
    cvss_vector character varying(64),
    cvss_score double precision,
    cvss_source character varying(16),
    cvss_attempts integer DEFAULT 0 NOT NULL,
    cvss_error character varying(500),
    validation_state character varying(24),
    validation_reason text,
    validation_evidence text,
    validation_queued_at timestamp with time zone,
    validation_attempts integer DEFAULT 0 NOT NULL,
    validation_task_id integer,
    validation_poc_id integer,
    validation_finished_at timestamp with time zone,
    ai_triage_queued_at timestamp with time zone,
    ai_triage_attempts integer DEFAULT 0 NOT NULL,
    repository_id integer,
    repo_commit character varying(64),
    triage_commit character varying(64),
    recheck_commit character varying(64),
    code_confirmed_commit character varying(64)
);

CREATE SEQUENCE public.vulns_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.vulns_id_seq OWNED BY public.vulns.id;

CREATE TABLE public.web_addresses (
    id integer NOT NULL,
    target_id integer NOT NULL,
    service_id integer,
    url text NOT NULL,
    scheme character varying(8) NOT NULL,
    port integer,
    path character varying(1024) NOT NULL,
    status_code integer,
    title character varying(512),
    content_type character varying(128),
    content_length integer,
    webserver character varying(255),
    tech text,
    sources character varying(255),
    crawled boolean NOT NULL,
    notes text,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    method character varying(12) DEFAULT ''::character varying NOT NULL,
    request text,
    response text,
    truncated boolean DEFAULT false NOT NULL,
    url_hash character varying(64) NOT NULL,
    exchange_hash character varying(64) NOT NULL,
    scanned_at timestamp with time zone,
    extra text,
    fingerprint_rev character varying(16),
    fingerprinted_at timestamp with time zone,
    has_login boolean DEFAULT false NOT NULL,
    captured_project_id integer,
    request_enc text,
    response_enc text,
    enc_alg character varying(64),
    enc_key_id character varying(64),
    headers_indexed_at timestamp with time zone,
    has_detection boolean DEFAULT false NOT NULL
);

CREATE SEQUENCE public.web_addresses_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.web_addresses_id_seq OWNED BY public.web_addresses.id;

CREATE TABLE public.web_asset_endpoints (
    id integer NOT NULL,
    project_id integer NOT NULL,
    asset_id integer NOT NULL,
    file_id integer,
    kind character varying(8) NOT NULL,
    value text NOT NULL,
    host character varying(255),
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.web_asset_endpoints_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.web_asset_endpoints_id_seq OWNED BY public.web_asset_endpoints.id;

CREATE TABLE public.web_asset_files (
    id integer NOT NULL,
    asset_id integer NOT NULL,
    project_id integer NOT NULL,
    origin character varying(16) NOT NULL,
    path text NOT NULL,
    body text,
    sha256 character varying(64),
    bytes integer,
    scanned_at timestamp with time zone,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.web_asset_files_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.web_asset_files_id_seq OWNED BY public.web_asset_files.id;

CREATE TABLE public.web_asset_refs (
    id integer NOT NULL,
    asset_id integer NOT NULL,
    target_id integer,
    page_url text NOT NULL,
    page_url_hash character varying(64) NOT NULL
);

CREATE SEQUENCE public.web_asset_refs_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.web_asset_refs_id_seq OWNED BY public.web_asset_refs.id;

CREATE TABLE public.web_assets (
    id integer NOT NULL,
    project_id integer NOT NULL,
    target_id integer,
    first_page text,
    url text NOT NULL,
    host character varying(255),
    kind character varying(16) NOT NULL,
    third_party boolean DEFAULT false NOT NULL,
    name character varying(128),
    version character varying(64),
    sha256 character varying(64),
    bytes integer,
    content_type character varying(128),
    status_code integer,
    body text,
    seen_on integer DEFAULT 1 NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    fetched_at timestamp with time zone,
    fetch_error character varying(300),
    minified boolean,
    sourcemap_url text,
    scanned_at timestamp with time zone,
    version_source character varying(8),
    version_evidence text,
    final_url text
);

CREATE SEQUENCE public.web_assets_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.web_assets_id_seq OWNED BY public.web_assets.id;

CREATE TABLE public.web_response_headers (
    id bigint NOT NULL,
    web_address_id integer NOT NULL,
    target_id integer NOT NULL,
    name character varying(128) NOT NULL,
    value text DEFAULT ''::text NOT NULL
);

CREATE SEQUENCE public.web_response_headers_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.web_response_headers_id_seq OWNED BY public.web_response_headers.id;

CREATE TABLE public.web_screenshots (
    id integer NOT NULL,
    target_id integer NOT NULL,
    web_address_id integer,
    url text NOT NULL,
    url_hash character varying(64) NOT NULL,
    final_url text,
    status_code integer,
    title character varying(512),
    content_type character varying(32) DEFAULT 'image/png'::character varying NOT NULL,
    image bytea NOT NULL,
    bytes integer DEFAULT 0 NOT NULL,
    sha256 character varying(64),
    width integer,
    height integer,
    captured_at timestamp with time zone,
    sources character varying(255),
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE SEQUENCE public.web_screenshots_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.web_screenshots_id_seq OWNED BY public.web_screenshots.id;

ALTER TABLE ONLY public.actions ALTER COLUMN id SET DEFAULT nextval('public.actions_id_seq'::regclass);

ALTER TABLE ONLY public.agent_debug_logs ALTER COLUMN id SET DEFAULT nextval('public.agent_debug_logs_id_seq'::regclass);

ALTER TABLE ONLY public.agent_jobs ALTER COLUMN id SET DEFAULT nextval('public.agent_jobs_id_seq'::regclass);

ALTER TABLE ONLY public.agent_missions ALTER COLUMN id SET DEFAULT nextval('public.agent_missions_id_seq'::regclass);

ALTER TABLE ONLY public.agent_questions ALTER COLUMN id SET DEFAULT nextval('public.agent_questions_id_seq'::regclass);

ALTER TABLE ONLY public.agent_sessions ALTER COLUMN id SET DEFAULT nextval('public.agent_sessions_id_seq'::regclass);

ALTER TABLE ONLY public.agent_tasks ALTER COLUMN id SET DEFAULT nextval('public.agent_tasks_id_seq'::regclass);

ALTER TABLE ONLY public.agent_turns ALTER COLUMN id SET DEFAULT nextval('public.agent_turns_id_seq'::regclass);

ALTER TABLE ONLY public.agents ALTER COLUMN id SET DEFAULT nextval('public.agents_id_seq'::regclass);

ALTER TABLE ONLY public.api_keys ALTER COLUMN id SET DEFAULT nextval('public.api_keys_id_seq'::regclass);

ALTER TABLE ONLY public.approval_rules ALTER COLUMN id SET DEFAULT nextval('public.approval_rules_id_seq'::regclass);

ALTER TABLE ONLY public.approvals ALTER COLUMN id SET DEFAULT nextval('public.approvals_id_seq'::regclass);

ALTER TABLE ONLY public.audit_events ALTER COLUMN id SET DEFAULT nextval('public.audit_events_id_seq'::regclass);

ALTER TABLE ONLY public.autoscale_clouds ALTER COLUMN id SET DEFAULT nextval('public.autoscale_clouds_id_seq'::regclass);

ALTER TABLE ONLY public.autoscale_policies ALTER COLUMN id SET DEFAULT nextval('public.autoscale_policies_id_seq'::regclass);

ALTER TABLE ONLY public.binaries ALTER COLUMN id SET DEFAULT nextval('public.binaries_id_seq'::regclass);

ALTER TABLE ONLY public.browser_jobs ALTER COLUMN id SET DEFAULT nextval('public.browser_jobs_id_seq'::regclass);

ALTER TABLE ONLY public.browser_sessions ALTER COLUMN id SET DEFAULT nextval('public.browser_sessions_id_seq'::regclass);

ALTER TABLE ONLY public.categories ALTER COLUMN id SET DEFAULT nextval('public.categories_id_seq'::regclass);

ALTER TABLE ONLY public.cloud_accounts ALTER COLUMN id SET DEFAULT nextval('public.cloud_accounts_id_seq'::regclass);

ALTER TABLE ONLY public.credentials ALTER COLUMN id SET DEFAULT nextval('public.credentials_id_seq'::regclass);

ALTER TABLE ONLY public.decepticon_files ALTER COLUMN id SET DEFAULT nextval('public.decepticon_files_id_seq'::regclass);

ALTER TABLE ONLY public.discovered_assets ALTER COLUMN id SET DEFAULT nextval('public.discovered_assets_id_seq'::regclass);

ALTER TABLE ONLY public.dns_records ALTER COLUMN id SET DEFAULT nextval('public.dns_records_id_seq'::regclass);

ALTER TABLE ONLY public.domain_candidates ALTER COLUMN id SET DEFAULT nextval('public.domain_candidates_id_seq'::regclass);

ALTER TABLE ONLY public.domain_searches ALTER COLUMN id SET DEFAULT nextval('public.domain_searches_id_seq'::regclass);

ALTER TABLE ONLY public.events ALTER COLUMN id SET DEFAULT nextval('public.events_id_seq'::regclass);

ALTER TABLE ONLY public.exploration_anchors ALTER COLUMN id SET DEFAULT nextval('public.exploration_anchors_id_seq'::regclass);

ALTER TABLE ONLY public.exploration_edges ALTER COLUMN id SET DEFAULT nextval('public.exploration_edges_id_seq'::regclass);

ALTER TABLE ONLY public.exploration_nodes ALTER COLUMN id SET DEFAULT nextval('public.exploration_nodes_id_seq'::regclass);

ALTER TABLE ONLY public.facts ALTER COLUMN id SET DEFAULT nextval('public.facts_id_seq'::regclass);

ALTER TABLE ONLY public.finding_evidence_quotes ALTER COLUMN id SET DEFAULT nextval('public.finding_evidence_quotes_id_seq'::regclass);

ALTER TABLE ONLY public.finding_files ALTER COLUMN id SET DEFAULT nextval('public.finding_files_id_seq'::regclass);

ALTER TABLE ONLY public.finding_secrets ALTER COLUMN id SET DEFAULT nextval('public.finding_secrets_id_seq'::regclass);

ALTER TABLE ONLY public.finding_sweeps ALTER COLUMN id SET DEFAULT nextval('public.finding_sweeps_id_seq'::regclass);

ALTER TABLE ONLY public.finding_traffic ALTER COLUMN id SET DEFAULT nextval('public.finding_traffic_id_seq'::regclass);

ALTER TABLE ONLY public.ghost_blocks ALTER COLUMN id SET DEFAULT nextval('public.ghost_blocks_id_seq'::regclass);

ALTER TABLE ONLY public.ghost_ip_history ALTER COLUMN id SET DEFAULT nextval('public.ghost_ip_history_id_seq'::regclass);

ALTER TABLE ONLY public.groups ALTER COLUMN id SET DEFAULT nextval('public.groups_id_seq'::regclass);

ALTER TABLE ONLY public.health_samples ALTER COLUMN id SET DEFAULT nextval('public.health_samples_id_seq'::regclass);

ALTER TABLE ONLY public.implants ALTER COLUMN id SET DEFAULT nextval('public.implants_id_seq'::regclass);

ALTER TABLE ONLY public.import_jobs ALTER COLUMN id SET DEFAULT nextval('public.import_jobs_id_seq'::regclass);

ALTER TABLE ONLY public.intel_files ALTER COLUMN id SET DEFAULT nextval('public.intel_files_id_seq'::regclass);

ALTER TABLE ONLY public.intel_links ALTER COLUMN id SET DEFAULT nextval('public.intel_links_id_seq'::regclass);

ALTER TABLE ONLY public.intel_revisions ALTER COLUMN id SET DEFAULT nextval('public.intel_revisions_id_seq'::regclass);

ALTER TABLE ONLY public.job_goals ALTER COLUMN id SET DEFAULT nextval('public.job_goals_id_seq'::regclass);

ALTER TABLE ONLY public.known_software ALTER COLUMN id SET DEFAULT nextval('public.known_software_id_seq'::regclass);

ALTER TABLE ONLY public.legacy_report_renders ALTER COLUMN id SET DEFAULT nextval('public.report_renders_id_seq'::regclass);

ALTER TABLE ONLY public.llm_call_contents ALTER COLUMN id SET DEFAULT nextval('public.llm_call_contents_id_seq'::regclass);

ALTER TABLE ONLY public.llm_calls ALTER COLUMN id SET DEFAULT nextval('public.llm_calls_id_seq'::regclass);

ALTER TABLE ONLY public.llm_connections ALTER COLUMN id SET DEFAULT nextval('public.llm_connections_id_seq'::regclass);

ALTER TABLE ONLY public.llm_profiles ALTER COLUMN id SET DEFAULT nextval('public.llm_profiles_id_seq'::regclass);

ALTER TABLE ONLY public.magic_links ALTER COLUMN id SET DEFAULT nextval('public.magic_links_id_seq'::regclass);

ALTER TABLE ONLY public.mcp_servers ALTER COLUMN id SET DEFAULT nextval('public.mcp_servers_id_seq'::regclass);

ALTER TABLE ONLY public.pocs ALTER COLUMN id SET DEFAULT nextval('public.pocs_id_seq'::regclass);

ALTER TABLE ONLY public.port_scan_coverage ALTER COLUMN id SET DEFAULT nextval('public.port_scan_coverage_id_seq'::regclass);

ALTER TABLE ONLY public.project_acls ALTER COLUMN id SET DEFAULT nextval('public.project_acls_id_seq'::regclass);

ALTER TABLE ONLY public.project_category_links ALTER COLUMN id SET DEFAULT nextval('public.project_category_links_id_seq'::regclass);

ALTER TABLE ONLY public.project_contacts ALTER COLUMN id SET DEFAULT nextval('public.project_contacts_id_seq'::regclass);

ALTER TABLE ONLY public.project_scope ALTER COLUMN id SET DEFAULT nextval('public.project_scope_id_seq'::regclass);

ALTER TABLE ONLY public.project_slack_members ALTER COLUMN id SET DEFAULT nextval('public.project_slack_members_id_seq'::regclass);

ALTER TABLE ONLY public.project_templates ALTER COLUMN id SET DEFAULT nextval('public.project_templates_id_seq'::regclass);

ALTER TABLE ONLY public.projects ALTER COLUMN id SET DEFAULT nextval('public.projects_id_seq'::regclass);

ALTER TABLE ONLY public.proxy_connections ALTER COLUMN id SET DEFAULT nextval('public.proxy_connections_id_seq'::regclass);

ALTER TABLE ONLY public.proxy_grants ALTER COLUMN id SET DEFAULT nextval('public.proxy_grants_id_seq'::regclass);

ALTER TABLE ONLY public.report_blobs ALTER COLUMN id SET DEFAULT nextval('public.report_blobs_id_seq'::regclass);

ALTER TABLE ONLY public.report_events ALTER COLUMN id SET DEFAULT nextval('public.report_events_id_seq'::regclass);

ALTER TABLE ONLY public.report_files ALTER COLUMN id SET DEFAULT nextval('public.report_files_id_seq'::regclass);

ALTER TABLE ONLY public.report_pack_revisions ALTER COLUMN id SET DEFAULT nextval('public.report_pack_revisions_id_seq'::regclass);

ALTER TABLE ONLY public.report_packs ALTER COLUMN id SET DEFAULT nextval('public.report_packs_id_seq'::regclass);

ALTER TABLE ONLY public.report_revision_targets ALTER COLUMN id SET DEFAULT nextval('public.report_revision_targets_id_seq'::regclass);

ALTER TABLE ONLY public.report_revisions ALTER COLUMN id SET DEFAULT nextval('public.report_revisions_id_seq'::regclass);

ALTER TABLE ONLY public.reports ALTER COLUMN id SET DEFAULT nextval('public.reports_id_seq'::regclass);

ALTER TABLE ONLY public.repositories ALTER COLUMN id SET DEFAULT nextval('public.repositories_id_seq'::regclass);

ALTER TABLE ONLY public.repository_checks ALTER COLUMN id SET DEFAULT nextval('public.repository_checks_id_seq'::regclass);

ALTER TABLE ONLY public.repository_dependencies ALTER COLUMN id SET DEFAULT nextval('public.repository_dependencies_id_seq'::regclass);

ALTER TABLE ONLY public.repository_leads ALTER COLUMN id SET DEFAULT nextval('public.repository_leads_id_seq'::regclass);

ALTER TABLE ONLY public.repository_links ALTER COLUMN id SET DEFAULT nextval('public.repository_links_id_seq'::regclass);

ALTER TABLE ONLY public.repository_pulls ALTER COLUMN id SET DEFAULT nextval('public.repository_pulls_id_seq'::regclass);

ALTER TABLE ONLY public.repository_review_candidates ALTER COLUMN id SET DEFAULT nextval('public.repository_review_candidates_id_seq'::regclass);

ALTER TABLE ONLY public.repository_review_units ALTER COLUMN id SET DEFAULT nextval('public.repository_review_units_id_seq'::regclass);

ALTER TABLE ONLY public.repository_reviews ALTER COLUMN id SET DEFAULT nextval('public.repository_reviews_id_seq'::regclass);

ALTER TABLE ONLY public.repository_scans ALTER COLUMN id SET DEFAULT nextval('public.repository_scans_id_seq'::regclass);

ALTER TABLE ONLY public.scan_candidates ALTER COLUMN id SET DEFAULT nextval('public.scan_candidates_id_seq'::regclass);

ALTER TABLE ONLY public.services ALTER COLUMN id SET DEFAULT nextval('public.services_id_seq'::regclass);

ALTER TABLE ONLY public.shell_exchanges ALTER COLUMN id SET DEFAULT nextval('public.shell_exchanges_id_seq'::regclass);

ALTER TABLE ONLY public.shell_listeners ALTER COLUMN id SET DEFAULT nextval('public.shell_listeners_id_seq'::regclass);

ALTER TABLE ONLY public.shell_sessions ALTER COLUMN id SET DEFAULT nextval('public.shell_sessions_id_seq'::regclass);

ALTER TABLE ONLY public.skill_calls ALTER COLUMN id SET DEFAULT nextval('public.skill_calls_id_seq'::regclass);

ALTER TABLE ONLY public.slack_report_threads ALTER COLUMN id SET DEFAULT nextval('public.slack_report_threads_id_seq'::regclass);

ALTER TABLE ONLY public.software_cleanups ALTER COLUMN id SET DEFAULT nextval('public.software_cleanups_id_seq'::regclass);

ALTER TABLE ONLY public.tags ALTER COLUMN id SET DEFAULT nextval('public.tags_id_seq'::regclass);

ALTER TABLE ONLY public.takeovers ALTER COLUMN id SET DEFAULT nextval('public.takeovers_id_seq'::regclass);

ALTER TABLE ONLY public.target_address_links ALTER COLUMN id SET DEFAULT nextval('public.target_address_links_id_seq'::regclass);

ALTER TABLE ONLY public.target_addresses ALTER COLUMN id SET DEFAULT nextval('public.target_addresses_id_seq'::regclass);

ALTER TABLE ONLY public.target_credentials ALTER COLUMN id SET DEFAULT nextval('public.target_credentials_id_seq'::regclass);

ALTER TABLE ONLY public.target_leases ALTER COLUMN id SET DEFAULT nextval('public.target_leases_id_seq'::regclass);

ALTER TABLE ONLY public.target_logbook ALTER COLUMN id SET DEFAULT nextval('public.target_logbook_id_seq'::regclass);

ALTER TABLE ONLY public.target_origins ALTER COLUMN id SET DEFAULT nextval('public.target_origins_id_seq'::regclass);

ALTER TABLE ONLY public.target_shares ALTER COLUMN id SET DEFAULT nextval('public.target_shares_id_seq'::regclass);

ALTER TABLE ONLY public.target_waf_observations ALTER COLUMN id SET DEFAULT nextval('public.target_waf_observations_id_seq'::regclass);

ALTER TABLE ONLY public.targets ALTER COLUMN id SET DEFAULT nextval('public.targets_id_seq'::regclass);

ALTER TABLE ONLY public.task_resource_samples ALTER COLUMN id SET DEFAULT nextval('public.task_resource_samples_id_seq'::regclass);

ALTER TABLE ONLY public.test_account_secrets ALTER COLUMN id SET DEFAULT nextval('public.test_account_secrets_id_seq'::regclass);

ALTER TABLE ONLY public.test_accounts ALTER COLUMN id SET DEFAULT nextval('public.test_accounts_id_seq'::regclass);

ALTER TABLE ONLY public.test_session_handles ALTER COLUMN id SET DEFAULT nextval('public.test_session_handles_id_seq'::regclass);

ALTER TABLE ONLY public.test_sessions ALTER COLUMN id SET DEFAULT nextval('public.test_sessions_id_seq'::regclass);

ALTER TABLE ONLY public.tool_confirmations ALTER COLUMN id SET DEFAULT nextval('public.tool_confirmations_id_seq'::regclass);

ALTER TABLE ONLY public.trash_items ALTER COLUMN id SET DEFAULT nextval('public.trash_items_id_seq'::regclass);

ALTER TABLE ONLY public.trash_rows ALTER COLUMN id SET DEFAULT nextval('public.trash_rows_id_seq'::regclass);

ALTER TABLE ONLY public.user_slack_identities ALTER COLUMN id SET DEFAULT nextval('public.user_slack_identities_id_seq'::regclass);

ALTER TABLE ONLY public.users ALTER COLUMN id SET DEFAULT nextval('public.users_id_seq'::regclass);

ALTER TABLE ONLY public.vulns ALTER COLUMN id SET DEFAULT nextval('public.vulns_id_seq'::regclass);

ALTER TABLE ONLY public.web_addresses ALTER COLUMN id SET DEFAULT nextval('public.web_addresses_id_seq'::regclass);

ALTER TABLE ONLY public.web_asset_endpoints ALTER COLUMN id SET DEFAULT nextval('public.web_asset_endpoints_id_seq'::regclass);

ALTER TABLE ONLY public.web_asset_files ALTER COLUMN id SET DEFAULT nextval('public.web_asset_files_id_seq'::regclass);

ALTER TABLE ONLY public.web_asset_refs ALTER COLUMN id SET DEFAULT nextval('public.web_asset_refs_id_seq'::regclass);

ALTER TABLE ONLY public.web_assets ALTER COLUMN id SET DEFAULT nextval('public.web_assets_id_seq'::regclass);

ALTER TABLE ONLY public.web_response_headers ALTER COLUMN id SET DEFAULT nextval('public.web_response_headers_id_seq'::regclass);

ALTER TABLE ONLY public.web_screenshots ALTER COLUMN id SET DEFAULT nextval('public.web_screenshots_id_seq'::regclass);

ALTER TABLE ONLY public.actions
    ADD CONSTRAINT actions_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.agent_debug_logs
    ADD CONSTRAINT agent_debug_logs_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.agent_jobs
    ADD CONSTRAINT agent_jobs_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.agent_missions
    ADD CONSTRAINT agent_missions_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.agent_questions
    ADD CONSTRAINT agent_questions_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.agent_sessions
    ADD CONSTRAINT agent_sessions_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.agent_tasks
    ADD CONSTRAINT agent_tasks_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.agent_turns
    ADD CONSTRAINT agent_turns_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.agents
    ADD CONSTRAINT agents_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.api_keys
    ADD CONSTRAINT api_keys_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.approval_rules
    ADD CONSTRAINT approval_rules_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.approvals
    ADD CONSTRAINT approvals_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.audit_events
    ADD CONSTRAINT audit_events_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.autoscale_clouds
    ADD CONSTRAINT autoscale_clouds_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.autoscale_leases
    ADD CONSTRAINT autoscale_leases_pkey PRIMARY KEY (key);

ALTER TABLE ONLY public.autoscale_policies
    ADD CONSTRAINT autoscale_policies_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.autoscale_states
    ADD CONSTRAINT autoscale_states_pkey PRIMARY KEY (project_id);

ALTER TABLE ONLY public.binaries
    ADD CONSTRAINT binaries_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.binaries
    ADD CONSTRAINT binaries_ticket_hash_key UNIQUE (ticket_hash);

ALTER TABLE ONLY public.binary_parts
    ADD CONSTRAINT binary_parts_pkey PRIMARY KEY (binary_id, kind, n);

ALTER TABLE ONLY public.browser_jobs
    ADD CONSTRAINT browser_jobs_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.browser_sessions
    ADD CONSTRAINT browser_sessions_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.categories
    ADD CONSTRAINT categories_name_key UNIQUE (name);

ALTER TABLE ONLY public.categories
    ADD CONSTRAINT categories_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.cloud_accounts
    ADD CONSTRAINT cloud_accounts_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.credentials
    ADD CONSTRAINT credentials_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.cve_records
    ADD CONSTRAINT cve_records_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.decepticon_files
    ADD CONSTRAINT decepticon_files_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.decepticon_links
    ADD CONSTRAINT decepticon_links_pkey PRIMARY KEY (project_id);

ALTER TABLE ONLY public.decepticon_links
    ADD CONSTRAINT decepticon_links_token_hash_key UNIQUE (token_hash);

ALTER TABLE ONLY public.discovered_assets
    ADD CONSTRAINT discovered_assets_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.dns_records
    ADD CONSTRAINT dns_records_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.domain_candidates
    ADD CONSTRAINT domain_candidates_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.domain_searches
    ADD CONSTRAINT domain_searches_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.events
    ADD CONSTRAINT events_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.exploits
    ADD CONSTRAINT exploits_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.exploration_anchors
    ADD CONSTRAINT exploration_anchors_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.exploration_edges
    ADD CONSTRAINT exploration_edges_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.exploration_nodes
    ADD CONSTRAINT exploration_nodes_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.facts
    ADD CONSTRAINT facts_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.feed_state
    ADD CONSTRAINT feed_state_pkey PRIMARY KEY (source);

ALTER TABLE ONLY public.finding_evidence_quotes
    ADD CONSTRAINT finding_evidence_quotes_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.finding_files
    ADD CONSTRAINT finding_files_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.finding_secrets
    ADD CONSTRAINT finding_secrets_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.finding_sweeps
    ADD CONSTRAINT finding_sweeps_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.finding_traffic
    ADD CONSTRAINT finding_traffic_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.ghost_blocks
    ADD CONSTRAINT ghost_blocks_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.ghost_ip_history
    ADD CONSTRAINT ghost_ip_history_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.groups
    ADD CONSTRAINT groups_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.health_samples
    ADD CONSTRAINT health_samples_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.implants
    ADD CONSTRAINT implants_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.import_jobs
    ADD CONSTRAINT import_jobs_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.intel_files
    ADD CONSTRAINT intel_files_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.intel_links
    ADD CONSTRAINT intel_links_file_id_kind_ref_id_key UNIQUE (file_id, kind, ref_id);

ALTER TABLE ONLY public.intel_links
    ADD CONSTRAINT intel_links_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.intel_revisions
    ADD CONSTRAINT intel_revisions_file_id_revision_key UNIQUE (file_id, revision);

ALTER TABLE ONLY public.intel_revisions
    ADD CONSTRAINT intel_revisions_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.job_goals
    ADD CONSTRAINT job_goals_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.known_software
    ADD CONSTRAINT known_software_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.llm_call_contents
    ADD CONSTRAINT llm_call_contents_llm_call_id_key UNIQUE (llm_call_id);

ALTER TABLE ONLY public.llm_call_contents
    ADD CONSTRAINT llm_call_contents_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.llm_calls
    ADD CONSTRAINT llm_calls_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.llm_connections
    ADD CONSTRAINT llm_connections_name_key UNIQUE (name);

ALTER TABLE ONLY public.llm_connections
    ADD CONSTRAINT llm_connections_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.llm_profiles
    ADD CONSTRAINT llm_profiles_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.magic_links
    ADD CONSTRAINT magic_links_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.mcp_servers
    ADD CONSTRAINT mcp_servers_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.mcp_servers
    ADD CONSTRAINT mcp_servers_slug_key UNIQUE (slug);

ALTER TABLE ONLY public.nuclei_template_cves
    ADD CONSTRAINT nuclei_template_cves_pkey PRIMARY KEY (cve_id);

ALTER TABLE ONLY public.pocs
    ADD CONSTRAINT pocs_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.port_scan_coverage
    ADD CONSTRAINT port_scan_coverage_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.project_acls
    ADD CONSTRAINT project_acls_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.project_category_links
    ADD CONSTRAINT project_category_links_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.project_contacts
    ADD CONSTRAINT project_contacts_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.project_mcp_servers
    ADD CONSTRAINT project_mcp_servers_pkey PRIMARY KEY (project_id, server_id);

ALTER TABLE ONLY public.project_scope
    ADD CONSTRAINT project_scope_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.project_slack_members
    ADD CONSTRAINT project_slack_members_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.project_templates
    ADD CONSTRAINT project_templates_name_key UNIQUE (name);

ALTER TABLE ONLY public.project_templates
    ADD CONSTRAINT project_templates_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.projects
    ADD CONSTRAINT projects_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.proxy_connections
    ADD CONSTRAINT proxy_connections_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.proxy_grants
    ADD CONSTRAINT proxy_grants_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.report_blobs
    ADD CONSTRAINT report_blobs_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.report_events
    ADD CONSTRAINT report_events_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.report_files
    ADD CONSTRAINT report_files_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.report_pack_revisions
    ADD CONSTRAINT report_pack_revisions_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.report_packs
    ADD CONSTRAINT report_packs_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.legacy_report_renders
    ADD CONSTRAINT report_renders_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.report_revision_targets
    ADD CONSTRAINT report_revision_targets_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.report_revisions
    ADD CONSTRAINT report_revisions_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.reports
    ADD CONSTRAINT reports_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.repositories
    ADD CONSTRAINT repositories_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.repository_checks
    ADD CONSTRAINT repository_checks_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.repository_dependencies
    ADD CONSTRAINT repository_dependencies_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.repository_leads
    ADD CONSTRAINT repository_leads_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.repository_links
    ADD CONSTRAINT repository_links_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.repository_pulls
    ADD CONSTRAINT repository_pulls_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.repository_review_candidates
    ADD CONSTRAINT repository_review_candidates_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.repository_review_units
    ADD CONSTRAINT repository_review_units_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.repository_reviews
    ADD CONSTRAINT repository_reviews_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.repository_scans
    ADD CONSTRAINT repository_scans_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.run_manifests
    ADD CONSTRAINT run_manifests_pkey PRIMARY KEY (manifest);

ALTER TABLE ONLY public.scan_candidates
    ADD CONSTRAINT scan_candidates_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.service_health
    ADD CONSTRAINT service_health_pkey PRIMARY KEY (service);

ALTER TABLE ONLY public.services
    ADD CONSTRAINT services_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.settings
    ADD CONSTRAINT settings_pkey PRIMARY KEY (key);

ALTER TABLE ONLY public.shell_exchanges
    ADD CONSTRAINT shell_exchanges_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.shell_listeners
    ADD CONSTRAINT shell_listeners_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.shell_sessions
    ADD CONSTRAINT shell_sessions_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.skill_calls
    ADD CONSTRAINT skill_calls_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.skill_entries
    ADD CONSTRAINT skill_entries_pkey PRIMARY KEY (slug);

ALTER TABLE ONLY public.slack_report_threads
    ADD CONSTRAINT slack_report_threads_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.software_cleanups
    ADD CONSTRAINT software_cleanups_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.tags
    ADD CONSTRAINT tags_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.takeovers
    ADD CONSTRAINT takeovers_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.target_address_links
    ADD CONSTRAINT target_address_links_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.target_addresses
    ADD CONSTRAINT target_addresses_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.target_credentials
    ADD CONSTRAINT target_credentials_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.target_leases
    ADD CONSTRAINT target_leases_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.target_leases
    ADD CONSTRAINT target_leases_target_id_key UNIQUE (target_id);

ALTER TABLE ONLY public.target_logbook
    ADD CONSTRAINT target_logbook_auto_key_key UNIQUE (auto_key);

ALTER TABLE ONLY public.target_logbook
    ADD CONSTRAINT target_logbook_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.target_origins
    ADD CONSTRAINT target_origins_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.target_shares
    ADD CONSTRAINT target_shares_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.target_waf_observations
    ADD CONSTRAINT target_waf_observations_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.targets
    ADD CONSTRAINT targets_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.task_resource_samples
    ADD CONSTRAINT task_resource_samples_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.test_account_secrets
    ADD CONSTRAINT test_account_secrets_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.test_accounts
    ADD CONSTRAINT test_accounts_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.test_session_handles
    ADD CONSTRAINT test_session_handles_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.test_session_handles
    ADD CONSTRAINT test_session_handles_token_hash_key UNIQUE (token_hash);

ALTER TABLE ONLY public.test_sessions
    ADD CONSTRAINT test_sessions_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.tool_call_days
    ADD CONSTRAINT tool_call_days_pkey PRIMARY KEY (day, tool, agent);

ALTER TABLE ONLY public.tool_confirmations
    ADD CONSTRAINT tool_confirmations_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.tool_confirmations
    ADD CONSTRAINT tool_confirmations_token_hash_key UNIQUE (token_hash);

ALTER TABLE ONLY public.tool_policies
    ADD CONSTRAINT tool_policies_pkey PRIMARY KEY (name);

ALTER TABLE ONLY public.trash_items
    ADD CONSTRAINT trash_items_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.trash_rows
    ADD CONSTRAINT trash_rows_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.project_acls
    ADD CONSTRAINT uq_acl_project_group UNIQUE (project_id, group_id);

ALTER TABLE ONLY public.project_acls
    ADD CONSTRAINT uq_acl_project_user UNIQUE (project_id, user_id);

ALTER TABLE ONLY public.agent_turns
    ADD CONSTRAINT uq_agent_turn_seq UNIQUE (session_id, seq);

ALTER TABLE ONLY public.web_asset_endpoints
    ADD CONSTRAINT uq_asset_endpoint UNIQUE (asset_id, value);

ALTER TABLE ONLY public.web_asset_files
    ADD CONSTRAINT uq_asset_file UNIQUE (asset_id, origin, path);

ALTER TABLE ONLY public.web_asset_refs
    ADD CONSTRAINT uq_asset_ref_page UNIQUE (asset_id, page_url_hash);

ALTER TABLE ONLY public.autoscale_clouds
    ADD CONSTRAINT uq_autoscale_cloud_policy_provider UNIQUE (policy_id, provider);

ALTER TABLE ONLY public.binaries
    ADD CONSTRAINT uq_binary_project_sha256 UNIQUE (project_id, sha256);

ALTER TABLE ONLY public.cloud_accounts
    ADD CONSTRAINT uq_cloud_account_project_provider UNIQUE (project_id, provider);

ALTER TABLE ONLY public.decepticon_files
    ADD CONSTRAINT uq_decepticon_file UNIQUE (project_id, path_hash);

ALTER TABLE ONLY public.discovered_assets
    ADD CONSTRAINT uq_discovered_asset UNIQUE (project_id, kind, value_hash);

ALTER TABLE ONLY public.dns_records
    ADD CONSTRAINT uq_dns_record UNIQUE (target_id, rtype, name, value_sha);

ALTER TABLE ONLY public.domain_candidates
    ADD CONSTRAINT uq_domcand_project_name UNIQUE (project_id, name);

ALTER TABLE ONLY public.domain_searches
    ADD CONSTRAINT uq_domsearch_project_domain UNIQUE (project_id, domain);

ALTER TABLE ONLY public.exploration_anchors
    ADD CONSTRAINT uq_expl_anchor UNIQUE (node_id, target_id, endpoint_hash);

ALTER TABLE ONLY public.exploration_edges
    ADD CONSTRAINT uq_expl_edge UNIQUE (src_id, dst_id, edge_type);

ALTER TABLE ONLY public.finding_files
    ADD CONSTRAINT uq_finding_files_vuln_key UNIQUE (vuln_id, key);

ALTER TABLE ONLY public.finding_traffic
    ADD CONSTRAINT uq_finding_traffic UNIQUE (vuln_id, web_address_id);

ALTER TABLE ONLY public.ghost_blocks
    ADD CONSTRAINT uq_ghost_block_agent_host UNIQUE (agent_id, host);

ALTER TABLE ONLY public.implants
    ADD CONSTRAINT uq_implant_target_fw_id UNIQUE (target_id, framework, implant_id);

ALTER TABLE ONLY public.project_category_links
    ADD CONSTRAINT uq_project_category UNIQUE (project_id, category_id);

ALTER TABLE ONLY public.proxy_grants
    ADD CONSTRAINT uq_proxy_grant_username UNIQUE (username);

ALTER TABLE ONLY public.repository_review_candidates
    ADD CONSTRAINT uq_repocand_key UNIQUE (review_id, key);

ALTER TABLE ONLY public.repository_checks
    ADD CONSTRAINT uq_repocheck_slug UNIQUE (project_id, slug);

ALTER TABLE ONLY public.repository_dependencies
    ADD CONSTRAINT uq_repodep UNIQUE (repository_id, key);

ALTER TABLE ONLY public.repository_leads
    ADD CONSTRAINT uq_repolead_key UNIQUE (repository_id, key);

ALTER TABLE ONLY public.repository_links
    ADD CONSTRAINT uq_repolink_software UNIQUE (repository_id, software_id);

ALTER TABLE ONLY public.repository_links
    ADD CONSTRAINT uq_repolink_target UNIQUE (repository_id, target_id);

ALTER TABLE ONLY public.report_blobs
    ADD CONSTRAINT uq_report_blobs_sha256 UNIQUE (sha256);

ALTER TABLE ONLY public.report_files
    ADD CONSTRAINT uq_report_files_rev_path UNIQUE (revision_id, path);

ALTER TABLE ONLY public.report_pack_revisions
    ADD CONSTRAINT uq_report_pack_revisions_pack_rev UNIQUE (pack_id, revision);

ALTER TABLE ONLY public.legacy_report_renders
    ADD CONSTRAINT uq_report_render UNIQUE (report_id, fmt);

ALTER TABLE ONLY public.report_revision_targets
    ADD CONSTRAINT uq_report_revision_target UNIQUE (revision_id, target_id);

ALTER TABLE ONLY public.report_revisions
    ADD CONSTRAINT uq_report_revisions_report_rev UNIQUE (report_id, revision);

ALTER TABLE ONLY public.reports
    ADD CONSTRAINT uq_reports_project_number UNIQUE (project_id, number);

ALTER TABLE ONLY public.repositories
    ADD CONSTRAINT uq_repository_project_url UNIQUE (project_id, url_key);

ALTER TABLE ONLY public.scan_candidates
    ADD CONSTRAINT uq_scan_candidate UNIQUE (project_id, kind, subject_key);

ALTER TABLE ONLY public.project_scope
    ADD CONSTRAINT uq_scope_project_value UNIQUE (project_id, value);

ALTER TABLE ONLY public.web_screenshots
    ADD CONSTRAINT uq_screenshot_url UNIQUE (target_id, url_hash);

ALTER TABLE ONLY public.services
    ADD CONSTRAINT uq_service_target_port_proto UNIQUE (target_id, port, protocol);

ALTER TABLE ONLY public.shell_exchanges
    ADD CONSTRAINT uq_shell_exchange_seq UNIQUE (session_id, seq);

ALTER TABLE ONLY public.shell_listeners
    ADD CONSTRAINT uq_shell_listener_agent_port UNIQUE (agent_id, protocol, port);

ALTER TABLE ONLY public.user_slack_identities
    ADD CONSTRAINT uq_slack_identity UNIQUE (user_id, workspace_key);

ALTER TABLE ONLY public.project_slack_members
    ADD CONSTRAINT uq_slack_member UNIQUE (project_id, user_id);

ALTER TABLE ONLY public.slack_report_threads
    ADD CONSTRAINT uq_slack_report_thread UNIQUE (channel, thread_ts);

ALTER TABLE ONLY public.known_software
    ADD CONSTRAINT uq_software_project_name UNIQUE (project_id, name_key);

ALTER TABLE ONLY public.tags
    ADD CONSTRAINT uq_tag_entity_tag UNIQUE (entity_type, entity_id, tag);

ALTER TABLE ONLY public.takeovers
    ADD CONSTRAINT uq_takeover_project_hostname UNIQUE (project_id, hostname);

ALTER TABLE ONLY public.target_address_links
    ADD CONSTRAINT uq_target_address_link UNIQUE (target_id, address_id);

ALTER TABLE ONLY public.target_addresses
    ADD CONSTRAINT uq_target_address_project_addr UNIQUE (project_id, address);

ALTER TABLE ONLY public.target_credentials
    ADD CONSTRAINT uq_target_credential UNIQUE (target_id, credential_id);

ALTER TABLE ONLY public.target_origins
    ADD CONSTRAINT uq_target_origin UNIQUE (target_id, origin_hash);

ALTER TABLE ONLY public.targets
    ADD CONSTRAINT uq_target_project_host UNIQUE (project_id, host);

ALTER TABLE ONLY public.target_shares
    ADD CONSTRAINT uq_target_share_target_project UNIQUE (target_id, project_id);

ALTER TABLE ONLY public.test_account_secrets
    ADD CONSTRAINT uq_test_account_secrets_account_name UNIQUE (account_id, name);

ALTER TABLE ONLY public.trash_items
    ADD CONSTRAINT uq_trash_items_kind_root UNIQUE (kind, root_id);

ALTER TABLE ONLY public.web_assets
    ADD CONSTRAINT uq_web_asset_project_url UNIQUE (project_id, url);

ALTER TABLE ONLY public.web_addresses
    ADD CONSTRAINT uq_weburl_target_method_url UNIQUE (target_id, exchange_hash);

ALTER TABLE ONLY public.user_groups
    ADD CONSTRAINT user_groups_pkey PRIMARY KEY (user_id, group_id);

ALTER TABLE ONLY public.user_slack_identities
    ADD CONSTRAINT user_slack_identities_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.users
    ADD CONSTRAINT users_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.version_matches
    ADD CONSTRAINT version_matches_pkey PRIMARY KEY (vuln_id);

ALTER TABLE ONLY public.vulns
    ADD CONSTRAINT vulns_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.web_addresses
    ADD CONSTRAINT web_addresses_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.web_asset_endpoints
    ADD CONSTRAINT web_asset_endpoints_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.web_asset_files
    ADD CONSTRAINT web_asset_files_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.web_asset_refs
    ADD CONSTRAINT web_asset_refs_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.web_assets
    ADD CONSTRAINT web_assets_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.web_response_headers
    ADD CONSTRAINT web_response_headers_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.web_screenshots
    ADD CONSTRAINT web_screenshots_pkey PRIMARY KEY (id);

CREATE INDEX ix_actions_kind ON public.actions USING btree (kind);

CREATE INDEX ix_actions_service_id ON public.actions USING btree (service_id);

CREATE INDEX ix_actions_service_status ON public.actions USING btree (service_id, status);

CREATE INDEX ix_actions_status ON public.actions USING btree (status);

CREATE INDEX ix_agent_debug_logs_agent_at ON public.agent_debug_logs USING btree (agent_id, at);

CREATE INDEX ix_agent_debug_logs_agent_id ON public.agent_debug_logs USING btree (agent_id);

CREATE INDEX ix_agent_debug_logs_at ON public.agent_debug_logs USING btree (at);

CREATE INDEX ix_agent_debug_logs_project_id ON public.agent_debug_logs USING btree (project_id);

CREATE INDEX ix_agent_jobs_agent_id ON public.agent_jobs USING btree (agent_id);

CREATE INDEX ix_agent_jobs_mission_id ON public.agent_jobs USING btree (mission_id);

CREATE INDEX ix_agent_jobs_owner_id ON public.agent_jobs USING btree (owner_id);

CREATE INDEX ix_agent_jobs_parent_id ON public.agent_jobs USING btree (parent_id);

CREATE INDEX ix_agent_jobs_project_id ON public.agent_jobs USING btree (project_id);

CREATE INDEX ix_agent_jobs_project_id_id ON public.agent_jobs USING btree (project_id, id);

CREATE INDEX ix_agent_jobs_status ON public.agent_jobs USING btree (status, priority, queued_at);

CREATE INDEX ix_agent_jobs_target_id ON public.agent_jobs USING btree (target_id);

CREATE INDEX ix_agent_jobs_vuln_id ON public.agent_jobs USING btree (vuln_id);

CREATE INDEX ix_agent_missions_due ON public.agent_missions USING btree (status, next_run_at);

CREATE INDEX ix_agent_missions_owner_id ON public.agent_missions USING btree (owner_id);

CREATE INDEX ix_agent_missions_project_id ON public.agent_missions USING btree (project_id);

CREATE INDEX ix_agent_missions_repository_id ON public.agent_missions USING btree (repository_id);

CREATE INDEX ix_agent_missions_retry_of_id ON public.agent_missions USING btree (retry_of_id);

CREATE INDEX ix_agent_missions_service_id ON public.agent_missions USING btree (service_id);

CREATE INDEX ix_agent_missions_session_id ON public.agent_missions USING btree (session_id);

CREATE INDEX ix_agent_missions_target_id ON public.agent_missions USING btree (target_id);

CREATE INDEX ix_agent_questions_mission_id ON public.agent_questions USING btree (mission_id);

CREATE INDEX ix_agent_questions_project_id ON public.agent_questions USING btree (project_id);

CREATE INDEX ix_agent_questions_settled_by_id ON public.agent_questions USING btree (settled_by_id);

CREATE INDEX ix_agent_questions_task_id ON public.agent_questions USING btree (task_id);

CREATE INDEX ix_agent_questions_waiting ON public.agent_questions USING btree (project_id, id) WHERE ((status)::text = 'open'::text);

CREATE INDEX ix_agent_sessions_project_id ON public.agent_sessions USING btree (project_id);

CREATE INDEX ix_agent_sessions_project_seen ON public.agent_sessions USING btree (project_id, last_at);

CREATE INDEX ix_agent_sessions_target_id ON public.agent_sessions USING btree (target_id);

CREATE INDEX ix_agent_sessions_turbo_by_id ON public.agent_sessions USING btree (turbo_by_id);

CREATE INDEX ix_agent_tasks_agent_id ON public.agent_tasks USING btree (agent_id);

CREATE INDEX ix_agent_tasks_agent_status ON public.agent_tasks USING btree (agent_id, status);

CREATE INDEX ix_agent_tasks_finished ON public.agent_tasks USING btree (finished_at);

CREATE INDEX ix_agent_tasks_import_state ON public.agent_tasks USING btree (import_state);

CREATE INDEX ix_agent_tasks_job_id ON public.agent_tasks USING btree (job_id);

CREATE INDEX ix_agent_tasks_kind ON public.agent_tasks USING btree (kind);

CREATE INDEX ix_agent_tasks_mission_id ON public.agent_tasks USING btree (mission_id);

CREATE INDEX ix_agent_tasks_project_created ON public.agent_tasks USING btree (project_id, created_at);

CREATE INDEX ix_agent_tasks_project_finished ON public.agent_tasks USING btree (project_id, finished_at);

CREATE INDEX ix_agent_tasks_project_id ON public.agent_tasks USING btree (project_id);

CREATE INDEX ix_agent_tasks_project_id_id ON public.agent_tasks USING btree (project_id, id);

CREATE INDEX ix_agent_tasks_project_started ON public.agent_tasks USING btree (project_id, started_at);

CREATE INDEX ix_agent_tasks_requested_by ON public.agent_tasks USING btree (requested_by);

CREATE INDEX ix_agent_tasks_status ON public.agent_tasks USING btree (status);

CREATE INDEX ix_agent_turns_session_id ON public.agent_turns USING btree (session_id);

CREATE INDEX ix_agents_cloud_account_id ON public.agents USING btree (cloud_account_id);

CREATE INDEX ix_agents_name ON public.agents USING btree (name);

CREATE INDEX ix_agents_project_id ON public.agents USING btree (project_id);

CREATE INDEX ix_agents_project_status ON public.agents USING btree (project_id, status);

CREATE INDEX ix_agents_status ON public.agents USING btree (status);

CREATE INDEX ix_api_keys_prefix ON public.api_keys USING btree (prefix);

CREATE INDEX ix_api_keys_revoked ON public.api_keys USING btree (revoked);

CREATE INDEX ix_api_keys_user_id ON public.api_keys USING btree (user_id);

CREATE INDEX ix_approval_rules_created_by_id ON public.approval_rules USING btree (created_by_id);

CREATE INDEX ix_approval_rules_mission_id ON public.approval_rules USING btree (mission_id);

CREATE INDEX ix_approval_rules_project_id ON public.approval_rules USING btree (project_id);

CREATE INDEX ix_approval_rules_scope ON public.approval_rules USING btree (project_id, enabled);

CREATE INDEX ix_approvals_decided_by_user_id ON public.approvals USING btree (decided_by_user_id);

CREATE INDEX ix_approvals_key_status ON public.approvals USING btree (subject_key, status);

CREATE INDEX ix_approvals_poc_id ON public.approvals USING btree (poc_id);

CREATE INDEX ix_approvals_project_id ON public.approvals USING btree (project_id);

CREATE INDEX ix_approvals_project_status ON public.approvals USING btree (project_id, status);

CREATE INDEX ix_approvals_requested_by_id ON public.approvals USING btree (requested_by_id);

CREATE INDEX ix_approvals_rule_id ON public.approvals USING btree (rule_id);

CREATE INDEX ix_approvals_session_id ON public.approvals USING btree (session_id);

CREATE INDEX ix_approvals_subject_key ON public.approvals USING btree (subject_key);

CREATE INDEX ix_audit_at_id ON public.audit_events USING btree (at, id);

CREATE INDEX ix_audit_events_action ON public.audit_events USING btree (action);

CREATE INDEX ix_audit_events_at ON public.audit_events USING btree (at);

CREATE INDEX ix_audit_events_project_code ON public.audit_events USING btree (project_code);

CREATE INDEX ix_audit_events_source ON public.audit_events USING btree (source);

CREATE INDEX ix_audit_events_user_id ON public.audit_events USING btree (user_id);

CREATE INDEX ix_audit_events_username ON public.audit_events USING btree (username);

CREATE INDEX ix_audit_source_at ON public.audit_events USING btree (source, at);

CREATE INDEX ix_autoscale_clouds_account_id ON public.autoscale_clouds USING btree (account_id);

CREATE INDEX ix_binaries_project_id ON public.binaries USING btree (project_id);

CREATE INDEX ix_binaries_status ON public.binaries USING btree (status);

CREATE INDEX ix_browser_jobs_account_id ON public.browser_jobs USING btree (account_id);

CREATE INDEX ix_browser_jobs_agent_id ON public.browser_jobs USING btree (agent_id);

CREATE INDEX ix_browser_jobs_project_id ON public.browser_jobs USING btree (project_id);

CREATE INDEX ix_browser_jobs_project_state ON public.browser_jobs USING btree (project_id, state);

CREATE INDEX ix_browser_jobs_replay_task_id ON public.browser_jobs USING btree (replay_task_id);

CREATE INDEX ix_browser_jobs_requested_by ON public.browser_jobs USING btree (requested_by);

CREATE INDEX ix_browser_jobs_state ON public.browser_jobs USING btree (state);

CREATE INDEX ix_browser_sessions_project_id ON public.browser_sessions USING btree (project_id);

CREATE INDEX ix_browser_sessions_project_seen ON public.browser_sessions USING btree (project_id, last_at);

CREATE INDEX ix_browser_sessions_target_id ON public.browser_sessions USING btree (target_id);

CREATE UNIQUE INDEX ix_categories_slug ON public.categories USING btree (slug);

CREATE INDEX ix_cloud_accounts_project_id ON public.cloud_accounts USING btree (project_id);

CREATE INDEX ix_credentials_host ON public.credentials USING btree (host);

CREATE INDEX ix_credentials_kind ON public.credentials USING btree (kind);

CREATE INDEX ix_credentials_project_id ON public.credentials USING btree (project_id);

CREATE INDEX ix_credentials_project_user ON public.credentials USING btree (project_id, username);

CREATE INDEX ix_credentials_validated ON public.credentials USING btree (validated);

CREATE INDEX ix_cve_records_cpes_trgm ON public.cve_records USING gin (cpes public.gin_trgm_ops);

CREATE INDEX ix_cve_records_kev ON public.cve_records USING btree (kev);

CREATE INDEX ix_cve_records_products_trgm ON public.cve_records USING gin (products public.gin_trgm_ops);

CREATE INDEX ix_decepticon_files_project_id ON public.decepticon_files USING btree (project_id);

CREATE INDEX ix_discasset_project_kind ON public.discovered_assets USING btree (project_id, kind);

CREATE INDEX ix_discovered_assets_asset_id ON public.discovered_assets USING btree (asset_id);

CREATE INDEX ix_discovered_assets_file_id ON public.discovered_assets USING btree (file_id);

CREATE INDEX ix_discovered_assets_project_id ON public.discovered_assets USING btree (project_id);

CREATE INDEX ix_discovered_assets_scope_entry_id ON public.discovered_assets USING btree (scope_entry_id);

CREATE INDEX ix_discovered_assets_target_id ON public.discovered_assets USING btree (target_id);

CREATE INDEX ix_discovered_assets_task_id ON public.discovered_assets USING btree (task_id);

CREATE INDEX ix_discovered_assets_value_hash ON public.discovered_assets USING btree (value_hash);

CREATE INDEX ix_dns_records_rtype ON public.dns_records USING btree (rtype);

CREATE INDEX ix_dns_records_target_id ON public.dns_records USING btree (target_id);

CREATE INDEX ix_domain_candidates_decided_by ON public.domain_candidates USING btree (decided_by);

CREATE INDEX ix_domain_candidates_name ON public.domain_candidates USING btree (name);

CREATE INDEX ix_domain_candidates_project_id ON public.domain_candidates USING btree (project_id);

CREATE INDEX ix_domain_candidates_root_domain ON public.domain_candidates USING btree (root_domain);

CREATE INDEX ix_domain_candidates_score ON public.domain_candidates USING btree (score);

CREATE INDEX ix_domain_candidates_source ON public.domain_candidates USING btree (source);

CREATE INDEX ix_domain_candidates_state ON public.domain_candidates USING btree (state);

CREATE INDEX ix_domain_searches_domain ON public.domain_searches USING btree (domain);

CREATE INDEX ix_domain_searches_project_id ON public.domain_searches USING btree (project_id);

CREATE INDEX ix_domcand_project_state ON public.domain_candidates USING btree (project_id, state);

CREATE INDEX ix_events_at ON public.events USING btree (at);

CREATE INDEX ix_events_kind ON public.events USING btree (kind);

CREATE INDEX ix_events_target_at ON public.events USING btree (target_id, at);

CREATE INDEX ix_events_target_id ON public.events USING btree (target_id);

CREATE INDEX ix_expl_anchor_target ON public.exploration_anchors USING btree (target_id);

CREATE INDEX ix_expl_edges_dst ON public.exploration_edges USING btree (dst_id);

CREATE INDEX ix_expl_edges_src ON public.exploration_edges USING btree (src_id);

CREATE INDEX ix_expl_nodes_logbook ON public.exploration_nodes USING btree (logbook_id) WHERE (logbook_id IS NOT NULL);

CREATE INDEX ix_expl_nodes_project_type ON public.exploration_nodes USING btree (project_id, node_type);

CREATE INDEX ix_expl_nodes_session ON public.exploration_nodes USING btree (session_id);

CREATE INDEX ix_expl_nodes_vuln ON public.exploration_nodes USING btree (vuln_id) WHERE (vuln_id IS NOT NULL);

CREATE INDEX ix_exploits_cves ON public.exploits USING btree (cves);

CREATE INDEX ix_exploits_cves_trgm ON public.exploits USING gin (cves public.gin_trgm_ops);

CREATE INDEX ix_exploits_platform ON public.exploits USING btree (platform);

CREATE INDEX ix_exploits_search ON public.exploits USING btree (platform, type);

CREATE INDEX ix_exploits_title ON public.exploits USING btree (title);

CREATE INDEX ix_exploits_title_trgm ON public.exploits USING gin (title public.gin_trgm_ops);

CREATE INDEX ix_exploits_type ON public.exploits USING btree (type);

CREATE INDEX ix_exploration_anchors_endpoint_hash ON public.exploration_anchors USING btree (endpoint_hash);

CREATE INDEX ix_exploration_anchors_node_id ON public.exploration_anchors USING btree (node_id);

CREATE INDEX ix_exploration_anchors_project_id ON public.exploration_anchors USING btree (project_id);

CREATE INDEX ix_exploration_anchors_service_id ON public.exploration_anchors USING btree (service_id);

CREATE INDEX ix_exploration_anchors_target_id ON public.exploration_anchors USING btree (target_id);

CREATE INDEX ix_exploration_edges_project_id ON public.exploration_edges USING btree (project_id);

CREATE INDEX ix_exploration_nodes_project_id ON public.exploration_nodes USING btree (project_id);

CREATE INDEX ix_facts_kind ON public.facts USING btree (kind);

CREATE INDEX ix_facts_project_id ON public.facts USING btree (project_id);

CREATE INDEX ix_facts_subject ON public.facts USING btree (subject);

CREATE INDEX ix_finding_evidence_quotes_vuln_id ON public.finding_evidence_quotes USING btree (vuln_id);

CREATE INDEX ix_finding_files_asset_id ON public.finding_files USING btree (asset_id);

CREATE INDEX ix_finding_secrets_validation_status ON public.finding_secrets USING btree (validation_status);

CREATE UNIQUE INDEX ix_finding_secrets_vuln_id ON public.finding_secrets USING btree (vuln_id);

CREATE INDEX ix_finding_sweeps_manifest ON public.finding_sweeps USING btree (manifest);

CREATE INDEX ix_finding_sweeps_project_id ON public.finding_sweeps USING btree (project_id);

CREATE INDEX ix_finding_sweeps_target_id ON public.finding_sweeps USING btree (target_id);

CREATE UNIQUE INDEX ix_finding_sweeps_target_scanner ON public.finding_sweeps USING btree (target_id, scanner);

CREATE INDEX ix_finding_traffic_vuln_id ON public.finding_traffic USING btree (vuln_id);

CREATE INDEX ix_finding_traffic_web_address_id ON public.finding_traffic USING btree (web_address_id);

CREATE INDEX ix_ghost_blocks_agent_id ON public.ghost_blocks USING btree (agent_id);

CREATE INDEX ix_ghost_blocks_project_host ON public.ghost_blocks USING btree (project_id, host);

CREATE INDEX ix_ghost_blocks_project_id ON public.ghost_blocks USING btree (project_id);

CREATE INDEX ix_ghost_ip_history_agent_id ON public.ghost_ip_history USING btree (agent_id);

CREATE INDEX ix_ghost_ip_history_agent_open ON public.ghost_ip_history USING btree (agent_id, released_at);

CREATE INDEX ix_ghost_ip_history_allocated_at ON public.ghost_ip_history USING btree (allocated_at);

CREATE INDEX ix_ghost_ip_history_project_alloc ON public.ghost_ip_history USING btree (project_id, allocated_at);

CREATE INDEX ix_ghost_ip_history_project_id ON public.ghost_ip_history USING btree (project_id);

CREATE UNIQUE INDEX ix_groups_name ON public.groups USING btree (name);

CREATE INDEX ix_health_samples_at ON public.health_samples USING btree (at);

CREATE INDEX ix_health_samples_service ON public.health_samples USING btree (service);

CREATE INDEX ix_health_samples_service_at ON public.health_samples USING btree (service, at);

CREATE INDEX ix_implants_framework ON public.implants USING btree (framework);

CREATE INDEX ix_implants_target_id ON public.implants USING btree (target_id);

CREATE INDEX ix_import_jobs_project_id ON public.import_jobs USING btree (project_id);

CREATE INDEX ix_import_jobs_project_status ON public.import_jobs USING btree (project_id, status);

CREATE INDEX ix_import_jobs_status ON public.import_jobs USING btree (status);

CREATE INDEX ix_intel_files_live_body_trgm ON public.intel_files USING gin (body public.gin_trgm_ops) WHERE (deleted_at IS NULL);

CREATE INDEX ix_intel_files_live_path_trgm ON public.intel_files USING gin (path public.gin_trgm_ops) WHERE (deleted_at IS NULL);

CREATE INDEX ix_intel_files_target_id ON public.intel_files USING btree (target_id);

CREATE INDEX ix_intel_files_target_origin ON public.intel_files USING btree (target_id, origin_key);

CREATE INDEX ix_intel_links_reference ON public.intel_links USING btree (kind, ref_id);

CREATE INDEX ix_job_goals_job_id ON public.job_goals USING btree (job_id);

CREATE INDEX ix_job_goals_project_id ON public.job_goals USING btree (project_id);

CREATE INDEX ix_known_software_project_id ON public.known_software USING btree (project_id);

CREATE INDEX ix_legacy_report_renders_report_id ON public.legacy_report_renders USING btree (report_id);

CREATE INDEX ix_llm_call_contents_created_at ON public.llm_call_contents USING btree (created_at);

CREATE INDEX ix_llm_calls_created ON public.llm_calls USING btree (created_at);

CREATE INDEX ix_llm_calls_job_id ON public.llm_calls USING btree (job_id);

CREATE INDEX ix_llm_calls_project_created ON public.llm_calls USING btree (project_id, created_at);

CREATE INDEX ix_llm_calls_session ON public.llm_calls USING btree (session_id);

CREATE INDEX ix_llm_profiles_project_priority ON public.llm_profiles USING btree (project_id, priority);

CREATE INDEX ix_magic_links_token_hash ON public.magic_links USING btree (token_hash);

CREATE INDEX ix_magic_links_user_id ON public.magic_links USING btree (user_id);

CREATE INDEX ix_magic_user_exp ON public.magic_links USING btree (user_id, expires_at);

CREATE INDEX ix_mcp_servers_created_by_id ON public.mcp_servers USING btree (created_by_id);

CREATE INDEX ix_pocs_retest_of_id ON public.pocs USING btree (retest_of_id);

CREATE INDEX ix_pocs_retest_verdict ON public.pocs USING btree (retest_verdict);

CREATE INDEX ix_pocs_status ON public.pocs USING btree (status);

CREATE INDEX ix_pocs_target_id ON public.pocs USING btree (target_id);

CREATE INDEX ix_pocs_vuln_id ON public.pocs USING btree (vuln_id);

CREATE INDEX ix_port_scan_coverage_target_id ON public.port_scan_coverage USING btree (target_id);

CREATE INDEX ix_project_acls_group_id ON public.project_acls USING btree (group_id);

CREATE INDEX ix_project_acls_project_id ON public.project_acls USING btree (project_id);

CREATE INDEX ix_project_acls_user_id ON public.project_acls USING btree (user_id);

CREATE INDEX ix_project_category_links_category_id ON public.project_category_links USING btree (category_id);

CREATE INDEX ix_project_category_links_project_id ON public.project_category_links USING btree (project_id);

CREATE INDEX ix_project_contacts_project_id ON public.project_contacts USING btree (project_id);

CREATE INDEX ix_project_mcp_servers_allowed_by_id ON public.project_mcp_servers USING btree (allowed_by_id);

CREATE INDEX ix_project_mcp_servers_server_id ON public.project_mcp_servers USING btree (server_id);

CREATE INDEX ix_project_scope_project_id ON public.project_scope USING btree (project_id);

CREATE INDEX ix_project_slack_members_project_id ON public.project_slack_members USING btree (project_id);

CREATE INDEX ix_project_slack_members_user_id ON public.project_slack_members USING btree (user_id);

CREATE UNIQUE INDEX ix_project_templates_slug ON public.project_templates USING btree (slug);

CREATE INDEX ix_projects_agentic_auto_by_id ON public.projects USING btree (agentic_auto_by_id);

CREATE INDEX ix_projects_agentic_by_id ON public.projects USING btree (agentic_by_id);

CREATE UNIQUE INDEX ix_projects_code ON public.projects USING btree (code);

CREATE INDEX ix_projects_codename ON public.projects USING btree (codename);

CREATE INDEX ix_projects_llm_connection_id ON public.projects USING btree (llm_connection_id);

CREATE INDEX ix_projects_status ON public.projects USING btree (status);

CREATE INDEX ix_proxy_conn_project_at ON public.proxy_connections USING btree (project_id, at);

CREATE INDEX ix_proxy_connections_agent_id ON public.proxy_connections USING btree (agent_id);

CREATE INDEX ix_proxy_connections_grant_id ON public.proxy_connections USING btree (grant_id);

CREATE INDEX ix_proxy_connections_outcome ON public.proxy_connections USING btree (outcome);

CREATE INDEX ix_proxy_connections_project_id ON public.proxy_connections USING btree (project_id);

CREATE INDEX ix_proxy_grants_agent_id ON public.proxy_grants USING btree (agent_id);

CREATE INDEX ix_proxy_grants_agent_revoked ON public.proxy_grants USING btree (agent_id, revoked_at);

CREATE INDEX ix_proxy_grants_project_id ON public.proxy_grants USING btree (project_id);

CREATE INDEX ix_pscov_target_proto ON public.port_scan_coverage USING btree (target_id, protocol);

CREATE INDEX ix_repo_review_units_next ON public.repository_review_units USING btree (review_id, status);

CREATE INDEX ix_repolead_repo_kind ON public.repository_leads USING btree (repository_id, kind, state);

CREATE INDEX ix_report_events_kind ON public.report_events USING btree (kind);

CREATE INDEX ix_report_events_report_at ON public.report_events USING btree (report_id, at);

CREATE INDEX ix_report_events_report_id ON public.report_events USING btree (report_id);

CREATE INDEX ix_report_files_blob_id ON public.report_files USING btree (blob_id);

CREATE INDEX ix_report_files_revision_id ON public.report_files USING btree (revision_id);

CREATE INDEX ix_report_pack_revisions_pack_id ON public.report_pack_revisions USING btree (pack_id);

CREATE INDEX ix_report_pack_revisions_sha256 ON public.report_pack_revisions USING btree (sha256);

CREATE INDEX ix_report_packs_created_by ON public.report_packs USING btree (created_by);

CREATE INDEX ix_report_packs_project_id ON public.report_packs USING btree (project_id);

CREATE INDEX ix_report_revision_targets_revision_id ON public.report_revision_targets USING btree (revision_id);

CREATE INDEX ix_report_revision_targets_target_id ON public.report_revision_targets USING btree (target_id);

CREATE INDEX ix_report_revisions_pack_revision_id ON public.report_revisions USING btree (pack_revision_id);

CREATE INDEX ix_report_revisions_report_id ON public.report_revisions USING btree (report_id);

CREATE INDEX ix_reports_archived_at ON public.reports USING btree (archived_at);

CREATE INDEX ix_reports_created_by ON public.reports USING btree (created_by);

CREATE INDEX ix_reports_kind ON public.reports USING btree (kind);

CREATE INDEX ix_reports_pack_revision_id ON public.reports USING btree (pack_revision_id);

CREATE INDEX ix_reports_project_archived ON public.reports USING btree (project_id, archived_at);

CREATE INDEX ix_reports_project_id ON public.reports USING btree (project_id);

CREATE INDEX ix_reports_project_status ON public.reports USING btree (project_id, status);

CREATE INDEX ix_reports_status ON public.reports USING btree (status);

CREATE INDEX ix_repositories_credential_id ON public.repositories USING btree (credential_id);

CREATE INDEX ix_repositories_found_by_vuln_id ON public.repositories USING btree (found_by_vuln_id);

CREATE INDEX ix_repositories_project_id ON public.repositories USING btree (project_id);

CREATE INDEX ix_repositories_status ON public.repositories USING btree (status);

CREATE INDEX ix_repositories_target_id ON public.repositories USING btree (target_id);

CREATE INDEX ix_repository_checks_from_vuln_id ON public.repository_checks USING btree (from_vuln_id);

CREATE INDEX ix_repository_checks_project_id ON public.repository_checks USING btree (project_id);

CREATE INDEX ix_repository_dependencies_repository_id ON public.repository_dependencies USING btree (repository_id);

CREATE INDEX ix_repository_leads_target_id ON public.repository_leads USING btree (target_id);

CREATE INDEX ix_repository_links_repository_id ON public.repository_links USING btree (repository_id);

CREATE INDEX ix_repository_links_software_id ON public.repository_links USING btree (software_id);

CREATE INDEX ix_repository_links_target_id ON public.repository_links USING btree (target_id);

CREATE INDEX ix_repository_pulls_repository_id ON public.repository_pulls USING btree (repository_id);

CREATE INDEX ix_repository_pulls_status ON public.repository_pulls USING btree (status);

CREATE INDEX ix_repository_pulls_task_id ON public.repository_pulls USING btree (task_id);

CREATE INDEX ix_repository_review_candidates_review_id ON public.repository_review_candidates USING btree (review_id);

CREATE INDEX ix_repository_review_candidates_vuln_id ON public.repository_review_candidates USING btree (vuln_id);

CREATE INDEX ix_repository_review_units_candidate_id ON public.repository_review_units USING btree (candidate_id);

CREATE INDEX ix_repository_review_units_vuln_id ON public.repository_review_units USING btree (vuln_id);

CREATE INDEX ix_repository_reviews_repository_id ON public.repository_reviews USING btree (repository_id);

CREATE INDEX ix_repository_reviews_status ON public.repository_reviews USING btree (status);

CREATE INDEX ix_repository_scans_repository_id ON public.repository_scans USING btree (repository_id);

CREATE INDEX ix_repository_scans_status ON public.repository_scans USING btree (status);

CREATE INDEX ix_run_manifests_scanner ON public.run_manifests USING btree (scanner);

CREATE INDEX ix_scope_project_kind ON public.project_scope USING btree (project_id, kind);

CREATE INDEX ix_services_state ON public.services USING btree (state);

CREATE INDEX ix_services_target_id ON public.services USING btree (target_id);

CREATE INDEX ix_shell_exchanges_session_id ON public.shell_exchanges USING btree (session_id);

CREATE INDEX ix_shell_listeners_agent_id ON public.shell_listeners USING btree (agent_id);

CREATE INDEX ix_shell_listeners_project_enabled ON public.shell_listeners USING btree (project_id, enabled);

CREATE INDEX ix_shell_listeners_project_id ON public.shell_listeners USING btree (project_id);

CREATE INDEX ix_shell_sessions_agent_id ON public.shell_sessions USING btree (agent_id);

CREATE INDEX ix_shell_sessions_probe ON public.shell_sessions USING btree (probe);

CREATE INDEX ix_shell_sessions_project_id ON public.shell_sessions USING btree (project_id);

CREATE INDEX ix_shell_sessions_project_state ON public.shell_sessions USING btree (project_id, state);

CREATE INDEX ix_shell_sessions_state ON public.shell_sessions USING btree (state);

CREATE INDEX ix_shell_sessions_target_id ON public.shell_sessions USING btree (target_id);

CREATE INDEX ix_skill_calls_at ON public.skill_calls USING btree (at);

CREATE INDEX ix_skill_calls_project_id ON public.skill_calls USING btree (project_id);

CREATE INDEX ix_skill_calls_slug ON public.skill_calls USING btree (slug);

CREATE INDEX ix_slack_report_threads_report_id ON public.slack_report_threads USING btree (report_id);

CREATE INDEX ix_software_cleanups_project_id ON public.software_cleanups USING btree (project_id);

CREATE INDEX ix_software_cleanups_run ON public.software_cleanups USING btree (run);

CREATE INDEX ix_tags_entity_id ON public.tags USING btree (entity_id);

CREATE INDEX ix_tags_entity_type ON public.tags USING btree (entity_type);

CREATE INDEX ix_tags_service_id ON public.tags USING btree (service_id);

CREATE INDEX ix_tags_tag ON public.tags USING btree (tag);

CREATE INDEX ix_tags_target_id ON public.tags USING btree (target_id);

CREATE INDEX ix_tags_vuln_id ON public.tags USING btree (vuln_id);

CREATE INDEX ix_takeovers_project_id ON public.takeovers USING btree (project_id);

CREATE INDEX ix_takeovers_project_verdict ON public.takeovers USING btree (project_id, verdict);

CREATE INDEX ix_takeovers_target_id ON public.takeovers USING btree (target_id);

CREATE INDEX ix_target_address_links_address_id ON public.target_address_links USING btree (address_id);

CREATE INDEX ix_target_address_links_target_id ON public.target_address_links USING btree (target_id);

CREATE INDEX ix_target_addresses_address ON public.target_addresses USING btree (address);

CREATE INDEX ix_target_addresses_project_addr ON public.target_addresses USING btree (project_id, address);

CREATE INDEX ix_target_addresses_project_id ON public.target_addresses USING btree (project_id);

CREATE INDEX ix_target_credentials_credential ON public.target_credentials USING btree (credential_id);

CREATE INDEX ix_target_credentials_target ON public.target_credentials USING btree (target_id);

CREATE INDEX ix_target_leases_job_id ON public.target_leases USING btree (job_id);

CREATE INDEX ix_target_logbook_author_user_id ON public.target_logbook USING btree (author_user_id);

CREATE INDEX ix_target_logbook_outcome ON public.target_logbook USING btree (outcome);

CREATE INDEX ix_target_logbook_project_id ON public.target_logbook USING btree (project_id);

CREATE INDEX ix_target_logbook_target_created ON public.target_logbook USING btree (target_id, created_at);

CREATE INDEX ix_target_logbook_target_id ON public.target_logbook USING btree (target_id);

CREATE INDEX ix_target_logbook_technique ON public.target_logbook USING btree (technique);

CREATE INDEX ix_target_origins_asset_id ON public.target_origins USING btree (asset_id);

CREATE INDEX ix_target_origins_file_id ON public.target_origins USING btree (file_id);

CREATE INDEX ix_target_origins_origin_hash ON public.target_origins USING btree (origin_hash);

CREATE INDEX ix_target_origins_project_id ON public.target_origins USING btree (project_id);

CREATE INDEX ix_target_origins_target_id ON public.target_origins USING btree (target_id);

CREATE INDEX ix_target_shares_project_id ON public.target_shares USING btree (project_id);

CREATE INDEX ix_target_shares_target_id ON public.target_shares USING btree (target_id);

CREATE INDEX ix_target_waf_observations_project_id ON public.target_waf_observations USING btree (project_id);

CREATE INDEX ix_target_waf_observations_raised_by_id ON public.target_waf_observations USING btree (raised_by_id);

CREATE INDEX ix_target_waf_observations_target_id ON public.target_waf_observations USING btree (target_id);

CREATE INDEX ix_target_waf_observations_web_address_id ON public.target_waf_observations USING btree (web_address_id);

CREATE INDEX ix_targets_alive ON public.targets USING btree (alive);

CREATE INDEX ix_targets_color ON public.targets USING btree (color);

CREATE INDEX ix_targets_hacked ON public.targets USING btree (hacked);

CREATE INDEX ix_targets_host ON public.targets USING btree (host);

CREATE INDEX ix_targets_kind ON public.targets USING btree (kind);

CREATE INDEX ix_targets_mission_id ON public.targets USING btree (mission_id);

CREATE INDEX ix_targets_project_host ON public.targets USING btree (project_id, host);

CREATE INDEX ix_targets_project_id ON public.targets USING btree (project_id);

CREATE INDEX ix_task_resources_task ON public.task_resource_samples USING btree (task_id);

CREATE INDEX ix_test_account_secrets_account_id ON public.test_account_secrets USING btree (account_id);

CREATE INDEX ix_test_accounts_candidate_task_id ON public.test_accounts USING btree (candidate_task_id);

CREATE INDEX ix_test_accounts_kind ON public.test_accounts USING btree (kind);

CREATE INDEX ix_test_accounts_last_agent_id ON public.test_accounts USING btree (last_agent_id);

CREATE INDEX ix_test_accounts_origin ON public.test_accounts USING btree (origin);

CREATE INDEX ix_test_accounts_project_id ON public.test_accounts USING btree (project_id);

CREATE INDEX ix_test_accounts_project_state ON public.test_accounts USING btree (project_id, state);

CREATE INDEX ix_test_accounts_state ON public.test_accounts USING btree (state);

CREATE INDEX ix_test_accounts_target_id ON public.test_accounts USING btree (target_id);

CREATE INDEX ix_test_session_handles_agent_id ON public.test_session_handles USING btree (agent_id);

CREATE INDEX ix_test_session_handles_project_id ON public.test_session_handles USING btree (project_id);

CREATE INDEX ix_test_session_handles_session_id ON public.test_session_handles USING btree (session_id);

CREATE INDEX ix_test_session_handles_user_id ON public.test_session_handles USING btree (user_id);

CREATE INDEX ix_test_sessions_account_id ON public.test_sessions USING btree (account_id);

CREATE INDEX ix_test_sessions_account_state ON public.test_sessions USING btree (account_id, state);

CREATE INDEX ix_test_sessions_agent_id ON public.test_sessions USING btree (agent_id);

CREATE INDEX ix_test_sessions_project_id ON public.test_sessions USING btree (project_id);

CREATE INDEX ix_test_sessions_state ON public.test_sessions USING btree (state);

CREATE INDEX ix_tool_confirmations_expires_at ON public.tool_confirmations USING btree (expires_at);

CREATE INDEX ix_tool_confirmations_project_id ON public.tool_confirmations USING btree (project_id);

CREATE INDEX ix_tool_confirmations_user_id ON public.tool_confirmations USING btree (user_id);

CREATE INDEX ix_tool_policies_updated_by_id ON public.tool_policies USING btree (updated_by_id);

CREATE INDEX ix_trash_items_deleted_by_id ON public.trash_items USING btree (deleted_by_id);

CREATE INDEX ix_trash_items_parent ON public.trash_items USING btree (parent_id);

CREATE INDEX ix_trash_items_project_deleted ON public.trash_items USING btree (project_id, deleted_at);

CREATE INDEX ix_trash_items_state_deleted ON public.trash_items USING btree (state, deleted_at);

CREATE INDEX ix_trash_rows_item ON public.trash_rows USING btree (item_id, tbl, pk);

CREATE INDEX ix_user_slack_identities_user_id ON public.user_slack_identities USING btree (user_id);

CREATE INDEX ix_user_slack_identities_workspace_key ON public.user_slack_identities USING btree (workspace_key);

CREATE UNIQUE INDEX ix_users_google_sub ON public.users USING btree (google_sub);

CREATE INDEX ix_users_is_active ON public.users USING btree (is_active);

CREATE UNIQUE INDEX ix_users_username ON public.users USING btree (username);

CREATE INDEX ix_version_matches_confirm_state ON public.version_matches USING btree (confirm_state);

CREATE INDEX ix_version_matches_cve_id ON public.version_matches USING btree (cve_id);

CREATE INDEX ix_vulns_ai_triage_queued_at ON public.vulns USING btree (ai_triage_queued_at);

CREATE INDEX ix_vulns_asset_id ON public.vulns USING btree (asset_id);

CREATE INDEX ix_vulns_cvss_score ON public.vulns USING btree (cvss_score);

CREATE INDEX ix_vulns_external_id ON public.vulns USING btree (external_id);

CREATE INDEX ix_vulns_mission_id ON public.vulns USING btree (mission_id);

CREATE INDEX ix_vulns_poc_requested_at ON public.vulns USING btree (poc_requested_at);

CREATE INDEX ix_vulns_remediation_source ON public.vulns USING btree (remediation_source);

CREATE INDEX ix_vulns_repository_id ON public.vulns USING btree (repository_id);

CREATE INDEX ix_vulns_scanner ON public.vulns USING btree (scanner);

CREATE INDEX ix_vulns_severity ON public.vulns USING btree (severity);

CREATE INDEX ix_vulns_target_id ON public.vulns USING btree (target_id);

CREATE INDEX ix_vulns_target_sev ON public.vulns USING btree (target_id, severity);

CREATE INDEX ix_vulns_triage ON public.vulns USING btree (triage);

CREATE INDEX ix_vulns_validation_state ON public.vulns USING btree (validation_state);

CREATE INDEX ix_vulns_verification_status ON public.vulns USING btree (verification_status);

CREATE INDEX ix_waf_obs_target_observed ON public.target_waf_observations USING btree (target_id, observed_at, id);

CREATE INDEX ix_web_addresses_captured_project_id ON public.web_addresses USING btree (captured_project_id);

CREATE INDEX ix_web_addresses_changed ON public.web_addresses USING btree (GREATEST(updated_at, fingerprinted_at));

CREATE INDEX ix_web_addresses_crawled ON public.web_addresses USING btree (crawled);

CREATE INDEX ix_web_addresses_detects ON public.web_addresses USING btree (target_id, id) WHERE has_detection;

CREATE INDEX ix_web_addresses_exchange_hash ON public.web_addresses USING btree (exchange_hash);

CREATE INDEX ix_web_addresses_fp_due ON public.web_addresses USING btree (target_id, id) WHERE ((fingerprinted_at IS NULL) OR (headers_indexed_at IS NULL) OR (updated_at > fingerprinted_at) OR (updated_at > headers_indexed_at));

CREATE INDEX ix_web_addresses_gobuster ON public.web_addresses USING btree (target_id) WHERE ((sources)::text ~~* '%gobuster%'::text);

CREATE INDEX ix_web_addresses_has_login ON public.web_addresses USING btree (has_login);

CREATE INDEX ix_web_addresses_page_backlog ON public.web_addresses USING btree (target_id) WHERE ((scanned_at IS NULL) AND (status_code >= 200) AND (status_code < 300) AND ((response IS NOT NULL) OR (response_enc IS NOT NULL)));

CREATE INDEX ix_web_addresses_service_id ON public.web_addresses USING btree (service_id);

CREATE INDEX ix_web_addresses_status_code ON public.web_addresses USING btree (status_code);

CREATE INDEX ix_web_addresses_target_id ON public.web_addresses USING btree (target_id);

CREATE INDEX ix_web_addresses_target_url_hash ON public.web_addresses USING btree (target_id, url_hash);

CREATE INDEX ix_web_addresses_unscanned ON public.web_addresses USING btree (id) WHERE (scanned_at IS NULL);

CREATE INDEX ix_web_addresses_url_hash ON public.web_addresses USING btree (url_hash);

CREATE INDEX ix_web_asset_endpoints_asset_id ON public.web_asset_endpoints USING btree (asset_id);

CREATE INDEX ix_web_asset_endpoints_file_id ON public.web_asset_endpoints USING btree (file_id);

CREATE INDEX ix_web_asset_endpoints_host ON public.web_asset_endpoints USING btree (host);

CREATE INDEX ix_web_asset_endpoints_project_id ON public.web_asset_endpoints USING btree (project_id);

CREATE INDEX ix_web_asset_files_asset_id ON public.web_asset_files USING btree (asset_id);

CREATE INDEX ix_web_asset_files_project_id ON public.web_asset_files USING btree (project_id);

CREATE INDEX ix_web_asset_files_sha256 ON public.web_asset_files USING btree (sha256);

CREATE INDEX ix_web_asset_files_unscanned ON public.web_asset_files USING btree (project_id) WHERE (scanned_at IS NULL);

CREATE INDEX ix_web_asset_refs_asset_id ON public.web_asset_refs USING btree (asset_id);

CREATE INDEX ix_web_asset_refs_page_url_hash ON public.web_asset_refs USING btree (page_url_hash);

CREATE INDEX ix_web_asset_refs_target_id ON public.web_asset_refs USING btree (target_id);

CREATE INDEX ix_web_assets_host ON public.web_assets USING btree (host);

CREATE INDEX ix_web_assets_name ON public.web_assets USING btree (name);

CREATE INDEX ix_web_assets_project_id ON public.web_assets USING btree (project_id);

CREATE INDEX ix_web_assets_sha ON public.web_assets USING btree (sha256);

CREATE INDEX ix_web_assets_target_id ON public.web_assets USING btree (target_id);

CREATE INDEX ix_web_assets_third_party ON public.web_assets USING btree (third_party);

CREATE INDEX ix_web_assets_unfetched ON public.web_assets USING btree (project_id) WHERE ((fetched_at IS NULL) AND (kind IN ('other', 'script', 'stylesheet')));

CREATE INDEX ix_web_response_headers_target_name ON public.web_response_headers USING btree (target_id, name);

CREATE INDEX ix_web_response_headers_web_address_id ON public.web_response_headers USING btree (web_address_id);

CREATE INDEX ix_web_screenshots_sha256 ON public.web_screenshots USING btree (sha256);

CREATE INDEX ix_web_screenshots_target_id ON public.web_screenshots USING btree (target_id);

CREATE INDEX ix_web_screenshots_url_hash ON public.web_screenshots USING btree (url_hash);

CREATE INDEX ix_web_screenshots_web_address_id ON public.web_screenshots USING btree (web_address_id);

CREATE INDEX ix_weburl_target_status ON public.web_addresses USING btree (target_id, status_code);

CREATE UNIQUE INDEX uq_agent_questions_open ON public.agent_questions USING btree (mission_id) WHERE ((status)::text = 'open'::text);

CREATE UNIQUE INDEX uq_agent_sessions_generation ON public.agent_missions USING btree (project_id, target_id, scan_gen, COALESCE(service_port, '-1'::integer), COALESCE(service_protocol, ''::character varying)) WHERE ((kind)::text = 'session'::text);

CREATE UNIQUE INDEX uq_agent_sessions_open ON public.agent_missions USING btree (project_id, target_id, COALESCE(service_port, '-1'::integer), COALESCE(service_protocol, ''::character varying)) WHERE (((kind)::text = 'session'::text) AND (status IN ('proposed', 'queued', 'running', 'waiting', 'paused')));

CREATE UNIQUE INDEX uq_autoscale_policy_project ON public.autoscale_policies USING btree (project_id);

CREATE UNIQUE INDEX uq_autoscale_policy_site ON public.autoscale_policies USING btree (((project_id IS NULL))) WHERE (project_id IS NULL);

CREATE UNIQUE INDEX uq_cloud_account_site ON public.cloud_accounts USING btree (provider) WHERE (project_id IS NULL);

CREATE UNIQUE INDEX uq_intel_files_live_path ON public.intel_files USING btree (target_id, path) WHERE (deleted_at IS NULL);

CREATE UNIQUE INDEX uq_report_packs_scope_slug ON public.report_packs USING btree (COALESCE(project_id, 0), slug);

CREATE UNIQUE INDEX uq_vulns_target_external_id ON public.vulns USING btree (target_id, external_id) WHERE (external_id IS NOT NULL);

CREATE TRIGGER web_addresses_detection BEFORE INSERT OR UPDATE OF tech, extra, has_detection ON public.web_addresses FOR EACH ROW EXECUTE FUNCTION public.web_addresses_detection();

ALTER TABLE ONLY public.actions
    ADD CONSTRAINT actions_requested_by_fkey FOREIGN KEY (requested_by) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.actions
    ADD CONSTRAINT actions_service_id_fkey FOREIGN KEY (service_id) REFERENCES public.services(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.agent_debug_logs
    ADD CONSTRAINT agent_debug_logs_agent_id_fkey FOREIGN KEY (agent_id) REFERENCES public.agents(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.agent_debug_logs
    ADD CONSTRAINT agent_debug_logs_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.agent_jobs
    ADD CONSTRAINT agent_jobs_agent_id_fkey FOREIGN KEY (agent_id) REFERENCES public.agents(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.agent_jobs
    ADD CONSTRAINT agent_jobs_mission_id_fkey FOREIGN KEY (mission_id) REFERENCES public.agent_missions(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.agent_jobs
    ADD CONSTRAINT agent_jobs_owner_id_fkey FOREIGN KEY (owner_id) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.agent_jobs
    ADD CONSTRAINT agent_jobs_parent_id_fkey FOREIGN KEY (parent_id) REFERENCES public.agent_jobs(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.agent_jobs
    ADD CONSTRAINT agent_jobs_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.agent_jobs
    ADD CONSTRAINT agent_jobs_target_id_fkey FOREIGN KEY (target_id) REFERENCES public.targets(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.agent_jobs
    ADD CONSTRAINT agent_jobs_vuln_id_fkey FOREIGN KEY (vuln_id) REFERENCES public.vulns(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.agent_missions
    ADD CONSTRAINT agent_missions_owner_id_fkey FOREIGN KEY (owner_id) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.agent_missions
    ADD CONSTRAINT agent_missions_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.agent_missions
    ADD CONSTRAINT agent_missions_session_id_fkey FOREIGN KEY (session_id) REFERENCES public.agent_sessions(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.agent_questions
    ADD CONSTRAINT agent_questions_mission_id_fkey FOREIGN KEY (mission_id) REFERENCES public.agent_missions(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.agent_questions
    ADD CONSTRAINT agent_questions_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.agent_questions
    ADD CONSTRAINT agent_questions_settled_by_id_fkey FOREIGN KEY (settled_by_id) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.agent_questions
    ADD CONSTRAINT agent_questions_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.agent_missions(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.agent_sessions
    ADD CONSTRAINT agent_sessions_opened_by_id_fkey FOREIGN KEY (opened_by_id) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.agent_sessions
    ADD CONSTRAINT agent_sessions_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.agent_tasks
    ADD CONSTRAINT agent_tasks_agent_id_fkey FOREIGN KEY (agent_id) REFERENCES public.agents(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.agent_tasks
    ADD CONSTRAINT agent_tasks_job_id_fkey FOREIGN KEY (job_id) REFERENCES public.agent_jobs(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.agent_tasks
    ADD CONSTRAINT agent_tasks_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.agent_tasks
    ADD CONSTRAINT agent_tasks_requested_by_fkey FOREIGN KEY (requested_by) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.agent_turns
    ADD CONSTRAINT agent_turns_author_id_fkey FOREIGN KEY (author_id) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.agent_turns
    ADD CONSTRAINT agent_turns_session_id_fkey FOREIGN KEY (session_id) REFERENCES public.agent_sessions(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.agents
    ADD CONSTRAINT agents_cloud_account_id_fkey FOREIGN KEY (cloud_account_id) REFERENCES public.cloud_accounts(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.agents
    ADD CONSTRAINT agents_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.api_keys
    ADD CONSTRAINT api_keys_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.approval_rules
    ADD CONSTRAINT approval_rules_created_by_id_fkey FOREIGN KEY (created_by_id) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.approval_rules
    ADD CONSTRAINT approval_rules_mission_id_fkey FOREIGN KEY (mission_id) REFERENCES public.agent_missions(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.approval_rules
    ADD CONSTRAINT approval_rules_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.approvals
    ADD CONSTRAINT approvals_decided_by_user_id_fkey FOREIGN KEY (decided_by_user_id) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.approvals
    ADD CONSTRAINT approvals_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.approvals
    ADD CONSTRAINT approvals_rule_id_fkey FOREIGN KEY (rule_id) REFERENCES public.approval_rules(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.approvals
    ADD CONSTRAINT approvals_session_id_fkey FOREIGN KEY (session_id) REFERENCES public.agent_sessions(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.audit_events
    ADD CONSTRAINT audit_events_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.autoscale_clouds
    ADD CONSTRAINT autoscale_clouds_account_id_fkey FOREIGN KEY (account_id) REFERENCES public.cloud_accounts(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.autoscale_clouds
    ADD CONSTRAINT autoscale_clouds_policy_id_fkey FOREIGN KEY (policy_id) REFERENCES public.autoscale_policies(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.autoscale_policies
    ADD CONSTRAINT autoscale_policies_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.autoscale_states
    ADD CONSTRAINT autoscale_states_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.binaries
    ADD CONSTRAINT binaries_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.binary_parts
    ADD CONSTRAINT binary_parts_binary_id_fkey FOREIGN KEY (binary_id) REFERENCES public.binaries(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.browser_jobs
    ADD CONSTRAINT browser_jobs_account_id_fkey FOREIGN KEY (account_id) REFERENCES public.test_accounts(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.browser_jobs
    ADD CONSTRAINT browser_jobs_agent_id_fkey FOREIGN KEY (agent_id) REFERENCES public.agents(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.browser_jobs
    ADD CONSTRAINT browser_jobs_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.browser_jobs
    ADD CONSTRAINT browser_jobs_replay_task_id_fkey FOREIGN KEY (replay_task_id) REFERENCES public.agent_tasks(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.browser_jobs
    ADD CONSTRAINT browser_jobs_requested_by_fkey FOREIGN KEY (requested_by) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.browser_sessions
    ADD CONSTRAINT browser_sessions_agent_id_fkey FOREIGN KEY (agent_id) REFERENCES public.agents(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.browser_sessions
    ADD CONSTRAINT browser_sessions_lock_holder_id_fkey FOREIGN KEY (lock_holder_id) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.browser_sessions
    ADD CONSTRAINT browser_sessions_opened_by_id_fkey FOREIGN KEY (opened_by_id) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.browser_sessions
    ADD CONSTRAINT browser_sessions_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.browser_sessions
    ADD CONSTRAINT browser_sessions_target_id_fkey FOREIGN KEY (target_id) REFERENCES public.targets(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.cloud_accounts
    ADD CONSTRAINT cloud_accounts_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.credentials
    ADD CONSTRAINT credentials_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.decepticon_files
    ADD CONSTRAINT decepticon_files_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.decepticon_links
    ADD CONSTRAINT decepticon_links_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.discovered_assets
    ADD CONSTRAINT discovered_assets_asset_id_fkey FOREIGN KEY (asset_id) REFERENCES public.web_assets(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.discovered_assets
    ADD CONSTRAINT discovered_assets_file_id_fkey FOREIGN KEY (file_id) REFERENCES public.web_asset_files(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.discovered_assets
    ADD CONSTRAINT discovered_assets_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.discovered_assets
    ADD CONSTRAINT discovered_assets_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.agent_tasks(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.dns_records
    ADD CONSTRAINT dns_records_target_id_fkey FOREIGN KEY (target_id) REFERENCES public.targets(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.domain_candidates
    ADD CONSTRAINT domain_candidates_decided_by_fkey FOREIGN KEY (decided_by) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.domain_candidates
    ADD CONSTRAINT domain_candidates_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.domain_searches
    ADD CONSTRAINT domain_searches_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.domain_searches
    ADD CONSTRAINT domain_searches_requested_by_fkey FOREIGN KEY (requested_by) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.events
    ADD CONSTRAINT events_target_id_fkey FOREIGN KEY (target_id) REFERENCES public.targets(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.events
    ADD CONSTRAINT events_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.exploration_anchors
    ADD CONSTRAINT exploration_anchors_node_id_fkey FOREIGN KEY (node_id) REFERENCES public.exploration_nodes(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.exploration_anchors
    ADD CONSTRAINT exploration_anchors_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.exploration_anchors
    ADD CONSTRAINT exploration_anchors_service_id_fkey FOREIGN KEY (service_id) REFERENCES public.services(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.exploration_anchors
    ADD CONSTRAINT exploration_anchors_target_id_fkey FOREIGN KEY (target_id) REFERENCES public.targets(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.exploration_edges
    ADD CONSTRAINT exploration_edges_dst_id_fkey FOREIGN KEY (dst_id) REFERENCES public.exploration_nodes(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.exploration_edges
    ADD CONSTRAINT exploration_edges_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.exploration_edges
    ADD CONSTRAINT exploration_edges_src_id_fkey FOREIGN KEY (src_id) REFERENCES public.exploration_nodes(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.exploration_nodes
    ADD CONSTRAINT exploration_nodes_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.exploration_nodes
    ADD CONSTRAINT exploration_nodes_session_id_fkey FOREIGN KEY (session_id) REFERENCES public.agent_sessions(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.facts
    ADD CONSTRAINT facts_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.finding_evidence_quotes
    ADD CONSTRAINT finding_evidence_quotes_vuln_id_fkey FOREIGN KEY (vuln_id) REFERENCES public.vulns(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.finding_files
    ADD CONSTRAINT finding_files_asset_id_fkey FOREIGN KEY (asset_id) REFERENCES public.web_assets(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.finding_files
    ADD CONSTRAINT finding_files_vuln_id_fkey FOREIGN KEY (vuln_id) REFERENCES public.vulns(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.finding_secrets
    ADD CONSTRAINT finding_secrets_vuln_id_fkey FOREIGN KEY (vuln_id) REFERENCES public.vulns(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.finding_sweeps
    ADD CONSTRAINT finding_sweeps_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.finding_sweeps
    ADD CONSTRAINT finding_sweeps_target_id_fkey FOREIGN KEY (target_id) REFERENCES public.targets(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.finding_traffic
    ADD CONSTRAINT finding_traffic_vuln_id_fkey FOREIGN KEY (vuln_id) REFERENCES public.vulns(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.finding_traffic
    ADD CONSTRAINT finding_traffic_web_address_id_fkey FOREIGN KEY (web_address_id) REFERENCES public.web_addresses(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.agent_missions
    ADD CONSTRAINT fk_agent_missions_repository_id FOREIGN KEY (repository_id) REFERENCES public.repositories(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.agent_missions
    ADD CONSTRAINT fk_agent_missions_retry_of_id FOREIGN KEY (retry_of_id) REFERENCES public.agent_missions(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.agent_missions
    ADD CONSTRAINT fk_agent_missions_service_id FOREIGN KEY (service_id) REFERENCES public.services(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.agent_missions
    ADD CONSTRAINT fk_agent_missions_target_id FOREIGN KEY (target_id) REFERENCES public.targets(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.agent_sessions
    ADD CONSTRAINT fk_agent_sessions_target_id_targets FOREIGN KEY (target_id) REFERENCES public.targets(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.agent_sessions
    ADD CONSTRAINT fk_agent_sessions_turbo_by_id FOREIGN KEY (turbo_by_id) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.agent_tasks
    ADD CONSTRAINT fk_agent_tasks_mission_id FOREIGN KEY (mission_id) REFERENCES public.agent_missions(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.approvals
    ADD CONSTRAINT fk_approvals_poc_id_pocs FOREIGN KEY (poc_id) REFERENCES public.pocs(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.approvals
    ADD CONSTRAINT fk_approvals_requested_by_id FOREIGN KEY (requested_by_id) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.discovered_assets
    ADD CONSTRAINT fk_discovered_assets_scope_entry_id FOREIGN KEY (scope_entry_id) REFERENCES public.project_scope(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.discovered_assets
    ADD CONSTRAINT fk_discovered_assets_target_id FOREIGN KEY (target_id) REFERENCES public.targets(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.pocs
    ADD CONSTRAINT fk_pocs_approved_by_id_users FOREIGN KEY (approved_by_id) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.pocs
    ADD CONSTRAINT fk_pocs_retest_of_id FOREIGN KEY (retest_of_id) REFERENCES public.pocs(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.pocs
    ADD CONSTRAINT fk_pocs_vuln_id FOREIGN KEY (vuln_id) REFERENCES public.vulns(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.projects
    ADD CONSTRAINT fk_projects_agentic_auto_by_id FOREIGN KEY (agentic_auto_by_id) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.projects
    ADD CONSTRAINT fk_projects_agentic_by_id FOREIGN KEY (agentic_by_id) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.report_revisions
    ADD CONSTRAINT fk_report_revisions_pack_revision_id FOREIGN KEY (pack_revision_id) REFERENCES public.report_pack_revisions(id);

ALTER TABLE ONLY public.reports
    ADD CONSTRAINT fk_reports_pack_revision_id FOREIGN KEY (pack_revision_id) REFERENCES public.report_pack_revisions(id);

ALTER TABLE ONLY public.repositories
    ADD CONSTRAINT fk_repositories_found_by_vuln FOREIGN KEY (found_by_vuln_id) REFERENCES public.vulns(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.targets
    ADD CONSTRAINT fk_targets_mission_id FOREIGN KEY (mission_id) REFERENCES public.agent_missions(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.vulns
    ADD CONSTRAINT fk_vulns_asset FOREIGN KEY (asset_id) REFERENCES public.web_assets(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.vulns
    ADD CONSTRAINT fk_vulns_mission_id FOREIGN KEY (mission_id) REFERENCES public.agent_missions(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.web_addresses
    ADD CONSTRAINT fk_web_addresses_captured_project_id FOREIGN KEY (captured_project_id) REFERENCES public.projects(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.ghost_blocks
    ADD CONSTRAINT ghost_blocks_agent_id_fkey FOREIGN KEY (agent_id) REFERENCES public.agents(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.ghost_blocks
    ADD CONSTRAINT ghost_blocks_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.ghost_ip_history
    ADD CONSTRAINT ghost_ip_history_agent_id_fkey FOREIGN KEY (agent_id) REFERENCES public.agents(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.ghost_ip_history
    ADD CONSTRAINT ghost_ip_history_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.implants
    ADD CONSTRAINT implants_target_id_fkey FOREIGN KEY (target_id) REFERENCES public.targets(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.import_jobs
    ADD CONSTRAINT import_jobs_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.import_jobs
    ADD CONSTRAINT import_jobs_requested_by_fkey FOREIGN KEY (requested_by) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.intel_files
    ADD CONSTRAINT intel_files_target_id_fkey FOREIGN KEY (target_id) REFERENCES public.targets(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.intel_links
    ADD CONSTRAINT intel_links_file_id_fkey FOREIGN KEY (file_id) REFERENCES public.intel_files(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.intel_revisions
    ADD CONSTRAINT intel_revisions_file_id_fkey FOREIGN KEY (file_id) REFERENCES public.intel_files(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.job_goals
    ADD CONSTRAINT job_goals_job_id_fkey FOREIGN KEY (job_id) REFERENCES public.agent_jobs(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.job_goals
    ADD CONSTRAINT job_goals_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.known_software
    ADD CONSTRAINT known_software_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.legacy_report_renders
    ADD CONSTRAINT legacy_report_renders_report_id_fkey FOREIGN KEY (report_id) REFERENCES public.reports(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.llm_call_contents
    ADD CONSTRAINT llm_call_contents_llm_call_id_fkey FOREIGN KEY (llm_call_id) REFERENCES public.llm_calls(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.llm_calls
    ADD CONSTRAINT llm_calls_job_id_fkey FOREIGN KEY (job_id) REFERENCES public.agent_jobs(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.llm_calls
    ADD CONSTRAINT llm_calls_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.llm_calls
    ADD CONSTRAINT llm_calls_session_id_fkey FOREIGN KEY (session_id) REFERENCES public.agent_sessions(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.llm_calls
    ADD CONSTRAINT llm_calls_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.llm_profiles
    ADD CONSTRAINT llm_profiles_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.magic_links
    ADD CONSTRAINT magic_links_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.mcp_servers
    ADD CONSTRAINT mcp_servers_created_by_id_fkey FOREIGN KEY (created_by_id) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.pocs
    ADD CONSTRAINT pocs_target_id_fkey FOREIGN KEY (target_id) REFERENCES public.targets(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.port_scan_coverage
    ADD CONSTRAINT port_scan_coverage_target_id_fkey FOREIGN KEY (target_id) REFERENCES public.targets(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.project_acls
    ADD CONSTRAINT project_acls_group_id_fkey FOREIGN KEY (group_id) REFERENCES public.groups(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.project_acls
    ADD CONSTRAINT project_acls_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.project_acls
    ADD CONSTRAINT project_acls_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.project_category_links
    ADD CONSTRAINT project_category_links_category_id_fkey FOREIGN KEY (category_id) REFERENCES public.categories(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.project_category_links
    ADD CONSTRAINT project_category_links_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.project_contacts
    ADD CONSTRAINT project_contacts_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.project_mcp_servers
    ADD CONSTRAINT project_mcp_servers_allowed_by_id_fkey FOREIGN KEY (allowed_by_id) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.project_mcp_servers
    ADD CONSTRAINT project_mcp_servers_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.project_mcp_servers
    ADD CONSTRAINT project_mcp_servers_server_id_fkey FOREIGN KEY (server_id) REFERENCES public.mcp_servers(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.project_scope
    ADD CONSTRAINT project_scope_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.project_slack_members
    ADD CONSTRAINT project_slack_members_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.project_slack_members
    ADD CONSTRAINT project_slack_members_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.projects
    ADD CONSTRAINT projects_llm_connection_id_fkey FOREIGN KEY (llm_connection_id) REFERENCES public.llm_connections(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.proxy_connections
    ADD CONSTRAINT proxy_connections_agent_id_fkey FOREIGN KEY (agent_id) REFERENCES public.agents(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.proxy_connections
    ADD CONSTRAINT proxy_connections_grant_id_fkey FOREIGN KEY (grant_id) REFERENCES public.proxy_grants(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.proxy_connections
    ADD CONSTRAINT proxy_connections_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.proxy_grants
    ADD CONSTRAINT proxy_grants_agent_id_fkey FOREIGN KEY (agent_id) REFERENCES public.agents(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.proxy_grants
    ADD CONSTRAINT proxy_grants_created_by_fkey FOREIGN KEY (created_by) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.proxy_grants
    ADD CONSTRAINT proxy_grants_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.report_events
    ADD CONSTRAINT report_events_report_id_fkey FOREIGN KEY (report_id) REFERENCES public.reports(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.report_files
    ADD CONSTRAINT report_files_blob_id_fkey FOREIGN KEY (blob_id) REFERENCES public.report_blobs(id) ON DELETE RESTRICT;

ALTER TABLE ONLY public.report_files
    ADD CONSTRAINT report_files_revision_id_fkey FOREIGN KEY (revision_id) REFERENCES public.report_revisions(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.report_pack_revisions
    ADD CONSTRAINT report_pack_revisions_pack_id_fkey FOREIGN KEY (pack_id) REFERENCES public.report_packs(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.report_packs
    ADD CONSTRAINT report_packs_created_by_fkey FOREIGN KEY (created_by) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.report_packs
    ADD CONSTRAINT report_packs_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.report_revision_targets
    ADD CONSTRAINT report_revision_targets_revision_id_fkey FOREIGN KEY (revision_id) REFERENCES public.report_revisions(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.report_revision_targets
    ADD CONSTRAINT report_revision_targets_target_id_fkey FOREIGN KEY (target_id) REFERENCES public.targets(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.report_revisions
    ADD CONSTRAINT report_revisions_report_id_fkey FOREIGN KEY (report_id) REFERENCES public.reports(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.reports
    ADD CONSTRAINT reports_created_by_fkey FOREIGN KEY (created_by) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.reports
    ADD CONSTRAINT reports_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.reports
    ADD CONSTRAINT reports_requested_by_fkey FOREIGN KEY (requested_by) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.repositories
    ADD CONSTRAINT repositories_credential_id_fkey FOREIGN KEY (credential_id) REFERENCES public.credentials(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.repositories
    ADD CONSTRAINT repositories_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.repositories
    ADD CONSTRAINT repositories_target_id_fkey FOREIGN KEY (target_id) REFERENCES public.targets(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.repository_checks
    ADD CONSTRAINT repository_checks_from_vuln_id_fkey FOREIGN KEY (from_vuln_id) REFERENCES public.vulns(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.repository_checks
    ADD CONSTRAINT repository_checks_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.repository_dependencies
    ADD CONSTRAINT repository_dependencies_repository_id_fkey FOREIGN KEY (repository_id) REFERENCES public.repositories(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.repository_leads
    ADD CONSTRAINT repository_leads_repository_id_fkey FOREIGN KEY (repository_id) REFERENCES public.repositories(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.repository_leads
    ADD CONSTRAINT repository_leads_target_id_fkey FOREIGN KEY (target_id) REFERENCES public.targets(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.repository_links
    ADD CONSTRAINT repository_links_repository_id_fkey FOREIGN KEY (repository_id) REFERENCES public.repositories(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.repository_links
    ADD CONSTRAINT repository_links_software_id_fkey FOREIGN KEY (software_id) REFERENCES public.known_software(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.repository_links
    ADD CONSTRAINT repository_links_target_id_fkey FOREIGN KEY (target_id) REFERENCES public.targets(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.repository_pulls
    ADD CONSTRAINT repository_pulls_repository_id_fkey FOREIGN KEY (repository_id) REFERENCES public.repositories(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.repository_pulls
    ADD CONSTRAINT repository_pulls_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.agent_tasks(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.repository_review_candidates
    ADD CONSTRAINT repository_review_candidates_review_id_fkey FOREIGN KEY (review_id) REFERENCES public.repository_reviews(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.repository_review_candidates
    ADD CONSTRAINT repository_review_candidates_vuln_id_fkey FOREIGN KEY (vuln_id) REFERENCES public.vulns(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.repository_review_units
    ADD CONSTRAINT repository_review_units_candidate_id_fkey FOREIGN KEY (candidate_id) REFERENCES public.repository_review_candidates(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.repository_review_units
    ADD CONSTRAINT repository_review_units_review_id_fkey FOREIGN KEY (review_id) REFERENCES public.repository_reviews(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.repository_review_units
    ADD CONSTRAINT repository_review_units_vuln_id_fkey FOREIGN KEY (vuln_id) REFERENCES public.vulns(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.repository_reviews
    ADD CONSTRAINT repository_reviews_repository_id_fkey FOREIGN KEY (repository_id) REFERENCES public.repositories(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.repository_scans
    ADD CONSTRAINT repository_scans_repository_id_fkey FOREIGN KEY (repository_id) REFERENCES public.repositories(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.scan_candidates
    ADD CONSTRAINT scan_candidates_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.services
    ADD CONSTRAINT services_target_id_fkey FOREIGN KEY (target_id) REFERENCES public.targets(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.settings
    ADD CONSTRAINT settings_updated_by_fkey FOREIGN KEY (updated_by) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.shell_exchanges
    ADD CONSTRAINT shell_exchanges_actor_id_fkey FOREIGN KEY (actor_id) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.shell_exchanges
    ADD CONSTRAINT shell_exchanges_session_id_fkey FOREIGN KEY (session_id) REFERENCES public.shell_sessions(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.shell_listeners
    ADD CONSTRAINT shell_listeners_agent_id_fkey FOREIGN KEY (agent_id) REFERENCES public.agents(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.shell_listeners
    ADD CONSTRAINT shell_listeners_created_by_id_fkey FOREIGN KEY (created_by_id) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.shell_listeners
    ADD CONSTRAINT shell_listeners_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.shell_sessions
    ADD CONSTRAINT shell_sessions_agent_id_fkey FOREIGN KEY (agent_id) REFERENCES public.agents(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.shell_sessions
    ADD CONSTRAINT shell_sessions_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.shell_sessions
    ADD CONSTRAINT shell_sessions_target_id_fkey FOREIGN KEY (target_id) REFERENCES public.targets(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.skill_calls
    ADD CONSTRAINT skill_calls_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.slack_report_threads
    ADD CONSTRAINT slack_report_threads_report_id_fkey FOREIGN KEY (report_id) REFERENCES public.reports(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.software_cleanups
    ADD CONSTRAINT software_cleanups_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.tags
    ADD CONSTRAINT tags_created_by_id_fkey FOREIGN KEY (created_by_id) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.tags
    ADD CONSTRAINT tags_service_id_fkey FOREIGN KEY (service_id) REFERENCES public.services(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.tags
    ADD CONSTRAINT tags_target_id_fkey FOREIGN KEY (target_id) REFERENCES public.targets(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.tags
    ADD CONSTRAINT tags_vuln_id_fkey FOREIGN KEY (vuln_id) REFERENCES public.vulns(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.takeovers
    ADD CONSTRAINT takeovers_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.takeovers
    ADD CONSTRAINT takeovers_target_id_fkey FOREIGN KEY (target_id) REFERENCES public.targets(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.target_address_links
    ADD CONSTRAINT target_address_links_address_id_fkey FOREIGN KEY (address_id) REFERENCES public.target_addresses(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.target_address_links
    ADD CONSTRAINT target_address_links_target_id_fkey FOREIGN KEY (target_id) REFERENCES public.targets(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.target_addresses
    ADD CONSTRAINT target_addresses_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.target_credentials
    ADD CONSTRAINT target_credentials_credential_id_fkey FOREIGN KEY (credential_id) REFERENCES public.credentials(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.target_credentials
    ADD CONSTRAINT target_credentials_target_id_fkey FOREIGN KEY (target_id) REFERENCES public.targets(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.target_leases
    ADD CONSTRAINT target_leases_job_id_fkey FOREIGN KEY (job_id) REFERENCES public.agent_jobs(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.target_leases
    ADD CONSTRAINT target_leases_target_id_fkey FOREIGN KEY (target_id) REFERENCES public.targets(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.target_logbook
    ADD CONSTRAINT target_logbook_author_user_id_fkey FOREIGN KEY (author_user_id) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.target_logbook
    ADD CONSTRAINT target_logbook_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.target_logbook
    ADD CONSTRAINT target_logbook_target_id_fkey FOREIGN KEY (target_id) REFERENCES public.targets(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.target_origins
    ADD CONSTRAINT target_origins_asset_id_fkey FOREIGN KEY (asset_id) REFERENCES public.web_assets(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.target_origins
    ADD CONSTRAINT target_origins_file_id_fkey FOREIGN KEY (file_id) REFERENCES public.web_asset_files(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.target_origins
    ADD CONSTRAINT target_origins_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.target_origins
    ADD CONSTRAINT target_origins_target_id_fkey FOREIGN KEY (target_id) REFERENCES public.targets(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.target_shares
    ADD CONSTRAINT target_shares_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.target_shares
    ADD CONSTRAINT target_shares_shared_by_id_fkey FOREIGN KEY (shared_by_id) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.target_shares
    ADD CONSTRAINT target_shares_target_id_fkey FOREIGN KEY (target_id) REFERENCES public.targets(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.target_waf_observations
    ADD CONSTRAINT target_waf_observations_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.target_waf_observations
    ADD CONSTRAINT target_waf_observations_raised_by_id_fkey FOREIGN KEY (raised_by_id) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.target_waf_observations
    ADD CONSTRAINT target_waf_observations_target_id_fkey FOREIGN KEY (target_id) REFERENCES public.targets(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.target_waf_observations
    ADD CONSTRAINT target_waf_observations_web_address_id_fkey FOREIGN KEY (web_address_id) REFERENCES public.web_addresses(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.targets
    ADD CONSTRAINT targets_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.task_resource_samples
    ADD CONSTRAINT task_resource_samples_agent_id_fkey FOREIGN KEY (agent_id) REFERENCES public.agents(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.task_resource_samples
    ADD CONSTRAINT task_resource_samples_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.agent_tasks(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.test_account_secrets
    ADD CONSTRAINT test_account_secrets_account_id_fkey FOREIGN KEY (account_id) REFERENCES public.test_accounts(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.test_accounts
    ADD CONSTRAINT test_accounts_candidate_task_id_fkey FOREIGN KEY (candidate_task_id) REFERENCES public.agent_tasks(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.test_accounts
    ADD CONSTRAINT test_accounts_last_agent_id_fkey FOREIGN KEY (last_agent_id) REFERENCES public.agents(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.test_accounts
    ADD CONSTRAINT test_accounts_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.test_accounts
    ADD CONSTRAINT test_accounts_target_id_fkey FOREIGN KEY (target_id) REFERENCES public.targets(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.test_session_handles
    ADD CONSTRAINT test_session_handles_agent_id_fkey FOREIGN KEY (agent_id) REFERENCES public.agents(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.test_session_handles
    ADD CONSTRAINT test_session_handles_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.test_session_handles
    ADD CONSTRAINT test_session_handles_session_id_fkey FOREIGN KEY (session_id) REFERENCES public.test_sessions(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.test_session_handles
    ADD CONSTRAINT test_session_handles_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.test_sessions
    ADD CONSTRAINT test_sessions_account_id_fkey FOREIGN KEY (account_id) REFERENCES public.test_accounts(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.test_sessions
    ADD CONSTRAINT test_sessions_agent_id_fkey FOREIGN KEY (agent_id) REFERENCES public.agents(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.test_sessions
    ADD CONSTRAINT test_sessions_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.tool_confirmations
    ADD CONSTRAINT tool_confirmations_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.tool_confirmations
    ADD CONSTRAINT tool_confirmations_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.tool_policies
    ADD CONSTRAINT tool_policies_updated_by_id_fkey FOREIGN KEY (updated_by_id) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.trash_items
    ADD CONSTRAINT trash_items_deleted_by_id_fkey FOREIGN KEY (deleted_by_id) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.trash_items
    ADD CONSTRAINT trash_items_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.trash_rows
    ADD CONSTRAINT trash_rows_item_id_fkey FOREIGN KEY (item_id) REFERENCES public.trash_items(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.user_groups
    ADD CONSTRAINT user_groups_group_id_fkey FOREIGN KEY (group_id) REFERENCES public.groups(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.user_groups
    ADD CONSTRAINT user_groups_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.user_slack_identities
    ADD CONSTRAINT user_slack_identities_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.version_matches
    ADD CONSTRAINT version_matches_vuln_id_fkey FOREIGN KEY (vuln_id) REFERENCES public.vulns(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.vulns
    ADD CONSTRAINT vulns_repository_id_fkey FOREIGN KEY (repository_id) REFERENCES public.repositories(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.vulns
    ADD CONSTRAINT vulns_target_id_fkey FOREIGN KEY (target_id) REFERENCES public.targets(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.web_addresses
    ADD CONSTRAINT web_addresses_service_id_fkey FOREIGN KEY (service_id) REFERENCES public.services(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.web_addresses
    ADD CONSTRAINT web_addresses_target_id_fkey FOREIGN KEY (target_id) REFERENCES public.targets(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.web_asset_endpoints
    ADD CONSTRAINT web_asset_endpoints_asset_id_fkey FOREIGN KEY (asset_id) REFERENCES public.web_assets(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.web_asset_endpoints
    ADD CONSTRAINT web_asset_endpoints_file_id_fkey FOREIGN KEY (file_id) REFERENCES public.web_asset_files(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.web_asset_endpoints
    ADD CONSTRAINT web_asset_endpoints_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.web_asset_files
    ADD CONSTRAINT web_asset_files_asset_id_fkey FOREIGN KEY (asset_id) REFERENCES public.web_assets(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.web_asset_files
    ADD CONSTRAINT web_asset_files_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.web_asset_refs
    ADD CONSTRAINT web_asset_refs_asset_id_fkey FOREIGN KEY (asset_id) REFERENCES public.web_assets(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.web_asset_refs
    ADD CONSTRAINT web_asset_refs_target_id_fkey FOREIGN KEY (target_id) REFERENCES public.targets(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.web_assets
    ADD CONSTRAINT web_assets_project_id_fkey FOREIGN KEY (project_id) REFERENCES public.projects(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.web_assets
    ADD CONSTRAINT web_assets_target_id_fkey FOREIGN KEY (target_id) REFERENCES public.targets(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.web_response_headers
    ADD CONSTRAINT web_response_headers_target_id_fkey FOREIGN KEY (target_id) REFERENCES public.targets(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.web_response_headers
    ADD CONSTRAINT web_response_headers_web_address_id_fkey FOREIGN KEY (web_address_id) REFERENCES public.web_addresses(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.web_screenshots
    ADD CONSTRAINT web_screenshots_target_id_fkey FOREIGN KEY (target_id) REFERENCES public.targets(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.web_screenshots
    ADD CONSTRAINT web_screenshots_web_address_id_fkey FOREIGN KEY (web_address_id) REFERENCES public.web_addresses(id) ON DELETE SET NULL;
