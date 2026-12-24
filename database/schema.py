"""Database schema definitions for DEIZZEN HOSTINTEL."""
SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    telegram_id INTEGER UNIQUE NOT NULL,
    username TEXT,
    display_name TEXT,
    state TEXT NOT NULL DEFAULT 'PENDING',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    last_activity TEXT,
    approved_by INTEGER,
    approved_at TEXT,
    rejected_reason TEXT,
    suspended_reason TEXT,
    suspended_until TEXT,
    blocked_reason TEXT,
    notes TEXT
);

CREATE TABLE IF NOT EXISTS administrators (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    telegram_id INTEGER UNIQUE NOT NULL,
    is_primary_owner INTEGER NOT NULL DEFAULT 0,
    is_backup_owner INTEGER NOT NULL DEFAULT 0,
    permissions TEXT NOT NULL DEFAULT '',
    appointed_by INTEGER,
    appointed_at TEXT,
    removed_at TEXT,
    active INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    actor_telegram_id INTEGER,
    action TEXT NOT NULL,
    target_type TEXT,
    target_id TEXT,
    details TEXT,
    severity TEXT DEFAULT 'INFO'
);

CREATE TABLE IF NOT EXISTS scan_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id TEXT UNIQUE NOT NULL,
    user_telegram_id INTEGER NOT NULL,
    scan_type TEXT NOT NULL,
    target TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'PENDING',
    mode TEXT DEFAULT 'auto',
    options TEXT,
    created_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT,
    error TEXT,
    result_summary TEXT,
    result_json TEXT,
    cancel_flag INTEGER NOT NULL DEFAULT 0,
    cancelled_at TEXT,
    cancelled_by INTEGER,
    cancel_reason TEXT,
    worker_id TEXT,
    retry_of TEXT,
    retry_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS host_scan_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id TEXT NOT NULL,
    target TEXT NOT NULL,
    dns_a TEXT,
    dns_aaaa TEXT,
    dns_mx TEXT,
    dns_ns TEXT,
    dns_txt TEXT,
    dns_cname TEXT,
    http_status INTEGER,
    https_status INTEGER,
    final_url TEXT,
    redirect_chain TEXT,
    content_type TEXT,
    response_time_ms INTEGER,
    server_header TEXT,
    ip_address TEXT,
    ipv6_address TEXT,
    country TEXT,
    isp TEXT,
    asn TEXT,
    org TEXT,
    hosting_provider TEXT,
    reverse_dns TEXT,
    server_tech TEXT,
    os_indicator TEXT,
    cdn_proxy TEXT,
    tls_info TEXT,
    errors TEXT,
    scanned_at TEXT NOT NULL,
    FOREIGN KEY(job_id) REFERENCES scan_jobs(job_id)
);

CREATE TABLE IF NOT EXISTS sni_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    dest_ip TEXT,
    tls_version TEXT,
    cipher_suite TEXT,
    cert_subject TEXT,
    cert_issuer TEXT,
    cert_not_before TEXT,
    cert_not_after TEXT,
    cert_san TEXT,
    cert_trusted INTEGER,
    hostname_match INTEGER,
    handshake_latency_ms INTEGER,
    protocols_tested TEXT,
    websocket_basic TEXT,
    scanned_at TEXT NOT NULL,
    FOREIGN KEY(job_id) REFERENCES scan_jobs(job_id)
);

CREATE TABLE IF NOT EXISTS websocket_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    protocol TEXT,
    dns_ok INTEGER,
    tcp_ok INTEGER,
    tls_ok INTEGER,
    upgrade_ok INTEGER,
    handshake_ok INTEGER,
    status_code INTEGER,
    headers TEXT,
    latency_ms INTEGER,
    error TEXT,
    scanned_at TEXT NOT NULL,
    FOREIGN KEY(job_id) REFERENCES scan_jobs(job_id)
);

CREATE TABLE IF NOT EXISTS discovery_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT UNIQUE NOT NULL,
    user_telegram_id INTEGER NOT NULL,
    target TEXT NOT NULL,
    depth INTEGER DEFAULT 2,
    status TEXT NOT NULL DEFAULT 'PENDING',
    created_at TEXT NOT NULL,
    finished_at TEXT,
    total_discovered INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS discovered_hosts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    host TEXT NOT NULL,
    resolved_ip TEXT,
    http_status INTEGER,
    server_tech TEXT,
    os_indicator TEXT,
    cdn_proxy TEXT,
    hosting_provider TEXT,
    isp TEXT,
    asn TEXT,
    country TEXT,
    classification TEXT,
    source TEXT,
    depth INTEGER DEFAULT 0,
    discovered_at TEXT NOT NULL,
    FOREIGN KEY(session_id) REFERENCES discovery_sessions(session_id)
);

CREATE TABLE IF NOT EXISTS network_evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    target TEXT,
    kind TEXT NOT NULL,
    value TEXT,
    source TEXT,
    location TEXT,
    status TEXT,
    confidence REAL,
    observed_at TEXT NOT NULL,
    detail TEXT
);

CREATE TABLE IF NOT EXISTS infrastructure_links (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    link_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    source_entity TEXT NOT NULL,
    relation TEXT NOT NULL,
    target_entity TEXT NOT NULL,
    evidence TEXT,
    confidence REAL,
    status TEXT,
    observed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS registry_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    registry_number INTEGER UNIQUE NOT NULL,
    host TEXT UNIQUE NOT NULL,
    resolved_ip TEXT,
    http_status INTEGER,
    server_tech TEXT,
    os_indicator TEXT,
    cdn_proxy TEXT,
    working_subdomains TEXT,
    discovery_source TEXT,
    submitted_by INTEGER,
    submitted_username TEXT,
    submission_source TEXT,
    submitted_at TEXT,
    first_discovered TEXT NOT NULL,
    last_verified TEXT,
    monitoring_enabled INTEGER DEFAULT 0,
    monitoring_interval INTEGER,
    status TEXT DEFAULT 'ACTIVE',
    confidence TEXT DEFAULT 'UNKNOWN',
    source_ref TEXT,
    target_type TEXT,
    origin TEXT,
    verification_status TEXT DEFAULT 'UNVERIFIED',
    updated_at TEXT,
    last_scan_id TEXT,
    last_scan_type TEXT,
    last_scan_at TEXT,
    classification TEXT,
    https_status INTEGER,
    subdomain_count INTEGER DEFAULT 0
);

-- Links one normalised registry host to every scan that observed it.
CREATE TABLE IF NOT EXISTS registry_scan_links (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    registry_number INTEGER NOT NULL,
    scan_job_id TEXT NOT NULL,
    scan_type TEXT,
    target TEXT,
    created_at TEXT NOT NULL,
    UNIQUE(registry_number, scan_job_id),
    FOREIGN KEY(registry_number) REFERENCES registry_entries(registry_number)
);
CREATE INDEX IF NOT EXISTS idx_registry_scan_links_registry
    ON registry_scan_links(registry_number, id);
CREATE INDEX IF NOT EXISTS idx_registry_scan_links_job
    ON registry_scan_links(scan_job_id);

CREATE TABLE IF NOT EXISTS registry_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    registry_number INTEGER NOT NULL,
    change_type TEXT NOT NULL,
    field_name TEXT,
    old_value TEXT,
    new_value TEXT,
    changed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS monitoring_config (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    interval_seconds INTEGER NOT NULL DEFAULT 3600,
    last_check TEXT,
    last_status TEXT,
    potential_down_since TEXT,
    confirmed_down_at TEXT,
    recovered_at TEXT
);

CREATE TABLE IF NOT EXISTS provider_config (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    provider_name TEXT UNIQUE NOT NULL,
    category TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    api_key TEXT,
    base_url TEXT,
    health_status TEXT DEFAULT 'UNKNOWN',
    last_checked TEXT,
    error_count INTEGER DEFAULT 0,
    rate_limit_info TEXT
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_type TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'INFO',
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    target TEXT,
    created_at TEXT NOT NULL,
    acknowledged_by INTEGER,
    acknowledged_at TEXT,
    resolved_by INTEGER,
    resolved_at TEXT,
    resolution_note TEXT
);

CREATE TABLE IF NOT EXISTS backups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    filename TEXT NOT NULL,
    path TEXT NOT NULL,
    created_at TEXT NOT NULL,
    size_bytes INTEGER,
    verified INTEGER DEFAULT 0,
    checksum TEXT
);

CREATE TABLE IF NOT EXISTS recovery_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    backup_owner_id INTEGER NOT NULL,
    timestamp TEXT NOT NULL,
    success INTEGER NOT NULL,
    notes TEXT
);

CREATE INDEX IF NOT EXISTS idx_users_telegram ON users(telegram_id);
CREATE INDEX IF NOT EXISTS idx_users_state ON users(state);
CREATE INDEX IF NOT EXISTS idx_scan_jobs_user ON scan_jobs(user_telegram_id);
CREATE INDEX IF NOT EXISTS idx_scan_jobs_status ON scan_jobs(status);
CREATE INDEX IF NOT EXISTS idx_registry_host ON registry_entries(host);
CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_logs(timestamp);
CREATE INDEX IF NOT EXISTS idx_network_evidence_session ON network_evidence(session_id);
CREATE INDEX IF NOT EXISTS idx_network_evidence_kind ON network_evidence(kind);
CREATE INDEX IF NOT EXISTS idx_infrastructure_session ON infrastructure_links(session_id);
CREATE INDEX IF NOT EXISTS idx_infrastructure_relation ON infrastructure_links(relation);

CREATE TABLE IF NOT EXISTS background_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id TEXT UNIQUE NOT NULL,
    owner_telegram_id INTEGER NOT NULL,
    job_type TEXT NOT NULL,
    target TEXT,
    payload TEXT,
    status TEXT NOT NULL DEFAULT 'PENDING',
    priority INTEGER NOT NULL DEFAULT 5,
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3,
    cancel_requested INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT,
    error TEXT,
    result_summary TEXT
);

CREATE TABLE IF NOT EXISTS scheduler_state (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_name TEXT UNIQUE NOT NULL,
    last_run_at TEXT,
    next_run_at TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    details TEXT
);

CREATE TABLE IF NOT EXISTS lockdown_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    active INTEGER NOT NULL DEFAULT 0,
    activated_by INTEGER,
    activated_at TEXT,
    released_by INTEGER,
    released_at TEXT,
    reason TEXT,
    auto_triggered INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS system_settings (
    key TEXT PRIMARY KEY,
    value TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS recovery_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    recovery_code_used_at TEXT,
    recovery_code_replacement_required INTEGER NOT NULL DEFAULT 0,
    last_takeover_at TEXT,
    last_takeover_by INTEGER
);

CREATE INDEX IF NOT EXISTS idx_bg_jobs_status ON background_jobs(status);
CREATE INDEX IF NOT EXISTS idx_bg_jobs_owner ON background_jobs(owner_telegram_id);

CREATE TABLE IF NOT EXISTS notification_outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    notification_id TEXT UNIQUE NOT NULL,
    owner_telegram_id INTEGER NOT NULL,
    event_type TEXT NOT NULL,
    payload TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'PENDING',
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 5,
    next_attempt_at TEXT,
    last_error TEXT,
    telegram_message_id INTEGER,
    created_at TEXT NOT NULL,
    delivered_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_notif_status ON notification_outbox(status);
CREATE INDEX IF NOT EXISTS idx_notif_next ON notification_outbox(next_attempt_at);

CREATE TABLE IF NOT EXISTS daily_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    report_id TEXT UNIQUE NOT NULL,
    owner_telegram_id INTEGER NOT NULL,
    report_date TEXT NOT NULL,
    period_start TEXT NOT NULL,
    period_end TEXT NOT NULL,
    text TEXT NOT NULL,
    stats_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_daily_reports_owner_date
    ON daily_reports(owner_telegram_id, report_date);

-- Notifications Centre: one row per event a user can read in the centre.
-- ``dedupe_key`` keeps the same event from being stored twice.
CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_telegram_id INTEGER NOT NULL,
    category TEXT NOT NULL,
    event TEXT NOT NULL,
    subject TEXT,
    detail TEXT,
    created_at TEXT NOT NULL,
    read_at TEXT,
    dismissed_at TEXT,
    dedupe_key TEXT
);
CREATE INDEX IF NOT EXISTS idx_notifications_owner ON notifications(owner_telegram_id, category, id);

-- Menu v3 user settings: Telegram alerts on/off and display timezone.
CREATE TABLE IF NOT EXISTS user_settings (
    user_telegram_id INTEGER PRIMARY KEY,
    alerts_enabled INTEGER NOT NULL DEFAULT 1,
    timezone TEXT NOT NULL DEFAULT 'UTC',
    updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_notifications_dedupe ON notifications(owner_telegram_id, dedupe_key) WHERE dedupe_key IS NOT NULL;

-- Measured HTTP engine benchmarks.  One row per engine per run, so a speed
-- claim can always be traced to the commit, version, vantage and profile it
-- was measured on.
CREATE TABLE IF NOT EXISTS http_engine_benchmarks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    benchmark_id TEXT NOT NULL,
    commit_sha TEXT,
    engine TEXT NOT NULL,
    engine_version TEXT,
    vantage TEXT,
    profile TEXT,
    targets INTEGER,
    trials INTEGER,
    elapsed_s REAL,
    requests INTEGER,
    responses INTEGER,
    failed INTEGER,
    rps REAL,
    p50_ms REAL,
    p95_ms REAL,
    p99_ms REAL,
    bytes INTEGER,
    detail TEXT,
    observed_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_engine_benchmark ON http_engine_benchmarks(benchmark_id);

-- Engine health checks.  ``installed`` is a path that exists; ``operational``
-- means the adapter's own version probe actually ran.  Keeping the history
-- lets the Engines screen distinguish installed from working.
CREATE TABLE IF NOT EXISTS http_engine_health (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    engine TEXT NOT NULL,
    engine_version TEXT,
    installed INTEGER NOT NULL,
    operational INTEGER NOT NULL,
    detail TEXT,
    checked_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_engine_health_engine ON http_engine_health(engine, id);

-- Image Scanner: one row per submitted image.  Extracted text and metadata
-- are kept so a report can be reopened after a restart; the image bytes are
-- never stored.
CREATE TABLE IF NOT EXISTS image_scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    image_scan_id TEXT UNIQUE NOT NULL,
    user_telegram_id INTEGER NOT NULL,
    filename TEXT,
    mime_type TEXT,
    size_bytes INTEGER,
    width INTEGER,
    height INTEGER,
    status TEXT NOT NULL DEFAULT 'RUNNING',
    extracted_text TEXT,
    target_count INTEGER DEFAULT 0,
    valid_count INTEGER DEFAULT 0,
    root_domain_count INTEGER DEFAULT 0,
    ip_count INTEGER DEFAULT 0,
    selected_method TEXT,
    cancel_flag INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    finished_at TEXT,
    error TEXT,
    result_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_image_scans_owner ON image_scans(user_telegram_id, id);

CREATE TABLE IF NOT EXISTS image_scan_targets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    image_scan_id TEXT NOT NULL,
    target_number INTEGER NOT NULL,
    original TEXT,
    normalized TEXT NOT NULL,
    host_type TEXT,
    root_domain TEXT,
    path TEXT,
    confidence REAL,
    validation TEXT,
    classification TEXT,
    selected INTEGER NOT NULL DEFAULT 1,
    occurrences TEXT,
    created_at TEXT NOT NULL,
    UNIQUE(image_scan_id, target_number),
    FOREIGN KEY(image_scan_id) REFERENCES image_scans(image_scan_id)
);
CREATE INDEX IF NOT EXISTS idx_image_targets_scan ON image_scan_targets(image_scan_id, target_number);

CREATE TABLE IF NOT EXISTS image_scan_links (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    image_scan_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    reference TEXT NOT NULL,
    target TEXT,
    status TEXT NOT NULL DEFAULT 'RUNNING',
    created_at TEXT NOT NULL,
    UNIQUE(image_scan_id, kind, reference),
    FOREIGN KEY(image_scan_id) REFERENCES image_scans(image_scan_id)
);
CREATE INDEX IF NOT EXISTS idx_image_links_scan ON image_scan_links(image_scan_id, id);

CREATE TABLE IF NOT EXISTS image_user_settings (
    user_telegram_id INTEGER PRIMARY KEY,
    top_region INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL
);

-- Universal import records.  One row per submitted file or pasted list; the
-- accepted and rejected items stay available for review and reuse.
CREATE TABLE IF NOT EXISTS import_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    import_id TEXT UNIQUE NOT NULL,
    user_telegram_id INTEGER NOT NULL,
    module TEXT NOT NULL,
    source_format TEXT,
    filename TEXT,
    content_hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'COMPLETED',
    total_rows INTEGER NOT NULL DEFAULT 0,
    accepted_rows INTEGER NOT NULL DEFAULT 0,
    rejected_rows INTEGER NOT NULL DEFAULT 0,
    duplicate_rows INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    finished_at TEXT,
    used_at TEXT,
    error TEXT,
    UNIQUE(user_telegram_id, module, content_hash)
);
CREATE INDEX IF NOT EXISTS idx_import_records_owner
    ON import_records(user_telegram_id, module, id);

CREATE TABLE IF NOT EXISTS import_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    import_id TEXT NOT NULL,
    item_number INTEGER NOT NULL,
    raw_value TEXT,
    normalized_value TEXT,
    validation_status TEXT NOT NULL DEFAULT 'REJECTED',
    validation_message TEXT,
    duplicate INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    UNIQUE(import_id, item_number),
    FOREIGN KEY(import_id) REFERENCES import_records(import_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_import_items_import
    ON import_items(import_id, item_number);

-- Admin-to-user messages and document deliveries.  The row keeps the actual
-- administrator, the recipient, the content reference and delivery result.
CREATE TABLE IF NOT EXISTS admin_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    delivery_id TEXT UNIQUE NOT NULL,
    admin_telegram_id INTEGER NOT NULL,
    recipient_telegram_id INTEGER NOT NULL,
    message_text TEXT,
    document_name TEXT,
    document_type TEXT,
    scan_reference TEXT,
    status TEXT NOT NULL DEFAULT 'PENDING',
    telegram_message_id INTEGER,
    error TEXT,
    attempts INTEGER NOT NULL DEFAULT 0,
    document_file_id TEXT,
    report_id TEXT,
    created_at TEXT NOT NULL,
    delivered_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_admin_messages_admin
    ON admin_messages(admin_telegram_id, id);
CREATE INDEX IF NOT EXISTS idx_admin_messages_recipient
    ON admin_messages(recipient_telegram_id, id);

-- Invoices, line items, payments and the invoice audit trail.
CREATE TABLE IF NOT EXISTS invoices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    invoice_id TEXT UNIQUE NOT NULL,
    invoice_number TEXT UNIQUE,
    customer_telegram_id INTEGER NOT NULL,
    created_by INTEGER,
    status TEXT NOT NULL DEFAULT 'DRAFT',
    currency TEXT NOT NULL DEFAULT 'USD',
    issue_date TEXT,
    due_date TEXT,
    subtotal REAL NOT NULL DEFAULT 0,
    discount_type TEXT,
    discount_value REAL NOT NULL DEFAULT 0,
    discount_amount REAL NOT NULL DEFAULT 0,
    tax_rate REAL NOT NULL DEFAULT 0,
    tax_amount REAL NOT NULL DEFAULT 0,
    total REAL NOT NULL DEFAULT 0,
    amount_paid REAL NOT NULL DEFAULT 0,
    balance REAL NOT NULL DEFAULT 0,
    notes TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    issued_at TEXT,
    cancelled_at TEXT,
    cancelled_by INTEGER,
    cancel_reason TEXT
);
CREATE INDEX IF NOT EXISTS idx_invoices_customer
    ON invoices(customer_telegram_id, id);
CREATE INDEX IF NOT EXISTS idx_invoices_status
    ON invoices(status);

CREATE TABLE IF NOT EXISTS invoice_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    invoice_id TEXT NOT NULL,
    line_number INTEGER NOT NULL,
    description TEXT NOT NULL,
    quantity REAL NOT NULL DEFAULT 1,
    unit_price REAL NOT NULL DEFAULT 0,
    line_total REAL NOT NULL DEFAULT 0,
    UNIQUE(invoice_id, line_number),
    FOREIGN KEY(invoice_id) REFERENCES invoices(invoice_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_invoice_items_invoice
    ON invoice_items(invoice_id, line_number);

CREATE TABLE IF NOT EXISTS invoice_payments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    payment_id TEXT UNIQUE NOT NULL,
    invoice_id TEXT NOT NULL,
    amount REAL NOT NULL,
    method TEXT,
    reference TEXT,
    note TEXT,
    proof_text TEXT,
    proof_file_id TEXT,
    status TEXT NOT NULL DEFAULT 'RECORDED',
    submitted_by INTEGER,
    reviewed_by INTEGER,
    reviewed_at TEXT,
    review_note TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY(invoice_id) REFERENCES invoices(invoice_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_invoice_payments_invoice
    ON invoice_payments(invoice_id, id);
CREATE INDEX IF NOT EXISTS idx_invoice_payments_status
    ON invoice_payments(status);

CREATE TABLE IF NOT EXISTS invoice_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    invoice_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    actor_telegram_id INTEGER,
    detail TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY(invoice_id) REFERENCES invoices(invoice_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_invoice_events_invoice
    ON invoice_events(invoice_id, id);

-- Phase 1 complete system schema.  All additions are additive so existing
-- user, scan, report, invoice and audit data stays untouched.
CREATE TABLE IF NOT EXISTS schema_migrations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    version INTEGER NOT NULL,
    name TEXT NOT NULL,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS account_status_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_telegram_id INTEGER NOT NULL,
    previous_state TEXT,
    new_state TEXT NOT NULL,
    actor_telegram_id INTEGER,
    reason TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_status_history_user
    ON account_status_history(user_telegram_id, id);

CREATE TABLE IF NOT EXISTS user_activity (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_telegram_id INTEGER NOT NULL,
    activity_type TEXT NOT NULL,
    detail TEXT,
    reference TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_user_activity_user
    ON user_activity(user_telegram_id, id);

CREATE TABLE IF NOT EXISTS roles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE NOT NULL,
    label TEXT NOT NULL,
    permissions TEXT NOT NULL DEFAULT '',
    protected INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS user_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id TEXT UNIQUE NOT NULL,
    user_telegram_id INTEGER NOT NULL,
    category TEXT NOT NULL,
    subject TEXT NOT NULL,
    description TEXT NOT NULL,
    reference TEXT,
    status TEXT NOT NULL DEFAULT 'PENDING',
    assigned_to INTEGER,
    response TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    resolved_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_user_requests_owner
    ON user_requests(user_telegram_id, id);
CREATE INDEX IF NOT EXISTS idx_user_requests_status
    ON user_requests(status);

CREATE TABLE IF NOT EXISTS user_request_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id TEXT NOT NULL,
    action TEXT NOT NULL,
    actor_telegram_id INTEGER,
    detail TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY(request_id) REFERENCES user_requests(request_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS source_aliases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alias TEXT UNIQUE NOT NULL,
    registry_number INTEGER NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS source_duplicate_dismissals (
    pair_key TEXT PRIMARY KEY,
    dismissed_by INTEGER,
    dismissed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS bulk_operations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    bulk_id TEXT UNIQUE NOT NULL,
    user_telegram_id INTEGER NOT NULL,
    scan_type TEXT,
    status TEXT NOT NULL DEFAULT 'QUEUED',
    total INTEGER NOT NULL DEFAULT 0,
    accepted INTEGER NOT NULL DEFAULT 0,
    rejected INTEGER NOT NULL DEFAULT 0,
    queued INTEGER NOT NULL DEFAULT 0,
    running INTEGER NOT NULL DEFAULT 0,
    completed INTEGER NOT NULL DEFAULT 0,
    failed INTEGER NOT NULL DEFAULT 0,
    cancelled INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    finished_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_bulk_owner ON bulk_operations(user_telegram_id, id);

CREATE TABLE IF NOT EXISTS bulk_operation_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    bulk_id TEXT NOT NULL,
    item_number INTEGER NOT NULL,
    scan_id TEXT,
    target TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'QUEUED',
    error TEXT,
    created_at TEXT NOT NULL,
    finished_at TEXT,
    UNIQUE(bulk_id, item_number),
    FOREIGN KEY(bulk_id) REFERENCES bulk_operations(bulk_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_bulk_items_bulk ON bulk_operation_items(bulk_id, item_number);

CREATE TABLE IF NOT EXISTS workers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    worker_id TEXT UNIQUE NOT NULL,
    name TEXT,
    status TEXT NOT NULL DEFAULT 'UNKNOWN',
    current_task TEXT,
    last_heartbeat TEXT,
    active_tasks INTEGER NOT NULL DEFAULT 0,
    failure_count INTEGER NOT NULL DEFAULT 0,
    detail TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS operation_failures (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    failure_id TEXT UNIQUE NOT NULL,
    category TEXT NOT NULL,
    reference_type TEXT,
    reference_id TEXT,
    actor_telegram_id INTEGER,
    message TEXT NOT NULL,
    diagnostic TEXT,
    status TEXT NOT NULL DEFAULT 'OPEN',
    created_at TEXT NOT NULL,
    resolved_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_operation_failures_status
    ON operation_failures(status, id);

CREATE TABLE IF NOT EXISTS report_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    report_id TEXT UNIQUE NOT NULL,
    report_type TEXT NOT NULL,
    reference TEXT,
    target TEXT,
    owner_telegram_id INTEGER,
    format TEXT,
    status TEXT NOT NULL DEFAULT 'READY',
    filename TEXT,
    storage_path TEXT,
    config_json TEXT,
    error TEXT,
    created_at TEXT NOT NULL,
    generated_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_report_records_owner
    ON report_records(owner_telegram_id, id);

CREATE TABLE IF NOT EXISTS report_templates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    template_id TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    config_json TEXT NOT NULL DEFAULT '{}',
    active INTEGER NOT NULL DEFAULT 1,
    updated_by INTEGER,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS export_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    export_id TEXT UNIQUE NOT NULL,
    export_type TEXT NOT NULL,
    format TEXT NOT NULL,
    requested_by INTEGER,
    source_reference TEXT,
    status TEXT NOT NULL DEFAULT 'PENDING',
    filename TEXT,
    file_size INTEGER,
    error TEXT,
    created_at TEXT NOT NULL,
    finished_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_export_records_requester
    ON export_records(requested_by, id);

CREATE TABLE IF NOT EXISTS scheduled_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    schedule_id TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    scope TEXT NOT NULL,
    recipients TEXT,
    frequency TEXT NOT NULL DEFAULT 'WEEKLY',
    next_run_at TEXT,
    last_run_at TEXT,
    last_status TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_by INTEGER,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    report_type TEXT NOT NULL DEFAULT 'CONSOLIDATED',
    format TEXT NOT NULL DEFAULT 'pdf',
    template_id TEXT DEFAULT 'default',
    timezone TEXT NOT NULL DEFAULT 'UTC',
    time_of_day TEXT NOT NULL DEFAULT '09:00',
    day_of_week INTEGER NOT NULL DEFAULT 1,
    day_of_month INTEGER NOT NULL DEFAULT 1,
    config_json TEXT,
    last_error TEXT,
    last_execution_ref TEXT,
    last_report_id TEXT,
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3,
    retry_at TEXT,
    claim_token TEXT,
    claimed_at TEXT,
    lock_expires_at TEXT
);

CREATE TABLE IF NOT EXISTS scheduled_report_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT UNIQUE NOT NULL,
    schedule_id TEXT NOT NULL,
    scheduled_for TEXT NOT NULL,
    trigger TEXT NOT NULL DEFAULT 'SCHEDULE',
    status TEXT NOT NULL DEFAULT 'RUNNING',
    attempt INTEGER NOT NULL DEFAULT 1,
    execution_ref TEXT,
    report_id TEXT,
    recipients_total INTEGER NOT NULL DEFAULT 0,
    delivered_count INTEGER NOT NULL DEFAULT 0,
    failed_count INTEGER NOT NULL DEFAULT 0,
    error TEXT,
    result_json TEXT,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(schedule_id, scheduled_for)
);
CREATE INDEX IF NOT EXISTS idx_scheduled_report_runs_schedule
    ON scheduled_report_runs(schedule_id, id);

CREATE TABLE IF NOT EXISTS evidence_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id TEXT UNIQUE NOT NULL,
    image_scan_id TEXT,
    scan_reference TEXT,
    owner_telegram_id INTEGER NOT NULL,
    target TEXT,
    category TEXT NOT NULL DEFAULT 'IMAGE',
    filename TEXT,
    mime_type TEXT,
    size_bytes INTEGER,
    storage_path TEXT,
    processing_status TEXT NOT NULL DEFAULT 'COMPLETED',
    caption TEXT,
    metadata_json TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_evidence_owner
    ON evidence_records(owner_telegram_id, id);
CREATE INDEX IF NOT EXISTS idx_evidence_scan
    ON evidence_records(image_scan_id);

CREATE TABLE IF NOT EXISTS notification_deliveries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    delivery_id TEXT UNIQUE NOT NULL,
    notification_ref TEXT,
    category TEXT,
    recipient_telegram_id INTEGER NOT NULL,
    message_text TEXT,
    channel TEXT NOT NULL DEFAULT 'TELEGRAM',
    status TEXT NOT NULL DEFAULT 'PENDING',
    attempts INTEGER NOT NULL DEFAULT 0,
    telegram_message_id INTEGER,
    error TEXT,
    event_ref TEXT,
    created_at TEXT NOT NULL,
    delivered_at TEXT,
    last_attempt_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_notif_delivery_recipient
    ON notification_deliveries(recipient_telegram_id, id);

CREATE TABLE IF NOT EXISTS notification_templates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    template_id TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    body TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    updated_by INTEGER,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notification_policies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    policy_key TEXT UNIQUE NOT NULL,
    event_type TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    recipient_role TEXT NOT NULL DEFAULT 'USER',
    updated_by INTEGER,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS system_announcements (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    announcement_id TEXT UNIQUE NOT NULL,
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'INFO',
    active INTEGER NOT NULL DEFAULT 1,
    created_by INTEGER,
    created_at TEXT NOT NULL,
    expires_at TEXT
);

CREATE TABLE IF NOT EXISTS provider_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id TEXT UNIQUE NOT NULL,
    provider_name TEXT NOT NULL,
    target TEXT,
    status TEXT NOT NULL,
    response_code INTEGER,
    error TEXT,
    latency_ms INTEGER,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_provider_requests_name
    ON provider_requests(provider_name, id);

CREATE TABLE IF NOT EXISTS retention_policies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    policy_key TEXT UNIQUE NOT NULL,
    table_name TEXT NOT NULL,
    retention_days INTEGER,
    protected INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    updated_by INTEGER,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS emoji_mappings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mapping_key TEXT UNIQUE NOT NULL,
    category TEXT NOT NULL,
    label TEXT NOT NULL,
    emoji TEXT NOT NULL,
    description TEXT,
    active INTEGER NOT NULL DEFAULT 1,
    updated_by INTEGER,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS emoji_change_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mapping_key TEXT NOT NULL,
    admin_telegram_id INTEGER,
    previous_value TEXT,
    new_value TEXT,
    result TEXT NOT NULL DEFAULT 'OK',
    changed_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_emoji_history_key
    ON emoji_change_history(mapping_key, id);

CREATE TABLE IF NOT EXISTS system_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT UNIQUE NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'INFO',
    message TEXT NOT NULL,
    detail TEXT,
    reference TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_system_events_created
    ON system_events(created_at, id);

CREATE TABLE IF NOT EXISTS admin_message_templates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    template_id TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    subject TEXT,
    body TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    created_by INTEGER,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_message_batches (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    broadcast_id TEXT UNIQUE NOT NULL,
    admin_telegram_id INTEGER NOT NULL,
    scope TEXT NOT NULL,
    subject TEXT,
    message_text TEXT,
    message_type TEXT NOT NULL DEFAULT 'TEXT',
    intended INTEGER NOT NULL DEFAULT 0,
    excluded INTEGER NOT NULL DEFAULT 0,
    excluded_reasons TEXT,
    delivered INTEGER NOT NULL DEFAULT 0,
    failed INTEGER NOT NULL DEFAULT 0,
    pending INTEGER NOT NULL DEFAULT 0,
    report_id TEXT,
    report_reference TEXT,
    idempotency_key TEXT,
    created_at TEXT NOT NULL,
    finished_at TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_admin_message_batches_idem
    ON admin_message_batches(idempotency_key);

"""
