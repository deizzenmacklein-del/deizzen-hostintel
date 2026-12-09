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
    result_summary TEXT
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
    first_discovered TEXT NOT NULL,
    last_verified TEXT,
    monitoring_enabled INTEGER DEFAULT 0,
    monitoring_interval INTEGER,
    status TEXT DEFAULT 'ACTIVE',
    confidence TEXT DEFAULT 'UNKNOWN'
);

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
CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at);
"""
