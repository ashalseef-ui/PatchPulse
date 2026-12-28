export const CATALOG_SCHEMA_SQL = `
  CREATE TABLE IF NOT EXISTS installed_software (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    name TEXT NOT NULL,
    vendor TEXT NOT NULL,
    version TEXT NOT NULL,
    install_date TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT '',
    source_category TEXT,
    architecture TEXT,
    install_path TEXT,
    size_mb REAL,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );
  CREATE INDEX IF NOT EXISTS idx_software_tenant_asset ON installed_software (tenant_id, asset_id);
  CREATE INDEX IF NOT EXISTS idx_software_tenant_name ON installed_software (tenant_id, name);

  CREATE TABLE IF NOT EXISTS updates (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    external_id TEXT NOT NULL,
    title TEXT NOT NULL,
    update_type TEXT NOT NULL,
    vendor TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT '',
    bulletin_id TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL,
    cvss_score REAL NOT NULL DEFAULT 0,
    known_exploited INTEGER NOT NULL DEFAULT 0,
    known_ransomware_campaign INTEGER,
    kev_due_date TEXT,
    epss_score REAL,
    epss_percentile REAL,
    threat_intel_updated_at TEXT,
    target_version TEXT NOT NULL DEFAULT '',
    min_required_version TEXT,
    release_date TEXT NOT NULL,
    download_size_mb REAL NOT NULL DEFAULT 0,
    source TEXT NOT NULL DEFAULT 'Manual Import',
    superseded_by TEXT,
    reboot_required INTEGER NOT NULL DEFAULT 0,
    service_disruption INTEGER NOT NULL DEFAULT 0,
    upgrade_path_notes TEXT NOT NULL DEFAULT '',
    download_url TEXT,
    expected_sha256 TEXT,
    source_update_id TEXT,
    revision_number INTEGER,
    support_status TEXT NOT NULL DEFAULT 'Supported',
    eol_date TEXT,
    has_cwes INTEGER NOT NULL DEFAULT 0,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );
  CREATE INDEX IF NOT EXISTS idx_updates_tenant_external ON updates (tenant_id, external_id);
  CREATE INDEX IF NOT EXISTS idx_updates_tenant_sev ON updates (tenant_id, severity);

  CREATE TABLE IF NOT EXISTS update_list_values (
    tenant_id TEXT NOT NULL,
    update_id TEXT NOT NULL,
    list_kind TEXT NOT NULL,
    seq INTEGER NOT NULL,
    value TEXT NOT NULL,
    PRIMARY KEY (tenant_id, update_id, list_kind, seq),
    FOREIGN KEY (tenant_id, update_id) REFERENCES updates(tenant_id, id) ON DELETE CASCADE
  );
  CREATE INDEX IF NOT EXISTS idx_update_list_lookup ON update_list_values (tenant_id, list_kind, value);

  CREATE TABLE IF NOT EXISTS asset_updates (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    update_id TEXT NOT NULL,
    status TEXT NOT NULL,
    evidence TEXT NOT NULL DEFAULT '',
    detected_version TEXT,
    target_version TEXT,
    assessed_at TEXT,
    updated_at TEXT NOT NULL,
    verified_at TEXT,
    exclusion_id TEXT,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );
  CREATE INDEX IF NOT EXISTS idx_asset_updates_tenant_asset ON asset_updates (tenant_id, asset_id);
  CREATE INDEX IF NOT EXISTS idx_asset_updates_tenant_update ON asset_updates (tenant_id, update_id);
  CREATE INDEX IF NOT EXISTS idx_asset_updates_tenant_status ON asset_updates (tenant_id, status);

  CREATE TABLE IF NOT EXISTS audit_log (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    actor_user_id TEXT NOT NULL,
    actor_name TEXT NOT NULL DEFAULT '',
    actor_role TEXT NOT NULL DEFAULT 'Administrator',
    action TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_id TEXT NOT NULL,
    target_label TEXT NOT NULL DEFAULT '',
    previous_value TEXT NOT NULL DEFAULT '',
    new_value TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    correlation_id TEXT NOT NULL DEFAULT '',
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );
  CREATE INDEX IF NOT EXISTS idx_audit_tenant_ts ON audit_log (tenant_id, timestamp);
  CREATE INDEX IF NOT EXISTS idx_audit_tenant_ts_desc ON audit_log (tenant_id, timestamp DESC);
  CREATE INDEX IF NOT EXISTS idx_audit_tenant_action ON audit_log (tenant_id, action);

  CREATE TABLE IF NOT EXISTS staged_patches (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    update_id TEXT,
    external_id TEXT NOT NULL DEFAULT '',
    filename TEXT NOT NULL,
    relative_path TEXT,
    folder_name TEXT,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    sha256 TEXT NOT NULL DEFAULT '',
    source_type TEXT NOT NULL DEFAULT 'Manual Local File',
    source_url TEXT,
    source_update_id TEXT,
    revision_number INTEGER,
    staged_at TEXT NOT NULL,
    verified INTEGER NOT NULL DEFAULT 0,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );
  CREATE INDEX IF NOT EXISTS idx_staged_patches_update ON staged_patches (tenant_id, update_id);

  CREATE TABLE IF NOT EXISTS quarantined_patches (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    update_id TEXT,
    external_id TEXT NOT NULL DEFAULT '',
    filename TEXT NOT NULL,
    quarantine_path TEXT NOT NULL,
    expected_sha256 TEXT,
    actual_sha256 TEXT,
    reason TEXT NOT NULL DEFAULT '',
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3,
    quarantined_at TEXT NOT NULL,
    terminal_failure INTEGER NOT NULL DEFAULT 0,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );

  CREATE TABLE IF NOT EXISTS custom_update_sources (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    category TEXT NOT NULL,
    label TEXT NOT NULL,
    host_pattern TEXT NOT NULL,
    url TEXT,
    description TEXT NOT NULL DEFAULT '',
    protocol TEXT NOT NULL DEFAULT 'HTTPS',
    allow_binary_download INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );

  CREATE TABLE IF NOT EXISTS maintenance_windows (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    asset_group TEXT NOT NULL DEFAULT '',
    recurrence TEXT NOT NULL DEFAULT 'Weekly',
    day_of_week TEXT NOT NULL DEFAULT 'Sunday',
    start_time TEXT NOT NULL DEFAULT '00:00',
    end_time TEXT NOT NULL DEFAULT '04:00',
    next_run_at TEXT NOT NULL DEFAULT '',
    timezone TEXT NOT NULL DEFAULT 'UTC',
    max_concurrent_jobs INTEGER NOT NULL DEFAULT 10,
    failure_threshold_percent REAL NOT NULL DEFAULT 25,
    reboot_coordination TEXT NOT NULL DEFAULT 'Automatic',
    sequencing_strategy TEXT NOT NULL DEFAULT 'Parallel',
    active INTEGER NOT NULL DEFAULT 1,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );

  CREATE TABLE IF NOT EXISTS maintenance_window_lists (
    tenant_id TEXT NOT NULL,
    window_id TEXT NOT NULL,
    list_kind TEXT NOT NULL,
    seq INTEGER NOT NULL,
    value TEXT NOT NULL,
    PRIMARY KEY (tenant_id, window_id, list_kind, seq),
    FOREIGN KEY (tenant_id, window_id) REFERENCES maintenance_windows(tenant_id, id) ON DELETE CASCADE
  );
`;
