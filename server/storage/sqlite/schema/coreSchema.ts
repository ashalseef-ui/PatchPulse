export const CORE_SCHEMA_SQL = `
  CREATE TABLE IF NOT EXISTS platform_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS tenants (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    slug TEXT NOT NULL,
    subscription_status TEXT NOT NULL,
    billing_email TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS tenant_sso_config (
    tenant_id TEXT PRIMARY KEY,
    enabled INTEGER NOT NULL DEFAULT 0,
    provider TEXT NOT NULL DEFAULT 'OIDC',
    issuer_url TEXT NOT NULL DEFAULT '',
    client_id TEXT NOT NULL DEFAULT '',
    domain_hint TEXT NOT NULL DEFAULT '',
    enforce_sso INTEGER NOT NULL DEFAULT 0,
    default_role TEXT NOT NULL DEFAULT 'Read-only user',
    has_client_secret INTEGER NOT NULL DEFAULT 0,
    last_tested_at TEXT,
    last_test_status TEXT,
    FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS user_credentials (
    tenant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    email TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    token_version INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL,
    last_login_at TEXT,
    reset_token_hash TEXT,
    reset_token_expires_at TEXT,
    PRIMARY KEY (tenant_id, user_id)
  );
  CREATE INDEX IF NOT EXISTS idx_user_credentials_email ON user_credentials (email);

  CREATE TABLE IF NOT EXISTS revoked_sessions (
    jti TEXT PRIMARY KEY,
    expires_at_ms INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS connector_registry (
    connector_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    token_version INTEGER NOT NULL,
    site TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS tenant_settings (
    tenant_id TEXT PRIMARY KEY,
    org_name TEXT NOT NULL,
    require_second_approver_critical INTEGER NOT NULL DEFAULT 0,
    require_second_approver_prod_infra INTEGER NOT NULL DEFAULT 0,
    require_backup_before_firmware INTEGER NOT NULL DEFAULT 0,
    default_failure_threshold_percent REAL NOT NULL DEFAULT 25,
    stale_asset_hours REAL NOT NULL DEFAULT 24,
    connector_token_ttl_minutes REAL NOT NULL DEFAULT 60,
    alert_email_recipients TEXT NOT NULL DEFAULT '',
    alert_webhook_enabled INTEGER NOT NULL DEFAULT 0,
    alert_webhook_url TEXT NOT NULL DEFAULT '',
    alert_last_dispatch_at TEXT,
    alert_last_dispatch_status TEXT,
    alert_on_kev_missing INTEGER NOT NULL DEFAULT 1,
    alert_on_deployment_failure INTEGER NOT NULL DEFAULT 1,
    alert_on_stale_connector INTEGER NOT NULL DEFAULT 1,
    local_patch_repo_path TEXT NOT NULL DEFAULT './patch-repository',
    patch_repo_mode TEXT NOT NULL DEFAULT 'local',
    shared_patch_folder_path TEXT NOT NULL DEFAULT '',
    organize_by_update_folders INTEGER NOT NULL DEFAULT 0,
    prefer_local_patch_repo INTEGER NOT NULL DEFAULT 1,
    require_central_repo_only INTEGER NOT NULL DEFAULT 0,
    require_staged_package_checksum INTEGER NOT NULL DEFAULT 1,
    require_authenticode_signature INTEGER NOT NULL DEFAULT 0,
    auto_rollback_on_failure INTEGER NOT NULL DEFAULT 0,
    manual_scan_only INTEGER NOT NULL DEFAULT 1,
    audit_retention_days INTEGER NOT NULL DEFAULT 365,
    risk_sla_critical INTEGER NOT NULL DEFAULT 7,
    risk_sla_high INTEGER NOT NULL DEFAULT 14,
    risk_sla_medium INTEGER NOT NULL DEFAULT 30,
    risk_sla_low INTEGER NOT NULL DEFAULT 90,
    auto_sync_feeds_hours REAL NOT NULL DEFAULT 0,
    last_feed_sync_at TEXT,
    last_good_feed_sync_at TEXT,
    last_feed_sync_status TEXT,
    last_feed_sync_error TEXT,
    feed_stale INTEGER NOT NULL DEFAULT 0,
    auto_discovery_interval_hours REAL,
    auto_discovery_cidrs TEXT,
    auto_import_discovered_hosts INTEGER,
    last_auto_discovery_at TEXT,
    last_auto_discovery_summary TEXT,
    post_patch_reboot_mode TEXT,
    require_restore_point_before_os_patch INTEGER,
    suspend_bitlocker_for_firmware INTEGER,
    require_reboot_approval INTEGER,
    updated_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS tenant_acknowledged_alerts (
    tenant_id TEXT NOT NULL,
    alert_key TEXT NOT NULL,
    acknowledged_by TEXT NOT NULL,
    acknowledged_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, alert_key)
  );

  CREATE TABLE IF NOT EXISTS tenant_wizard_progress (
    tenant_id TEXT PRIMARY KEY,
    last_step_id TEXT NOT NULL,
    credentials_pending INTEGER,
    completed_at TEXT,
    saved_at TEXT
  );

  CREATE TABLE IF NOT EXISTS tenant_wizard_skipped_steps (
    tenant_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    step_id TEXT NOT NULL,
    PRIMARY KEY (tenant_id, seq),
    FOREIGN KEY (tenant_id) REFERENCES tenant_wizard_progress(tenant_id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS tenant_auto_group_undo (
    tenant_id TEXT PRIMARY KEY,
    id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    strategy_label TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS tenant_auto_group_undo_entries (
    tenant_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    asset_id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    previous_group_tag TEXT NOT NULL,
    PRIMARY KEY (tenant_id, seq),
    FOREIGN KEY (tenant_id) REFERENCES tenant_auto_group_undo(tenant_id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS users (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    email TEXT NOT NULL,
    name TEXT NOT NULL,
    role TEXT NOT NULL,
    department TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    password_set INTEGER NOT NULL DEFAULT 0,
    last_login_at TEXT,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );
  CREATE INDEX IF NOT EXISTS idx_users_tenant_email ON users (tenant_id, email);

  CREATE TABLE IF NOT EXISTS assets (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    mac_address TEXT NOT NULL DEFAULT '',
    serial_number TEXT NOT NULL DEFAULT '',
    asset_type TEXT NOT NULL,
    manufacturer TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    os_or_firmware_version TEXT NOT NULL DEFAULT '',
    site TEXT NOT NULL,
    department TEXT NOT NULL,
    owner TEXT NOT NULL DEFAULT '',
    environment TEXT NOT NULL,
    criticality TEXT NOT NULL,
    maintenance_group TEXT NOT NULL DEFAULT '',
    group_tag TEXT,
    sub_group_tag TEXT,
    internet_facing INTEGER,
    last_discovery_at TEXT,
    last_check_in_at TEXT,
    last_scan_at TEXT,
    last_successful_update_at TEXT,
    connection_method TEXT NOT NULL DEFAULT 'Manual / CSV',
    connector_id TEXT NOT NULL DEFAULT '',
    connector_health TEXT NOT NULL,
    discovery_error TEXT,
    support_status TEXT NOT NULL,
    eol_date TEXT,
    warranty_end_date TEXT,
    purchase_date TEXT,
    credential_ref_id TEXT,
    pending_updates_scanned_at TEXT,
    pending_updates_note TEXT,
    pending_updates_wua_ok INTEGER,
    pending_updates_reboot_pending INTEGER,
    has_ad_metadata INTEGER NOT NULL DEFAULT 0,
    ad_distinguished_name TEXT,
    ad_ou_path TEXT,
    ad_domain TEXT,
    ad_site TEXT,
    ad_department TEXT,
    ad_description TEXT,
    ad_managed_by TEXT,
    ad_last_logon TEXT,
    has_pending_updates INTEGER NOT NULL DEFAULT 0,
    has_tags INTEGER NOT NULL DEFAULT 0,
    has_ad_security_groups INTEGER NOT NULL DEFAULT 0,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );
  CREATE INDEX IF NOT EXISTS idx_assets_tenant_hostname ON assets (tenant_id, hostname);
  CREATE INDEX IF NOT EXISTS idx_assets_tenant_site ON assets (tenant_id, site);
  CREATE INDEX IF NOT EXISTS idx_assets_tenant_group ON assets (tenant_id, group_tag);
  CREATE INDEX IF NOT EXISTS idx_assets_tenant_health ON assets (tenant_id, connector_health);
  CREATE INDEX IF NOT EXISTS idx_assets_tenant_cred ON assets (tenant_id, credential_ref_id);
  CREATE INDEX IF NOT EXISTS idx_assets_tenant_last_scan ON assets (tenant_id, last_scan_at);
  CREATE INDEX IF NOT EXISTS idx_assets_tenant_eol ON assets (tenant_id, eol_date);

  CREATE TABLE IF NOT EXISTS asset_ip_addresses (
    tenant_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    ip_address TEXT NOT NULL,
    PRIMARY KEY (tenant_id, asset_id, seq),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES assets(tenant_id, id) ON DELETE CASCADE
  );
  CREATE INDEX IF NOT EXISTS idx_asset_ips_lookup ON asset_ip_addresses (tenant_id, ip_address);

  CREATE TABLE IF NOT EXISTS asset_tags (
    tenant_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    tag TEXT NOT NULL,
    PRIMARY KEY (tenant_id, asset_id, seq),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES assets(tenant_id, id) ON DELETE CASCADE
  );
  CREATE INDEX IF NOT EXISTS idx_asset_tags_lookup ON asset_tags (tenant_id, tag);

  CREATE TABLE IF NOT EXISTS asset_ad_security_groups (
    tenant_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    group_name TEXT NOT NULL,
    PRIMARY KEY (tenant_id, asset_id, seq),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES assets(tenant_id, id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS asset_hardware (
    tenant_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    system_manufacturer TEXT,
    system_model TEXT,
    system_family TEXT,
    chassis_type TEXT,
    domain_or_workgroup TEXT,
    cpu_model TEXT NOT NULL DEFAULT '',
    cpu_manufacturer TEXT,
    cpu_socket TEXT,
    cpu_cores INTEGER NOT NULL DEFAULT 0,
    cpu_threads INTEGER NOT NULL DEFAULT 0,
    cpu_speed_mhz REAL NOT NULL DEFAULT 0,
    cpu_max_clock_mhz REAL,
    architecture TEXT NOT NULL DEFAULT '',
    ram_total_mb REAL NOT NULL DEFAULT 0,
    ram_total_gb REAL NOT NULL DEFAULT 0,
    ram_available_gb REAL,
    has_battery INTEGER NOT NULL DEFAULT 0,
    battery_charge_percent REAL,
    battery_status TEXT,
    battery_design_capacity_mwh REAL,
    bios_vendor TEXT,
    bios_version TEXT,
    bios_release_date TEXT,
    board_manufacturer TEXT,
    board_product TEXT,
    board_serial TEXT,
    system_uuid TEXT,
    os_name TEXT NOT NULL DEFAULT '',
    os_version TEXT NOT NULL DEFAULT '',
    os_build TEXT,
    os_display_version TEXT,
    os_install_date TEXT,
    kernel_version TEXT NOT NULL DEFAULT '',
    uptime_hours REAL NOT NULL DEFAULT 0,
    platform TEXT NOT NULL DEFAULT '',
    virtualization TEXT,
    collected_at TEXT NOT NULL DEFAULT '',
    has_ram_modules INTEGER NOT NULL DEFAULT 0,
    has_physical_disks INTEGER NOT NULL DEFAULT 0,
    has_gpus INTEGER NOT NULL DEFAULT 0,
    has_drivers INTEGER NOT NULL DEFAULT 0,
    has_warnings INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, asset_id),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES assets(tenant_id, id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS asset_hw_disks (
    tenant_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    mount TEXT NOT NULL,
    device TEXT NOT NULL,
    label TEXT,
    filesystem TEXT NOT NULL,
    total_gb REAL NOT NULL,
    used_gb REAL NOT NULL,
    free_gb REAL NOT NULL,
    used_percent REAL,
    PRIMARY KEY (tenant_id, asset_id, seq),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES asset_hardware(tenant_id, asset_id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS asset_hw_physical_disks (
    tenant_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    model TEXT NOT NULL,
    media_type TEXT NOT NULL,
    bus_type TEXT NOT NULL,
    size_gb REAL NOT NULL,
    serial_number TEXT,
    health_status TEXT,
    firmware_version TEXT,
    PRIMARY KEY (tenant_id, asset_id, seq),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES asset_hardware(tenant_id, asset_id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS asset_hw_memory_modules (
    tenant_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    slot TEXT NOT NULL,
    capacity_gb REAL NOT NULL,
    speed_mhz REAL,
    memory_type TEXT NOT NULL,
    manufacturer TEXT,
    part_number TEXT,
    serial_number TEXT,
    PRIMARY KEY (tenant_id, asset_id, seq),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES asset_hardware(tenant_id, asset_id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS asset_hw_gpus (
    tenant_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    name TEXT NOT NULL,
    vendor TEXT,
    vram_mb REAL,
    driver_version TEXT,
    driver_date TEXT,
    PRIMARY KEY (tenant_id, asset_id, seq),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES asset_hardware(tenant_id, asset_id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS asset_hw_drivers (
    tenant_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    device_name TEXT NOT NULL,
    device_class TEXT,
    provider TEXT,
    driver_version TEXT,
    driver_date TEXT,
    signer TEXT,
    inf_name TEXT,
    hardware_id TEXT,
    PRIMARY KEY (tenant_id, asset_id, seq),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES asset_hardware(tenant_id, asset_id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS asset_hw_nics (
    tenant_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    name TEXT NOT NULL,
    description TEXT,
    ip TEXT NOT NULL,
    mac TEXT NOT NULL,
    family TEXT NOT NULL,
    internal INTEGER NOT NULL DEFAULT 0,
    speed_mbps REAL,
    status TEXT,
    gateway TEXT,
    has_dns_servers INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, asset_id, seq),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES asset_hardware(tenant_id, asset_id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS asset_hw_nic_dns (
    tenant_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    nic_seq INTEGER NOT NULL,
    seq INTEGER NOT NULL,
    server_ip TEXT NOT NULL,
    PRIMARY KEY (tenant_id, asset_id, nic_seq, seq),
    FOREIGN KEY (tenant_id, asset_id, nic_seq) REFERENCES asset_hw_nics(tenant_id, asset_id, seq) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS asset_hw_list_values (
    tenant_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    list_kind TEXT NOT NULL,
    seq INTEGER NOT NULL,
    value TEXT NOT NULL,
    PRIMARY KEY (tenant_id, asset_id, list_kind, seq),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES asset_hardware(tenant_id, asset_id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS asset_pending_updates (
    tenant_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    id TEXT NOT NULL,
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    current_version TEXT,
    available_version TEXT,
    kb_id TEXT,
    severity TEXT,
    source TEXT NOT NULL,
    reboot_required INTEGER,
    source_update_id TEXT,
    revision_number INTEGER,
    max_download_size_bytes INTEGER,
    PRIMARY KEY (tenant_id, asset_id, seq),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES assets(tenant_id, id) ON DELETE CASCADE
  );
  CREATE INDEX IF NOT EXISTS idx_pending_updates_kb ON asset_pending_updates (tenant_id, kb_id);
`;
