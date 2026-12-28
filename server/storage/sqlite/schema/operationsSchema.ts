export const OPERATIONS_SCHEMA_SQL = `
  CREATE TABLE IF NOT EXISTS deployments (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    update_id TEXT NOT NULL,
    maintenance_window_id TEXT,
    status TEXT NOT NULL,
    requested_by_user_id TEXT NOT NULL DEFAULT '',
    requested_by_name TEXT NOT NULL DEFAULT '',
    outside_window_override INTEGER NOT NULL DEFAULT 0,
    override_reason TEXT,
    require_pre_backup INTEGER NOT NULL DEFAULT 0,
    adapter_mode TEXT NOT NULL DEFAULT 'Direct Network Probe',
    created_at TEXT NOT NULL,
    started_at TEXT,
    completed_at TEXT,
    failure_count INTEGER NOT NULL DEFAULT 0,
    success_count INTEGER NOT NULL DEFAULT 0,
    paused_reason TEXT,
    rollback_plan TEXT NOT NULL DEFAULT '',
    validation_summary TEXT NOT NULL DEFAULT '',
    unsaved_error TEXT,
    unsaved_at TEXT,
    requires_credential_reentry INTEGER,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );
  CREATE INDEX IF NOT EXISTS idx_deployments_tenant_status ON deployments (tenant_id, status);
  CREATE INDEX IF NOT EXISTS idx_deployments_tenant_update ON deployments (tenant_id, update_id);

  CREATE TABLE IF NOT EXISTS deployment_execution_summaries (
    tenant_id TEXT NOT NULL,
    deployment_id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    initiated_by_user_id TEXT NOT NULL DEFAULT '',
    initiated_by_name TEXT NOT NULL DEFAULT '',
    initiated_at TEXT NOT NULL,
    completed_at TEXT,
    timeout_per_device_ms INTEGER NOT NULL DEFAULT 0,
    deferred_retry_delay_ms INTEGER NOT NULL DEFAULT 0,
    overall_status TEXT NOT NULL,
    succeeded_count INTEGER NOT NULL DEFAULT 0,
    reboot_required_count INTEGER NOT NULL DEFAULT 0,
    unverified_count INTEGER,
    not_executed_count INTEGER,
    deferred_count INTEGER NOT NULL DEFAULT 0,
    skipped_count INTEGER NOT NULL DEFAULT 0,
    skipped_excluded_count INTEGER,
    failed_count INTEGER NOT NULL DEFAULT 0,
    auth_failed_count INTEGER,
    safety_failed_count INTEGER,
    exec_failed_count INTEGER,
    wake_timeout_count INTEGER,
    queued_count INTEGER NOT NULL DEFAULT 0,
    retried_count INTEGER NOT NULL DEFAULT 0,
    auto_rollback_triggered INTEGER,
    root_cause_summary TEXT,
    requires_credential_reentry INTEGER,
    unsaved_error TEXT,
    unsaved_at TEXT,
    PRIMARY KEY (tenant_id, deployment_id),
    FOREIGN KEY (tenant_id, deployment_id) REFERENCES deployments(tenant_id, id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS deployment_execution_targets (
    tenant_id TEXT NOT NULL,
    deployment_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    asset_id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    status TEXT NOT NULL,
    adapter_used TEXT NOT NULL DEFAULT '',
    attempts_made INTEGER NOT NULL DEFAULT 0,
    login_attempts INTEGER,
    failure_type TEXT,
    skipped_excluded INTEGER,
    retried_transient_error INTEGER NOT NULL DEFAULT 0,
    deferred_retry_scheduled_at TEXT,
    deferred_retry_attempted INTEGER NOT NULL DEFAULT 0,
    verified_installed INTEGER NOT NULL DEFAULT 0,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    error TEXT,
    completed_at TEXT,
    has_safety_check INTEGER NOT NULL DEFAULT 0,
    sc_safe INTEGER,
    sc_deferrable INTEGER,
    sc_pending_shutdown INTEGER,
    sc_pending_reboot INTEGER,
    sc_installer_lock_active INTEGER,
    sc_lock_details TEXT,
    sc_disk_ok INTEGER,
    sc_disk_reason TEXT,
    sc_bitlocker_suspended INTEGER,
    sc_bitlocker_status TEXT,
    sc_restore_point_status TEXT,
    sc_restore_point_detail TEXT,
    sc_checked_at TEXT,
    sc_reason TEXT,
    PRIMARY KEY (tenant_id, deployment_id, seq),
    FOREIGN KEY (tenant_id, deployment_id) REFERENCES deployment_execution_summaries(tenant_id, deployment_id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS deployment_rollback_summaries (
    tenant_id TEXT NOT NULL,
    deployment_id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    initiated_by_user_id TEXT NOT NULL DEFAULT '',
    initiated_by_name TEXT NOT NULL DEFAULT '',
    initiated_at TEXT NOT NULL,
    completed_at TEXT,
    reason TEXT NOT NULL DEFAULT '',
    mode TEXT NOT NULL,
    overall_status TEXT NOT NULL,
    reverted_count INTEGER NOT NULL DEFAULT 0,
    reboot_required_count INTEGER NOT NULL DEFAULT 0,
    queued_count INTEGER NOT NULL DEFAULT 0,
    cancelled_count INTEGER NOT NULL DEFAULT 0,
    failed_count INTEGER NOT NULL DEFAULT 0,
    skipped_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, deployment_id),
    FOREIGN KEY (tenant_id, deployment_id) REFERENCES deployments(tenant_id, id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS deployment_rollback_targets (
    tenant_id TEXT NOT NULL,
    deployment_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    asset_id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    status TEXT NOT NULL,
    mode TEXT NOT NULL,
    adapter_used TEXT NOT NULL DEFAULT '',
    command_executed TEXT,
    verified_reverted INTEGER NOT NULL DEFAULT 0,
    reboot_required INTEGER NOT NULL DEFAULT 0,
    pre_backup_id TEXT,
    previous_version TEXT,
    error TEXT,
    completed_at TEXT,
    PRIMARY KEY (tenant_id, deployment_id, seq),
    FOREIGN KEY (tenant_id, deployment_id) REFERENCES deployment_rollback_summaries(tenant_id, deployment_id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS deployment_reboot_summaries (
    tenant_id TEXT NOT NULL,
    deployment_id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    strategy TEXT NOT NULL,
    batch_size INTEGER NOT NULL DEFAULT 1,
    delay_seconds INTEGER NOT NULL DEFAULT 0,
    initiated_by_user_id TEXT NOT NULL DEFAULT '',
    initiated_by_name TEXT NOT NULL DEFAULT '',
    initiated_at TEXT NOT NULL,
    completed_at TEXT,
    overall_status TEXT NOT NULL,
    rebooted_and_verified_count INTEGER NOT NULL DEFAULT 0,
    triggered_count INTEGER NOT NULL DEFAULT 0,
    suppressed_count INTEGER NOT NULL DEFAULT 0,
    failed_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, deployment_id),
    FOREIGN KEY (tenant_id, deployment_id) REFERENCES deployments(tenant_id, id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS deployment_reboot_targets (
    tenant_id TEXT NOT NULL,
    deployment_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    asset_id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    wave INTEGER,
    status TEXT NOT NULL,
    mode TEXT NOT NULL,
    reboot_issued INTEGER NOT NULL DEFAULT 0,
    verified_installed INTEGER NOT NULL DEFAULT 0,
    detail TEXT,
    error TEXT,
    completed_at TEXT,
    PRIMARY KEY (tenant_id, deployment_id, seq),
    FOREIGN KEY (tenant_id, deployment_id) REFERENCES deployment_reboot_summaries(tenant_id, deployment_id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS deployment_targets (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    deployment_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    status TEXT NOT NULL,
    progress_percent REAL NOT NULL DEFAULT 0,
    pre_backup_id TEXT,
    attempts INTEGER NOT NULL DEFAULT 0,
    login_attempts INTEGER,
    failure_type TEXT,
    skipped_excluded INTEGER,
    wol_attempted_at TEXT,
    wol_deadline_at TEXT,
    last_error TEXT,
    verified_by_scan_at TEXT,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );
  CREATE INDEX IF NOT EXISTS idx_deploy_targets_dep ON deployment_targets (tenant_id, deployment_id);
  CREATE INDEX IF NOT EXISTS idx_deploy_targets_asset ON deployment_targets (tenant_id, asset_id);

  CREATE TABLE IF NOT EXISTS approvals (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    deployment_id TEXT NOT NULL,
    update_id TEXT NOT NULL,
    target_count INTEGER NOT NULL DEFAULT 0,
    risk_level TEXT NOT NULL,
    required_approvals INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL,
    requested_by_user_id TEXT NOT NULL DEFAULT '',
    requested_by_name TEXT NOT NULL DEFAULT '',
    requested_at TEXT NOT NULL,
    proposed_targets_summary TEXT NOT NULL DEFAULT '',
    maintenance_window_summary TEXT NOT NULL DEFAULT '',
    rollback_plan TEXT NOT NULL DEFAULT '',
    validation_results TEXT NOT NULL DEFAULT '',
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );
  CREATE INDEX IF NOT EXISTS idx_approvals_dep ON approvals (tenant_id, deployment_id);
  CREATE INDEX IF NOT EXISTS idx_approvals_status ON approvals (tenant_id, status);

  CREATE TABLE IF NOT EXISTS approval_decisions (
    tenant_id TEXT NOT NULL,
    approval_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    approver_user_id TEXT NOT NULL,
    approver_name TEXT NOT NULL,
    approver_role TEXT NOT NULL,
    decision TEXT NOT NULL,
    comment TEXT NOT NULL DEFAULT '',
    decided_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, approval_id, seq),
    FOREIGN KEY (tenant_id, approval_id) REFERENCES approvals(tenant_id, id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS exclusions (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    update_id TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    owner TEXT NOT NULL DEFAULT '',
    approved_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    status TEXT,
    requested_by_user_id TEXT,
    requested_by_name TEXT,
    approver_user_id TEXT,
    approved_at TEXT,
    sole_admin_auto_approved INTEGER,
    rejected_reason TEXT,
    expired_at TEXT,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );
  CREATE INDEX IF NOT EXISTS idx_exclusions_asset_update ON exclusions (tenant_id, asset_id, update_id);

  CREATE TABLE IF NOT EXISTS connectors (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    site TEXT NOT NULL DEFAULT '',
    hostname TEXT NOT NULL DEFAULT '',
    version TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    auth_mode TEXT NOT NULL DEFAULT '',
    token_expires_at TEXT NOT NULL DEFAULT '',
    last_heartbeat_at TEXT NOT NULL DEFAULT '',
    managed_asset_count INTEGER NOT NULL DEFAULT 0,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );

  CREATE TABLE IF NOT EXISTS connector_capabilities (
    tenant_id TEXT NOT NULL,
    connector_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    capability TEXT NOT NULL,
    PRIMARY KEY (tenant_id, connector_id, seq),
    FOREIGN KEY (tenant_id, connector_id) REFERENCES connectors(tenant_id, id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS jobs (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    deployment_id TEXT,
    connector_id TEXT NOT NULL,
    job_type TEXT NOT NULL,
    state TEXT NOT NULL,
    idempotency_key TEXT NOT NULL DEFAULT '',
    attempts INTEGER NOT NULL DEFAULT 0,
    max_retries INTEGER NOT NULL DEFAULT 0,
    timeout_seconds INTEGER NOT NULL DEFAULT 0,
    credential_ref_id TEXT,
    has_staged_patch INTEGER NOT NULL DEFAULT 0,
    sp_filename TEXT,
    sp_sha256 TEXT,
    sp_download_path TEXT,
    has_uninstall_payload INTEGER NOT NULL DEFAULT 0,
    up_uninstall_job_id TEXT,
    up_package_name TEXT,
    up_source_category TEXT,
    has_rollback_payload INTEGER NOT NULL DEFAULT 0,
    rp_deployment_id TEXT,
    rp_update_id TEXT,
    rp_external_id TEXT,
    rp_package_name TEXT,
    rp_kb_id TEXT,
    rp_previous_version TEXT,
    rp_source_category TEXT,
    rp_pre_backup_id TEXT,
    rp_pre_backup_checksum_sha256 TEXT,
    rp_reason TEXT,
    has_target_asset_ids INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );
  CREATE INDEX IF NOT EXISTS idx_jobs_connector_state ON jobs (tenant_id, connector_id, state);

  CREATE TABLE IF NOT EXISTS job_target_assets (
    tenant_id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    asset_id TEXT NOT NULL,
    PRIMARY KEY (tenant_id, job_id, seq),
    FOREIGN KEY (tenant_id, job_id) REFERENCES jobs(tenant_id, id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS job_events (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    deployment_id TEXT,
    asset_id TEXT,
    timestamp TEXT NOT NULL,
    level TEXT NOT NULL,
    message TEXT NOT NULL DEFAULT '',
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );
  CREATE INDEX IF NOT EXISTS idx_job_events_job ON job_events (tenant_id, job_id);

  CREATE TABLE IF NOT EXISTS configuration_backups (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    size_kb REAL NOT NULL DEFAULT 0,
    checksum_sha256 TEXT NOT NULL DEFAULT '',
    config_summary TEXT NOT NULL DEFAULT '',
    triggered_by TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );
  CREATE INDEX IF NOT EXISTS idx_config_backups_asset ON configuration_backups (tenant_id, asset_id);

  CREATE TABLE IF NOT EXISTS credential_refs (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT,
    protocol TEXT NOT NULL,
    category TEXT,
    auth_type TEXT,
    username TEXT,
    domain TEXT,
    port INTEGER,
    use_tls INTEGER,
    privilege_escalation TEXT,
    has_snmp_config INTEGER NOT NULL DEFAULT 0,
    snmp_security_level TEXT,
    snmp_auth_protocol TEXT,
    snmp_priv_protocol TEXT,
    snmp_context_name TEXT,
    endpoint_url TEXT,
    scope TEXT NOT NULL DEFAULT '',
    rotation_interval_days INTEGER,
    expires_at TEXT,
    rotated_at TEXT NOT NULL,
    vault_key_id TEXT NOT NULL,
    secret_present INTEGER,
    key_version INTEGER,
    fingerprint TEXT,
    last_verified_at TEXT,
    last_verified_status TEXT,
    last_verified_detail TEXT,
    created_at TEXT,
    has_target_asset_types INTEGER NOT NULL DEFAULT 0,
    has_target_sites INTEGER NOT NULL DEFAULT 0,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );

  CREATE TABLE IF NOT EXISTS credential_ref_lists (
    tenant_id TEXT NOT NULL,
    credential_id TEXT NOT NULL,
    list_kind TEXT NOT NULL,
    seq INTEGER NOT NULL,
    value TEXT NOT NULL,
    PRIMARY KEY (tenant_id, credential_id, list_kind, seq),
    FOREIGN KEY (tenant_id, credential_id) REFERENCES credential_refs(tenant_id, id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS saved_filters (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    view TEXT NOT NULL,
    name TEXT NOT NULL,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );

  CREATE TABLE IF NOT EXISTS saved_filter_criteria (
    tenant_id TEXT NOT NULL,
    filter_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    criteria_key TEXT NOT NULL,
    criteria_value TEXT NOT NULL,
    PRIMARY KEY (tenant_id, filter_id, seq),
    FOREIGN KEY (tenant_id, filter_id) REFERENCES saved_filters(tenant_id, id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS trend_history (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    date TEXT NOT NULL,
    compliance_percent REAL NOT NULL DEFAULT 0,
    compliant_pairs INTEGER NOT NULL DEFAULT 0,
    non_compliant_pairs INTEGER NOT NULL DEFAULT 0,
    excluded_pairs INTEGER NOT NULL DEFAULT 0,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );
  CREATE INDEX IF NOT EXISTS idx_trend_tenant_date ON trend_history (tenant_id, date);

  CREATE TABLE IF NOT EXISTS auto_group_rules (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    field TEXT NOT NULL,
    op TEXT NOT NULL,
    pattern TEXT NOT NULL,
    target_group TEXT NOT NULL,
    add_tag TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );

  CREATE TABLE IF NOT EXISTS discovery_profiles (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    req_mode TEXT NOT NULL,
    req_domain TEXT,
    req_ou_filter TEXT,
    req_cidr TEXT,
    req_max_hosts INTEGER,
    req_probe_ports INTEGER,
    req_timeout_ms INTEGER,
    req_concurrency INTEGER,
    req_delay_ms INTEGER,
    req_port_probe_mode TEXT,
    req_include_disabled INTEGER,
    req_windows_only INTEGER,
    req_ad_credential_ref_id TEXT,
    req_has_ports INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    last_run_at TEXT,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );

  CREATE TABLE IF NOT EXISTS discovery_profile_ports (
    tenant_id TEXT NOT NULL,
    profile_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    port INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, profile_id, seq),
    FOREIGN KEY (tenant_id, profile_id) REFERENCES discovery_profiles(tenant_id, id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS domain_scan_jobs (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    completed_at TEXT,
    label TEXT NOT NULL DEFAULT '',
    req_mode TEXT NOT NULL DEFAULT 'both',
    req_domain TEXT,
    req_ou_filter TEXT,
    req_cidr TEXT,
    req_max_hosts INTEGER,
    req_probe_ports INTEGER,
    req_timeout_ms INTEGER,
    req_concurrency INTEGER,
    req_delay_ms INTEGER,
    req_port_probe_mode TEXT,
    req_include_disabled INTEGER,
    req_windows_only INTEGER,
    req_ad_credential_ref_id TEXT,
    req_has_ports INTEGER NOT NULL DEFAULT 0,
    total_found INTEGER NOT NULL DEFAULT 0,
    reachable_count INTEGER NOT NULL DEFAULT 0,
    new_count INTEGER NOT NULL DEFAULT 0,
    existing_count INTEGER NOT NULL DEFAULT 0,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    error TEXT,
    has_progress INTEGER NOT NULL DEFAULT 0,
    prog_checked INTEGER,
    prog_total INTEGER,
    prog_found INTEGER,
    prog_phase TEXT,
    has_result INTEGER NOT NULL DEFAULT 0,
    res_mode TEXT,
    res_domain_queried TEXT,
    res_cidr_scanned TEXT,
    res_total_found INTEGER,
    res_reachable_count INTEGER,
    res_new_count INTEGER,
    res_existing_count INTEGER,
    res_skipped_non_windows_count INTEGER,
    res_duration_ms INTEGER,
    res_scanned_at TEXT,
    res_total_targets_checked INTEGER,
    res_aborted INTEGER,
    res_port_probing_enabled INTEGER,
    res_has_skipped_hosts INTEGER NOT NULL DEFAULT 0,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );

  CREATE TABLE IF NOT EXISTS domain_scan_job_ports (
    tenant_id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    port INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, job_id, seq),
    FOREIGN KEY (tenant_id, job_id) REFERENCES domain_scan_jobs(tenant_id, id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS domain_scan_warnings (
    tenant_id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    scope TEXT NOT NULL,
    seq INTEGER NOT NULL,
    warning TEXT NOT NULL,
    PRIMARY KEY (tenant_id, job_id, scope, seq),
    FOREIGN KEY (tenant_id, job_id) REFERENCES domain_scan_jobs(tenant_id, id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS domain_scan_hosts (
    tenant_id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    host_bucket TEXT NOT NULL,
    seq INTEGER NOT NULL,
    id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    fqdn TEXT,
    ip TEXT,
    os_hint TEXT NOT NULL DEFAULT '',
    os_version TEXT,
    suggested_asset_type TEXT NOT NULL,
    ou_group TEXT NOT NULL DEFAULT '',
    sub_group TEXT,
    ou_path TEXT,
    distinguished_name TEXT,
    domain TEXT,
    ad_site TEXT,
    ad_department TEXT,
    ad_description TEXT,
    ad_managed_by TEXT,
    last_logon TEXT,
    reachable INTEGER NOT NULL DEFAULT 0,
    port_probed INTEGER,
    source TEXT NOT NULL,
    already_in_inventory INTEGER NOT NULL DEFAULT 0,
    existing_asset_id TEXT,
    windows_confidence TEXT,
    verification_note TEXT,
    skip_reason TEXT,
    has_ad_groups INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, job_id, host_bucket, seq),
    FOREIGN KEY (tenant_id, job_id) REFERENCES domain_scan_jobs(tenant_id, id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS domain_scan_host_lists (
    tenant_id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    host_bucket TEXT NOT NULL,
    host_seq INTEGER NOT NULL,
    list_kind TEXT NOT NULL,
    seq INTEGER NOT NULL,
    value TEXT NOT NULL,
    PRIMARY KEY (tenant_id, job_id, host_bucket, host_seq, list_kind, seq),
    FOREIGN KEY (tenant_id, job_id, host_bucket, host_seq) REFERENCES domain_scan_hosts(tenant_id, job_id, host_bucket, seq) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS uninstall_jobs (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    package_name TEXT NOT NULL,
    normalized_package_name TEXT NOT NULL DEFAULT '',
    vendor TEXT NOT NULL DEFAULT '',
    source_category TEXT NOT NULL DEFAULT 'Registry',
    maintenance_window_id TEXT,
    outside_window_override INTEGER NOT NULL DEFAULT 0,
    override_reason TEXT,
    reason TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    requires_approval INTEGER NOT NULL DEFAULT 0,
    required_approvals INTEGER NOT NULL DEFAULT 1,
    requested_by_user_id TEXT NOT NULL DEFAULT '',
    requested_by_name TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    started_at TEXT,
    completed_at TEXT,
    success_count INTEGER NOT NULL DEFAULT 0,
    failure_count INTEGER NOT NULL DEFAULT 0,
    skipped_count INTEGER NOT NULL DEFAULT 0,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );

  CREATE TABLE IF NOT EXISTS uninstall_job_lists (
    tenant_id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    list_kind TEXT NOT NULL,
    seq INTEGER NOT NULL,
    value TEXT NOT NULL,
    PRIMARY KEY (tenant_id, job_id, list_kind, seq),
    FOREIGN KEY (tenant_id, job_id) REFERENCES uninstall_jobs(tenant_id, id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS uninstall_job_targets (
    tenant_id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    asset_id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    installed_version TEXT NOT NULL DEFAULT '',
    source_category TEXT NOT NULL DEFAULT 'Registry',
    status TEXT NOT NULL,
    adapter_used TEXT NOT NULL DEFAULT '',
    command_preview TEXT NOT NULL DEFAULT '',
    verified_removed INTEGER NOT NULL DEFAULT 0,
    error TEXT,
    completed_at TEXT,
    PRIMARY KEY (tenant_id, job_id, seq),
    FOREIGN KEY (tenant_id, job_id) REFERENCES uninstall_jobs(tenant_id, id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS vault_entries (
    vault_key_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    encrypted_payload TEXT NOT NULL,
    iv TEXT NOT NULL,
    tag TEXT NOT NULL,
    key_version INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_vault_entries_tenant ON vault_entries (tenant_id);
  CREATE INDEX IF NOT EXISTS idx_jobs_tenant_deployment ON jobs (tenant_id, deployment_id);
  CREATE INDEX IF NOT EXISTS idx_jobs_tenant_state ON jobs (tenant_id, state);
  CREATE INDEX IF NOT EXISTS idx_connectors_tenant_status ON connectors (tenant_id, status);
  CREATE INDEX IF NOT EXISTS idx_exclusions_tenant_status ON exclusions (tenant_id, status);
  CREATE INDEX IF NOT EXISTS idx_domain_scan_jobs_tenant_status ON domain_scan_jobs (tenant_id, status);
  CREATE INDEX IF NOT EXISTS idx_uninstall_jobs_tenant_status ON uninstall_jobs (tenant_id, status);

  CREATE TABLE IF NOT EXISTS rate_limit_buckets (
    bucket_key TEXT PRIMARY KEY,
    hit_count INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_rate_limit_buckets_expires ON rate_limit_buckets (expires_at_ms);

  CREATE TABLE IF NOT EXISTS upload_concurrency_leases (
    lease_id TEXT PRIMARY KEY,
    scope TEXT NOT NULL,
    owner_pid INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    created_at_ms INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_upload_leases_scope_expires ON upload_concurrency_leases (scope, expires_at_ms);
`;
