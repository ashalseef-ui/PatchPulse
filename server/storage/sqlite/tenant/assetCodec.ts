import type { DatabaseSync } from 'node:sqlite';
import type {
  Asset,
  AssetAdMetadata,
  AssetDiskVolume,
  AssetDriverInfo,
  AssetGpuInfo,
  AssetHardwareDetails,
  AssetMemoryModule,
  AssetNetworkInterface,
  AssetPendingUpdate,
  AssetPhysicalDisk,
} from '../../../../shared/types/index.ts';
import { groupByKey, toBoolInt } from '../codecs/types.ts';

// ---------- Assets + Hardware + AD + Pending Updates ----------

export function loadAssetsRelational(db: DatabaseSync, tenantId: string): Asset[] {
  const rows = db
    .prepare('SELECT * FROM assets WHERE tenant_id = ? ORDER BY sort_order ASC')
    .all(tenantId) as Array<Record<string, string | number | null>>;
  if (rows.length === 0) return [];

  const ipsByAsset = groupByKey(
    db
      .prepare(
        'SELECT asset_id, ip_address FROM asset_ip_addresses WHERE tenant_id = ? ORDER BY asset_id ASC, seq ASC'
      )
      .all(tenantId) as Array<{ asset_id: string; ip_address: string }>,
    (r) => r.asset_id
  );
  const tagsByAsset = groupByKey(
    db
      .prepare(
        'SELECT asset_id, tag FROM asset_tags WHERE tenant_id = ? ORDER BY asset_id ASC, seq ASC'
      )
      .all(tenantId) as Array<{ asset_id: string; tag: string }>,
    (r) => r.asset_id
  );
  const adGroupsByAsset = groupByKey(
    db
      .prepare(
        'SELECT asset_id, group_name FROM asset_ad_security_groups WHERE tenant_id = ? ORDER BY asset_id ASC, seq ASC'
      )
      .all(tenantId) as Array<{ asset_id: string; group_name: string }>,
    (r) => r.asset_id
  );
  const pendingByAsset = groupByKey(
    db
      .prepare(
        'SELECT * FROM asset_pending_updates WHERE tenant_id = ? ORDER BY asset_id ASC, seq ASC'
      )
      .all(tenantId) as Array<Record<string, string | number | null>>,
    (r) => String(r.asset_id)
  );

  const hwRows = db
    .prepare('SELECT * FROM asset_hardware WHERE tenant_id = ?')
    .all(tenantId) as Array<Record<string, string | number | null>>;
  const hwByAsset = new Map<string, Record<string, string | number | null>>();
  for (const h of hwRows) hwByAsset.set(String(h.asset_id), h);

  let disksByAsset = new Map<string, Array<Record<string, string | number | null>>>();
  let physDisksByAsset = new Map<string, Array<Record<string, string | number | null>>>();
  let memByAsset = new Map<string, Array<Record<string, string | number | null>>>();
  let gpusByAsset = new Map<string, Array<Record<string, string | number | null>>>();
  let driversByAsset = new Map<string, Array<Record<string, string | number | null>>>();
  let nicsByAsset = new Map<string, Array<Record<string, string | number | null>>>();
  let nicDnsByKey = new Map<string, Array<{ server_ip: string }>>();
  let hwListsByAsset = new Map<string, Array<{ asset_id: string; list_kind: string; value: string }>>();

  if (hwRows.length > 0) {
    disksByAsset = groupByKey(
      db.prepare('SELECT * FROM asset_hw_disks WHERE tenant_id = ? ORDER BY asset_id ASC, seq ASC').all(tenantId) as Array<Record<string, string | number | null>>,
      (r) => String(r.asset_id)
    );
    physDisksByAsset = groupByKey(
      db.prepare('SELECT * FROM asset_hw_physical_disks WHERE tenant_id = ? ORDER BY asset_id ASC, seq ASC').all(tenantId) as Array<Record<string, string | number | null>>,
      (r) => String(r.asset_id)
    );
    memByAsset = groupByKey(
      db.prepare('SELECT * FROM asset_hw_memory_modules WHERE tenant_id = ? ORDER BY asset_id ASC, seq ASC').all(tenantId) as Array<Record<string, string | number | null>>,
      (r) => String(r.asset_id)
    );
    gpusByAsset = groupByKey(
      db.prepare('SELECT * FROM asset_hw_gpus WHERE tenant_id = ? ORDER BY asset_id ASC, seq ASC').all(tenantId) as Array<Record<string, string | number | null>>,
      (r) => String(r.asset_id)
    );
    driversByAsset = groupByKey(
      db.prepare('SELECT * FROM asset_hw_drivers WHERE tenant_id = ? ORDER BY asset_id ASC, seq ASC').all(tenantId) as Array<Record<string, string | number | null>>,
      (r) => String(r.asset_id)
    );
    nicsByAsset = groupByKey(
      db.prepare('SELECT * FROM asset_hw_nics WHERE tenant_id = ? ORDER BY asset_id ASC, seq ASC').all(tenantId) as Array<Record<string, string | number | null>>,
      (r) => String(r.asset_id)
    );
    nicDnsByKey = groupByKey(
      db.prepare('SELECT asset_id, nic_seq, server_ip FROM asset_hw_nic_dns WHERE tenant_id = ? ORDER BY asset_id ASC, nic_seq ASC, seq ASC').all(tenantId) as Array<{ asset_id: string; nic_seq: number; server_ip: string }>,
      (r) => `${r.asset_id}::${r.nic_seq}`
    );
    hwListsByAsset = groupByKey(
      db.prepare('SELECT asset_id, list_kind, value FROM asset_hw_list_values WHERE tenant_id = ? ORDER BY asset_id ASC, list_kind ASC, seq ASC').all(tenantId) as Array<{ asset_id: string; list_kind: string; value: string }>,
      (r) => r.asset_id
    );
  }

  return rows.map((r) => {
    const id = String(r.id);
    const asset: Asset = {
      id,
      hostname: String(r.hostname),
      ipAddresses: (ipsByAsset.get(id) ?? []).map((x) => x.ip_address),
      macAddress: String(r.mac_address ?? ''),
      serialNumber: String(r.serial_number ?? ''),
      assetType: r.asset_type as Asset['assetType'],
      manufacturer: String(r.manufacturer ?? ''),
      model: String(r.model ?? ''),
      osOrFirmwareVersion: String(r.os_or_firmware_version ?? ''),
      site: String(r.site ?? ''),
      department: String(r.department ?? ''),
      owner: String(r.owner ?? ''),
      environment: r.environment as Asset['environment'],
      criticality: r.criticality as Asset['criticality'],
      maintenanceGroup: String(r.maintenance_group ?? ''),
      lastDiscoveryAt: (r.last_discovery_at as string | null) ?? null,
      lastCheckInAt: (r.last_check_in_at as string | null) ?? null,
      lastScanAt: (r.last_scan_at as string | null) ?? null,
      lastSuccessfulUpdateAt: (r.last_successful_update_at as string | null) ?? null,
      connectionMethod: r.connection_method as Asset['connectionMethod'],
      connectorId: String(r.connector_id ?? ''),
      connectorHealth: r.connector_health as Asset['connectorHealth'],
      discoveryError: (r.discovery_error as string | null) ?? null,
      supportStatus: r.support_status as Asset['supportStatus'],
      eolDate: (r.eol_date as string | null) ?? null,
      credentialRefId: (r.credential_ref_id as string | null) ?? null,
    };

    if (r.group_tag !== null) asset.groupTag = String(r.group_tag);
    if (r.sub_group_tag !== null) asset.subGroupTag = String(r.sub_group_tag);
    if (r.internet_facing !== null) asset.internetFacing = Boolean(r.internet_facing);
    if (r.warranty_end_date !== null) asset.warrantyEndDate = String(r.warranty_end_date);
    if (r.purchase_date !== null) asset.purchaseDate = String(r.purchase_date);
    if (r.pending_updates_scanned_at !== null) asset.pendingUpdatesScannedAt = String(r.pending_updates_scanned_at);
    if (r.pending_updates_note !== null) asset.pendingUpdatesNote = String(r.pending_updates_note);
    if (r.pending_updates_wua_ok !== null) asset.pendingUpdatesWuaOk = Boolean(r.pending_updates_wua_ok);
    if (r.pending_updates_reboot_pending !== null) asset.pendingUpdatesRebootPending = Boolean(r.pending_updates_reboot_pending);

    if (Boolean(r.has_tags)) {
      asset.tags = (tagsByAsset.get(id) ?? []).map((t) => t.tag);
    }

    if (Boolean(r.has_ad_metadata)) {
      const ad: AssetAdMetadata = {
        distinguishedName: (r.ad_distinguished_name as string | null) ?? null,
        ouPath: (r.ad_ou_path as string | null) ?? null,
        domain: (r.ad_domain as string | null) ?? null,
        site: (r.ad_site as string | null) ?? null,
        department: (r.ad_department as string | null) ?? null,
        description: (r.ad_description as string | null) ?? null,
        managedBy: (r.ad_managed_by as string | null) ?? null,
        lastLogon: (r.ad_last_logon as string | null) ?? null,
      };
      if (Boolean(r.has_ad_security_groups)) {
        ad.securityGroups = (adGroupsByAsset.get(id) ?? []).map((g) => g.group_name);
      }
      asset.adMetadata = ad;
    }

    if (Boolean(r.has_pending_updates)) {
      asset.pendingUpdates = (pendingByAsset.get(id) ?? []).map((p): AssetPendingUpdate => {
        const pu: AssetPendingUpdate = {
          id: String(p.id),
          category: p.category as AssetPendingUpdate['category'],
          title: String(p.title),
          source: p.source as AssetPendingUpdate['source'],
        };
        if (p.current_version !== null) pu.currentVersion = String(p.current_version);
        if (p.available_version !== null) pu.availableVersion = String(p.available_version);
        if (p.kb_id !== null) pu.kbId = String(p.kb_id);
        if (p.severity !== null) pu.severity = String(p.severity);
        if (p.reboot_required !== null) pu.rebootRequired = Boolean(p.reboot_required);
        if (p.source_update_id !== null) pu.sourceUpdateId = String(p.source_update_id);
        if (p.revision_number !== null) pu.revisionNumber = Number(p.revision_number);
        if (p.max_download_size_bytes !== null) pu.maxDownloadSizeBytes = Number(p.max_download_size_bytes);
        return pu;
      });
    }

    const hw = hwByAsset.get(id);
    if (hw) {
      const lists = hwListsByAsset.get(id) ?? [];
      const sources: string[] = [];
      const warnings: string[] = [];
      for (const lv of lists) {
        if (lv.list_kind === 'source') sources.push(lv.value);
        else if (lv.list_kind === 'warning') warnings.push(lv.value);
      }
      const details: AssetHardwareDetails = {
        systemManufacturer: (hw.system_manufacturer as string | null) ?? null,
        systemModel: (hw.system_model as string | null) ?? null,
        systemFamily: (hw.system_family as string | null) ?? null,
        chassisType: (hw.chassis_type as string | null) ?? null,
        domainOrWorkgroup: (hw.domain_or_workgroup as string | null) ?? null,
        cpuModel: String(hw.cpu_model ?? ''),
        cpuManufacturer: (hw.cpu_manufacturer as string | null) ?? null,
        cpuSocket: (hw.cpu_socket as string | null) ?? null,
        cpuCores: Number(hw.cpu_cores ?? 0),
        cpuThreads: Number(hw.cpu_threads ?? 0),
        cpuSpeedMhz: Number(hw.cpu_speed_mhz ?? 0),
        cpuMaxClockMhz: hw.cpu_max_clock_mhz !== null ? Number(hw.cpu_max_clock_mhz) : null,
        architecture: String(hw.architecture ?? ''),
        ramTotalMb: Number(hw.ram_total_mb ?? 0),
        ramTotalGb: Number(hw.ram_total_gb ?? 0),
        ramAvailableGb: hw.ram_available_gb !== null ? Number(hw.ram_available_gb) : null,
        disks: (disksByAsset.get(id) ?? []).map((d): AssetDiskVolume => {
          const vol: AssetDiskVolume = {
            mount: String(d.mount),
            device: String(d.device),
            filesystem: String(d.filesystem),
            totalGb: Number(d.total_gb),
            usedGb: Number(d.used_gb),
            freeGb: Number(d.free_gb),
          };
          if (d.label !== null) vol.label = String(d.label);
          if (d.used_percent !== null) vol.usedPercent = Number(d.used_percent);
          return vol;
        }),
        networkInterfaces: (nicsByAsset.get(id) ?? []).map((n): AssetNetworkInterface => {
          const nic: AssetNetworkInterface = {
            name: String(n.name),
            ip: String(n.ip),
            mac: String(n.mac),
            family: String(n.family),
            internal: Boolean(n.internal),
          };
          if (n.description !== null) nic.description = String(n.description);
          if (n.speed_mbps !== null) nic.speedMbps = Number(n.speed_mbps);
          if (n.status !== null) nic.status = String(n.status);
          if (n.gateway !== null) nic.gateway = String(n.gateway);
          if (Boolean(n.has_dns_servers)) {
            nic.dnsServers = (nicDnsByKey.get(`${id}::${n.seq}`) ?? []).map((x) => x.server_ip);
          }
          return nic;
        }),
        biosVendor: (hw.bios_vendor as string | null) ?? null,
        biosVersion: (hw.bios_version as string | null) ?? null,
        biosReleaseDate: (hw.bios_release_date as string | null) ?? null,
        boardManufacturer: (hw.board_manufacturer as string | null) ?? null,
        boardProduct: (hw.board_product as string | null) ?? null,
        boardSerial: (hw.board_serial as string | null) ?? null,
        systemUuid: (hw.system_uuid as string | null) ?? null,
        osName: String(hw.os_name ?? ''),
        osVersion: String(hw.os_version ?? ''),
        osBuild: (hw.os_build as string | null) ?? null,
        osDisplayVersion: (hw.os_display_version as string | null) ?? null,
        osInstallDate: (hw.os_install_date as string | null) ?? null,
        kernelVersion: String(hw.kernel_version ?? ''),
        uptimeHours: Number(hw.uptime_hours ?? 0),
        platform: String(hw.platform ?? ''),
        virtualization: (hw.virtualization as string | null) ?? null,
        collectedAt: String(hw.collected_at ?? ''),
        collectionSources: sources,
      };
      if (Boolean(hw.has_battery)) {
        details.battery = {
          chargePercent: hw.battery_charge_percent !== null ? Number(hw.battery_charge_percent) : null,
          status: String(hw.battery_status ?? ''),
          designCapacityMwh:
            hw.battery_design_capacity_mwh !== null ? Number(hw.battery_design_capacity_mwh) : null,
        };
      }
      if (Boolean(hw.has_ram_modules)) {
        details.ramModules = (memByAsset.get(id) ?? []).map((m): AssetMemoryModule => ({
          slot: String(m.slot),
          capacityGb: Number(m.capacity_gb),
          speedMhz: m.speed_mhz !== null ? Number(m.speed_mhz) : null,
          memoryType: String(m.memory_type),
          manufacturer: (m.manufacturer as string | null) ?? null,
          partNumber: (m.part_number as string | null) ?? null,
          serialNumber: (m.serial_number as string | null) ?? null,
        }));
      }
      if (Boolean(hw.has_physical_disks)) {
        details.physicalDisks = (physDisksByAsset.get(id) ?? []).map((pd): AssetPhysicalDisk => ({
          model: String(pd.model),
          mediaType: String(pd.media_type),
          busType: String(pd.bus_type),
          sizeGb: Number(pd.size_gb),
          serialNumber: (pd.serial_number as string | null) ?? null,
          healthStatus: (pd.health_status as string | null) ?? null,
          firmwareVersion: (pd.firmware_version as string | null) ?? null,
        }));
      }
      if (Boolean(hw.has_gpus)) {
        details.gpus = (gpusByAsset.get(id) ?? []).map((g): AssetGpuInfo => ({
          name: String(g.name),
          vendor: (g.vendor as string | null) ?? null,
          vramMb: g.vram_mb !== null ? Number(g.vram_mb) : null,
          driverVersion: (g.driver_version as string | null) ?? null,
          driverDate: (g.driver_date as string | null) ?? null,
        }));
      }
      if (Boolean(hw.has_drivers)) {
        details.drivers = (driversByAsset.get(id) ?? []).map((drv): AssetDriverInfo => ({
          deviceName: String(drv.device_name),
          deviceClass: (drv.device_class as string | null) ?? null,
          provider: (drv.provider as string | null) ?? null,
          driverVersion: (drv.driver_version as string | null) ?? null,
          driverDate: (drv.driver_date as string | null) ?? null,
          signer: (drv.signer as string | null) ?? null,
          infName: (drv.inf_name as string | null) ?? null,
          hardwareId: (drv.hardware_id as string | null) ?? null,
        }));
      }
      if (Boolean(hw.has_warnings)) {
        details.warnings = warnings;
      }
      asset.hardware = details;
    }

    return asset;
  });
}

export function upsertAssetsRelational(
  db: DatabaseSync,
  tenantId: string,
  upserts: ReadonlyArray<{ id: string; sortOrder: number; item: Asset }>
): void {
  if (upserts.length === 0) return;

  const insertAsset = db.prepare(
    `INSERT OR REPLACE INTO assets (
       tenant_id, id, hostname, mac_address, serial_number, asset_type, manufacturer, model,
       os_or_firmware_version, site, department, owner, environment, criticality, maintenance_group,
       group_tag, sub_group_tag, internet_facing, last_discovery_at, last_check_in_at,
       last_scan_at, last_successful_update_at, connection_method, connector_id, connector_health,
       discovery_error, support_status, eol_date, warranty_end_date, purchase_date,
       credential_ref_id, pending_updates_scanned_at, pending_updates_note,
       pending_updates_wua_ok, pending_updates_reboot_pending, has_ad_metadata,
       ad_distinguished_name, ad_ou_path, ad_domain, ad_site, ad_department, ad_description,
       ad_managed_by, ad_last_logon, has_pending_updates, has_tags, has_ad_security_groups,
       sort_order
     ) VALUES (
       ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
       ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
     )`
  );
  const insertIp = db.prepare('INSERT INTO asset_ip_addresses (tenant_id, asset_id, seq, ip_address) VALUES (?, ?, ?, ?)');
  const insertTag = db.prepare('INSERT INTO asset_tags (tenant_id, asset_id, seq, tag) VALUES (?, ?, ?, ?)');
  const insertAdGrp = db.prepare('INSERT INTO asset_ad_security_groups (tenant_id, asset_id, seq, group_name) VALUES (?, ?, ?, ?)');
  const insertPending = db.prepare(
    `INSERT INTO asset_pending_updates (
       tenant_id, asset_id, seq, id, category, title, current_version, available_version,
       kb_id, severity, source, reboot_required, source_update_id, revision_number, max_download_size_bytes
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  const insertHw = db.prepare(
    `INSERT INTO asset_hardware (
       tenant_id, asset_id, system_manufacturer, system_model, system_family, chassis_type,
       domain_or_workgroup, cpu_model, cpu_manufacturer, cpu_socket, cpu_cores, cpu_threads,
       cpu_speed_mhz, cpu_max_clock_mhz, architecture, ram_total_mb, ram_total_gb, ram_available_gb,
       has_battery, battery_charge_percent, battery_status, battery_design_capacity_mwh,
       bios_vendor, bios_version, bios_release_date, board_manufacturer, board_product,
       board_serial, system_uuid, os_name, os_version, os_build, os_display_version,
       os_install_date, kernel_version, uptime_hours, platform, virtualization, collected_at,
       has_ram_modules, has_physical_disks, has_gpus, has_drivers, has_warnings
     ) VALUES (
       ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
       ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
     )`
  );
  const insertDisk = db.prepare(
    'INSERT INTO asset_hw_disks (tenant_id, asset_id, seq, mount, device, label, filesystem, total_gb, used_gb, free_gb, used_percent) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
  );
  const insertPhysDisk = db.prepare(
    'INSERT INTO asset_hw_physical_disks (tenant_id, asset_id, seq, model, media_type, bus_type, size_gb, serial_number, health_status, firmware_version) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
  );
  const insertMem = db.prepare(
    'INSERT INTO asset_hw_memory_modules (tenant_id, asset_id, seq, slot, capacity_gb, speed_mhz, memory_type, manufacturer, part_number, serial_number) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
  );
  const insertGpu = db.prepare(
    'INSERT INTO asset_hw_gpus (tenant_id, asset_id, seq, name, vendor, vram_mb, driver_version, driver_date) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
  );
  const insertDriver = db.prepare(
    'INSERT INTO asset_hw_drivers (tenant_id, asset_id, seq, device_name, device_class, provider, driver_version, driver_date, signer, inf_name, hardware_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
  );
  const insertNic = db.prepare(
    'INSERT INTO asset_hw_nics (tenant_id, asset_id, seq, name, description, ip, mac, family, internal, speed_mbps, status, gateway, has_dns_servers) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
  );
  const insertNicDns = db.prepare(
    'INSERT INTO asset_hw_nic_dns (tenant_id, asset_id, nic_seq, seq, server_ip) VALUES (?, ?, ?, ?, ?)'
  );
  const insertHwList = db.prepare(
    'INSERT INTO asset_hw_list_values (tenant_id, asset_id, list_kind, seq, value) VALUES (?, ?, ?, ?, ?)'
  );

  for (const rec of upserts) {
    const a = rec.item;
    const ad = a.adMetadata;
    // INSERT OR REPLACE deletes the prior asset row and cascades all old child rows cleanly.
    insertAsset.run(
      tenantId,
      a.id,
      a.hostname ?? '',
      a.macAddress ?? '',
      a.serialNumber ?? '',
      a.assetType ?? 'Windows Desktop',
      a.manufacturer ?? '',
      a.model ?? '',
      a.osOrFirmwareVersion ?? '',
      a.site ?? '',
      a.department ?? '',
      a.owner ?? '',
      a.environment ?? 'Production',
      a.criticality ?? 'Medium',
      a.maintenanceGroup ?? '',
      a.groupTag ?? null,
      a.subGroupTag ?? null,
      toBoolInt(a.internetFacing),
      a.lastDiscoveryAt ?? null,
      a.lastCheckInAt ?? null,
      a.lastScanAt ?? null,
      a.lastSuccessfulUpdateAt ?? null,
      a.connectionMethod ?? 'Manual / CSV',
      a.connectorId ?? '',
      a.connectorHealth ?? 'Stale',
      a.discoveryError ?? null,
      a.supportStatus ?? 'Supported',
      a.eolDate ?? null,
      a.warrantyEndDate ?? null,
      a.purchaseDate ?? null,
      a.credentialRefId ?? null,
      a.pendingUpdatesScannedAt ?? null,
      a.pendingUpdatesNote ?? null,
      toBoolInt(a.pendingUpdatesWuaOk),
      toBoolInt(a.pendingUpdatesRebootPending),
      ad ? 1 : 0,
      ad?.distinguishedName ?? null,
      ad?.ouPath ?? null,
      ad?.domain ?? null,
      ad?.site ?? null,
      ad?.department ?? null,
      ad?.description ?? null,
      ad?.managedBy ?? null,
      ad?.lastLogon ?? null,
      Array.isArray(a.pendingUpdates) ? 1 : 0,
      Array.isArray(a.tags) ? 1 : 0,
      Array.isArray(ad?.securityGroups) ? 1 : 0,
      rec.sortOrder
    );

    const ips = Array.isArray(a.ipAddresses) ? a.ipAddresses : [];
    for (let i = 0; i < ips.length; i++) insertIp.run(tenantId, a.id, i, String(ips[i]));

    if (Array.isArray(a.tags)) {
      for (let i = 0; i < a.tags.length; i++) insertTag.run(tenantId, a.id, i, String(a.tags[i]));
    }
    if (Array.isArray(ad?.securityGroups)) {
      for (let i = 0; i < ad.securityGroups.length; i++) {
        insertAdGrp.run(tenantId, a.id, i, String(ad.securityGroups[i]));
      }
    }
    if (Array.isArray(a.pendingUpdates)) {
      for (let i = 0; i < a.pendingUpdates.length; i++) {
        const pu = a.pendingUpdates[i];
        insertPending.run(
          tenantId, a.id, i, pu.id, pu.category, pu.title,
          pu.currentVersion ?? null, pu.availableVersion ?? null, pu.kbId ?? null,
          pu.severity ?? null, pu.source, toBoolInt(pu.rebootRequired),
          pu.sourceUpdateId ?? null, pu.revisionNumber ?? null, pu.maxDownloadSizeBytes ?? null
        );
      }
    }

    const hw = a.hardware;
    if (hw) {
      insertHw.run(
        tenantId, a.id,
        hw.systemManufacturer ?? null, hw.systemModel ?? null, hw.systemFamily ?? null,
        hw.chassisType ?? null, hw.domainOrWorkgroup ?? null, hw.cpuModel ?? '',
        hw.cpuManufacturer ?? null, hw.cpuSocket ?? null, hw.cpuCores ?? 0, hw.cpuThreads ?? 0,
        hw.cpuSpeedMhz ?? 0, hw.cpuMaxClockMhz ?? null, hw.architecture ?? '',
        hw.ramTotalMb ?? 0, hw.ramTotalGb ?? 0, hw.ramAvailableGb ?? null,
        hw.battery ? 1 : 0, hw.battery?.chargePercent ?? null, hw.battery?.status ?? null,
        hw.battery?.designCapacityMwh ?? null, hw.biosVendor ?? null, hw.biosVersion ?? null,
        hw.biosReleaseDate ?? null, hw.boardManufacturer ?? null, hw.boardProduct ?? null,
        hw.boardSerial ?? null, hw.systemUuid ?? null, hw.osName ?? '', hw.osVersion ?? '',
        hw.osBuild ?? null, hw.osDisplayVersion ?? null, hw.osInstallDate ?? null,
        hw.kernelVersion ?? '', hw.uptimeHours ?? 0, hw.platform ?? '', hw.virtualization ?? null,
        hw.collectedAt ?? '',
        Array.isArray(hw.ramModules) ? 1 : 0,
        Array.isArray(hw.physicalDisks) ? 1 : 0,
        Array.isArray(hw.gpus) ? 1 : 0,
        Array.isArray(hw.drivers) ? 1 : 0,
        Array.isArray(hw.warnings) ? 1 : 0
      );
      for (let i = 0; i < (hw.disks ?? []).length; i++) {
        const d = hw.disks[i];
        insertDisk.run(tenantId, a.id, i, d.mount, d.device, d.label ?? null, d.filesystem, d.totalGb, d.usedGb, d.freeGb, d.usedPercent ?? null);
      }
      for (let i = 0; i < (hw.physicalDisks ?? []).length; i++) {
        const pd = hw.physicalDisks![i];
        insertPhysDisk.run(tenantId, a.id, i, pd.model, pd.mediaType, pd.busType, pd.sizeGb, pd.serialNumber ?? null, pd.healthStatus ?? null, pd.firmwareVersion ?? null);
      }
      for (let i = 0; i < (hw.ramModules ?? []).length; i++) {
        const m = hw.ramModules![i];
        insertMem.run(tenantId, a.id, i, m.slot, m.capacityGb, m.speedMhz ?? null, m.memoryType, m.manufacturer ?? null, m.partNumber ?? null, m.serialNumber ?? null);
      }
      for (let i = 0; i < (hw.gpus ?? []).length; i++) {
        const g = hw.gpus![i];
        insertGpu.run(tenantId, a.id, i, g.name, g.vendor ?? null, g.vramMb ?? null, g.driverVersion ?? null, g.driverDate ?? null);
      }
      for (let i = 0; i < (hw.drivers ?? []).length; i++) {
        const drv = hw.drivers![i];
        insertDriver.run(tenantId, a.id, i, drv.deviceName, drv.deviceClass ?? null, drv.provider ?? null, drv.driverVersion ?? null, drv.driverDate ?? null, drv.signer ?? null, drv.infName ?? null, drv.hardwareId ?? null);
      }
      for (let i = 0; i < (hw.networkInterfaces ?? []).length; i++) {
        const n = hw.networkInterfaces[i];
        insertNic.run(tenantId, a.id, i, n.name, n.description ?? null, n.ip, n.mac, n.family, n.internal ? 1 : 0, n.speedMbps ?? null, n.status ?? null, n.gateway ?? null, Array.isArray(n.dnsServers) ? 1 : 0);
        if (Array.isArray(n.dnsServers)) {
          for (let j = 0; j < n.dnsServers.length; j++) {
            insertNicDns.run(tenantId, a.id, i, j, String(n.dnsServers[j]));
          }
        }
      }
      for (let i = 0; i < (hw.collectionSources ?? []).length; i++) {
        insertHwList.run(tenantId, a.id, 'source', i, String(hw.collectionSources[i]));
      }
      for (let i = 0; i < (hw.warnings ?? []).length; i++) {
        insertHwList.run(tenantId, a.id, 'warning', i, String(hw.warnings![i]));
      }
    }
  }
}
