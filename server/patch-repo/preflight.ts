import fs from 'node:fs';
import path from 'node:path';
import type {
  Asset,
  PatchDownloadPreflight,
  PatchPulseDatabase,
  StagedPatchFile,
  UpdateItem,
} from '../../shared/types/index.ts';
import {
  formatByteSize,
  isLargePatchBytes,
  isSuspiciousWuaEstimateBytes,
  resolvePatchSizeBytes,
} from '../../shared/patchRepoUtils.ts';
import { PATCH_FEED_URLS } from '../../shared/update-sources/index.ts';
import { getRequiredPatchManifest } from './manifest.ts';
import {
  computeFileSha256,
  computeRecommendedDiskReserve,
  getPatchRepoHealth,
  getUpdateFolderRelativePath,
  isUpdateFolderOrganizationEnabled,
  resolvePatchRepoDir,
  resolveSafeRepoSubdir,
  sanitizePatchFilename,
} from './paths.ts';
import {
  extractKbNumber,
  isLinuxOnlyUpdate,
  probeMsCatalogPackageSize,
  probeRemotePackageSize,
  type RemoteSizeProbeResult,
} from './windowsDownloader.ts';

const INSTALLER_EXTENSIONS = new Set([
  '.msu',
  '.cab',
  '.msi',
  '.msp',
  '.exe',
  '.msix',
  '.appx',
  '.zip',
  '.bin',
  '.deb',
  '.rpm',
]);

export function writeUpdateFolderManifest(
  targetDir: string,
  upd: UpdateItem,
  folderRel: string,
  sharedUncPath?: string
): void {
  const kb = extractKbNumber(upd);
  const lines = [
    'PatchPulse Offline Shared Folder Entry (Windows Focus)',
    '======================================================',
    `Update ID:      ${upd.externalId}`,
    `Title:          ${upd.title}`,
    `Type:           ${upd.updateType}`,
    `Vendor:         ${upd.vendor}`,
    `Severity:       ${upd.severity} (CVSS ${upd.cvssScore.toFixed(1)})`,
    `CVEs:           ${upd.cves.length > 0 ? upd.cves.join(', ') : 'None'}`,
    `Target Version: ${upd.targetVersion || 'See advisory'}`,
    upd.downloadUrl?.trim() ? `Direct URL:     ${upd.downloadUrl.trim()}` : '',
    kb ? `MS Catalog:     ${PATCH_FEED_URLS.msCatalogSearchUrl(kb)}` : '',
    `Folder:         ${folderRel}`,
    sharedUncPath?.trim()
      ? `Shared Path:    ${sharedUncPath.trim().replace(/[\\/]+$/, '')}/${folderRel}`
      : '',
    '',
    'Instructions:',
    'Place the official Windows OS update package (.msu, .cab, .msi, .exe, .zip) inside',
    'this folder and click "Scan Local Folder" in PatchPulse -> Patches -> Storage & Sources.',
  ].filter((l) => l !== '');
  fs.writeFileSync(path.join(targetDir, 'README_PATCH_INFO.txt'), `${lines.join('\n')}\n`, 'utf8');
}

export function findPreexistingFileInDir(
  targetDir: string,
  folderRel: string,
  upd: UpdateItem,
  stagedPatches: StagedPatchFile[] = []
): { filename: string; filePath: string; sizeBytes: number; sha256: string } | null {
  try {
    if (!fs.existsSync(targetDir)) return null;
    const isDedicatedUpdateFolder = Boolean(folderRel);
    const ownedPaths = new Set(
      stagedPatches
        .filter((s) => Boolean(s.updateId || s.sourceUpdateId))
        .map((s) => (s.relativePath || s.filename).toLowerCase())
    );
    const entries = fs.readdirSync(targetDir, { withFileTypes: true });
    const kbLower = extractKbNumber(upd)?.toLowerCase() ?? null;
    const extLower = upd.externalId?.trim().toLowerCase() || '';
    const srcLower = upd.sourceUpdateId?.trim().slice(0, 8).toLowerCase() || '';
    const candidates: Array<{ filename: string; filePath: string; sizeBytes: number }> = [];

    for (const entry of entries) {
      if (!entry.isFile()) continue;
      const ext = path.extname(entry.name).toLowerCase();
      if (!INSTALLER_EXTENSIONS.has(ext)) continue;
      const relLower = (folderRel ? `${folderRel}/${entry.name}` : entry.name).toLowerCase();
      if (ownedPaths.has(relLower) || ownedPaths.has(entry.name.toLowerCase())) continue;
      const filePath = path.join(targetDir, entry.name);
      const stat = fs.statSync(filePath);
      if (stat.size <= 0) continue;
      const lower = entry.name.toLowerCase();
      const explicitMatch =
        (kbLower && lower.includes(kbLower)) ||
        (extLower && lower.includes(extLower)) ||
        (srcLower && srcLower.length >= 8 && lower.includes(srcLower));
      if (explicitMatch) {
        return {
          filename: sanitizePatchFilename(entry.name),
          filePath,
          sizeBytes: stat.size,
          sha256: computeFileSha256(filePath),
        };
      }
      if (isDedicatedUpdateFolder) {
        candidates.push({ filename: sanitizePatchFilename(entry.name), filePath, sizeBytes: stat.size });
      }
    }

    if (isDedicatedUpdateFolder && candidates.length === 1) {
      const only = candidates[0];
      return {
        ...only,
        sha256: computeFileSha256(only.filePath),
      };
    }
  } catch {
    return null;
  }
  return null;
}

function buildPreflightAlerts(items: PatchDownloadPreflight['items']) {
  const pending = items.filter((i) => (i.status ?? 'pending') === 'pending');
  const largeItems = pending.filter((i) => isLargePatchBytes(i.estimatedBytes));
  const suspiciousItems = pending.filter((i) => i.suspiciousEstimate);

  const largePackageAlert =
    largeItems.length > 0
      ? `Large package alert (> 1 GB): ${largeItems
          .map((i) => `${i.externalId} (${formatByteSize(i.estimatedBytes)})`)
          .join(', ')}. Most updates are only a few MB — double-check the size and disk space before proceeding.`
      : null;

  const verificationWarning =
    suspiciousItems.length > 0
      ? `Windows Update reported unrealistic sizes (> 1 GB) for ${suspiciousItems.length} update(s): ${suspiciousItems
          .map(
            (i) =>
              `${i.externalId}${i.rawEstimatedBytes ? ` (${formatByteSize(i.rawEstimatedBytes)})` : ''}`
          )
          .join(', ')}. Most standalone updates are only a few MB; inflated Express/UUP estimates are ignored until verified before downloading.`
      : null;

  return {
    largePackageCount: largeItems.length,
    largePackageAlert,
    unverifiedEstimateCount: suspiciousItems.length,
    verificationWarning,
  };
}

export function rawCatalogBytesForUpdate(upd: UpdateItem | null | undefined): number {
  if (!upd || typeof upd.downloadSizeMb !== 'number' || !Number.isFinite(upd.downloadSizeMb) || upd.downloadSizeMb <= 0) {
    return 0;
  }
  return Math.round(upd.downloadSizeMb * 1024 * 1024);
}

export function preflightPatchDownload(
  db: PatchPulseDatabase,
  payload: {
    updateIds?: string[];
    url?: string;
    updateId?: string | null;
    filename?: string;
    expectedSizeBytes?: number;
  },
  tenantId?: string,
  opts?: { getFreeBytes?: (dir: string) => number | null }
): PatchDownloadPreflight {
  const health = getPatchRepoHealth(db.settings.localPatchRepoPath, tenantId);
  const freeBytes = opts?.getFreeBytes ? opts.getFreeBytes(health.resolvedPath) : health.freeBytes;
  const useFolders = isUpdateFolderOrganizationEnabled(db);
  const patchRepoMode = db.settings.patchRepoMode === 'shared' ? 'shared' : 'local';
  const sharedPatchFolderPath = db.settings.sharedPatchFolderPath ?? '';

  if (payload.url?.trim()) {
    const linked = payload.updateId ? db.updates.find((u) => u.id === payload.updateId) ?? null : null;
    const rawCatalogBytes = rawCatalogBytesForUpdate(linked);
    const est =
      typeof payload.expectedSizeBytes === 'number' && payload.expectedSizeBytes > 0
        ? Math.round(payload.expectedSizeBytes)
        : linked
          ? resolvePatchSizeBytes({ catalogUpdate: linked })
          : 0;
    const suspicious = !payload.expectedSizeBytes && isSuspiciousWuaEstimateBytes(rawCatalogBytes);
    const reserve = computeRecommendedDiskReserve(est);
    const requiredWithReserveBytes = est > 0 ? est + reserve : reserve;
    const sufficientSpace =
      health.writable && (freeBytes === null || freeBytes >= requiredWithReserveBytes);

    let warning: string | null = health.error;
    if (!warning && !health.writable) {
      warning = `Download destination "${health.resolvedPath}" is not writable.`;
    } else if (!warning && !sufficientSpace && freeBytes !== null) {
      warning = `Not enough free disk space at "${health.resolvedPath}": needs at least ${formatByteSize(requiredWithReserveBytes)} (including safety buffer), but only ${freeBytes <= 0 ? '0 B' : formatByteSize(freeBytes)} is available.`;
    }

    const folderRel = useFolders ? getUpdateFolderRelativePath(linked) : '';
    const displayName =
      payload.filename?.trim() ||
      linked?.externalId ||
      payload.url.trim().split('/').pop()?.split('?')[0] ||
      'Remote package';

    const urlItems: PatchDownloadPreflight['items'] = [
      {
        updateId: linked?.id || 'url-fetch',
        externalId: linked?.externalId || displayName,
        title: linked?.title || payload.url.trim(),
        estimatedBytes: est,
        targetFolder: folderRel,
        status: 'pending',
        sizeSource: payload.expectedSizeBytes && payload.expectedSizeBytes > 0 ? 'verified-http' : est > 0 ? 'wua-estimate' : 'unknown',
        isLargePackage: isLargePatchBytes(est),
        suspiciousEstimate: suspicious,
        rawEstimatedBytes: suspicious ? rawCatalogBytes : null,
      },
    ];
    const alerts = buildPreflightAlerts(urlItems);

    return {
      configuredPath: health.configuredPath,
      resolvedPath: health.resolvedPath,
      patchRepoMode,
      sharedPatchFolderPath,
      organizeByUpdateFolders: useFolders,
      exists: health.exists,
      writable: health.writable,
      freeBytes,
      estimatedBytes: est,
      recommendedReserveBytes: reserve,
      requiredWithReserveBytes,
      requestedCount: 1,
      pendingCount: 1,
      alreadyStagedCount: 0,
      skippedLinuxCount: 0,
      unknownSizeCount: est > 0 ? 0 : 1,
      ...alerts,
      sufficientSpace,
      warning,
      items: urlItems,
    };
  }

  let repoDir = health.resolvedPath;
  try {
    repoDir = resolvePatchRepoDir(db.settings.localPatchRepoPath, tenantId);
  } catch {
    // keep resolvedPath from health
  }

  const manifest = getRequiredPatchManifest(db);
  const targetIds = payload.updateIds?.length ? payload.updateIds : manifest.map((m) => m.updateId);
  const items: PatchDownloadPreflight['items'] = [];
  let alreadyStagedCount = 0;
  let skippedLinuxCount = 0;
  let pendingCount = 0;
  let estimatedBytes = 0;
  let unknownSizeCount = 0;

  for (const uid of targetIds) {
    const manifestRow = manifest.find((m) => m.updateId === uid);
    const upd = db.updates.find((u) => u.id === uid);
    if (!upd && !manifestRow) continue;

    const folderRel = useFolders ? getUpdateFolderRelativePath(upd) : '';
    const updateId = upd?.id || manifestRow!.updateId;
    const externalId = upd?.externalId || manifestRow?.externalId || uid;
    const title = upd?.title || manifestRow?.title || uid;
    const rawCatalogBytes = rawCatalogBytesForUpdate(upd);

    if (upd && isLinuxOnlyUpdate(upd)) {
      skippedLinuxCount++;
      const lnxBytes = resolvePatchSizeBytes({ catalogUpdate: upd });
      items.push({
        updateId,
        externalId,
        title,
        estimatedBytes: lnxBytes,
        targetFolder: folderRel,
        status: 'skipped-linux',
        sizeSource: lnxBytes > 0 ? 'wua-estimate' : 'unknown',
        isLargePackage: isLargePatchBytes(lnxBytes),
        suspiciousEstimate: false,
        rawEstimatedBytes: null,
      });
      continue;
    }

    const stagedAlready = Boolean(manifestRow?.stagedFile);
    let preexistingFile: { sizeBytes: number } | null = null;
    if (!stagedAlready && upd && health.exists) {
      try {
        const sub = folderRel ? resolveSafeRepoSubdir(repoDir, folderRel) : repoDir;
        preexistingFile = findPreexistingFileInDir(sub, folderRel, upd, db.stagedPatches ?? []);
      } catch {
        preexistingFile = null;
      }
    }

    if (stagedAlready || preexistingFile) {
      alreadyStagedCount++;
      const stagedBytes = manifestRow?.stagedFile?.sizeBytes || preexistingFile?.sizeBytes || 0;
      items.push({
        updateId,
        externalId,
        title,
        estimatedBytes: stagedBytes,
        targetFolder: folderRel,
        status: 'already-staged',
        sizeSource: stagedBytes > 0 ? 'staged' : 'unknown',
        isLargePackage: isLargePatchBytes(stagedBytes),
        suspiciousEstimate: false,
        rawEstimatedBytes: null,
      });
      continue;
    }

    const itemBytes = resolvePatchSizeBytes({
      maxDownloadSizeBytes: manifestRow?.estimatedSizeBytes,
      catalogUpdate: upd ?? null,
    });
    const suspicious =
      isSuspiciousWuaEstimateBytes(manifestRow?.estimatedSizeBytes) ||
      isSuspiciousWuaEstimateBytes(rawCatalogBytes);
    const rawBadBytes = suspicious
      ? Math.max(manifestRow?.estimatedSizeBytes ?? 0, rawCatalogBytes)
      : null;

    pendingCount++;
    if (itemBytes > 0) estimatedBytes += itemBytes;
    else unknownSizeCount++;

    items.push({
      updateId,
      externalId,
      title,
      estimatedBytes: itemBytes,
      targetFolder: folderRel,
      status: 'pending',
      sizeSource: itemBytes > 0 ? 'wua-estimate' : 'unknown',
      isLargePackage: isLargePatchBytes(itemBytes),
      suspiciousEstimate: suspicious,
      rawEstimatedBytes: rawBadBytes,
    });
  }

  const alerts = buildPreflightAlerts(items);
  const recommendedReserveBytes = pendingCount > 0 ? computeRecommendedDiskReserve(estimatedBytes) : 0;
  const requiredWithReserveBytes =
    pendingCount === 0
      ? 0
      : estimatedBytes > 0
        ? estimatedBytes + recommendedReserveBytes
        : recommendedReserveBytes;

  const sufficientSpace =
    pendingCount === 0
      ? health.writable
      : health.writable && (freeBytes === null || freeBytes >= requiredWithReserveBytes);

  let warning: string | null = health.error;
  if (!warning && !health.writable) {
    warning = `Download destination "${health.resolvedPath}" is not writable.`;
  } else if (!warning && pendingCount > 0 && !sufficientSpace && freeBytes !== null) {
    warning = `Not enough free disk space at "${health.resolvedPath}": needs at least ${formatByteSize(requiredWithReserveBytes)} (including safety buffer), but only ${freeBytes <= 0 ? '0 B' : formatByteSize(freeBytes)} is available.`;
  }

  return {
    configuredPath: health.configuredPath,
    resolvedPath: health.resolvedPath,
    patchRepoMode,
    sharedPatchFolderPath,
    organizeByUpdateFolders: useFolders,
    exists: health.exists,
    writable: health.writable,
    freeBytes,
    estimatedBytes,
    recommendedReserveBytes,
    requiredWithReserveBytes,
    requestedCount: targetIds.length,
    pendingCount,
    alreadyStagedCount,
    skippedLinuxCount,
    unknownSizeCount,
    ...alerts,
    sufficientSpace,
    warning,
    items,
  };
}

/**
 * Async preflight wrapper that verifies real package sizes before download via HTTPS HEAD
 * (for direct URLs) or Microsoft Update Catalog size listings (for Windows OS KBs).
 */
export async function verifyPatchDownloadPreflight(
  db: PatchPulseDatabase,
  payload: {
    updateIds?: string[];
    url?: string;
    updateId?: string | null;
    filename?: string;
    expectedSizeBytes?: number;
  },
  tenantId?: string,
  opts?: {
    getFreeBytes?: (dir: string) => number | null;
    probeUrlFn?: (rawUrl: string) => Promise<RemoteSizeProbeResult>;
    probeCatalogFn?: (
      query: string,
      affectedAssets: Asset[]
    ) => Promise<{ ok: boolean; sizeBytes: number; matchedTitle?: string; sizeText?: string }>;
    maxProbes?: number;
  }
): Promise<PatchDownloadPreflight> {
  const preflight = preflightPatchDownload(db, payload, tenantId, {
    getFreeBytes: opts?.getFreeBytes,
  });

  const probeUrl = opts?.probeUrlFn ?? ((u: string) => probeRemotePackageSize(u, { timeoutMs: 4500 }));
  const probeCatalog =
    opts?.probeCatalogFn ??
    ((q: string, assets: Asset[]) => probeMsCatalogPackageSize(q, assets, { timeoutMs: 4500 }));

  const maxProbes = Math.min(opts?.maxProbes ?? 12, 24);
  let verifiedAny = false;

  if (payload.url?.trim()) {
    const first = preflight.items[0];
    if (first && (first.status ?? 'pending') === 'pending') {
      const probed = await probeUrl(payload.url.trim());
      if (probed.ok && probed.sizeBytes > 0) {
        first.estimatedBytes = probed.sizeBytes;
        first.sizeSource = 'verified-http';
        first.isLargePackage = isLargePatchBytes(probed.sizeBytes);
        first.suspiciousEstimate = false;
        first.rawEstimatedBytes = null;
        verifiedAny = true;
      }
    }
  } else {
    const toProbe = preflight.items
      .filter((i) => (i.status ?? 'pending') === 'pending')
      .slice(0, maxProbes);

    const concurrency = 4;
    for (let i = 0; i < toProbe.length; i += concurrency) {
      const batch = toProbe.slice(i, i + concurrency);
      await Promise.all(
        batch.map(async (item) => {
          const upd = db.updates.find((u) => u.id === item.updateId);
          if (!upd) return;
          if (upd.downloadUrl?.trim()) {
            const probed = await probeUrl(upd.downloadUrl.trim());
            if (probed.ok && probed.sizeBytes > 0) {
              item.estimatedBytes = probed.sizeBytes;
              item.sizeSource = 'verified-http';
              item.isLargePackage = isLargePatchBytes(probed.sizeBytes);
              item.suspiciousEstimate = false;
              item.rawEstimatedBytes = null;
              verifiedAny = true;
              return;
            }
          }
          const kb = extractKbNumber(upd);
          if (kb) {
            const affectedIds = new Set(
              db.assetUpdates.filter((au) => au.updateId === upd.id).map((au) => au.assetId)
            );
            const affectedAssets = db.assets.filter((a) => affectedIds.has(a.id));
            const cat = await probeCatalog(kb, affectedAssets);
            if (cat.ok && cat.sizeBytes > 0) {
              item.estimatedBytes = cat.sizeBytes;
              item.sizeSource = 'catalog';
              item.isLargePackage = isLargePatchBytes(cat.sizeBytes);
              item.suspiciousEstimate = false;
              item.rawEstimatedBytes = null;
              verifiedAny = true;
            }
          }
        })
      );
    }
  }

  // Recompute totals and alerts after live size verification
  let estimatedBytes = 0;
  let unknownSizeCount = 0;
  for (const item of preflight.items) {
    if ((item.status ?? 'pending') !== 'pending') continue;
    item.isLargePackage = isLargePatchBytes(item.estimatedBytes);
    if (item.estimatedBytes > 0) estimatedBytes += item.estimatedBytes;
    else unknownSizeCount++;
  }

  const alerts = buildPreflightAlerts(preflight.items);
  const recommendedReserveBytes =
    preflight.pendingCount > 0 ? computeRecommendedDiskReserve(estimatedBytes) : 0;
  const requiredWithReserveBytes =
    preflight.pendingCount === 0
      ? 0
      : estimatedBytes > 0
        ? estimatedBytes + recommendedReserveBytes
        : recommendedReserveBytes;
  const sufficientSpace =
    preflight.pendingCount === 0
      ? preflight.writable
      : preflight.writable &&
        (preflight.freeBytes === null || preflight.freeBytes >= requiredWithReserveBytes);

  let warning = preflight.warning;
  if (!preflight.writable) {
    warning = `Download destination "${preflight.resolvedPath}" is not writable.`;
  } else if (preflight.pendingCount > 0 && !sufficientSpace && preflight.freeBytes !== null) {
    warning = `Not enough free disk space at "${preflight.resolvedPath}": needs at least ${formatByteSize(requiredWithReserveBytes)} (including safety buffer), but only ${preflight.freeBytes <= 0 ? '0 B' : formatByteSize(preflight.freeBytes)} is available.`;
  } else if (sufficientSpace && warning?.startsWith('Not enough free disk space')) {
    warning = null;
  }

  return {
    ...preflight,
    estimatedBytes,
    recommendedReserveBytes,
    requiredWithReserveBytes,
    unknownSizeCount,
    ...alerts,
    sizeVerifiedAt: verifiedAny ? new Date().toISOString() : null,
    sufficientSpace,
    warning,
  };
}
