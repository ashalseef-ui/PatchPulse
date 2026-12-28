import fs from 'node:fs';
import type {
  Asset,
  PatchPulseDatabase,
} from '../../shared/types/index.ts';
import {
  formatByteSize,
  isLargePatchBytes,
  isSuspiciousWuaEstimateBytes,
  resolvePatchSizeBytes,
} from '../../shared/patchRepoUtils.ts';
import { WORKFLOW_LIMITS } from '../../shared/workflowLimits.ts';
import {
  getRequiredPatchManifest,
  quarantinePatchFile,
  recordStagedArtifact,
  scanLocalPatchRepository,
} from './manifest.ts';
import {
  assertSufficientDiskSpace,
  computeFileSha256,
  ensurePatchRepoDir,
  ensureSafeRepoSubdir,
  getUpdateFolderRelativePath,
  isUpdateFolderOrganizationEnabled,
  replaceFileSafe,
  resolveSafeRepoRelativeFile,
  resolveSafeRepoSubdir,
  sanitizePatchFilename,
  sha256Cache,
} from './paths.ts';
import {
  findPreexistingFileInDir,
  preflightPatchDownload,
  rawCatalogBytesForUpdate,
  verifyPatchDownloadPreflight,
  writeUpdateFolderManifest,
} from './preflight.ts';
import { downloadPatchFromVerifiedUrl, stagePatchBuffer } from './staging.ts';
import {
  extractKbNumber,
  isLinuxOnlyUpdate,
  resolveAndDownloadFromMsCatalog,
  streamHttpsDownloadToDisk,
  type CatalogDownloadOutcome,
  type StreamedDownloadResult,
} from './windowsDownloader.ts';

export {
  downloadPatchFromVerifiedUrl,
  preflightPatchDownload,
  stagePatchBuffer,
  verifyPatchDownloadPreflight,
};

export interface CollectProgressEvent {
  phase: 'checking' | 'downloading' | 'done';
  current: number;
  total: number;
  label: string;
  externalId?: string;
  skippedExisting?: boolean;
}

export interface CollectRequiredPatchesOptions {
  skipNetworkLookups?: boolean;
  signal?: AbortSignal;
  getFreeBytes?: (dir: string) => number | null;
  onProgress?: (info: CollectProgressEvent) => void;
  onCheckpoint?: () => void;
  msCatalogDownloader?: (
    query: string,
    destDir: string,
    affectedAssets: Asset[],
    options?: { requireKbMatch?: boolean; signal?: AbortSignal }
  ) => Promise<CatalogDownloadOutcome>;
  urlDownloader?: (
    rawUrl: string,
    destDir: string,
    opts?: {
      expectedSha256?: string;
      estimatedBytes?: number;
      requireAllowedExtension?: boolean;
      label?: string;
      getFreeBytes?: (dir: string) => number | null;
      signal?: AbortSignal;
    }
  ) => Promise<StreamedDownloadResult>;
}

export async function collectRequiredPatchesToRepo(
  db: PatchPulseDatabase,
  updateIds?: string[],
  tenantId?: string,
  options?: CollectRequiredPatchesOptions
) {
  const repoDir = ensurePatchRepoDir(db.settings.localPatchRepoPath, tenantId);
  options?.onProgress?.({
    phase: 'checking',
    current: 0,
    total: updateIds?.length ?? 0,
    label: 'Checking local patch repository for existing files…',
  });
  scanLocalPatchRepository(db, tenantId);

  const manifest = getRequiredPatchManifest(db).filter(
    (m) => !updateIds?.length || updateIds.includes(m.updateId)
  );
  const useFolders = isUpdateFolderOrganizationEnabled(db);
  const catalogFn = options?.msCatalogDownloader ?? resolveAndDownloadFromMsCatalog;
  const urlFn = options?.urlDownloader ?? streamHttpsDownloadToDisk;

  let alreadyStagedCount = 0;
  let downloadedCount = 0;
  let createdFoldersCount = 0;
  let skippedLinuxCount = 0;
  let stopped = false;
  const skippedLinuxIds: string[] = [];
  const folderPaths: string[] = [];
  const awaitingManualIds: string[] = [];
  const quarantinedIds: string[] = [];
  const downloadFailedIds: string[] = [];
  const notes: string[] = [];
  const total = manifest.length;

  options?.onProgress?.({
    phase: 'checking',
    current: 0,
    total,
    label: total > 0 ? `Checking ${total} update(s) against local storage…` : 'No pending updates matched.',
  });

  let batchSpaceChecked = false;

  for (let idx = 0; idx < manifest.length; idx++) {
    if (options?.signal?.aborted) {
      stopped = true;
      notes.push('Patch collection stopped by operator.');
      break;
    }

    const item = manifest[idx];
    const upd = db.updates.find((u) => u.id === item.updateId);
    if (!upd) continue;

    options?.onProgress?.({
      phase: 'checking',
      current: idx,
      total,
      externalId: upd.externalId,
      label: `Checking existing file for ${upd.externalId} (${idx + 1}/${total})…`,
    });

    if (isLinuxOnlyUpdate(upd)) {
      skippedLinuxCount++;
      skippedLinuxIds.push(upd.externalId);
      notes.push(
        `Skipped Linux package ${upd.externalId} (auto-download is configured for Windows OS updates and KBs only).`
      );
      options?.onProgress?.({
        phase: 'checking',
        current: idx + 1,
        total,
        externalId: upd.externalId,
        label: `Skipped Linux package ${upd.externalId} (${idx + 1}/${total})`,
      });
      continue;
    }

    let targetDir = repoDir;
    let folderRel = '';
    if (useFolders) {
      folderRel = getUpdateFolderRelativePath(upd);
      const existed = fs.existsSync(resolveSafeRepoSubdir(repoDir, folderRel));
      targetDir = ensureSafeRepoSubdir(repoDir, folderRel);
      if (!existed) createdFoldersCount++;
      if (!folderPaths.includes(folderRel)) folderPaths.push(folderRel);
      writeUpdateFolderManifest(targetDir, upd, folderRel, db.settings.sharedPatchFolderPath);
    }

    if (item.stagedFile) {
      let stagedValid = true;
      let stagedDiskPath = '';
      try {
        stagedDiskPath = resolveSafeRepoRelativeFile(
          repoDir,
          item.stagedFile.relativePath || item.stagedFile.filename
        );
        if (fs.existsSync(stagedDiskPath)) {
          const actualSha = computeFileSha256(stagedDiskPath);
          const expectedSha = upd.expectedSha256?.trim().toLowerCase() || item.stagedFile.sha256.toLowerCase();
          if (actualSha.toLowerCase() !== expectedSha) {
            stagedValid = false;
            quarantinePatchFile(db, repoDir, stagedDiskPath, {
              updateId: upd.id,
              externalId: upd.externalId,
              filename: item.stagedFile.filename,
              expectedSha256: expectedSha,
              actualSha256: actualSha,
              reason: `Cached file SHA-256 mismatch (expected ${expectedSha.slice(0, 12)}..., got ${actualSha.slice(0, 12)}...)`,
              attempts: 1,
              terminalFailure: false,
            });
            db.stagedPatches = (db.stagedPatches ?? []).filter((s) => s.id !== item.stagedFile!.id);
            quarantinedIds.push(upd.externalId);
            notes.push(`Quarantined corrupted cached file ${item.stagedFile.filename} for ${upd.externalId} (SHA-256 mismatch); retrying download.`);
          }
        } else {
          stagedValid = false;
        }
      } catch {
        stagedValid = false;
      }

      if (stagedValid) {
        if (useFolders && item.stagedFile.folderName !== folderRel) {
          try {
            const nextRel = `${folderRel}/${item.stagedFile.filename}`;
            const newPath = resolveSafeRepoRelativeFile(repoDir, nextRel);
            if (stagedDiskPath && fs.existsSync(stagedDiskPath) && stagedDiskPath !== newPath) {
              replaceFileSafe(stagedDiskPath, newPath);
              sha256Cache.delete(stagedDiskPath);
              item.stagedFile.relativePath = nextRel;
              item.stagedFile.folderName = folderRel;
              notes.push(`Organized ${item.stagedFile.filename} into ${folderRel}/`);
            }
          } catch {
            /* keep existing */
          }
        }
        alreadyStagedCount++;
        options?.onProgress?.({
          phase: 'checking',
          current: idx + 1,
          total,
          externalId: upd.externalId,
          skippedExisting: true,
          label: `Verified existing file: ${item.stagedFile.filename} (${idx + 1}/${total})`,
        });
        continue;
      }
    }

    const preexisting = findPreexistingFileInDir(targetDir, folderRel, upd, db.stagedPatches ?? []);
    if (preexisting) {
      const expectedPre = upd.expectedSha256?.trim().toLowerCase() || null;
      if (expectedPre && preexisting.sha256.toLowerCase() !== expectedPre) {
        quarantinePatchFile(db, repoDir, preexisting.filePath, {
          updateId: upd.id,
          externalId: upd.externalId,
          filename: preexisting.filename,
          expectedSha256: expectedPre,
          actualSha256: preexisting.sha256,
          reason: `Existing local file SHA-256 mismatch (expected ${expectedPre.slice(0, 12)}..., got ${preexisting.sha256.slice(0, 12)}...)`,
          attempts: 1,
          terminalFailure: false,
        });
        quarantinedIds.push(upd.externalId);
        notes.push(`Quarantined mismatched local file ${preexisting.filename} for ${upd.externalId}; proceeding to download.`);
      } else {
        recordStagedArtifact(db, upd, folderRel, {
          filename: preexisting.filename,
          filePath: preexisting.filePath,
          sizeBytes: preexisting.sizeBytes,
          sha256: preexisting.sha256,
          sourceType: 'Manual Local File',
          sourceUrl: null,
        });
        options?.onCheckpoint?.();
        alreadyStagedCount++;
        notes.push(
          `Found verified existing file ${preexisting.filename} for ${upd.externalId} in ${folderRel || 'repository root'} — skipped download.`
        );
        options?.onProgress?.({
          phase: 'checking',
          current: idx + 1,
          total,
          externalId: upd.externalId,
          skippedExisting: true,
          label: `Found existing file: ${preexisting.filename} (${idx + 1}/${total})`,
        });
        continue;
      }
    }

    const rawCatBytes = rawCatalogBytesForUpdate(upd);
    const itemEstimatedBytes = resolvePatchSizeBytes({
      maxDownloadSizeBytes: item.estimatedSizeBytes,
      catalogUpdate: upd,
    });
    if (isSuspiciousWuaEstimateBytes(rawCatBytes)) {
      notes.push(
        `Ignored unrealistic WUA size (${formatByteSize(rawCatBytes)}) reported for ${upd.externalId}; verifying actual download size directly.`
      );
    } else if (isLargePatchBytes(itemEstimatedBytes)) {
      notes.push(
        `Large package alert (> 1 GB): ${upd.externalId} is estimated at ${formatByteSize(itemEstimatedBytes)}.`
      );
    }
    const willAttemptDownload =
      Boolean(upd.downloadUrl?.trim()) ||
      (!options?.skipNetworkLookups && Boolean(extractKbNumber(upd)));

    if (willAttemptDownload) {
      if (!batchSpaceChecked) {
        batchSpaceChecked = true;
        const remainingEstimatedBytes = manifest.slice(idx).reduce((sum, m) => {
          if (m.stagedFile) return sum;
          const u = db.updates.find((cand) => cand.id === m.updateId);
          if (!u || isLinuxOnlyUpdate(u)) return sum;
          const est = resolvePatchSizeBytes({ maxDownloadSizeBytes: m.estimatedSizeBytes, catalogUpdate: u });
          return sum + est;
        }, 0);
        assertSufficientDiskSpace(
          repoDir,
          remainingEstimatedBytes > 0 ? remainingEstimatedBytes : itemEstimatedBytes,
          `${total} required update(s)`,
          options?.getFreeBytes
        );
      } else {
        assertSufficientDiskSpace(
          targetDir,
          itemEstimatedBytes,
          upd.externalId,
          options?.getFreeBytes
        );
      }
    }

    options?.onProgress?.({
      phase: 'downloading',
      current: idx,
      total,
      externalId: upd.externalId,
      label: `Downloading ${upd.externalId} (${idx + 1}/${total})…`,
    });

    const affectedAssetIds = new Set(
      db.assetUpdates.filter((au) => au.updateId === upd.id).map((au) => au.assetId)
    );
    const affectedAssets = db.assets.filter((a) => affectedAssetIds.has(a.id));

    if (upd.downloadUrl?.trim()) {
      const expectedSha = upd.expectedSha256?.trim().toLowerCase() || undefined;
      let dlSuccess = false;
      let lastErr = '';
      for (let attempt = 1; attempt <= WORKFLOW_LIMITS.MAX_DOWNLOAD_RETRIES; attempt++) {
        if (options?.signal?.aborted) {
          stopped = true;
          break;
        }
        try {
          const dl = await urlFn(upd.downloadUrl.trim(), targetDir, {
            expectedSha256: expectedSha,
            estimatedBytes: itemEstimatedBytes,
            requireAllowedExtension: true,
            label: `${upd.externalId} vendor URL (attempt ${attempt}/${WORKFLOW_LIMITS.MAX_DOWNLOAD_RETRIES})`,
            getFreeBytes: options?.getFreeBytes,
            signal: options?.signal,
          });
          if (expectedSha && dl.sha256.toLowerCase() !== expectedSha) {
            quarantinePatchFile(db, repoDir, dl.filePath, {
              updateId: upd.id,
              externalId: upd.externalId,
              filename: dl.filename,
              expectedSha256: expectedSha,
              actualSha256: dl.sha256,
              reason: `Downloaded SHA-256 mismatch on attempt ${attempt}/${WORKFLOW_LIMITS.MAX_DOWNLOAD_RETRIES}`,
              attempts: attempt,
              terminalFailure: attempt >= WORKFLOW_LIMITS.MAX_DOWNLOAD_RETRIES,
            });
            quarantinedIds.push(upd.externalId);
            lastErr = `SHA-256 mismatch (expected ${expectedSha.slice(0, 12)}..., got ${dl.sha256.slice(0, 12)}...)`;
            continue;
          }
          recordStagedArtifact(db, upd, folderRel, {
            filename: sanitizePatchFilename(dl.filename),
            filePath: dl.filePath,
            sizeBytes: dl.sizeBytes,
            sha256: dl.sha256,
            sourceType: 'HTTPS Fetch',
            sourceUrl: dl.finalUrl,
          });
          options?.onCheckpoint?.();
          downloadedCount++;
          dlSuccess = true;
          notes.push(
            `Downloaded ${dl.filename} for ${upd.externalId} into ${folderRel || 'repository root'} from saved vendor HTTPS URL (attempt ${attempt}).`
          );
          options?.onProgress?.({
            phase: 'downloading',
            current: idx + 1,
            total,
            externalId: upd.externalId,
            label: `Downloaded ${dl.filename} (${idx + 1}/${total})`,
          });
          break;
        } catch (err) {
          if (options?.signal?.aborted) {
            stopped = true;
            notes.push('Patch collection stopped by operator.');
            break;
          }
          lastErr = err instanceof Error ? err.message : 'failed';
          if (attempt >= WORKFLOW_LIMITS.MAX_DOWNLOAD_RETRIES) {
            quarantinePatchFile(db, repoDir, null, {
              updateId: upd.id,
              externalId: upd.externalId,
              filename: `${upd.externalId}.download-failed`,
              expectedSha256: expectedSha ?? null,
              actualSha256: null,
              reason: `Download failed after ${WORKFLOW_LIMITS.MAX_DOWNLOAD_RETRIES} attempts: ${lastErr}`,
              attempts: attempt,
              terminalFailure: true,
            });
            options?.onCheckpoint?.();
          }
        }
      }
      if (dlSuccess) continue;
      if (!stopped) {
        downloadFailedIds.push(upd.externalId);
        notes.push(
          `Download failed for ${upd.externalId} after ${WORKFLOW_LIMITS.MAX_DOWNLOAD_RETRIES} attempt(s): ${lastErr}`
        );
        options?.onProgress?.({
          phase: 'downloading',
          current: idx + 1,
          total,
          externalId: upd.externalId,
          label: `Download failed for ${upd.externalId} (retry limit reached)`,
        });
        continue;
      }
    }

    const kbCode = extractKbNumber(upd);
    if (kbCode && !options?.skipNetworkLookups) {
      const catRes = await catalogFn(kbCode, targetDir, affectedAssets, {
        requireKbMatch: true,
        signal: options?.signal,
      });
      if (options?.signal?.aborted) {
        stopped = true;
        notes.push('Patch collection stopped by operator.');
        break;
      }
      if (catRes.ok && catRes.downloaded) {
        recordStagedArtifact(db, upd, folderRel, {
          filename: sanitizePatchFilename(catRes.downloaded.filename),
          filePath: catRes.downloaded.filePath,
          sizeBytes: catRes.downloaded.sizeBytes,
          sha256: catRes.downloaded.sha256,
          sourceType: 'MS Update Catalog',
          sourceUrl: catRes.downloaded.finalUrl,
        });
        options?.onCheckpoint?.();
        downloadedCount++;
        notes.push(
          `Downloaded ${catRes.downloaded.filename} for ${upd.externalId} (${catRes.matchedTitle || kbCode}) from Microsoft Update Catalog.`
        );
        options?.onProgress?.({
          phase: 'downloading',
          current: idx + 1,
          total,
          externalId: upd.externalId,
          label: `Downloaded ${catRes.downloaded.filename} (${idx + 1}/${total})`,
        });
        continue;
      }
      notes.push(catRes.reason || `Could not auto-download ${kbCode} from Microsoft Update Catalog.`);
    }

    awaitingManualIds.push(upd.externalId);
    options?.onProgress?.({
      phase: 'downloading',
      current: idx + 1,
      total,
      externalId: upd.externalId,
      label: `No auto-download available for ${upd.externalId} (${idx + 1}/${total})`,
    });
  }

  options?.onProgress?.({
    phase: 'done',
    current: total,
    total,
    label: stopped
      ? `Stopped (${downloadedCount} downloaded, ${alreadyStagedCount} already stored)`
      : `Finished (${downloadedCount} downloaded, ${alreadyStagedCount} already stored)`,
  });

  return {
    repoPath: repoDir,
    requiredCount: manifest.length,
    alreadyStagedCount,
    downloadedCount,
    createdFoldersCount,
    skippedLinuxCount,
    skippedLinuxIds,
    folderPaths,
    awaitingManualIds,
    quarantinedIds,
    downloadFailedIds,
    stopped,
    notes,
  };
}
