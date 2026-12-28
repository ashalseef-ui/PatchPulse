import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type {
  PatchPulseDatabase,
  StagedPatchFile,
} from '../../shared/types/index.ts';
import { resolvePatchSizeBytes } from '../../shared/patchRepoUtils.ts';
import { matchUpdateForFilename, recordStagedArtifact } from './manifest.ts';
import {
  assertSufficientDiskSpace,
  ensurePatchRepoDir,
  ensureSafeRepoSubdir,
  getUpdateFolderRelativePath,
  isUpdateFolderOrganizationEnabled,
  replaceFileSafe,
  resolveSafeRepoFile,
  resolveSafeRepoRelativeFile,
  sanitizePatchFilename,
} from './paths.ts';
import { streamHttpsDownloadToDisk } from './windowsDownloader.ts';

export function stagePatchBuffer(
  db: PatchPulseDatabase,
  rawFilename: string,
  buffer: Buffer,
  updateId: string | null,
  sourceType: StagedPatchFile['sourceType'],
  sourceUrl?: string | null,
  expectedSha256?: string,
  tenantId?: string
): StagedPatchFile {
  const repoDir = ensurePatchRepoDir(db.settings.localPatchRepoPath, tenantId);
  const safeName = sanitizePatchFilename(rawFilename);
  const useFolders = isUpdateFolderOrganizationEnabled(db);
  let linkedUpdate = updateId ? db.updates.find((u) => u.id === updateId) ?? null : null;
  if (!linkedUpdate && useFolders) linkedUpdate = matchUpdateForFilename(safeName, db.updates, new Map());

  const folderName = useFolders ? getUpdateFolderRelativePath(linkedUpdate) : '';
  if (folderName) ensureSafeRepoSubdir(repoDir, folderName);
  const targetPath = folderName
    ? resolveSafeRepoRelativeFile(repoDir, `${folderName}/${safeName}`)
    : resolveSafeRepoFile(repoDir, safeName);

  const actualSha = crypto.createHash('sha256').update(buffer).digest('hex');
  if (expectedSha256?.trim() && actualSha !== expectedSha256.trim().toLowerCase()) {
    throw new Error(
      `SHA-256 verification failed for ${safeName} (expected ${expectedSha256.trim().slice(0, 12)}..., got ${actualSha.slice(0, 12)}...).`
    );
  }
  assertSufficientDiskSpace(path.dirname(targetPath), buffer.byteLength, safeName);
  fs.writeFileSync(targetPath, buffer);
  return recordStagedArtifact(db, linkedUpdate, folderName, {
    filename: safeName,
    filePath: targetPath,
    sizeBytes: buffer.byteLength,
    sha256: actualSha,
    sourceType,
    sourceUrl,
  });
}

export async function downloadPatchFromVerifiedUrl(
  db: PatchPulseDatabase,
  rawUrl: string,
  updateId: string | null,
  customFilename?: string,
  expectedSha256?: string,
  tenantId?: string,
  opts?: { getFreeBytes?: (dir: string) => number | null; signal?: AbortSignal }
): Promise<StagedPatchFile> {
  const repoDir = ensurePatchRepoDir(db.settings.localPatchRepoPath, tenantId);
  const useFolders = isUpdateFolderOrganizationEnabled(db);
  let linkedUpdate = updateId ? db.updates.find((u) => u.id === updateId) ?? null : null;
  const prelimFolder = useFolders && linkedUpdate ? getUpdateFolderRelativePath(linkedUpdate) : '';
  const targetDir = prelimFolder ? ensureSafeRepoSubdir(repoDir, prelimFolder) : repoDir;
  const estimatedBytes = linkedUpdate ? resolvePatchSizeBytes({ catalogUpdate: linkedUpdate }) : 0;

  const dl = await streamHttpsDownloadToDisk(rawUrl, targetDir, {
    customFilename,
    expectedSha256,
    estimatedBytes,
    label: 'Patch Vendor URL',
    getFreeBytes: opts?.getFreeBytes,
    signal: opts?.signal,
  });
  const safeName = sanitizePatchFilename(dl.filename);
  if (!linkedUpdate && useFolders) linkedUpdate = matchUpdateForFilename(safeName, db.updates, new Map());

  const finalFolder = useFolders ? getUpdateFolderRelativePath(linkedUpdate) : '';
  let finalPath = dl.filePath;
  if (finalFolder !== prelimFolder || safeName !== dl.filename) {
    const destDir = finalFolder ? ensureSafeRepoSubdir(repoDir, finalFolder) : repoDir;
    const nextPath = finalFolder
      ? resolveSafeRepoRelativeFile(repoDir, `${finalFolder}/${safeName}`)
      : resolveSafeRepoFile(repoDir, safeName);
    if (nextPath !== dl.filePath) {
      fs.mkdirSync(destDir, { recursive: true });
      replaceFileSafe(dl.filePath, nextPath);
      finalPath = nextPath;
    }
  }
  return recordStagedArtifact(db, linkedUpdate, finalFolder, {
    filename: safeName,
    filePath: finalPath,
    sizeBytes: dl.sizeBytes,
    sha256: dl.sha256,
    sourceType: 'HTTPS Fetch',
    sourceUrl: dl.finalUrl,
  });
}
