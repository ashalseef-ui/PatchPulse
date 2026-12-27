import https from 'node:https';
import net from 'node:net';
import path from 'node:path';
import { parseCatalogSizeTextToBytes } from '../../shared/patchRepoUtils.ts';
import type { Asset, UpdateItem } from '../../shared/types/index.ts';
import {
  isAllowedMicrosoftDownloadHost,
  PATCH_FEED_URLS,
} from '../../shared/update-sources/index.ts';
import {
  isAllowedInstallerExtension,
  streamHttpsDownloadResumable,
  type StreamedDownloadResult,
  type StreamHttpsDownloadOptions,
} from './resumableDownload.ts';
import { pinnedHttpsFetch, validateAndResolveSafeHttpsUrl } from '../security/safeHttps.ts';

export { isAllowedMicrosoftDownloadHost };
export type { StreamedDownloadResult, StreamHttpsDownloadOptions };

// Alert at >1 GB (LARGE_PATCH_ALERT_BYTES), but do not block legitimate larger updates; 5 GB prevents runaway transfers.
const MAX_AUTO_DOWNLOAD_BYTES = 5 * 1024 * 1024 * 1024;
const MAX_REDIRECT_HOPS = 4;
const LINUX_OS_TOKENS = [
  'ubuntu', 'debian', 'rhel', 'red hat', 'centos', 'rocky linux', 'almalinux', 'suse', 'opensuse',
  'sles', 'fedora', 'alpine linux', 'arch linux', 'amazon linux', 'oracle linux', 'linux kernel',
];

interface CatalogCandidate {
  uid: string;
  title: string;
  products: string;
  classification: string;
  sizeText: string;
  score: number;
}

export interface CatalogDownloadOutcome {
  ok: boolean;
  query: string;
  matchedTitle?: string;
  downloaded?: StreamedDownloadResult;
  reason?: string;
}

export function extractKbNumber(upd: Pick<UpdateItem, 'externalId' | 'bulletinId' | 'title'>): string | null {
  for (const field of [upd.externalId, upd.bulletinId, upd.title]) {
    const match = field?.match(/\b(KB\d{4,8})\b/i);
    if (match?.[1]) return match[1].toUpperCase();
  }
  return null;
}

export function isLinuxOnlyUpdate(upd: UpdateItem): boolean {
  if (upd.downloadUrl?.trim() || extractKbNumber(upd) || upd.source === 'Microsoft MSRC Live') return false;
  const joined = `${upd.vendor} ${upd.title} ${upd.affectedProducts.join(' ')}`.toLowerCase();
  if (upd.source === 'OS Package Repo' && !joined.includes('windows')) return true;
  if (upd.updateType === 'OS Patch') {
    return LINUX_OS_TOKENS.some((tok) => joined.includes(tok)) && !joined.includes('windows');
  }
  return false;
}

const stripHtmlTags = (raw: string) =>
  raw
    .replace(/<[^>]+>/g, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&nbsp;/gi, ' ')
    .replace(/\s+/g, ' ')
    .trim();

function buildWindowsPreferenceTokens(affectedAssets: Asset[]) {
  let x64Count = 0;
  let arm64Count = 0;
  let x86Count = 0;
  const osHintSet = new Set<string>();

  for (const a of affectedAssets) {
    const osText = `${a.osOrFirmwareVersion || ''}`.toLowerCase();
    if (!osText.includes('windows')) continue;
    const arch = `${a.hardware?.architecture || ''} ${osText}`.toLowerCase();
    if (arch.includes('arm64') || arch.includes('aarch64')) arm64Count++;
    else if (arch.includes('x86') && !arch.includes('x86_64') && !arch.includes('64')) x86Count++;
    else x64Count++;

    for (const srv of ['server 2025', 'server 2022', 'server 2019', 'server 2016']) {
      if (osText.includes(srv)) {
        osHintSet.add(srv);
        break;
      }
    }
    if (osText.includes('windows 11')) {
      osHintSet.add('windows 11');
      const ver = osText.match(/\b(2[1-9]h[12])\b/)?.[1];
      if (ver) osHintSet.add(ver);
    } else if (osText.includes('windows 10')) {
      osHintSet.add('windows 10');
      const ver = osText.match(/\b(2[0-9]h[12]|190[39]|1809)\b/)?.[1];
      if (ver) osHintSet.add(ver);
    }
  }

  return {
    preferArm64: arm64Count > 0 && arm64Count > x64Count,
    preferX86: x86Count > 0 && x86Count > x64Count && arm64Count === 0,
    osHints: Array.from(osHintSet),
  };
}

export function parseCatalogSearchResults(
  html: string,
  query: string,
  affectedAssets: Asset[] = [],
  options?: { requireKbMatch?: boolean }
): CatalogCandidate[] {
  const rowRegex = /<tr[^>]*id="([0-9a-fA-F-]{36}_R\d+)"[^>]*>([\s\S]*?)<\/tr>/gi;
  const prefs = buildWindowsPreferenceTokens(affectedAssets);
  const queryUpper = query.trim().toUpperCase();
  const isKbQuery = /^KB\d{4,8}$/.test(queryUpper);
  const requireKb = options?.requireKbMatch ?? isKbQuery;

  const candidates: CatalogCandidate[] = [];
  let rowMatch: RegExpExecArray | null;
  while ((rowMatch = rowRegex.exec(html)) !== null) {
    const uid = rowMatch[1].split('_')[0].toLowerCase();
    const cells = Array.from(rowMatch[2].matchAll(/<td[^>]*>([\s\S]*?)<\/td>/gi)).map((m) => stripHtmlTags(m[1]));
    if (cells.length < 3) continue;

    const title = cells[1] || '';
    const products = cells[2] || '';
    const classification = cells[3] || '';
    const sizeText = cells[5] || cells[6] || '';
    if (!title || (requireKb && !title.toUpperCase().includes(queryUpper))) continue;

    const titleLower = title.toLowerCase();
    let score = 0;
    if (isKbQuery && title.toUpperCase().includes(queryUpper)) score += 40;
    if (titleLower.includes('cumulative update')) score += 12;
    if (titleLower.includes('security update')) score += 10;
    if (titleLower.includes('dynamic update')) score -= 25;
    if (titleLower.includes('setup dynamic')) score -= 25;
    if (titleLower.includes('preview')) score -= 12;

    if (prefs.preferArm64) score += titleLower.includes('arm64') ? 20 : titleLower.includes('x64') ? -10 : 0;
    else if (prefs.preferX86) score += titleLower.includes('x86') ? 20 : titleLower.includes('x64') ? -10 : 0;
    else score += titleLower.includes('x64') ? 20 : titleLower.includes('arm64') || titleLower.includes('x86') ? -10 : 0;

    for (const hint of prefs.osHints) {
      if (titleLower.includes(hint) || products.toLowerCase().includes(hint)) {
        score += hint.match(/^2[0-9]h[12]$/) ? 18 : 14;
      }
    }
    candidates.push({ uid, title, products, classification, sizeText, score });
  }
  return candidates.sort((a, b) => b.score - a.score);
}

export function parseCatalogDownloadUrls(html: string): string[] {
  const unescapedHtml = html
    .replace(/\\u002f/gi, '/')
    .replace(/\\x2f/gi, '/')
    .replace(/\\\//g, '/')
    .replace(/\\u0026/gi, '&')
    .replace(/\\x26/gi, '&')
    .replace(/\\u003d/gi, '=')
    .replace(/&amp;/gi, '&');
  const urls = new Set<string>();
  const urlRegex = /https?:\/\/[^\s"'<>\\]+/gi;
  let match: RegExpExecArray | null;
  while ((match = urlRegex.exec(unescapedHtml)) !== null) {
    try {
      const cleanedUrl = match[0].replace(/[),.;'"]+$/, '');
      const parsed = new URL(cleanedUrl.replace(/^http:\/\//i, 'https://'));
      if (parsed.protocol === 'https:' && isAllowedMicrosoftDownloadHost(parsed.hostname) && isAllowedInstallerExtension(parsed.pathname)) {
        urls.add(parsed.toString());
      }
    } catch {
      // skip invalid URL
    }
  }
  const rank = (ext: string) => (ext === '.msu' ? 0 : ext === '.msi' ? 1 : ext === '.exe' ? 2 : ext === '.cab' ? 3 : 4);
  return Array.from(urls).sort((a, b) => rank(path.extname(new URL(a).pathname).toLowerCase()) - rank(path.extname(new URL(b).pathname).toLowerCase()));
}

const stripIpv6Brackets = (h: string) => (h.startsWith('[') && h.endsWith(']') ? h.slice(1, -1) : h);

export async function streamHttpsDownloadToDisk(
  rawUrl: string,
  destDir: string,
  opts: StreamHttpsDownloadOptions = {}
): Promise<StreamedDownloadResult> {
  return streamHttpsDownloadResumable(rawUrl, destDir, opts);
}

export interface RemoteSizeProbeResult {
  ok: boolean;
  sizeBytes: number;
  contentType?: string;
  finalUrl?: string;
  error?: string;
}

/**
 * Verify remote file size via HTTPS HEAD before downloading (SSRF-safe, pinned DNS, redirect-limited).
 */
export async function probeRemotePackageSize(
  rawUrl: string,
  opts: {
    timeoutMs?: number;
    allowedHostCheck?: (hostname: string) => boolean;
    label?: string;
  } = {}
): Promise<RemoteSizeProbeResult> {
  const timeoutMs = opts.timeoutMs ?? 5000;
  const label = opts.label || 'Patch Vendor URL';
  let currentUrl = rawUrl.trim();

  for (let hop = 0; hop <= MAX_REDIRECT_HOPS; hop++) {
    try {
      const { url: parsedUrl, address: pinnedAddress, family: pinnedFamily } =
        await validateAndResolveSafeHttpsUrl(currentUrl, label);
      if (opts.allowedHostCheck && !opts.allowedHostCheck(parsedUrl.hostname)) {
        return { ok: false, sizeBytes: 0, error: `${label} host is not in allowed domains.` };
      }
      const address = parsedUrl.toString();
      const hostname = stripIpv6Brackets(parsedUrl.hostname);

      const hopResult = await new Promise<{ redirectUrl: string } | RemoteSizeProbeResult>((resolve) => {
        let settled = false;
        const done = (val: { redirectUrl: string } | RemoteSizeProbeResult) => {
          if (settled) return;
          settled = true;
          resolve(val);
        };

        const req = https.request(
          {
            protocol: 'https:',
            hostname,
            port: parsedUrl.port ? Number(parsedUrl.port) : 443,
            path: `${parsedUrl.pathname}${parsedUrl.search}`,
            method: 'HEAD',
            headers: { 'User-Agent': 'PatchPulse-Windows-RepoCollector/1.0', Accept: '*/*' },
            servername: net.isIP(hostname) ? undefined : hostname,
            lookup: (_host, lOpts, cb) => {
              if (typeof lOpts === 'object' && lOpts !== null && lOpts.all) {
                cb(null, [{ address: pinnedAddress, family: pinnedFamily }]);
              } else {
                cb(null, pinnedAddress, pinnedFamily);
              }
            },
          },
          (res) => {
            const status = res.statusCode || 0;
            res.resume();
            if (status >= 300 && status < 400 && res.headers.location) {
              try {
                done({ redirectUrl: new URL(res.headers.location, address).toString() });
              } catch {
                done({ ok: false, sizeBytes: 0, error: 'Invalid redirect URL.' });
              }
              return;
            }
            if (status < 200 || status >= 300) {
              done({ ok: false, sizeBytes: 0, error: `HTTP ${status}` });
              return;
            }
            const contentType = String(res.headers['content-type'] || '').toLowerCase();
            if (contentType.includes('text/html')) {
              done({ ok: false, sizeBytes: 0, contentType, error: 'Returned HTML page instead of installer file.' });
              return;
            }
            const len = Number(res.headers['content-length'] || '0');
            if (Number.isFinite(len) && len > 0) {
              done({ ok: true, sizeBytes: Math.round(len), contentType, finalUrl: address });
              return;
            }
            done({ ok: false, sizeBytes: 0, contentType, finalUrl: address, error: 'Server did not return Content-Length.' });
          }
        );

        req.setTimeout(timeoutMs, () => {
          req.destroy();
          done({ ok: false, sizeBytes: 0, error: 'Size check timed out.' });
        });
        req.on('error', (err) => {
          done({ ok: false, sizeBytes: 0, error: err instanceof Error ? err.message : 'Network error.' });
        });
        req.end();
      });

      if ('redirectUrl' in hopResult) {
        if (hop === MAX_REDIRECT_HOPS) {
          return { ok: false, sizeBytes: 0, error: 'Too many redirects during size check.' };
        }
        currentUrl = hopResult.redirectUrl;
        continue;
      }
      return hopResult;
    } catch (err) {
      return { ok: false, sizeBytes: 0, error: err instanceof Error ? err.message : 'URL validation failed.' };
    }
  }
  return { ok: false, sizeBytes: 0, error: 'Size verification failed.' };
}

/**
 * Look up the standalone package size listed on Microsoft Update Catalog for a Windows OS KB query.
 */
export async function probeMsCatalogPackageSize(
  query: string,
  affectedAssets: Asset[] = [],
  options?: {
    requireKbMatch?: boolean;
    timeoutMs?: number;
    fetchFn?: typeof pinnedHttpsFetch;
  }
): Promise<{ ok: boolean; sizeBytes: number; matchedTitle?: string; sizeText?: string }> {
  const trimmedQuery = query.trim();
  if (!trimmedQuery || trimmedQuery.length < 3) return { ok: false, sizeBytes: 0 };
  const fetchImpl = options?.fetchFn ?? pinnedHttpsFetch;
  try {
    const searchRes = await fetchImpl(
      PATCH_FEED_URLS.msCatalogSearchUrl(trimmedQuery),
      {
        method: 'GET',
        headers: { 'User-Agent': 'PatchPulse-Windows-RepoCollector/1.0', Accept: 'text/html' },
        timeoutMs: options?.timeoutMs ?? 6000,
        maxBytes: 2 * 1024 * 1024,
      },
      'Microsoft Update Catalog'
    );
    if (searchRes.status < 200 || searchRes.status >= 300) return { ok: false, sizeBytes: 0 };
    const candidates = parseCatalogSearchResults(searchRes.body.toString('utf8'), trimmedQuery, affectedAssets, {
      requireKbMatch: options?.requireKbMatch,
    });
    const best = candidates.find((c) => parseCatalogSizeTextToBytes(c.sizeText) > 0);
    if (!best) return { ok: false, sizeBytes: 0 };
    return {
      ok: true,
      sizeBytes: parseCatalogSizeTextToBytes(best.sizeText),
      matchedTitle: best.title,
      sizeText: best.sizeText,
    };
  } catch {
    return { ok: false, sizeBytes: 0 };
  }
}

export async function resolveAndDownloadFromMsCatalog(
  query: string,
  destDir: string,
  affectedAssets: Asset[],
  options?: {
    requireKbMatch?: boolean;
    timeoutMs?: number;
    signal?: AbortSignal;
    fetchFn?: typeof pinnedHttpsFetch;
    streamDownloadFn?: typeof streamHttpsDownloadToDisk;
  }
): Promise<CatalogDownloadOutcome> {
  const trimmedQuery = query.trim();
  if (!trimmedQuery || trimmedQuery.length < 3) {
    return { ok: false, query: trimmedQuery, reason: 'Query too short for Microsoft Update Catalog.' };
  }

  const fetchImpl = options?.fetchFn ?? pinnedHttpsFetch;
  const streamDownloadImpl = options?.streamDownloadFn ?? streamHttpsDownloadToDisk;

  let searchHtml = '';
  try {
    const searchRes = await fetchImpl(
      PATCH_FEED_URLS.msCatalogSearchUrl(trimmedQuery),
      { method: 'GET', headers: { 'User-Agent': 'PatchPulse-Windows-RepoCollector/1.0', Accept: 'text/html' }, timeoutMs: options?.timeoutMs ?? 10000, maxBytes: 2 * 1024 * 1024 },
      'Microsoft Update Catalog'
    );
    if (searchRes.status < 200 || searchRes.status >= 300) {
      return { ok: false, query: trimmedQuery, reason: `Microsoft Update Catalog search returned HTTP ${searchRes.status}.` };
    }
    searchHtml = searchRes.body.toString('utf8');
  } catch (err) {
    return { ok: false, query: trimmedQuery, reason: `Microsoft Update Catalog unreachable: ${err instanceof Error ? err.message : 'network error'}` };
  }

  const candidates = parseCatalogSearchResults(searchHtml, trimmedQuery, affectedAssets, { requireKbMatch: options?.requireKbMatch });
  if (candidates.length === 0) {
    return { ok: false, query: trimmedQuery, reason: `No matching Windows package found on Microsoft Update Catalog for "${trimmedQuery}".` };
  }

  let lastMatchedTitle: string | undefined = candidates[0]?.title;
  let lastReason = `Failed to download "${candidates[0]?.title}" from Microsoft Update Catalog.`;

  for (const candidate of candidates.slice(0, 3)) {
    if (options?.signal?.aborted) {
      return { ok: false, query: trimmedQuery, matchedTitle: lastMatchedTitle, reason: 'Download stopped by user.' };
    }
    lastMatchedTitle = candidate.title;
    const formBody = `updateIDs=${encodeURIComponent(JSON.stringify([{ size: 0, languages: '', uidInfo: candidate.uid, updateID: candidate.uid }]))}`;

    let dialogHtml = '';
    try {
      const dialogRes = await fetchImpl(
        PATCH_FEED_URLS.msCatalogDownloadDialogUrl,
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
            'Content-Length': String(Buffer.byteLength(formBody, 'utf8')),
            'User-Agent': 'PatchPulse-Windows-RepoCollector/1.0',
          },
          body: formBody,
          timeoutMs: options?.timeoutMs ?? 10000,
          maxBytes: 512 * 1024,
        },
        'Microsoft Update Catalog Download Dialog'
      );
      if (dialogRes.status < 200 || dialogRes.status >= 300) {
        lastReason = `Microsoft Update Catalog download dialog returned HTTP ${dialogRes.status}.`;
        continue;
      }
      dialogHtml = dialogRes.body.toString('utf8');
    } catch (err) {
      lastReason = `Failed to retrieve download link from Microsoft Update Catalog: ${err instanceof Error ? err.message : 'network error'}`;
      continue;
    }

    const downloadUrls = parseCatalogDownloadUrls(dialogHtml);
    if (downloadUrls.length === 0) {
      lastReason = `Matched "${candidate.title}" on Microsoft Update Catalog, but no direct .msu/.cab link was returned.`;
      continue;
    }

    for (const candidateUrl of downloadUrls.slice(0, 2)) {
      if (options?.signal?.aborted) {
        return { ok: false, query: trimmedQuery, matchedTitle: lastMatchedTitle, reason: 'Download stopped by user.' };
      }
      try {
        const downloaded = await streamDownloadImpl(candidateUrl, destDir, {
          allowedHostCheck: isAllowedMicrosoftDownloadHost,
          requireAllowedExtension: true,
          maxBytes: MAX_AUTO_DOWNLOAD_BYTES,
          timeoutMs: 120000,
          label: 'Microsoft Update Catalog CDN',
          signal: options?.signal,
        });
        return { ok: true, query: trimmedQuery, matchedTitle: candidate.title, downloaded };
      } catch (err) {
        if (options?.signal?.aborted) {
          return { ok: false, query: trimmedQuery, matchedTitle: lastMatchedTitle, reason: 'Download stopped by user.' };
        }
        lastReason = err instanceof Error ? err.message : 'Download from Microsoft CDN failed.';
      }
    }
  }

  return { ok: false, query: trimmedQuery, matchedTitle: lastMatchedTitle, reason: lastReason };
}
