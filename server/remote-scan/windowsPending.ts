import os from 'node:os';
import { sanitizeWuaDownloadSizeBytes } from '../../shared/patchRepoUtils.ts';
import type {
  Asset,
  AssetPendingUpdate,
} from '../../shared/types/index.ts';
import { extractKbId } from '../../shared/uninstall.ts';
import { preflightTargetConnectivity } from '../adapters/probes.ts';
import {
  cleanStr,
  parseJsonSafe,
  runPowerShellWithFallback,
} from '../inventory/helpers.ts';
import {
  buildWinRmConnectionConfig,
  buildWinRmTlsOptionsPs,
  extractPrimaryTargetHost,
  formatFriendlyWindowsScanError,
  isSafeRemoteHost,
  type RemotePendingUpdatesPayload,
  type VaultedCredentialContext,
} from './context.ts';
import { isWindowsAssetForAgentlessScan } from './windowsInventory.ts';

export interface RawWuaUpdateItem {
  title?: string | null;
  updateId?: string | null;
  revisionNumber?: number | null;
  maxDownloadSizeBytes?: number | null;
  minDownloadSizeBytes?: number | null;
  type?: number | null;
  kbIds?: string[] | null;
  severity?: string | null;
  categories?: string[] | null;
  rebootRequired?: boolean | null;
  driverVerDate?: string | null;
  driverClass?: string | null;
  driverModel?: string | null;
}

export interface RawPendingUpdatesPayload {
  ok?: boolean;
  transport?: string | null;
  wua?: RawWuaUpdateItem[] | null;
  wuaError?: string | null;
  wuaCached?: boolean | null;
  rebootPending?: boolean | null;
  error?: string | null;
}

export function normalizeRawWindowsPendingUpdates(
  rawItems: RawWuaUpdateItem[] | null | undefined
): AssetPendingUpdate[] {
  if (!Array.isArray(rawItems) || rawItems.length === 0) return [];
  const out: AssetPendingUpdate[] = [];
  const seen = new Set<string>();

  for (const item of rawItems) {
    const title = cleanStr(item?.title);
    if (!title) continue;
    const categories = Array.isArray(item.categories)
      ? item.categories.map((c) => cleanStr(c)).filter(Boolean)
      : [];
    const catJoined = categories.join(' ');
    const kbCandidate =
      (Array.isArray(item.kbIds)
        ? item.kbIds
            .map((k) => (cleanStr(k) || '').replace(/^KB/i, ''))
            .find((k) => /^\d{5,8}$/.test(k))
        : undefined) || '';
    const kbId = kbCandidate ? `KB${kbCandidate}` : extractKbId(title) || null;

    const isNonOsUpdate =
      item.type === 2 ||
      /\b(bios|uefi|firmware)\b/i.test(`${catJoined} ${title}`) ||
      /\bdriver(s)?\b/i.test(catJoined) ||
      Boolean(cleanStr(item.driverClass) || cleanStr(item.driverModel));
    if (isNonOsUpdate) continue;

    const category = 'OS Patch' as const;

    const sourceUpdateId = cleanStr(item.updateId) || null;
    const rawRev = Number(item.revisionNumber);
    const revisionNumber =
      sourceUpdateId && Number.isFinite(rawRev) && rawRev >= 0 ? Math.trunc(rawRev) : null;
    // WUA IUpdate.MaxDownloadSize inflates Express/UUP cumulative updates to 100 GB+ (all optional
    // languages/deltas combined). Prefer MinDownloadSize when MaxDownloadSize is implausible, and
    // drop any unverified estimate above MAX_PLAUSIBLE_WUA_SIZE_BYTES (1 GB).
    const rawMaxSize = Number(item.maxDownloadSizeBytes);
    const rawMinSize = Number(item.minDownloadSizeBytes);
    const maxDownloadSizeBytes =
      sanitizeWuaDownloadSizeBytes(rawMaxSize) ??
      sanitizeWuaDownloadSizeBytes(rawMinSize);

    const id = sourceUpdateId
      ? revisionNumber !== null && revisionNumber > 0
        ? `wua-${sourceUpdateId.toLowerCase()}-r${revisionNumber}`
        : `wua-${sourceUpdateId.toLowerCase()}`
      : `wua-${title.toLowerCase().replace(/[^a-z0-9]+/g, '-').slice(0, 64)}-${(kbId || '').toLowerCase()}`;
    const dedupeKey = sourceUpdateId
      ? `uid::${sourceUpdateId.toLowerCase()}::${revisionNumber ?? 0}`
      : `${category}|${kbId || ''}|${title.toLowerCase()}`;
    if (seen.has(id) || seen.has(dedupeKey)) continue;
    seen.add(id);
    seen.add(dedupeKey);

    const severity = cleanStr(item.severity) || null;

    out.push({
      id,
      category,
      title,
      currentVersion: null,
      availableVersion: null,
      kbId,
      severity,
      source: 'Windows Update',
      rebootRequired: Boolean(item.rebootRequired),
      sourceUpdateId,
      revisionNumber,
      maxDownloadSizeBytes,
    });
  }

  return out;
}

export function finalizePendingUpdatesPayload(
  parsed: Pick<RawPendingUpdatesPayload, 'wua' | 'wuaError' | 'wuaCached' | 'rebootPending'>,
  targetHost: string,
  hasCredentials: boolean,
  scannedAt: string
): RemotePendingUpdatesPayload {
  const wuaItems = normalizeRawWindowsPendingUpdates(parsed.wua);
  const rebootPending = Boolean(parsed.rebootPending);
  const wuaSucceeded = !parsed.wuaError;
  const notes: string[] = [];

  if (rebootPending) {
    notes.push(
      wuaItems.length === 0
        ? `Reboot pending on ${targetHost} — Windows Update may not list recently uninstalled updates until the device restarts.`
        : `Reboot pending on ${targetHost}.`
    );
  }
  if (parsed.wuaCached && wuaSucceeded) {
    notes.push(`Using cached local Windows Update scan on ${targetHost} (online check was unavailable).`);
  }
  if (parsed.wuaError) {
    notes.push(
      /access is denied|unauthorized|0x80070005/i.test(parsed.wuaError)
        ? hasCredentials
          ? `Windows Update access denied on ${targetHost}.`
          : `Windows Update check needs login credentials for ${targetHost}.`
        : `Windows Update: ${parsed.wuaError}`
    );
  }
  return {
    items: wuaItems,
    scannedAt,
    note: notes.length > 0 ? notes.join(' · ') : null,
    wuaSucceeded,
    rebootPending,
  };
}

export function buildPendingUpdatesPowerShellScript(): string {
  return (
    String.raw`
$ErrorActionPreference='Stop'
$in=[Console]::In.ReadToEnd()|ConvertFrom-Json
function Short-Err($m){if(-not $m){return 'unknown'};$s=($m -replace '[\r\n\s]+',' ').Trim();if($s.Length -gt 240){return $s.Substring(0,240)};return $s}
function Search-WuaSession($ses){
$w=@();$wErr=$null;$cached=$false;$srch=$ses.CreateUpdateSearcher()
try{
$sm=$ses.CreateUpdateServiceManager();$ws=$false;$mu=$false
foreach($sv in $sm.Services){if($sv.IsManaged){$ws=$true};if($sv.ServiceID -eq '7971f918-a847-4430-9279-4a52d1efe18d'){$mu=$true}}
if($mu -and -not $ws){$srch.ServerSelection=3;$srch.ServiceID='7971f918-a847-4430-9279-4a52d1efe18d'}
}catch{}
$res=$null
try{$res=$srch.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")}catch{$onErr=($_.Exception.Message -replace '[\r\n\s]+',' ').Trim();if($onErr.Length -gt 240){$onErr=$onErr.Substring(0,240)};try{$srch.Online=$false;$res=$srch.Search("IsInstalled=0 and IsHidden=0 and Type='Software'");$cached=$true}catch{$wErr=$onErr}}
if($res -and $res.Updates){
foreach($u in $res.Updates){
if($u.Type -eq 2){continue}
$kbs=@(foreach($k in $u.KBArticleIDs){[string]$k});$cats=@(foreach($c in $u.Categories){[string]$c.Name})
$catJoin=$cats -join ' '
if(($catJoin -match '\bdriver(s)?\b') -or (($catJoin + ' ' + [string]$u.Title) -match '\b(bios|uefi|firmware)\b')){continue}
$uid=$null;$rev=$null;$maxSz=$null;$minSz=$null
try{$uid=[string]$u.Identity.UpdateID}catch{};try{$rev=[int]$u.Identity.RevisionNumber}catch{};try{$maxSz=[double]$u.MaxDownloadSize}catch{};try{$minSz=[double]$u.MinDownloadSize}catch{}
$w+=@{title=[string]$u.Title;updateId=$uid;revisionNumber=$rev;maxDownloadSizeBytes=$maxSz;minDownloadSizeBytes=$minSz;type=[int]$u.Type;kbIds=$kbs;severity=[string]$u.MsrcSeverity;categories=$cats;rebootRequired=[bool]$u.RebootRequired}
}}
return @{wua=$w;wuaError=$wErr;wuaCached=$cached}
}
function Get-LocalPending{
param($sw)
function Tr($m){if(-not $m){return 'unknown'};$s=($m -replace '[\r\n\s]+',' ').Trim();if($s.Length -gt 240){return $s.Substring(0,240)};return $s}
$rb=$false
foreach($rp in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\PackagesPending','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')){
if(Test-Path $rp -EA 0){$rb=$true;break}
}
$wua=@();$wuaErr=$null;$wuaCached=$false
try{
$ses=New-Object -ComObject Microsoft.Update.Session
$wr=& ([scriptblock]::Create([string]$sw)) $ses
$wua=$wr.wua;$wuaErr=$wr.wuaError;$wuaCached=[bool]$wr.wuaCached
}catch{$wuaErr=Tr $_.Exception.Message}
return @{wua=$wua;wuaError=$wuaErr;wuaCached=$wuaCached;rebootPending=$rb}
}
function Emit-Res($tr,$w,$we,$wc,$rb){@{ok=$true;transport=$tr;wua=$w;wuaError=$we;wuaCached=[bool]$wc;rebootPending=[bool]$rb;error=$null}|ConvertTo-Json -Depth 6 -Compress}
$wuaFn=(Get-Command Search-WuaSession).ScriptBlock
if($in.local){$r=Get-LocalPending $wuaFn;Emit-Res 'Local Host' $r.wua $r.wuaError $r.wuaCached $r.rebootPending;exit 0}
$targets=@([string]$in.host);if($in.fallbackIp -and [string]$in.fallbackIp -ne [string]$in.host){$targets+=[string]$in.fallbackIp}
$tPort=[int]$in.port;$ssl=[bool]$in.useSsl;$cred=$null
if($in.username -and $in.password){$sec=ConvertTo-SecureString ([string]$in.password) -AsPlainText -Force;$cred=New-Object Management.Automation.PSCredential([string]$in.username,$sec)}
function Test-RemoteReboot($h){
if($cred){return $false}
try{$rk=[Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey('LocalMachine',$h);try{foreach($p in @('SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending','SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\PackagesPending','SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')){$sk=$rk.OpenSubKey($p);if($sk){$sk.Close();return $true}}}finally{$rk.Close()}}catch{}
return $false
}
` +
    buildWinRmTlsOptionsPs(45000, 7000) +
    String.raw`$errs=@()
foreach($t in $targets){
$isIp=$t -match '^(\d{1,3}\.){3}\d{1,3}$'
$authList=if($isIp){@('Negotiate','Default')}elseif([string]$in.authMode -eq 'Kerberos'){@('Kerberos','Default')}elseif([string]$in.authMode -eq 'Negotiate'){@('Negotiate','Default')}else{@('Kerberos','Negotiate','Default')}
$winrmRes=$null
foreach($am in $authList){
if($am -eq 'Kerberos' -and $isIp){continue}
try{
$ia=@{ComputerName=$t;Port=$tPort;Authentication=$am;SessionOption=$winrmSessOpt;ScriptBlock=(Get-Command Get-LocalPending).ScriptBlock;ArgumentList=@($wuaFn)}
if($cred){$ia['Credential']=$cred};if($ssl){$ia['UseSSL']=$true}
$r=$null
try{$r=Invoke-Command @ia}catch{$sm0=Short-Err $_.Exception.Message;if($ssl -and ($sm0 -match $winrmCertErrRx)){$ia['SessionOption']=$winrmSessOptTlsFallback;$r=Invoke-Command @ia}else{throw}}
if($r){$winrmRes=$r;if(-not $r.wuaError -or ($r.wua -and @($r.wua).Count -gt 0)){Emit-Res 'WinRM' $r.wua $r.wuaError $r.wuaCached $r.rebootPending;exit 0};break}
$errs+="WinRM/$am($t): empty result"
}catch{$sm=Short-Err $_.Exception.Message;$errs+="WinRM/$am($t): $sm";if($sm -match 'logon failure|incorrect password|bad user|unknown user name or bad password|0x8007052e'){@{ok=$false;transport=$null;wua=@();wuaError=$null;wuaCached=$false;rebootPending=$false;error=($errs -join ' | ')}|ConvertTo-Json -Depth 4 -Compress;exit 0};if($sm -match 'cannot connect to the destination|WinRM service|connection.*refused|timed out|no such host is known|could not resolve|name resolution|host not found|cannot resolve'){break}}
}
try{
$typ=[type]::GetTypeFromProgID('Microsoft.Update.Session',$t)
if($typ){
$dw=Search-WuaSession ([activator]::CreateInstance($typ));$rb=(Test-RemoteReboot $t) -or ($winrmRes -and [bool]$winrmRes.rebootPending)
if(-not $dw.wuaError -or @($dw.wua).Count -gt 0){Emit-Res $(if($winrmRes){'WinRM + DCOM'}else{'DCOM'}) $dw.wua $dw.wuaError $dw.wuaCached $rb;exit 0}
$errs+="DCOM($t): $($dw.wuaError)"
}
}catch{$errs+="DCOM($t): $(Short-Err $_.Exception.Message)"}
if($winrmRes){Emit-Res 'WinRM' $winrmRes.wua $winrmRes.wuaError $winrmRes.wuaCached $winrmRes.rebootPending;exit 0}
}
@{ok=$false;transport=$null;wua=@();wuaError=$null;wuaCached=$false;rebootPending=$false;error=($errs -join ' | ')}|ConvertTo-Json -Depth 4 -Compress
`
  ).trim();
}

export async function runWindowsPendingUpdatesScan(
  asset: Asset,
  ctx: VaultedCredentialContext | null,
  isLocal = false,
  signal?: AbortSignal
): Promise<RemotePendingUpdatesPayload> {
  const scannedAt = new Date().toISOString();
  if (signal?.aborted) {
    return { items: [], scannedAt, note: 'Stopped by user.', wuaSucceeded: false, rebootPending: false };
  }
  if (os.platform() !== 'win32') {
    return { items: [], scannedAt, note: null, wuaSucceeded: false, rebootPending: false };
  }
  if (!isLocal && !isWindowsAssetForAgentlessScan(asset)) {
    return { items: [], scannedAt, note: null, wuaSucceeded: false, rebootPending: false };
  }

  let stdinPayload: string;
  let targetHost = 'localhost';
  if (isLocal) {
    stdinPayload = JSON.stringify({
      local: true,
      host: 'localhost',
      fallbackIp: '',
      port: 5985,
      username: '',
      password: '',
      authMode: 'Default',
      useSsl: false,
    });
  } else {
    const { host, explicitPort, fallbackIp } = extractPrimaryTargetHost(asset, true);
    targetHost = host;
    if (!isSafeRemoteHost(host)) {
      return {
        items: [],
        scannedAt,
        note: `Skipped live update check for invalid host "${host}".`,
        wuaSucceeded: false,
        rebootPending: false,
      };
    }
    const winRmCfg = buildWinRmConnectionConfig({ host, explicitPort, fallbackIp, ctx });
    const preflight = await preflightTargetConnectivity(
      [host, ...(winRmCfg.fallbackIp ? [winRmCfg.fallbackIp] : [])],
      Array.from(new Set([winRmCfg.port, 135])),
      900,
      signal
    );
    if (signal?.aborted) {
      return { items: [], scannedAt, note: 'Stopped by user.', wuaSucceeded: false, rebootPending: false };
    }
    if (preflight.dnsFailedAll) {
      return {
        items: [],
        scannedAt,
        note: formatFriendlyWindowsScanError(preflight.dnsError, {
          host,
          hasCredentials: Boolean(ctx?.hasSecret),
          port: winRmCfg.port,
          purpose: 'updates',
        }),
        wuaSucceeded: false,
        rebootPending: false,
      };
    }
    if (!preflight.reachable) {
      return {
        items: [],
        scannedAt,
        note: formatFriendlyWindowsScanError(
          `cannot connect to the destination ${host} (WinRM/${winRmCfg.port} and RPC/135 unreachable)`,
          {
            host,
            hasCredentials: Boolean(ctx?.hasSecret),
            port: winRmCfg.port,
            purpose: 'updates',
          }
        ),
        wuaSucceeded: false,
        rebootPending: false,
      };
    }
    stdinPayload = JSON.stringify({
      local: false,
      ...winRmCfg,
    });
  }

  const psScript = buildPendingUpdatesPowerShellScript();
  const psRes = await runPowerShellWithFallback(psScript, {
    timeoutMs: 60_000,
    maxBuffer: 4 * 1024 * 1024,
    stdinPayload,
    signal,
  });
  const parsed = parseJsonSafe<RawPendingUpdatesPayload>(psRes.stdout);

  if (!parsed) {
    return {
      items: [],
      scannedAt,
      note:
        psRes.stderr?.trim().slice(0, 220) ||
        'Live Windows Update check returned no response.',
      wuaSucceeded: false,
      rebootPending: false,
    };
  }

  if (!parsed.ok) {
    return {
      items: [],
      scannedAt,
      note: formatFriendlyWindowsScanError(parsed.error, {
        host: targetHost,
        hasCredentials: Boolean(ctx?.hasSecret),
        purpose: 'updates',
      }),
      wuaSucceeded: false,
      rebootPending: false,
    };
  }

  return finalizePendingUpdatesPayload(
    parsed,
    targetHost,
    Boolean(ctx?.hasSecret),
    scannedAt
  );
}
