import os from 'node:os';
import { getProtocolDefinition } from '../../shared/credentials.ts';
import type { Asset, AssetHardwareDetails } from '../../shared/types/index.ts';
import { preflightTargetConnectivity, probeTcpPort } from '../adapters/probes.ts';
import type { DiscoveryResult } from '../adapters/types.ts';
import {
  type CollectedSoftwareItem,
  cleanStr,
  parseJsonSafe,
  runPowerShellWithFallback,
} from '../inventory/helpers.ts';
import {
  type RawWinHwPayload,
  type RawWinSwItem,
  buildRemoteWindowsAssetHardware,
  normalizeWindowsSoftwareItems,
} from '../inventory/windows.ts';
import {
  buildWinRmConnectionConfig,
  buildWinRmShortErrPs,
  buildWinRmTlsOptionsPs,
  extractPrimaryTargetHost,
  formatFriendlyWindowsScanError,
  isSafeRemoteHost,
  isWindowsAuthFailureError,
  type RemoteScanOutcome,
  type VaultedCredentialContext,
  WINRM_PS_CONFIG_PRELUDE,
} from './context.ts';
import {
  probeTlsHandshake,
  runHttpApiOrBmcScan,
  runSnmpInventoryScan,
  runSshInventoryScan,
} from './networkProbes.ts';
import { buildCollectWinPsFunction } from './windowsInventoryScript.ts';
import { finalizePendingUpdatesPayload, type RawPendingUpdatesPayload } from './windowsPending.ts';

export interface RawRemoteWindowsPayload {
  ok?: boolean;
  transport?: string | null;
  os?: string | null;
  hostname?: string | null;
  hardware?: RawWinHwPayload | null;
  software?: RawWinSwItem[];
  pending?: RawPendingUpdatesPayload | null;
  error?: string | null;
}

export function normalizeRemoteWindowsCollectorPayload(
  parsed: RawRemoteWindowsPayload,
  nowIso: string,
  sourceLabel: string
): {
  osOrFirmwareVersion?: string;
  hostname?: string;
  manufacturer?: string;
  model?: string;
  serialNumber?: string;
  primaryMac?: string;
  hardware?: AssetHardwareDetails;
  software: CollectedSoftwareItem[];
} {
  const software = normalizeWindowsSoftwareItems(parsed.software || [], sourceLabel);
  if (parsed.hardware && typeof parsed.hardware === 'object') {
    const built = buildRemoteWindowsAssetHardware(parsed.hardware, nowIso, sourceLabel);
    return {
      osOrFirmwareVersion: built.osOrFirmwareVersion || cleanStr(parsed.os) || undefined,
      hostname: cleanStr(parsed.hostname) || undefined,
      manufacturer: built.manufacturer || undefined,
      model: built.model || undefined,
      serialNumber: built.serialNumber || undefined,
      primaryMac: built.primaryMac || undefined,
      hardware: built.hardware,
      software,
    };
  }
  return {
    osOrFirmwareVersion: cleanStr(parsed.os) || undefined,
    hostname: cleanStr(parsed.hostname) || undefined,
    software,
  };
}

export function isWindowsAssetForAgentlessScan(asset: Asset): boolean {
  return (
    asset.assetType === 'Windows Desktop' ||
    asset.assetType === 'Windows Laptop' ||
    asset.assetType === 'Windows Server' ||
    asset.assetType === 'Virtual Machine' ||
    asset.connectionMethod === 'AD / WinRM' ||
    asset.connectionMethod === 'WMI / CIM'
  );
}

async function runWinRmOrWmiScan(
  host: string,
  port: number,
  ctx: VaultedCredentialContext | null,
  fallbackIp?: string,
  signal?: AbortSignal,
  includePending = false
): Promise<RemoteScanOutcome> {
  const now = new Date().toISOString();
  const cred = ctx?.cred ?? null;
  const winRmCfg = buildWinRmConnectionConfig({
    host,
    explicitPort: port,
    fallbackIp,
    ctx,
  });

  if (os.platform() === 'win32') {
    const preflight = await preflightTargetConnectivity(
      [host, ...(winRmCfg.fallbackIp ? [winRmCfg.fallbackIp] : [])],
      Array.from(new Set([winRmCfg.port, 135])),
      900,
      signal
    );
    if (signal?.aborted) {
      return {
        result: {
          reachable: false,
          adapterName: cred ? `Credentialed ${cred.protocol}` : 'Windows WinRM / CIM',
          error: 'Stopped by user.',
          timestamp: now,
        },
        credentialUsed: Boolean(cred),
        credentialRefId: cred?.id,
        credentialName: cred?.name,
      };
    }
    if (preflight.dnsFailedAll) {
      const friendlyErr = formatFriendlyWindowsScanError(preflight.dnsError, {
        host,
        hasCredentials: Boolean(cred),
        port: winRmCfg.port,
        purpose: 'inventory',
      });
      return {
        result: {
          reachable: false,
          adapterName: cred ? `Credentialed ${cred.protocol}` : 'Windows WinRM / CIM',
          error: friendlyErr,
          timestamp: now,
        },
        credentialUsed: Boolean(cred),
        credentialRefId: cred?.id,
        credentialName: cred?.name,
        credentialDetail: friendlyErr.slice(0, 240),
      };
    }
    if (!preflight.reachable) {
      const friendlyErr = formatFriendlyWindowsScanError(
        `cannot connect to the destination ${host} (WinRM/${winRmCfg.port} and RPC/135 unreachable)`,
        {
          host,
          hasCredentials: Boolean(cred),
          port: winRmCfg.port,
          purpose: 'inventory',
        }
      );
      return {
        result: {
          reachable: false,
          adapterName: cred ? `Credentialed ${cred.protocol}` : 'Windows WinRM / CIM',
          error: friendlyErr,
          timestamp: now,
        },
        credentialUsed: Boolean(cred),
        credentialRefId: cred?.id,
        credentialName: cred?.name,
        credentialDetail: friendlyErr.slice(0, 240),
      };
    }

    const stdinPayload = JSON.stringify({ ...winRmCfg, includePending });

    const psScript = (
      WINRM_PS_CONFIG_PRELUDE +
      buildCollectWinPsFunction() +
      buildWinRmShortErrPs(180) +
      '\n' +
      buildWinRmTlsOptionsPs(includePending ? 60000 : 35000, 7000) +
      String.raw`
$inc=[bool]$cfg.includePending
$cimWsManOpt=New-CimSessionOption -Protocol Wsman
$cimWsManOpt.Timeout=New-TimeSpan -Seconds 10
$cimWsManOptSsl=New-CimSessionOption -UseSsl
$cimWsManOptSsl.Timeout=New-TimeSpan -Seconds 10
$cimWsManOptSslFallback=New-CimSessionOption -UseSsl -SkipCACheck -SkipCNCheck -SkipRevocationCheck
$cimWsManOptSslFallback.Timeout=New-TimeSpan -Seconds 10
$cimDcomOpt=New-CimSessionOption -Protocol Dcom
$errs=@()
foreach($t in $targets){
  $wsManDown=$false
  $isIp=$t -match '^(\d{1,3}\.){3}\d{1,3}$'
  $authList=if($isIp){@('Negotiate','Default')}elseif($auth -eq 'Kerberos'){@('Kerberos','Default')}elseif($auth -eq 'Negotiate'){@('Negotiate','Default')}else{@('Kerberos','Negotiate','Default')}
  foreach($am in $authList){
    if($am -eq 'Kerberos' -and $isIp){continue}
    try{
      $ia=@{ComputerName=$t;Port=$tPort;Authentication=$am;SessionOption=$winrmSessOpt;ScriptBlock=(Get-Command Collect-Win).ScriptBlock;ArgumentList=@($null,$null,$inc)}
      if($cred){$ia['Credential']=$cred}
      if($ssl){$ia['UseSSL']=$true}
      $r=$null
      try{
        $r=Invoke-Command @ia
      }catch{
        $sm0=Short-Err $_.Exception.Message
        if($ssl -and ($sm0 -match $winrmCertErrRx)){
          $ia['SessionOption']=$winrmSessOptTlsFallback
          $r=Invoke-Command @ia
        }else{throw}
      }
      if($r -and $r.hardware){
        [PSCustomObject]@{ok=$true;transport='WinRM';os=[string]$r.os;hostname=[string]$r.hostname;hardware=$r.hardware;software=$r.software;pending=$r.pending;error=$null}|ConvertTo-Json -Depth 6 -Compress
        exit 0
      }
      $errs+="WinRM/$am($t): empty result"
    }catch{
      $sm=Short-Err $_.Exception.Message
      $errs+="WinRM/$am($t): $sm"
      if($sm -match 'logon failure|incorrect password|bad user|unknown user name or bad password|0x8007052e'){
        [PSCustomObject]@{ok=$false;transport=$null;os=$null;hostname=$null;hardware=$null;software=@();pending=$null;error=($errs -join ' | ')}|ConvertTo-Json -Depth 3 -Compress
        exit 0
      }
      if($sm -match 'cannot connect to the destination|WinRM service|connection.*refused|timed out|no such host is known|could not resolve|name resolution|host not found|cannot resolve'){
        $wsManDown=$true
        break
      }
    }
  }
  $protos=if($wsManDown){@('Dcom')}else{@('WSMan','Dcom')}
  foreach($proto in $protos){
    $cim=$null
    try{
      $ca=@{ComputerName=$t;ErrorAction='Stop'}
      if($cred){$ca['Credential']=$cred}
      if($proto -eq 'Dcom'){
        $ca['SessionOption']=$cimDcomOpt
        $cim=New-CimSession @ca
      }else{
        $ca['Port']=$tPort
        $ca['SessionOption']=if($ssl){$cimWsManOptSsl}else{$cimWsManOpt}
        try{
          $cim=New-CimSession @ca
        }catch{
          $cm0=Short-Err $_.Exception.Message
          if($ssl -and ($cm0 -match $winrmCertErrRx)){
            $ca['SessionOption']=$cimWsManOptSslFallback
            $cim=New-CimSession @ca
          }else{throw}
        }
      }
      $r=Collect-Win $cim $t $false
      if($r -and $r.hardware){
        $tr=if($proto -eq 'Dcom'){'WMI / CIM (DCOM)'}else{'CIM / WSMan'}
        [PSCustomObject]@{ok=$true;transport=$tr;os=[string]$r.os;hostname=[string]$r.hostname;hardware=$r.hardware;software=$r.software;pending=$null;error=$null}|ConvertTo-Json -Depth 6 -Compress
        exit 0
      }
      $errs+="CIM/$proto($t): no Win32_OperatingSystem data"
    }catch{$errs+="CIM/$proto($t): $(Short-Err $_.Exception.Message)"}finally{if($cim){try{Remove-CimSession -CimSession $cim -ErrorAction SilentlyContinue}catch{}}}
  }
}
[PSCustomObject]@{ok=$false;transport=$null;os=$null;hostname=$null;hardware=$null;software=@();pending=$null;error=($errs -join ' | ')}|ConvertTo-Json -Depth 3 -Compress
`
    ).trim();

    const psRes = await runPowerShellWithFallback(psScript, {
      timeoutMs: includePending ? 85_000 : 65_000,
      maxBuffer: 24 * 1024 * 1024,
      stdinPayload,
      signal,
    });
    const parsed = parseJsonSafe<RawRemoteWindowsPayload>(psRes.stdout);

    if (parsed?.ok) {
      const transportLabel = parsed.transport || (cred ? cred.protocol : 'Windows Integrated Auth (WinRM/CIM)');
      const normalized = normalizeRemoteWindowsCollectorPayload(parsed, now, transportLabel);
      const drvCount = normalized.hardware?.drivers?.length ?? 0;
      const kbCount = normalized.software.filter((s) => s.source === 'Win32_QuickFixEngineering').length;
      const hasInlinePending = Boolean(includePending && parsed.pending && typeof parsed.pending === 'object');
      const collectedPendingUpdates = hasInlinePending && parsed.pending
        ? finalizePendingUpdatesPayload(parsed.pending, host, Boolean(cred), now)
        : undefined;
      return {
        result: {
          reachable: true,
          adapterName: cred ? `Credentialed ${transportLabel}` : transportLabel,
          osOrFirmwareVersion: normalized.osOrFirmwareVersion,
          timestamp: now,
        },
        credentialUsed: Boolean(cred),
        credentialRefId: cred?.id,
        credentialName: cred?.name,
        credentialVerified: cred ? true : undefined,
        credentialDetail: `${transportLabel} authenticated on ${host} (${normalized.software.length} apps/KBs, ${kbCount} KBs, ${drvCount} drivers)`,
        collectedOsVersion: normalized.osOrFirmwareVersion,
        collectedHostname: normalized.hostname,
        collectedManufacturer: normalized.manufacturer,
        collectedModel: normalized.model,
        collectedSerial: normalized.serialNumber,
        collectedPrimaryMac: normalized.primaryMac,
        collectedHardware: normalized.hardware,
        collectedSoftware: normalized.software,
        pendingChecked: hasInlinePending,
        collectedPendingUpdates,
      };
    }

    const errMsg =
      parsed?.error ||
      psRes.stderr.trim() ||
      psRes.errorMessage ||
      'Windows remote WinRM/CIM execution failed';
    const friendlyErr = formatFriendlyWindowsScanError(errMsg, {
      host,
      hasCredentials: Boolean(cred),
      port: winRmCfg.port,
      purpose: 'inventory',
    });
    const isAuthErr = isWindowsAuthFailureError(errMsg);
    return {
      result: {
        reachable: false,
        adapterName: cred ? `Credentialed ${cred.protocol}` : 'Windows WinRM / CIM',
        error: friendlyErr,
        timestamp: now,
      },
      credentialUsed: Boolean(cred),
      credentialRefId: cred?.id,
      credentialName: cred?.name,
      credentialVerified: cred ? (isAuthErr ? false : undefined) : undefined,
      credentialDetail: friendlyErr.slice(0, 240),
    };
  }

  if (!cred) {
    return {
      result: {
        reachable: false,
        adapterName: 'Windows WinRM / CIM',
        error: 'Remote WinRM/CIM scan without endpoint agent requires running PatchPulse on a domain-joined Windows host or assigning an On-Prem Connector.',
        timestamp: now,
      },
      credentialUsed: false,
    };
  }

  const tcp = await probeTcpPort(host, port, 1200);
  if (!tcp.reachable) {
    return {
      result: {
        reachable: false,
        adapterName: `${cred.protocol} Probe`,
        error: tcp.error,
        timestamp: now,
      },
      credentialUsed: true,
      credentialRefId: cred.id,
      credentialName: cred.name,
      credentialVerified: undefined,
      credentialDetail: tcp.error || `TCP/${port} unreachable`,
    };
  }

  if (cred.useTls || port === 5986) {
    const tlsRes = await probeTlsHandshake(host, port, 2000);
    if (!tlsRes.ok) {
      return {
        result: {
          reachable: false,
          adapterName: `${cred.protocol} TLS Probe`,
          error: tlsRes.error,
          timestamp: now,
        },
        credentialUsed: true,
        credentialRefId: cred.id,
        credentialName: cred.name,
        credentialVerified: undefined,
        credentialDetail: tlsRes.error || `TLS/${port} failed`,
      };
    }
  }

  return {
    result: {
      reachable: true,
      adapterName: `${cred.protocol} (Transport Verified)`,
      timestamp: now,
    },
    credentialUsed: true,
    credentialRefId: cred.id,
    credentialName: cred.name,
    credentialVerified: true,
    credentialDetail: `${cred.useTls || port === 5986 ? 'TLS' : 'TCP'}/${port} reachable (${tcp.latencyMs}ms); vaulted ${cred.protocol} ready for Windows connector`,
  };
}

export async function discoverRemoteAssetWithCredential(
  asset: Asset,
  ctx: VaultedCredentialContext | null,
  fallbackDiscover: (asset: Asset) => Promise<DiscoveryResult>,
  signal?: AbortSignal,
  includePending = false
): Promise<RemoteScanOutcome> {
  const now = new Date().toISOString();
  if (signal?.aborted) {
    return {
      result: {
        reachable: false,
        adapterName: ctx ? ctx.cred.protocol : 'NetworkProbeAdapter',
        error: 'Stopped by user.',
        timestamp: now,
      },
      credentialUsed: Boolean(ctx),
      credentialRefId: ctx?.cred.id,
      credentialName: ctx?.cred.name,
    };
  }
  const isWinCred =
    ctx?.cred.protocol === 'Domain User / Password' ||
    ctx?.cred.protocol === 'WinRM / Kerberos' ||
    ctx?.cred.protocol === 'WinRM / NTLM' ||
    ctx?.cred.protocol === 'AD / LDAP Bind';
  const preferHostname = isWinCred || isWindowsAssetForAgentlessScan(asset);
  const { host, explicitPort, fallbackIp } = extractPrimaryTargetHost(asset, preferHostname);

  if (!isSafeRemoteHost(host)) {
    const msg = `Blocked scan against invalid or restricted target address "${host}".`;
    return {
      result: {
        reachable: false,
        adapterName: ctx ? ctx.cred.protocol : 'NetworkProbeAdapter',
        error: msg,
        timestamp: now,
      },
      credentialUsed: Boolean(ctx),
      credentialRefId: ctx?.cred.id,
      credentialName: ctx?.cred.name,
      credentialVerified: ctx ? false : undefined,
      credentialDetail: msg,
    };
  }

  if (!ctx) {
    if (os.platform() === 'win32' && isWindowsAssetForAgentlessScan(asset)) {
      const winOutcome = await runWinRmOrWmiScan(
        host,
        explicitPort ?? 5985,
        null,
        fallbackIp,
        signal,
        includePending
      );
      if (winOutcome.result.reachable) {
        return winOutcome;
      }
      if (signal?.aborted) return winOutcome;
      const tcpRes = await fallbackDiscover(asset);
      return {
        result: {
          ...tcpRes,
          adapterName: tcpRes.reachable ? 'TCP Reachable (Login / Access Required)' : tcpRes.adapterName,
          error: tcpRes.reachable
            ? formatFriendlyWindowsScanError(winOutcome.result.error, {
                host,
                hasCredentials: false,
                reachable: true,
                purpose: 'inventory',
              })
            : winOutcome.result.error || tcpRes.error,
        },
        credentialUsed: false,
      };
    }
    const res = await fallbackDiscover(asset);
    return {
      result: res,
      credentialUsed: false,
    };
  }

  const { cred, hasSecret } = ctx;
  const def = getProtocolDefinition(cred.protocol);
  const port = explicitPort ?? cred.port ?? (cred.useTls && def.tlsPort ? def.tlsPort : def.defaultPort);

  if (!hasSecret) {
    const msg = `Bound vaulted credential "${cred.name}" (${cred.protocol}) is missing required secret material.`;
    return {
      result: {
        reachable: false,
        adapterName: cred.protocol,
        error: msg,
        timestamp: now,
      },
      credentialUsed: true,
      credentialRefId: cred.id,
      credentialName: cred.name,
      credentialVerified: false,
      credentialDetail: msg,
    };
  }

  switch (cred.protocol) {
    case 'SSH Ed25519':
    case 'SSH Password':
      return runSshInventoryScan(host, port, ctx, signal);

    case 'Vendor API Token':
      return runHttpApiOrBmcScan(host, port, ctx);

    case 'SNMPv3':
      return runSnmpInventoryScan(host, port, ctx);

    case 'Domain User / Password':
    case 'WinRM / Kerberos':
    case 'WinRM / NTLM':
    case 'AD / LDAP Bind': {
      const winOutcome = await runWinRmOrWmiScan(host, port, ctx, fallbackIp, signal, includePending);
      if (winOutcome.result.reachable || os.platform() !== 'win32' || signal?.aborted) {
        return winOutcome;
      }
      const tcpRes = await fallbackDiscover(asset);
      if (!tcpRes.reachable) return winOutcome;
      return {
        ...winOutcome,
        result: {
          ...tcpRes,
          adapterName:
            winOutcome.credentialVerified === false
              ? `${cred.protocol} (Authentication Failed)`
              : 'TCP Reachable (WinRM / Access Failed)',
          error: winOutcome.result.error || tcpRes.error,
        },
      };
    }

    default: {
      const res = await fallbackDiscover(asset);
      return { result: res, credentialUsed: false };
    }
  }
}
