import {
  WINRM_PS_CONFIG_PRELUDE,
  buildWinRmShortErrPs,
  buildWinRmTlsOptionsPs,
} from './context.ts';

/**
 * Built with String.raw so PowerShell regex tokens (\d, \s, \., \{, \}) are preserved verbatim
 * and never stripped by JS template-literal escaping.
 */
export function buildRemoteWindowsDeployPsScript(): string {
  return (
    WINRM_PS_CONFIG_PRELUDE +
    String.raw`
$isLocal=[bool]$cfg.local
$kb=[string]$cfg.kbId
$extId=[string]$cfg.externalId
$uTitle=[string]$cfg.updateTitle
$uType=[string]$cfg.updateType
$srcUid=[string]$cfg.sourceUpdateId
$targetVer=[string]$cfg.targetVersion
$hints=@($cfg.productHints|Where-Object{$_})
$stagedLocal=[string]$cfg.stagedFilePath
$stagedName=[string]$cfg.stagedFilename
$stagedSha=[string]$cfg.stagedSha256
$reqAuthSig=[bool]$cfg.requireAuthenticode
` +
    buildWinRmShortErrPs(240) +
    String.raw`
$execStagedOrWua={
  param(
    [string]$filePath,
    [string]$fileName,
    [string]$expectedSha,
    [string]$kbId,
    [string]$externalId,
    [string]$updateTitle,
    [string]$updateType,
    [string]$sourceUpdateId,
    [string]$targetVersion,
    [string]$hintsJoined,
    [string]$workDir,
    [bool]$runningLocally,
    [bool]$requireAuthenticode
  )
  $ErrorActionPreference='Stop'
  $ProgressPreference='SilentlyContinue'

  function Test-RbReg {
    foreach($rp in @(
      'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
      'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\PackagesPending',
      'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    )){
      if(Test-Path $rp -ErrorAction SilentlyContinue){return $true}
    }
    return $false
  }

  function Get-ProductMatches([string]$joined){
    $arr=@()
    if($joined){
      foreach($p in ($joined -split '\|')){
        $t=$p.Trim()
        if($t.Length -ge 2){$arr+=$t}
      }
    }
    return $arr
  }

  function Invoke-WuaViaSystemTask([string]$kbArg,[string]$uidArg,[string]$titleArg,[string]$extArg,[string]$taskWorkDir,[bool]$directRun){
    $wuaDir=$taskWorkDir
    $ownWuaDir=$false
    if(-not $directRun -and ($taskWorkDir -match '\s' -or -not $taskWorkDir)){
      try{
        $candDir=Join-Path (Join-Path $env:SystemRoot 'Temp') ('pp-wua-' + [guid]::NewGuid().ToString('N').Substring(0,8))
        New-Item -ItemType Directory -Path $candDir -Force -ErrorAction Stop|Out-Null
        $wuaDir=$candDir
        $ownWuaDir=$true
      }catch{}
    }
    $outJson=Join-Path $wuaDir ('wua-res-' + [guid]::NewGuid().ToString('N').Substring(0,8) + '.json')
    $psFile=Join-Path $wuaDir ('wua-run-' + [guid]::NewGuid().ToString('N').Substring(0,8) + '.ps1')
    $kbDig=if($kbArg -match '^KB(\d{4,8})$'){$Matches[1]}else{''}

    $wuaInner = @'
param($kbIn,$kbDigIn,$uidIn,$titleIn,$extIn,$outPath)
$ErrorActionPreference='Stop'
function SafeMsg($m){if(-not $m){return 'Unknown error'};return (([string]$m) -replace '[\r\n\s]+',' ').Trim()}
try{
  $ses=New-Object -ComObject Microsoft.Update.Session
  $srch=$ses.CreateUpdateSearcher()
  try{
    $sm=$ses.CreateUpdateServiceManager()
    $hasWsus=$false;$hasMu=$false
    foreach($svc in $sm.Services){
      if($svc.IsManaged){$hasWsus=$true}
      if($svc.ServiceID -eq '7971f918-a847-4430-9279-4a52d1efe18d'){$hasMu=$true}
    }
    if($hasMu -and -not $hasWsus){$srch.ServerSelection=3;$srch.ServiceID='7971f918-a847-4430-9279-4a52d1efe18d'}
  }catch{}
  $res=$null
  try{
    $res=$srch.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
  }catch{
    $srch.Online=$false
    $res=$srch.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
  }
  $coll=New-Object -ComObject Microsoft.Update.UpdateColl
  $matchedTitles=@()
  $normTarget=($titleIn -replace '\s+',' ').Trim().ToLowerInvariant()
  foreach($u in $res.Updates){
    $hit=$false
    $uUid='';try{$uUid=([string]$u.Identity.UpdateID).Trim().ToLowerInvariant()}catch{}
    if($uidIn -and $uUid -and $uUid -eq $uidIn.Trim().ToLowerInvariant()){$hit=$true}
    if(-not $hit -and $kbDigIn){
      foreach($k in $u.KBArticleIDs){if(([string]$k).Trim() -eq $kbDigIn){$hit=$true;break}}
      if(-not $hit -and ([string]$u.Title) -match ('(?i)\b' + [regex]::Escape($kbIn) + '\b')){$hit=$true}
    }
    if(-not $hit -and $normTarget){
      $ut=(([string]$u.Title) -replace '\s+',' ').Trim().ToLowerInvariant()
      if($ut -eq $normTarget){$hit=$true}
    }
    if($hit){
      if(-not $u.EulaAccepted){try{$u.AcceptEula()}catch{}}
      [void]$coll.Add($u)
      $matchedTitles+=[string]$u.Title
    }
  }
  if($coll.Count -eq 0){
    [PSCustomObject]@{ok=$false;notFound=$true;rebootRequired=$false;commandExecuted='Windows Update Agent search';details=$null;error="$extArg is not currently listed as pending in Windows Update on $env:COMPUTERNAME."}|ConvertTo-Json -Compress|Set-Content -LiteralPath $outPath -Encoding UTF8
    exit 0
  }
  $dl=$ses.CreateUpdateDownloader()
  $dl.Updates=$coll
  $dlRes=$dl.Download()
  if($dlRes.ResultCode -ne 2 -and $dlRes.ResultCode -ne 3){
    [PSCustomObject]@{ok=$false;notFound=$false;rebootRequired=$false;commandExecuted='WUA UpdateDownloader';details=$null;error="Windows Update download failed with ResultCode $($dlRes.ResultCode) (HResult $($dlRes.HResult)) for $extArg."}|ConvertTo-Json -Compress|Set-Content -LiteralPath $outPath -Encoding UTF8
    exit 0
  }
  $inst=$ses.CreateUpdateInstaller()
  $inst.Updates=$coll
  $instRes=$inst.Install()
  $okCode=($instRes.ResultCode -eq 2 -or $instRes.ResultCode -eq 3)
  [PSCustomObject]@{
    ok=$okCode;notFound=$false;rebootRequired=[bool]$instRes.RebootRequired
    commandExecuted="Windows Update Agent ($($coll.Count) update(s))"
    details="Installed $($matchedTitles -join ', ') via Windows Update Agent (ResultCode $($instRes.ResultCode))."
    error=$(if($okCode){$null}else{"Windows Update installer returned ResultCode $($instRes.ResultCode) (HResult $($instRes.HResult)) for $extArg."})
  }|ConvertTo-Json -Compress|Set-Content -LiteralPath $outPath -Encoding UTF8
}catch{
  [PSCustomObject]@{ok=$false;notFound=$false;rebootRequired=$false;commandExecuted='Windows Update Agent';details=$null;error=(SafeMsg $_.Exception.Message)}|ConvertTo-Json -Compress|Set-Content -LiteralPath $outPath -Encoding UTF8
}
'@

    if($directRun){
      $sb=[ScriptBlock]::Create($wuaInner)
      & $sb $kbArg $kbDig $uidArg $titleArg $extArg $outJson
      if(Test-Path -LiteralPath $outJson){
        return (Get-Content -LiteralPath $outJson -Raw | ConvertFrom-Json)
      }
      return [PSCustomObject]@{ok=$false;notFound=$false;rebootRequired=$false;commandExecuted='Windows Update Agent';details=$null;error='Windows Update script produced no output.'}
    }

    Set-Content -LiteralPath $psFile -Value $wuaInner -Encoding UTF8
    $argJsonPath=Join-Path $wuaDir ('wua-args-' + [guid]::NewGuid().ToString('N').Substring(0,8) + '.json')
    [PSCustomObject]@{kbIn=$kbArg;kbDigIn=$kbDig;uidIn=$uidArg;titleIn=$titleArg;extIn=$extArg;outPath=$outJson}|ConvertTo-Json -Compress|Set-Content -LiteralPath $argJsonPath -Encoding UTF8

    $wrapFile=Join-Path $wuaDir ('wua-wrap-' + [guid]::NewGuid().ToString('N').Substring(0,8) + '.ps1')
    $escArgJson=$argJsonPath.Replace("'","''")
    $escPsFile=$psFile.Replace("'","''")
    $wrapBody = '$a = Get-Content -LiteralPath ''' + $escArgJson + ''' -Raw | ConvertFrom-Json' + [Environment]::NewLine + '& ''' + $escPsFile + ''' $a.kbIn $a.kbDigIn $a.uidIn $a.titleIn $a.extIn $a.outPath'
    Set-Content -LiteralPath $wrapFile -Value $wrapBody -Encoding UTF8

    $taskName='PPWUA_' + [guid]::NewGuid().ToString('N').Substring(0,10)
    $quotedWrap=if($wrapFile -match '\s'){'"' + $wrapFile + '"'}else{$wrapFile}
    $trCmd='powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File ' + $quotedWrap
    try{
      $cOut=& schtasks.exe /Create /TN $taskName /TR $trCmd /SC ONCE /ST 00:00 /RU SYSTEM /F 2>&1
      if($LASTEXITCODE -ne 0){
        return [PSCustomObject]@{ok=$false;notFound=$false;rebootRequired=$false;commandExecuted='schtasks.exe /Create';details=$null;error="Failed to register SYSTEM update task: $($cOut -join ' ')"}
      }
      $rOut=& schtasks.exe /Run /TN $taskName 2>&1
      if($LASTEXITCODE -ne 0){
        return [PSCustomObject]@{ok=$false;notFound=$false;rebootRequired=$false;commandExecuted='schtasks.exe /Run';details=$null;error="Failed to launch SYSTEM update task: $($rOut -join ' ')"}
      }
      for($i=0;$i -lt 120;$i++){
        if(Test-Path -LiteralPath $outJson){
          Start-Sleep -Milliseconds 300
          $rawTxt=(Get-Content -LiteralPath $outJson -Raw -ErrorAction SilentlyContinue)
          if($rawTxt){
            try{return ($rawTxt|ConvertFrom-Json)}catch{}
          }
        }
        Start-Sleep -Seconds 2
      }
      return [PSCustomObject]@{ok=$false;notFound=$false;rebootRequired=$false;commandExecuted="schtasks /Run $taskName";details=$null;error="Timed out waiting for Windows Update Agent to install $extArg on $env:COMPUTERNAME."}
    }finally{
      try{& schtasks.exe /End /TN $taskName 2>$null|Out-Null;& schtasks.exe /Delete /TN $taskName /F 2>$null|Out-Null}catch{}
      foreach($tf in @($outJson,$psFile,$argJsonPath,$wrapFile)){
        if($tf -and (Test-Path -LiteralPath $tf)){try{Remove-Item -LiteralPath $tf -Force -ErrorAction SilentlyContinue}catch{}}
      }
      if($ownWuaDir -and (Test-Path -LiteralPath $wuaDir)){
        try{Remove-Item -LiteralPath $wuaDir -Recurse -Force -ErrorAction SilentlyContinue}catch{}
      }
    }
  }

  function Invoke-ProcBounded([string]$exe,[string[]]$argList,[int]$timeoutMs=240000){
    $quoted=@($argList|ForEach-Object{
      $a=[string]$_
      if($a.Length -eq 0){'""'}
      elseif($a -match '[\s"]'){
        $esc=$a -replace '(\\*)"','$1$1\"'
        $esc=$esc -replace '(\\+)$','$1$1'
        '"'+$esc+'"'
      }else{$a}
    })
    $psi=New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName=$exe
    $wd=Split-Path -Parent $exe
    if($wd -and (Test-Path -LiteralPath $wd -ErrorAction SilentlyContinue)){$psi.WorkingDirectory=$wd}
    $psi.Arguments=($quoted -join ' ')
    $psi.UseShellExecute=$false
    $psi.CreateNoWindow=$true
    $p=[System.Diagnostics.Process]::Start($psi)
    if(-not $p){return -1}
    if(-not $p.WaitForExit($timeoutMs)){
      try{$p.Kill()}catch{}
      return 1460
    }
    return [int]$p.ExitCode
  }

  function Install-StagedArchiveOrBinary([string]$targetFile,[string]$displayName,[string]$stageDir){
    $ext=[System.IO.Path]::GetExtension($targetFile).ToLowerInvariant()
    if($ext -in @('.msu','.cab','.msi','.msp','.exe','.msix','.msixbundle','.appx')){
      try{
        $sig=Get-AuthenticodeSignature -LiteralPath $targetFile -ErrorAction Stop
        $st=[string]$sig.Status
        if($st -eq 'HashMismatch' -or $st -eq 'NotTrusted'){
          return [PSCustomObject]@{ok=$false;rebootRequired=$false;alreadyInstalled=$false;commandExecuted='Get-AuthenticodeSignature';details=$null;error="Authenticode signature check failed ($st) for $displayName on $env:COMPUTERNAME."}
        }
        if($requireAuthenticode -and $st -ne 'Valid'){
          return [PSCustomObject]@{ok=$false;rebootRequired=$false;alreadyInstalled=$false;commandExecuted='Get-AuthenticodeSignature';details=$null;error="Authenticode policy blocked unsigned or untrusted installer $displayName (status: $st)."}
        }
      }catch{
        if($requireAuthenticode){
          return [PSCustomObject]@{ok=$false;rebootRequired=$false;alreadyInstalled=$false;commandExecuted='Get-AuthenticodeSignature';details=$null;error="Authenticode verification error for $($displayName): $(Short-Err $_.Exception.Message)"}
        }
      }
    }
    if($ext -eq '.msu'){
      if($kbId -match '^KB\d{4,8}$' -and (Get-HotFix -Id $kbId -ErrorAction SilentlyContinue)){
        return [PSCustomObject]@{ok=$true;rebootRequired=$false;alreadyInstalled=$true;commandExecuted="Get-HotFix -Id $kbId";details="$kbId is already installed on $env:COMPUTERNAME.";error=$null}
      }
      $cabDir=Join-Path $stageDir 'cabs'
      New-Item -ItemType Directory -Path $cabDir -Force|Out-Null
      $expCode=Invoke-ProcBounded 'expand.exe' @('-F:*',$targetFile,$cabDir) 120000
      $cabs=@(Get-ChildItem -LiteralPath $cabDir -Filter '*.cab' -Recurse -ErrorAction SilentlyContinue|Where-Object{$_.Name -notmatch '^WSUSSCAN\.cab$'})
      if($cabs.Count -gt 0){
        $ordered=@($cabs|Where-Object{$_.Name -match '(?i)ssu|servicing'}) + @($cabs|Where-Object{$_.Name -notmatch '(?i)ssu|servicing'})
        $cmds=@();$anyRb=$false
        foreach($cab in $ordered){
          $dArgs=@('/Online','/Add-Package',('/PackagePath:' + $cab.FullName),'/Quiet','/NoRestart')
          $cmds+=('dism.exe ' + ($dArgs -join ' '))
          $dc=Invoke-ProcBounded 'dism.exe' $dArgs 240000
          if($dc -eq 3010 -or $dc -eq 1641){$anyRb=$true}
          elseif($dc -ne 0 -and $dc -ne 2359302){
            $mArgs=@('/Online','/Add-Package',('/PackagePath:' + $targetFile),'/Quiet','/NoRestart')
            $dc2=Invoke-ProcBounded 'dism.exe' $mArgs 240000
            if($dc2 -eq 3010 -or $dc2 -eq 1641){$anyRb=$true;$cmds+=('dism.exe ' + ($mArgs -join ' '))}
            elseif($dc2 -eq 0 -or $dc2 -eq 2359302){$cmds+=('dism.exe ' + ($mArgs -join ' '))}
            else{
              return [PSCustomObject]@{ok=$false;rebootRequired=$false;alreadyInstalled=$false;commandExecuted=($cmds -join '; ');details=$null;error="DISM failed with exit code $dc (MSU direct $dc2) for $($cab.Name)."}
            }
          }
        }
        return [PSCustomObject]@{ok=$true;rebootRequired=($anyRb -or (Test-RbReg));alreadyInstalled=$false;commandExecuted=($cmds -join '; ');details="Installed $($ordered.Count) cabinet package(s) from $displayName via DISM.";error=$null}
      }else{
        $mArgs=@('/Online','/Add-Package',('/PackagePath:' + $targetFile),'/Quiet','/NoRestart')
        $dc=Invoke-ProcBounded 'dism.exe' $mArgs 240000
        if($dc -eq 3010 -or $dc -eq 1641 -or $dc -eq 0 -or $dc -eq 2359302){
          $rb=($dc -eq 3010 -or $dc -eq 1641 -or (Test-RbReg))
          return [PSCustomObject]@{ok=$true;rebootRequired=$rb;alreadyInstalled=($dc -eq 2359302);commandExecuted=('dism.exe ' + ($mArgs -join ' '));details="Processed $displayName via DISM (exit $dc).";error=$null}
        }
        if($runningLocally){
          $wc=Invoke-ProcBounded 'wusa.exe' @($targetFile,'/quiet','/norestart') 240000
          if($wc -eq 0 -or $wc -eq 3010 -or $wc -eq 1641 -or $wc -eq 2359302){
            return [PSCustomObject]@{ok=$true;rebootRequired=($wc -eq 3010 -or $wc -eq 1641);alreadyInstalled=($wc -eq 2359302);commandExecuted="wusa.exe '$displayName' /quiet /norestart";details="Installed $displayName via wusa.exe (exit $wc).";error=$null}
          }
        }
        return [PSCustomObject]@{ok=$false;rebootRequired=$false;alreadyInstalled=$false;commandExecuted=('dism.exe ' + ($mArgs -join ' '));error="DISM exited with code $dc (expand.exe exited $expCode) for $displayName."}
      }
    }
    if($ext -eq '.cab'){
      $cArgs=@('/Online','/Add-Package',('/PackagePath:' + $targetFile),'/Quiet','/NoRestart')
      $dc=Invoke-ProcBounded 'dism.exe' $cArgs 240000
      if($dc -eq 0 -or $dc -eq 3010 -or $dc -eq 1641 -or $dc -eq 2359302){
        return [PSCustomObject]@{ok=$true;rebootRequired=($dc -eq 3010 -or $dc -eq 1641 -or (Test-RbReg));alreadyInstalled=($dc -eq 2359302);commandExecuted=('dism.exe ' + ($cArgs -join ' '));details="Installed $displayName via DISM (exit $dc).";error=$null}
      }
      return [PSCustomObject]@{ok=$false;rebootRequired=$false;alreadyInstalled=$false;commandExecuted=('dism.exe ' + ($cArgs -join ' '));error="DISM exited with code $dc for $displayName."}
    }
    if($ext -eq '.msi' -or $ext -eq '.msp'){
      $flag=if($ext -eq '.msp'){'/p'}else{'/i'}
      $mArgs=@($flag,$targetFile,'/qn','/norestart')
      $mc=Invoke-ProcBounded 'msiexec.exe' $mArgs 240000
      if($mc -eq 0 -or $mc -eq 3010 -or $mc -eq 1641){
        return [PSCustomObject]@{ok=$true;rebootRequired=($mc -eq 3010 -or $mc -eq 1641);alreadyInstalled=$false;commandExecuted="msiexec.exe $flag '$displayName' /qn /norestart";details="Installed $displayName via Windows Installer (exit $mc).";error=$null}
      }
      return [PSCustomObject]@{ok=$false;rebootRequired=$false;alreadyInstalled=$false;commandExecuted="msiexec.exe $flag '$displayName' /qn /norestart";error="msiexec.exe exited with code $mc for $displayName."}
    }
    if($ext -eq '.msix' -or $ext -eq '.msixbundle' -or $ext -eq '.appx'){
      Add-AppxPackage -Path $targetFile -ErrorAction Stop
      return [PSCustomObject]@{ok=$true;rebootRequired=$false;alreadyInstalled=$false;commandExecuted="Add-AppxPackage -Path '$displayName'";details="Installed modern package $displayName.";error=$null}
    }
    if($ext -eq '.exe'){
      $ec=Invoke-ProcBounded $targetFile @('/quiet','/norestart') 240000
      if($ec -eq 0 -or $ec -eq 3010 -or $ec -eq 1641){
        return [PSCustomObject]@{ok=$true;rebootRequired=($ec -eq 3010 -or $ec -eq 1641);alreadyInstalled=$false;commandExecuted="'$displayName' /quiet /norestart";details="Executed silent installer $displayName (exit $ec).";error=$null}
      }
      return [PSCustomObject]@{ok=$false;rebootRequired=$false;alreadyInstalled=$false;commandExecuted="'$displayName' /quiet /norestart";error="Installer $displayName exited with code $ec."}
    }
    if($ext -eq '.zip'){
      $zDir=Join-Path $stageDir 'zip'
      Expand-Archive -LiteralPath $targetFile -DestinationPath $zDir -Force
      $nested=Get-ChildItem -LiteralPath $zDir -File -Recurse -ErrorAction SilentlyContinue|Where-Object{$_.Extension -match '^\.(msu|cab|msi|exe)$'}|Select-Object -First 1
      if($nested){return (Install-StagedArchiveOrBinary $nested.FullName $nested.Name $stageDir)}
      return [PSCustomObject]@{ok=$false;rebootRequired=$false;alreadyInstalled=$false;commandExecuted='Expand-Archive';error="Archive $displayName contains no supported .msu, .cab, .msi, or .exe installer."}
    }
    return [PSCustomObject]@{ok=$false;rebootRequired=$false;alreadyInstalled=$false;commandExecuted="Inspect $displayName";error="Unsupported installer extension '$ext' for automated Windows deployment."}
  }

  $ownedDir=$false
  if(-not $workDir){
    $workDir=Join-Path $env:TEMP ('pp-dep-' + [guid]::NewGuid().ToString('N').Substring(0,8))
    New-Item -ItemType Directory -Path $workDir -Force|Out-Null
    $ownedDir=$true
  }

  try{
    if($filePath){
      if(-not (Test-Path -LiteralPath $filePath)){
        return [PSCustomObject]@{ok=$false;rebootRequired=$false;alreadyInstalled=$false;commandExecuted='Check staged file';details=$null;error="Staged installer file not found on target at $filePath."}
      }
      if($expectedSha){
        $liveSha=(Get-FileHash -LiteralPath $filePath -Algorithm SHA256).Hash.ToLowerInvariant()
        if($liveSha -ne $expectedSha.ToLowerInvariant()){
          return [PSCustomObject]@{ok=$false;rebootRequired=$false;alreadyInstalled=$false;commandExecuted='SHA-256 verification';details=$null;error="Staged installer SHA-256 mismatch on $env:COMPUTERNAME (expected $($expectedSha.Substring(0,12))..., got $($liveSha.Substring(0,12))...)."}
        }
      }
      return (Install-StagedArchiveOrBinary $filePath $fileName $workDir)
    }

    if($kbId -match '^KB\d{4,8}$'){
      if(Get-HotFix -Id $kbId -ErrorAction SilentlyContinue){
        return [PSCustomObject]@{ok=$true;rebootRequired=$false;alreadyInstalled=$true;commandExecuted="Get-HotFix -Id $kbId";details="$kbId is already installed on $env:COMPUTERNAME.";error=$null}
      }
    }

    $wuaOut=Invoke-WuaViaSystemTask $kbId $sourceUpdateId $updateTitle $externalId $workDir $runningLocally
    if($wuaOut.ok){return $wuaOut}

    $errTxt=if($wuaOut.error){[string]$wuaOut.error}else{"$externalId could not be installed on $env:COMPUTERNAME."}
    if($wuaOut.notFound){
      $errTxt="$errTxt Stage the installer under Patches -> Storage & Sources or configure Windows Update access on this device."
    }
    return [PSCustomObject]@{ok=$false;rebootRequired=$false;alreadyInstalled=$false;commandExecuted=[string]$wuaOut.commandExecuted;details=$null;error=$errTxt}
  }finally{
    if($ownedDir -and (Test-Path -LiteralPath $workDir)){
      try{Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue}catch{}
    }
  }
}

$hintsJoined=($hints -join '|')
if($isLocal){
  $r=& $execStagedOrWua $stagedLocal $stagedName $stagedSha $kb $extId $uTitle $uType $srcUid $targetVer $hintsJoined '' $true $reqAuthSig
  [PSCustomObject]@{
    ok=[bool]$r.ok;transport='Local Host (Windows)';rebootRequired=[bool]$r.rebootRequired
    alreadyInstalled=[bool]$r.alreadyInstalled;commandExecuted=[string]$r.commandExecuted
    details=$r.details;error=$r.error
  }|ConvertTo-Json -Compress
  exit 0
}

` +
    buildWinRmTlsOptionsPs(300000, 15000) +
    String.raw`
$errs=@()
foreach($t in $targets){
  $isIp=$t -match '^(\d{1,3}\.){3}\d{1,3}$'
  $authList=if($isIp){@('Negotiate','Default')}elseif($auth -eq 'Kerberos'){@('Kerberos','Default')}elseif($auth -eq 'Negotiate'){@('Negotiate','Default')}else{@('Kerberos','Negotiate','Default')}
  foreach($am in $authList){
    if($am -eq 'Kerberos' -and $isIp){continue}
    $sess=$null
    $rDir=$null
    try{
      $so=@{ComputerName=$t;Port=$tPort;Authentication=$am;SessionOption=$winrmSessOpt;ErrorAction='Stop'}
      if($cred){$so['Credential']=$cred}
      if($ssl){$so['UseSSL']=$true}
      try{
        $sess=New-PSSession @so
      }catch{
        $sm0=Short-Err $_.Exception.Message
        if($ssl -and ($sm0 -match $winrmCertErrRx)){
          $so['SessionOption']=$winrmSessOptTlsFallback
          $sess=New-PSSession @so
        }else{throw}
      }
      $rFile=''
      if($stagedLocal -and (Test-Path -LiteralPath $stagedLocal)){
        $rDir=Invoke-Command -Session $sess -ScriptBlock {
          $d=Join-Path $env:TEMP ('pp-dep-' + [guid]::NewGuid().ToString('N').Substring(0,8))
          New-Item -ItemType Directory -Path $d -Force|Out-Null
          $d
        }
        $rFile=Join-Path $rDir $stagedName
        Copy-Item -LiteralPath $stagedLocal -Destination $rFile -ToSession $sess -Force
      }
      $res=Invoke-Command -Session $sess -ScriptBlock $execStagedOrWua -ArgumentList @(
        $rFile,$stagedName,$stagedSha,$kb,$extId,$uTitle,$uType,$srcUid,$targetVer,$hintsJoined,$rDir,$false,$reqAuthSig
      )
      if($res){
        [PSCustomObject]@{
          ok=[bool]$res.ok;transport='WinRM';rebootRequired=[bool]$res.rebootRequired
          alreadyInstalled=[bool]$res.alreadyInstalled;commandExecuted=[string]$res.commandExecuted
          details=$res.details;error=$res.error
        }|ConvertTo-Json -Compress
        exit 0
      }
      $errs+="WinRM/$am($t): empty deployment response"
    }catch{
      $sm=Short-Err $_.Exception.Message
      $errs+="WinRM/$am($t): $sm"
      if($sm -match 'cannot connect to the destination|WinRM service|connection.*refused|timed out'){break}
    }finally{
      if($sess -and $rDir){
        try{
          Invoke-Command -Session $sess -ScriptBlock {
            param($d)
            if(-not $d){return}
            for($ri=0;$ri -lt 3;$ri++){
              if(-not (Test-Path -LiteralPath $d)){break}
              Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue
              if(Test-Path -LiteralPath $d){Start-Sleep -Milliseconds 300}
            }
          } -ArgumentList @($rDir) -ErrorAction SilentlyContinue
        }catch{}
      }
      if($sess){try{Remove-PSSession -Session $sess -ErrorAction SilentlyContinue}catch{}}
    }
  }
}
[PSCustomObject]@{ok=$false;transport=$null;rebootRequired=$false;alreadyInstalled=$false;commandExecuted='WinRM remote deployment';details=$null;error=($errs -join ' | ')}|ConvertTo-Json -Compress
`
  ).trim();
}
