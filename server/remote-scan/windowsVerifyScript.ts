import {
  WINRM_PS_CONFIG_PRELUDE,
  buildWinRmShortErrPs,
  buildWinRmTlsOptionsPs,
} from './context.ts';

/**
 * Built with String.raw so PowerShell regex tokens (\d, \s, \., \{, \}) are preserved verbatim
 * and never stripped by JS template-literal escaping.
 */
export function buildRemoteWindowsVerifyPsScript(): string {
  return (
    WINRM_PS_CONFIG_PRELUDE +
    String.raw`
$isLocal=[bool]$cfg.local
$kb=[string]$cfg.kbId
$extId=[string]$cfg.externalId
$uTitle=[string]$cfg.updateTitle
$uType=[string]$cfg.updateType
$srcUid=[string]$cfg.sourceUpdateId
$hints=@($cfg.productHints|Where-Object{$_})
` +
    buildWinRmShortErrPs(200) +
    String.raw`
$verifyBlock={
  param([string]$kbId,[string]$externalId,[string]$updateTitle,[string]$updateType,[string]$sourceUpdateId,[string]$hintsJoined)
  $ErrorActionPreference='SilentlyContinue'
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
  $rb=Test-RbReg
  $osCaption=try{Get-CimInstance -ClassName 'Win32_OperatingSystem' -ErrorAction Stop|Select-Object -First 1}catch{try{Get-WmiObject -Class 'Win32_OperatingSystem' -ErrorAction SilentlyContinue|Select-Object -First 1}catch{$null}}
  $osVer=if($osCaption){"$($osCaption.Caption) ($($osCaption.Version))"}else{'Windows'}

  if($kbId -match '^KB\d{4,8}$'){
    $hf=Get-HotFix -Id $kbId -ErrorAction SilentlyContinue|Select-Object -First 1
    if($hf){
      return [PSCustomObject]@{ok=$true;verified=$true;method='Win32_QuickFixEngineering';detectedVersion=$kbId;rebootPending=$rb;installPending=$false;evidence="Win32_QuickFixEngineering confirmed $kbId installed on $env:COMPUTERNAME ($osVer).";error=$null}
    }
    try{
      $pkg=Get-WindowsPackage -Online -ErrorAction Stop|Where-Object{$_.PackageName -match ('(?i)'+[regex]::Escape($kbId))}|Select-Object -First 1
      if($pkg){
        if($pkg.PackageState -eq 'Installed'){
          return [PSCustomObject]@{ok=$true;verified=$true;method='DISM Get-WindowsPackage';detectedVersion=$kbId;rebootPending=$rb;installPending=$false;evidence="DISM confirmed package $($pkg.PackageName) is Installed on $env:COMPUTERNAME.";error=$null}
        }
        if($pkg.PackageState -eq 'InstallPending'){
          return [PSCustomObject]@{ok=$true;verified=$false;method='DISM Get-WindowsPackage';detectedVersion=$osVer;rebootPending=$true;installPending=$true;evidence="$kbId package $($pkg.PackageName) is InstallPending on $env:COMPUTERNAME.";error="$kbId requires a reboot before it becomes active."}
        }
      }
    }catch{
      $dl=& dism.exe /online /get-packages /format:list 2>$null
      $lastName=$null
      foreach($ln in $dl){
        if($ln -match 'Package Identity\s*:\s*(.+)$'){$lastName=$Matches[1].Trim()}
        elseif($lastName -and $lastName -match ('(?i)'+[regex]::Escape($kbId)) -and $ln -match 'State\s*:\s*(.+)$'){
          $st=$Matches[1].Trim()
          if($st -eq 'Installed'){
            return [PSCustomObject]@{ok=$true;verified=$true;method='DISM /get-packages';detectedVersion=$kbId;rebootPending=$rb;installPending=$false;evidence="DISM confirmed $lastName is Installed on $env:COMPUTERNAME.";error=$null}
          }
          if($st -eq 'Install Pending'){
            return [PSCustomObject]@{ok=$true;verified=$false;method='DISM /get-packages';detectedVersion=$osVer;rebootPending=$true;installPending=$true;evidence="$lastName is Install Pending on $env:COMPUTERNAME.";error="$kbId requires a reboot before verification can pass."}
          }
        }
      }
    }
    try{
      $ses=New-Object -ComObject Microsoft.Update.Session
      $srch=$ses.CreateUpdateSearcher()
      $srch.Online=$false
      $hist=$srch.QueryHistory(0, 40)
      foreach($h in $hist){
        if(([int]$h.ResultCode -eq 2 -or [int]$h.ResultCode -eq 3) -and ([string]$h.Title) -match ('(?i)\b'+[regex]::Escape($kbId)+'\b')){
          return [PSCustomObject]@{ok=$true;verified=$true;method='WUA Update History';detectedVersion=$kbId;rebootPending=$rb;installPending=$false;evidence="Windows Update history confirmed '$($h.Title)' installed on $env:COMPUTERNAME (ResultCode $($h.ResultCode)).";error=$null}
        }
      }
    }catch{}
    return [PSCustomObject]@{ok=$true;verified=$false;method='HotFix / DISM / WUA';detectedVersion=$osVer;rebootPending=$rb;installPending=$false;evidence="$kbId was not detected in Win32_QuickFixEngineering, DISM, or Windows Update history on $env:COMPUTERNAME.";error="$kbId not confirmed installed on $env:COMPUTERNAME"}
  }

  try{
    $ses=New-Object -ComObject Microsoft.Update.Session
    $srch=$ses.CreateUpdateSearcher()
    $srch.Online=$false
    $pending=$srch.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
    $stillPending=$false
    foreach($u in $pending.Updates){
      $uUid='';try{$uUid=([string]$u.Identity.UpdateID).Trim().ToLowerInvariant()}catch{}
      if($sourceUpdateId -and $uUid -eq $sourceUpdateId.Trim().ToLowerInvariant()){$stillPending=$true;break}
      if($updateTitle -and ([string]$u.Title).Trim().ToLowerInvariant() -eq $updateTitle.Trim().ToLowerInvariant()){$stillPending=$true;break}
    }
    if(-not $stillPending){
      $hist=$srch.QueryHistory(0, 30)
      foreach($h in $hist){
        $ht=([string]$h.Title).Trim().ToLowerInvariant()
        if(([int]$h.ResultCode -eq 2 -or [int]$h.ResultCode -eq 3) -and ($ht -eq $updateTitle.Trim().ToLowerInvariant() -or ($externalId -and $ht.Contains($externalId.Trim().ToLowerInvariant())))){
          return [PSCustomObject]@{ok=$true;verified=$true;method='WUA History';detectedVersion=$osVer;rebootPending=$rb;installPending=$false;evidence="Windows Update history confirmed '$($h.Title)' installed on $env:COMPUTERNAME.";error=$null}
        }
      }
    }else{
      return [PSCustomObject]@{ok=$true;verified=$false;method='WUA Pending Check';detectedVersion=$osVer;rebootPending=$rb;installPending=$false;evidence="$externalId is still listed as pending in Windows Update on $env:COMPUTERNAME.";error="$externalId is still pending on $env:COMPUTERNAME"}
    }
  }catch{}

  return [PSCustomObject]@{ok=$true;verified=$false;method='WinRM Verify';detectedVersion=$osVer;rebootPending=$rb;installPending=$false;evidence="Could not positively confirm installation of $externalId on $env:COMPUTERNAME.";error="Post-install verification did not confirm $externalId on $env:COMPUTERNAME"}
}

$hintsJoined=($hints -join '|')
if($isLocal){
  $r=& $verifyBlock $kb $extId $uTitle $uType $srcUid $hintsJoined
  [PSCustomObject]@{
    ok=[bool]$r.ok;verified=[bool]$r.verified;transport='Local Host (Windows)'
    method=[string]$r.method;detectedVersion=[string]$r.detectedVersion
    rebootPending=[bool]$r.rebootPending;installPending=[bool]$r.installPending
    evidence=[string]$r.evidence;error=$r.error
  }|ConvertTo-Json -Compress
  exit 0
}

` +
    buildWinRmTlsOptionsPs(60000, 12000) +
    String.raw`
$errs=@()
foreach($t in $targets){
  $isIp=$t -match '^(\d{1,3}\.){3}\d{1,3}$'
  $authList=if($isIp){@('Negotiate','Default')}elseif($auth -eq 'Kerberos'){@('Kerberos','Default')}elseif($auth -eq 'Negotiate'){@('Negotiate','Default')}else{@('Kerberos','Negotiate','Default')}
  foreach($am in $authList){
    if($am -eq 'Kerberos' -and $isIp){continue}
    try{
      $ia=@{ComputerName=$t;Port=$tPort;Authentication=$am;SessionOption=$winrmSessOpt;ScriptBlock=$verifyBlock;ArgumentList=@($kb,$extId,$uTitle,$uType,$srcUid,$hintsJoined)}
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
      if($r){
        [PSCustomObject]@{
          ok=[bool]$r.ok;verified=[bool]$r.verified;transport='WinRM'
          method=[string]$r.method;detectedVersion=[string]$r.detectedVersion
          rebootPending=[bool]$r.rebootPending;installPending=[bool]$r.installPending
          evidence=[string]$r.evidence;error=$r.error
        }|ConvertTo-Json -Compress
        exit 0
      }
      $errs+="WinRM/$am($t): empty verification response"
    }catch{
      $sm=Short-Err $_.Exception.Message
      $errs+="WinRM/$am($t): $sm"
      if($sm -match 'cannot connect to the destination|WinRM service|connection.*refused|timed out'){break}
    }
  }
  if($kb -match '^KB\d{4,8}$'){
    $cim=$null
    try{
      $ca=@{ComputerName=$t;ErrorAction='Stop'}
      if($cred){$ca['Credential']=$cred}
      $ca['SessionOption']=(New-CimSessionOption -Protocol Dcom)
      $cim=New-CimSession @ca
      $hfCim=Get-CimInstance -CimSession $cim -ClassName 'Win32_QuickFixEngineering' -Filter "HotFixID='$kb'" -ErrorAction SilentlyContinue|Select-Object -First 1
      if($hfCim){
        [PSCustomObject]@{
          ok=$true;verified=$true;transport='WMI / CIM (DCOM)';method='CIM Win32_QuickFixEngineering'
          detectedVersion=$kb;rebootPending=$false;installPending=$false
          evidence="CIM Win32_QuickFixEngineering confirmed $kb installed on $t.";error=$null
        }|ConvertTo-Json -Compress
        exit 0
      }
    }catch{$errs+="CIM/DCOM($t): $(Short-Err $_.Exception.Message)"}finally{if($cim){try{Remove-CimSession -CimSession $cim -ErrorAction SilentlyContinue}catch{}}}
  }
}
[PSCustomObject]@{ok=$false;verified=$false;transport=$null;method='WinRM Verify';detectedVersion='';rebootPending=$false;installPending=$false;evidence=($errs -join ' | ');error=($errs -join ' | ')}|ConvertTo-Json -Compress
`
  ).trim();
}
