export function buildCollectWinPsFunction(): string {
  return String.raw`
function Collect-Win{
  param($s,$targetName,$incPending)
  $ErrorActionPreference='SilentlyContinue'
  function Q($c,$f){
    try{
      if($s){if($f){return @(Get-CimInstance -CimSession $s -ClassName $c -Filter $f -ErrorAction Stop)};return @(Get-CimInstance -CimSession $s -ClassName $c -ErrorAction Stop)}
      if($f){return @(Get-CimInstance -ClassName $c -Filter $f -ErrorAction Stop)};return @(Get-CimInstance -ClassName $c -ErrorAction Stop)
    }catch{
      if(-not $s){try{if($f){return @(Get-WmiObject -Class $c -Filter $f -ErrorAction Stop)};return @(Get-WmiObject -Class $c -ErrorAction Stop)}catch{}}
      return @()
    }
  }
  $os=Q 'Win32_OperatingSystem' $null|Select-Object -First 1
  if(-not $os){return $null}
  $cs=Q 'Win32_ComputerSystem' $null|Select-Object -First 1
  $csp=Q 'Win32_ComputerSystemProduct' $null|Select-Object -First 1
  $enc=Q 'Win32_SystemEnclosure' $null|Select-Object -First 1
  $bios=Q 'Win32_BIOS' $null|Select-Object -First 1
  $bb=Q 'Win32_BaseBoard' $null|Select-Object -First 1
  $cpus=Q 'Win32_Processor' $null
  $mem=Q 'Win32_PhysicalMemory' $null
  $bat=Q 'Win32_Battery' $null|Select-Object -First 1
  $cv=if(-not $s){
    Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
  }else{
    $cvObj=@{}
    $cvKey='SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    foreach($sv in @('CurrentBuildNumber','DisplayVersion','ReleaseId','ProductName','CurrentVersion')){
      try{$r=Invoke-CimMethod -CimSession $s -Namespace 'root\default' -ClassName 'StdRegProv' -MethodName 'GetStringValue' -Arguments @{hDefKey=[uint32]2147483650;sSubKeyName=$cvKey;sValueName=$sv} -ErrorAction SilentlyContinue;if($r -and $r.sValue){$cvObj[$sv]=[string]$r.sValue}}catch{}
    }
    try{$ur=Invoke-CimMethod -CimSession $s -Namespace 'root\default' -ClassName 'StdRegProv' -MethodName 'GetDWORDValue' -Arguments @{hDefKey=[uint32]2147483650;sSubKeyName=$cvKey;sValueName='UBR'} -ErrorAction SilentlyContinue;if($ur -and $null -ne $ur.uValue){$cvObj['UBR']=[string]$ur.uValue}}catch{}
    if($cvObj.Count -gt 0){[PSCustomObject]$cvObj}else{$null}
  }
  $pd=@(Q 'Win32_DiskDrive' $null|ForEach-Object{[PSCustomObject]@{model=[string]$_.Model;mediaType=[string]$_.MediaType;busType=[string]$_.InterfaceType;sizeGb=[math]::Round([double]$_.Size/1GB,2);serialNumber=[string]$_.SerialNumber;healthStatus=[string]$_.Status;firmwareVersion=[string]$_.FirmwareRevision}})
  $ld=@(Q 'Win32_LogicalDisk' 'DriveType=3'|Where-Object{$_.Size -and [double]$_.Size -gt 0}|ForEach-Object{$t=[math]::Round([double]$_.Size/1GB,2);$fr=[math]::Round([double]$_.FreeSpace/1GB,2);$us=[math]::Round([math]::Max(0,$t-$fr),2);[PSCustomObject]@{device=[string]$_.DeviceID;mount=[string]$_.DeviceID;label=[string]$_.VolumeName;filesystem=[string]$_.FileSystem;totalGb=$t;usedGb=$us;freeGb=$fr;usedPercent=if($t -gt 0){[math]::Round(($us/$t)*100,1)}else{0}}})
  $gpus=@(Q 'Win32_VideoController' $null|ForEach-Object{[PSCustomObject]@{name=[string]$_.Name;vendor=[string]$_.AdapterCompatibility;vramMb=if($_.AdapterRAM -and [double]$_.AdapterRAM -gt 0){[math]::Round([double]$_.AdapterRAM/1MB,0)}else{$null};driverVersion=[string]$_.DriverVersion;driverDate=[string]$_.DriverDate}})
  $mems=@($mem|ForEach-Object{[PSCustomObject]@{slot=[string]$(if($_.DeviceLocator){$_.DeviceLocator}else{$_.BankLabel});capacityGb=[math]::Round([double]$_.Capacity/1GB,2);speedMhz=if($_.ConfiguredClockSpeed){[int]$_.ConfiguredClockSpeed}elseif($_.Speed){[int]$_.Speed}else{$null};smbiosMemoryType=if($_.SMBIOSMemoryType){[int]$_.SMBIOSMemoryType}else{$null};manufacturer=[string]$_.Manufacturer;partNumber=[string]$_.PartNumber;serialNumber=[string]$_.SerialNumber}})
  $nics=@(Q 'Win32_NetworkAdapterConfiguration' 'IPEnabled=TRUE'|ForEach-Object{$ip=@($_.IPAddress|Where-Object{$_ -and $_ -notmatch ':'})|Select-Object -First 1;$gw=if($_.DefaultIPGateway){[string]($_.DefaultIPGateway|Select-Object -First 1)}else{$null};$dns=if($_.DNSServerSearchOrder){@($_.DNSServerSearchOrder|Where-Object{$_}|Select-Object -First 4)}else{@()};[PSCustomObject]@{name=[string]$_.Description;description=[string]$_.Description;ip=[string]$ip;mac=[string]$_.MACAddress;status='Up';gateway=$gw;dnsServers=$dns}})
  $drvs=@();$sd=@{}
  foreach($d in (Q 'Win32_PnPSignedDriver' 'DeviceName IS NOT NULL')){
    $dn=[string]$d.DeviceName;$dv=[string]$d.DriverVersion
    if(-not $dn -or (-not $dv -and -not $d.DriverProviderName)){continue}
    $dk="$($dn.ToLower())|$dv";if($sd.ContainsKey($dk)){continue};$sd[$dk]=$true
    $hw=if($d.HardWareID -is [array]){[string]($d.HardWareID|Select-Object -First 1)}else{[string]$d.HardWareID}
    $drvs+=[PSCustomObject]@{deviceName=$dn;deviceClass=[string]$d.DeviceClass;provider=[string]$d.DriverProviderName;driverVersion=$dv;driverDate=[string]$d.DriverDate;signer=[string]$d.Signer;infName=[string]$d.InfName;hardwareId=$hw}
    if($drvs.Count -ge 1000){break}
  }
  $c1=$cpus|Select-Object -First 1
  $tc=($cpus|Measure-Object -Property NumberOfCores -Sum).Sum
  $tt=($cpus|Measure-Object -Property NumberOfLogicalProcessors -Sum).Sum
  $bn=if($os.BuildNumber){[string]$os.BuildNumber}elseif($cv){[string]$cv.CurrentBuildNumber}else{$null}
  $ubr=if($cv -and $null -ne $cv.UBR){[string]$cv.UBR}else{$null}
  $fb=if($bn -and $ubr){"$bn.$ubr"}else{$bn}
  $cc=if($enc -and $enc.ChassisTypes){[int]($enc.ChassisTypes|Select-Object -First 1)}else{$null}
  $bo=if($bat){[PSCustomObject]@{chargePercent=if($null -ne $bat.EstimatedChargeRemaining){[int]$bat.EstimatedChargeRemaining}else{$null};statusCode=if($null -ne $bat.BatteryStatus){[int]$bat.BatteryStatus}else{$null};designCapacityMwh=if($bat.DesignCapacity){[int]$bat.DesignCapacity}else{$null}}}else{$null}
  $sw=New-Object System.Collections.Generic.List[object]
  $seenSw=@{}
  function Add-Sw($nm,$ver,$vnd,$ipth,$sz,$src,$cat){
    $n=([string]$nm).Trim();if(-not $n){return}
    $v=([string]$ver).Trim();if(-not $v){$v='Unknown'}
    $key="$($n.ToLower())|$($v.ToLower())|$cat"
    if($seenSw.ContainsKey($key)){return};$seenSw[$key]=$true
    $sw.Add([PSCustomObject]@{name=$n;version=$v;vendor=[string]$vnd;installPath=[string]$ipth;sizeMb=$sz;source=$src;sourceCategory=$cat})
  }
  if(-not $s){
    foreach($rp in @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','Registry::HKEY_USERS\*\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','Registry::HKEY_USERS\*\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')){
      Get-ItemProperty -Path $rp -ErrorAction SilentlyContinue|Where-Object{$_.DisplayName}|ForEach-Object{
        $sz=if($_.EstimatedSize -and [double]$_.EstimatedSize -gt 0){[math]::Round([double]$_.EstimatedSize/1024,2)}else{$null}
        $src=if($rp -like 'HKCU:*' -or $rp -like '*HKEY_USERS*'){'User Registry (HKCU/HKU)'}else{'Remote Registry'}
        Add-Sw $_.DisplayName $_.DisplayVersion $_.Publisher $_.InstallLocation $sz $src 'Registry'
      }
    }
    try{
      Get-AppxPackage -AllUsers -ErrorAction Stop|Where-Object{$_.Name -and -not $_.IsFramework}|Select-Object -First 400|ForEach-Object{
        Add-Sw $_.Name $_.Version $_.Publisher $_.InstallLocation $null 'Microsoft Store / Appx' 'On-Device'
      }
    }catch{
      try{
        Get-AppxPackage -ErrorAction Stop|Where-Object{$_.Name -and -not $_.IsFramework}|Select-Object -First 400|ForEach-Object{
          Add-Sw $_.Name $_.Version $_.Publisher $_.InstallLocation $null 'Microsoft Store / Appx' 'On-Device'
        }
      }catch{}
    }
    try{
      $wg=Get-Command winget.exe -ErrorAction SilentlyContinue
      if($wg){
        $wgOut=@(& $wg.Source list --accept-source-agreements --disable-interactivity 2>$null)
        $wgStart=-1
        for($wi=0;$wi -lt $wgOut.Count;$wi++){
          $cl=(($wgOut[$wi] -replace '\x1b\[[0-9;?]*[ -/]*[@-~]','') -replace '^.*\r','').Trim()
          if($cl -match '^-{5,}'){$wgStart=$wi+1;break}
        }
        if($wgStart -ge 0){
          for($wi=$wgStart;$wi -lt $wgOut.Count;$wi++){
            $ln=(($wgOut[$wi] -replace '\x1b\[[0-9;?]*[ -/]*[@-~]','') -replace '^.*\r','').Trim()
            if(-not $ln -or $ln.Length -lt 10){continue}
            if($ln -match '^\d+\s+(upgrades?|installed)\b|^\d+\s+package\(s\)|^[-\\|/]+$'){continue}
            $cols=$ln -split '\s{2,}'
            if($cols.Count -ge 3){
              Add-Sw $cols[0] $cols[2] '' '' $null 'WinGet Package List' 'Package Manager'
            }
          }
        }
      }
    }catch{}
  }else{
    $regOk=$false
    $tHost=[string]$(if($targetName){$targetName}else{$s.ComputerName})
    try{
      $rk=[Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey('LocalMachine',$tHost)
      foreach($sp in @('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall','SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')){
        $sk=$rk.OpenSubKey($sp);if(-not $sk){continue}
        foreach($n in $sk.GetSubKeyNames()){
          $item=$sk.OpenSubKey($n);if(-not $item){continue}
          $dn=[string]$item.GetValue('DisplayName');if($dn){
            $es=$item.GetValue('EstimatedSize')
            $sz=if($es -and [double]$es -gt 0){[math]::Round([double]$es/1024,2)}else{$null}
            Add-Sw $dn $item.GetValue('DisplayVersion') $item.GetValue('Publisher') $item.GetValue('InstallLocation') $sz 'Remote Registry' 'Registry'
            $regOk=$true
          }
          $item.Close()
        }
        $sk.Close()
      }
      $rk.Close()
    }catch{}
    try{
      $rku=[Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey('Users',$tHost)
      foreach($sid in $rku.GetSubKeyNames()){
        if($sid -notmatch '^S-1-5-21-'){continue}
        foreach($sp in @("$sid\Software\Microsoft\Windows\CurrentVersion\Uninstall","$sid\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall")){
          $sk=$rku.OpenSubKey($sp);if(-not $sk){continue}
          foreach($n in $sk.GetSubKeyNames()){
            $item=$sk.OpenSubKey($n);if(-not $item){continue}
            $dn=[string]$item.GetValue('DisplayName');if($dn){
              $es=$item.GetValue('EstimatedSize')
              $sz=if($es -and [double]$es -gt 0){[math]::Round([double]$es/1024,2)}else{$null}
              Add-Sw $dn $item.GetValue('DisplayVersion') $item.GetValue('Publisher') $item.GetValue('InstallLocation') $sz 'Remote User Registry (HKU)' 'Registry'
              $regOk=$true
            }
            $item.Close()
          }
          $sk.Close()
        }
      }
      $rku.Close()
    }catch{}
    if(-not $regOk){
      foreach($sp in @('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall','SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')){
        try{
          $en=Invoke-CimMethod -CimSession $s -Namespace 'root\default' -ClassName 'StdRegProv' -MethodName 'EnumKey' -Arguments @{hDefKey=[uint32]2147483650;sSubKeyName=$sp} -ErrorAction Stop
          foreach($n in ($en.sNames|Select-Object -First 600)){
            $kp="$sp\$n"
            $dr=Invoke-CimMethod -CimSession $s -Namespace 'root\default' -ClassName 'StdRegProv' -MethodName 'GetStringValue' -Arguments @{hDefKey=[uint32]2147483650;sSubKeyName=$kp;sValueName='DisplayName'} -ErrorAction SilentlyContinue
            if(-not $dr.sValue){continue}
            $vr=Invoke-CimMethod -CimSession $s -Namespace 'root\default' -ClassName 'StdRegProv' -MethodName 'GetStringValue' -Arguments @{hDefKey=[uint32]2147483650;sSubKeyName=$kp;sValueName='DisplayVersion'} -ErrorAction SilentlyContinue
            $pr=Invoke-CimMethod -CimSession $s -Namespace 'root\default' -ClassName 'StdRegProv' -MethodName 'GetStringValue' -Arguments @{hDefKey=[uint32]2147483650;sSubKeyName=$kp;sValueName='Publisher'} -ErrorAction SilentlyContinue
            Add-Sw $dr.sValue $vr.sValue $pr.sValue '' $null 'CIM StdRegProv' 'Registry'
          }
        }catch{}
      }
    }
  }
  foreach($q in (Q 'Win32_QuickFixEngineering' $null|Where-Object{$_.HotFixID}|Select-Object -First 600)){
    Add-Sw ('Windows Hotfix '+[string]$q.HotFixID) ([string]$q.HotFixID) 'Microsoft Corporation' '' $null 'Win32_QuickFixEngineering' 'On-Device'
  }
  $pend=$null
  if((-not $s) -and $incPending){
    $rb=$false
    foreach($rp in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\PackagesPending','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')){
      if(Test-Path $rp -ErrorAction SilentlyContinue){$rb=$true;break}
    }
    $w=@();$wErr=$null;$wCached=$false
    try{
      $ses=New-Object -ComObject Microsoft.Update.Session
      $srch=$ses.CreateUpdateSearcher()
      try{
        $sm=$ses.CreateUpdateServiceManager();$ws=$false;$mu=$false
        foreach($sv in $sm.Services){if($sv.IsManaged){$ws=$true};if($sv.ServiceID -eq '7971f918-a847-4430-9279-4a52d1efe18d'){$mu=$true}}
        if($mu -and -not $ws){$srch.ServerSelection=3;$srch.ServiceID='7971f918-a847-4430-9279-4a52d1efe18d'}
      }catch{}
      $wRes=$null
      try{$wRes=$srch.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")}catch{$onErr=($_.Exception.Message -replace '[\r\n\s]+',' ').Trim();if($onErr.Length -gt 240){$onErr=$onErr.Substring(0,240)};try{$srch.Online=$false;$wRes=$srch.Search("IsInstalled=0 and IsHidden=0 and Type='Software'");$wCached=$true}catch{$wErr=$onErr}}
      if($wRes -and $wRes.Updates){
        foreach($u in $wRes.Updates){
          if($u.Type -eq 2){continue}
          $kbs=@(foreach($k in $u.KBArticleIDs){[string]$k});$cats=@(foreach($c in $u.Categories){[string]$c.Name})
          $catJoin=$cats -join ' '
          if(($catJoin -match '\bdriver(s)?\b') -or (($catJoin + ' ' + [string]$u.Title) -match '\b(bios|uefi|firmware)\b')){continue}
          $uid=$null;$rev=$null;$maxSz=$null;$minSz=$null
          try{$uid=[string]$u.Identity.UpdateID}catch{};try{$rev=[int]$u.Identity.RevisionNumber}catch{};try{$maxSz=[double]$u.MaxDownloadSize}catch{};try{$minSz=[double]$u.MinDownloadSize}catch{}
          $w+=@{title=[string]$u.Title;updateId=$uid;revisionNumber=$rev;maxDownloadSizeBytes=$maxSz;minDownloadSizeBytes=$minSz;type=[int]$u.Type;kbIds=$kbs;severity=[string]$u.MsrcSeverity;categories=$cats;rebootRequired=[bool]$u.RebootRequired}
        }
      }
    }catch{$eMsg=($_.Exception.Message -replace '[\r\n\s]+',' ').Trim();if($eMsg.Length -gt 240){$eMsg=$eMsg.Substring(0,240)};$wErr=$eMsg}
    $pend=[PSCustomObject]@{wua=$w;wuaError=$wErr;wuaCached=[bool]$wCached;rebootPending=[bool]$rb}
  }
  $hw=[PSCustomObject]@{
    systemManufacturer=[string]$cs.Manufacturer;systemModel=[string]$cs.Model;systemFamily=[string]$cs.SystemSKUNumber;domainOrWorkgroup=[string]$cs.Domain;
    hypervisorPresent=[bool]$cs.HypervisorPresent;chassisCode=$cc;productVendor=[string]$csp.Vendor;productName=[string]$csp.Name;productSerial=[string]$csp.IdentifyingNumber;
    systemUuid=[string]$csp.UUID;biosVendor=[string]$bios.Manufacturer;biosVersion=[string]$bios.SMBIOSBIOSVersion;biosReleaseDate=[string]$bios.ReleaseDate;biosSerial=[string]$bios.SerialNumber;
    boardManufacturer=[string]$bb.Manufacturer;boardProduct=[string]$bb.Product;boardSerial=[string]$bb.SerialNumber;
    cpuModel=[string]$c1.Name;cpuManufacturer=[string]$c1.Manufacturer;cpuSocket=[string]$c1.SocketDesignation;
    cpuCores=if($tc){[int]$tc}else{$null};cpuThreads=if($tt){[int]$tt}else{$null};cpuSpeedMhz=if($c1.CurrentClockSpeed){[int]$c1.CurrentClockSpeed}else{$null};cpuMaxClockMhz=if($c1.MaxClockSpeed){[int]$c1.MaxClockSpeed}else{$null};
    ramTotalMb=if($cs -and $cs.TotalPhysicalMemory){[math]::Round([double]$cs.TotalPhysicalMemory/1MB,0)}else{$null};
    ramTotalGb=if($cs -and $cs.TotalPhysicalMemory){[math]::Round([double]$cs.TotalPhysicalMemory/1GB,2)}else{$null};
    ramAvailableGb=if($os.FreePhysicalMemory){[math]::Round([double]$os.FreePhysicalMemory/1MB,2)}else{$null};
    ramModules=$mems;physicalDisks=$pd;disks=$ld;gpus=$gpus;drivers=$drvs;battery=$bo;networkInfo=$nics;
    osName=[string]$(if($os.Caption){$os.Caption}elseif($cv){$cv.ProductName}else{'Windows'});
    osVersion=[string]$(if($os.Version){$os.Version}elseif($cv){$cv.CurrentVersion}else{''});
    osBuild=$fb;osDisplayVersion=[string]$(if($cv -and $cv.DisplayVersion){$cv.DisplayVersion}elseif($cv){$cv.ReleaseId}else{''});
    osInstallDate=[string]$os.InstallDate;osArchitecture=[string]$os.OSArchitecture
  }
  [PSCustomObject]@{os="$($os.Caption) ($($os.Version))";hostname=[string]$cs.Name;hardware=$hw;software=$sw.ToArray();pending=$pend}
}
`;
}
