@echo off
setlocal enabledelayedexpansion
title PatchPulse Enterprise Installer ^& Dependency Check

set "SCRIPT_DIR=%~dp0"
if "%SCRIPT_DIR:~-1%"=="\" set "SCRIPT_DIR=%SCRIPT_DIR:~0,-1%"
cd /d "%SCRIPT_DIR%"

echo ========================================================
echo   PatchPulse Enterprise Server ^& Agent Installer
echo   Checking system prerequisites and dependencies...
echo ========================================================

:: 1. Check Administrator Elevation (Auto-elevate via UAC if double-clicked)
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo [*] Administrator privileges required for Node.js setup and firewall rules.
    echo [*] Requesting Administrator elevation...
    set "SELF_FILE=%~f0"
    powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$q=[char]34; $d=$env:SCRIPT_DIR; $f=$env:SELF_FILE; Start-Process cmd.exe -ArgumentList ('/k cd /d '+$q+$d+$q+' && '+$q+$f+$q) -Verb RunAs" >nul 2>&1
    if !errorLevel! equ 0 exit /b 0
    echo [!] ERROR: Please run this installer as Administrator ^(Right click -^> Run as administrator^).
    pause
    exit /b 1
)
echo [OK] Running with Administrator privileges.

:: Resolve and validate PORT once (default 3000, integer 1-65535)
if not defined PORT set "PORT=3000"
echo !PORT!| findstr /r "^[1-9][0-9]*$" >nul || (
    echo [!] ERROR: PORT must be an integer 1-65535 ^(got "!PORT!"^).
    pause
    exit /b 1
)
:: Length gate runs before GTR to avoid 32-bit signed int overflow in cmd.exe
if "!PORT:~5!" neq "" (
    echo [!] ERROR: PORT must be an integer 1-65535 ^(got "!PORT!"^).
    pause
    exit /b 1
)
if !PORT! GTR 65535 (
    echo [!] ERROR: PORT must be an integer 1-65535 ^(got "!PORT!"^).
    pause
    exit /b 1
)

:: 2. Check Node.js Runtime (Node.js 22 LTS or newer required)
set "NEED_NODE=0"
where node >nul 2>&1
if %errorLevel% neq 0 (
    set "NEED_NODE=1"
) else (
    for /f "delims=" %%g in ('node --version 2^>nul') do set "NODE_VER=%%g"
    for /f "tokens=1,2 delims=." %%a in ("!NODE_VER:v=!") do (
        set "NODE_MAJOR=%%a"
        set "NODE_MINOR=%%b"
    )
    if not defined NODE_MAJOR set "NEED_NODE=1"
    if defined NODE_MAJOR (
        if !NODE_MAJOR! lss 22 (
            echo [!] Node.js !NODE_VER! is older than required Node.js 22 LTS.
            set "NEED_NODE=1"
        )
    )
)

if "!NEED_NODE!"=="1" (
    echo [*] Downloading and verifying latest Node.js 22 LTS installer...
    powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; $base='https://nodejs.org/dist/latest-v22.x'; $sums=(Invoke-WebRequest -UseBasicParsing -Uri ($base+'/SHASUMS256.txt')).Content; $line=(($sums -split '\r?\n') | Where-Object { $_ -match '^([0-9a-fA-F]{64})\s+(node-v22\.\d+\.\d+-x64\.msi)\s*$' } | Select-Object -First 1); if(-not $line){ throw 'Could not locate latest Node.js 22 x64 MSI checksum.' }; $parts=$line.Trim() -split '\s+'; $expected=$parts[0].ToLower(); $file=$parts[1]; $out=Join-Path $env:TEMP 'node_installer.msi'; Invoke-WebRequest -UseBasicParsing -Uri ($base+'/'+$file) -OutFile $out; $actual=(Get-FileHash -Path $out -Algorithm SHA256).Hash.ToLower(); if($actual -ne $expected){ Remove-Item -Force $out -ErrorAction SilentlyContinue; throw ('SHA-256 verification failed for '+$file) }; Write-Output ('Verified '+$file+' (SHA-256 '+$actual.Substring(0,12)+'...)')"
    if !errorLevel! neq 0 (
        echo [!] Failed to download or verify Node.js 22 LTS automatically. Please install Node.js 22 LTS or newer manually from https://nodejs.org
        if exist "%TEMP%\node_installer.msi" del /q "%TEMP%\node_installer.msi" >nul 2>&1
        pause
        exit /b 1
    )
    if exist "%TEMP%\node_installer.msi" (
        echo [*] Removing older Node.js MSI installations ^(versions below 22^)...
        powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Continue'; $paths=@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'); $found=Get-ItemProperty -Path $paths -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -eq 'Node.js' -and $_.DisplayVersion -match '^(\d+)\.' -and [int]$Matches[1] -lt 22 }; foreach($item in $found){ $ver=$item.DisplayVersion; $code=$item.PSChildName; if($code -match '^\{[0-9A-Fa-f-]{36}\}$'){ Write-Output ('Removing older Node.js v'+$ver+' ('+$code+')...'); $p=Start-Process -FilePath 'msiexec.exe' -ArgumentList @('/x',$code,'/qn','/norestart') -Wait -PassThru; if($p.ExitCode -ne 0 -and $p.ExitCode -ne 3010){ Write-Output ('[WARN] Uninstall returned code '+$p.ExitCode+' for Node.js v'+$ver) } } else { Write-Output ('[WARN] Skipping non-MSI Node.js entry v'+$ver+' (uninstall manually if needed).') } }"
        echo [*] Installing Node.js 22 LTS silently...
        msiexec.exe /i "%TEMP%\node_installer.msi" /qn /norestart
        set "MSI_RC=!errorLevel!"
        del /q "%TEMP%\node_installer.msi" >nul 2>&1
        if not "!MSI_RC!"=="0" if not "!MSI_RC!"=="3010" (
            echo [!] Node.js installer exited with code !MSI_RC!. Please install Node.js 22 LTS or newer manually from https://nodejs.org
            pause
            exit /b 1
        )
        if "!MSI_RC!"=="3010" echo [*] Node.js installed; a reboot may be required later.
        set "PATH=%ProgramFiles%\nodejs;!PATH!"
    ) else (
        echo [!] Node.js installer file missing after download. Please install Node.js 22 LTS or newer manually from https://nodejs.org
        pause
        exit /b 1
    )
)

set "NODE_VER="
set "NODE_MAJOR="
for /f "delims=" %%g in ('node --version 2^>nul') do set "NODE_VER=%%g"
if not defined NODE_VER (
    echo [!] Node.js still not found in PATH. Restart this terminal and try again.
    pause
    exit /b 1
)
for /f "tokens=1 delims=." %%a in ("!NODE_VER:v=!") do set "NODE_MAJOR=%%a"
if not defined NODE_MAJOR (
    echo [!] Could not parse active Node.js version "!NODE_VER!". Remove older Node.js copies and retry.
    pause
    exit /b 1
)
if !NODE_MAJOR! lss 22 (
    echo [!] Active node.exe in PATH is still !NODE_VER! ^(expected Node.js 22 LTS or newer^). Remove any portable/nvm Node.js copies appearing earlier in PATH and retry.
    pause
    exit /b 1
)
echo [OK] Node.js version !NODE_VER! detected.
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$seen=@{}; $bins=(& where.exe node 2>$null) | Where-Object { $_ -and (Test-Path -LiteralPath $_) }; foreach($b in $bins){ $norm=$b.Trim().ToLowerInvariant(); if($seen.ContainsKey($norm)){ continue }; $seen[$norm]=$true; try { $v=(& $b --version 2>$null).Trim(); if($v -match '^v(\d+)\.' -and [int]$Matches[1] -lt 22){ Write-Output ('[WARN] Extra older Node.js binary found: '+$b+' ('+$v+'). Remove it manually (e.g., nvm uninstall or delete portable folder).') } } catch {} }"

:: 3. Check NPM
where npm >nul 2>&1
if %errorLevel% neq 0 (
    echo [!] npm is missing. Please reinstall Node.js.
    pause
    exit /b 1
)
echo [OK] npm package manager ready.

:: 4. Install Application Dependencies
echo [*] Installing application dependencies via npm...
call npm install
if %errorLevel% neq 0 (
    echo [!] Failed to install node modules. Please check your network connection.
    pause
    exit /b 1
)
echo [OK] Dependencies installed successfully.

:: 5. Initialize .env configuration
if not exist ".env" (
    if exist ".env.example" (
        copy /Y ".env.example" ".env" >nul
        echo [OK] Initialized .env configuration from template.
    )
)

:: 6. Build Production Artifacts
echo [*] Building production bundle ^(Vite + Esbuild^)...
call npm run build
if %errorLevel% neq 0 (
    echo [!] Build failed. Please check TypeScript lints.
    pause
    exit /b 1
)
echo [OK] Production build successfully compiled.

:: 7. Choose install mode (Service vs. standalone) so one owner manages the firewall rule
set "INSTALL_SVC=prompt"
if /i "%~1"=="--service" set "INSTALL_SVC=yes"
if /i "%~1"=="--no-service" set "INSTALL_SVC=no"

if /i "!INSTALL_SVC!"=="prompt" (
    echo.
    choice /c YN /n /t 10 /d Y /m "Install and start PatchPulse as an automatic Windows Service? [Y/N, default Y in 10s]: "
    if errorlevel 2 (
        set "INSTALL_SVC=no"
    ) else (
        set "INSTALL_SVC=yes"
    )
)

:: 8. Configure Windows Firewall (Domain + Private profiles only) or delegate to windows-service.ps1
set "SERVICE_INSTALLED=0"
if /i "!INSTALL_SVC!"=="yes" (
    echo [*] Installing and starting PatchPulse Windows Service on port !PORT!...
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "scripts\windows-service.ps1" -Action install -InstallDir "%SCRIPT_DIR%" -Port !PORT!
    if !errorLevel! neq 0 (
        echo [!] WARNING: Could not register Windows Service automatically. You can retry with service-control.bat or run start-patchpulse.bat.
    ) else (
        set "SERVICE_INSTALLED=1"
    )
) else (
    echo [*] Opening Windows Firewall port !PORT! ^(Domain and Private profiles^)...
    netsh advfirewall firewall delete rule name="PatchPulse Web Console (TCP !PORT!)" >nul 2>&1
    netsh advfirewall firewall add rule name="PatchPulse Web Console (TCP !PORT!)" dir=in action=allow protocol=TCP localport=!PORT! profile=domain,private >nul 2>&1
    if !errorLevel! neq 0 (
        echo [!] WARNING: Could not add Windows Firewall rule automatically. Allow TCP !PORT! manually if remote devices need access.
    ) else (
        echo [OK] Firewall rule configured for TCP !PORT!.
    )
)

echo.
echo ========================================================
echo   INSTALLATION COMPLETE
echo ========================================================
echo.
if "!SERVICE_INSTALLED!"=="1" (
    echo PatchPulse is running as an automatic Windows Service!
    echo Admins on this network can open in their browser:
    echo   http://%COMPUTERNAME%:!PORT!
    echo   http://localhost:!PORT!
    echo.
    echo Manage the service anytime ^(Start / Stop / Restart / Uninstall^):
    echo   service-control.bat
) else (
    echo You can now start PatchPulse interactively by running:
    echo   start-patchpulse.bat
    echo Or install the Windows Service later using:
    echo   service-control.bat
    echo.
    echo Local console URL:
    echo   http://localhost:!PORT!
)
echo.
pause

