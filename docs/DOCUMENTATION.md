# PatchPulse v1.0.0 — Complete Documentation

Single consolidated reference covering requirements, first-time setup, deployment, commands, scripts, connector/agent protocol, environment variables, security architecture, engineering audit history, and pre-release verification.

> **Requires Node.js `>=22.0.0`** across `package.json`, Windows installers, service scripts, and smoke tests.
> **Contributors & AI Agents:** Follow [`AGENTS.md`](../AGENTS.md) before modifying code.

---

## Table of Contents

1. [Overview & Architecture](#1-overview--architecture)
2. [Requirements & Prerequisites](#2-requirements--prerequisites)
   - [Control-Plane Server Host](#21-control-plane-server-host)
   - [Managed Endpoints](#22-managed-endpoints)
   - [Network, Ports & Firewall Matrix](#23-network-ports--firewall-matrix)
   - [Outbound HTTPS Allowlist (Pull-Only)](#24-outbound-https-allowlist-pull-only)
   - [Windows Service Wrapper Requirements](#25-windows-service-wrapper-requirements)
3. [First-Time Setup & Deployment Guide](#3-first-time-setup--deployment-guide)
   - [Local Development](#31-local-development)
   - [Windows Server Setup (Recommended)](#32-windows-server-setup-recommended)
   - [Linux / macOS / CI Production Launch](#33-linux--macos--ci-production-launch)
   - [Reverse Proxy, TLS & Network Exposure](#34-reverse-proxy-tls--network-exposure)
   - [First-Time Console Checklist](#35-first-time-console-checklist)
   - [On-Premises Connector & Standalone Agent Rollout](#36-on-premises-connector--standalone-agent-rollout)
   - [Backups, Restore & Disaster Recovery](#37-backups-restore--disaster-recovery)
4. [Command, Script & Configuration Reference](#4-command-script--configuration-reference)
   - [npm Scripts (`package.json`)](#41-npm-scripts-packagejson)
   - [Test Suites (`tests/`)](#42-test-suites-tests)
   - [Windows Batch Scripts (Project Root)](#43-windows-batch-scripts-project-root)
   - [PowerShell Scripts (`scripts/`)](#44-powershell-scripts-scripts)
   - [On-Premises Connector (`connector/onprem-connector.ts`)](#45-on-premises-connector-connectoronprem-connectorts)
   - [Standalone Host Agent (`patchpulse-agent.mjs`)](#46-standalone-host-agent-patchpulse-agentmjs)
   - [Environment Variables Reference](#47-environment-variables-reference)
5. [Security Architecture & Hardening](#5-security-architecture--hardening)
   - [Core Security Controls](#51-core-security-controls)
   - [Open Deployment Prerequisites](#52-open-deployment-prerequisites)
   - [Security Audit Issues Resolved](#53-security-audit-issues-resolved)
   - [Verified Safeguards & PoC Summary](#54-verified-safeguards--poc-summary)
6. [Engineering Audit & Release History](#6-engineering-audit--release-history)
7. [Pre-Release Verification Checklist](#7-pre-release-verification-checklist)

---

## 1. Overview & Architecture

PatchPulse is a single-workspace enterprise patch governance, asset inventory, vulnerability compliance reporting, and staged **OS-only** patch rollout control plane.

- **Single-Workspace Operator Console:** Browsing, scanning, and AD/CIDR discovery work without permanent login walls or Read-Only Mode locks. Credentials are requested **on demand only when making device changes** (install, uninstall, OS patch deploy, rollback), with optional saving to the encrypted Credential Vault.
- **Automatic Saved Credentials:** Profiles stored in the AES-256-GCM Credential Vault apply automatically across compatible device scans, AD discovery, and remote actions without manual binding.
- **OS-Only Patching, Read-Only Full Inventory:** Devices are inventoried read-only for hardware, BIOS version, PnP drivers, installed software, OS version, and hotfixes. Online advisory checks, downloads, install sequences, and deployments target **OS updates and patches only** (BIOS/firmware, hardware drivers, and third-party software updates are disabled; manual uninstall remains available).
- **Zero Telemetry:** All external calls are pull-only (threat intelligence feeds and allowlisted patch downloads).
- **Portable SQLite Storage & Crash Failsafes:** Normalized relational SQLite database (`data/patchpulse.sqlite`) with WAL mode, per-target checkpointing, startup crash reconciliation, resumable HTTP `Range` `.part` downloads with SHA-256 verification, rotating pre-change auto-snapshots (`data/backups/auto/`), and passphrase-encrypted `.ppbackup` disaster recovery archives.

### Modular Layout

```text
├── shared/                Build stamp (`buildInfo.ts`), types, risk/compliance/impact math, install sequence, logging contracts, update source registry
│   ├── types/             `index.ts` barrel + domain contracts (auth, assets, updates, operations)
│   └── update-sources/    `index.ts` barrel + Microsoft endpoint allowlists, feed URLs, hostname matchers
├── server/                Express API, execution engine, SQLite storage, remote Windows/POSIX scanners
│   ├── adapters/          Local host probes, version matching, network reachability
│   ├── domain-scan/       IPv4 CIDR math, AD/LDAP discovery, TCP port scanner, auto-discovery scheduler & group rules
│   ├── engine/            Tenant context, startup crash recovery, pre-install safety checks, `deployments/`, reboot orchestration, `rollback/`, uninstalls, reporting
│   ├── feeds/             External threat feed sync, host telemetry scoring, fixed-version resolution & vulnerability assessor
│   ├── inventory/         OS-specific hardware/software PowerShell/POSIX collectors & batch inventory scanner
│   ├── logging-audit/     Activity tracker, SHA-256 hash-chained audit service, redaction, remote PC logs, daily JSONL system logs
│   ├── patch-repo/        Tenant-confined path validation, manifest/scanning, staging/preflight, resumable `.part` downloader, Windows catalog downloader
│   ├── remote-scan/       WinRM/SSH/SNMP inventory, automatic vault credential matching, pending update, deploy & uninstall runners
│   ├── routes/            REST API routers (`admin/`, `assets/`, `credentials/`, `deployments/`, `backups.ts`, `connector.ts`, `logsAudit.ts`, `patchRepo.ts`, `updates.ts`, `workspace.ts`)
│   ├── security/          SQLite-backed rate-limit/upload guards, auth/RBAC middleware, `keyStore.ts`, `tokensAndCrypto.ts`, AES-256-GCM vault, SSRF-hardened HTTPS validator
│   ├── services/          Modular `.ppbackup` engine (`backup/`), standalone agent script builder, Wake-on-LAN
│   └── storage/           Store/seed/types + `sqlite/` (`connection.ts`, `db.ts`, `vaultDb.ts`, `backupDb.ts`, `schema/`, `tenant/`, `codecs/`)
├── src/                   React + Tailwind CSS frontend (5-view console: Overview/Endpoints, Patches, Deployments, Credentials, Settings + Guide/Wizard)
├── connector/             Outbound-only on-premises relay & scanner (`onprem-connector.ts`)
├── scripts/               `windows-service.ps1` (native Windows Service installer) & `windows-smoke-test.ps1` (read-only diagnostics)
├── tests/                 12 `kebab-case` domain test suites (88 tests) + `helpers/testFixtures.ts`
└── docs/                  `DOCUMENTATION.md` (this consolidated guide)
```

---

## 2. Requirements & Prerequisites

### 2.1 Control-Plane Server Host

| Requirement | Minimum / Recommended | Notes |
| :--- | :--- | :--- |
| **Operating System** | **Windows Server** (primary target) or Linux / macOS | Windows Server supports native `install.bat`, `service-control.bat`, WinRM/AD/LDAP, and `scripts/windows-service.ps1`. Linux/macOS run the control plane cleanly for dev, CI, or reverse-proxied connector deployments. |
| **Node.js** | **`>=22.0.0`** (Node.js 22 LTS) | Enforced in `package.json` (`engines.node`), `install.bat`, `start-patchpulse.bat`, `scripts/windows-service.ps1`, and `scripts/windows-smoke-test.ps1`. On Windows, `install.bat` auto-downloads and SHA-256 verifies `latest-v22.x` if missing or below 22. |
| **npm** | Bundled with Node.js 22 LTS | Required for dependency installation and builds. |
| **CPU & RAM** *(recommended sizing)* | 2 vCPU / 4 GB RAM (small fleet); 4+ vCPU / 8+ GB RAM (large fleets / concurrent uploads & scans) | Not enforced in code; sized for SQLite WAL, concurrent scans (max 64 workers), and `128 MB` `.ppbackup` archive operations. |
| **Disk Space** *(recommended sizing)* | 10 GB+ free (OS + app + SQLite + logs) **plus** staged OS patch storage | Staged Windows cumulative updates can require hundreds of MB to multiple GB per release inside `patch-repository/`. Allocate extra space if keeping multiple `.ppbackup` snapshots in `data/backups/`. |
| **Privileges** | Administrator on Windows for `install.bat` and `service-control.bat` | Both scripts auto-elevate via UAC for service registration and firewall rules. |
| **Reverse Proxy (Production)** | IIS ARR, Caddy, or Nginx on localhost | Strongly recommended for remote/multi-admin access to terminate TLS and enforce SSO/MFA (see [Section 3.4](#34-reverse-proxy-tls--network-exposure)). |
| **Connector Host `tsx`** | `npm install` (with devDeps) or `npm install -g tsx` | Needed **only** when running `connector/onprem-connector.ts`. Locked-down hosts should use the zero-dependency standalone agent (`node patchpulse-agent.mjs`). |

### 2.2 Managed Endpoints

- **Windows (Primary):** Windows Server 2008 R2+ and Windows 10/11. PowerShell scripts use `Get-CimInstance` with automatic `Get-WmiObject` fallback for older hosts, guarded `Get-AppxPackage` enumeration, and Windows Update COM (`Type='Software'`) / `Get-HotFix` queries.
  - Enable **WinRM** (`5985` HTTP or `5986` HTTPS with trusted certificate preferred) and ensure the service account / saved credential has local Administrator permissions for remote deployments, rollbacks, or uninstalls.
  - Optional: Windows System Restore enabled if using pre-patch restore checkpoints (`Checkpoint-Computer`).
- **Linux / Network Devices (Read-Only Inventory & Discovery):** Reachable over SSH (`22`) or SNMPv3 (`161/UDP`) for read-only discovery/inventory. Online OS patching targets Windows OS updates/KBs only.

### 2.3 Network, Ports & Firewall Matrix

| Direction | Protocol / Port | Purpose | Scope / Hardening |
| :--- | :--- | :--- | :--- |
| **Inbound → Server** | TCP `PORT` (default `3000`) | Web console & REST API | Single rule named `PatchPulse Web Console (TCP <PORT>)` scoped to **`domain,private` profiles only** — owned by `install.bat` for `--no-service`, or exclusively by `windows-service.ps1` for `--service` (see [§3.2](#32-windows-server-setup-recommended)). Behind a reverse proxy, set `PATCHPULSE_HOST=127.0.0.1` and block off-box access to `PORT`. |
| **Server → Endpoints** | TCP `5985` / `5986` | WinRM remote inventory, pending updates, deploy, uninstall, reboot | Prefer `5986` (HTTPS/TLS) with trusted certificates in production. |
| **Server → Endpoints** | TCP `445`, `135`, `3389` (`139` fallback) | Default CIDR/AD read-only reachability & OS fingerprinting probes | `DEFAULT_READ_ONLY_PORTS = [445, 135, 5985, 5986, 3389]`. |
| **Server → Domain Controller** | TCP `389` / `636` | Active Directory LDAP / LDAPS computer discovery | Prefer `636` (LDAPS/TLS). |
| **Server → Network / Linux** | TCP `22` / UDP `161` | Optional SSH / SNMPv3 read-only probing | Only when targeting non-Windows devices. |
| **Connector / Agent → Server** | Outbound HTTPS (`443` via proxy) | Outbound-only heartbeats, job polling, signed result upload, staged patch download | **Zero inbound firewall ports** required on connector subnets. Non-loopback `http://` is blocked unless `--allow-insecure-http` / `PATCHPULSE_ALLOW_INSECURE_HTTP=true` is explicitly set. |

### 2.4 Outbound HTTPS Allowlist (Pull-Only)

If the control plane sits behind an egress proxy or firewall, allow outbound HTTPS (`443`) to these pull-only advisory and Windows OS update endpoints defined in `shared/update-sources/`:

- **Threat & Lifecycle Feeds:**
  - `api.msrc.microsoft.com` (Microsoft MSRC CVRF advisories)
  - `www.cisa.gov` (CISA Known Exploited Vulnerabilities JSON)
  - `api.first.org` (FIRST EPSS scores)
  - `services.nvd.nist.gov` (NIST NVD CVE 2.0 API; optional `NVD_API_KEY` increases rate limits)
  - `api.osv.dev` (OSV vulnerability API)
  - `endoflife.date` (OS lifecycle API)
- **Windows Update Catalog & OS Binary Downloads:**
  - `www.catalog.update.microsoft.com`, `windowsupdate.com`, `*.windowsupdate.com`, `*.update.microsoft.com`, `*.windowsupdate.microsoft.com`, `*.download.windowsupdate.com`, `*.download.microsoft.com`, `*.delivery.mp.microsoft.com`, `*.dl.delivery.mp.microsoft.com`, `*.prod.do.dsp.mp.microsoft.com`, `tsfe.trafficshaping.dsp.mp.microsoft.com`, `wustat.windows.com`, `ntservicepack.microsoft.com`, `go.microsoft.com`, `adl.windows.com`, `*.azureedge.net`, `definitionupdates.microsoft.com`, `*.wd.microsoft.com`, `wdcp.microsoft.com`, `*.smartscreen.microsoft.com`, `*.checkappexec.microsoft.com`, `packages.microsoft.com`, `msdefender.download.prss.microsoft.com`, `crl.microsoft.com`

### 2.5 Windows Service Wrapper Requirements

`scripts/windows-service.ps1` compiles a lightweight, zero-dependency `.NET Framework 4` `ServiceBase` wrapper (`dist-service\PatchPulseService.exe`) using:
- `%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe` (or 32-bit `Framework\v4.0.30319\csc.exe`).
- **Automatic fallback:** If `csc.exe` is unavailable on the host, the script registers a `SYSTEM`-level On-Startup Scheduled Task (`<ServiceName> Server`) running `dist-service\start-task.cmd` with production environment variables.

---

## 3. First-Time Setup & Deployment Guide

### 3.1 Local Development

```bash
npm install
cp .env.example .env
npm run dev
```

Open `http://localhost:3000`. The dev server runs Express with Vite middleware on port `3000` (all runtime data stores under `data/patchpulse.sqlite`).

### 3.2 Windows Server Setup (Recommended)

1. **Automated Install (as Windows Service):**
   Run from an elevated prompt (or double-click; `install.bat` auto-elevates):
   ```cmd
   install.bat --service
   ```
   To use a custom port (valid range `1–65535`):
   ```cmd
   set PORT=8443
   install.bat --service
   ```
   - Checks/installs Node.js 22 LTS (SHA-256 verified against `SHASUMS256.txt`).
   - Runs `npm install` and `npm run build`.
   - Delegates firewall rule creation (`PatchPulse Web Console (TCP <PORT>)`, `domain,private` only) and service registration exclusively to `scripts/windows-service.ps1` (clears any stale `PatchPulse Web Console (TCP *)` rules first).

2. **Automated Install (Without Service — Interactive Launch):**
   ```cmd
   install.bat --no-service
   ```
   Creates the `PatchPulse Web Console (TCP <PORT>)` firewall rule directly on `domain,private`, skips service registration, and prints the `start-patchpulse.bat` URLs. Then launch interactively with:
   ```cmd
   start-patchpulse.bat
   ```
   (`start-patchpulse.bat` checks Node `>=22`, builds if `dist/` or `dist-server/server.js` is missing/stale, defaults to `NODE_ENV=production` with `PATCHPULSE_ALLOW_DISK_KEYS=true` when env secrets are unset, and starts the control plane.)

3. **Manage the Installed Service:**
   Run `service-control.bat` for the interactive menu:
   - `[1]` Status & URLs · `[2]` Install/Reinstall & Start · `[3]` Start · `[4]` Stop · `[5]` Restart · `[6]` Uninstall (removes `dist-service\` and preserves `data\` database & backups) · `[0]` Exit.

4. **Verify Host Readiness (Read-Only):**
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\windows-smoke-test.ps1 -RepoRoot . -ServerPort 3000
   ```
   Pass `-Domain corp.example.com` and `-TargetHost PC-01.corp.example.com` to also test AD LDAP and WinRM connectivity read-only. If using a custom port (e.g., `8443`), pass `-ServerPort 8443` to confirm the single firewall rule matches.

### 3.3 Linux / macOS / CI Production Launch

```bash
npm run build
NODE_ENV=production \
  PATCHPULSE_SESSION_SECRET="<32+-char-random>" \
  PATCHPULSE_CONNECTOR_SECRET="<32+-char-random>" \
  PATCHPULSE_VAULT_KEY="<32+-char-random>" \
  npm start
```

Single-node appliance option (persists generated keys in `data/.patchpulse-keys.json` with `0600` POSIX permissions):

```bash
NODE_ENV=production PATCHPULSE_ALLOW_DISK_KEYS=true npm start
```

> **Precedence rule:** Environment variables always take precedence and are never written to disk. When `PATCHPULSE_ALLOW_DISK_KEYS=true`, disk keys fill **only** the unset secrets. Any secret set in the environment that is shorter than 32 characters always fails startup.
> **Windows users:** Use `start-patchpulse.bat` (or `install.bat` / `service-control.bat`) instead of POSIX `VAR=value` syntax.

### 3.4 Reverse Proxy, TLS & Network Exposure

Node serves plain HTTP on `PORT` (default `3000`). Because PatchPulse operates in single-workspace mode with no built-in login wall, expose it beyond a trusted admin workstation only behind a local TLS + SSO/MFA reverse proxy (IIS ARR, Caddy, or Nginx):

1. Set `PATCHPULSE_HOST=127.0.0.1` so Node accepts connections only from the local proxy.
2. Set `PATCHPULSE_TRUST_PROXY=1` (matching your proxy hop count) so Express derives client IPs and HSTS headers accurately.
3. Terminate HTTPS at the proxy and require corporate authentication (SSO/MFA/IP restriction).
4. Block direct off-box inbound access to TCP `3000` (or your custom `PORT`).

### 3.5 First-Time Console Checklist

1. **Startup Setup Wizard:** Configure your workspace organization, optionally save initial `Domain User / Password` credentials (tested against host/IP + port), and optionally run AD/CIDR discovery.
2. **Import & Select Devices:** Imported hosts enroll without automatic post-import scans; select target endpoints explicitly and click **Scan** to pull read-only hardware, OS, driver, hotfix, and software inventory.
3. **Run Threat Check:** Pull OS advisories (CISA KEV, MSRC, EPSS, NVD) and review **Patches → Missing & Priority** (phased order: Servicing Stack → OS/Cumulative Updates).
4. **Stage & Verify OS Patches:** Download required OS installers into Patch Storage (verified by SHA-256) or stage them offline.
5. **Pre-Flight & Deploy:** Review impact estimates, enable pre-patch restore checkpoints in **Settings → Policy & Safety** if desired, configure reboot waves (`Staggered`, `Immediate`, or `VerifyOnly`), and deploy. Credentials are prompted on demand if not already saved in the Vault.
6. **Configure Backups:** Set up automated encrypted `.ppbackup` archives in **Settings → Backup & Restore** and verify a restore drill before production rollout.

### 3.6 On-Premises Connector & Standalone Agent Rollout

For private subnets with no inbound firewall rules, deploy an outbound-only connector or agent:

1. Create a connector in the UI (or via `POST /api/connectors`) and copy its **ID**, short-lived **token** (`ppc_...`), and **payload signing key** (64-char hex).
2. **Locked-down hosts (recommended, zero npm dependencies):** Download `patchpulse-agent.mjs` from `GET /api/connector/agent.mjs` and run directly with Node 22+:
   ```bash
   PATCHPULSE_URL="https://patchpulse.example.com" \
   PATCHPULSE_CONNECTOR_ID="conn-nyc" \
   PATCHPULSE_CONNECTOR_TOKEN="<token>" \
   PATCHPULSE_CONNECTOR_SIGNING_KEY="<signing-key>" \
   node patchpulse-agent.mjs --watch --interval=30
   ```
3. **Dev/full-repo hosts (`tsx` required):** See [Section 4.5](#45-on-premises-connector-connectoronprem-connectorts). Prefer environment variables over CLI flags so tokens stay out of shell history and process lists.

### 3.7 Backups, Restore & Disaster Recovery

- **Runtime database:** `data/patchpulse.sqlite` (override with `PATCHPULSE_SQLITE_FILE`). Legacy JSON shards and `vault-store.json` migrate automatically once on startup and are archived.
- **Automatic pre-change snapshots:** Rolling WAL-safe SQLite copies (max 5) saved under `data/backups/auto/` before deployments, rollbacks, and uninstalls.
- **Encrypted `.ppbackup` archives:** Configured in **Settings → Backup & Restore** (optional external mirror via `PATCHPULSE_BACKUP_DIR`). Read cap is `128 MB`.
- **Master Vault key backup:** If pinning `PATCHPULSE_VAULT_KEY` via env vars, store it safely in your secrets manager (in-app rotation is disabled while pinned). If using `data/.patchpulse-keys.json`, back it up securely alongside `.ppbackup` files.

---

## 4. Command, Script & Configuration Reference

### 4.1 npm Scripts (`package.json`)

| Command | Underlying Action | Purpose |
| :--- | :--- | :--- |
| `npm install` | Installs dependencies | Required before first run or after dependency changes. |
| `npm run dev` | `tsx server.ts` | Starts the dev server with Vite middleware on port `3000`. |
| `npm run build` | `vite build && esbuild server.ts --bundle --platform=node --format=esm --packages=external --outfile=dist-server/server.js` | Builds frontend (`dist/`) and server bundle (`dist-server/server.js`). |
| `npm start` | `node dist-server/server.js` | Runs the compiled production server. |
| `npm run preview` | `vite preview` | Previews the built frontend bundle only (no API server). |
| `npm run lint` | `tsc --noEmit` | Strict TypeScript check (`strict`, `noUnusedLocals`, `noUnusedParameters`). |
| `npm test` | `tsx --test "tests/*.test.ts"` | Runs all 12 domain test suites (88 tests); quoted so Node expands the glob consistently on POSIX and Windows. |
| `npm run clean` | Node script deleting `dist` and `dist-server` | Removes `npm run build` outputs only (`dist-service/` is removed by `windows-service.ps1 -Action uninstall`). |

### 4.2 Test Suites (`tests/`)

Run a single suite: `npx tsx --test tests/<file>.test.ts`

- `tests/assets-and-discovery.test.ts`
- `tests/audit-regressions.test.ts`
- `tests/compliance-and-risk.test.ts`
- `tests/crash-failsafe-recovery.test.ts`
- `tests/credentials-and-sources.test.ts`
- `tests/deployments-and-approvals.test.ts`
- `tests/extended-coverage.test.ts`
- `tests/logging-and-auditing.test.ts`
- `tests/patch-repo-and-windows-downloads.test.ts`
- `tests/security-and-api.test.ts`
- `tests/storage-and-backups.test.ts`
- `tests/uninstall-and-rollback.test.ts`

*(Shared fixtures live in `tests/helpers/testFixtures.ts` — do not rename to `*.test.ts`. Note that running `npm test` writes temporary `test-*`/`tenant-*` folders into gitignored `patch-repository/`.)*

### 4.3 Windows Batch Scripts (Project Root)

| Script | Flags / Env | What It Does |
| :--- | :--- | :--- |
| `install.bat` | Optional arg: `--service` or `--no-service`; respects `PORT` (`1–65535`, default `3000`) | Auto-elevates to Administrator, validates `PORT` (5-digit overflow guard), verifies/installs Node.js 22 LTS (SHA-256 checked), installs deps, builds the production bundle, and opens a Domain/Private firewall rule for TCP `%PORT%` (directly for `--no-service`, or via `windows-service.ps1` for `--service`). |
| `start-patchpulse.bat` | Respects `PORT` (default `3000`) and `NODE_ENV` | Checks Node.js `>=22`/npm, builds if `dist/` or `dist-server/server.js` is missing/stale, defaults to `NODE_ENV=production` with `PATCHPULSE_ALLOW_DISK_KEYS=true` when env secrets are unset, and starts the control plane directly. |
| `service-control.bat` | Respects `PORT` (default `3000`) | Auto-elevates to Administrator and opens an interactive menu: `[1]` Status & URLs, `[2]` Install/Reinstall & Start, `[3]` Start, `[4]` Stop, `[5]` Restart, `[6]` Uninstall (preserves `data/`), `[0]` Exit. |

### 4.4 PowerShell Scripts (`scripts/`)

#### Windows Service Manager (`scripts/windows-service.ps1`)
Requires elevated Administrator PowerShell:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\windows-service.ps1 -Action <action> [options]
```

| Parameter | Values / Default | Description |
| :--- | :--- | :--- |
| `-Action` | `install` \| `uninstall` \| `start` \| `stop` \| `restart` \| `status` (default: `install`) | Lifecycle operation (`uninstall` polls SCM removal and retries removing `dist-service\` while preserving `data\`). |
| `-ServiceName` | Default: `PatchPulse` | Windows SCM service name. |
| `-DisplayName` | Default: `PatchPulse Patch & Governance Server` | Display name in `services.msc`. |
| `-InstallDir` | Default: repo root | Directory containing the built app and `data/`. |
| `-Port` | Default: `3000` | TCP port for the server and Domain/Private firewall rule (`Ensure-FirewallRule` clears stale `PatchPulse Web Console (TCP *)` rules first). |

#### Read-Only Windows & AD Smoke Test (`scripts/windows-smoke-test.ps1`)

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\windows-smoke-test.ps1 [options]
```

| Parameter | Default | Description |
| :--- | :--- | :--- |
| `-RepoRoot` | Repo root | Path to verify build artifacts and PowerShell AST checks. |
| `-Domain` | `''` | Optional AD domain to probe (`RootDSE` / `DirectorySearcher`). |
| `-TargetHost` | `''` | Optional remote host to test WinRM connectivity against. |
| `-Port` | `5985` | WinRM port (`5985` HTTP or `5986` HTTPS). |
| `-UseSsl` | Off | Switch to test WinRM over HTTPS/TLS. |
| `-ServerPort` | `3000` | Expected PatchPulse server port for the read-only firewall rule check (verifies single rule, expected port, Domain/Private-only profile). |

### 4.5 On-Premises Connector (`connector/onprem-connector.ts`)

Runs outbound-only inventory scans and queued jobs over TLS from private subnets (zero inbound firewall ports).

- **Security Model:** Short-lived bearer tokens (`ppc_...`) issued via `POST /api/connectors` or `POST /api/connectors/:id/rotate-token` (revoked instantly on rotation/revocation), a separate derived `payloadSigningKey` for HMAC-SHA256 job result signatures, replay window enforcement (24h past / 5m future), and encrypted server-side credential isolation.
- **Protocol Endpoints:**
  1. `GET /api/connector/agent.mjs` — Downloads the zero-dependency standalone agent (`patchpulse-agent.mjs`).
  2. `POST /api/connector/heartbeat` — Reports health, version, capabilities, and optional `hostTelemetry` (`X-Connector-Token`).
  3. `GET /api/connector/jobs` — Retrieves authorized `Queued` jobs scoped to the connector (`X-Connector-Token`).
  4. `POST /api/connector/jobs/:jobId/result` — Submits summaries (`<= 2000` chars) signed with 64-char hex HMAC-SHA256 using `payloadSigningKey` over canonical JSON: `{"jobId":"...","connectorId":"...","status":"Completed|Failed","completedAt":"<ISO-8601>","summary":"..."}`.
  5. `GET /api/patch-repo/files/:filename` — Downloads verified staged patch artifacts (`X-Connector-Token`, returns `X-Patch-Sha256` and `X-Content-Type-Options: nosniff`).

> **Prerequisite:** `tsx` is listed under `devDependencies` in `package.json`, so connector hosts running `onprem-connector.ts` need `npm install` (including dev dependencies) or `npm install -g tsx`. On locked-down hosts with no `node_modules`, use `node patchpulse-agent.mjs` ([Section 4.6](#46-standalone-host-agent-patchpulse-agentmjs)).

```bash
# Single pass (using env vars)
PATCHPULSE_URL="https://patchpulse.example.com" \
PATCHPULSE_CONNECTOR_ID="conn-nyc" \
PATCHPULSE_CONNECTOR_TOKEN="<token-from-ui>" \
PATCHPULSE_CONNECTOR_SIGNING_KEY="<payload-signing-key-from-ui>" \
npx tsx connector/onprem-connector.ts

# Continuous polling via CLI flags
npx tsx connector/onprem-connector.ts --url=https://patchpulse.example.com --id=conn-nyc --token=<token> --signing-key=<key> --watch --interval=30
```

| Flag | Env Var Equivalent | Default | Purpose |
| :--- | :--- | :--- | :--- |
| `--url=<url>` | `PATCHPULSE_URL` | `http://localhost:3000` | Control-plane base URL. |
| `--id=<id>` | `PATCHPULSE_CONNECTOR_ID` | `conn-local` | Registered connector ID. |
| `--token=<token>` | `PATCHPULSE_CONNECTOR_TOKEN` | `''` | Short-lived bearer token (`ppc_...`). |
| `--signing-key=<hex>` | `PATCHPULSE_CONNECTOR_SIGNING_KEY` | `''` | Derived HMAC payload signing key. |
| `--watch` | — | Off | Poll continuously instead of running one pass. |
| `--interval=<sec>` | — | `30` (min `5`) | Polling interval in seconds when `--watch` is set. |
| `--allow-insecure-http` | `PATCHPULSE_ALLOW_INSECURE_HTTP` | `false` | Permits non-loopback `http://` URLs for isolated lab testing only. |

> Boolean flags (`--watch`, `--allow-insecure-http`, `--execute-jobs`) use bare form by convention; explicit `=true` / `=false` values are also accepted by the parser.

### 4.6 Standalone Host Agent (`patchpulse-agent.mjs`)

Generated by `server/services/agentScript.ts` and served at `GET /api/connector/agent.mjs`. Self-contained ESM script with **zero npm dependencies** — run directly with `node`:

```bash
node patchpulse-agent.mjs --watch --interval=30
```

Accepts all connector flags/env vars above, plus:

| Flag | Default | Purpose |
| :--- | :--- | :--- |
| `--execute-jobs` | Off (auto-enabled by `--watch`) | Executes authorized queued jobs assigned to the connector. |

### 4.7 Environment Variables Reference

All 19 `PATCHPULSE_*` / `NVD_*` keys match `.env.example` (plus runtime `PORT` and `NODE_ENV`):

| Variable | Purpose |
| :--- | :--- |
| `PORT` | HTTP listen port (default `3000`). |
| `NODE_ENV` | Set to `production` to enable strict secret enforcement and production error handling. |
| `PATCHPULSE_HOST` | Bind interface (default `0.0.0.0`; set `127.0.0.1` behind a reverse proxy). |
| `PATCHPULSE_TRUST_PROXY` | Configures Express `trust proxy` when running behind a reverse proxy (e.g., `1`). |
| `PATCHPULSE_SESSION_SECRET` | Session signing secret (`>=32` chars; required in production unless disk keys are allowed). |
| `PATCHPULSE_CONNECTOR_SECRET` | Connector token/HMAC derivation secret (`>=32` chars; required in production unless disk keys are allowed). |
| `PATCHPULSE_VAULT_KEY` | Master key for AES-256-GCM Credential Vault encryption (`>=32` chars; disables in-app rotation while pinned). |
| `PATCHPULSE_ALLOW_DISK_KEYS` | Set to `true` only on single-node appliances; env-provided secrets take precedence, and `PATCHPULSE_KEYS_FILE` fills only the missing ones. |
| `PATCHPULSE_ADMIN_PASSCODE` | Optional server-side admin passcode override. |
| `PATCHPULSE_DATA_DIR` | Data directory path (default `data`). |
| `PATCHPULSE_SQLITE_FILE` | Override SQLite database path (default `data/patchpulse.sqlite`). |
| `PATCHPULSE_KEYS_FILE` | Override persisted key bundle path (default `data/.patchpulse-keys.json`). |
| `PATCHPULSE_BACKUP_DIR` | Optional external directory for mirrored `.ppbackup` archives. |
| `PATCHPULSE_BACKUP_PASSPHRASE` | Optional default passphrase for encrypted `.ppbackup` archives. |
| `PATCHPULSE_ALLOW_SHARED_REPO_PATHS` | Allows shared/custom patch repository paths when explicitly opted in. |
| `NVD_API_KEY` | Optional NIST NVD API key for higher rate limits during advisory sync. |
| `PATCHPULSE_URL` | Connector/agent control-plane URL. |
| `PATCHPULSE_CONNECTOR_ID` | Connector/agent identifier. |
| `PATCHPULSE_CONNECTOR_TOKEN` | Connector/agent bearer token (`ppc_...`). |
| `PATCHPULSE_CONNECTOR_SIGNING_KEY` | Connector/agent HMAC payload signing key. |
| `PATCHPULSE_ALLOW_INSECURE_HTTP` | Permits plaintext HTTP to non-loopback control planes in isolated labs. |

> **Backup passphrase warning:** `PATCHPULSE_BACKUP_PASSPHRASE` can be read in `/proc/<pid>/environ` (by the same OS user) and in container/deployment metadata. Prefer configuring the encrypted auto-backup passphrase in the UI or injecting it from a secrets manager rather than plaintext `.env` files.

---

## 5. Security Architecture & Hardening

### 5.1 Core Security Controls

- **Production Secret Enforcement:** In `NODE_ENV=production`, `PATCHPULSE_SESSION_SECRET`, `PATCHPULSE_CONNECTOR_SECRET`, and `PATCHPULSE_VAULT_KEY` (`>=32` chars) are required unless `PATCHPULSE_ALLOW_DISK_KEYS=true` fills unset keys from `data/.patchpulse-keys.json` (`0600`).
- **Encrypted Credential Vault & Atomic Rotation:** Device secrets are encrypted at rest with AES-256-GCM + tenant AAD inside SQLite `vault_entries` (`server/security/vault.ts`). Master keys live separately in env vars or `0600` `.patchpulse-keys.json`. Administrators can rotate keys atomically via `POST /api/admin/vault/rotate-key` (with pre-rotation backup and full rollback on failure; disabled while env-pinned). MSI/uninstall secrets are masked/stripped from logs and audit entries.
- **SSRF, Path & Command Hardening:** Outbound HTTPS fetches pin resolved public DNS addresses and reject redirects and private/loopback/metadata IPs (full RFC 4291 IPv6 hextet parsing). Credential endpoint URLs block embedded userinfo and metadata hosts. AD LDAP queries pass search parameters via UTF-8 `stdin` JSON with OU/NetBIOS validation. Staged patches and `.ppbackup` archives enforce `path.resolve`, symlink, system-path, and size (`128 MB`) guards. Uploaded `.msi` filenames are sanitized via `path.basename()` inside `os.tmpdir()`.
- **HTTP Headers, Rate Limits & Resource Guardrails:** Disables `x-powered-by`; sends `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy`, and conditional HTTPS HSTS; enforces a `300 req/min` per-IP `/api` rate limiter via SQLite WAL (skipping connector heartbeats); scopes upload parsers (`40mb` patch stage, `50mb` backup restore, `100 MB` MSI cap, max 2 concurrent uploads returning `429`); caps CIDR/AD scans at `64` workers; applies abortable `Retry-After` backoff on EPSS/NVD calls; and supports non-mutating `{ dryRun: true }` pre-flight checks on `POST /api/deployments/:id/execute`.
- **Direct Rollout Governance & Destruction Gates:** Enforces `requireCentralRepoOnly`, OS restore-point/prerequisite safety checks (`server/engine/gates.ts`), reboot approval confirmation (`requireRebootApproval`), and single-use backup/export receipts on `POST /api/admin/clear-all`.
- **Tenant Confinement:** Non-default tenants are isolated by `tenant_id` in SQLite and confined to per-tenant patch repository folders.

### 5.2 Open Deployment Prerequisites

These items are host/environment responsibilities outside application code:

| Item | Action Required on Deployment Host |
| :--- | :--- |
| **Single-Workspace Console Access** | Set `PATCHPULSE_HOST=127.0.0.1` + `PATCHPULSE_TRUST_PROXY=1` and enforce enterprise SSO/MFA on a local reverse proxy before exposing beyond a trusted admin workstation. |
| **TLS Termination** | Terminate HTTPS in IIS ARR, Caddy, or Nginx and block off-box access to plain HTTP `PORT` (default `3000`). |
| **External Secrets & WinRM HTTPS** | Pin 32+ char random env secrets in production (instead of relying on disk keys) and deploy trusted WinRM HTTPS (`5986`) certificates on managed Windows hosts. |

### 5.3 Security Audit Issues Resolved

| Area | Primary File(s) | Impact | Fix Summary |
| :--- | :--- | :--- | :--- |
| Backup Route 500 Masking & Validation | `server/routes/backups.ts` | High | Mapped validation/passphrase/integrity errors to `400` and missing archives to `404` via `sendBackupRouteError()`; honored boolean `body.enabled`. |
| Credential URL Userinfo & Metadata SSRF | `server/routes/credentials/helpers.ts` | High | Rejected control chars, embedded `username`/`password`, and metadata targets in `validateEndpointUrl()`. |
| AD LDAP Parameter Separation | `server/domain-scan/adLdap.ts` | High | Validated `ouFilter` and NetBIOS `domain`; passed PowerShell search parameters via UTF-8 `stdin` JSON. |
| Asset Hostname & WoL Batch Bounds | `server/routes/assets/crudRoutes.ts` | Medium | Blocked invalid hostnames/metadata hosts, bounded `PATCH` metadata strings, and capped Wake-on-LAN batches at `200` unique MACs. |
| SQLite Snapshot Symlink & Archive Caps | `server/storage/sqlite/db.ts`, `server/services/backup/archives.ts` | Medium | Added `fs.lstatSync()` symlink/directory + null-byte guards and `MAX_BACKUP_ARCHIVE_BYTES` (`128 MB`) read cap. |
| Windows Firewall Profile Exposure | `install.bat`, `scripts/windows-service.ps1`, `server.ts` | Medium | Scoped inbound rules to `profile=domain,private` and added `PATCHPULSE_HOST` bind override. |
| Metadata SSRF in Probes & Ingestion | `server/routes/credentials/actionRoutes.ts`, `server/adapters/networkProbe.ts` | High | Enforced `isMetadataTargetHost()` / `isDisallowedProbeHost()` and `redirect: 'error'` on backup probes. |
| IPv6 SSRF Parser Bypass | `server/security/safeHttps.ts`, `server/remote-scan/context.ts` | High | Full 8-word RFC 4291 IPv6 hextet parsing; stopped truncating bare IPv6 hosts on first `:`. |
| Connector Plaintext HTTP Rejection | `connector/onprem-connector.ts` | High | `assertSafeControlPlaneUrl()` refuses non-loopback `http://` without `--allow-insecure-http` / `PATCHPULSE_ALLOW_INSECURE_HTTP=true`. |
| Prototype Pollution in Saved Filters | `server/routes/workspace.ts` | High | `sanitizeSavedFilterCriteria()` drops `__proto__`, `constructor`, `prototype`, requires string values, and caps keys at 25. |
| Quarantine Delete Route Shadowing | `server/routes/patchRepo.ts`, `src/api.ts` | Medium | Aligned `/api/patch-repo/quarantine/:id` and mounted before `DELETE /:id`. |
| Rate-Limiter Persistence & Bounds | `server/security/guards.ts`, `server.ts` | Medium | Migrated rate-limit counters and concurrent upload leases into SQLite WAL with atomic TTL reclamation. |
| Update Import Enum & Bounds | `server/routes/updates.ts` | Medium | Enforced `VALID_UPDATE_TYPES`, `VALID_SEVERITIES`, `0 <= cvssScore <= 10`, and `downloadSizeMb >= 0`. |
| Resumable Download `URIError` Guard | `server/patch-repo/resumableDownload.ts` | Medium | Wrapped `decodeURIComponent()` in `try/catch` before filename sanitization. |
| Windows Service Quotes, Port & Fallback | `scripts/windows-service.ps1` | Medium | Added `UnquoteEnvValue()`, honored custom `-ServiceName` and `.env` `PORT`, and emitted `start-task.cmd` with prod env vars. |
| Strict TS & Doc Accuracy | `tsconfig.json`, `.env.example`, `README.md` | Low | Removed unused symbols, enabled `noUnusedLocals`/`noUnusedParameters`, and aligned docs with single-workspace mode. |

### 5.4 Verified Safeguards & PoC Summary

All resolved issues above were verified via automated tests in `tests/security-and-api.test.ts`, `tests/storage-and-backups.test.ts`, `tests/crash-failsafe-recovery.test.ts`, and `tests/patch-repo-and-windows-downloads.test.ts`, confirming:
- Cloud metadata hosts (`169.254.0.0/16`, `100.100.100.200`, `fd00:ec2::254`, `metadata*`) and hex/compressed IPv6 variants (`::ffff:7f00:1`, `::169.254.169.254`, `100::1`) are rejected before socket creation.
- Non-loopback plaintext connector HTTP exits fail-closed before sending tokens.
- Prototype-polluting saved-filter keys are stripped without affecting `Object.prototype`.
- Quarantine deletion routes cleanly to `/quarantine/:id` without shadowing.
- Invalid update enums/bounds and malformed `%ZZ` filenames return safe errors without crashing workers.
- Rate limits and upload concurrency leases persist across worker processes via SQLite WAL.
- Production `bun audit` (using `bun.lock`; no `package-lock.json` is committed, so `npm audit` requires generating one first) reports **0 vulnerabilities across 222 installed packages**.

---

## 6. Engineering Audit & Release History

- **2026-12-24 — Hardening & Guardrails:** Moved build tools to `devDependencies`, added route-scoped upload parsers + `guardUpload` (`max 2` concurrent), capped CIDR/AD scan concurrency at `64`, added HTTP security headers & `300 req/min` rate limiter, SHA-256 verified Node.js lookup in `install.bat`, threat-feed `Retry-After` backoff/pacing, `{ dryRun: true }` deployment pre-flight, and selected-only scanning with no post-import auto-scans.
- **2026-12-25 — Centralized SQLite Vault, Safeguards & Hardening:** Migrated encrypted Credential Vault entries from `vault-store.json` into SQLite `vault_entries` (keeping keys separate), added atomic `POST /api/admin/vault/rotate-key`, added pre-patch restore checkpoints (`Checkpoint-Computer`), staggered/immediate/verify-only reboot orchestration + `requireRebootApproval` gate, patch impact estimator, composite SQLite indexes, and split oversized deployment/rollback/codec modules.
- **2026-12-26 — Crash Failsafes & Native Windows Service:** Implemented per-target/per-download SQLite checkpointing, startup crash reconciliation (`server/engine/crashRecovery.ts`), persistent deferred retry re-arming, resumable HTTP `Range` `.part` downloads with SHA-256 verification and orphan cleanup, rotating pre-change auto-snapshots (`data/backups/auto/`), emergency WAL checkpointing on fatal errors/signals, `LiveActivityStrip` progress/outcome tracking, `scripts/windows-service.ps1`, and `service-control.bat`.
- **2026-12-27 — OS-Only Patching, Automatic Credentials & Production Audit:** Removed online BIOS/driver/third-party update flows while keeping full read-only inventory and manual uninstall; enabled automatic saved-credential matching across scans and AD discovery (removing manual bind UI); permanently enabled `noUnusedLocals`/`noUnusedParameters`; hardened backup error mapping, `128 MB` archive caps, snapshot symlink guards, AD `stdin` JSON, hostname checks, `PATCHPULSE_HOST`, and `domain,private` firewall profiles.
- **2026-12-28 — Final Cleanup, Modularization & Docs Consolidation:**
  - Split the 4 remaining large modules: `server/storage/sqlite/schema.ts` (`schema/coreSchema.ts`, `catalogSchema.ts`, `operationsSchema.ts`), `server/patch-repo/collector.ts` (`staging.ts`, `preflight.ts`), `server/remote-scan/windowsDeploy.ts` (`windowsDeployScript.ts`, `windowsVerifyScript.ts`), and `server/security/vault.ts` (`keyStore.ts`, `tokensAndCrypto.ts`).
  - Aligned Node.js requirement consistently to **`>=22.0.0`** across `package.json` and all Windows scripts (removing `.nvmrc`/`.node-version`).
  - Hardened `install.bat` `PORT` validation (`1–65535` with 5-digit overflow guard) and single firewall-rule ownership per mode (`--no-service` vs `--service`); added stale rule cleanup + `dist-service\` retry removal to `scripts/windows-service.ps1`; added read-only `-ServerPort` firewall check to `scripts/windows-smoke-test.ps1`.
  - Standardized bare boolean CLI flags (`--watch`, `--allow-insecure-http`, `--execute-jobs`), quoted `"tests/*.test.ts"` in `package.json`, removed stale `'server.js'` from `npm run clean`, excluded `dist-server`/`dist-service` in `tsconfig.json`, and synced `.env.example` (100% parity with code).
  - Consolidated `docs/commands.md`, `docs/walkthrough.md`, `docs/connector.md`, and the new Requirements & Setup guide into this single file (`docs/DOCUMENTATION.md`).

---

## 7. Pre-Release Verification Checklist

### Verified on Linux (`Node v22.24.0`)
- [x] `npm run build` — succeeded (`dist/index.html`, `dist-server/server.js`)
- [x] `npm run lint` (`tsc --noEmit`) — 0 errors (`strict`, `noUnusedLocals`, `noUnusedParameters`)
- [x] `npm test` — **88/88 tests passed across 12/12 suites**
- [x] `bun audit` (`bun.lock`) — **0 vulnerabilities across 222 packages** (`npm audit` returns `ENOLOCK` without a `package-lock.json`)
- [x] Code hygiene — zero `as any`, `@ts-ignore`, `@ts-expect-error`, `TODO`, `FIXME`, `window.alert`, `window.open`, or `window.confirm`
- [x] `.env.example`, `tsconfig.json`, `AGENTS.md`, `README.md`, and `docs/DOCUMENTATION.md` synced

### Remaining Gate: Live Windows Server Host Check
Run once on a real Windows Server host before tagging `v1.0.0`:

```cmd
npm test
set PORT=8443
install.bat --service
install.bat --no-service
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\windows-smoke-test.ps1 -ServerPort 8443
service-control.bat
```

Confirm:
- `npm test` discovers and passes all 12 suites under `cmd.exe`.
- `--service` opens exactly one `domain,private` firewall rule on the configured `PORT` (and changing `PORT` leaves no orphan rule).
- `--no-service` opens only the configured `PORT` without registering a service.
- `windows-smoke-test.ps1 -ServerPort <port>` passes on matching port and flags a deliberate port mismatch.
- `service-control.bat` menu options (status, start, stop, restart, uninstall preserving `data/`) work cleanly.
