# PatchPulse v1.0.0

Enterprise patch governance, asset inventory, vulnerability compliance reporting, and staged OS patch rollout control plane. Credentials are requested **on demand only when making device changes** (install, uninstall, patch deployment, or rollback).

> **AI & Contributor Note:** Read [`AGENTS.md`](./AGENTS.md) before making changes — every feature must remain user-friendly, plain-language, Windows-focused where specified, and consistent with the existing workflow rules. **Mandatory:** always update `LAST_CODE_UPDATED_ISO` in `shared/buildInfo.ts` to the current UTC ISO timestamp after any code change; the Startup Setup Wizard displays `LAST_CODE_UPDATED` in the viewer's local timezone (e.g., `Dec 26, 2026, 3:58 PM`) right next to `v1.0.0`.

## Core Capabilities

- **Asset Inventory & Selected-Only Scanning (Automatic Saved Credentials)**: Cross-platform read-only host hardware, BIOS, driver, hotfix, and installed software collection (`server/inventory/`, `server/remote-scan/`) alongside Active Directory LDAP/ADSI and CIDR/TCP-port network discovery (`server/domain-scan/`). Saved Credential Vault profiles apply automatically across compatible device scans, AD discovery, and remote actions without manual binding. Online update checking, downloads, and patching target **OS updates and patches only** (BIOS/firmware, hardware drivers, and third-party software updates are disabled; manual uninstall remains available). Importing discovered hosts enrolls assets and marks unreachable/failed logins without automatic post-import scans, and all endpoint scans require explicit device selection.
- **Windows Server 2008 R2+ & Modern Endpoint Support**: PowerShell probes combine `Get-CimInstance` with automatic `Get-WmiObject` fallback, guarded `Get-AppxPackage` enumeration, OS-only Windows Update COM (`Type='Software'`) and hotfix queries, and WinRM/MSI remote execution (`server/inventory/windowsScripts.ts`, `server/remote-scan/windowsUninstall.ts`).
- **Threat-Intelligence Feed Synchronization (OS Advisories Only)**: Correlates pull-only OS advisories from CISA KEV, Microsoft MSRC CVRF, FIRST EPSS, and NIST NVD CVSS (`server/feeds/`, `shared/update-sources/`) against detected operating system versions and hotfixes (`server/adapters/`).
- **Pre-Deploy Impact Estimator, Pre-Patch Safeguards & Post-Patch Reboot Orchestration**: Calculates fleet transfer size, reboot waves, duration, low-disk/prereq warnings, and approval tier prior to scheduling (`shared/patchImpact.ts`), supports Windows System Restore checkpoints (`Checkpoint-Computer`) before OS patch deployments (`server/engine/preInstallChecks.ts`), and orchestrates `Staggered`, `Immediate`, or `VerifyOnly` post-patch reboots (`server/engine/rebootOrchestration.ts`) alongside maintenance windows, dual-approver controls, and rollback tracking (`server/engine/`, `server/routes/deployments/`).
- **Central Staged Patch Repository & Resumable Downloads**: Per-workspace artifact staging, strict allowlisted HTTPS Microsoft Update Catalog / vendor binary downloads (`server/patch-repo/windowsDownloader.ts`), HTTP `Range` / `If-Range` `.part` resume with full-file SHA-256 verification and automatic orphan fragment cleanup (`server/patch-repo/resumableDownload.ts`), and repository health checks (`server/patch-repo/`).
- **Multi-Tenant Control Plane, Crash Failsafes & Encrypted Backups**: Portable single-file normalized relational SQLite database (`server/storage/sqlite/`, `data/patchpulse.sqlite`) with per-target engine checkpointing, startup crash reconciliation and persistent deferred retry re-arming (`server/engine/crashRecovery.ts`), emergency WAL checkpointing on fatal errors, and rotating WAL-safe pre-change auto-snapshots (`data/backups/auto/`), alongside passphrase-encrypted `.ppbackup` disaster recovery snapshots (`server/services/backup/`), AES-256-GCM secret vault (`server/security/vault.ts`), and outbound-only connector agent (`connector/onprem-connector.ts`).

## Modular Architecture

```text
├── shared/                Cross-tier build stamp (`buildInfo.ts`), types, risk/compliance/impact math, install sequence, logging contracts, update source registry
│   ├── types/             `index.ts` barrel + domain contracts (auth, assets, updates, operations)
│   └── update-sources/    `index.ts` barrel + Microsoft endpoint allowlists, feed URLs, hostname matchers
├── server/                Express API, execution engine, SQLite storage, remote Windows/POSIX scanners
│   ├── adapters/          `index.ts` + local host probes, version matching, network reachability
│   ├── domain-scan/       `index.ts` + IPv4 CIDR math, AD/LDAP discovery, TCP port scanner, auto-discovery scheduler & group rules
│   ├── engine/            `index.ts` + tenant context, startup crash recovery, pre-install safety checks, `deployments/`, reboot orchestration, `rollback/`, uninstalls, reporting
│   ├── feeds/             `index.ts` + external threat feed sync, host telemetry scoring, fixed-version resolution & vulnerability assessor
│   ├── inventory/         `index.ts` + OS-specific hardware/software PowerShell/POSIX collectors & batch inventory scanner
│   ├── logging-audit/     `index.ts` + activity tracker, SHA-256 hash-chained audit service, redaction, remote PC logs, daily JSONL system logs
│   ├── patch-repo/        `index.ts` + tenant-confined path validation, repository manifest/scanning, resumable `.part` downloader, Windows catalog downloader & collector
│   ├── remote-scan/       `index.ts` + WinRM/SSH/SNMP inventory, automatic vault credential matching, pending update, deploy & uninstall runners
│   ├── routes/            REST API routers (`admin/`, `assets/`, `credentials/`, `deployments/`, plus `backups.ts`, `connector.ts`, `logsAudit.ts`, `patchRepo.ts`, `updates.ts`, `workspace.ts`)
│   ├── security/          SQLite-backed rate-limit/upload guards, auth/RBAC middleware, AES-256-GCM credential vault & key rotation, SSRF-hardened HTTPS/OIDC validator
│   ├── services/          Modular `.ppbackup` engine (`backup/`), standalone agent script builder, Wake-on-LAN
│   └── storage/           `index.ts` + store/seed/types + `sqlite/` (`db.ts`, `schema.ts`, codecs)
├── src/                   React + Tailwind CSS frontend (focused 5-view console)
│   ├── hooks/             Shared React hooks (`useDialogA11y`, `usePatchDownloadProgress`, `useTabSwipe`)
│   ├── utils/             API actions, live activity polling/progress, patch collection helpers, downloads, asset grouping & management
│   └── components/        Organized cleanly by domain:
│       ├── assets/        Endpoints table, selected-only scan picker, CSV import, read-only software catalog
│       ├── credentials/   Automatic saved credential vault table, drawers, host/IP test & on-demand change prompt
│       ├── deployments/   Deployment readiness panel, jobs table, schedule modal
│       ├── discovery/     AD / CIDR network scanner UI & controller hook (max 64 parallel workers)
│       ├── drawers/       Device, update, and deployment slide-over drawers + `asset/` tab & missing-update modules
│       ├── guide/         Interactive workflow tutorial & setup flowchart diagram
│       ├── layout/        Console sidebar, top command header, main content router, drawer/modal host & live activity strip
│       ├── logs-audit/    Unified SHA-256 audit trail, system activity logs & remote PC log browser
│       ├── modals/        Download confirmation & exclusion modals
│       ├── settings/      Policy & safety, credentials, and encrypted backup/restore settings
│       ├── ui/            Shared UI primitives (logo, badges, modal shell, tabs, segmented toggle, swipe panel, error boundary)
│       ├── updates/       Missing & priority queues, install sequence, installed patches, patch storage, sources, compliance matrix
│       └── wizard/        3-step startup setup wizard (Organization → Credentials → Discovery)
├── connector/             Outbound-only on-premises relay & standalone scanner (`onprem-connector.ts`)
├── docs/                  Consolidated documentation (`DOCUMENTATION.md`)
├── scripts/               Windows verification smoke-test (`windows-smoke-test.ps1`) & native Windows Service installer (`windows-service.ps1`)
└── tests/                 12 `kebab-case` domain test suites + `helpers/testFixtures.ts`
```

## Security Architecture

- **Single-Workspace Operator Console & Production Secret Enforcement**: PatchPulse operates intentionally as a single-workspace management console without login walls or Read-Only locks (`server/security/middleware.ts`), while requiring `PATCHPULSE_SESSION_SECRET`, `PATCHPULSE_CONNECTOR_SECRET`, and `PATCHPULSE_VAULT_KEY` (`>= 32` characters) via environment variables in `NODE_ENV=production` unless `PATCHPULSE_ALLOW_DISK_KEYS=true` is explicitly enabled for single-node disk-key persistence. For multi-admin or internet-adjacent networks, set `PATCHPULSE_HOST=127.0.0.1` and `PATCHPULSE_TRUST_PROXY=1` behind an enterprise TLS + SSO reverse proxy (Windows firewall rules created by `install.bat` and `scripts/windows-service.ps1` are scoped to `domain,private` profiles only).
- **Direct Rollout Governance & Destruction Gates**: Critical server gates enforce `requireCentralRepoOnly`, OS restore-point / prerequisite safety checks before patching (`server/engine/gates.ts`, `server/routes/deployments/`), and a single-use backup/export receipt on `POST /api/admin/clear-all`.
- **Encrypted Credential Vault, Key Separation & Atomic Rotation**: Secrets are encrypted at rest with AES-256-GCM inside SQLite `vault_entries` (`server/security/vault.ts`; legacy `vault-store.json` migrates once and is archived), master encryption keys remain stored separately (`data/.patchpulse-keys.json` enforced with `0600` POSIX permissions or env vars), Administrators can rotate keys atomically with pre-rotation backups via `POST /api/admin/vault/rotate-key`, password hashes use per-user `scrypt` salts, MSI/uninstall credentials are stripped/masked from logs and audit records, and connector results require a dedicated derived HMAC key separate from the bearer transport token.
- **SSRF, Path & Command Hardening**: Outbound HTTPS fetches (alert webhooks, Microsoft Catalog downloads) pin resolved public DNS addresses and block redirects and private/loopback/metadata IPs. Credential endpoint URLs reject embedded userinfo and cloud metadata targets, Active Directory queries pass search parameters via UTF-8 `stdin` JSON and validate OU/domain inputs, uploaded `.msi` filenames are sanitized via basename + `os.tmpdir()` containment checks, and remote/local scripts receive user values exclusively via environment variables / `stdin` JSON (`PATCHPULSE_CHECK_PATTERN`, `extraEnv`).
- **HTTP Headers, Rate Limits & Resource Guardrails**: Disables `x-powered-by`, sends iframe-safe headers (`X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy`, and conditional HTTPS `Strict-Transport-Security`), enforces a 300 req/min per-IP `/api` rate limiter via SQLite WAL (excluding connector heartbeats), scopes upload body parsers (`40mb` patch stage, `50mb` backup restore, `100 MB` MSI cap, max 2 concurrent uploads returning `429`), bounds `.ppbackup` reads at `128 MB`, caps CIDR/AD scans at `64` parallel workers, applies abortable `Retry-After` backoff and inter-request pacing on EPSS/NVD feed calls, and supports non-mutating `{ dryRun: true }` pre-flight checks on `POST /api/deployments/:id/execute`.
- **Tenant Confinement**: Non-default tenants are isolated by `tenant_id` in SQLite (`data/patchpulse.sqlite`) and confined to per-tenant patch repository directories.

## Quick Start

1. Install dependencies (Node.js `>=22.0.0` in `package.json`; on Windows Server, `install.bat` auto-elevates safely, downloads/SHA-256 verifies the Node.js 22 LTS installer, scopes firewall access for the configured `PORT` (default `3000`) to Domain & Private profiles, builds the production bundle, and registers/starts the native `PatchPulse` Windows Service via `scripts/windows-service.ps1` + `service-control.bat`):
   ```bash
   npm install
   ```
2. Copy environment defaults as needed:
   ```bash
   cp .env.example .env
   ```
3. Run the development server (port 3000):
   ```bash
   npm run dev
   ```
4. Build and run in production:
   ```bash
   npm run build
   NODE_ENV=production PATCHPULSE_ALLOW_DISK_KEYS=true npm start
   ```

## Environment Variables

See `.env.example` for supported configuration variables. All runtime application data—including encrypted Credential Vault entries (`vault_entries`)—persists in `data/patchpulse.sqlite` (override path with `PATCHPULSE_SQLITE_FILE`; legacy JSON shards and `vault-store.json` migrate automatically once on first startup and are archived). Optional `PATCHPULSE_BACKUP_DIR` and `PATCHPULSE_BACKUP_PASSPHRASE` configure external `.ppbackup` mirroring and passphrase defaults, `PATCHPULSE_HOST` configures bind interface (set `127.0.0.1` behind a reverse proxy), and `PATCHPULSE_TRUST_PROXY` configures Express proxy trust. In production, configure strong random (`>= 32` character) values for `PATCHPULSE_SESSION_SECRET`, `PATCHPULSE_CONNECTOR_SECRET`, and `PATCHPULSE_VAULT_KEY` (or explicitly opt into `PATCHPULSE_ALLOW_DISK_KEYS=true` for single-node hosts storing generated key bundles via `PATCHPULSE_KEYS_FILE`).

## Verification & Testing

- Run all 12 domain test files (12 suites, 88 unit, SQLite vault/rotation, crash-failsafe recovery, backup/restore, real-payload, automatic credential matching, and HTTP security integration tests):
  ```bash
  npm test
  ```
- Type-check the full TypeScript codebase:
  ```bash
  npm run lint
  ```
- Build the production frontend bundle:
  ```bash
  npm run build
  ```
- See [`docs/DOCUMENTATION.md`](./docs/DOCUMENTATION.md) for the complete guide covering **requirements & ports**, **first-time setup**, **Windows/Linux deployment**, **commands & scripts**, **connector API/HMAC**, **standalone agent**, **environment variables**, **security audit**, and **release history**.
