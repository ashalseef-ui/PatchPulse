# PatchPulse Command Reference

Single reference for all development, production, testing, Windows service, connector, and agent commands in PatchPulse `v1.0.0`.

> Requires **Node.js `>=22.0.0`** across `package.json`, Windows installers, service scripts, and smoke tests.

---

## Quick Workflows

### Local Development
```bash
npm install
cp .env.example .env
npm run dev
```
Serves the app and API at `http://localhost:3000`.

### Production Launch (Linux / macOS / CI)
```bash
npm run build
NODE_ENV=production \
  PATCHPULSE_SESSION_SECRET="<32+-char-random>" \
  PATCHPULSE_CONNECTOR_SECRET="<32+-char-random>" \
  PATCHPULSE_VAULT_KEY="<32+-char-random>" \
  npm start
```
For a single-node appliance storing generated keys on disk (`data/.patchpulse-keys.json`) — env vars always win and disk keys fill only the unset secrets (any set env var shorter than 32 chars still fails startup):
```bash
NODE_ENV=production PATCHPULSE_ALLOW_DISK_KEYS=true npm start
```
On Windows, use `start-patchpulse.bat` for interactive production launch (or `install.bat` / `service-control.bat` to run as a Windows Service) instead of POSIX `VAR=value` syntax.

### Verification Check
```bash
npm run lint && npm test && npm run build
```
On Windows after `install.bat`, verify the firewall rule matches your configured port (single rule, no duplicate/orphan):
```cmd
netsh advfirewall firewall show rule name=all | findstr /i "PatchPulse"
```

---

## npm Scripts (`package.json`)

| Command | Underlying Action | Purpose |
| :--- | :--- | :--- |
| `npm install` | Installs dependencies | Required before first run or after dependency changes. |
| `npm run dev` | `tsx server.ts` | Starts the dev server with Vite middleware on port `3000`. |
| `npm run build` | `vite build && esbuild server.ts --bundle --platform=node --format=esm --packages=external --outfile=dist-server/server.js` | Builds the frontend (`dist/`) and server bundle (`dist-server/server.js`). |
| `npm start` | `node dist-server/server.js` | Runs the compiled production server. |
| `npm run preview` | `vite preview` | Previews the built frontend bundle only (no API server). |
| `npm run lint` | `tsc --noEmit` | Runs strict TypeScript type checking with zero emitted files. |
| `npm test` | `tsx --test "tests/*.test.ts"` | Runs all 12 domain test suites (88 tests); quoted so Node expands the glob consistently on both POSIX and Windows. |
| `npm run clean` | Node script deleting `dist` and `dist-server` | Removes `npm run build` outputs only (`dist-service/` is managed by `windows-service.ps1 -Action uninstall`). |

### Run a Single Test Suite
```bash
npx tsx --test tests/<file>.test.ts
```
Available suites:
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

---

## Windows Batch Scripts (Project Root)

| Script | Flags / Env | What It Does |
| :--- | :--- | :--- |
| `install.bat` | Optional arg: `--service` or `--no-service`; respects `PORT` (1–65535, default `3000`) | Auto-elevates to Administrator, validates `PORT`, verifies/installs Node.js 22 LTS (SHA-256 checked) when below 22, installs deps, builds the production bundle, and opens a Domain/Private firewall rule for TCP `%PORT%` (directly for `--no-service`, or via `windows-service.ps1` for `--service`). |
| `start-patchpulse.bat` | Respects `PORT` (default `3000`) and `NODE_ENV` | Checks Node.js/npm prerequisites, builds if `dist/` or `dist-server/server.js` is missing or stale, defaults to `NODE_ENV=production` with `PATCHPULSE_ALLOW_DISK_KEYS=true` when env secrets are unset, and starts the control plane directly. |
| `service-control.bat` | Respects `PORT` (default `3000`) | Auto-elevates to Administrator and opens an interactive menu: `[1]` Status & URLs, `[2]` Install/Reinstall & Start, `[3]` Start, `[4]` Stop, `[5]` Restart, `[6]` Uninstall (preserves `data/` database and backups), `[0]` Exit. |

---

## PowerShell Scripts (`scripts/`)

### Windows Service Manager (`scripts/windows-service.ps1`)
Requires an elevated (Administrator) PowerShell session. Compiles a lightweight `.NET` wrapper (`dist-service\PatchPulseService.exe`) with `csc.exe`, falling back to a `SYSTEM` On-Startup Scheduled Task if `csc.exe` is unavailable.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\windows-service.ps1 -Action <action> [options]
```

| Parameter | Values / Default | Description |
| :--- | :--- | :--- |
| `-Action` | `install` \| `uninstall` \| `start` \| `stop` \| `restart` \| `status` (default: `install`) | Lifecycle operation to perform (`uninstall` also removes `dist-service\`, preserving `data\`). |
| `-ServiceName` | Default: `PatchPulse` | Windows SCM service name. |
| `-DisplayName` | Default: `PatchPulse Patch & Governance Server` | Service display name shown in `services.msc`. |
| `-InstallDir` | Default: repo root | Directory containing the built app and `data/`. |
| `-Port` | Default: `3000` | TCP port for the server and Domain/Private firewall rule. |

Examples:
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\windows-service.ps1 -Action status
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\windows-service.ps1 -Action install -Port 3000
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\windows-service.ps1 -Action restart
```

### Read-Only Windows & AD Smoke Test (`scripts/windows-smoke-test.ps1`)
Strictly read-only diagnostic check for Windows 10/11 and Windows Server hosts (validates Node.js/npm/build artifacts, local CIM/HotFix/Registry inventory, quoted process execution, optional AD LDAP, and optional WinRM).

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\windows-smoke-test.ps1 [options]
```

| Parameter | Default | Description |
| :--- | :--- | :--- |
| `-RepoRoot` | Repo root | Path to verify build artifacts and PowerShell AST checks. |
| `-Domain` | `''` | Optional Active Directory domain to probe (`RootDSE` / `DirectorySearcher`). |
| `-TargetHost` | `''` | Optional remote host to test WinRM connectivity against. |
| `-Port` | `5985` | WinRM port (`5985` HTTP or `5986` HTTPS). |
| `-UseSsl` | Off | Switch to test WinRM over HTTPS/TLS. |
| `-ServerPort` | `3000` | Expected PatchPulse server port for the read-only firewall rule check. |

Example:
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\windows-smoke-test.ps1 -RepoRoot . -Domain corp.example.com -TargetHost PC-01.corp.example.com
```

---

## On-Premises Connector (`connector/onprem-connector.ts`)

Runs outbound-only inventory scans and queued jobs over TLS from private subnets (zero inbound firewall ports).

- **Security Model:** Short-lived bearer tokens (`ppc_...`) issued via `POST /api/connectors` or `POST /api/connectors/:id/rotate-token` (revoked instantly on rotation/revocation), a separate derived `payloadSigningKey` for HMAC-SHA256 job result signatures, replay window enforcement (24h past / 5m future), and encrypted server-side credential isolation.
- **Protocol Endpoints:**
  1. `GET /api/connector/agent.mjs` — Downloads the zero-dependency standalone agent (`patchpulse-agent.mjs`).
  2. `POST /api/connector/heartbeat` — Reports health, version, capabilities, and optional `hostTelemetry` (`X-Connector-Token`).
  3. `GET /api/connector/jobs` — Retrieves authorized `Queued` jobs scoped to the connector (`X-Connector-Token`).
  4. `POST /api/connector/jobs/:jobId/result` — Submits summaries (`<= 2000` chars) signed with 64-char hex HMAC-SHA256 using `payloadSigningKey` over canonical JSON: `{"jobId":"...","connectorId":"...","status":"Completed|Failed","completedAt":"<ISO-8601>","summary":"..."}`.
  5. `GET /api/patch-repo/files/:filename` — Downloads verified staged patch artifacts (`X-Connector-Token`, returns `X-Patch-Sha256` and `X-Content-Type-Options: nosniff`).

> **Prerequisite:** `tsx` is listed under `devDependencies` in `package.json`, so connector hosts running `onprem-connector.ts` need `npm install` (including dev dependencies) or a global `npm install -g tsx`. On locked-down hosts with no `node_modules`, use the zero-dependency standalone agent (`node patchpulse-agent.mjs`) below instead.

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

> Boolean flags (`--watch`, `--allow-insecure-http`, `--execute-jobs`) are written in bare form; explicit `=true` / `=false` values are also accepted by the parser.

---

## Standalone Host Agent (`patchpulse-agent.mjs`)

Downloaded from `GET /api/connector/agent.mjs` (generated by `server/services/agentScript.ts`). Self-contained ESM script with **zero npm dependencies** — run directly with `node` (no `tsx` required):

```bash
node patchpulse-agent.mjs --watch --interval=30
```

Accepts the same flags/env vars as the connector above, plus:

| Flag | Default | Purpose |
| :--- | :--- | :--- |
| `--execute-jobs` | Off (auto-enabled by `--watch`) | Executes authorized queued jobs assigned to the connector. |

> Passing secrets via environment variables (`PATCHPULSE_CONNECTOR_TOKEN`, `PATCHPULSE_CONNECTOR_SIGNING_KEY`) is preferred over CLI flags so tokens do not appear in shell history or process lists.

---

## Environment Variables (`.env.example`)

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

> **Backup passphrase note:** `PATCHPULSE_BACKUP_PASSPHRASE` can be read in `/proc/<pid>/environ` (by the same OS user) and in container/deployment metadata; prefer setting the encrypted auto-backup passphrase in the UI or injecting it from a dedicated secrets manager rather than plaintext `.env` files.
