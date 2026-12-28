# PatchPulse v1.0.0 — AI & Contributor Guide

Read and follow this checklist strictly in order for every task: **complete Steps 1 & 2 before writing or modifying any code**, and **complete Step 3 after coding is finished** (before final verification).

## AI Agent Rules & Checklist

### Before Any Coding (Required First)

#### 1. Pre-Coding Gate
- [ ] **Scope:** Confirm goals and OS-only/single-workspace limits in Section 4 and `docs/DOCUMENTATION.md`.
- [ ] **Runtime:** Target **Node.js `>=22.0.0`** across `package.json`, Windows scripts, and docs.
- [ ] **Multi-Tenancy:** Enforce `tenant_id` isolation on all SQLite queries and per-tenant patch repo paths.
- [ ] **Baseline:** Confirm SQLite DB, `npm run lint`, `npm test`, and `npm run build` pass before adding features.

#### 2. Codebase Hygiene
- [ ] **3x Solution Check:** Evaluate at least 3 approaches before coding; pick the cleanest, simplest one.
- [ ] **Confined & Minimal:** Touch only required files; write minimal, precise, modern code.
- [ ] **No God-Files:** Keep files small, modular, and single-responsibility—never monolithic (split into a domain subfolder behind `index.ts` past ~500–600 lines).
- [ ] **No Duplicates:** Search and reuse existing helpers/components before creating new ones (e.g., `assertNotProtectedSystemPath` in `server/patch-repo/paths.ts`).
- [ ] **No Dead Leftovers:** Delete unused imports, commented code, and orphaned files immediately.
- [ ] **Clear Execution:** Follow exact folder paths and strict types without guessing.

### After Completion (Mandatory Final Step)

#### 3. Post-Update Recheck, Docs Sync & Timestamp
- [ ] **Update Documents Always:** Sync every affected doc (`AGENTS.md` file map, `README.md`, `docs/DOCUMENTATION.md`, `src/components/guide/tutorialData.ts`, and `src/components/guide/WorkflowFlowchartDiagram.tsx`) whenever files, routes, labels, or workflows change.
- [ ] **Mandatory Post-Update Recheck:** After any code change (including follow-up fixes), recheck every item in Steps 1–3, confirm no stale references or dead code remain, and verify build/lint/tests before replying.
- [ ] **Windows Verification Gate:** After editing `install.bat`, `start-patchpulse.bat`, `service-control.bat`, `scripts/*.ps1`, `server/inventory/windows*.ts`, or `server/remote-scan/windows*.ts`, flag or run the live Windows Server checklist in `docs/DOCUMENTATION.md` §7.
- [ ] **Update Timestamp After Completion:** As your very last code edit after all changes and doc edits are complete (before final verification), update `LAST_CODE_UPDATED_ISO` in `shared/buildInfo.ts` to the current UTC ISO timestamp (`date -u '+%Y-%m-%dT%H:%M:%SZ'` on POSIX, or `(Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')` in PowerShell).
- [ ] **Wizard Timestamp Display:** Render only `LAST_CODE_UPDATED` in the viewer's local timezone (e.g., `Dec 26, 2026, 3:58 PM`) inside `src/components/wizard/SetupWizardModal.tsx`. Never include the word `"updated"` or extra label text.

---

## 4. Product & UX Rules (Do Not Break)
- **Plain-English UX First:** Use clear labels, helpful empty states with actions, inline validation, and friendly error hints via `shared/errorHints.ts`. Tuck technical IDs (`CISA KEV`, `SLA`) into tooltips. Sync **Workflow Guide** (`src/components/guide/TutorialView.tsx`) and **Setup Flowchart** (`src/components/guide/WorkflowFlowchartDiagram.tsx`) whenever workflows change.
- **On-Demand Credentials Only:** Do not re-add Read-Only Mode locks or permanent login bars. PatchPulse operates in single-workspace mode—browsing, scanning, and AD/CIDR discovery work without login prompts. Open `ActionCredentialModal.tsx` only for changes (OS patch deploy, rollback), offering optional Vault save for future runs.
- **Credential Vault & Automatic Matching:** Saved credentials apply automatically across compatible device scans, AD discovery, and remote actions via `resolveVaultedCredentialContext` and `buildAdAuthForDomainScan`—do not re-add manual credential binding UI or prompts. New/updated credentials include host/IP + port testing and persist via `persistDatabase()` after every verified deployment, rollback, deletion, or credential change.
- **OS-Only Patching & Read-Only Device Inventory:** `collectRequiredPatchesToRepo` targets Windows OS updates/KBs only (skipping Linux `apt-get`, hardware drivers, BIOS/firmware, and third-party software). Devices are scanned read-only for BIOS version, hardware specs, PnP drivers, installed software, OS version, and hotfixes, while online checks, threat feeds, downloads, install sequences, and deployments run for OS patches only. Missing OS updates follow safe phased order via `shared/installSequence.ts` (Servicing Stack → OS/Cumulative Updates) with `All Missing`, `Urgent`, `Important`, and `Risky Fix` filters.
- **Progressive Disclosure & Quick Actions:** Keep defaults scannable—lands directly on Endpoints (`Scan` selected-only, `Add Asset`, `More`; empty-state `Discover Assets`, `Scan This PC`, `Add Device`; read-only `Software` tab; filters limited to Group, Sub-Group, Subnet, and Site); Patches (`Missing & Priority`, `Compliance & Catalog`, `Installed Patches`, `Patch Storage`); Deployments (readiness toggle, pre-action summary, **Retry failed only**); Credentials (`Domain User / Password` only in UI & Wizard); Settings (Policy & Safety, Credentials, Backup & Restore; thresholds tucked under advanced toggle); `LiveActivityStrip` (raw commands tucked under `Show technical log`).
- **Zero Telemetry:** Keep external calls pull-only (threat feeds, allowlisted downloads).

---

## 5. Quality, Security & Verification
- **Strict TypeScript & Tests:** Run `npm run lint` (`strict: true`, `noUnusedLocals`, `noUnusedParameters`) and `npm test`. Zero circular imports, `as any`, `@ts-ignore`, or duplicated helpers.
- **Safe UI & Errors:** Never expose internal error stacks, secrets, or `window.alert` / `window.open` dialogs.
- **Keep Hardening Intact:** Preserve required production secrets (`PATCHPULSE_SESSION_SECRET`, `PATCHPULSE_CONNECTOR_SECRET`, `PATCHPULSE_VAULT_KEY`, or `PATCHPULSE_ALLOW_DISK_KEYS=true`), scoped upload limits (`40mb` patch stage, max 2 concurrent uploads), `64`-worker scan ceiling, `300 req/min` API rate limiter, SSRF validation (`server/security/safeHttps.ts`), and threat-feed `Retry-After` backoff.

---

## 6. Architecture & File Map (Read Before Searching)
Conventions: `kebab-case` directories, `PascalCase.tsx` components, `camelCase.ts` modules/hooks, `<dir>/index.ts` barrels for multi-file modules, and `kebab-case.test.ts` test files. Layer order: `shared/` → `server/` → `src/` → `tests/`.

### `shared/` — Contracts & Pure Helpers
- `shared/buildInfo.ts` — `APP_VERSION` (`v1.0.0`) & `LAST_CODE_UPDATED` stamp
- `shared/types/` — `index.ts` → `auth.ts`, `assets.ts`, `updates.ts`, `operations.ts`
- `shared/update-sources/` — `index.ts` → `types.ts`, `catalog.ts`, `matching.ts`
- `shared/compliance.ts`, `shared/risk.ts`, `shared/installSequence.ts`, `shared/maintenance.ts`, `shared/credentials.ts`, `shared/uninstall.ts`, `shared/patchImpact.ts`, `shared/patchRepoUtils.ts`, `shared/scanScopes.ts`, `shared/logging.ts`, `shared/utils.ts`, `shared/errorHints.ts`, `shared/workflowLimits.ts`

### `server/` — Entry, Services, Engine & Routes
- **Entry:** `server.ts`
- **Security (`server/security/`):** `guards.ts`, `middleware.ts`, `keyStore.ts`, `tokensAndCrypto.ts`, `vault.ts`, `safeHttps.ts`
- **Logging & Audit (`server/logging-audit/`):** `index.ts`, `activityTracker.ts`, `auditMiddleware.ts`, `auditService.ts`, `redact.ts`, `remoteLogs.ts`, `systemLog.ts`
- **Storage (`server/storage/`):** `index.ts`, `store.ts`, `types.ts`, `seed.ts`, `sqlite/` (`connection.ts`, `db.ts`, `vaultDb.ts`, `backupDb.ts`, `schema.ts`, `schema/` → `coreSchema.ts`, `catalogSchema.ts`, `operationsSchema.ts`, `tenantCodec.ts`, `tenant/` → `tenantMetaCodec.ts`, `assetCodec.ts`, `catalogCodec.ts`, `collectionsCodec.ts`, `legacyMigrate.ts`, `codecs/` → `types.ts`, `deploymentCodec.ts`, `discoveryCodec.ts`, `opsCodec.ts`, `patchCodec.ts`)
- **Services (`server/services/`):** `agentScript.ts`, `wol.ts`, `backup/` (`index.ts`, `config.ts`, `crypto.ts`, `archives.ts`, `operations.ts`)
- **Engine (`server/engine/`):** `index.ts`, `context.ts`, `crashRecovery.ts`, `gates.ts`, `exclusions.ts`, `deployments/` (`index.ts`, `types.ts`, `stateAndRetry.ts`, `connectorDispatch.ts`, `targetPreChecks.ts`, `batchRunner.ts`, `finalizeRun.ts`), `retryTimers.ts`, `preInstallChecks.ts`, `rebootOrchestration.ts`, `rollback/` (`index.ts`, `helpers.ts`, `recordRollback.ts`, `connectorResult.ts`), `connectorResults.ts`, `deploymentHelpers.ts`, `uninstalls.ts`, `uninstallHelpers.ts`, `uninstallExecution.ts`, `localUninstallExecutor.ts`, `reporting.ts`
- **Adapters & Feeds:** `server/adapters/` (`index.ts`, `types.ts`, `versions.ts`, `probes.ts`, `localHost.ts`, `networkProbe.ts`), `server/feeds/` (`index.ts`, `telemetry.ts`, `threatFeeds.ts`, `fixedVersions.ts`, `assessor.ts`)
- **Patch Repo (`server/patch-repo/`):** `index.ts`, `paths.ts`, `manifest.ts`, `staging.ts`, `preflight.ts`, `collector.ts`, `resumableDownload.ts`, `windowsDownloader.ts`
- **Discovery & Scanning:** `server/domain-scan/` (`index.ts`, `ipv4.ts`, `adParser.ts`, `adLdap.ts`, `scanner.ts`, `scheduler.ts`), `server/remote-scan/` (`index.ts`, `context.ts`, `networkProbes.ts`, `snmpProbe.ts`, `windowsInventory.ts`, `windowsInventoryScript.ts`, `windowsDeploy.ts`, `windowsDeployScript.ts`, `windowsVerifyScript.ts`, `windowsUninstall.ts`, `windowsPending.ts`), `server/inventory/` (`index.ts`, `helpers.ts`, `localHost.ts`, `windows.ts`, `windowsScripts.ts`, `posix.ts`, `batchScan.ts`, `batchHostResult.ts`)
- **Routes (`server/routes/`):** `actionHelpers.ts`, `assets/` (`index.ts`, `helpers.ts`, `scanRoutes.ts`, `domainDiscoveryRoutes.ts`, `domainImportRoutes.ts`, `crudRoutes.ts`), `admin/` (`index.ts`, `settingsHelpers.ts`), `credentials/` (`index.ts`, `helpers.ts`, `actionRoutes.ts`), `deployments/` (`index.ts`, `preflightRoutes.ts`, `windowRoutes.ts`, `lifecycleRoutes.ts`, `actionRoutes.ts`), plus `backups.ts`, `workspace.ts`, `updates.ts`, `patchRepo.ts`, `connector.ts`, `logsAudit.ts`

### `src/` — Client & Domain Components
- **Core:** `src/main.tsx`, `src/api.ts`, `src/types/nav.ts`, `src/index.css`, `src/App.tsx`, `src/hooks/` (`useDialogA11y.ts`, `usePatchDownloadProgress.ts`, `useTabSwipe.ts`), `src/utils/` (`activityProgress.ts`, `activityStore.ts`, `appActions.ts`, `patchCollect.ts`, `download.ts`, `assetManagement.ts`, `assetGrouping.ts`)
- **Shell & Shared UI:** `layout/` (`ConsoleSidebar.tsx`, `ConsoleHeader.tsx`, `AppMainContent.tsx`, `AppDrawersAndModals.tsx`, `LiveActivityStrip.tsx`), `modals/` (`ConfirmDownloadModal.tsx`, `ExcludeAssetModal.tsx`), `ui/` (`BrandLogo.tsx`, `StatusBadge.tsx`, `ErrorBoundary.tsx`, `ModalShell.tsx`, `SectionTabs.tsx`, `SegmentedToggle.tsx`, `SwipeTabPanel.tsx`)
- **Domain Views (`src/components/<domain>/`):**
  - `assets/`: `AssetsView.tsx`, `AssetsTable.tsx`, `RegisterAssetModal.tsx`, `ImportCsvModal.tsx`, `ScanOptionsModal.tsx`, `SoftwareCatalogTab.tsx`
  - `updates/`: `UpdatesView.tsx`, `AdvisoryCatalogTab.tsx`, `InstalledPatchesTab.tsx`, `PatchStorageTab.tsx`, `PatchStorageTables.tsx`, `StagePatchModal.tsx`, `ImportUpdateModal.tsx`, `InstallSequenceTab.tsx`, `RiskPriorityTab.tsx`, `RiskPriorityList.tsx`, `PatchDownloadProgressBar.tsx`, `ComplianceView.tsx`
  - `drawers/`: `AssetDetailDrawer.tsx`, `UpdateDetailDrawer.tsx`, `DeploymentDetailDrawer.tsx`, `asset/` (`AssetDetailTabs.tsx`, `AssetDrawerTabsContent.tsx`, `AssetDriversTab.tsx`, `AssetHardwareTab.tsx`, `AssetInstalledPatchesTab.tsx`, `AssetMetadataEditor.tsx`, `MissingUpdatesBanner.tsx`, `missingUpdatesUtils.ts`), `deployment/` (`DeploymentRebootPanel.tsx`, `DeploymentReports.tsx`, `DeploymentTargetsSection.tsx`)
  - `discovery/`: `DomainScanView.tsx`, `useDomainScanController.ts`, `DomainScanConfigPanel.tsx`, `domainScanUtils.ts`, `DomainScanResultsTable.tsx`
  - `credentials/`: `CredentialsView.tsx`, `ActionCredentialModal.tsx`, `CredentialsVaultTable.tsx`, `CredentialFormDrawer.tsx`, `CredentialActionModals.tsx`
  - `deployments/`: `DeploymentsView.tsx`, `DeploymentReadinessPanel.tsx`, `DeploymentsJobsTable.tsx`, `ScheduleDeploymentModal.tsx`
  - `settings/`: `SettingsView.tsx`, `BackupRestoreTab.tsx`, `RestoreBackupModal.tsx`, `GovernancePolicyTab.tsx`, `SettingsSafetyModals.tsx`
  - `wizard/`: `SetupWizardModal.tsx`, `wizardStepsMeta.ts`, `WizardCredentialsStep.tsx`, `WizardDiscoverStep.tsx`, `WizardScanProgressCard.tsx`, `wizardDiscoverUtils.ts`
  - `logs-audit/`: `index.ts`, `LogsAuditView.tsx`, `AuditTrailTab.tsx`, `ActivitySystemLogsTab.tsx`, `RemotePcLogsTab.tsx`
  - `guide/`: `TutorialView.tsx`, `tutorialData.ts`, `WorkflowFlowchartDiagram.tsx`

### `tests/` & `docs/`
- Fixtures (do not name `*.test.ts`): `tests/helpers/testFixtures.ts`
- Test suites (`kebab-case.test.ts`): `assets-and-discovery.test.ts`, `audit-regressions.test.ts`, `compliance-and-risk.test.ts`, `crash-failsafe-recovery.test.ts`, `credentials-and-sources.test.ts`, `deployments-and-approvals.test.ts`, `extended-coverage.test.ts`, `patch-repo-and-windows-downloads.test.ts`, `security-and-api.test.ts`, `storage-and-backups.test.ts`, `uninstall-and-rollback.test.ts`, `logging-and-auditing.test.ts`
- Extended docs: `docs/DOCUMENTATION.md` (requirements, setup, commands, connector/agent API, env vars, security audit, release history)
