import { useEffect, useState } from 'react';
import type { WorkspacePayload } from '../../api.ts';
import { SectionTabs } from '../ui/SectionTabs.tsx';
import { SwipeTabPanel } from '../ui/SwipeTabPanel.tsx';
import { ActivitySystemLogsTab } from './ActivitySystemLogsTab.tsx';
import { AuditTrailTab } from './AuditTrailTab.tsx';
import { RemotePcLogsTab } from './RemotePcLogsTab.tsx';

export type LogsAuditTab = 'audit' | 'activity' | 'remote-pc';

const LOGS_AUDIT_TAB_ORDER: ReadonlyArray<LogsAuditTab> = ['audit', 'activity', 'remote-pc'];

export function LogsAuditView({
  workspace,
  isAdmin,
  initialTab = 'audit',
  refreshKey = 0,
  onRefreshWorkspace,
  onNotify,
}: {
  workspace: WorkspacePayload;
  isAdmin: boolean;
  initialTab?: LogsAuditTab;
  refreshKey?: number;
  onRefreshWorkspace?: () => Promise<void>;
  onNotify: (msg: string, isError?: boolean) => void;
}) {
  const [activeTab, setActiveTab] = useState<LogsAuditTab>(initialTab);

  useEffect(() => {
    setActiveTab(initialTab);
  }, [initialTab]);

  return (
    <div className="space-y-3">
      <SectionTabs
        ariaLabel="Logs and Auditing sections"
        active={activeTab}
        onChange={setActiveTab}
        tabs={[
          { id: 'audit', label: 'Audit Trail', count: workspace.totalAuditCount },
          { id: 'activity', label: 'Activity & System Logs' },
          { id: 'remote-pc', label: 'Remote PC Logs' },
        ]}
      />

      <SwipeTabPanel
        items={LOGS_AUDIT_TAB_ORDER}
        active={activeTab}
        onChange={setActiveTab}
      >
        {activeTab === 'audit' && (
          <AuditTrailTab
            workspace={workspace}
            isAdmin={isAdmin}
            refreshKey={refreshKey}
            onRefreshWorkspace={onRefreshWorkspace}
            onNotify={onNotify}
          />
        )}

        {activeTab === 'activity' && (
          <ActivitySystemLogsTab refreshKey={refreshKey} onNotify={onNotify} />
        )}

        {activeTab === 'remote-pc' && (
          <RemotePcLogsTab refreshKey={refreshKey} onNotify={onNotify} />
        )}
      </SwipeTabPanel>
    </div>
  );
}
