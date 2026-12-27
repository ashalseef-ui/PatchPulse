import { useEffect, useRef, useState } from 'react';
import type { ActivityTask } from '../../shared/types/index.ts';
import { api } from '../api.ts';
import { getActivityProgressPct } from '../utils/activityProgress.ts';

export interface PatchDownloadProgressState {
  task: ActivityTask | null;
  progressPct: number;
  statusText: string;
  completedCount: number;
  totalCount: number;
  stopping: boolean;
  requestStop: () => Promise<void>;
}

export function usePatchDownloadProgress(isDownloading: boolean): PatchDownloadProgressState {
  const [task, setTask] = useState<ActivityTask | null>(null);
  const [stopping, setStopping] = useState(false);
  const startedAtRef = useRef<number>(0);
  const activeTaskIdRef = useRef<string | null>(null);

  useEffect(() => {
    if (!isDownloading) {
      setTask(null);
      setStopping(false);
      startedAtRef.current = 0;
      activeTaskIdRef.current = null;
      return;
    }

    startedAtRef.current = Date.now() - 2000;
    activeTaskIdRef.current = null;
    let cancelled = false;
    let timer: number | undefined;
    let inFlight = false;

    const poll = async () => {
      if (cancelled || inFlight) return;
      inFlight = true;
      try {
        const snap = await api.getActivity();
        if (cancelled) return;
        const activeCollect = snap.active.find((t) => t.kind === 'patch-collect') ?? null;
        if (activeCollect) {
          activeTaskIdRef.current = activeCollect.id;
          setTask(activeCollect);
          return;
        }
        const matchedRecent = activeTaskIdRef.current
          ? snap.recent.find((t) => t.id === activeTaskIdRef.current) ?? null
          : snap.recent.find((t) => {
              if (t.kind !== 'patch-collect') return false;
              const ts = Date.parse(t.finishedAt || t.startedAt || '');
              return Number.isFinite(ts) && ts >= startedAtRef.current;
            }) ?? null;
        if (matchedRecent) {
          setTask(matchedRecent);
          if (matchedRecent.status !== 'running') {
            setStopping(false);
          }
        }
      } catch {
        // Ignore transient poll errors while download runs
      } finally {
        inFlight = false;
      }
    };

    void poll();
    timer = window.setInterval(() => void poll(), 350);
    return () => {
      cancelled = true;
      if (timer) window.clearInterval(timer);
    };
  }, [isDownloading]);

  const totalCount = task?.totalCount ?? 0;
  const completedCount = task?.completedCount ?? 0;
  const computedPct = task ? getActivityProgressPct(task) : null;
  const progressPct =
    computedPct !== null
      ? computedPct
      : isDownloading
        ? 8
        : 0;
  const statusText =
    task?.currentStep ||
    (isDownloading ? 'Checking local repository for existing files…' : '');

  const requestStop = async () => {
    if (stopping || (task && task.status !== 'running')) return;
    setStopping(true);
    try {
      let targetId = task?.status === 'running' ? task.id : activeTaskIdRef.current;
      if (!targetId) {
        const snap = await api.getActivity();
        targetId = snap.active.find((t) => t.kind === 'patch-collect')?.id ?? null;
      }
      if (targetId) {
        await api.stopActivity(targetId);
      } else {
        setStopping(false);
      }
    } catch {
      setStopping(false);
    }
  };

  return {
    task,
    progressPct,
    statusText,
    completedCount,
    totalCount,
    stopping,
    requestStop,
  };
}
