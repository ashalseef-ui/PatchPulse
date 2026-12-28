import { useCallback, useEffect, useRef } from 'react';

const claimedTouchStarts = new WeakSet<Event>();
const claimedTouchMoves = new WeakSet<Event>();
const claimedTouchEnds = new WeakSet<Event>();

const INTERACTIVE_SELECTOR = [
  'input',
  'textarea',
  'select',
  'option',
  '[contenteditable="true"]',
  '[role="slider"]',
  '[role="tablist"]',
  'nav.pp-tabs',
  '[data-no-swipe]',
].join(',');

const LOCK_THRESHOLD_PX = 12;
const MIN_SWIPE_DISTANCE_PX = 56;
const FLICK_MIN_DISTANCE_PX = 32;
const FLICK_MIN_VELOCITY_PX_MS = 0.42;
const MAX_DRAG_OFFSET_PX = 34;
const MAX_EDGE_OFFSET_PX = 12;

export type SwipeDirection = 'next' | 'prev';

interface TouchSession {
  startX: number;
  startY: number;
  startTime: number;
  lastX: number;
  lastTime: number;
  locked: 'none' | 'horizontal' | 'vertical';
  claimed: boolean;
  startTarget: HTMLElement | null;
  scrollableAncestors: HTMLElement[];
}

function getScrollableAncestors(target: HTMLElement | null, boundary: HTMLElement): HTMLElement[] {
  const result: HTMLElement[] = [];
  let current: HTMLElement | null = target;
  while (current && current !== boundary) {
    if (current.scrollWidth > current.clientWidth + 4) {
      const style = window.getComputedStyle(current);
      if (style.overflowX === 'auto' || style.overflowX === 'scroll') {
        result.push(current);
      }
    }
    current = current.parentElement;
  }
  return result;
}

function canAncestorsScroll(ancestors: HTMLElement[], dx: number): boolean {
  for (const el of ancestors) {
    if (el.scrollWidth <= el.clientWidth + 4) continue;
    if (dx < 0 && el.scrollLeft + el.clientWidth < el.scrollWidth - 2) {
      return true;
    }
    if (dx > 0 && el.scrollLeft > 2) {
      return true;
    }
  }
  return false;
}

function hasTextSelection(): boolean {
  if (typeof window === 'undefined' || !window.getSelection) return false;
  const sel = window.getSelection();
  return Boolean(sel && sel.type === 'Range' && sel.toString().trim().length > 0);
}

function clearInlineTransform(el: HTMLElement | null, animateBack: boolean): void {
  if (!el) return;
  if (animateBack && el.dataset.ppDragging === '1') {
    el.style.transition = 'transform 160ms cubic-bezier(0.22, 1, 0.36, 1)';
    el.style.transform = 'translate3d(0px, 0px, 0px)';
    window.setTimeout(() => {
      if (el.dataset.ppDragging !== '1') {
        el.style.transition = '';
        el.style.transform = '';
      }
    }, 180);
  } else {
    el.style.transition = '';
    el.style.transform = '';
  }
  delete el.dataset.ppDragging;
}

function triggerEnterAnimation(el: HTMLElement | null, direction: SwipeDirection): void {
  if (!el) return;
  if (typeof window !== 'undefined' && window.matchMedia?.('(prefers-reduced-motion: reduce)').matches) {
    return;
  }
  const className = direction === 'next' ? 'pp-swipe-enter-next' : 'pp-swipe-enter-prev';
  el.classList.remove('pp-swipe-enter-next', 'pp-swipe-enter-prev');
  // Force reflow so rapid consecutive swipes replay the directional entrance.
  void el.offsetWidth;
  el.classList.add(className);
  const handleEnd = () => {
    el.classList.remove(className);
    el.removeEventListener('animationend', handleEnd);
  };
  el.addEventListener('animationend', handleEnd);
}

export interface UseTabSwipeOptions<T extends string> {
  items: ReadonlyArray<T>;
  active: T;
  onChange: (next: T) => void;
  disabled?: boolean;
  /** Keep a subtle elastic tug when swiping past the first/last tab instead of wrapping. */
  edgeResistance?: boolean;
  /** Called before switching tab (e.g. to notify or cancel transient state). */
  onSwipeTrigger?: (next: T, direction: SwipeDirection) => void;
}

/**
 * Conflict-aware horizontal swipe hook for tab panels and step views.
 * - Direct DOM transform updates avoid per-frame React re-renders.
 * - Yields to vertical scroll, form inputs, text selections, tab bars, and scrollable tables.
 * - Coordinates nested swipe panels so inner sub-tabs consume first and hand off at their edges.
 */
export function useTabSwipe<T extends string>({
  items,
  active,
  onChange,
  disabled = false,
  edgeResistance = true,
  onSwipeTrigger,
}: UseTabSwipeOptions<T>) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const sessionRef = useRef<TouchSession | null>(null);
  const pendingAnimDirRef = useRef<SwipeDirection | null>(null);

  const itemsRef = useRef(items);
  itemsRef.current = items;
  const activeRef = useRef(active);
  activeRef.current = active;
  const onChangeRef = useRef(onChange);
  onChangeRef.current = onChange;
  const onSwipeTriggerRef = useRef(onSwipeTrigger);
  onSwipeTriggerRef.current = onSwipeTrigger;
  const disabledRef = useRef(disabled);
  disabledRef.current = disabled;
  const edgeResistanceRef = useRef(edgeResistance);
  edgeResistanceRef.current = edgeResistance;

  const prevActiveRef = useRef(active);
  useEffect(() => {
    if (prevActiveRef.current !== active) {
      prevActiveRef.current = active;
      const dir = pendingAnimDirRef.current;
      pendingAnimDirRef.current = null;
      if (dir) {
        triggerEnterAnimation(containerRef.current, dir);
      }
    }
  }, [active]);

  const setRef = useCallback((node: HTMLDivElement | null) => {
    containerRef.current = node;
  }, []);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;

    const resetSession = (animateBack: boolean) => {
      sessionRef.current = null;
      clearInlineTransform(el, animateBack);
    };

    const onTouchStart = (e: TouchEvent) => {
      if (disabledRef.current || itemsRef.current.length <= 1) return;
      if (claimedTouchStarts.has(e)) return;
      if (e.touches.length !== 1) {
        resetSession(false);
        return;
      }
      if (hasTextSelection()) return;

      const target = e.target instanceof HTMLElement ? e.target : null;
      if (target && target.closest(INTERACTIVE_SELECTOR)) return;

      const touch = e.touches[0];
      sessionRef.current = {
        startX: touch.clientX,
        startY: touch.clientY,
        startTime: performance.now(),
        lastX: touch.clientX,
        lastTime: performance.now(),
        locked: 'none',
        claimed: false,
        startTarget: target,
        scrollableAncestors: getScrollableAncestors(target, el),
      };
    };

    const onTouchMove = (e: TouchEvent) => {
      const session = sessionRef.current;
      if (!session) return;
      if (e.touches.length !== 1) {
        resetSession(true);
        return;
      }
      if (claimedTouchMoves.has(e)) {
        resetSession(false);
        return;
      }

      const touch = e.touches[0];
      const dx = touch.clientX - session.startX;
      const dy = touch.clientY - session.startY;
      session.lastX = touch.clientX;
      session.lastTime = performance.now();

      if (session.locked === 'none') {
        const absX = Math.abs(dx);
        const absY = Math.abs(dy);
        if (absX < LOCK_THRESHOLD_PX && absY < LOCK_THRESHOLD_PX) return;

        if (absY > absX * 0.85 || canAncestorsScroll(session.scrollableAncestors, dx)) {
          session.locked = 'vertical';
          return;
        }

        const list = itemsRef.current;
        const currentIdx = list.indexOf(activeRef.current);
        const wantsNext = dx < 0;
        const canNavigate = wantsNext ? currentIdx < list.length - 1 : currentIdx > 0;

        if (!canNavigate) {
          // Allow an outer swipe container to claim this gesture if this nested panel hit its edge.
          const hasParentSwipe = Boolean(el.parentElement?.closest('[data-pp-swipe-container="true"]'));
          if (hasParentSwipe || !edgeResistanceRef.current) {
            session.locked = 'vertical';
            return;
          }
        }

        session.locked = 'horizontal';
        session.claimed = true;
        claimedTouchMoves.add(e);
        el.dataset.ppDragging = '1';
      }

      if (session.locked !== 'horizontal') return;
      claimedTouchMoves.add(e);

      const list = itemsRef.current;
      const currentIdx = list.indexOf(activeRef.current);
      const wantsNext = dx < 0;
      const canNavigate = wantsNext ? currentIdx < list.length - 1 : currentIdx > 0;

      const damped = canNavigate
        ? Math.sign(dx) * Math.min(MAX_DRAG_OFFSET_PX, Math.abs(dx) * 0.24)
        : Math.sign(dx) * Math.min(MAX_EDGE_OFFSET_PX, Math.abs(dx) * 0.1);

      el.style.transition = 'none';
      el.style.transform = `translate3d(${damped.toFixed(1)}px, 0px, 0px)`;
    };

    const onTouchEnd = (e: TouchEvent) => {
      const session = sessionRef.current;
      if (!session) return;
      if (claimedTouchEnds.has(e)) {
        resetSession(false);
        return;
      }

      const wasHorizontal = session.locked === 'horizontal' && session.claimed;
      if (!wasHorizontal) {
        sessionRef.current = null;
        return;
      }

      claimedTouchEnds.add(e);
      const touch = e.changedTouches[0];
      const finalX = touch ? touch.clientX : session.lastX;
      const dx = finalX - session.startX;
      const elapsed = Math.max(1, performance.now() - session.startTime);
      const absDx = Math.abs(dx);
      const velocity = absDx / elapsed;

      const triggered =
        absDx >= MIN_SWIPE_DISTANCE_PX ||
        (absDx >= FLICK_MIN_DISTANCE_PX && velocity >= FLICK_MIN_VELOCITY_PX_MS);

      const list = itemsRef.current;
      const currentIdx = list.indexOf(activeRef.current);

      if (triggered && currentIdx >= 0) {
        const direction: SwipeDirection = dx < 0 ? 'next' : 'prev';
        const nextIdx = direction === 'next' ? currentIdx + 1 : currentIdx - 1;
        if (nextIdx >= 0 && nextIdx < list.length) {
          const next = list[nextIdx];
          pendingAnimDirRef.current = direction;
          resetSession(false);
          onSwipeTriggerRef.current?.(next, direction);
          onChangeRef.current(next);
          return;
        }
      }

      resetSession(true);
    };

    const onTouchCancel = () => {
      resetSession(true);
    };

    el.addEventListener('touchstart', onTouchStart, { passive: true });
    el.addEventListener('touchmove', onTouchMove, { passive: true });
    el.addEventListener('touchend', onTouchEnd, { passive: true });
    el.addEventListener('touchcancel', onTouchCancel, { passive: true });

    return () => {
      el.removeEventListener('touchstart', onTouchStart);
      el.removeEventListener('touchmove', onTouchMove);
      el.removeEventListener('touchend', onTouchEnd);
      el.removeEventListener('touchcancel', onTouchCancel);
      clearInlineTransform(el, false);
    };
  }, []);

  return { ref: setRef };
}

/**
 * Minimal left/right swipe dismissal hook for mobile slide-over drawers/sidebars.
 */
export function useSwipeToClose({
  enabled,
  direction = 'left',
  onClose,
}: {
  enabled: boolean;
  direction?: 'left' | 'right';
  onClose: () => void;
}) {
  const ref = useRef<HTMLElement | null>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  const enabledRef = useRef(enabled);
  enabledRef.current = enabled;

  useEffect(() => {
    const el = ref.current;
    if (!el || !enabled) return;

    let startX = 0;
    let startY = 0;
    let startTime = 0;
    let locked: 'none' | 'swipe' | 'cancel' = 'none';

    const onTouchStart = (e: TouchEvent) => {
      if (!enabledRef.current || e.touches.length !== 1) return;
      startX = e.touches[0].clientX;
      startY = e.touches[0].clientY;
      startTime = performance.now();
      locked = 'none';
    };

    const onTouchMove = (e: TouchEvent) => {
      if (locked === 'cancel' || e.touches.length !== 1) return;
      const dx = e.touches[0].clientX - startX;
      const dy = e.touches[0].clientY - startY;
      if (locked === 'none') {
        if (Math.abs(dx) < LOCK_THRESHOLD_PX && Math.abs(dy) < LOCK_THRESHOLD_PX) return;
        const movingTowardClose = direction === 'left' ? dx < 0 : dx > 0;
        if (!movingTowardClose || Math.abs(dy) > Math.abs(dx) * 0.85) {
          locked = 'cancel';
          return;
        }
        locked = 'swipe';
      }
    };

    const onTouchEnd = (e: TouchEvent) => {
      if (locked !== 'swipe') return;
      const dx = (e.changedTouches[0]?.clientX ?? startX) - startX;
      const elapsed = Math.max(1, performance.now() - startTime);
      const movingTowardClose = direction === 'left' ? dx < 0 : dx > 0;
      const absDx = Math.abs(dx);
      if (
        movingTowardClose &&
        (absDx >= 52 || (absDx >= 28 && absDx / elapsed >= 0.4))
      ) {
        onCloseRef.current();
      }
      locked = 'none';
    };

    el.addEventListener('touchstart', onTouchStart, { passive: true });
    el.addEventListener('touchmove', onTouchMove, { passive: true });
    el.addEventListener('touchend', onTouchEnd, { passive: true });
    return () => {
      el.removeEventListener('touchstart', onTouchStart);
      el.removeEventListener('touchmove', onTouchMove);
      el.removeEventListener('touchend', onTouchEnd);
    };
  }, [direction, enabled]);

  return ref;
}
