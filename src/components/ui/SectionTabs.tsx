import { ChevronLeft, ChevronRight } from 'lucide-react';
import { useCallback, useEffect, useRef, useState } from 'react';

interface SectionTabItem<T extends string> {
  id: T;
  label: string;
  count?: number;
}

/**
 * Adaptive section tab bar with smart horizontal overflow scroll controls,
 * active-tab auto-centering, keyboard arrow navigation, and theme-responsive styling.
 */
export function SectionTabs<T extends string>({
  tabs,
  active,
  onChange,
  ariaLabel = 'Section navigation',
}: {
  tabs: Array<SectionTabItem<T>>;
  active: T;
  onChange: (next: T) => void;
  ariaLabel?: string;
}) {
  const scrollerRef = useRef<HTMLDivElement | null>(null);
  const buttonRefs = useRef<Map<T, HTMLButtonElement>>(new Map());
  const [canScrollLeft, setCanScrollLeft] = useState(false);
  const [canScrollRight, setCanScrollRight] = useState(false);

  const updateScrollState = useCallback(() => {
    const el = scrollerRef.current;
    if (!el) return;
    setCanScrollLeft(el.scrollLeft > 4);
    setCanScrollRight(el.scrollLeft + el.clientWidth < el.scrollWidth - 4);
  }, []);

  useEffect(() => {
    updateScrollState();
    const el = scrollerRef.current;
    if (!el) return;
    const onScroll = () => updateScrollState();
    el.addEventListener('scroll', onScroll, { passive: true });
    let ro: ResizeObserver | null = null;
    if (typeof ResizeObserver !== 'undefined') {
      ro = new ResizeObserver(updateScrollState);
      ro.observe(el);
    }
    window.addEventListener('resize', updateScrollState);
    return () => {
      el.removeEventListener('scroll', onScroll);
      window.removeEventListener('resize', updateScrollState);
      ro?.disconnect();
    };
  }, [tabs.length, updateScrollState]);

  useEffect(() => {
    const activeBtn = buttonRefs.current.get(active);
    const scroller = scrollerRef.current;
    if (!activeBtn || !scroller) return;
    if (scroller.scrollWidth > scroller.clientWidth + 2) {
      activeBtn.scrollIntoView({ behavior: 'smooth', block: 'nearest', inline: 'center' });
    }
    updateScrollState();
  }, [active, updateScrollState]);

  const scrollByStep = (direction: -1 | 1) => {
    const el = scrollerRef.current;
    if (!el) return;
    const distance = Math.max(160, Math.round(el.clientWidth * 0.65));
    el.scrollBy({ left: direction * distance, behavior: 'smooth' });
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLButtonElement>, idx: number) => {
    let nextIdx: number | null = null;
    if (e.key === 'ArrowRight') nextIdx = (idx + 1) % tabs.length;
    else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + tabs.length) % tabs.length;
    else if (e.key === 'Home') nextIdx = 0;
    else if (e.key === 'End') nextIdx = tabs.length - 1;
    if (nextIdx === null) return;
    e.preventDefault();
    const target = tabs[nextIdx];
    onChange(target.id);
    buttonRefs.current.get(target.id)?.focus();
  };

  return (
    <nav
      aria-label={ariaLabel}
      className="pp-tabs relative border-b border-[var(--pp-border)] no-print"
    >
      {canScrollLeft && (
        <div className="absolute inset-y-0 left-0 z-10 flex items-center pb-1 pointer-events-none">
          <button
            type="button"
            tabIndex={-1}
            aria-label="Scroll tabs left"
            onClick={() => scrollByStep(-1)}
            className="pointer-events-auto inline-flex items-center justify-center w-6 h-6 rounded-full border border-[var(--pp-border)] bg-[var(--pp-surface)]/95 backdrop-blur-xs text-[var(--pp-text-secondary)] shadow-sm hover:text-[var(--pp-text)] hover:bg-[var(--pp-surface-hover)] transition-colors"
          >
            <ChevronLeft className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      <div
        ref={scrollerRef}
        className="pp-no-scrollbar flex items-center gap-4 overflow-x-auto scroll-smooth"
      >
        {tabs.map((tab, idx) => {
          const isActive = tab.id === active;
          return (
            <button
              key={tab.id}
              ref={(node) => {
                if (node) buttonRefs.current.set(tab.id, node);
                else buttonRefs.current.delete(tab.id);
              }}
              type="button"
              onClick={() => onChange(tab.id)}
              onKeyDown={(e) => handleKeyDown(e, idx)}
              aria-current={isActive ? 'page' : undefined}
              className={`pp-tab relative pb-2 text-xs font-medium whitespace-nowrap shrink-0 transition-colors ${
                isActive
                  ? 'pp-tab-active text-[var(--pp-text)]'
                  : 'text-[var(--pp-text-muted)] hover:text-[var(--pp-text)]'
              }`}
            >
              <span>{tab.label}</span>
              {typeof tab.count === 'number' && tab.count > 0 && (
                <span
                  className={`pp-tab-count ml-1.5 font-mono text-[11px] tabular-nums ${
                    isActive ? 'font-semibold' : 'text-[var(--pp-text-subtle)]'
                  }`}
                  style={isActive ? { color: 'var(--pp-accent-text)' } : undefined}
                >
                  {tab.count}
                </span>
              )}
              {isActive && (
                <span
                  aria-hidden="true"
                  className="pp-tab-indicator absolute inset-x-0 -bottom-px h-0.5 rounded-full"
                  style={{ backgroundColor: 'var(--pp-accent)' }}
                />
              )}
            </button>
          );
        })}
      </div>

      {canScrollRight && (
        <div className="absolute inset-y-0 right-0 z-10 flex items-center pb-1 pointer-events-none">
          <button
            type="button"
            tabIndex={-1}
            aria-label="Scroll tabs right"
            onClick={() => scrollByStep(1)}
            className="pointer-events-auto inline-flex items-center justify-center w-6 h-6 rounded-full border border-[var(--pp-border)] bg-[var(--pp-surface)]/95 backdrop-blur-xs text-[var(--pp-text-secondary)] shadow-sm hover:text-[var(--pp-text)] hover:bg-[var(--pp-surface-hover)] transition-colors"
          >
            <ChevronRight className="w-3.5 h-3.5" />
          </button>
        </div>
      )}
    </nav>
  );
}
