import type { ReactNode } from 'react';
import { useTabSwipe, type SwipeDirection } from '../../hooks/useTabSwipe.ts';

/**
 * Wraps horizontal tab content with smart swipe navigation, subtle elastic edge resistance,
 * and reduced-motion-safe directional entrance transitions.
 */
export function SwipeTabPanel<T extends string>({
  items,
  active,
  onChange,
  disabled = false,
  edgeResistance = true,
  className = '',
  onSwipeTrigger,
  children,
}: {
  items: ReadonlyArray<T>;
  active: T;
  onChange: (next: T) => void;
  disabled?: boolean;
  edgeResistance?: boolean;
  className?: string;
  onSwipeTrigger?: (next: T, direction: SwipeDirection) => void;
  children: ReactNode;
}) {
  const { ref } = useTabSwipe({
    items,
    active,
    onChange,
    disabled,
    edgeResistance,
    onSwipeTrigger,
  });

  return (
    <div
      ref={ref}
      data-pp-swipe-container="true"
      className={`pp-swipe-panel ${className}`}
    >
      {children}
    </div>
  );
}
