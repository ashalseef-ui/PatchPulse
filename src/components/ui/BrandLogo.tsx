type BrandLogoSize = 'xs' | 'sm' | 'md' | 'lg';

const MARK_SIZE_CLASS: Record<BrandLogoSize, string> = {
  xs: 'w-6 h-6',
  sm: 'w-9 h-9',
  md: 'w-11 h-11',
  lg: 'w-14 h-14',
};

const TEXT_SIZE_CLASS: Record<BrandLogoSize, string> = {
  xs: 'text-sm leading-none',
  sm: 'text-base leading-none',
  md: 'text-lg leading-none',
  lg: 'text-xl leading-none',
};

const SUBTITLE_SIZE_CLASS: Record<BrandLogoSize, string> = {
  xs: 'text-[8px]',
  sm: 'text-[9px]',
  md: 'text-[10px]',
  lg: 'text-[11px]',
};

/**
 * Clean vector shield-pulse emblem for PatchPulse that renders sharply on both
 * light and dark surfaces without any organization-specific branding.
 */
export function BrandMark({
  size = 'md',
  className = '',
}: {
  size?: BrandLogoSize;
  className?: string;
}) {
  return (
    <span
      className={`relative inline-flex items-center justify-center overflow-hidden rounded-[22%] bg-[#07182c] ring-1 ring-black/10 dark:ring-white/15 shrink-0 select-none ${MARK_SIZE_CLASS[size]} ${className}`}
    >
      <img
        src="/patchpulse-icon.svg"
        alt=""
        aria-hidden="true"
        draggable={false}
        className="w-full h-full pointer-events-none select-none"
      />
    </span>
  );
}

/**
 * Horizontal PatchPulse brand lockup for light hero cards such as the AuthGate header,
 * pairing the shield badge with crisp wordmark & subtitle typography.
 */
export function BrandFullLockup({ className = '' }: { className?: string }) {
  return (
    <div className={`flex items-center justify-center gap-3.5 py-1.5 select-none ${className}`}>
      <BrandMark size="lg" />
      <div className="min-w-0 text-left">
        <div className="font-display text-2xl tracking-tight text-slate-900 leading-none">
          <span className="font-bold">Patch</span>
          <span className="font-bold text-sky-500">Pulse</span>
        </div>
        <div className="text-[10.5px] tracking-[0.07em] uppercase text-slate-500 font-semibold mt-1.5">
          Internal Patch Management
        </div>
      </div>
    </div>
  );
}

/**
 * Main PatchPulse navigation & header brand lockup with optional subtitle.
 */
export function BrandLogo({
  size = 'md',
  showWordmark = true,
  showSubtitle = false,
  wordmarkClassName = '',
  className = '',
}: {
  size?: BrandLogoSize;
  showWordmark?: boolean;
  showSubtitle?: boolean;
  wordmarkClassName?: string;
  className?: string;
}) {
  return (
    <span className={`inline-flex items-center gap-2.5 whitespace-nowrap shrink-0 ${className}`}>
      <BrandMark size={size} />
      {showWordmark && (
        <span className={`flex flex-col items-start min-w-0 ${wordmarkClassName}`}>
          <span
            className={`font-display tracking-tight text-[var(--pp-text)] ${TEXT_SIZE_CLASS[size]}`}
          >
            <span className="font-bold">Patch</span>
            <span className="font-bold text-sky-500">Pulse</span>
          </span>
          {showSubtitle && (
            <span
              className={`hidden sm:block font-sans font-semibold tracking-[0.06em] uppercase text-[var(--pp-text-muted)] mt-0.5 leading-tight ${SUBTITLE_SIZE_CLASS[size]}`}
            >
              Internal Patch Management
            </span>
          )}
        </span>
      )}
    </span>
  );
}
