export function SegmentedToggle<T extends string>({
  options,
  value,
  onChange,
}: {
  options: Array<{ value: T; label: string }>;
  value: T;
  onChange: (next: T) => void;
}) {
  return (
    <div className="inline-flex items-center rounded-md border border-slate-200 bg-slate-50 p-0.5">
      {options.map((opt) => (
        <button
          key={opt.value}
          type="button"
          onClick={() => onChange(opt.value)}
          className={`px-2.5 py-1 text-[11px] font-medium rounded transition-colors whitespace-nowrap ${
            value === opt.value
              ? 'bg-white text-slate-900 border border-slate-200/80 shadow-[0_1px_2px_rgba(15,23,42,0.06)]'
              : 'text-slate-600 hover:text-slate-900 border border-transparent'
          }`}
        >
          {opt.label}
        </button>
      ))}
    </div>
  );
}
