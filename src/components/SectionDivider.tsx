import React from 'react';

interface SectionDividerProps {
  label: string;
  id?: string;
}

export function SectionDivider({ label, id }: SectionDividerProps) {
  return (
    <div id={id} className="relative border-y border-white/10 dotted-band py-3 select-none">
      {/* Left vertical frame intersection ticks */}
      <span
        aria-hidden="true"
        className="pointer-events-none absolute top-0 left-3 lg:left-8 h-2.5 w-2.5 border-t border-l border-white/25"
      />
      <span
        aria-hidden="true"
        className="pointer-events-none absolute bottom-0 left-3 lg:left-8 h-2.5 w-2.5 border-b border-l border-white/25"
      />
      {/* Right vertical frame intersection ticks */}
      <span
        aria-hidden="true"
        className="pointer-events-none absolute top-0 right-3 lg:right-8 h-2.5 w-2.5 border-t border-r border-white/25"
      />
      <span
        aria-hidden="true"
        className="pointer-events-none absolute bottom-0 right-3 lg:right-8 h-2.5 w-2.5 border-b border-r border-white/25"
      />
      <div className="mx-auto max-w-[1200px] px-6 text-center">
        <span className="font-mono text-[11px] font-medium uppercase tracking-[0.22em] text-[#e39a5f]">
          {label}
        </span>
      </div>
    </div>
  );
}

interface CornerBoxProps {
  children: React.ReactNode;
  className?: string;
}

export function CornerBox({ children, className = '' }: CornerBoxProps) {
  return (
    <div className={`relative border border-white/10 bg-[#121215]/90 p-5 ${className}`}>
      <span
        aria-hidden="true"
        className="pointer-events-none absolute top-0 left-0 h-2.5 w-2.5 border-t border-l border-white/35"
      />
      <span
        aria-hidden="true"
        className="pointer-events-none absolute top-0 right-0 h-2.5 w-2.5 border-t border-r border-white/35"
      />
      <span
        aria-hidden="true"
        className="pointer-events-none absolute bottom-0 left-0 h-2.5 w-2.5 border-b border-l border-white/35"
      />
      <span
        aria-hidden="true"
        className="pointer-events-none absolute bottom-0 right-0 h-2.5 w-2.5 border-b border-r border-white/35"
      />
      {children}
    </div>
  );
}
