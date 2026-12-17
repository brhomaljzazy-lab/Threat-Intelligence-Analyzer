import { ShieldAlert } from 'lucide-react';

const NAV_LINKS = [
  { href: '#summary', label: 'Summary' },
  { href: '#chain', label: 'Chain' },
  { href: '#sample', label: 'Sample' },
  { href: '#attack', label: 'ATT&CK' },
  { href: '#iocs', label: 'IOCs' },
  { href: '#kev', label: 'KEV Live' },
  { href: '#timeline', label: 'Timeline' },
  { href: '#risks', label: 'Risks' },
  { href: '#sources', label: 'Sources' },
  { href: '#actions', label: 'Actions' },
  { href: '#ai', label: 'AI Model' },
  { href: '#gaps', label: 'Open Items' },
  { href: '#refs', label: 'Refs' },
];

export function TopNav() {
  return (
    <header className="sticky top-0 z-40 border-b border-white/10 bg-[#0c0c0e]/95 backdrop-blur-md">
      <div className="mx-auto flex h-14 max-w-[1360px] items-center justify-between gap-4 px-4 lg:gap-6 lg:px-8">
        {/* Zone 1: Brand Title */}
        <a
          href="#top"
          className="flex shrink-0 items-center gap-2.5 whitespace-nowrap font-display text-base font-semibold tracking-wider text-white focus-visible:outline-2 focus-visible:outline-[#e39a5f]"
        >
          <span className="flex h-7 w-7 items-center justify-center border border-[#e39a5f]/50 bg-[#151518] text-[#e39a5f]">
            <ShieldAlert className="h-4 w-4" aria-hidden="true" />
          </span>
          <span>AKIRA REPORT</span>
        </a>

        {/* Zone 2: Single-line concise navigation links */}
        <nav
          aria-label="Report sections"
          className="no-scrollbar flex flex-1 items-center gap-5 overflow-x-auto px-2"
        >
          {NAV_LINKS.map((item) => (
            <a
              key={item.href}
              href={item.href}
              className="shrink-0 whitespace-nowrap text-[11px] font-medium uppercase tracking-[0.12em] text-zinc-400 transition-colors hover:text-[#e39a5f] focus-visible:outline-2 focus-visible:outline-[#e39a5f]"
            >
              {item.label}
            </a>
          ))}
        </nav>

        {/* Zone 3: Single primary action */}
        <div className="shrink-0">
          <a
            href="#ai"
            className="btn-framed inline-block shrink-0 whitespace-nowrap px-3.5 py-1.5 text-[11px] font-semibold uppercase tracking-[0.14em] text-zinc-100 focus-visible:outline-2 focus-visible:outline-[#e39a5f]"
          >
            AI · ThreatTag
          </a>
        </div>
      </div>
    </header>
  );
}
