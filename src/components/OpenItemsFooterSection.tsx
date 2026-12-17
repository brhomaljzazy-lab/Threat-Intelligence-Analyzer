import { ExternalLink, ShieldAlert } from 'lucide-react';
import { OPEN_ITEMS, REFERENCES } from '../data/reportData';
import { SectionDivider } from './SectionDivider';

export function OpenItemsFooterSection() {
  return (
    <>
      {/* 12. Open Items & References */}
      <SectionDivider label="Open items & references" />
      <section id="gaps" className="bg-[#0c0c0e] py-16 lg:py-20">
        <div className="mx-auto max-w-[1200px] px-6">
          <div className="grid grid-cols-1 gap-12 lg:grid-cols-12">
            <div className="lg:col-span-5">
              <h2 className="font-display text-2xl font-semibold tracking-tight text-white">
                Open items before submission
              </h2>
              <p className="mt-2.5 text-sm text-zinc-400">
                This is a draft. These items must be completed before the analysis is presented as
                final.
              </p>
              <ul className="mt-5 space-y-2.5 border border-white/10 bg-[#121215] p-5 text-xs leading-relaxed text-zinc-300">
                {OPEN_ITEMS.map((item, idx) => (
                  <li key={idx} className="flex gap-3">
                    <span className="font-mono text-[#e39a5f]">0{idx + 1}.</span>
                    <span>{item}</span>
                  </li>
                ))}
              </ul>
            </div>

            <div id="refs" className="lg:col-span-7">
              <h2 className="font-display text-2xl font-semibold tracking-tight text-white">
                References
              </h2>
              <ol className="mt-5 space-y-2.5 border border-white/10 bg-[#121215] p-5 text-xs leading-relaxed text-zinc-300">
                {REFERENCES.map((ref, idx) => (
                  <li key={ref.url} className="flex items-baseline gap-3">
                    <span className="w-6 shrink-0 font-mono text-zinc-500 tabular-nums">
                      [{String(idx + 1).padStart(2, '0')}]
                    </span>
                    <span className="flex-1">
                      {ref.citation}{' '}
                      <a
                        href={ref.url}
                        target="_blank"
                        rel="noreferrer"
                        className="inline-flex items-center gap-1 font-mono text-[#7ba1c7] hover:text-[#e39a5f] hover:underline"
                      >
                        {ref.label}
                        <ExternalLink className="h-3 w-3" aria-hidden="true" />
                      </a>
                    </span>
                  </li>
                ))}
              </ol>
            </div>
          </div>
        </div>
      </section>

      {/* Pre-Footer Threat Silhouette Banner matching Screenshot 4 */}
      <section className="relative overflow-hidden border-t border-white/10 bg-[#09090b]">
        <img
          src="/src/assets/images/footer_threat_silhouette_1797454683087.jpg"
          alt="Monochrome silhouette of threat actor against faint terminal overlays"
          referrerPolicy="no-referrer"
          className="h-[260px] w-full object-cover opacity-55 sm:h-[320px]"
        />
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 bg-gradient-to-t from-[#0c0c0e] via-[#0c0c0e]/50 to-[#0c0c0e]/75"
        />
        <div className="absolute inset-0 flex flex-col items-center justify-center px-6 text-center">
          <p className="font-mono text-xs uppercase tracking-[0.2em] text-[#e39a5f]">
            TLP:CLEAR · Defender Actionability
          </p>
          <h2 className="mt-3 max-w-2xl font-display text-xl font-semibold uppercase tracking-wide text-white sm:text-2xl [text-wrap:balance]">
            Verify each claim against primary advisories and treat ThreatTag labels as analyst
            suggestions
          </h2>
          <p className="mt-2 max-w-lg text-xs text-zinc-400">
            Compiled from public sources, accessed 27 November 2026 · Sample analysis &amp;
            ATT&amp;CK mapping added 7 December 2026.
          </p>
        </div>
      </section>

      {/* Architectural Footer matching Screenshot 4 */}
      <footer className="border-t border-white/10 bg-[#0c0c0e] py-12">
        <div className="mx-auto max-w-[1200px] px-6">
          <div className="grid grid-cols-1 gap-10 md:grid-cols-12">
            <div className="md:col-span-5">
              <div className="flex items-center gap-2.5 font-display text-base font-semibold tracking-wider text-white">
                <span className="flex h-7 w-7 items-center justify-center border border-[#e39a5f]/50 bg-[#151518] text-[#e39a5f]">
                  <ShieldAlert className="h-4 w-4" aria-hidden="true" />
                </span>
                <span>AKIRA REPORT</span>
              </div>
              <p className="mt-3 max-w-sm text-xs leading-relaxed text-zinc-400">
                Cybersecurity Diploma integrated threat intelligence project. Source-graded
                analysis of Akira ransomware operations, ATT&amp;CK behaviors, and CISA KEV
                prioritization.
              </p>
            </div>

            <div className="md:col-span-4">
              <div className="font-mono text-[11px] uppercase tracking-[0.16em] text-zinc-500">
                Report Sections
              </div>
              <ul className="mt-3 grid grid-cols-2 gap-y-2 font-display text-xs uppercase tracking-wider text-zinc-300">
                <li>
                  <a href="#summary" className="hover:text-[#e39a5f]">
                    Executive Summary
                  </a>
                </li>
                <li>
                  <a href="#chain" className="hover:text-[#e39a5f]">
                    Attack Chain
                  </a>
                </li>
                <li>
                  <a href="#sample" className="hover:text-[#e39a5f]">
                    Sample Analysis
                  </a>
                </li>
                <li>
                  <a href="#attack" className="hover:text-[#e39a5f]">
                    MITRE ATT&amp;CK
                  </a>
                </li>
                <li>
                  <a href="#iocs" className="hover:text-[#e39a5f]">
                    IOC Table
                  </a>
                </li>
                <li>
                  <a href="#kev" className="hover:text-[#e39a5f]">
                    CISA KEV Live
                  </a>
                </li>
                <li>
                  <a href="#actions" className="hover:text-[#e39a5f]">
                    Recommendations
                  </a>
                </li>
                <li>
                  <a href="#ai" className="hover:text-[#e39a5f]">
                    ThreatTag AI
                  </a>
                </li>
              </ul>
            </div>

            <div className="md:col-span-3">
              <div className="font-mono text-[11px] uppercase tracking-[0.16em] text-zinc-500">
                Primary Sources
              </div>
              <ul className="mt-3 space-y-2 font-mono text-xs text-zinc-400">
                <li>
                  <a
                    href="https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-109a"
                    target="_blank"
                    rel="noreferrer"
                    className="hover:text-white"
                  >
                    CISA AA24-109A
                  </a>
                </li>
                <li>
                  <a
                    href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
                    target="_blank"
                    rel="noreferrer"
                    className="hover:text-white"
                  >
                    CISA KEV Catalog
                  </a>
                </li>
                <li>
                  <a
                    href="https://attack.mitre.org/software/S1194"
                    target="_blank"
                    rel="noreferrer"
                    className="hover:text-white"
                  >
                    MITRE Software S1194
                  </a>
                </li>
              </ul>
            </div>
          </div>

          <div className="mt-10 flex flex-wrap items-center justify-between gap-4 border-t border-white/10 pt-6 font-mono text-[11px] text-zinc-500">
            <span>TLP:CLEAR · Akira Ransomware Threat Intelligence Report</span>
            <span>Verify claims against primary advisories before operational use</span>
          </div>
        </div>
      </footer>
    </>
  );
}
