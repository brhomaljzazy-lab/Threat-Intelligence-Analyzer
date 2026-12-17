import { ArrowDownRight } from 'lucide-react';

export function HeroSection() {
  return (
    <section id="top" className="relative overflow-hidden bg-[#0c0c0e] spotlight-dark">
      <div className="mx-auto max-w-[1200px] px-6 py-12 lg:py-20">
        <div className="grid grid-cols-1 items-center gap-10 lg:grid-cols-12">
          {/* Left: Monumental Two-Tone Display Headline */}
          <div className="lg:col-span-5">
            <p className="mb-4 font-mono text-xs uppercase tracking-[0.18em] text-zinc-400">
              TLP:CLEAR · Open-source threat intelligence
            </p>
            <h1 className="font-display text-[clamp(2.25rem,4.4vw,3.75rem)] font-semibold leading-[1.04] tracking-tight text-white [text-wrap:balance]">
              AKIRA RANSOMWARE,{' '}
              <span className="text-[#7ba1c7]">BUILT</span>{' '}
              <span className="text-[#e39a5f]">FOR</span>{' '}
              DEFENDERS TO ACT
            </h1>
            <p className="mt-5 max-w-md text-sm leading-relaxed text-zinc-400">
              A threat intelligence report built from government advisories, practical VirusTotal
              sample analysis, and trade reporting. It grades the sources, maps the attack chain,
              and verifies entities with ThreatTag ML.
            </p>
          </div>

          {/* Center: Focal Security Visual */}
          <div className="relative flex items-center justify-center lg:col-span-4">
            <div className="relative aspect-square w-full max-w-[360px] overflow-hidden bg-[#0c0c0e]">
              <img
                src="/src/assets/images/hero_security_device_1797454682411.jpg"
                alt="Biometric access security device flanked by shield and padlock"
                referrerPolicy="no-referrer"
                className="h-full w-full object-cover opacity-95 mix-blend-lighten"
              />
              <div
                aria-hidden="true"
                className="pointer-events-none absolute inset-0 bg-[radial-gradient(circle_at_center,transparent_45%,#0c0c0e_92%)]"
              />
            </div>
          </div>

          {/* Right: Brief & Primary CTA */}
          <div className="flex flex-col items-start justify-center lg:col-span-3">
            <div className="mb-5 flex h-9 w-9 items-center justify-center border border-[#e39a5f]/40 bg-[#141418] text-[#e39a5f]">
              <ArrowDownRight className="h-4 w-4" aria-hidden="true" />
            </div>
            <h2 className="font-display text-sm font-semibold uppercase tracking-[0.12em] text-zinc-100">
              Protecting critical infrastructure from double extortion
            </h2>
            <p className="mt-3 text-xs leading-relaxed text-zinc-400">
              Draft report dated 27 Nov 2026 · Sample analysis &amp; ATT&amp;CK mapping added 7 Dec
              2026 · Claim log pending.
            </p>
            <div className="mt-6 flex flex-wrap gap-3">
              <a
                href="#chain"
                className="btn-framed inline-flex items-center gap-2 whitespace-nowrap px-5 py-2.5 text-xs font-semibold uppercase tracking-[0.14em] text-white"
              >
                Inspect Attack Chain
              </a>
              <a
                href="#ai"
                className="inline-flex items-center gap-2 whitespace-nowrap border border-white/15 bg-[#121215] px-4 py-2.5 text-xs font-semibold uppercase tracking-[0.14em] text-[#7ba1c7] transition-colors hover:border-[#7ba1c7]/60 hover:text-white"
              >
                Try AI Model
              </a>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
