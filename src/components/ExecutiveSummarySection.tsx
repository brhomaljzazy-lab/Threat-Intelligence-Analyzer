import { CornerBox } from './SectionDivider';

export function ExecutiveSummarySection() {
  return (
    <section id="summary" className="bg-[#0c0c0e] py-16 lg:py-24">
      <div className="mx-auto max-w-[1200px] px-6">
        <div className="grid grid-cols-1 gap-12 lg:grid-cols-12 lg:items-start">
          {/* Left Column: Narrative + Problem/Method/Outcome */}
          <div className="lg:col-span-5">
            <h2 className="font-display text-2xl font-semibold tracking-tight text-white">
              Executive summary
            </h2>
            <div className="mt-4 space-y-4 text-sm leading-relaxed text-zinc-300">
              <p>
                Akira is a ransomware-as-a-service operation active since 2023. Affiliates break
                into a network, steal data, then encrypt systems and demand payment twice: once for
                decryption and once for not leaking the stolen files.
              </p>
              <p>
                US and international agencies updated their joint advisory in November 2025 and
                warned of an imminent threat to critical infrastructure. Our assessment is that the
                most effective defenses are ordinary and affordable: strong multi-factor
                authentication on remote access, fast patching of internet-facing systems,
                protected backups, and monitoring for credential theft and large outbound transfers.
              </p>
            </div>

            <div className="mt-8 grid grid-cols-1 gap-3 border-t border-white/10 pt-6 sm:grid-cols-3 lg:grid-cols-1">
              <div className="border border-white/10 bg-[#121215] p-4">
                <h3 className="font-mono text-xs uppercase tracking-[0.14em] text-[#7ba1c7]">
                  Problem
                </h3>
                <p className="mt-1.5 text-xs leading-relaxed text-zinc-400">
                  Threat reports vary widely in quality. Teams need one verified, prioritized
                  picture.
                </p>
              </div>
              <div className="border border-white/10 bg-[#121215] p-4">
                <h3 className="font-mono text-xs uppercase tracking-[0.14em] text-[#e39a5f]">
                  Method
                </h3>
                <p className="mt-1.5 text-xs leading-relaxed text-zinc-400">
                  Intelligence cycle, Admiralty source grading, MITRE ATT&amp;CK mapping, TLP
                  handling.
                </p>
              </div>
              <div className="border border-white/10 bg-[#121215] p-4">
                <h3 className="font-mono text-xs uppercase tracking-[0.14em] text-[#4fb3a5]">
                  Outcome
                </h3>
                <p className="mt-1.5 text-xs leading-relaxed text-zinc-400">
                  A source-graded threat profile, ranked recommendations and a phased remediation
                  plan.
                </p>
              </div>
            </div>
          </div>

          {/* Right Column: Two-tone headline + 3 Stacked Corner-Bracketed Stat Cards + Dual Binary Portrait */}
          <div className="lg:col-span-7">
            <h2 className="font-display text-[clamp(1.75rem,3vw,2.5rem)] font-semibold leading-[1.1] tracking-tight text-white [text-wrap:balance]">
              WE DISTILL ADVERSARY{' '}
              <span className="text-[#7ba1c7]">&amp;</span>{' '}
              <span className="text-[#e39a5f]">THREAT</span>{' '}
              INTELLIGENCE FOR DEFENDERS
            </h2>

            <div className="mt-8 grid grid-cols-1 gap-6 md:grid-cols-12 md:items-stretch">
              {/* 3 Stat Cards matching screenshot's stacked 400+ / 99.9% / 500+ */}
              <div className="flex flex-col justify-between gap-4 md:col-span-5">
                <CornerBox>
                  <div className="font-display text-3xl font-semibold tracking-tight text-white tabular-nums">
                    13 Nov <span className="text-[#e39a5f]">2025</span>
                  </div>
                  <p className="mt-1.5 text-xs leading-relaxed text-zinc-400">
                    Joint CISA/FBI advisory AA24-109A updated with new tactics and detection guidance
                  </p>
                </CornerBox>

                <CornerBox>
                  <div className="font-display text-3xl font-semibold tracking-tight text-white tabular-nums">
                    ≈ $244<span className="text-[#e39a5f]">M</span>
                  </div>
                  <p className="mt-1.5 text-xs leading-relaxed text-zinc-400">
                    Proceeds claimed by Akira actors by late Sept 2025, per CISA (actor-claimed
                    figure, not a 2026 total)
                  </p>
                </CornerBox>

                <CornerBox>
                  <div className="font-display text-2xl font-semibold tracking-tight text-white">
                    Windows <span className="text-[#e39a5f]">+ ESXi</span>
                  </div>
                  <p className="mt-1.5 text-xs leading-relaxed text-zinc-400">
                    Encryptors targeting desktops, servers, and hypervisor virtual machines
                  </p>
                </CornerBox>
              </div>

              {/* Dual Cybernetic Binary Profiles Image matching screenshot */}
              <div className="relative overflow-hidden border border-white/10 bg-[#0d0d10] md:col-span-7">
                <img
                  src="/src/assets/images/exec_binary_profiles_1797454682384.jpg"
                  alt="Dual cybernetic analyst profiles overlaid with binary telemetry streams"
                  referrerPolicy="no-referrer"
                  className="h-full min-h-[280px] w-full object-cover"
                />
                <div
                  aria-hidden="true"
                  className="pointer-events-none absolute inset-0 bg-gradient-to-t from-[#0c0c0e]/85 via-transparent to-transparent"
                />
                <div className="absolute right-4 bottom-4 left-4 flex items-center justify-between text-[11px] font-mono uppercase tracking-[0.14em] text-zinc-300">
                  <span>Double Extortion · RaaS</span>
                  <span className="text-[#e39a5f]">Active Since 2023</span>
                </div>
              </div>
            </div>
          </div>
        </div>

        {/* Background & Scope Strips */}
        <div className="mt-16 grid grid-cols-1 gap-8 border-t border-white/10 pt-10 lg:grid-cols-2">
          <div>
            <h3 className="font-display text-lg font-semibold text-white">Background</h3>
            <dl className="mt-4 space-y-3 text-sm leading-relaxed text-zinc-400">
              <div>
                <dt className="inline font-semibold text-zinc-100">Ransomware-as-a-service. </dt>
                <dd className="inline">
                  Developers run the malware and leak site. Affiliates carry out the intrusions, so
                  techniques differ between incidents. Defenders should track behaviors, not one
                  fixed toolset.
                </dd>
              </div>
              <div>
                <dt className="inline font-semibold text-zinc-100">Double extortion. </dt>
                <dd className="inline">
                  Data is stolen before encryption. Good backups do not remove the risk of
                  publication, regulatory exposure or customer harm.
                </dd>
              </div>
              <div>
                <dt className="inline font-semibold text-zinc-100">Hypervisor targeting. </dt>
                <dd className="inline">
                  One ESXi host can run dozens of servers, so encrypting it causes an outage far
                  larger than one infected workstation.
                </dd>
              </div>
            </dl>
          </div>

          <div>
            <h3 className="font-display text-lg font-semibold text-white">Scope and limits</h3>
            <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-3">
              <div className="border border-white/10 bg-[#121215] p-3.5">
                <div className="font-mono text-[11px] uppercase tracking-wider text-[#4fb3a5]">
                  In scope
                </div>
                <p className="mt-1.5 text-xs leading-relaxed text-zinc-400">
                  Public reporting from 2023 to date: tactics, techniques, procedures, published
                  indicators and defensive controls.
                </p>
              </div>
              <div className="border border-white/10 bg-[#121215] p-3.5">
                <div className="font-mono text-[11px] uppercase tracking-wider text-[#e05252]">
                  Out of scope
                </div>
                <p className="mt-1.5 text-xs leading-relaxed text-zinc-400">
                  Contacting actors, visiting leak sites, running malware, private feeds,
                  attributing actors to people or states.
                </p>
              </div>
              <div className="border border-white/10 bg-[#121215] p-3.5">
                <div className="font-mono text-[11px] uppercase tracking-wider text-[#e39a5f]">
                  Limitations
                </div>
                <p className="mt-1.5 text-xs leading-relaxed text-zinc-400">
                  Open sources lag live activity. Indicators expire fast. Ransom totals and
                  leak-site counts are claims, not audited figures.
                </p>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
