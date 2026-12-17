import { useState } from 'react';
import { Check, Copy, Terminal } from 'lucide-react';
import {
  ATTACK_STAGES,
  DROPPED_FILES,
  STATIC_PROPERTIES,
  THREAT_ASSESSMENT,
} from '../data/reportData';
import { CornerBox, SectionDivider } from './SectionDivider';

const PS_COMMAND = 'Get-WmiObject Win32_Shadowcopy | Remove-WmiObject';

export function AttackChainAndSampleSection() {
  const [activeStageIdx, setActiveStageIdx] = useState(0);
  const [copiedCmd, setCopiedCmd] = useState(false);

  const stage = ATTACK_STAGES[activeStageIdx];

  function copyCommand() {
    if (navigator.clipboard?.writeText) {
      navigator.clipboard.writeText(PS_COMMAND).then(() => {
        setCopiedCmd(true);
        setTimeout(() => setCopiedCmd(false), 1800);
      });
    }
  }

  return (
    <>
      <SectionDivider label="Attack chain" />
      <section id="chain" className="bg-[#0c0c0e] py-16 lg:py-20">
        <div className="mx-auto max-w-[1200px] px-6">
          <div className="max-w-2xl">
            <h2 className="font-display text-2xl font-semibold tracking-tight text-white">
              The attack chain, stage by stage
            </h2>
            <p className="mt-3 text-sm leading-relaxed text-zinc-400">
              Select a stage to see what attackers are reported to do and where defenders can stop
              them. Behaviors outlast indicators such as IP addresses, so detections should target
              these stages.
            </p>
          </div>

          {/* Interactive Tab Strip */}
          <div
            role="tablist"
            aria-label="Attack stages"
            className="mt-8 grid grid-cols-2 border border-white/10 bg-[#121215] sm:grid-cols-3 lg:grid-cols-6"
          >
            {ATTACK_STAGES.map((s, idx) => {
              const selected = idx === activeStageIdx;
              return (
                <button
                  key={s.id}
                  role="tab"
                  aria-selected={selected}
                  onClick={() => setActiveStageIdx(idx)}
                  className={`flex flex-col items-start border-b border-r border-white/10 px-4 py-3.5 text-left transition-colors last:border-r-0 lg:border-b-0 focus-visible:outline-2 focus-visible:outline-[#e39a5f] ${
                    selected
                      ? 'bg-[#e39a5f]/15 text-white ring-1 ring-inset ring-[#e39a5f]/70'
                      : 'text-zinc-300 hover:bg-white/[0.03]'
                  }`}
                >
                  <span className="font-mono text-[10px] uppercase tracking-[0.16em] text-[#e39a5f]">
                    0{idx + 1} · {s.subtitle}
                  </span>
                  <span className="mt-1 font-display text-sm font-semibold whitespace-nowrap">
                    {s.title}
                  </span>
                </button>
              );
            })}
          </div>

          {/* Stage Details Panel */}
          <div
            role="tabpanel"
            aria-live="polite"
            className="grid grid-cols-1 gap-6 border border-t-0 border-white/10 bg-[#131317] p-6 md:grid-cols-3"
          >
            <div>
              <h3 className="font-mono text-xs uppercase tracking-[0.14em] text-[#e39a5f]">
                What attackers do
              </h3>
              <p className="mt-2.5 text-sm leading-relaxed text-zinc-200">
                {stage.attackerBehavior}
              </p>
            </div>
            <div>
              <h3 className="font-mono text-xs uppercase tracking-[0.14em] text-[#4fb3a5]">
                Where to stop them
              </h3>
              <p className="mt-2.5 text-sm leading-relaxed text-zinc-200">{stage.defenderStop}</p>
            </div>
            <div>
              <h3 className="font-mono text-xs uppercase tracking-[0.14em] text-[#7ba1c7]">
                ATT&amp;CK tactic
              </h3>
              <p className="mt-2.5 text-sm leading-relaxed text-zinc-300">{stage.tactic}</p>
            </div>
          </div>

          <p className="mt-3 text-xs text-zinc-500">
            Stage descriptions summarize commonly reported behavior. Teams should confirm each
            against the advisory’s own ATT&amp;CK tables and add technique IDs.
          </p>
        </div>
      </section>

      <SectionDivider label="Sample analysis · VirusTotal" />
      <section id="sample" className="bg-[#0c0c0e] py-16 lg:py-20">
        <div className="mx-auto max-w-[1200px] px-6">
          {/* Split Header matching Screenshot 3 Case Study */}
          <div className="grid grid-cols-1 gap-8 lg:grid-cols-12 lg:items-stretch">
            <div className="flex flex-col justify-between lg:col-span-5">
              <div>
                <h2 className="font-display text-2xl font-semibold tracking-tight text-white">
                  Practical analysis: Akira sample in VirusTotal
                </h2>
                <p className="mt-3 text-sm leading-relaxed text-zinc-400">
                  This part of the project analyzes one Windows executable examined in VirusTotal in
                  the context of Akira ransomware (analysis date 6 December 2026). The sample was{' '}
                  <strong className="text-zinc-100">not executed</strong> by the analyst. Everything
                  below comes from VirusTotal metadata and sandbox captures; gaps are stated as
                  limits, not filled in.
                </p>
              </div>

              {/* Three clearly separated epistemic tiers */}
              <div className="mt-6 space-y-3">
                <div className="border border-[#4fb3a5]/30 bg-[#121215] p-3.5">
                  <div className="font-mono text-[11px] uppercase tracking-[0.14em] text-[#4fb3a5]">
                    Directly observed
                  </div>
                  <p className="mt-1 text-xs leading-relaxed text-zinc-300">
                    PowerShell command in{' '}
                    <code className="font-mono text-zinc-100">powershell.exe.log</code>, dropped
                    files with hashes, PE metadata.
                  </p>
                </div>

                <div className="border border-[#e39a5f]/30 bg-[#121215] p-3.5">
                  <div className="font-mono text-[11px] uppercase tracking-[0.14em] text-[#e39a5f]">
                    Platform mappings
                  </div>
                  <p className="mt-1 text-xs leading-relaxed text-zinc-300">
                    VirusTotal tags, MITRE signatures and Sigma counts. Automated, not proof of
                    victim impact.
                  </p>
                </div>

                <div className="border border-[#e05252]/30 bg-[#121215] p-3.5">
                  <div className="font-mono text-[11px] uppercase tracking-[0.14em] text-[#e05252]">
                    Not established
                  </div>
                  <p className="mt-1 text-xs leading-relaxed text-zinc-300">
                    Ransom-note text, C2 server, victim, threat-actor attribution.
                  </p>
                </div>
              </div>
            </div>

            {/* Server Room Image matching Screenshot 3 Case Study */}
            <div className="relative overflow-hidden border border-white/10 bg-[#111114] lg:col-span-7">
              <img
                src="/src/assets/images/sample_server_corridor_1797454683246.jpg"
                alt="Dark enterprise server room aisle representing compromised infrastructure"
                referrerPolicy="no-referrer"
                className="h-full min-h-[300px] w-full object-cover"
              />
              <div
                aria-hidden="true"
                className="pointer-events-none absolute inset-0 bg-gradient-to-t from-[#0c0c0e] via-[#0c0c0e]/25 to-transparent"
              />
              <div className="absolute right-6 bottom-6 left-6">
                <div className="font-mono text-[11px] uppercase tracking-[0.16em] text-[#e39a5f]">
                  Primary Artifact · PE32+ x86-64
                </div>
                <div className="mt-1 font-display text-xl font-semibold text-white">
                  SHA-256: 0b5b31af5956158b…f3289146c565f43
                </div>
              </div>
            </div>
          </div>

          {/* Key Finding: PowerShell Shadow-Copy Deletion */}
          <CornerBox className="mt-10 border-[#e05252]/40 bg-[#141113]">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2.5">
                <Terminal className="h-4 w-4 text-[#e05252]" aria-hidden="true" />
                <h3 className="font-display text-base font-semibold text-white">
                  Key finding: shadow-copy deletion recorded in{' '}
                  <code className="font-mono text-sm text-[#e39a5f]">powershell.exe.log</code>
                </h3>
              </div>
              <button
                type="button"
                onClick={copyCommand}
                className="inline-flex items-center gap-1.5 border border-white/15 bg-[#1a1a1f] px-3 py-1.5 font-mono text-xs text-zinc-200 transition-colors hover:border-[#e39a5f]/60"
              >
                {copiedCmd ? (
                  <>
                    <Check className="h-3.5 w-3.5 text-[#4fb3a5]" aria-hidden="true" />
                    Copied
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                    Copy command
                  </>
                )}
              </button>
            </div>
            <pre className="mt-3 overflow-x-auto border border-white/10 bg-[#0a0a0c] px-4 py-3 font-mono text-sm text-[#e39a5f]">
              {PS_COMMAND}
            </pre>
            <p className="mt-3 text-sm leading-relaxed text-zinc-300">
              It queries Volume Shadow Copy objects through WMI and pipes them to a removal cmdlet.
              In a ransomware incident this removes local restore points and makes recovery harder.
              The screenshot proves the command was recorded in the sandbox; it does not prove that
              every shadow copy was deleted on a real system.
            </p>
          </CornerBox>

          {/* Static Properties + Detections & Network */}
          <div className="mt-10 grid grid-cols-1 gap-8 lg:grid-cols-12">
            <div className="lg:col-span-7">
              <h3 className="font-display text-lg font-semibold text-white">Static properties</h3>
              <div className="mt-3 overflow-x-auto border border-white/10 bg-[#121215]">
                <table className="w-full text-left text-sm">
                  <thead>
                    <tr className="border-b border-white/10 bg-[#17171b] font-mono text-xs uppercase tracking-wider text-zinc-400">
                      <th className="px-4 py-3">Property</th>
                      <th className="px-4 py-3">Observed value</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/10">
                    {STATIC_PROPERTIES.map((row) => (
                      <tr key={row.property} className="hover:bg-white/[0.02]">
                        <td className="px-4 py-3 font-medium text-zinc-300">{row.property}</td>
                        <td
                          className={`px-4 py-3 break-all text-zinc-100 ${
                            row.mono ? 'font-mono text-xs tabular-nums' : ''
                          }`}
                        >
                          {row.value}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <p className="mt-2.5 text-xs text-zinc-500">
                Compiler and PE metadata help with profiling and clustering. They do not prove
                authorship or actor identity.
              </p>
            </div>

            <div className="space-y-6 lg:col-span-5">
              <div className="border border-white/10 bg-[#121215] p-5">
                <h3 className="font-display text-base font-semibold text-white">Detections</h3>
                <p className="mt-2 text-sm leading-relaxed text-zinc-300">
                  The Activity Summary showed <strong className="text-white">5 detections</strong>.
                  Visible tags: <span className="font-mono text-xs">3 MALWARE</span>,{' '}
                  <span className="font-mono text-xs">1 STEALER</span>,{' '}
                  <span className="font-mono text-xs">2 RANSOM</span>,{' '}
                  <span className="font-mono text-xs">1 TROJAN</span>,{' '}
                  <span className="font-mono text-xs">1 EVADER</span>. These tags overlap and must
                  not be added up as separate detections.
                </p>
                <p className="mt-2.5 text-xs leading-relaxed text-zinc-400">
                  MITRE signatures: 1 HIGH, 5 LOW, 46 INFO. Sigma rules: 3 HIGH, 3 MEDIUM, 2 LOW.
                  Platform summaries only, not independent proof of endpoint impact.
                </p>
              </div>

              <div className="border border-white/10 bg-[#121215] p-5">
                <h3 className="font-display text-base font-semibold text-white">Network findings</h3>
                <p className="mt-2 text-sm leading-relaxed text-zinc-300">
                  Activity Summary showed 5 DNS and 36 IP entries (Relations showed 5 domains and 39
                  IPs). All visible domains are Microsoft or Bing related with 0/92 detections:
                </p>
                <ul className="mt-2 space-y-1 font-mono text-xs text-zinc-400">
                  <li>query.prod.cms.rt.microsoft.com</li>
                  <li>res.public.onecdn.static.microsoft</li>
                  <li>store-images.s-microsoft.com</li>
                  <li>tse1.mm.bing.net · www.microsoft.com</li>
                </ul>
                <p className="mt-2.5 text-xs leading-relaxed text-zinc-400">
                  Likely OS or sandbox background traffic; must not be labelled command-and-control.
                  The full list of 39 IPs was not captured.
                </p>
              </div>
            </div>
          </div>

          {/* Dropped Files + Threat Assessment */}
          <div className="mt-10 grid grid-cols-1 gap-8 lg:grid-cols-2">
            <div>
              <h3 className="font-display text-lg font-semibold text-white">
                Dropped files (captured artifacts)
              </h3>
              <p className="mt-1.5 text-xs text-zinc-400">
                77 dropped items listed; several originated from{' '}
                <code className="font-mono text-zinc-200">
                  C:\Users\&lt;USER&gt;\Desktop\program.exe
                </code>
                .
              </p>
              <div className="mt-3 overflow-x-auto border border-white/10 bg-[#121215]">
                <table className="w-full text-left text-sm">
                  <thead>
                    <tr className="border-b border-white/10 bg-[#17171b] font-mono text-xs uppercase tracking-wider text-zinc-400">
                      <th className="px-4 py-3">Artifact</th>
                      <th className="px-4 py-3">Note</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/10">
                    {DROPPED_FILES.map((item) => (
                      <tr key={item.artifact}>
                        <td className="px-4 py-3 font-mono text-xs text-[#e39a5f]">
                          {item.artifact}
                        </td>
                        <td className="px-4 py-3 text-xs leading-relaxed text-zinc-300">
                          {item.note}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <p className="mt-2.5 text-xs text-zinc-500">
                Spelling check needed: project text writes <code>.arika</code> while screenshot
                captions and timeline use <code>.akira</code>. Verify exact spelling from the
                VirusTotal capture.
              </p>
            </div>

            <div>
              <h3 className="font-display text-lg font-semibold text-white">
                Threat assessment of the sample
              </h3>
              <p className="mt-1.5 text-xs text-zinc-400">
                Evidence separation prevents platform heuristics from being misread as confirmed
                attribution.
              </p>
              <div className="mt-3 overflow-x-auto border border-white/10 bg-[#121215]">
                <table className="w-full text-left text-sm">
                  <thead>
                    <tr className="border-b border-white/10 bg-[#17171b] font-mono text-xs uppercase tracking-wider text-zinc-400">
                      <th className="px-4 py-3">Area</th>
                      <th className="px-4 py-3">Assessment</th>
                      <th className="px-4 py-3">Reason</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/10">
                    {THREAT_ASSESSMENT.map((row) => (
                      <tr key={row.area}>
                        <td className="px-4 py-3 font-medium text-zinc-200">{row.area}</td>
                        <td className="px-4 py-3">
                          <span
                            className={`inline-block whitespace-nowrap border px-2 py-0.5 font-mono text-[11px] uppercase tracking-wider ${
                              row.tone === 'alert'
                                ? 'border-[#e05252]/40 bg-[#e05252]/10 text-[#ff8a8a]'
                                : row.tone === 'amber'
                                  ? 'border-[#e39a5f]/40 bg-[#e39a5f]/10 text-[#e39a5f]'
                                  : 'border-white/15 bg-white/5 text-zinc-400'
                            }`}
                          >
                            {row.assessment}
                          </span>
                        </td>
                        <td className="px-4 py-3 text-xs leading-relaxed text-zinc-300">
                          {row.reason}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </div>
      </section>
    </>
  );
}
