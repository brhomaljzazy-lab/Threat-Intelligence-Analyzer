import { useMemo, useState } from 'react';
import {
  PriorityLevel,
  RECOMMENDATIONS,
  REMEDIATION_PLAN,
  RISK_SCENARIOS,
  SOURCE_GRADINGS,
  TIMELINE_EVENTS,
} from '../data/reportData';
import { SectionDivider } from './SectionDivider';

type PriorityFilter = 'all' | PriorityLevel;

export function TimelineRiskSourcesSection() {
  const [priorityFilter, setPriorityFilter] = useState<PriorityFilter>('all');

  const filteredRecs = useMemo(
    () =>
      RECOMMENDATIONS.filter(
        (r) => priorityFilter === 'all' || r.priority === priorityFilter
      ),
    [priorityFilter]
  );

  return (
    <>
      {/* 7. Timeline */}
      <SectionDivider label="Timeline" />
      <section id="timeline" className="bg-[#0c0c0e] py-16 lg:py-20">
        <div className="mx-auto max-w-[1200px] px-6">
          <h2 className="font-display text-2xl font-semibold tracking-tight text-white">
            Chronology of Akira reporting
          </h2>
          <div className="mt-8 divide-y divide-white/10 border-y border-white/10">
            {TIMELINE_EVENTS.map((ev) => (
              <div
                key={ev.step}
                className="grid grid-cols-1 gap-3 py-5 sm:grid-cols-12 sm:items-baseline"
              >
                <div className="font-mono text-xs uppercase tracking-[0.16em] text-zinc-500 sm:col-span-2">
                  Step {ev.step}
                </div>
                <div className="font-display text-lg font-semibold text-white sm:col-span-3">
                  {ev.date}
                </div>
                <div className="text-sm leading-relaxed text-zinc-300 sm:col-span-7">
                  {ev.detail}
                </div>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* 8. Risks & 9. Source Grading */}
      <SectionDivider label="Risks & source grading" />
      <section id="risks" className="bg-[#0c0c0e] py-16 lg:py-20">
        <div className="mx-auto max-w-[1200px] px-6">
          <div className="grid grid-cols-1 gap-12 lg:grid-cols-12">
            {/* Risks Table */}
            <div className="lg:col-span-6">
              <h2 className="font-display text-2xl font-semibold tracking-tight text-white">
                Threats, risks and impact
              </h2>
              <p className="mt-2.5 text-sm leading-relaxed text-zinc-400">
                Likelihood ratings are analytic judgments for an assumed mid-sized organization with
                a Windows domain, VPN access and virtualized servers. Rating criteria remain to be
                defined.
              </p>

              <div className="mt-5 overflow-x-auto border border-white/10 bg-[#121215]">
                <table className="w-full text-left text-sm">
                  <thead>
                    <tr className="border-b border-white/10 bg-[#17171b] font-mono text-xs uppercase tracking-wider text-zinc-400">
                      <th className="px-4 py-3">Scenario</th>
                      <th className="px-4 py-3">Likelihood</th>
                      <th className="px-4 py-3">Impact</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/10">
                    {RISK_SCENARIOS.map((row) => (
                      <tr key={row.scenario}>
                        <td className="px-4 py-3 text-xs leading-relaxed text-zinc-200">
                          {row.scenario}
                        </td>
                        <td className="px-4 py-3">
                          <span
                            className={`inline-block whitespace-nowrap border px-2 py-0.5 font-mono text-[11px] uppercase tracking-wider ${
                              row.likelihood === 'High'
                                ? 'border-[#e05252]/40 bg-[#e05252]/10 text-[#ff8a8a]'
                                : 'border-[#e39a5f]/40 bg-[#e39a5f]/10 text-[#e39a5f]'
                            }`}
                          >
                            {row.likelihood}
                          </span>
                        </td>
                        <td className="px-4 py-3 text-xs text-zinc-300">{row.impact}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              <div className="mt-6 border border-white/10 bg-[#121215] p-5">
                <h3 className="font-display text-base font-semibold text-white">
                  Gaps this threat exposes
                </h3>
                <p className="mt-2 text-xs leading-relaxed text-zinc-400">
                  Remote access without strong MFA. Slow patching of edge and backup software. Flat
                  networks. Reused passwords and excess admin rights. Weak outbound monitoring.
                  Backups reachable from the domain. No rehearsed ransomware playbook.
                </p>
              </div>
            </div>

            {/* Source Grading */}
            <div id="sources" className="lg:col-span-6">
              <h2 className="font-display text-2xl font-semibold tracking-tight text-white">
                How we graded the sources
              </h2>
              <p className="mt-2.5 text-sm leading-relaxed text-zinc-400">
                Reliability uses the Admiralty scale from A (completely reliable) to F (cannot be
                judged). Government advisories are primary evidence; secondary articles mostly
                repeat them.
              </p>

              <div className="mt-5 overflow-x-auto border border-white/10 bg-[#121215]">
                <table className="w-full text-left text-sm">
                  <thead>
                    <tr className="border-b border-white/10 bg-[#17171b] font-mono text-xs uppercase tracking-wider text-zinc-400">
                      <th className="px-4 py-3">Source</th>
                      <th className="px-4 py-3">Type</th>
                      <th className="px-4 py-3">Grade</th>
                      <th className="px-4 py-3">Use</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/10">
                    {SOURCE_GRADINGS.map((row) => (
                      <tr key={row.source}>
                        <td className="px-4 py-3 text-xs font-medium text-zinc-200">
                          {row.source}
                        </td>
                        <td className="px-4 py-3 text-xs text-zinc-400">{row.type}</td>
                        <td className="px-4 py-3 font-mono text-xs font-semibold text-[#e39a5f]">
                          {row.grade}
                        </td>
                        <td className="px-4 py-3 text-xs text-zinc-300">{row.use}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              <div className="mt-6 grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div className="border border-white/10 bg-[#121215] p-3.5">
                  <div className="font-mono text-[11px] uppercase tracking-wider text-[#4fb3a5]">
                    High confidence (2025)
                  </div>
                  <p className="mt-1.5 text-xs leading-relaxed text-zinc-400">
                    CISA documents Akira activity and claimed proceeds through late Sept 2025.
                    Huntress describes one Aug 2026 case.
                  </p>
                </div>
                <div className="border border-white/10 bg-[#121215] p-3.5">
                  <div className="font-mono text-[11px] uppercase tracking-wider text-[#e39a5f]">
                    Moderate confidence
                  </div>
                  <p className="mt-1.5 text-xs leading-relaxed text-zinc-400">
                    Both single-factor VPN access and known flaws are reported; both paths deserve
                    controls.
                  </p>
                </div>
                <div className="border border-white/10 bg-[#121215] p-3.5">
                  <div className="font-mono text-[11px] uppercase tracking-wider text-[#e05252]">
                    Low–mod (hypothesis)
                  </div>
                  <p className="mt-1.5 text-xs leading-relaxed text-zinc-400">
                    Public victim and revenue figures may understate true scale if incidents go
                    unreported.
                  </p>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* 10. Recommendations & Remediation Plan */}
      <SectionDivider label="Recommendations & remediation plan" />
      <section id="actions" className="bg-[#0c0c0e] py-16 lg:py-20">
        <div className="mx-auto max-w-[1200px] px-6">
          <div className="flex flex-col justify-between gap-4 md:flex-row md:items-end">
            <div>
              <h2 className="font-display text-2xl font-semibold tracking-tight text-white">
                Prioritized defensive recommendations
              </h2>
              <p className="mt-2 text-sm text-zinc-400">
                Ranked by how much risk each action removes for the effort. Filter by priority.
              </p>
            </div>

            <div
              role="group"
              aria-label="Filter recommendation priority"
              className="flex flex-wrap gap-1.5"
            >
              {[
                { key: 'all' as const, label: 'All' },
                { key: 1 as const, label: 'Critical' },
                { key: 2 as const, label: 'High' },
                { key: 3 as const, label: 'Medium' },
              ].map((btn) => (
                <button
                  key={String(btn.key)}
                  type="button"
                  aria-pressed={priorityFilter === btn.key}
                  onClick={() => setPriorityFilter(btn.key)}
                  className={`whitespace-nowrap border px-3 py-1.5 font-mono text-xs uppercase tracking-wider transition-colors ${
                    priorityFilter === btn.key
                      ? 'border-[#e39a5f] bg-[#e39a5f]/15 text-white'
                      : 'border-white/15 bg-[#121215] text-zinc-400 hover:text-zinc-200'
                  }`}
                >
                  {btn.label}
                </button>
              ))}
            </div>
          </div>

          <div className="mt-6 overflow-x-auto border border-white/10 bg-[#121215]">
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="border-b border-white/10 bg-[#17171b] font-mono text-xs uppercase tracking-wider text-zinc-400">
                  <th className="px-4 py-3">Priority</th>
                  <th className="px-4 py-3">Action</th>
                  <th className="px-4 py-3">Why</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/10">
                {filteredRecs.map((rec) => (
                  <tr key={rec.action} className="hover:bg-white/[0.02]">
                    <td className="px-4 py-3">
                      <span
                        className={`inline-block whitespace-nowrap border px-2 py-0.5 font-mono text-[11px] uppercase tracking-wider ${
                          rec.priority === 1
                            ? 'border-[#e05252]/45 bg-[#e05252]/10 text-[#ff8a8a]'
                            : rec.priority === 2
                              ? 'border-[#e39a5f]/45 bg-[#e39a5f]/10 text-[#e39a5f]'
                              : 'border-[#4fb3a5]/45 bg-[#4fb3a5]/10 text-[#6fd6c7]'
                        }`}
                      >
                        {rec.label}
                      </span>
                    </td>
                    <td className="px-4 py-3 text-xs leading-relaxed font-medium text-zinc-100">
                      {rec.action}
                    </td>
                    <td className="px-4 py-3 text-xs leading-relaxed text-zinc-400">{rec.why}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {/* Phased Remediation Plan */}
          <div id="plan" className="mt-14">
            <h3 className="font-display text-xl font-semibold text-white">
              Phased remediation plan
            </h3>
            <div className="mt-4 overflow-x-auto border border-white/10 bg-[#121215]">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-white/10 bg-[#17171b] font-mono text-xs uppercase tracking-wider text-zinc-400">
                    <th className="px-4 py-3">Phase</th>
                    <th className="px-4 py-3">Actions</th>
                    <th className="px-4 py-3">Owner</th>
                    <th className="px-4 py-3">Timeframe</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/10">
                  {REMEDIATION_PLAN.map((row) => (
                    <tr key={row.phase}>
                      <td className="px-4 py-3 font-display font-semibold text-[#e39a5f]">
                        {row.phase}
                      </td>
                      <td className="px-4 py-3 text-xs leading-relaxed text-zinc-200">
                        {row.actions}
                      </td>
                      <td className="px-4 py-3 text-xs text-zinc-400">{row.owner}</td>
                      <td className="px-4 py-3 font-mono text-xs whitespace-nowrap text-zinc-300 tabular-nums">
                        {row.timeframe}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <p className="mt-3 text-xs leading-relaxed text-zinc-400">
              <strong className="text-zinc-200">Success metrics:</strong> share of remote accounts
              with MFA, time to patch known exploited vulnerabilities, backup restore success rate,
              time to detect and contain a simulated intrusion.
            </p>
          </div>
        </div>
      </section>
    </>
  );
}
