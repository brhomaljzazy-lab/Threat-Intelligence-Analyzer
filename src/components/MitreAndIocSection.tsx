import { useMemo, useState } from 'react';
import { Check, Copy, Download, Search } from 'lucide-react';
import {
  EvidenceStatus,
  IOC_RECORDS,
  IocRecord,
  MITRE_TECHNIQUES,
  NAVIGATOR_TACTICS,
} from '../data/reportData';
import { SectionDivider } from './SectionDivider';

type MitreFilter = 'all' | EvidenceStatus;
type IocCategory = 'all' | IocRecord['category'];

export function MitreAndIocSection() {
  const [mitreFilter, setMitreFilter] = useState<MitreFilter>('all');
  const [selectedTechId, setSelectedTechId] = useState<string>('T1059.001');

  const [iocSearch, setIocSearch] = useState('');
  const [iocCategory, setIocCategory] = useState<IocCategory>('all');
  const [iocNotice, setIocNotice] = useState<string | null>(null);
  const [copiedHash, setCopiedHash] = useState<string | null>(null);

  const selectedTechnique = useMemo(
    () => MITRE_TECHNIQUES.find((t) => t.id === selectedTechId) || null,
    [selectedTechId]
  );

  const filteredTableTechniques = useMemo(
    () =>
      MITRE_TECHNIQUES.filter(
        (t) => mitreFilter === 'all' || t.status === mitreFilter
      ),
    [mitreFilter]
  );

  const filteredIocs = useMemo(() => {
    const q = iocSearch.trim().toLowerCase();
    return IOC_RECORDS.filter(
      (r) =>
        (iocCategory === 'all' || r.category === iocCategory) &&
        (!q || `${r.hash} ${r.context}`.toLowerCase().includes(q))
    );
  }, [iocCategory, iocSearch]);

  function showNotice(msg: string) {
    setIocNotice(msg);
    setTimeout(() => setIocNotice(null), 2200);
  }

  function copySingleHash(hash: string) {
    if (navigator.clipboard?.writeText) {
      navigator.clipboard.writeText(hash).then(() => {
        setCopiedHash(hash);
        showNotice('Hash copied to clipboard');
        setTimeout(() => setCopiedHash(null), 1600);
      });
    }
  }

  function copyShownHashes() {
    const text = filteredIocs.map((r) => r.hash).join('\n');
    if (navigator.clipboard?.writeText) {
      navigator.clipboard.writeText(text).then(() => {
        showNotice(`${filteredIocs.length} hashes copied`);
      });
    }
  }

  function downloadCsv() {
    const csvContent =
      'type,value,context,category\n' +
      filteredIocs
        .map((r) => `SHA-256,${r.hash},"${r.context}",${r.category}`)
        .join('\n');
    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'akira_iocs.csv';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    showNotice('akira_iocs.csv downloaded');
  }

  function statusClass(status: EvidenceStatus) {
    if (status === 'Observed') return 'border-[#4fb3a5]/45 bg-[#4fb3a5]/10 text-[#6fd6c7]';
    if (status === 'VT mapping') return 'border-[#e39a5f]/45 bg-[#e39a5f]/10 text-[#e39a5f]';
    return 'border-white/15 bg-white/5 text-zinc-400';
  }

  return (
    <>
      <SectionDivider label="MITRE ATT&CK mapping" />
      <section id="attack" className="bg-[#0c0c0e] py-16 lg:py-20">
        <div className="mx-auto max-w-[1200px] px-6">
          <div className="flex flex-col justify-between gap-4 md:flex-row md:items-end">
            <div className="max-w-2xl">
              <h2 className="font-display text-2xl font-semibold tracking-tight text-white">
                MITRE ATT&amp;CK mapping &amp; Navigator layer
              </h2>
              <p className="mt-2.5 text-sm leading-relaxed text-zinc-400">
                Each technique is labelled by how well project evidence supports it. Only the first
                two rest on a directly visible artifact. Filter by evidence status below.
              </p>
            </div>

            {/* Evidence status filter */}
            <div
              role="group"
              aria-label="Filter MITRE ATT&CK evidence status"
              className="flex flex-wrap gap-1.5"
            >
              {(['all', 'Observed', 'VT mapping', 'Layer only'] as MitreFilter[]).map((status) => {
                const active = mitreFilter === status;
                return (
                  <button
                    key={status}
                    type="button"
                    aria-pressed={active}
                    onClick={() => setMitreFilter(status)}
                    className={`whitespace-nowrap border px-3 py-1.5 font-mono text-xs uppercase tracking-wider transition-colors ${
                      active
                        ? 'border-[#e39a5f] bg-[#e39a5f]/15 text-white'
                        : 'border-white/15 bg-[#121215] text-zinc-400 hover:text-zinc-200'
                    }`}
                  >
                    {status === 'all' ? 'All' : status}
                  </button>
                );
              })}
            </div>
          </div>

          {/* ATT&CK Mapping Table */}
          <div className="mt-6 overflow-x-auto border border-white/10 bg-[#121215]">
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="border-b border-white/10 bg-[#17171b] font-mono text-xs uppercase tracking-wider text-zinc-400">
                  <th className="px-4 py-3">Technique</th>
                  <th className="px-4 py-3">Name</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Evidence and assessment</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/10">
                {filteredTableTechniques.map((t) => (
                  <tr
                    key={t.id}
                    onClick={() => setSelectedTechId(t.id)}
                    className={`cursor-pointer transition-colors hover:bg-white/[0.03] ${
                      selectedTechId === t.id ? 'bg-white/[0.04]' : ''
                    }`}
                  >
                    <td className="px-4 py-3 font-mono text-xs font-semibold text-[#7ba1c7]">
                      {t.id}
                    </td>
                    <td className="px-4 py-3 font-medium text-zinc-100">{t.name}</td>
                    <td className="px-4 py-3">
                      <span
                        className={`inline-block whitespace-nowrap border px-2 py-0.5 font-mono text-[11px] uppercase tracking-wider ${statusClass(
                          t.status
                        )}`}
                      >
                        {t.status}
                      </span>
                    </td>
                    <td className="px-4 py-3 text-xs leading-relaxed text-zinc-300">
                      {t.evidence}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {/* Interactive Navigator Matrix */}
          <div className="mt-10 border border-white/10 bg-[#121215] p-6">
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div>
                <h3 className="font-display text-lg font-semibold text-white">
                  Navigator layer (Enterprise ATT&amp;CK v20 · format 4.5)
                </h3>
                <p className="mt-1 text-xs text-zinc-400">
                  Select a technique cell to inspect its evidence. Dashed border indicates not yet
                  in the Navigator layer file.
                </p>
              </div>
              <div className="flex items-center gap-4 font-mono text-[11px] text-zinc-400">
                <span className="flex items-center gap-1.5">
                  <span className="inline-block h-2.5 w-2.5 bg-[#e05252]" />
                  Red priority
                </span>
                <span className="flex items-center gap-1.5">
                  <span className="inline-block h-2.5 w-2.5 bg-[#e39a5f]" />
                  Orange priority
                </span>
              </div>
            </div>

            <div className="mt-5 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
              {NAVIGATOR_TACTICS.map((tactic) => {
                const items = MITRE_TECHNIQUES.filter((t) => t.tactics.includes(tactic.id));
                return (
                  <div key={tactic.id} className="border border-white/10 bg-[#0d0d10] p-3">
                    <h4 className="mb-2.5 border-b border-white/10 pb-2 font-mono text-[11px] font-semibold uppercase tracking-[0.12em] text-zinc-400">
                      {tactic.label}
                    </h4>
                    <div className="space-y-2">
                      {items.map((tech) => {
                        const dimmed = mitreFilter !== 'all' && tech.status !== mitreFilter;
                        const selected = selectedTechId === tech.id;
                        const accentColor =
                          tech.color === 'red'
                            ? '#e05252'
                            : tech.color === 'orange'
                              ? '#e39a5f'
                              : '#6b7280';
                        return (
                          <button
                            key={`${tactic.id}-${tech.id}`}
                            type="button"
                            onClick={() => setSelectedTechId(tech.id)}
                            style={{ borderLeftColor: accentColor }}
                            className={`w-full border bg-[#16161a] px-2.5 py-2 text-left transition-opacity ${
                              tech.inLayer
                                ? 'border-white/10 border-l-2'
                                : 'border-dashed border-white/25 border-l-2'
                            } ${dimmed ? 'opacity-25' : 'opacity-100'} ${
                              selected ? 'ring-1 ring-[#e39a5f]' : 'hover:bg-white/[0.04]'
                            }`}
                          >
                            <div className="font-mono text-[11px] font-semibold text-white">
                              {tech.id}
                            </div>
                            <div className="mt-0.5 text-xs leading-snug text-zinc-300">
                              {tech.name}
                            </div>
                          </button>
                        );
                      })}
                    </div>
                  </div>
                );
              })}
            </div>

            {/* Selected Technique Detail Box */}
            {selectedTechnique && (
              <div
                aria-live="polite"
                className="mt-4 flex flex-col justify-between gap-2 border border-[#e39a5f]/35 bg-[#151519] p-4 sm:flex-row sm:items-center"
              >
                <div>
                  <div className="flex flex-wrap items-center gap-2.5">
                    <span className="font-mono text-sm font-semibold text-white">
                      {selectedTechnique.id} · {selectedTechnique.name}
                    </span>
                    <span
                      className={`border px-2 py-0.5 font-mono text-[11px] uppercase tracking-wider ${statusClass(
                        selectedTechnique.status
                      )}`}
                    >
                      {selectedTechnique.status}
                    </span>
                    {!selectedTechnique.inLayer && (
                      <span className="font-mono text-[11px] text-[#e05252]">
                        Missing from layer file
                      </span>
                    )}
                  </div>
                  <p className="mt-1.5 text-xs leading-relaxed text-zinc-300">
                    {selectedTechnique.evidence}
                  </p>
                </div>
              </div>
            )}
          </div>
        </div>
      </section>

      <SectionDivider label="Indicators of compromise" />
      <section id="iocs" className="bg-[#0c0c0e] py-16 lg:py-20">
        <div className="mx-auto max-w-[1200px] px-6">
          <div className="max-w-2xl">
            <h2 className="font-display text-2xl font-semibold tracking-tight text-white">
              Indicators of compromise
            </h2>
            <p className="mt-2.5 text-sm leading-relaxed text-zinc-400">
              File hashes are the clearest indicators collected. The Microsoft/Bing domains and
              partial IP data are not classed as malicious IOCs. Validate hashes before adding them
              to blocklists, and handle IOC files as text only.
            </p>
          </div>

          {/* Search, Filters & Actions */}
          <div className="mt-6 flex flex-col justify-between gap-3 lg:flex-row lg:items-center">
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative min-w-[240px] flex-1 sm:flex-initial">
                <Search
                  className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-zinc-500"
                  aria-hidden="true"
                />
                <input
                  type="search"
                  value={iocSearch}
                  onChange={(e) => setIocSearch(e.target.value)}
                  placeholder="Search hash or file name"
                  aria-label="Search IOCs"
                  className="w-full border border-white/15 bg-[#121215] py-2 pr-3 pl-9 text-sm text-white placeholder:text-zinc-500 focus:border-[#e39a5f] focus:outline-none"
                />
              </div>

              <div role="group" aria-label="Filter IOC category" className="flex flex-wrap gap-1.5">
                {(['all', 'Executable', '.arika', 'Other'] as IocCategory[]).map((cat) => (
                  <button
                    key={cat}
                    type="button"
                    aria-pressed={iocCategory === cat}
                    onClick={() => setIocCategory(cat)}
                    className={`whitespace-nowrap border px-3 py-2 font-mono text-xs uppercase tracking-wider transition-colors ${
                      iocCategory === cat
                        ? 'border-[#e39a5f] bg-[#e39a5f]/15 text-white'
                        : 'border-white/15 bg-[#121215] text-zinc-400 hover:text-zinc-200'
                    }`}
                  >
                    {cat === 'all' ? 'All' : cat}
                  </button>
                ))}
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2.5">
              <button
                type="button"
                onClick={copyShownHashes}
                className="btn-framed inline-flex items-center gap-1.5 whitespace-nowrap px-3.5 py-2 font-mono text-xs uppercase tracking-wider text-zinc-100"
              >
                <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                Copy hashes
              </button>
              <button
                type="button"
                onClick={downloadCsv}
                className="btn-framed inline-flex items-center gap-1.5 whitespace-nowrap px-3.5 py-2 font-mono text-xs uppercase tracking-wider text-[#e39a5f]"
              >
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                Download CSV
              </button>
              <span role="status" className="font-mono text-xs text-zinc-400 tabular-nums">
                {iocNotice || `${filteredIocs.length} of ${IOC_RECORDS.length} shown`}
              </span>
            </div>
          </div>

          {/* IOC Table */}
          <div className="mt-4 overflow-x-auto border border-white/10 bg-[#121215]">
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="border-b border-white/10 bg-[#17171b] font-mono text-xs uppercase tracking-wider text-zinc-400">
                  <th className="px-4 py-3">Type</th>
                  <th className="px-4 py-3">SHA-256 Value</th>
                  <th className="px-4 py-3">Context</th>
                  <th className="px-4 py-3 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/10">
                {filteredIocs.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="px-4 py-6 text-center text-sm text-zinc-400">
                      No matching IOCs.
                    </td>
                  </tr>
                ) : (
                  filteredIocs.map((row) => (
                    <tr key={row.hash} className="hover:bg-white/[0.02]">
                      <td className="px-4 py-3 font-mono text-xs text-zinc-400">SHA-256</td>
                      <td className="px-4 py-3 font-mono text-xs break-all text-[#7ba1c7] tabular-nums">
                        {row.hash}
                      </td>
                      <td className="px-4 py-3 text-xs text-zinc-200">{row.context}</td>
                      <td className="px-4 py-3 text-right">
                        <button
                          type="button"
                          onClick={() => copySingleHash(row.hash)}
                          className="inline-flex items-center gap-1 border border-white/15 bg-[#18181d] px-2.5 py-1 font-mono text-[11px] text-zinc-200 hover:border-[#e39a5f]/60"
                        >
                          {copiedHash === row.hash ? (
                            <>
                              <Check className="h-3 w-3 text-[#4fb3a5]" aria-hidden="true" />
                              Copied
                            </>
                          ) : (
                            'Copy'
                          )}
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          {/* OSINT Limits & Hunting Ideas */}
          <div className="mt-6 grid grid-cols-1 gap-4 lg:grid-cols-2">
            <details open className="border border-white/10 bg-[#121215] p-4">
              <summary className="cursor-pointer font-display text-sm font-semibold text-white">
                OSINT enrichment and limits
              </summary>
              <ul className="mt-3 list-disc space-y-2 pl-5 text-xs leading-relaxed text-zinc-400">
                <li>
                  <strong className="text-zinc-200">ThreatFox:</strong> A hash lookup was attempted
                  but the first search syntax was rejected and no validated result was captured.
                  Result is inconclusive.
                </li>
                <li>
                  <strong className="text-zinc-200">Dropped files:</strong> 77 items were listed.
                  Only those with captured names and hashes appear here.
                </li>
                <li>
                  <strong className="text-zinc-200">Detections:</strong> The 5-detection Activity
                  Summary differs from a vendor-detection list; they are not substituted for each
                  other.
                </li>
                <li>
                  <strong className="text-zinc-200">Not asserted:</strong> Actor, victim,
                  ransom-note contact details, confirmed C2.
                </li>
              </ul>
            </details>

            <details className="border border-white/10 bg-[#121215] p-4">
              <summary className="cursor-pointer font-display text-sm font-semibold text-white">
                Hunting ideas from this sample
              </summary>
              <ul className="mt-3 list-disc space-y-2 pl-5 text-xs leading-relaxed text-zinc-400">
                <li>
                  Search PowerShell telemetry for{' '}
                  <code className="font-mono text-zinc-200">Win32_Shadowcopy</code>,{' '}
                  <code className="font-mono text-zinc-200">Get-WmiObject</code> and{' '}
                  <code className="font-mono text-zinc-200">Remove-WmiObject</code>.
                </li>
                <li>Alert on unexpected deletion of Volume Shadow Copies.</li>
                <li>
                  Review process tree, parent process, command line and file-creation timeline in a
                  controlled forensic setting.
                </li>
                <li>
                  Do not block Microsoft/Bing domains or visible IPs on the strength of this
                  sandbox report alone.
                </li>
              </ul>
            </details>
          </div>
        </div>
      </section>
    </>
  );
}
