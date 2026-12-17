import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowUpDown,
  Download,
  Maximize2,
  Minimize2,
  Plus,
  RotateCcw,
  Search,
  Sparkles,
  Upload,
} from 'lucide-react';
import { ATTCK_CROSSCHECK, REPORT_ENTITIES_91 } from '../data/reportData';
import {
  DocumentAnalysisResult,
  ThreatTagEngine,
  ThreatTagModelData,
  stripHtmlToText,
} from '../lib/threattag';
import { SectionDivider } from './SectionDivider';

const AKIRA_SUMMARY_TEXT = `Akira is a ransomware-as-a-service (RaaS) operation active since 2023 using double extortion against Windows and VMware ESXi systems. Operators execute PowerShell and WMI commands such as Get-WmiObject Win32_Shadowcopy | Remove-WmiObject for Inhibit System Recovery (T1490), Service Stop (T1489), Data Encrypted for Impact (T1486), and Data Destruction (T1485).

On 18 April 2024, CISA, FBI, and HHS published advisory AA24-109A, while Huntress documented Akira rebooting hosts into Safe Mode. Dropped artifacts include akira_readme.txt, powershell.exe.log, and sample 0b5b31af5956158bfbd14f6cbf4f1bca23c5d16a40dbf3758f3289146c565f43.`;

const CORPORATE_SAMPLE_TEXT = `Incident responders from Mandiant and Microsoft investigated an intrusion affecting Energy and Telecommunications providers in the United Kingdom and Canada. The campaign began with spearphishing attachments that delivered Qakbot to establish Initial Access and Execution on corporate workstations.

Following initial compromise, the threat group FIN7 deployed Cobalt Strike beacons and PsExec to automate lateral movement toward domain controllers. To evade endpoint sensors under Defense Evasion, the operators used DLL Side-Loading alongside legitimate binaries. Prior to encryption, attackers queried Active Directory with BloodHound and exfiltrated engineering records from Healthcare and Energy subsidiaries.`;

const DEFAULT_EXTRA_TERMS =
  'Akira, Megazord, ESXi, Windows, Linux, VPN, MFA, CISA, FBI, Huntress, double extortion, Safe Mode';

interface ClassMeta {
  id: string;
  code: string;
  label: string;
  chipBorder: string;
  highlightBox: string;
  selectStyle: string;
}

const CLASS_META: ClassMeta[] = [
  {
    id: 'MALWARE',
    code: 'MAL',
    label: 'Malware',
    chipBorder: 'border-[#e05252]/60 text-[#ff8f8f]',
    highlightBox: 'border-[#e05252]/70 bg-[#2a1214] text-white',
    selectStyle: 'border-[#e05252]/60 bg-[#1f1214] text-[#ff9f9f]',
  },
  {
    id: 'GROUP',
    code: 'GRP',
    label: 'Threat Group',
    chipBorder: 'border-[#eab308]/60 text-[#facc15]',
    highlightBox: 'border-[#eab308]/70 bg-[#261f0e] text-white',
    selectStyle: 'border-[#eab308]/60 bg-[#1f1a0d] text-[#fde047]',
  },
  {
    id: 'TOOL',
    code: 'TOL',
    label: 'Tool',
    chipBorder: 'border-[#38bdf8]/60 text-[#7dd3fc]',
    highlightBox: 'border-[#38bdf8]/70 bg-[#0f222d] text-white',
    selectStyle: 'border-[#38bdf8]/60 bg-[#0d1c24] text-[#7dd3fc]',
  },
  {
    id: 'TECHNIQUE',
    code: 'TEC',
    label: 'Technique',
    chipBorder: 'border-[#6366f1]/60 text-[#a5b4fc]',
    highlightBox: 'border-[#6366f1]/70 bg-[#161830] text-white',
    selectStyle: 'border-[#6366f1]/60 bg-[#141628] text-[#a5b4fc]',
  },
  {
    id: 'TACTIC',
    code: 'TAC',
    label: 'Tactic',
    chipBorder: 'border-[#a855f7]/60 text-[#d8b4fe]',
    highlightBox: 'border-[#a855f7]/70 bg-[#211530] text-white',
    selectStyle: 'border-[#a855f7]/60 bg-[#1c1328] text-[#d8b4fe]',
  },
  {
    id: 'ORG',
    code: 'ORG',
    label: 'Organization',
    chipBorder: 'border-[#22c55e]/60 text-[#86efac]',
    highlightBox: 'border-[#22c55e]/70 bg-[#102619] text-white',
    selectStyle: 'border-[#22c55e]/60 bg-[#0e2015] text-[#86efac]',
  },
  {
    id: 'LOC',
    code: 'LOC',
    label: 'Location',
    chipBorder: 'border-[#06b6d4]/60 text-[#67e8f9]',
    highlightBox: 'border-[#06b6d4]/70 bg-[#0e242a] text-white',
    selectStyle: 'border-[#06b6d4]/60 bg-[#0c1d22] text-[#67e8f9]',
  },
  {
    id: 'SECTOR',
    code: 'SEC',
    label: 'Sector',
    chipBorder: 'border-[#f97316]/60 text-[#fdba74]',
    highlightBox: 'border-[#f97316]/70 bg-[#29190e] text-white',
    selectStyle: 'border-[#f97316]/60 bg-[#21150c] text-[#fdba74]',
  },
  {
    id: 'CON',
    code: 'CON',
    label: 'Concept',
    chipBorder: 'border-zinc-500/60 text-zinc-300',
    highlightBox: 'border-zinc-500/70 bg-zinc-800/70 text-white',
    selectStyle: 'border-zinc-500/60 bg-zinc-900 text-zinc-300',
  },
  {
    id: 'IOC',
    code: 'IOC',
    label: 'IOC',
    chipBorder: 'border-[#e39a5f]/60 text-[#e39a5f]',
    highlightBox: 'border-[#e39a5f]/70 bg-[#271b11] text-white',
    selectStyle: 'border-[#e39a5f]/60 bg-[#1f160e] text-[#e39a5f]',
  },
];

const CLASS_BY_ID = Object.fromEntries(CLASS_META.map((c) => [c.id, c]));

type PresetMode = 'akira' | 'full' | 'corporate' | 'paste';
type SortField = 'entity' | 'type' | 'count';

export function ThreatTagSection() {
  const [engine, setEngine] = useState<ThreatTagEngine | null>(null);
  const [modelError, setModelError] = useState<string | null>(null);

  // Workbench states matching screenshot
  const [presetMode, setPresetMode] = useState<PresetMode>('corporate');
  const [reportText, setReportText] = useState(CORPORATE_SAMPLE_TEXT);
  const [extraTerms, setExtraTerms] = useState(DEFAULT_EXTRA_TERMS);
  const [filterIgnore, setFilterIgnore] = useState(true);
  const [analystOverrides, setAnalystOverrides] = useState<Record<string, string>>({});
  const [sourceFilter, setSourceFilter] = useState<'all' | 'model' | 'manual'>('all');
  const [classFilter, setClassFilter] = useState<string>('ALL');
  const [sortBy, setSortBy] = useState<SortField>('entity');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('asc');

  // Bottom-left human review add entity bar
  const [unseenTerm, setUnseenTerm] = useState('');
  const [assignClass, setAssignClass] = useState('TOOL');
  const [selectedEntityKey, setSelectedEntityKey] = useState<string | null>(null);

  // Result layout & fullscreen state
  const [resultsLayout, setResultsLayout] = useState<'full' | 'split'>('full');
  const [expandedPanel, setExpandedPanel] = useState<null | 'report' | 'table'>(null);

  // Result state
  const [docResult, setDocResult] = useState<DocumentAnalysisResult | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  // Check 2 filter state
  const [entitySearch, setEntitySearch] = useState('');
  const [entityActionFilter, setEntityActionFilter] = useState<
    'all' | 'review' | 'spot-check' | 'consistent'
  >('all');

  useEffect(() => {
    let cancelled = false;
    fetch('/threattag_model.json')
      .then((res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return res.json() as Promise<ThreatTagModelData>;
      })
      .then((data) => {
        if (cancelled) return;
        const eng = new ThreatTagEngine(data);
        setEngine(eng);
        setDocResult(
          eng.analyzeDocument(CORPORATE_SAMPLE_TEXT, DEFAULT_EXTRA_TERMS, {
            isHtml: false,
            filterIgnore: true,
            analystOverrides: {},
          })
        );
      })
      .catch(() => {
        if (!cancelled) {
          setModelError('Could not load /threattag_model.json');
        }
      });

    return () => {
      cancelled = true;
    };
  }, []);

  function runAnalyze(
    nextText = reportText,
    nextExtra = extraTerms,
    nextIgnore = filterIgnore,
    nextOverrides = analystOverrides
  ) {
    if (!engine) return;
    const res = engine.analyzeDocument(nextText, nextExtra, {
      isHtml: /<[a-z][\s\S]*>/i.test(nextText),
      filterIgnore: nextIgnore,
      analystOverrides: nextOverrides,
    });
    setDocResult(res);
  }

  function handleSelectPreset(mode: PresetMode) {
    setPresetMode(mode);
    setSelectedEntityKey(null);
    if (mode === 'akira') {
      setReportText(AKIRA_SUMMARY_TEXT);
      runAnalyze(AKIRA_SUMMARY_TEXT, extraTerms, filterIgnore, analystOverrides);
    } else if (mode === 'corporate') {
      setReportText(CORPORATE_SAMPLE_TEXT);
      runAnalyze(CORPORATE_SAMPLE_TEXT, extraTerms, filterIgnore, analystOverrides);
    } else if (mode === 'full') {
      if (typeof document === 'undefined') return;
      const mainEl = document.querySelector('main');
      if (!mainEl) return;
      const parts: string[] = [];
      mainEl.querySelectorAll('section').forEach((sec) => {
        if (sec.id === 'ai') return;
        const t = (sec as HTMLElement).innerText?.trim();
        if (t) parts.push(t);
      });
      const fullText = parts.join('\n\n');
      setReportText(fullText);
      runAnalyze(fullText, extraTerms, filterIgnore, analystOverrides);
    } else {
      setReportText('');
      setDocResult({
        plainText: '',
        segments: [],
        entities: [],
        totalMentions: 0,
        countsByLabel: {},
        countsBySource: { manual: 0, model: 0, rule: 0 },
      });
    }
  }

  function handleFileUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const content = typeof reader.result === 'string' ? reader.result : '';
      const plain = /\.html?$/i.test(file.name) ? stripHtmlToText(content) : content;
      setPresetMode('paste');
      setReportText(plain);
      runAnalyze(plain, extraTerms, filterIgnore, analystOverrides);
    };
    reader.readAsText(file);
    e.target.value = '';
  }

  function handleResetLabels() {
    const cleared: Record<string, string> = {};
    setAnalystOverrides(cleared);
    setSelectedEntityKey(null);
    runAnalyze(reportText, extraTerms, filterIgnore, cleared);
  }

  function handleInlineReclassify(term: string, newLabel: string) {
    const nextOverrides = {
      ...analystOverrides,
      [term.toLowerCase()]: newLabel,
    };
    setAnalystOverrides(nextOverrides);
    runAnalyze(reportText, extraTerms, filterIgnore, nextOverrides);
  }

  function handleAddUnseenEntity(e: React.FormEvent) {
    e.preventDefault();
    const clean = unseenTerm.trim();
    if (!clean) return;
    const nextOverrides = {
      ...analystOverrides,
      [clean.toLowerCase()]: assignClass,
    };
    setAnalystOverrides(nextOverrides);
    setUnseenTerm('');
    setSelectedEntityKey(clean.toLowerCase());
    runAnalyze(reportText, extraTerms, filterIgnore, nextOverrides);
  }

  function handleDownloadCsv() {
    if (!docResult || docResult.entities.length === 0) return;
    const header = ['entity', 'type', 'source', 'count'];
    const lines = [
      header.join(','),
      ...sortedAndFilteredRows.map((r) =>
        [r.term, CLASS_BY_ID[r.label]?.label || r.label, r.source, String(r.count)]
          .map((v) => `"${v.replace(/"/g, '""')}"`)
          .join(',')
      ),
    ];
    const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'threattag_entities.csv';
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  function toggleSort(field: SortField) {
    if (sortBy === field) {
      setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortBy(field);
      setSortDir(field === 'count' ? 'desc' : 'asc');
    }
  }

  const sortedAndFilteredRows = useMemo(() => {
    if (!docResult) return [];
    const filtered = docResult.entities.filter((row) => {
      if (sourceFilter === 'model' && row.source !== 'model') return false;
      if (sourceFilter === 'manual' && row.source !== 'manual') return false;
      if (classFilter !== 'ALL' && row.label !== classFilter) return false;
      return true;
    });

    return [...filtered].sort((a, b) => {
      let cmp = 0;
      if (sortBy === 'count') {
        cmp = a.count - b.count;
      } else if (sortBy === 'type') {
        cmp = a.label.localeCompare(b.label);
      } else {
        cmp = a.term.localeCompare(b.term);
      }
      return sortDir === 'asc' ? cmp : -cmp;
    });
  }, [docResult, sourceFilter, classFilter, sortBy, sortDir]);

  const maxCount = useMemo(() => {
    return sortedAndFilteredRows.reduce((m, r) => Math.max(m, r.count), 1);
  }, [sortedAndFilteredRows]);

  const visibleSegments = useMemo(() => {
    if (!docResult) return [];
    return docResult.segments.map((seg) => {
      if (!seg.label) return seg;
      if (sourceFilter === 'model' && seg.source !== 'model') return { text: seg.text };
      if (sourceFilter === 'manual' && seg.source !== 'manual') return { text: seg.text };
      if (classFilter !== 'ALL' && seg.label !== classFilter) return { text: seg.text };
      return seg;
    });
  }, [docResult, sourceFilter, classFilter]);

  const filteredReportEntities = useMemo(() => {
    const q = entitySearch.trim().toLowerCase();
    return REPORT_ENTITIES_91.filter(
      (ent) =>
        (entityActionFilter === 'all' || ent.action === entityActionFilter) &&
        (!q || `${ent.term} ${ent.label} ${ent.runnerUp}`.toLowerCase().includes(q))
    );
  }, [entitySearch, entityActionFilter]);

  function actionBadgeStyle(action: 'review' | 'spot-check' | 'consistent') {
    if (action === 'review') {
      return 'border-[#e05252]/45 bg-[#e05252]/10 text-[#ff8a8a]';
    }
    if (action === 'spot-check') {
      return 'border-[#e39a5f]/45 bg-[#e39a5f]/10 text-[#e39a5f]';
    }
    return 'border-[#4fb3a5]/45 bg-[#4fb3a5]/10 text-[#6fd6c7]';
  }

  return (
    <>
      <SectionDivider label="AI cross-check · ThreatTag" />
      <section id="ai" className="bg-[#0c0c0e] py-16 lg:py-20">
        <div className="mx-auto max-w-[1400px] px-4 lg:px-8">
          {/* Heading exactly matching screenshot */}
          <div>
            <h2 className="font-display text-2xl font-semibold tracking-tight text-white lg:text-3xl">
              Analyze Reports &amp; Verify Entities Live
            </h2>
            <p className="mt-2 max-w-4xl text-sm leading-relaxed text-zinc-400">
              Powered directly by your exported TF-IDF + SVM model weights (
              <span className="text-zinc-200">
                {engine ? `${engine.trainTermsList.length} terms` : 'loading weights…'}
              </span>
              ) and <code className="font-mono text-xs text-[#7ba1c7]">threattag_model.json</code>{' '}
              rules. Load the full Akira HTML report or upload your own file, click any highlighted
              entity to verify or reclassify it, and download the CSV table.
            </p>
          </div>

          {/* MAIN WORKBENCH PANEL */}
          <div className="mt-6 border border-white/15 bg-[#111114] p-4 lg:p-5">
            {/* Row 1: Preset Tabs & Upload / Reset / CSV Actions */}
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/10 pb-4">
              <div className="flex flex-wrap items-center border border-white/15 bg-[#0c0c0e] p-0.5">
                {(
                  [
                    { id: 'akira', label: 'Akira Summary' },
                    { id: 'full', label: 'Full Akira HTML' },
                    { id: 'corporate', label: 'Corporate Sample' },
                    { id: 'paste', label: 'Paste / Upload' },
                  ] as const
                ).map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => handleSelectPreset(tab.id)}
                    className={`px-3 py-1.5 font-mono text-xs transition-colors ${
                      presetMode === tab.id
                        ? 'bg-[#e39a5f] font-semibold text-[#0c0c0e]'
                        : 'text-zinc-400 hover:text-white'
                    }`}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".html,.htm,.txt"
                  onChange={handleFileUpload}
                  className="hidden"
                  aria-label="Upload HTML or TXT report"
                />
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  className="inline-flex items-center gap-1.5 border border-white/15 bg-[#17171b] px-3 py-1.5 font-mono text-xs text-zinc-200 hover:border-white/40"
                >
                  <Upload className="h-3.5 w-3.5 text-zinc-400" aria-hidden="true" />
                  Upload HTML / TXT
                </button>
                <button
                  type="button"
                  onClick={handleResetLabels}
                  className="inline-flex items-center gap-1.5 border border-white/15 bg-[#17171b] px-3 py-1.5 font-mono text-xs text-zinc-300 hover:border-white/40"
                >
                  <RotateCcw className="h-3.5 w-3.5 text-zinc-400" aria-hidden="true" />
                  Reset Labels
                </button>
                <button
                  type="button"
                  onClick={handleDownloadCsv}
                  disabled={!docResult || sortedAndFilteredRows.length === 0}
                  className="inline-flex items-center gap-1.5 bg-[#e39a5f] px-3.5 py-1.5 font-mono text-xs font-semibold text-[#0c0c0e] transition-opacity hover:opacity-90 disabled:opacity-40"
                >
                  <Download className="h-3.5 w-3.5" aria-hidden="true" />
                  Download CSV
                </button>
              </div>
            </div>

            {/* Row 2: Textarea Input + Classify Entities Button */}
            <div className="mt-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <label
                  htmlFor="threattag-raw-input"
                  className="font-mono text-xs text-zinc-400"
                >
                  Paste raw HTML or plain text threat report
                </label>
                <button
                  type="button"
                  onClick={() => runAnalyze()}
                  disabled={!engine || !reportText.trim()}
                  className="inline-flex items-center gap-1.5 border border-white/25 bg-[#17171b] px-3.5 py-1.5 font-mono text-xs font-medium text-white hover:border-[#e39a5f] disabled:opacity-40"
                >
                  <Sparkles className="h-3.5 w-3.5 text-[#e39a5f]" aria-hidden="true" />
                  Classify Entities
                </button>
              </div>
              <textarea
                id="threattag-raw-input"
                rows={5}
                value={reportText}
                onChange={(e) => {
                  setPresetMode('paste');
                  setReportText(e.target.value);
                }}
                placeholder="Paste raw HTML or plain text threat report..."
                className="mt-2 w-full border border-white/15 bg-[#09090b] p-3.5 font-mono text-xs leading-relaxed text-zinc-200 placeholder:text-zinc-600 focus:border-[#e39a5f] focus:outline-none"
              />
            </div>

            {/* Row 3: EXTRA Terms + Filter IGNORE list */}
            <div className="mt-3 flex flex-col gap-3 border-b border-white/10 pb-4 md:flex-row md:items-center md:justify-between">
              <div className="flex flex-1 items-center gap-2">
                <label
                  htmlFor="threattag-extra"
                  className="shrink-0 font-mono text-[11px] uppercase tracking-wider text-zinc-400"
                >
                  EXTRA Terms:
                </label>
                <input
                  id="threattag-extra"
                  type="text"
                  value={extraTerms}
                  onChange={(e) => {
                    const val = e.target.value;
                    setExtraTerms(val);
                    runAnalyze(reportText, val, filterIgnore, analystOverrides);
                  }}
                  className="w-full border border-white/15 bg-[#09090b] px-3 py-1.5 font-mono text-xs text-zinc-200 focus:border-[#e39a5f] focus:outline-none"
                />
              </div>

              <label className="flex shrink-0 cursor-pointer items-center gap-2 font-mono text-xs text-zinc-300">
                <input
                  type="checkbox"
                  checked={filterIgnore}
                  onChange={(e) => {
                    const checked = e.target.checked;
                    setFilterIgnore(checked);
                    runAnalyze(reportText, extraTerms, checked, analystOverrides);
                  }}
                  className="h-3.5 w-3.5 accent-[#e39a5f]"
                />
                <span>Filter IGNORE list (VPN, MFA, ESXi...)</span>
              </label>
            </div>

            {/* Row 4: Live Counts Bar + Source Segmented Control */}
            <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
              <div className="font-mono text-xs text-zinc-400 tabular-nums">
                {modelError ? (
                  <span className="text-[#ff8a8a]">{modelError}</span>
                ) : docResult ? (
                  <>
                    <strong className="text-white">{docResult.totalMentions}</strong> mentions ·{' '}
                    <strong className="text-white">{docResult.entities.length}</strong> unique terms
                    · <strong className="text-white">{docResult.countsBySource.manual}</strong>{' '}
                    manual / KNOWN · SVM loaded (
                    {engine ? `${Object.keys(engine.vocab).length} n-grams` : '…'})
                  </>
                ) : (
                  'Loading TF-IDF + SVM model weights…'
                )}
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <div className="flex items-center border border-white/15 bg-[#0c0c0e] p-0.5 font-mono text-xs">
                  {(
                    [
                      { id: 'full', label: 'Full Width' },
                      { id: 'split', label: 'Side by Side' },
                    ] as const
                  ).map((lay) => (
                    <button
                      key={lay.id}
                      type="button"
                      onClick={() => setResultsLayout(lay.id)}
                      className={`px-2.5 py-1 transition-colors ${
                        resultsLayout === lay.id
                          ? 'bg-[#e39a5f] font-semibold text-[#0c0c0e]'
                          : 'text-zinc-400 hover:text-white'
                      }`}
                    >
                      {lay.label}
                    </button>
                  ))}
                </div>

                <div className="flex items-center border border-white/15 bg-[#0c0c0e] p-0.5 font-mono text-xs">
                  {(
                    [
                      { id: 'all', label: 'All' },
                      { id: 'model', label: 'Model Predicted' },
                      { id: 'manual', label: 'Analyst Corrected' },
                    ] as const
                  ).map((s) => (
                    <button
                      key={s.id}
                      type="button"
                      onClick={() => setSourceFilter(s.id)}
                      className={`px-3 py-1 transition-colors ${
                        sourceFilter === s.id
                          ? 'bg-white/15 font-medium text-white'
                          : 'text-zinc-400 hover:text-white'
                      }`}
                    >
                      {s.label}
                    </button>
                  ))}
                </div>
              </div>
            </div>

            {/* Row 5: Class Filter Chips Bar */}
            <div className="mt-3 flex flex-wrap items-center gap-1.5">
              <button
                type="button"
                onClick={() => setClassFilter('ALL')}
                className={`border px-3 py-1.5 font-mono text-xs font-medium transition-colors ${
                  classFilter === 'ALL'
                    ? 'border-[#e39a5f] bg-[#e39a5f] text-[#0c0c0e]'
                    : 'border-white/15 bg-[#0c0c0e] text-zinc-300 hover:border-white/40'
                }`}
              >
                All Classes
              </button>
              {CLASS_META.filter((c) => c.id !== 'IOC' || (docResult?.countsByLabel.IOC || 0) > 0).map(
                (cls) => {
                  const isActive = classFilter === cls.id;
                  return (
                    <button
                      key={cls.id}
                      type="button"
                      onClick={() => setClassFilter(isActive ? 'ALL' : cls.id)}
                      className={`inline-flex items-center gap-1.5 border px-2.5 py-1.5 font-mono text-xs transition-colors ${
                        isActive
                          ? `${cls.highlightBox} ring-1 ring-white/40`
                          : `border-white/15 bg-[#0c0c0e] text-zinc-300 hover:border-white/35`
                      }`}
                    >
                      <span className={`font-semibold ${cls.chipBorder.split(' ')[1]}`}>
                        {cls.code}
                      </span>
                      <span>{cls.label}</span>
                    </button>
                  );
                }
              )}
            </div>

            {/* Row 6: Results (Full Screen Width by default, optional Side-by-Side, + Fullscreen Expand) */}
            <div
              className={`mt-5 grid gap-5 ${
                resultsLayout === 'split' ? 'grid-cols-1 lg:grid-cols-12' : 'grid-cols-1'
              }`}
            >
              {/* Pane 1: Highlighted Threat Report + Add Unseen Term Bar */}
              <div
                className={
                  expandedPanel === 'report'
                    ? 'fixed inset-0 z-50 flex flex-col justify-between bg-[#0d0d10] p-4 sm:p-6'
                    : `flex flex-col justify-between border border-white/10 bg-[#0d0d10] p-4 ${
                        resultsLayout === 'split' ? 'lg:col-span-6' : 'w-full'
                      }`
                }
              >
                <div className={expandedPanel === 'report' ? 'flex min-h-0 flex-1 flex-col' : ''}>
                  <div className="flex flex-wrap items-center justify-between gap-2 pb-3">
                    <div className="flex items-center gap-3">
                      <h3 className="font-display text-sm font-semibold text-white">
                        Highlighted Threat Report
                      </h3>
                      <span className="font-mono text-[11px] text-zinc-500">
                        Click any highlighted entity to inspect or reclassify
                      </span>
                    </div>
                    <button
                      type="button"
                      onClick={() =>
                        setExpandedPanel((cur) => (cur === 'report' ? null : 'report'))
                      }
                      className="inline-flex items-center gap-1.5 border border-white/15 bg-[#17171b] px-2.5 py-1 font-mono text-[11px] text-zinc-300 hover:border-[#e39a5f] hover:text-white"
                    >
                      {expandedPanel === 'report' ? (
                        <>
                          <Minimize2 className="h-3.5 w-3.5 text-[#e39a5f]" aria-hidden="true" />
                          Exit Full Screen
                        </>
                      ) : (
                        <>
                          <Maximize2 className="h-3.5 w-3.5 text-[#7ba1c7]" aria-hidden="true" />
                          Full Screen
                        </>
                      )}
                    </button>
                  </div>

                  <div
                    className={`overflow-y-auto border border-white/10 bg-[#09090b] p-5 text-sm leading-8 text-zinc-200 whitespace-pre-wrap ${
                      expandedPanel === 'report'
                        ? 'min-h-0 flex-1'
                        : resultsLayout === 'full'
                          ? 'min-h-[420px] max-h-[75vh]'
                          : 'min-h-[260px] max-h-[420px]'
                    }`}
                  >
                    {visibleSegments.length > 0 ? (
                      visibleSegments.map((seg, idx) => {
                        if (!seg.label) {
                          return <React.Fragment key={idx}>{seg.text}</React.Fragment>;
                        }
                        const meta = CLASS_BY_ID[seg.label] || CLASS_BY_ID.CON;
                        const isSelected = selectedEntityKey === seg.text.toLowerCase();
                        return (
                          <button
                            key={`${idx}-${seg.text}`}
                            type="button"
                            onClick={() => {
                              setSelectedEntityKey(seg.text.toLowerCase());
                              setUnseenTerm(seg.text);
                              setAssignClass(seg.label!);
                            }}
                            title={`Class: ${meta.label} (${seg.source}) — click to inspect or reclassify`}
                            className={`mx-0.5 inline-flex items-baseline gap-1.5 border px-1.5 py-0 text-left align-baseline transition-all hover:brightness-125 ${
                              meta.highlightBox
                            } ${isSelected ? 'ring-1 ring-[#e39a5f]' : ''}`}
                          >
                            <span className="font-medium text-white">{seg.text}</span>
                            <span className="font-mono text-[10px] font-semibold uppercase tracking-wider opacity-85">
                              [{meta.code}]
                            </span>
                          </button>
                        );
                      })
                    ) : (
                      <span className="font-mono text-xs text-zinc-500">
                        Paste report text or select a preset above, then click Classify Entities.
                      </span>
                    )}
                  </div>
                </div>

                {/* Bottom of Left Pane: Add / Reclassify Unseen Term */}
                <form
                  onSubmit={handleAddUnseenEntity}
                  className="mt-4 border-t border-white/10 pt-3"
                >
                  <div className="mb-2 font-mono text-[11px] text-zinc-400">
                    Add an unseen term in the report (human review)
                  </div>
                  <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
                    <input
                      type="text"
                      value={unseenTerm}
                      onChange={(e) => setUnseenTerm(e.target.value)}
                      placeholder="e.g. TechTarget, Germany, WaterISAC..."
                      aria-label="Add or reclassify term"
                      className="flex-1 border border-white/15 bg-[#09090b] px-3 py-1.5 font-mono text-xs text-white placeholder:text-zinc-600 focus:border-[#e39a5f] focus:outline-none"
                    />
                    <select
                      value={assignClass}
                      onChange={(e) => setAssignClass(e.target.value)}
                      aria-label="Assign Class"
                      className="border border-white/15 bg-[#09090b] px-2.5 py-1.5 font-mono text-xs text-zinc-200 focus:border-[#e39a5f] focus:outline-none"
                    >
                      {CLASS_META.filter((c) => c.id !== 'IOC').map((cls) => (
                        <option key={cls.id} value={cls.id}>
                          {cls.label}
                        </option>
                      ))}
                    </select>
                    <button
                      type="submit"
                      className="inline-flex shrink-0 items-center justify-center gap-1 border border-white/20 bg-[#17171b] px-3 py-1.5 font-mono text-xs text-white hover:border-[#e39a5f]"
                    >
                      <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                      Add Entity
                    </button>
                  </div>
                </form>
              </div>

              {/* Pane 2: Entity Summary Table with Inline Reclassification Dropdowns */}
              <div
                className={
                  expandedPanel === 'table'
                    ? 'fixed inset-0 z-50 flex flex-col justify-between bg-[#0d0d10] p-4 sm:p-6'
                    : `flex flex-col justify-between border border-white/10 bg-[#0d0d10] p-4 ${
                        resultsLayout === 'split' ? 'lg:col-span-6' : 'w-full'
                      }`
                }
              >
                <div className={expandedPanel === 'table' ? 'flex min-h-0 flex-1 flex-col' : ''}>
                  <div className="flex flex-wrap items-center justify-between gap-2 pb-3">
                    <div className="flex items-center gap-3">
                      <h3 className="font-display text-sm font-semibold text-white">
                        Entity Summary Table
                      </h3>
                      <span className="font-mono text-xs text-zinc-400 tabular-nums">
                        {sortedAndFilteredRows.length} rows
                      </span>
                    </div>
                    <button
                      type="button"
                      onClick={() =>
                        setExpandedPanel((cur) => (cur === 'table' ? null : 'table'))
                      }
                      className="inline-flex items-center gap-1.5 border border-white/15 bg-[#17171b] px-2.5 py-1 font-mono text-[11px] text-zinc-300 hover:border-[#e39a5f] hover:text-white"
                    >
                      {expandedPanel === 'table' ? (
                        <>
                          <Minimize2 className="h-3.5 w-3.5 text-[#e39a5f]" aria-hidden="true" />
                          Exit Full Screen
                        </>
                      ) : (
                        <>
                          <Maximize2 className="h-3.5 w-3.5 text-[#7ba1c7]" aria-hidden="true" />
                          Full Screen
                        </>
                      )}
                    </button>
                  </div>

                  <div
                    className={`overflow-auto border border-white/10 bg-[#09090b] ${
                      expandedPanel === 'table'
                        ? 'min-h-0 flex-1'
                        : resultsLayout === 'full'
                          ? 'min-h-[360px] max-h-[75vh]'
                          : 'max-h-[430px]'
                    }`}
                  >
                    <table className="w-full text-left text-xs">
                      <thead className="sticky top-0 z-10 bg-[#141418]">
                        <tr className="border-b border-white/10 font-mono text-[11px] text-zinc-400">
                          <th className="px-3 py-2.5">
                            <button
                              type="button"
                              onClick={() => toggleSort('entity')}
                              className="inline-flex items-center gap-1 hover:text-white"
                            >
                              entity
                              <ArrowUpDown className="h-3 w-3 opacity-60" aria-hidden="true" />
                            </button>
                          </th>
                          <th className="px-3 py-2.5">
                            <button
                              type="button"
                              onClick={() => toggleSort('type')}
                              className="inline-flex items-center gap-1 hover:text-white"
                            >
                              type
                              <ArrowUpDown className="h-3 w-3 opacity-60" aria-hidden="true" />
                            </button>
                          </th>
                          <th className="px-3 py-2.5">source</th>
                          <th className="px-3 py-2.5 text-right">
                            <button
                              type="button"
                              onClick={() => toggleSort('count')}
                              className="inline-flex items-center gap-1 hover:text-white"
                            >
                              count
                              <ArrowUpDown className="h-3 w-3 opacity-60" aria-hidden="true" />
                            </button>
                          </th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-white/10">
                        {sortedAndFilteredRows.map((row) => {
                          const meta = CLASS_BY_ID[row.label] || CLASS_BY_ID.CON;
                          const isHighlighted = selectedEntityKey === row.term.toLowerCase();
                          const barWidth = Math.max(12, Math.round((row.count / maxCount) * 44));
                          return (
                            <tr
                              key={`${row.term}-${row.label}-${row.source}`}
                              onClick={() => setSelectedEntityKey(row.term.toLowerCase())}
                              className={`cursor-pointer transition-colors ${
                                isHighlighted ? 'bg-[#e39a5f]/10' : 'hover:bg-white/[0.03]'
                              }`}
                            >
                              <td className="px-3 py-2 font-medium text-zinc-100">{row.term}</td>
                              <td className="px-3 py-2" onClick={(e) => e.stopPropagation()}>
                                <select
                                  value={row.label}
                                  aria-label={`Change class for ${row.term}`}
                                  onChange={(e) => handleInlineReclassify(row.term, e.target.value)}
                                  className={`border px-2 py-1 font-mono text-[11px] font-medium focus:outline-none ${meta.selectStyle}`}
                                >
                                  {CLASS_META.map((cls) => (
                                    <option
                                      key={cls.id}
                                      value={cls.id}
                                      className="bg-[#121215] text-zinc-100"
                                    >
                                      {cls.label}
                                    </option>
                                  ))}
                                </select>
                              </td>
                              <td className="px-3 py-2 font-mono text-[11px] text-zinc-400">
                                {row.source}
                              </td>
                              <td className="px-3 py-2">
                                <div className="flex items-center justify-end gap-2 font-mono text-xs text-zinc-200 tabular-nums">
                                  <span
                                    aria-hidden="true"
                                    className="h-1 bg-[#7ba1c7]"
                                    style={{ width: `${barWidth}px` }}
                                  />
                                  <span>{row.count}</span>
                                </div>
                              </td>
                            </tr>
                          );
                        })}
                        {sortedAndFilteredRows.length === 0 && (
                          <tr>
                            <td
                              colSpan={4}
                              className="px-3 py-8 text-center font-mono text-xs text-zinc-500"
                            >
                              No matching entities in the current filter.
                            </td>
                          </tr>
                        )}
                      </tbody>
                    </table>
                  </div>
                </div>

                <div className="mt-3 font-mono text-[11px] text-zinc-500">
                  Columns mirror CSV export: entity, type, source (manual | model), count
                </div>
              </div>
            </div>
          </div>

          {/* Analyst Review Notice + Known Limits + Visual Context */}
          <div className="mt-8 grid grid-cols-1 gap-5 lg:grid-cols-12">
            <div className="flex items-start gap-3 border border-[#e39a5f]/40 bg-[#181410] p-4 lg:col-span-4">
              <AlertTriangle
                className="mt-0.5 h-4 w-4 shrink-0 text-[#e39a5f]"
                aria-hidden="true"
              />
              <p className="text-xs leading-relaxed text-zinc-200">
                <strong className="text-[#e39a5f]">Analyst review notice:</strong> ThreatTag is an
                assistive second reader, never a source of verified facts. Reclassify uncertain tags
                using the inline dropdowns above before exporting.
              </p>
            </div>

            <div className="border border-[#e05252]/35 bg-[#151113] p-4 lg:col-span-4">
              <h3 className="font-mono text-xs uppercase tracking-[0.14em] text-[#ff8a8a]">
                Known model limits
              </h3>
              <p className="mt-1.5 text-xs leading-relaxed text-zinc-300">
                5-fold cross-validation gives about <strong className="text-white">83% accuracy</strong>{' '}
                but a <strong className="text-white">macro-F1 of 0.64</strong>. Weak on{' '}
                <strong className="text-white">SECTOR (0.29), TOOL (0.53)</strong> and{' '}
                <strong className="text-white">MALWARE (0.57)</strong>; single-word names such as{' '}
                <em>Akira</em>, <em>Huntress</em> or <em>VPN</em> require context or manual tags.
              </p>
            </div>

            <div className="relative overflow-hidden border border-white/10 bg-[#121215] lg:col-span-4">
              <img
                src="/src/assets/images/ai_analysts_table_1797454683273.jpg"
                alt="Cybersecurity analysts reviewing ThreatTag entity classifications"
                referrerPolicy="no-referrer"
                className="h-full min-h-[120px] w-full object-cover"
              />
              <div
                aria-hidden="true"
                className="pointer-events-none absolute inset-0 bg-gradient-to-t from-[#0c0c0e]/90 via-[#0c0c0e]/30 to-transparent"
              />
              <div className="absolute right-4 bottom-3 left-4 font-mono text-[11px] uppercase tracking-[0.14em] text-zinc-200">
                Human-in-the-loop ThreatTag audit
              </div>
            </div>
          </div>

          {/* (a) ATT&CK Table Cross-Check */}
          <div className="mt-12">
            <h3 className="font-display text-lg font-semibold text-white">
              Check 1: ATT&amp;CK table cross-check
            </h3>
            <p className="mt-1.5 text-xs text-zinc-400">
              The model reads each technique name from the report’s ATT&amp;CK table. A
              disagreement is a prompt to verify the entry.
            </p>
            <div className="mt-4 overflow-x-auto border border-white/10 bg-[#121215]">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-white/10 bg-[#17171b] font-mono text-xs uppercase tracking-wider text-zinc-400">
                    <th className="px-4 py-3">ID</th>
                    <th className="px-4 py-3">Name</th>
                    <th className="px-4 py-3">Report status</th>
                    <th className="px-4 py-3">Model label</th>
                    <th className="px-4 py-3">Result</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/10">
                  {ATTCK_CROSSCHECK.map((row) => (
                    <tr
                      key={row.id}
                      className={!row.agrees ? 'bg-[#e05252]/[0.06]' : 'hover:bg-white/[0.02]'}
                    >
                      <td className="px-4 py-3 font-mono text-xs text-[#7ba1c7]">{row.id}</td>
                      <td className="px-4 py-3 text-xs font-medium text-zinc-100">{row.name}</td>
                      <td className="px-4 py-3 text-xs text-zinc-300">{row.status}</td>
                      <td className="px-4 py-3 font-mono text-xs font-semibold text-zinc-200">
                        {row.modelLabel}
                      </td>
                      <td className="px-4 py-3 font-mono text-xs">
                        {row.agrees ? (
                          <span className="text-[#4fb3a5]">agrees</span>
                        ) : (
                          <strong className="text-[#ff8a8a]">disagrees: check</strong>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <p className="mt-2.5 text-xs text-zinc-400">
              <strong className="text-zinc-200">T1485 Data Destruction</strong> is labelled TACTIC
              by the model. In MITRE ATT&amp;CK it is a technique (tactic: Impact), so the report
              is right and the model is wrong here—and this row is already flagged in Open items as
              missing from the Navigator layer.
            </p>
          </div>

          {/* (b) 91 Tagged Report Entities */}
          <div className="mt-12">
            <div className="flex flex-col justify-between gap-4 md:flex-row md:items-end">
              <div>
                <h3 className="font-display text-lg font-semibold text-white">
                  Check 2: 91 entities found in the report
                </h3>
                <p className="mt-1 text-xs text-zinc-400">
                  Rule-tagged: 18 IOC strings (hashes, file names, domains) and 8 ATT&amp;CK IDs.
                  Model-tagged: 91 terms (TECHNIQUE 38, ORG 25, TACTIC 8, LOC 7, CON 5, MALWARE 5,
                  TOOL 2, GROUP 1).
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <div className="relative">
                  <Search
                    className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500"
                    aria-hidden="true"
                  />
                  <input
                    type="search"
                    value={entitySearch}
                    onChange={(e) => setEntitySearch(e.target.value)}
                    placeholder="Filter entities…"
                    aria-label="Filter tagged entities"
                    className="border border-white/15 bg-[#121215] py-1.5 pr-3 pl-8 text-xs text-white placeholder:text-zinc-500 focus:border-[#e39a5f] focus:outline-none"
                  />
                </div>

                {(['all', 'review', 'spot-check', 'consistent'] as const).map((act) => (
                  <button
                    key={act}
                    type="button"
                    aria-pressed={entityActionFilter === act}
                    onClick={() => setEntityActionFilter(act)}
                    className={`whitespace-nowrap border px-2.5 py-1.5 font-mono text-[11px] uppercase tracking-wider ${
                      entityActionFilter === act
                        ? 'border-[#e39a5f] bg-[#e39a5f]/15 text-white'
                        : 'border-white/15 bg-[#121215] text-zinc-400 hover:text-zinc-200'
                    }`}
                  >
                    {act}
                  </button>
                ))}
              </div>
            </div>

            <div className="mt-4 max-h-[420px] overflow-auto border border-white/10 bg-[#121215]">
              <table className="w-full text-left text-sm">
                <thead className="sticky top-0 z-10 bg-[#17171b]">
                  <tr className="border-b border-white/10 font-mono text-xs uppercase tracking-wider text-zinc-400">
                    <th className="px-4 py-2.5">Term</th>
                    <th className="px-4 py-2.5">Model label</th>
                    <th className="px-4 py-2.5">Runner-up</th>
                    <th className="px-4 py-2.5">Training</th>
                    <th className="px-4 py-2.5">Reviewer action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/10">
                  {filteredReportEntities.map((ent) => (
                    <tr
                      key={`${ent.term}-${ent.label}`}
                      onClick={() => {
                        setSelectedEntityKey(ent.term.toLowerCase());
                        setUnseenTerm(ent.term);
                        setAssignClass(ent.label);
                      }}
                      className="cursor-pointer hover:bg-white/[0.03]"
                    >
                      <td className="px-4 py-2.5 text-xs font-medium text-zinc-100">{ent.term}</td>
                      <td className="px-4 py-2.5 font-mono text-xs font-semibold text-[#e39a5f]">
                        {ent.label}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-xs text-zinc-400">
                        {ent.runnerUp}
                      </td>
                      <td className="px-4 py-2.5 text-xs text-zinc-400">
                        {ent.inTraining ? 'in training set' : 'unseen term'}
                      </td>
                      <td className="px-4 py-2.5">
                        <span
                          className={`inline-block whitespace-nowrap border px-2 py-0.5 font-mono text-[11px] uppercase tracking-wider ${actionBadgeStyle(
                            ent.action
                          )}`}
                        >
                          {ent.action}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <p className="mt-2.5 text-xs text-zinc-500">
              Showing {filteredReportEntities.length} of {REPORT_ENTITIES_91.length} model-tagged
              entities. Expected corrections: Akira and Megazord are ransomware families (MALWARE),
              Huntress and CISA are organizations, Windows and VMware ESXi are platforms, and VPN
              and MFA are concepts.
            </p>
          </div>
        </div>
      </section>
    </>
  );
}
