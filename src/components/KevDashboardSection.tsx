import { useCallback, useEffect, useMemo, useState } from 'react';
import { ExternalLink, RefreshCw, Search } from 'lucide-react';
import { KEV_MIRROR_URL, KEV_SNAPSHOT, KevSnapshotPayload } from '../data/kevSnapshot';
import { CornerBox, SectionDivider } from './SectionDivider';

interface KevEntry {
  id: string;
  vendor: string;
  product: string;
  name: string;
  added: string;
  due: string;
  ransomware: string;
  description: string;
}

interface KevDataset {
  live: boolean;
  version: string;
  released: string;
  total: number;
  ransomCount: number;
  topVendors: [string, number][];
  list: KevEntry[];
}

function normalizeSnapshot(snap: KevSnapshotPayload): KevDataset {
  return {
    live: false,
    version: snap.version,
    released: snap.released,
    total: snap.total,
    ransomCount: snap.ransom,
    topVendors: snap.top,
    list: snap.list.map((a) => ({
      id: a[0],
      vendor: a[1],
      product: a[2],
      name: a[3],
      added: a[4],
      due: a[5],
      ransomware: a[6],
      description: a[7],
    })),
  };
}

interface RawCisaKev {
  catalogVersion: string;
  dateReleased: string;
  count?: number;
  vulnerabilities: {
    cveID: string;
    vendorProject: string;
    product: string;
    vulnerabilityName: string;
    dateAdded: string;
    dueDate: string;
    knownRansomwareCampaignUse?: string;
    shortDescription?: string;
  }[];
}

function normalizeLive(json: RawCisaKev): KevDataset {
  const vendorCounts: Record<string, number> = {};
  let ransomCount = 0;

  const list: KevEntry[] = json.vulnerabilities.map((v) => {
    vendorCounts[v.vendorProject] = (vendorCounts[v.vendorProject] || 0) + 1;
    const rw = v.knownRansomwareCampaignUse || 'Unknown';
    if (rw === 'Known') ransomCount += 1;
    return {
      id: v.cveID,
      vendor: v.vendorProject,
      product: v.product,
      name: v.vulnerabilityName,
      added: v.dateAdded,
      due: v.dueDate,
      ransomware: rw,
      description: v.shortDescription || '',
    };
  });

  list.sort((a, b) => (a.added < b.added ? 1 : a.added > b.added ? -1 : 0));

  const topVendors = Object.entries(vendorCounts)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8);

  return {
    live: true,
    version: json.catalogVersion,
    released: String(json.dateReleased).slice(0, 10),
    total: json.count || list.length,
    ransomCount,
    topVendors,
    list,
  };
}

const QUICK_VENDORS = ['Cisco', 'Fortinet', 'VMware', 'Veeam', 'SonicWall'];

export function KevDashboardSection() {
  const [dataset, setDataset] = useState<KevDataset>(() => normalizeSnapshot(KEV_SNAPSHOT));
  const [loading, setLoading] = useState(true);
  const [ransomFilter, setRansomFilter] = useState<'all' | 'Known'>('all');
  const [selectedVendor, setSelectedVendor] = useState<string>('');
  const [searchQuery, setSearchQuery] = useState('');
  const [visibleLimit, setVisibleLimit] = useState(10);
  const [selectedCve, setSelectedCve] = useState<KevEntry | null>(null);

  const fetchCatalog = useCallback(() => {
    setLoading(true);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 9000);

    fetch(KEV_MIRROR_URL, { signal: controller.signal })
      .then((res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return res.json() as Promise<RawCisaKev>;
      })
      .then((json) => {
        clearTimeout(timer);
        if (json?.vulnerabilities?.length) {
          setDataset(normalizeLive(json));
        } else {
          setDataset(normalizeSnapshot(KEV_SNAPSHOT));
        }
        setLoading(false);
      })
      .catch(() => {
        clearTimeout(timer);
        setDataset(normalizeSnapshot(KEV_SNAPSHOT));
        setLoading(false);
      });
  }, []);

  useEffect(() => {
    fetchCatalog();
  }, [fetchCatalog]);

  const recent30Count = useMemo(() => {
    const refTime = new Date(`${dataset.released}T00:00:00Z`).getTime();
    return dataset.list.filter(
      (item) => refTime - new Date(`${item.added}T00:00:00Z`).getTime() <= 30 * 864e5
    ).length;
  }, [dataset]);

  const filteredList = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return dataset.list.filter(
      (item) =>
        (ransomFilter === 'all' || item.ransomware === ransomFilter) &&
        (!selectedVendor || item.vendor === selectedVendor) &&
        (!q || `${item.id} ${item.vendor} ${item.product} ${item.name}`.toLowerCase().includes(q))
    );
  }, [dataset.list, ransomFilter, selectedVendor, searchQuery]);

  const maxVendorCount = dataset.topVendors[0]?.[1] || 1;
  const ransomShare = dataset.total ? Math.round((dataset.ransomCount * 100) / dataset.total) : 0;

  return (
    <>
      <SectionDivider label="CISA KEV live catalog" />
      <section id="kev" className="bg-[#0c0c0e] py-16 lg:py-20">
        <div className="mx-auto max-w-[1200px] px-6">
          <div className="flex flex-col justify-between gap-4 md:flex-row md:items-end">
            <div className="max-w-2xl">
              <h2 className="font-display text-2xl font-semibold tracking-tight text-white">
                CISA KEV live dashboard
              </h2>
              <p className="mt-2.5 text-sm leading-relaxed text-zinc-400">
                The Known Exploited Vulnerabilities catalog lists flaws actively exploited in the
                wild. Loads from CISA’s public GitHub mirror and falls back cleanly to the embedded
                snapshot if offline.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-3">
              <span
                role="status"
                className={`border px-3 py-1.5 font-mono text-xs ${
                  loading
                    ? 'border-white/15 bg-[#121215] text-zinc-400'
                    : dataset.live
                      ? 'border-[#4fb3a5]/45 bg-[#4fb3a5]/10 text-[#6fd6c7]'
                      : 'border-[#e39a5f]/45 bg-[#e39a5f]/10 text-[#e39a5f]'
                }`}
              >
                {loading
                  ? 'Loading CISA mirror…'
                  : dataset.live
                    ? `Live CISA mirror · ${dataset.version}`
                    : `Offline snapshot · ${dataset.version}`}
              </span>
              <button
                type="button"
                onClick={fetchCatalog}
                className="btn-framed inline-flex items-center gap-1.5 whitespace-nowrap px-3.5 py-1.5 font-mono text-xs uppercase tracking-wider text-zinc-200"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
                Refresh
              </button>
            </div>
          </div>

          {/* 4 KPI Blocks */}
          <div className="mt-6 grid grid-cols-2 gap-4 lg:grid-cols-4">
            <CornerBox>
              <div className="font-display text-3xl font-semibold text-white tabular-nums">
                {dataset.total.toLocaleString()}
              </div>
              <div className="mt-1 text-xs text-zinc-400">Total KEV entries</div>
            </CornerBox>
            <CornerBox>
              <div className="font-display text-3xl font-semibold text-[#e39a5f] tabular-nums">
                {dataset.ransomCount.toLocaleString()}
              </div>
              <div className="mt-1 text-xs text-zinc-400">Marked ransomware-known</div>
            </CornerBox>
            <CornerBox>
              <div className="font-display text-3xl font-semibold text-white tabular-nums">
                {recent30Count}
              </div>
              <div className="mt-1 text-xs text-zinc-400">
                Added in 30 days before {dataset.released}
              </div>
            </CornerBox>
            <CornerBox>
              <div className="font-display text-3xl font-semibold text-[#7ba1c7] tabular-nums">
                {ransomShare}%
              </div>
              <div className="mt-1 text-xs text-zinc-400">Share ransomware-known</div>
            </CornerBox>
          </div>

          {/* Top Vendors Bar Chart + Filter Controls */}
          <div className="mt-8 grid grid-cols-1 gap-8 lg:grid-cols-12">
            <div className="border border-white/10 bg-[#121215] p-5 lg:col-span-5">
              <div className="flex items-center justify-between">
                <h3 className="font-display text-base font-semibold text-white">
                  Top vendors <span className="text-xs font-normal text-zinc-400">(click bar to filter)</span>
                </h3>
                {selectedVendor && (
                  <button
                    type="button"
                    onClick={() => {
                      setSelectedVendor('');
                      setVisibleLimit(10);
                    }}
                    className="font-mono text-xs text-[#e39a5f] underline"
                  >
                    Clear
                  </button>
                )}
              </div>

              <div className="mt-4 space-y-2.5">
                {dataset.topVendors.map(([vendor, count]) => {
                  const active = selectedVendor === vendor;
                  const pct = Math.max(4, Math.round((count * 100) / maxVendorCount));
                  return (
                    <button
                      key={vendor}
                      type="button"
                      aria-pressed={active}
                      onClick={() => {
                        setSelectedVendor(active ? '' : vendor);
                        setVisibleLimit(10);
                      }}
                      className="grid w-full grid-cols-[120px_1fr_44px] items-center gap-3 text-left text-xs transition-colors hover:text-white"
                    >
                      <span
                        className={`truncate ${
                          active ? 'font-semibold text-[#e39a5f]' : 'text-zinc-300'
                        }`}
                      >
                        {vendor}
                      </span>
                      <span className="block h-3 bg-white/5">
                        <span
                          className={`block h-full transition-all ${
                            active ? 'bg-[#e39a5f]' : 'bg-[#7ba1c7]'
                          }`}
                          style={{ width: `${pct}%` }}
                        />
                      </span>
                      <span className="text-right font-mono text-zinc-300 tabular-nums">
                        {count}
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Searchable KEV Catalog */}
            <div className="lg:col-span-7">
              <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
                <div className="relative flex-1">
                  <Search
                    className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-zinc-500"
                    aria-hidden="true"
                  />
                  <input
                    type="search"
                    value={searchQuery}
                    onChange={(e) => {
                      setSearchQuery(e.target.value);
                      setVisibleLimit(10);
                    }}
                    placeholder="Search CVE, vendor, product or name"
                    aria-label="Search KEV"
                    className="w-full border border-white/15 bg-[#121215] py-2 pr-3 pl-9 text-sm text-white placeholder:text-zinc-500 focus:border-[#e39a5f] focus:outline-none"
                  />
                </div>

                <div role="group" aria-label="Ransomware filter" className="flex gap-1.5">
                  {(['all', 'Known'] as const).map((val) => (
                    <button
                      key={val}
                      type="button"
                      aria-pressed={ransomFilter === val}
                      onClick={() => {
                        setRansomFilter(val);
                        setVisibleLimit(10);
                      }}
                      className={`whitespace-nowrap border px-3 py-2 font-mono text-xs uppercase tracking-wider ${
                        ransomFilter === val
                          ? 'border-[#e39a5f] bg-[#e39a5f]/15 text-white'
                          : 'border-white/15 bg-[#121215] text-zinc-400 hover:text-zinc-200'
                      }`}
                    >
                      {val === 'all' ? 'All' : 'Ransomware-known'}
                    </button>
                  ))}
                </div>
              </div>

              <div className="mt-3 flex flex-wrap items-center gap-2 text-xs text-zinc-500">
                <span>Quick vendors:</span>
                {QUICK_VENDORS.map((v) => (
                  <button
                    key={v}
                    type="button"
                    onClick={() => {
                      setSearchQuery(v);
                      setSelectedVendor('');
                      setVisibleLimit(10);
                    }}
                    className="border border-white/10 bg-[#141418] px-2.5 py-1 font-mono text-[11px] text-zinc-300 hover:border-[#e39a5f]/50 hover:text-white"
                  >
                    {v}
                  </button>
                ))}
              </div>

              <div className="mt-3 overflow-x-auto border border-white/10 bg-[#121215]">
                <table className="w-full text-left text-sm">
                  <thead>
                    <tr className="border-b border-white/10 bg-[#17171b] font-mono text-xs uppercase tracking-wider text-zinc-400">
                      <th className="px-3.5 py-2.5">CVE</th>
                      <th className="px-3.5 py-2.5">Vendor / product</th>
                      <th className="px-3.5 py-2.5">Added</th>
                      <th className="px-3.5 py-2.5">Due</th>
                      <th className="px-3.5 py-2.5">Ransomware</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/10">
                    {filteredList.length === 0 ? (
                      <tr>
                        <td colSpan={5} className="px-4 py-6 text-center text-sm text-zinc-400">
                          No match in the loaded catalog.
                        </td>
                      </tr>
                    ) : (
                      filteredList.slice(0, visibleLimit).map((item) => (
                        <tr
                          key={item.id}
                          onClick={() => setSelectedCve(item)}
                          className={`cursor-pointer transition-colors hover:bg-white/[0.03] ${
                            selectedCve?.id === item.id ? 'bg-white/[0.05]' : ''
                          }`}
                        >
                          <td className="px-3.5 py-2.5 font-mono text-xs font-semibold text-[#7ba1c7] underline decoration-white/20 underline-offset-2">
                            {item.id}
                          </td>
                          <td className="px-3.5 py-2.5 text-xs text-zinc-200">
                            {item.vendor} · {item.product}
                          </td>
                          <td className="px-3.5 py-2.5 font-mono text-xs text-zinc-400 tabular-nums">
                            {item.added}
                          </td>
                          <td className="px-3.5 py-2.5 font-mono text-xs text-zinc-400 tabular-nums">
                            {item.due}
                          </td>
                          <td className="px-3.5 py-2.5">
                            <span
                              className={`inline-block whitespace-nowrap border px-2 py-0.5 font-mono text-[11px] uppercase tracking-wider ${
                                item.ransomware === 'Known'
                                  ? 'border-[#e05252]/40 bg-[#e05252]/10 text-[#ff8a8a]'
                                  : 'border-white/10 bg-white/5 text-zinc-400'
                              }`}
                            >
                              {item.ransomware}
                            </span>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>

              <div className="mt-3 flex flex-wrap items-center justify-between gap-3">
                <span role="status" className="font-mono text-xs text-zinc-400 tabular-nums">
                  Showing {Math.min(visibleLimit, filteredList.length)} of {filteredList.length}{' '}
                  matches {!dataset.live ? '(snapshot)' : ''}
                </span>
                {filteredList.length > visibleLimit && (
                  <button
                    type="button"
                    onClick={() => setVisibleLimit((n) => n + 10)}
                    className="border border-white/15 bg-[#121215] px-3.5 py-1.5 font-mono text-xs uppercase tracking-wider text-zinc-200 hover:border-[#e39a5f]/50"
                  >
                    Show more
                  </button>
                )}
              </div>

              {selectedCve && (
                <div
                  aria-live="polite"
                  className="mt-4 border border-[#7ba1c7]/40 bg-[#141418] p-4"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h4 className="font-display text-sm font-semibold text-white">
                      {selectedCve.id} · {selectedCve.name}
                    </h4>
                    <a
                      href={`https://nvd.nist.gov/vuln/detail/${selectedCve.id}`}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1 font-mono text-xs text-[#e39a5f] hover:underline"
                    >
                      NVD page
                      <ExternalLink className="h-3 w-3" aria-hidden="true" />
                    </a>
                  </div>
                  <p className="mt-2 text-xs leading-relaxed text-zinc-300">
                    {selectedCve.description}
                  </p>
                  <div className="mt-2 font-mono text-[11px] text-zinc-500">
                    {selectedCve.vendor} · {selectedCve.product} · Due {selectedCve.due}
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      </section>
    </>
  );
}
