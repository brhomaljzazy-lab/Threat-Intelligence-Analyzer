export interface ThreatTagModelData {
  classes: string[];
  analyzer: string;
  ngram_range: [number, number];
  lowercase: boolean;
  vocabulary: Record<string, number>;
  idf: number[];
  coef_shape: [number, number];
  coef_nnz: [number, number, number][];
  intercept: number[];
  terms: string[];
  term_predictions: string[];
}

export interface ThreatTagPrediction {
  term: string;
  label: string;
  runnerUp: string;
  votes: number;
  margin: number;
  method: 'model' | 'rule';
  ruleReason?: string;
  inTraining: boolean;
  reviewStatus: 'needs-review' | 'spot-check' | 'consistent';
}

export type EntitySource = 'manual' | 'model' | 'rule';

export interface HighlightedSegment {
  text: string;
  label?: string;
  source?: EntitySource;
}

export interface EntitySummaryRow {
  term: string;
  label: string;
  runnerUp: string;
  margin: number;
  source: EntitySource;
  inTraining: boolean;
  reviewStatus: 'needs-review' | 'spot-check' | 'consistent';
  kind: string;
  count: number;
}

export interface DocumentAnalysisResult {
  plainText: string;
  segments: HighlightedSegment[];
  entities: EntitySummaryRow[];
  totalMentions: number;
  countsByLabel: Record<string, number>;
  countsBySource: Record<EntitySource, number>;
}

export interface AnalyzeDocumentOptions {
  isHtml?: boolean;
  filterIgnore?: boolean;
  analystOverrides?: Record<string, string>;
}

const WEAK_CLASSES = new Set(['SECTOR', 'TOOL', 'MALWARE', 'CON', 'GROUP']);

const HASH_RE = /^(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})$/;
const TID_RE = /^T\d{4}(?:\.\d{3})?$/i;
const FILE_RE = /^[\w.-]+\.(?:exe|dll|log|txt|akira|arika|ps1|bat)$/i;
const DOMAIN_RE = /^(?:[a-z0-9-]+\.)+(?:com|net|org|gov|io|microsoft|edu|mil)$/i;

const HASH_GLOBAL_RE = /\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b/g;
const TID_GLOBAL_RE = /\bT\d{4}(?:\.\d{3})?\b/gi;
const FILE_GLOBAL_RE = /\b[\w.-]+\.(?:exe|dll|log|txt|akira|arika|ps1|bat)\b/gi;
const DOMAIN_GLOBAL_RE =
  /\b(?:[a-z0-9-]+\.)+(?:com|net|org|gov|io|microsoft|edu|mil)\b/gi;
const ENTITY_GLOBAL_RE =
  /\b(?:[A-Z]{2,}[A-Za-z0-9+&/-]*|[A-Z][a-z]+[A-Z][A-Za-z0-9]+|[A-Z][a-z]+(?:\s[A-Z][a-z]+)*)\b/g;

// Curated manual corrections matching the ThreatTag analyzer specification
export const DEFAULT_MANUAL_OVERRIDES: Record<string, string> = {
  akira: 'MALWARE',
  megazord: 'MALWARE',
  cisa: 'ORG',
  fbi: 'ORG',
  huntress: 'ORG',
  hhs: 'ORG',
};

// Generic / noisy tokens filtered when "Filter IGNORE list" is enabled
export const IGNORE_TERMS = new Set(
  `vpn mfa esxi windows linux safe mode exe pdf csv utc ids gui info report team software operations
   security users user desktop data stage sample file guide clear windows compiler enterprise
   network layer observed only every rebooting trade command inconclusive around late following prior`.split(
    /\s+/
  )
);

const LOWER_TERMS = [
  'double extortion',
  'ransomware-as-a-service',
  'shadow copy',
  'credential theft',
  'lateral movement',
  'data exfiltration',
  'multi-factor authentication',
  'critical infrastructure',
  'initial access',
  'initial compromise',
  'privilege escalation',
  'defense evasion',
  'command and control',
  'exfiltration',
  'persistence',
  'discovery',
  'inhibit system recovery',
  'data encrypted for impact',
  'service stop',
  'data destruction',
  'process injection',
  'spearphishing',
  'hypervisor',
  'backup',
  'ransomware',
  'evade',
];

const STOP_WORDS = new Set(
  `The A An In On Of For And Or To With By As At From This That These Those It Its We Our Not No Yes
All Select Show More Refresh Loading Try Draft Summary Problem Method Outcome Background Scope Limits Limitations
Directly Observed Platform Mappings Established Static Properties Detections Key Finding Dropped Files Network Threat
Assessment Recommendations Remediation Plan Phase Actions Owner Timeframe Priority Action Why Source Type Grade Use
Timeline References Conclusion Likelihood Impact Scenario High Medium Low Critical Immediate Short Ongoing Red Orange
Compiled Verify Each Public Only Do Does Did Is Are Was Were Be Been If Either Several Some Any Every One Two Three
Inspect Try Open Run Download Copy Filter Search Close Get Remove Following Prior`.split(/\s+/)
);

const MONTHS = new Set(
  'January February March April May June July August September October November December Jan Feb Mar Apr Jun Jul Aug Sep Sept Oct Nov Dec'.split(
    ' '
  )
);

export function stripHtmlToText(input: string): string {
  if (!/<[a-z][\s\S]*>/i.test(input)) {
    return input;
  }
  if (typeof DOMParser !== 'undefined') {
    const doc = new DOMParser().parseFromString(input, 'text/html');
    doc.querySelectorAll('script, style, noscript').forEach((el) => el.remove());
    return (doc.body?.textContent || '')
      .replace(/[ \t]+\n/g, '\n')
      .replace(/\n{3,}/g, '\n\n')
      .trim();
  }
  return input.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
}

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export class ThreatTagEngine {
  readonly classes: string[];
  readonly k: number;
  readonly vocab: Record<string, number>;
  readonly idf: Float64Array;
  readonly ngramMin: number;
  readonly ngramMax: number;
  readonly lowercase: boolean;
  readonly coefNnz: [number, number, number][];
  readonly intercept: Float64Array;
  readonly pairs: [number, number][];
  readonly trainTermsSet: Set<string>;
  readonly trainTermsList: string[];

  constructor(data: ThreatTagModelData) {
    this.classes = data.classes;
    this.k = data.classes.length;
    this.vocab = data.vocabulary;
    this.idf = Float64Array.from(data.idf);
    this.ngramMin = data.ngram_range[0];
    this.ngramMax = data.ngram_range[1];
    this.lowercase = data.lowercase;
    this.coefNnz = data.coef_nnz;
    this.intercept = Float64Array.from(data.intercept);
    this.pairs = [];
    for (let i = 0; i < this.k; i++) {
      for (let j = i + 1; j < this.k; j++) {
        this.pairs.push([i, j]);
      }
    }
    this.trainTermsList = data.terms;
    this.trainTermsSet = new Set(data.terms.map((t) => t.toLowerCase()));
  }

  private extractNgrams(text: string): string[] {
    const cleaned = this.lowercase ? text.toLowerCase() : text;
    const words = cleaned.trim().split(/\s+/);
    const grams: string[] = [];
    for (const w of words) {
      if (!w) continue;
      const padded = ` ${w} `;
      for (let n = this.ngramMin; n <= this.ngramMax; n++) {
        for (let i = 0; i <= padded.length - n; i++) {
          grams.push(padded.slice(i, i + n));
        }
      }
    }
    return grams;
  }

  private vectorize(text: string): Map<number, number> {
    const grams = this.extractNgrams(text);
    const counts = new Map<number, number>();
    for (const g of grams) {
      const idx = this.vocab[g];
      if (idx !== undefined) {
        counts.set(idx, (counts.get(idx) || 0) + 1);
      }
    }
    let normSq = 0;
    const vec = new Map<number, number>();
    for (const [idx, count] of counts.entries()) {
      const val = count * this.idf[idx];
      normSq += val * val;
      vec.set(idx, val);
    }
    const norm = Math.sqrt(normSq) || 1;
    for (const [idx, val] of vec.entries()) {
      vec.set(idx, val / norm);
    }
    return vec;
  }

  predict(rawTerm: string): ThreatTagPrediction {
    const term = rawTerm.trim();

    if (HASH_RE.test(term)) {
      return {
        term,
        label: 'IOC',
        runnerUp: 'TECHNIQUE',
        votes: 8,
        margin: 1.0,
        method: 'rule',
        ruleReason: 'Cryptographic hash pattern (MD5 / SHA-1 / SHA-256)',
        inTraining: false,
        reviewStatus: 'consistent',
      };
    }
    if (TID_RE.test(term)) {
      return {
        term: term.toUpperCase(),
        label: 'TECHNIQUE',
        runnerUp: 'TACTIC',
        votes: 8,
        margin: 1.0,
        method: 'rule',
        ruleReason: 'MITRE ATT&CK technique / sub-technique ID rule',
        inTraining: false,
        reviewStatus: 'consistent',
      };
    }
    if (FILE_RE.test(term)) {
      return {
        term,
        label: 'IOC',
        runnerUp: 'TOOL',
        votes: 8,
        margin: 1.0,
        method: 'rule',
        ruleReason: 'Executable, log, or ransom-artifact filename pattern',
        inTraining: false,
        reviewStatus: 'consistent',
      };
    }
    if (DOMAIN_RE.test(term)) {
      return {
        term,
        label: 'IOC',
        runnerUp: 'ORG',
        votes: 8,
        margin: 1.0,
        method: 'rule',
        ruleReason: 'FQDN / domain pattern',
        inTraining: false,
        reviewStatus: 'consistent',
      };
    }

    const vec = this.vectorize(term);
    const dec = Float64Array.from(this.intercept);
    for (let idx = 0; idx < this.coefNnz.length; idx++) {
      const [row, col, val] = this.coefNnz[idx];
      const xv = vec.get(col);
      if (xv !== undefined) {
        dec[row] += xv * val;
      }
    }

    const votes = new Float64Array(this.k);
    const conf = new Float64Array(this.k);
    for (let p = 0; p < this.pairs.length; p++) {
      const [i, j] = this.pairs[p];
      if (dec[p] > 0) votes[i] += 1;
      else votes[j] += 1;
      conf[i] += dec[p];
      conf[j] -= dec[p];
    }

    let maxAbs = 0;
    for (let c = 0; c < this.k; c++) {
      maxAbs = Math.max(maxAbs, Math.abs(conf[c]));
    }

    const composite = this.classes.map(
      (_, c) => votes[c] + conf[c] / (3 * (maxAbs + 1e-9))
    );
    const order = composite
      .map((score, c) => ({ score, c }))
      .sort((a, b) => b.score - a.score);

    const topIdx = order[0].c;
    const secondIdx = order[1].c;
    const label = this.classes[topIdx];
    const runnerUp = this.classes[secondIdx];
    const margin = Number((order[0].score - order[1].score).toFixed(2));
    const inTraining = this.trainTermsSet.has(term.toLowerCase());

    let reviewStatus: ThreatTagPrediction['reviewStatus'] = 'consistent';
    if (!inTraining) {
      if (WEAK_CLASSES.has(label) || margin < 0.5 || term.split(/\s+/).length === 1) {
        reviewStatus = 'needs-review';
      } else {
        reviewStatus = 'spot-check';
      }
    }

    return {
      term,
      label,
      runnerUp,
      votes: Math.round(votes[topIdx]),
      margin,
      method: 'model',
      inTraining,
      reviewStatus,
    };
  }

  analyzeDocument(
    rawInput: string,
    additionalTermsRaw: string,
    options: AnalyzeDocumentOptions = {}
  ): DocumentAnalysisResult {
    const { isHtml = false, filterIgnore = true, analystOverrides = {} } = options;
    const plainText = isHtml ? stripHtmlToText(rawInput) : stripHtmlToText(rawInput);

    if (!plainText.trim()) {
      return {
        plainText: '',
        segments: [],
        entities: [],
        totalMentions: 0,
        countsByLabel: {},
        countsBySource: { manual: 0, model: 0, rule: 0 },
      };
    }

    // Merge curated defaults + user inline table overrides / "+ Add Entity" overrides
    const manualMap = new Map<string, string>();
    for (const [k, v] of Object.entries(DEFAULT_MANUAL_OVERRIDES)) {
      manualMap.set(k.toLowerCase(), v);
    }
    for (const [k, v] of Object.entries(analystOverrides)) {
      manualMap.set(k.toLowerCase(), v);
    }

    const extraTerms: string[] = [];
    for (const rawItem of additionalTermsRaw.split(',')) {
      const trimmed = rawItem.trim();
      if (!trimmed) continue;
      const colonIdx = trimmed.indexOf(':');
      if (colonIdx > 0) {
        const termPart = trimmed.slice(0, colonIdx).trim();
        const labelPart = trimmed.slice(colonIdx + 1).trim().toUpperCase();
        if (termPart && labelPart) {
          extraTerms.push(termPart);
          if (!analystOverrides[termPart.toLowerCase()]) {
            manualMap.set(termPart.toLowerCase(), labelPart);
          }
        }
      } else {
        extraTerms.push(trimmed);
      }
    }

    // Ensure every custom-added analyst override term is also searched in text
    for (const key of Object.keys(analystOverrides)) {
      extraTerms.push(key);
    }

    interface SpanMatch {
      start: number;
      end: number;
      term: string;
      kind: string;
      forcedManualLabel?: string;
    }

    const candidates: SpanMatch[] = [];
    const textLower = plainText.toLowerCase();

    const shouldIgnore = (surface: string, hasExplicitManual: boolean): boolean => {
      if (!filterIgnore || hasExplicitManual) return false;
      const low = surface.toLowerCase();
      return IGNORE_TERMS.has(low) || IGNORE_TERMS.has(low.replace(/s$/, ''));
    };

    const pushRegexMatches = (re: RegExp, kind: string, checkSentenceStart = false) => {
      re.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = re.exec(plainText)) !== null) {
        const text = match[0].trim();
        if (text.length < 2 || text.length > 64) continue;
        const firstWord = text.split(/\s+/)[0];
        if (STOP_WORDS.has(firstWord) || STOP_WORDS.has(text)) continue;

        if (checkSentenceStart) {
          const prevChar =
            match.index > 0 ? plainText.slice(Math.max(0, match.index - 2), match.index) : '';
          const atStart = match.index === 0 || /(?:[.!?]\s|\n)/.test(prevChar);
          if (atStart && !text.includes(' ') && !/[A-Z]{2,}|[a-z][A-Z]/.test(text)) {
            continue;
          }
          if (MONTHS.has(firstWord) || text.length < 3) continue;
        }

        const forced = manualMap.get(text.toLowerCase());
        const isUserOverride = Boolean(analystOverrides[text.toLowerCase()]);
        if (shouldIgnore(text, isUserOverride)) continue;

        candidates.push({
          start: match.index,
          end: match.index + match[0].length,
          term: text,
          kind,
          forcedManualLabel: forced,
        });
      }
    };

    // 1. Fixed rule patterns (Hashes, ATT&CK IDs, Filenames, Domains)
    pushRegexMatches(HASH_GLOBAL_RE, 'hash');
    pushRegexMatches(TID_GLOBAL_RE, 'attack_id');
    pushRegexMatches(FILE_GLOBAL_RE, 'file');
    pushRegexMatches(DOMAIN_GLOBAL_RE, 'domain');

    // 2. Extra terms + Analyst-added terms
    for (const term of extraTerms) {
      if (term.length < 2) continue;
      if (!textLower.includes(term.toLowerCase())) continue;
      const isUserOverride = Boolean(analystOverrides[term.toLowerCase()]);
      if (shouldIgnore(term, isUserOverride)) continue;
      const re = new RegExp(`(?<![A-Za-z0-9_])${escapeRegex(term)}(?![A-Za-z0-9_])`, 'gi');
      let m: RegExpExecArray | null;
      while ((m = re.exec(plainText)) !== null) {
        candidates.push({
          start: m.index,
          end: m.index + m[0].length,
          term: m[0],
          kind: 'additional',
          forcedManualLabel: manualMap.get(m[0].toLowerCase()),
        });
      }
    }

    // 3. Known ThreatTag model training terms present in text
    for (const trainTerm of this.trainTermsList) {
      if (trainTerm.length < 3) continue;
      const low = trainTerm.toLowerCase();
      if (!textLower.includes(low)) continue;
      const isUserOverride = Boolean(analystOverrides[low]);
      if (shouldIgnore(trainTerm, isUserOverride)) continue;
      const re = new RegExp(`(?<![A-Za-z0-9_])${escapeRegex(trainTerm)}(?![A-Za-z0-9_])`, 'gi');
      let m: RegExpExecArray | null;
      while ((m = re.exec(plainText)) !== null) {
        candidates.push({
          start: m.index,
          end: m.index + m[0].length,
          term: m[0],
          kind: 'known',
          forcedManualLabel: manualMap.get(low),
        });
      }
    }

    // 4. Concept / tactic phrases
    for (const phrase of LOWER_TERMS) {
      if (!textLower.includes(phrase)) continue;
      const isUserOverride = Boolean(analystOverrides[phrase]);
      if (shouldIgnore(phrase, isUserOverride)) continue;
      const re = new RegExp(`\\b${escapeRegex(phrase)}\\b`, 'gi');
      let m: RegExpExecArray | null;
      while ((m = re.exec(plainText)) !== null) {
        candidates.push({
          start: m.index,
          end: m.index + m[0].length,
          term: m[0],
          kind: 'concept',
          forcedManualLabel: manualMap.get(m[0].toLowerCase()),
        });
      }
    }

    // 5. Proper nouns / capitalized entities
    pushRegexMatches(ENTITY_GLOBAL_RE, 'proper_noun', true);

    const priorityOf = (s: SpanMatch): number => {
      if (
        s.kind === 'hash' ||
        s.kind === 'attack_id' ||
        s.kind === 'file' ||
        s.kind === 'domain'
      ) {
        return 5;
      }
      if (analystOverrides[s.term.toLowerCase()]) return 4;
      if (s.forcedManualLabel) return 3;
      if (s.kind === 'known' || s.kind === 'concept' || s.kind === 'additional') return 2;
      return 1;
    };

    candidates.sort((a, b) => {
      const pDiff = priorityOf(b) - priorityOf(a);
      if (pDiff !== 0) return pDiff;
      const lenDiff = b.end - b.start - (a.end - a.start);
      if (lenDiff !== 0) return lenDiff;
      return a.start - b.start;
    });

    const chosen: SpanMatch[] = [];
    for (const cand of candidates) {
      const overlaps = chosen.some((c) => cand.start < c.end && cand.end > c.start);
      if (!overlaps) {
        chosen.push(cand);
      }
    }
    chosen.sort((a, b) => a.start - b.start);

    const predCache = new Map<string, ThreatTagPrediction>();
    const getPred = (term: string): ThreatTagPrediction => {
      const key = term.toLowerCase();
      let cached = predCache.get(key);
      if (!cached) {
        cached = this.predict(term);
        predCache.set(key, cached);
      }
      return cached;
    };

    const segments: HighlightedSegment[] = [];
    let cursor = 0;
    const summaryMap = new Map<string, EntitySummaryRow>();

    for (const span of chosen) {
      if (span.start > cursor) {
        segments.push({ text: plainText.slice(cursor, span.start) });
      }
      const surface = plainText.slice(span.start, span.end);
      const pred = getPred(surface);

      let source: EntitySource = pred.method === 'rule' ? 'rule' : 'model';
      let label = pred.label;
      let runnerUp = pred.runnerUp;
      const margin = pred.margin;
      let reviewStatus = pred.reviewStatus;

      const userOverride = analystOverrides[surface.toLowerCase()];
      const manualLabel = userOverride || span.forcedManualLabel;
      if (manualLabel && (userOverride || pred.method !== 'rule')) {
        source = 'manual';
        runnerUp = label !== manualLabel ? label : pred.runnerUp;
        label = manualLabel;
        reviewStatus = 'consistent';
      }

      segments.push({
        text: surface,
        label,
        source,
      });
      cursor = span.end;

      const summaryKey = `${surface.toLowerCase()}::${label}::${source}`;
      const existing = summaryMap.get(summaryKey);
      if (existing) {
        existing.count += 1;
      } else {
        summaryMap.set(summaryKey, {
          term: surface,
          label,
          runnerUp,
          margin,
          source,
          inTraining: pred.inTraining,
          reviewStatus,
          kind: span.kind,
          count: 1,
        });
      }
    }

    if (cursor < plainText.length) {
      segments.push({ text: plainText.slice(cursor) });
    }

    const entities = Array.from(summaryMap.values()).sort(
      (a, b) => b.count - a.count || a.term.localeCompare(b.term)
    );

    const countsByLabel: Record<string, number> = {};
    const countsBySource: Record<EntitySource, number> = {
      manual: 0,
      model: 0,
      rule: 0,
    };
    let totalMentions = 0;
    for (const ent of entities) {
      countsByLabel[ent.label] = (countsByLabel[ent.label] || 0) + 1;
      countsBySource[ent.source] += 1;
      totalMentions += ent.count;
    }

    return {
      plainText,
      segments,
      entities,
      totalMentions,
      countsByLabel,
      countsBySource,
    };
  }
}
