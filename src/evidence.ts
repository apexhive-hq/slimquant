import { createHash } from 'node:crypto';
import { redactSecretsString } from './redactor.js';
import type {
  CalibrationSummary,
  EvidenceDoc,
  EvidenceSnippet,
  MacroCheckResult,
  MarketIndicators,
  StrategyWalkForwardResult,
  VerifiedFactPack
} from './types.js';

const K1 = 1.5;
const B = 0.75;

export function canonicalJsonStringify(value: unknown): string {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') {
    return JSON.stringify(value);
  }
  if (typeof value === 'number') {
    return Number.isFinite(value) ? JSON.stringify(value) : 'null';
  }
  if (Array.isArray(value)) {
    const items = value.map((item) =>
      item === undefined || typeof item === 'function' || typeof item === 'symbol'
        ? 'null'
        : canonicalJsonStringify(item)
    );
    return `[${items.join(',')}]`;
  }
  if (value instanceof Date) {
    return Number.isFinite(value.getTime()) ? JSON.stringify(value.toISOString()) : 'null';
  }
  if (typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record).sort();
    const entries: string[] = [];
    for (const k of keys) {
      const v = record[k];
      if (v === undefined || typeof v === 'function' || typeof v === 'symbol') continue;
      entries.push(`${JSON.stringify(k)}:${canonicalJsonStringify(v)}`);
    }
    return `{${entries.join(',')}}`;
  }
  return 'null';
}

export function tokenizeTerms(text: string): string[] {
  const normalized = text
    .normalize('NFKC')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/[_\-.:/]+/g, ' ');
  const singleTickers = (normalized.match(/(?<![A-Za-z0-9])[A-Z](?![A-Za-z0-9])/g) ?? []).map((t) => t.toLowerCase());
  const latinMatches = normalized.toLowerCase().match(/[a-z0-9]{2,}/g) ?? [];
  const cjkSegments =
    normalized.toLowerCase().match(/[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Hangul}ー]+/gu) ?? [];
  const cjkTokens: string[] = [];
  for (const seg of cjkSegments) {
    const chars = Array.from(seg);
    if (chars.length === 1) {
      cjkTokens.push(chars[0]!);
    } else {
      for (let i = 0; i < chars.length - 1; i += 1) {
        cjkTokens.push(`${chars[i]}${chars[i + 1]}`);
      }
    }
  }
  return [...singleTickers, ...latinMatches, ...cjkTokens];
}

export function estimateTokens(value: unknown): number {
  const str = typeof value === 'string' ? value : value === undefined ? '' : (JSON.stringify(value) ?? '');
  const bytes = Buffer.byteLength(str, 'utf8');
  return Math.max(1, Math.ceil(bytes / 4));
}

export class EvidenceIndexer {
  private entries: Array<{ doc: EvidenceDoc; tf: Map<string, number>; len: number }> = [];
  private df = new Map<string, number>();
  private avgLen = 1;

  index(docs: readonly EvidenceDoc[]): void {
    this.entries = [];
    this.df.clear();
    let totalLen = 0;

    for (const doc of docs) {
      const cleanId = redactSecretsString(doc.id);
      const cleanSource = redactSecretsString(doc.source);
      const cleanTitle = redactSecretsString(doc.title);
      const cleanDocText = redactSecretsString(doc.text);
      const terms = tokenizeTerms(`${cleanTitle} ${cleanDocText}`);
      const tf = new Map<string, number>();
      const seen = new Set<string>();
      for (const t of terms) {
        tf.set(t, (tf.get(t) ?? 0) + 1);
        seen.add(t);
      }
      for (const t of seen) {
        this.df.set(t, (this.df.get(t) ?? 0) + 1);
      }
      totalLen += terms.length;
      this.entries.push({
        doc: { ...doc, id: cleanId, source: cleanSource, title: cleanTitle, text: cleanDocText },
        tf,
        len: Math.max(1, terms.length)
      });
    }

    this.avgLen = this.entries.length > 0 ? Math.max(1, totalLen / this.entries.length) : 1;
  }

  retrieveTop(query: string, limit = 4, maxExcerptChars = 360): EvidenceSnippet[] {
    if (this.entries.length === 0) return [];
    const qTerms = Array.from(new Set(tokenizeTerms(query)));
    const n = this.entries.length;
    const safeLimit = Number.isFinite(limit) ? Math.floor(limit) : 4;
    const safeMaxChars = Number.isFinite(maxExcerptChars) ? Math.floor(maxExcerptChars) : 360;
    const cap = Math.max(1, Math.min(safeLimit, 8));

    const scored = this.entries.map((entry) => {
      let score = 0;
      for (const term of qTerms) {
        const tf = entry.tf.get(term) ?? 0;
        if (tf === 0) continue;
        const df = this.df.get(term) ?? 0;
        const idf = Math.log(1 + (n - df + 0.5) / (df + 0.5));
        const num = tf * (K1 + 1);
        const den = tf + K1 * (1 - B + B * (entry.len / this.avgLen));
        score += idf * (num / den);
      }
      const cleanBody = entry.doc.text.replace(/\s+/g, ' ').trim();
      const bodyCodePoints = Array.from(cleanBody);
      const excerpt =
        bodyCodePoints.length > safeMaxChars
          ? safeMaxChars > 3
            ? `${bodyCodePoints.slice(0, safeMaxChars - 3).join('')}...`
            : bodyCodePoints.slice(0, Math.max(0, safeMaxChars)).join('')
          : cleanBody;
      return {
        id: entry.doc.id,
        source: entry.doc.source,
        title: entry.doc.title,
        score: Math.round(score * 1000) / 1000,
        excerpt,
        bytes: Buffer.byteLength(excerpt, 'utf8')
      };
    });

    scored.sort((a, b) => b.score - a.score || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
    return scored.filter((s) => s.score > 0 || qTerms.length === 0).slice(0, cap);
  }
}

export function buildVerifiedFactPack(input: {
  indicators: MarketIndicators;
  bestStrategy: StrategyWalkForwardResult;
  allStrategies: StrategyWalkForwardResult[];
  macro: MacroCheckResult;
  evidenceSnippets: EvidenceSnippet[];
  historicalCalibration: CalibrationSummary;
  nowUtc?: string;
}): VerifiedFactPack {
  const generatedUtc = input.nowUtc ?? new Date().toISOString().replace('.000Z', 'Z');
  const corePayload = {
    schemaVersion: '1.0' as const,
    generatedUtc,
    symbol: input.indicators.symbol,
    assetClass: input.indicators.assetClass,
    indicators: input.indicators,
    bestStrategy: input.bestStrategy,
    allStrategies: input.allStrategies,
    macro: input.macro,
    evidenceSnippets: input.evidenceSnippets,
    historicalCalibration: input.historicalCalibration
  };
  const compactJson = canonicalJsonStringify(corePayload);
  const compactBytes = Buffer.byteLength(compactJson, 'utf8');
  const compactEstimatedTokens = estimateTokens(compactJson);
  const factpackSha256 = createHash('sha256').update(compactJson, 'utf8').digest('hex');

  return {
    ...corePayload,
    compactBytes,
    compactEstimatedTokens,
    factpackSha256
  };
}
