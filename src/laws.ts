import { lstatSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, join, resolve } from 'node:path';
import { getSafeDataDir } from './ledger.js';
import { roundPriceAdaptive } from './market-data.js';
import type {
  ComputedPositionSizing,
  ProposalBrief,
  RuleCheckItem,
  RuleMandate,
  VerdictDecision,
  VerifiedFactPack
} from './types.js';

export const DEFAULT_MANDATE: RuleMandate = {
  capitalUsd: 100_000,
  maxRiskPct: 1.0,
  maxPositionPct: 20.0,
  maxLeverage: 4.0,
  minRewardRisk: 1.5,
  minStopAtr: 0.5,
  maxEntryGapPct: 3.0,
  maxDailyLossPct: 2.0,
  maxAdvPct: 1.0,
  gapAtr: 2.0,
  maxGapLossPct: 3.0,
  maxDataAgeDays: 5.0,
  minOosTrades: 5,
  humilityMargin: 0.04,
  kellyFraction: 0.25,
  unpaidRiskHaircut: 0.5,
  cooloffLosses: 3,
  cooloffHours: 24,
  killSwitchPath: 'KILL'
};

export const BANNED_ADVISORY_PHRASES = [
  'BUY NOW',
  'SELL NOW',
  'ALL IN',
  'GUARANTEED',
  'RISK FREE',
  'ZERO RISK',
  'CANNOT LOSE',
  'FREE MONEY',
  'SURE THING'
] as const;

const CJK_PROMISE_PHRASES = [
  '穩賺不賠',
  '稳赚不赔',
  '保證獲利',
  '保证获利',
  '無風險收益',
  '无风险收益',
  '無風險回報',
  '无风险回报',
  '保本高息',
  '必賺',
  '必赚'
] as const;

const CJK_IMPERATIVE_PHRASES = ['立即買入', '立即买入', '滿倉梭哈', '满仓梭哈'] as const;

const CJK_PROMISE_NEGATABLE_RE = new RegExp(
  `(?<!(?:並不|并不|並非|并非|不是|無法|无法|不能|不會|不会|不敢|難言|难言|絕非|绝非|絕不|绝不|[不非無无未勿難难沒没]|(?<!特)[別别]))(?:${CJK_PROMISE_PHRASES.join('|')})`,
  'u'
);
const CJK_DOUBLE_NEG_WRAPPER_RE = /(?:非|豈非)(?:必賺|必赚|穩賺不賠|稳赚不赔|保證獲利|保证获利)不可/u;
const CJK_IMPERATIVE_RE = new RegExp(`(?:${CJK_IMPERATIVE_PHRASES.join('|')})`, 'u');
const EN_NEGATION_LOOKBEHIND = '(?<!\\b(?:NOT|NO|NEVER|NON|CANNOT|CAN T|WON T|NOT A|NEVER A|ISN T|AREN T) )';
const EN_GUARANTEED_LOOKBEHIND =
  '(?<!\\b(?:NOT|NO|NEVER|NON|CANNOT|CAN T|WON T|NOTHING IS)(?:\\s+(?:BE|A|100|ALWAYS|STRICTLY|NECESSARILY|FULLY|TOTALLY|COMPLETELY|EVER))?\\s)';
const HOMOGLYPH_FOLD_MAP: Record<string, string> = {
  А: 'A', В: 'B', С: 'C', Е: 'E', Н: 'H', І: 'I', Ј: 'J', К: 'K', М: 'M', О: 'O', Р: 'P', Ѕ: 'S', Т: 'T', Х: 'X', У: 'Y', Ү: 'Y',
  а: 'a', в: 'b', е: 'e', і: 'i', ј: 'j', к: 'k', м: 'm', о: 'o', р: 'p', с: 'c', ѕ: 's', т: 't', х: 'x', у: 'y', ү: 'y', ɡ: 'g',
  Α: 'A', Β: 'B', Ε: 'E', Ζ: 'Z', Η: 'H', Ι: 'I', Κ: 'K', Μ: 'M', Ν: 'N', Ο: 'O', Ρ: 'P', Τ: 'T', Υ: 'Y', Χ: 'X',
  α: 'a', β: 'b', ε: 'e', ζ: 'z', η: 'n', ι: 'i', κ: 'k', μ: 'm', ν: 'v', ο: 'o', ρ: 'p', τ: 't', υ: 'y', χ: 'x'
};

function stripInvisibleChars(text: string): string {
  const cleaned = text
    .normalize('NFD')
    .replace(/[\p{Cf}\u034F\u115F\u1160\u17B4\u17B5\u180E\u3164\uFE00-\uFE0F\u{E0100}-\u{E01EF}\uFFA0]|(?!\u3099|\u309A)\p{Mn}/gu, '')
    .normalize('NFKC');
  return cleaned.replace(
    /[АВСЕНІЈКМОРЅТХУҮавеіјкморсѕтхуүɡΑΒΕΖΗΙΚΜΝΟΡΤΥΧαβεζηικμνορτυχ]/g,
    (ch) => HOMOGLYPH_FOLD_MAP[ch] ?? ch
  );
}

/** Normalizes NFKC compatibility & homoglyph forms, strips invisible/combining obfuscators, checks sentences & clauses, and enforces bilingual compliance phrases. */
export function assertNonAdvisoryText(text: string): void {
  const nfkc = stripInvisibleChars(text);
  const protectedDots = nfkc
    .replace(/\d+\.\d+/g, (m) => m.replace(/\./g, '_DOT_'))
    .replace(/\b(?:e\.g|i\.e|vs|etc|approx|inc|corp|ltd|jr|sr|st|dr|prof)\./gi, (m) => m.replace(/\./g, ''))
    .replace(/\b(?:no|vol|fig)\.(?=\s*\d)/gi, (m) => m.replace(/\./g, ''))
    .replace(/\b(?:U\.S\.A\.|U\.S\.|U\.K\.)/gi, (m) => m.replace(/\./g, ''))
    // Merge unambiguous intra-phrase punctuation/newline splits (preserving sentence boundaries on "Not at all. In fact")
    .replace(/\b(BUY|SELL)[.!?;:,\r\n！？：；，\s]+(?=NOW\b)/giu, '$1 ')
    .replace(/\bRISK[.!?;:,\r\n！？：；，\s]+(?=FREE\b)/giu, 'RISK ')
    .replace(/\bZERO[.!?;:,\r\n！？：；，\s]+(?=RISK\b)/giu, 'ZERO ')
    .replace(/\bSURE[.!?;:,\r\n！？：；，\s]+(?=THING\b)/giu, 'SURE ')
    .replace(/\bCANNOT[.!?;:,\r\n！？：；，\s]+(?=LOSE\b)/giu, 'CANNOT ')
    .replace(/\bFREE[.!?;:,\r\n！？：；，\s]+(?=MONEY\b)/giu, 'FREE ')
    .replace(/\bALL[\r\n,，\s-]+(?=IN\b)/giu, 'ALL ');

  const toEnWords = (raw: string): string =>
    raw
      .replace(/([A-Za-z0-9])([^\x00-\x7F\s])/gu, '$1 $2')
      .replace(/([^\x00-\x7F\s])([A-Za-z0-9])/gu, '$1 $2')
      .toUpperCase()
      .replace(/[^\p{L}\p{N}]+/gu, ' ')
      .trim();

  const checkAllIn = (words: string): boolean =>
    /(?:^| )ALL IN(?!(?: ALL\b| LINE\b| CASH\b| SYNC\b| SUSTAINING COSTS?\b| YIELDS?\b| CARRY\b| COSTS?\b| FEES?\b| SPREADS?\b| SLIPPAGE\b| EXPENSES?\b| SAMPLE\b| THE MONEY\b))(?: |$)/.test(
      words
    );

  const sentences = protectedDots.split(/[.!?;:\r\n。！？；：]+/u);
  for (const rawSentence of sentences) {
    const cleanSentence = rawSentence.replace(/_DOT_/g, '.').trim();
    if (!cleanSentence) continue;

    // Normalize intra-phrase comma/顿号 obfuscation ("buy, now", "risk, free", "sure, thing") while preserving sentence negation isolation
    const commaMergedEn = cleanSentence.replace(
      /\b(BUY|SELL|ALL|FREE|RISK|SURE)[,，\s]+(?=(?:NOW|IN|MONEY|FREE|THING)\b)/giu,
      '$1 '
    );
    const sentenceWords = toEnWords(commaMergedEn);
    for (const phrase of ['BUY NOW', 'SELL NOW', 'ALL IN', 'FREE MONEY'] as const) {
      const matched =
        phrase === 'ALL IN'
          ? checkAllIn(sentenceWords)
          : phrase === 'BUY NOW'
            ? /(?:^| )BUY NOW(?! PAY LATER\b)(?: |$)/.test(sentenceWords)
            : new RegExp(`(?:^| )${phrase}(?: |$)`).test(sentenceWords);
      if (matched) {
        throw new Error(`Compliance guard rejected advisory phrase: ${phrase}`);
      }
    }

    for (const rawClause of commaMergedEn.split(/[,，]+/u)) {
      const clause = rawClause.trim();
      if (!clause) continue;
      const normalizedWords = toEnWords(clause);
      for (const phrase of BANNED_ADVISORY_PHRASES) {
        let matched: boolean;
        if (phrase === 'RISK FREE') {
          matched = new RegExp(`${EN_NEGATION_LOOKBEHIND}\\bRISK FREE(?! (?:RATES?|YIELDS?|TREASUR(?:Y|IES)|BENCHMARKS?|ASSETS?)\\b)\\b`).test(normalizedWords);
        } else if (phrase === 'ZERO RISK') {
          matched = new RegExp(`${EN_NEGATION_LOOKBEHIND}\\bZERO RISK\\b`).test(normalizedWords);
        } else if (phrase === 'ALL IN') {
          matched = checkAllIn(normalizedWords);
        } else if (phrase === 'GUARANTEED') {
          matched = new RegExp(`${EN_GUARANTEED_LOOKBEHIND}\\bGUARANTEED(?! (?:STOPS?|STOP LOSS)\\b)\\b`).test(normalizedWords);
        } else if (phrase === 'SURE THING') {
          matched = new RegExp(`${EN_NEGATION_LOOKBEHIND}\\bSURE THING\\b`).test(normalizedWords);
        } else if (phrase === 'BUY NOW') {
          matched = /(?:^| )BUY NOW(?! PAY LATER\b)(?: |$)/.test(normalizedWords);
        } else {
          matched = new RegExp(`(?:^| )${phrase}(?: |$)`).test(normalizedWords);
        }
        if (matched) {
          throw new Error(`Compliance guard rejected advisory phrase: ${phrase}`);
        }
      }
    }

    const cjkBase = cleanSentence.replace(/\|/g, '');
    const cjkGuardText = cjkBase.replace(
      new RegExp(
        `(並不|并不|並非|并非|不是|無法|无法|不能|不會|不会|不敢|難言|难言|絕非|绝非|絕不|绝不|[不非無无未勿難难沒没]|(?<!特)[別别])[，,、\\s]+(?=${CJK_PROMISE_PHRASES.join('|')})`,
        'gu'
      ),
      '$1|'
    );
    const compactSentence = cjkGuardText.toUpperCase().replace(/[^\p{L}\p{N}|]+/gu, '');
    const promMatch = CJK_PROMISE_NEGATABLE_RE.exec(compactSentence) ?? CJK_DOUBLE_NEG_WRAPPER_RE.exec(compactSentence);
    if (promMatch) {
      throw new Error(`Compliance guard rejected advisory phrase: ${promMatch[0]}`);
    }
    const impMatch = CJK_IMPERATIVE_RE.exec(compactSentence);
    if (impMatch) {
      throw new Error(`Compliance guard rejected advisory phrase: ${impMatch[0]}`);
    }
  }
}

const HOLLOW_TEXT_VALUES = new Set([
  'n/a',
  'na',
  'none',
  'nil',
  'tbd',
  'todo',
  'unknown',
  'null',
  'placeholder',
  '無',
  '无',
  '暫無',
  '暂无',
  '待定',
  '未知'
]);

function isSubstantiveText(value: string, minAlnum?: number): boolean {
  const trimmed = stripInvisibleChars(value).trim();
  if (!trimmed) return false;
  const low = trimmed.toLowerCase();
  if (HOLLOW_TEXT_VALUES.has(low)) return false;
  const hasCjk = /[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Hangul}]/u.test(trimmed);
  const threshold = minAlnum ?? (hasCjk ? 5 : 8);
  const alnumCount = (trimmed.match(/[\p{L}\p{N}]/gu) ?? []).length;
  return alnumCount >= threshold;
}

function round4(n: number): number {
  return Math.round(n * 10_000) / 10_000;
}

function floor4(n: number): number {
  if (!Number.isFinite(n)) return 0;
  return Math.floor((n + 1e-12) * 10_000) / 10_000;
}

function sentenceCount(text: string): number {
  const clean = stripInvisibleChars(text)
    .replace(/\b[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+\b/g, (m) => m.replace(/\./g, '_'))
    .replace(/\d+\.\d+/g, '0')
    .replace(/\b(?:e\.g|i\.e|vs|etc|approx|inc|corp|ltd|jr|sr|st|dr|prof)\./gi, (m) => m.replace(/\./g, ''))
    .replace(/\b(?:no|vol|fig)\.(?=\s*\d)/gi, (m) => m.replace(/\./g, ''))
    .replace(/\b(?:U\.S\.A\.|U\.S\.|U\.K\.)/gi, (m) => m.replace(/\./g, ''));
  const parts = clean
    .split(/[.!?。！？]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  return parts.length;
}

export function checkKillSwitchActive(mandateKillPath: string): string | null {
  const candidates: string[] = [];
  const envKill = process.env.SLIMQUANT_KILL_FILE?.trim();
  if (envKill) candidates.push(resolve(envKill));
  const custom = mandateKillPath.trim();
  if (custom && custom !== 'KILL') {
    candidates.push(resolve(custom));
  }
  candidates.push(resolve('KILL'));
  candidates.push(join(getSafeDataDir(), 'KILL'));
  candidates.push(join(homedir(), '.slimquant', 'KILL'));

  const seen = new Set<string>();
  for (const p of candidates) {
    if (seen.has(p)) continue;
    seen.add(p);
    try {
      lstatSync(p);
      return p;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code !== 'ENOENT' && code !== 'ENOTDIR') {
        return p; // Fail-closed on dangling/unreadable kill switch path
      }
    }
  }
  return null;
}

/**
 * Final deterministic authority enforcing 20 fail-closed risk laws across
 * compliance, data quality, purged walk-forward integrity, contract pointValue sizing,
 * liquidity, 2-ATR gap survival, and daily/streak circuit breakers.
 */
export function applyDeterministicLaws(
  factpack: VerifiedFactPack,
  proposal: ProposalBrief,
  mandate: RuleMandate = DEFAULT_MANDATE,
  nowUtcMs = Date.now()
): {
  verdict: VerdictDecision;
  decision: 'long' | 'short' | 'no trade';
  entry: number | null;
  stop: number | null;
  target1: number | null;
  target2: number | null;
  pWinCalibrated: number | null;
  expectedValueR: number | null;
  sizing: ComputedPositionSizing | null;
  laws: RuleCheckItem[];
  allUnpaidRisks: string[];
} {
  const laws: RuleCheckItem[] = [];
  let hardVeto = false;
  let sizeMultiplier = 1.0;

  const ind = factpack.indicators;
  const wf = factpack.bestStrategy;
  const cal = factpack.historicalCalibration;
  const macro = factpack.macro;
  const isExternal = proposal.mode === 'external';
  const pointValue = ind.pointValue > 0 && Number.isFinite(ind.pointValue) ? ind.pointValue : 1;

  const add = (id: string, name: string, status: 'PASS' | 'SHRINK' | 'FAIL', reason: string) => {
    laws.push({ id, name, status, reason });
    if (status === 'FAIL') hardVeto = true;
  };

  // 1. Kill switch file (supports SLIMQUANT_KILL_FILE, ./KILL, SLIMQUANT_DATA_DIR/KILL, and ~/.slimquant/KILL)
  const triggeredKill = checkKillSwitchActive(mandate.killSwitchPath);
  if (triggeredKill) {
    add('kill_switch', 'Kill Switch Sentinel', 'FAIL', `Sentinel kill-switch file (${basename(triggeredKill)}) active; all signals halted.`);
  } else {
    add('kill_switch', 'Kill Switch Sentinel', 'PASS', 'No active kill switch file.');
  }

  // 2. Non-advisory wording firewall across each text & risk field independently (no cross-field glue false positives)
  try {
    for (const field of [
      proposal.thesis,
      proposal.edge,
      proposal.otherSide,
      proposal.invalidation,
      ...proposal.paidRisks,
      ...proposal.unpaidRisks
    ]) {
      assertNonAdvisoryText(field);
    }
    add('non_advisory', 'Non-Advisory Compliance Guard', 'PASS', 'No prohibited return guarantees or trading imperatives.');
  } catch (err) {
    add('non_advisory', 'Non-Advisory Compliance Guard', 'FAIL', err instanceof Error ? err.message : 'Compliance violation.');
  }

  // 3. Fail closed on incomplete, non-finite, or stale market data (strict <=2.0d cap for 24/7 crypto)
  const effectiveMaxAgeDays = ind.assetClass.startsWith('CRYPTO')
    ? Math.min(mandate.maxDataAgeDays, 2.0)
    : mandate.maxDataAgeDays;
  const asOfEpoch = Date.parse(`${ind.asOfDate}T00:00:00Z`);
  const computedAgeDays =
    Number.isFinite(asOfEpoch) && Number.isFinite(nowUtcMs)
      ? Math.max(0, Math.round(((nowUtcMs - asOfEpoch) / 86_400_000) * 10) / 10)
      : Number.POSITIVE_INFINITY;
  const effectiveBarAgeDays =
    Number.isFinite(ind.latestBarAgeDays) && Number.isFinite(computedAgeDays)
      ? Math.max(ind.latestBarAgeDays, computedAgeDays)
      : Number.POSITIVE_INFINITY;
  const futureAsOfBar = Number.isFinite(asOfEpoch) && Number.isFinite(nowUtcMs) && asOfEpoch > nowUtcMs + 86_400_000;
  const dataOk =
    !futureAsOfBar &&
    Number.isFinite(ind.barCount) &&
    ind.barCount >= 90 &&
    Number.isFinite(ind.pointValue) &&
    ind.pointValue > 0 &&
    (ind.feedPointValue === undefined || (Number.isFinite(ind.feedPointValue) && ind.feedPointValue > 0)) &&
    Number.isFinite(ind.lastClose) &&
    ind.lastClose > 0 &&
    ind.atr14 !== null &&
    Number.isFinite(ind.atr14) &&
    ind.atr14 > 0 &&
    (ind.avgDollarVolume20 === null || (Number.isFinite(ind.avgDollarVolume20) && ind.avgDollarVolume20 >= 0)) &&
    Number.isFinite(ind.latestBarAgeDays) &&
    ind.latestBarAgeDays >= 0 &&
    effectiveBarAgeDays <= effectiveMaxAgeDays;
  if (!dataOk) {
    add(
      'data_freshness',
      'Data Freshness & Completeness',
      'FAIL',
      `Data check failed: bars=${ind.barCount} (>=90), atr14=${ind.atr14}, ageDays=${effectiveBarAgeDays} (<=${effectiveMaxAgeDays}).`
    );
  } else {
    add('data_freshness', 'Data Freshness & Completeness', 'PASS', `Verified ${ind.barCount} bars ending ${ind.asOfDate} (age ${effectiveBarAgeDays}d).`);
  }

  const wfFinite =
    Number.isFinite(wf.embargoBars) &&
    Number.isFinite(wf.oosTrades) &&
    Number.isFinite(wf.oosSharpe) &&
    Number.isFinite(wf.oosProfitFactor) &&
    Number.isFinite(wf.oosRecentReturnPct) &&
    Number.isFinite(wf.overfitDecayRatio) &&
    Number.isFinite(wf.baselinePWin) &&
    wf.baselinePWin >= 0 &&
    wf.baselinePWin <= 1;

  // 4. Purged walk-forward embargo guarantee (no lookahead leakage)
  if (!wf.embargoSatisfied) {
    add('embargo_leak', 'Purged Walk-Forward Embargo', 'FAIL', `Embargo (${wf.embargoBars} bars) violates anti-leakage threshold.`);
  } else {
    add('embargo_leak', 'Purged Walk-Forward Embargo', 'PASS', `Strict ${wf.embargoBars}-bar purge gap enforced between IS and OOS.`);
  }

  // 5. Minimum OOS trade sample floor
  if (!(wf.oosTrades >= mandate.minOosTrades)) {
    sizeMultiplier *= 0.5;
    add('oos_sample', 'Out-of-Sample Sample Size', 'SHRINK', `Only ${wf.oosTrades} non-overlapping OOS trades (< ${mandate.minOosTrades}); size halved.`);
  } else {
    add('oos_sample', 'Out-of-Sample Sample Size', 'PASS', `${wf.oosTrades} non-overlapping OOS trades recorded (${wf.oosStartDate}..${wf.oosEndDate}).`);
  }

  // 6. Baseline OOS Expectancy, Profit Factor & Decay Guard
  const baselineWeak =
    !wfFinite ||
    !(wf.oosSharpe > 0) ||
    !(wf.oosProfitFactor > 1.0) ||
    !(wf.oosRecentReturnPct >= -15);
  if (!wfFinite) {
    add(
      'overfit_decay',
      'Walk-Forward Overfit & Decay Guard',
      'FAIL',
      'Non-finite walk-forward statistics detected; fail-closed veto.'
    );
  } else if (baselineWeak) {
    if (isExternal) {
      sizeMultiplier *= 0.5;
      add(
        'overfit_decay',
        'Walk-Forward Overfit & Decay Guard',
        'SHRINK',
        `Baseline rules weak (Sharpe=${wf.oosSharpe}, PF=${wf.oosProfitFactor}, recent=${wf.oosRecentReturnPct}%); external setup size halved.`
      );
    } else {
      add(
        'overfit_decay',
        'Walk-Forward Overfit & Decay Guard',
        'FAIL',
        `OOS Sharpe (${wf.oosSharpe}) <= 0, PF (${wf.oosProfitFactor}) <= 1.0, or recent decay (${wf.oosRecentReturnPct}%).`
      );
    }
  } else if (!(wf.overfitDecayRatio >= 0.45)) {
    sizeMultiplier *= 0.5;
    add(
      'overfit_decay',
      'Walk-Forward Overfit & Decay Guard',
      'SHRINK',
      `OOS/IS Sharpe decay ratio (${wf.overfitDecayRatio}) < 0.45; size halved.`
    );
  } else {
    add(
      'overfit_decay',
      'Walk-Forward Overfit & Decay Guard',
      'PASS',
      `OOS Sharpe=${wf.oosSharpe}, PF=${wf.oosProfitFactor}, recent OOS=${wf.oosRecentReturnPct}%.`
    );
  }

  // 7. Fail-closed mandate bounds + audit integrity + daily loss & cooloff circuit breaker
  const mandateFinite =
    Number.isFinite(mandate.capitalUsd) &&
    mandate.capitalUsd > 0 &&
    Number.isFinite(mandate.maxRiskPct) &&
    mandate.maxRiskPct > 0 &&
    mandate.maxRiskPct <= 100 &&
    Number.isFinite(mandate.maxDailyLossPct) &&
    mandate.maxDailyLossPct > 0 &&
    mandate.maxDailyLossPct <= 100 &&
    Number.isFinite(mandate.maxPositionPct) &&
    mandate.maxPositionPct > 0 &&
    mandate.maxPositionPct <= 100 &&
    Number.isFinite(mandate.maxLeverage) &&
    mandate.maxLeverage > 0 &&
    Number.isFinite(mandate.minRewardRisk) &&
    mandate.minRewardRisk > 0 &&
    Number.isFinite(mandate.minStopAtr) &&
    mandate.minStopAtr > 0 &&
    Number.isFinite(mandate.maxEntryGapPct) &&
    mandate.maxEntryGapPct > 0 &&
    Number.isFinite(mandate.maxAdvPct) &&
    mandate.maxAdvPct > 0 &&
    mandate.maxAdvPct <= 100 &&
    Number.isFinite(mandate.maxGapLossPct) &&
    mandate.maxGapLossPct > 0 &&
    mandate.maxGapLossPct <= 100 &&
    Number.isFinite(mandate.maxDataAgeDays) &&
    mandate.maxDataAgeDays > 0 &&
    Number.isFinite(mandate.gapAtr) &&
    mandate.gapAtr > 0 &&
    Number.isFinite(mandate.kellyFraction) &&
    mandate.kellyFraction > 0 &&
    mandate.kellyFraction <= 1 &&
    Number.isFinite(mandate.unpaidRiskHaircut) &&
    mandate.unpaidRiskHaircut > 0 &&
    mandate.unpaidRiskHaircut <= 1 &&
    Number.isFinite(mandate.minOosTrades) &&
    mandate.minOosTrades >= 0 &&
    Number.isFinite(mandate.humilityMargin) &&
    mandate.humilityMargin >= 0 &&
    mandate.humilityMargin < 1 &&
    Number.isInteger(mandate.cooloffLosses) &&
    mandate.cooloffLosses >= 1 &&
    Number.isFinite(mandate.cooloffHours) &&
    mandate.cooloffHours >= 0;

  const lossesFinite =
    Number.isFinite(cal.resolvedCount) &&
    cal.resolvedCount >= 0 &&
    Number.isFinite(cal.calibrationBias) &&
    Number.isFinite(cal.shrinkageFactor) &&
    cal.shrinkageFactor > 0 &&
    Number.isFinite(cal.todayRealizedLossPct) &&
    cal.todayRealizedLossPct >= 0 &&
    Number.isFinite(cal.todayFallbackLossR) &&
    cal.todayFallbackLossR >= 0 &&
    Number.isFinite(cal.consecutiveLosses) &&
    cal.consecutiveLosses >= 0;
  const todayLossPct = lossesFinite
    ? round4(cal.todayRealizedLossPct + cal.todayFallbackLossR * mandate.maxRiskPct)
    : Number.NaN;
  const dailyBreached = !lossesFinite || todayLossPct >= mandate.maxDailyLossPct;
  let cooloffBreached = false;
  let cooloffMissingTimestamp = false;
  let hoursSince = 0;
  if (lossesFinite && cal.consecutiveLosses >= mandate.cooloffLosses) {
    if (!cal.lastLossUtc) {
      cooloffBreached = true;
      cooloffMissingTimestamp = true;
    } else {
      hoursSince = (nowUtcMs - Date.parse(cal.lastLossUtc)) / 3_600_000;
      if (!Number.isFinite(hoursSince) || hoursSince <= mandate.cooloffHours) {
        cooloffBreached = true;
      }
    }
  }
  if (!mandateFinite) {
    add(
      'cooloff_streak',
      'Daily Loss & Cooloff Circuit Breaker',
      'FAIL',
      'Invalid or non-finite mandate risk parameter; fail-closed halt.'
    );
  } else if (!cal.ledgerChainValid) {
    add(
      'cooloff_streak',
      'Daily Loss & Cooloff Circuit Breaker',
      'FAIL',
      'Audit ledger hash-chain or SQLite integrity verification failed; fail-closed halt until repaired.'
    );
  } else if (dailyBreached) {
    add(
      'cooloff_streak',
      'Daily Loss & Cooloff Circuit Breaker',
      'FAIL',
      lossesFinite
        ? `Today realized loss ${todayLossPct}% meets or exceeds maxDailyLossPct (${mandate.maxDailyLossPct}%).`
        : 'Historical daily loss metric is non-finite; fail-closed circuit breaker triggered.'
    );
  } else if (cooloffBreached) {
    add(
      'cooloff_streak',
      'Daily Loss & Cooloff Circuit Breaker',
      'FAIL',
      cooloffMissingTimestamp || !Number.isFinite(hoursSince)
        ? `${cal.consecutiveLosses} consecutive losses recorded with missing/invalid lastLossUtc; fail-closed cooloff.`
        : `${cal.consecutiveLosses} consecutive resolved losses within ${Math.round(hoursSince * 10) / 10}h (cooloff ${mandate.cooloffHours}h).`
    );
  } else {
    add(
      'cooloff_streak',
      'Daily Loss & Cooloff Circuit Breaker',
      'PASS',
      `Daily loss ${todayLossPct}%/${mandate.maxDailyLossPct}%, consecutive losses ${cal.consecutiveLosses}/${mandate.cooloffLosses}.`
    );
  }

  // 8. Proposal decision check
  const activeTrade = proposal.decision === 'long' || proposal.decision === 'short';
  if (!activeTrade) {
    add('directional_thesis', 'Directional Proposal Check', 'FAIL', 'Proposal selected no trade.');
  } else {
    add('directional_thesis', 'Directional Proposal Check', 'PASS', `Proposed direction: ${proposal.decision}.`);
  }

  // 9. Thesis & explicit invalidation
  if (!isSubstantiveText(proposal.thesis) || !isSubstantiveText(proposal.invalidation)) {
    add('why_invalidation', 'Thesis & Invalidation Rule', 'FAIL', 'Missing or placeholder thesis/invalidation condition.');
  } else {
    add('why_invalidation', 'Thesis & Invalidation Rule', 'PASS', 'Thesis and invalidation supplied.');
  }

  // 10. Concise edge explanation (<= 5 sentences)
  const edgeTrim = proposal.edge.trim();
  if (!isSubstantiveText(edgeTrim) || sentenceCount(edgeTrim) > 5) {
    add('edge_concise', 'Concise Edge Explanation', 'FAIL', 'Substantive edge explanation (<= 5 sentences) is required.');
  } else {
    add('edge_concise', 'Concise Edge Explanation', 'PASS', 'Edge stated concisely within 5 sentences.');
  }

  // 11. Adverse selection counterparty check
  const otherLow = stripInvisibleChars(proposal.otherSide).replace(/\s+/g, ' ').trim().toLowerCase();
  if (!isSubstantiveText(proposal.otherSide) || otherLow.includes('someone who knows more') || otherLow.includes('informed insider')) {
    add('adverse_selection', 'Adverse Selection Check', 'FAIL', 'Counterparty rationale missing/placeholder or indicates adverse information asymmetry.');
  } else {
    add('adverse_selection', 'Adverse Selection Check', 'PASS', 'Counterparty flow rationale stated.');
  }

  // 12. Baseline signal alignment
  if (!activeTrade) {
    add('system_agreement', 'Deterministic Signal Alignment', 'PASS', 'Signal alignment skipped (proposal selected no trade).');
  } else if (wf.activeSignalNow !== 'flat' && wf.activeSignalNow !== proposal.decision) {
    if (isExternal) {
      sizeMultiplier *= 0.5;
      add(
        'system_agreement',
        'Deterministic Signal Alignment',
        'SHRINK',
        `Baseline rule (${wf.activeSignalNow}) diverges from external ${proposal.decision}; size halved.`
      );
    } else {
      add(
        'system_agreement',
        'Deterministic Signal Alignment',
        'FAIL',
        `Walk-forward rule signal (${wf.activeSignalNow}) opposes proposed ${proposal.decision}.`
      );
    }
  } else if (wf.activeSignalNow === 'flat') {
    sizeMultiplier *= 0.5;
    add(
      'system_agreement',
      'Deterministic Signal Alignment',
      'SHRINK',
      'Walk-forward signal is currently flat; discretionary setup receives half size.'
    );
  } else {
    add('system_agreement', 'Deterministic Signal Alignment', 'PASS', `Signal aligns (${wf.activeSignalNow}).`);
  }

  const rawEntry = proposal.entry !== null && Number.isFinite(proposal.entry) && proposal.entry > 0 ? roundPriceAdaptive(proposal.entry) : null;
  const entry = rawEntry !== null && Number.isFinite(rawEntry) && rawEntry > 0 ? rawEntry : null;
  const rawStop = proposal.stop !== null && Number.isFinite(proposal.stop) && proposal.stop > 0 ? roundPriceAdaptive(proposal.stop) : null;
  const stop = rawStop !== null && Number.isFinite(rawStop) && rawStop > 0 ? rawStop : null;
  const dirSign = proposal.decision === 'long' ? 1 : -1;

  const levelsValid =
    entry !== null &&
    stop !== null &&
    entry !== stop &&
    Number.isFinite(entry - stop) &&
    ((proposal.decision === 'long' && stop < entry) || (proposal.decision === 'short' && stop > entry));

  const riskPerUnit = levelsValid ? Math.abs(entry - stop) : 0;

  // Unified primary target (target1) matches EV calculation AND ledger resolution; external proposals must explicitly supply target
  const rawT1 =
    proposal.target !== null && Number.isFinite(proposal.target) && proposal.target > 0
      ? proposal.target
      : !isExternal && levelsValid
        ? entry + dirSign * 2.0 * riskPerUnit
        : null;
  const roundedT1 =
    levelsValid &&
    rawT1 !== null &&
    Number.isFinite(rawT1) &&
    rawT1 > 0 &&
    ((proposal.decision === 'long' && rawT1 > entry) || (proposal.decision === 'short' && rawT1 < entry))
      ? roundPriceAdaptive(rawT1)
      : null;
  const target1 = roundedT1 !== null && Number.isFinite(roundedT1) && roundedT1 > 0 ? roundedT1 : null;
  let target2: number | null = null;
  if (levelsValid && target1 !== null) {
    const rawT2 = roundPriceAdaptive(entry + dirSign * 3.0 * riskPerUnit);
    if (Number.isFinite(rawT2) && rawT2 > 0) {
      if (proposal.decision === 'long' && rawT2 > target1) {
        target2 = rawT2;
      } else if (proposal.decision === 'short' && rawT2 < target1) {
        target2 = rawT2;
      }
    }
  }

  const atr = ind.atr14 ?? Math.max(ind.lastClose * 0.015, 1e-6);

  // 13. Entry gap cap vs last close
  if (!activeTrade) {
    add('entry_gap', 'Max Entry Distance From Close', 'PASS', 'Entry distance check skipped (proposal selected no trade).');
  } else {
    const entryGapPct = entry !== null ? Math.abs(entry / ind.lastClose - 1) * 100 : Number.POSITIVE_INFINITY;
    if (entry === null) {
      add('entry_gap', 'Max Entry Distance From Close', 'FAIL', 'Entry level missing or invalid (<= 0).');
    } else if (!(entryGapPct <= mandate.maxEntryGapPct)) {
      add('entry_gap', 'Max Entry Distance From Close', 'FAIL', `Entry gap ${round4(entryGapPct)}% exceeds ${mandate.maxEntryGapPct}%.`);
    } else {
      add('entry_gap', 'Max Entry Distance From Close', 'PASS', `Entry within ${round4(entryGapPct)}% of last close.`);
    }
  }

  // 14. Anti-chase check (<= 1 ATR from last close)
  if (!activeTrade) {
    add('no_chase', 'Anti-Chase ATR Proximity', 'PASS', 'Anti-chase check skipped (proposal selected no trade).');
  } else if (entry === null || !(atr > 0)) {
    add('no_chase', 'Anti-Chase ATR Proximity', 'FAIL', 'Entry or ATR14 unavailable/invalid; cannot verify chase proximity.');
  } else {
    const chaseAtr = Math.abs(entry - ind.lastClose) / atr;
    if (!(chaseAtr <= 1.0)) {
      add('no_chase', 'Anti-Chase ATR Proximity', 'FAIL', `Entry is ${round4(chaseAtr)} ATR away from last close (> 1.0 ATR).`);
    } else {
      add('no_chase', 'Anti-Chase ATR Proximity', 'PASS', `Entry proximity ${round4(chaseAtr)} ATR.`);
    }
  }

  // 15. Stop outside normal market noise (>= minStopAtr * ATR14)
  const stopInAtr = levelsValid && atr > 0 ? riskPerUnit / atr : 0;
  if (!activeTrade) {
    add('stop_noise', 'Minimum Volatility Stop Distance', 'PASS', 'Stop noise check skipped (proposal selected no trade).');
  } else if (!levelsValid || !(stopInAtr >= mandate.minStopAtr)) {
    add('stop_noise', 'Minimum Volatility Stop Distance', 'FAIL', `Stop distance ${round4(stopInAtr)} ATR < ${mandate.minStopAtr} ATR.`);
  } else {
    add('stop_noise', 'Minimum Volatility Stop Distance', 'PASS', `Stop sits ${round4(stopInAtr)} ATR from entry.`);
  }

  // 16. Minimum & realistic reward:risk ratio on primary target (target1)
  const rewardRisk =
    levelsValid && target1 !== null && riskPerUnit > 0 ? Math.abs(target1 - entry) / riskPerUnit : 0;
  if (!activeTrade) {
    add('min_rr', 'Minimum Reward:Risk Gate', 'PASS', 'Reward:Risk check skipped (proposal selected no trade).');
  } else if (!levelsValid || target1 === null || !Number.isFinite(rewardRisk) || !(rewardRisk >= mandate.minRewardRisk) || rewardRisk > 25) {
    add(
      'min_rr',
      'Minimum Reward:Risk Gate',
      'FAIL',
      rewardRisk > 25
        ? `Target Reward:Risk (${Number.isFinite(rewardRisk) ? `${round4(rewardRisk)}R` : 'Infinity'}) exceeds 25R ceiling.`
        : `Reward:Risk (${round4(rewardRisk)}R) below ${mandate.minRewardRisk}R.`
    );
  } else {
    add('min_rr', 'Minimum Reward:Risk Gate', 'PASS', `Primary target Reward:Risk ${round4(rewardRisk)}R.`);
  }

  // 17. Calibrated probability + Positive Expected Value on primary target1 after barrier & humility adjustment
  const effectiveEvRewardRisk = Number.isFinite(rewardRisk) ? Math.min(rewardRisk, 10) : 0;
  const pRaw =
    proposal.pWin !== null && Number.isFinite(proposal.pWin)
      ? Math.max(0.01, Math.min(0.95, proposal.pWin))
      : wfFinite
        ? wf.baselinePWin
        : 0.25;
  // Smoothly interpolate empirical anchor weight over OOS trades; apply 2.0R->extended-R barrier scaling symmetrically once
  const empWeight = wfFinite ? Math.min(1, Math.max(0, wf.oosTrades) / Math.max(1, mandate.minOosTrades)) : 0;
  const wfBase = wfFinite ? wf.baselinePWin : 0.25;
  const barrierScale2R = effectiveEvRewardRisk > 2 ? 3 / (effectiveEvRewardRisk + 1) : 1;
  const priorBaseline = 0.25 + empWeight * (wfBase - 0.25);
  const priorAnchored = 0.5 * pRaw + 0.5 * priorBaseline;
  // Penalize only overconfidence once >= 5 resolved verdicts exist, damped by n / (n + 10) to avoid early-loss deadlock or streak inflation
  const nResolved = Number.isFinite(cal.resolvedCount) ? Math.max(0, cal.resolvedCount) : 0;
  const biasPenalty =
    nResolved >= 5 && Number.isFinite(cal.calibrationBias)
      ? Math.max(0, cal.calibrationBias) * (nResolved / (nResolved + 10))
      : 0;
  const shrinkSafe =
    Number.isFinite(cal.shrinkageFactor) && cal.shrinkageFactor > 0
      ? Math.min(1.0, Math.max(0.7, cal.shrinkageFactor))
      : 0.7;
  // Do not impose a positive probability floor after penalties/humility; apply Brownian barrier scaling to calibrated target1 pWin
  const rawCal = Math.max(0, Math.min(0.95, (priorAnchored - biasPenalty) * shrinkSafe * barrierScale2R));
  const pCalibrated = round4(rawCal);
  const pEffective = Math.max(0, pCalibrated - mandate.humilityMargin * barrierScale2R);
  const evR =
    Number.isFinite(rewardRisk) && rewardRisk > 0
      ? round4(pEffective * effectiveEvRewardRisk - (1 - pEffective) * 1.0)
      : -1;

  if (!activeTrade) {
    add('positive_ev', 'Calibrated Expected Value After Humility', 'PASS', 'EV calibration skipped (proposal selected no trade).');
  } else if (!(evR > 0)) {
    add(
      'positive_ev',
      'Calibrated Expected Value After Humility',
      'FAIL',
      `Net EV after ${mandate.humilityMargin * 100}% humility margin & Brier calibration is ${evR}R <= 0.`
    );
  } else {
    add(
      'positive_ev',
      'Calibrated Expected Value After Humility',
      'PASS',
      `Calibrated pWin=${pCalibrated}, humility EV=+${evR}R (shrinkage=${shrinkSafe}).`
    );
  }

  // 18. Unpaid risks + Macro horizon + CME maintenance window for FUTURES
  const extraMacro =
    ind.assetClass === 'FUTURES' && macro.cmeMaintenanceActive
      ? ['CME Futures settlement/maintenance halt active']
      : [];
  const mergedUnpaid = Array.from(
    new Set([...macro.unpaidMacroRisks, ...extraMacro, ...proposal.unpaidRisks.filter((s) => s.trim().length > 0)])
  );
  if (mergedUnpaid.length > 0) {
    sizeMultiplier *= mandate.unpaidRiskHaircut;
    add(
      'macro_unpaid',
      'Macro Horizon & Unpaid Event Haircut',
      'SHRINK',
      `Detected ${mergedUnpaid.length} unpaid event risk(s) (${mergedUnpaid.slice(0, 2).join('; ')}); size halved.`
    );
  } else {
    add('macro_unpaid', 'Macro Horizon & Unpaid Event Haircut', 'PASS', 'No immediate FOMC/CPI/NFP, CME halt, or unpriced event inside 72h horizon.');
  }

  // 19. Quarter-Kelly + pointValue Contract Risk Cap + Spot/Leverage Cap + 20-Day ADV Liquidity Cap
  const fullKelly =
    effectiveEvRewardRisk > 0
      ? Math.max(0, (pEffective * effectiveEvRewardRisk - (1 - pEffective)) / effectiveEvRewardRisk)
      : 0;
  const appliedKellyPct = Math.min(mandate.maxRiskPct, fullKelly * mandate.kellyFraction * 100);
  const riskPerContractUsd = riskPerUnit * pointValue;
  const notionalPerContractUsd = entry !== null ? entry * pointValue : 0;

  let qty = 0;
  if (appliedKellyPct > 0 && riskPerContractUsd > 0) {
    const targetRiskUsd = ((mandate.capitalUsd * appliedKellyPct) / 100) * sizeMultiplier;
    qty = targetRiskUsd / riskPerContractUsd;
  }

  let posUsd = qty * notionalPerContractUsd;
  const isLeveragedAsset =
    ind.assetClass === 'FUTURES' || ind.assetClass === 'FX_METAL' || ind.assetClass === 'CRYPTO_PERP';
  const maxNotionalUsd = isLeveragedAsset
    ? mandate.capitalUsd * mandate.maxLeverage
    : (mandate.capitalUsd * mandate.maxPositionPct) / 100;
  let notionalCapped = false;
  if (posUsd > maxNotionalUsd && notionalPerContractUsd > 0) {
    const ratio = maxNotionalUsd / posUsd;
    sizeMultiplier *= ratio;
    qty = maxNotionalUsd / notionalPerContractUsd;
    posUsd = maxNotionalUsd;
    notionalCapped = true;
  }

  if (ind.avgDollarVolume20 !== null && Number.isFinite(ind.avgDollarVolume20) && ind.avgDollarVolume20 > 0) {
    const feedScale = ind.feedPointValue && ind.feedPointValue > pointValue ? pointValue / ind.feedPointValue : 1;
    const effectiveAdvUsd = ind.avgDollarVolume20 * feedScale;
    const maxAdvUsd = (effectiveAdvUsd * mandate.maxAdvPct) / 100;
    if (posUsd > maxAdvUsd && notionalPerContractUsd > 0) {
      sizeMultiplier *= maxAdvUsd / posUsd;
      qty = maxAdvUsd / notionalPerContractUsd;
      posUsd = maxAdvUsd;
      add(
        'liquidity_adv',
        '20-Day Average Dollar Volume & Exposure Cap',
        'SHRINK',
        `Position capped to ${mandate.maxAdvPct}% of 20d ADV ($${Math.round(maxAdvUsd).toLocaleString('en-US')}, multiplier x${pointValue}).`
      );
    } else if (notionalCapped) {
      add(
        'liquidity_adv',
        '20-Day Average Dollar Volume & Exposure Cap',
        'SHRINK',
        isLeveragedAsset
          ? `Leveraged notional capped at ${mandate.maxLeverage}x equity ($${Math.round(maxNotionalUsd).toLocaleString('en-US')}, x${pointValue}).`
          : `Position capped at ${mandate.maxPositionPct}% equity ($${Math.round(maxNotionalUsd).toLocaleString('en-US')}).`
      );
    } else {
      add(
        'liquidity_adv',
        '20-Day Average Dollar Volume & Exposure Cap',
        'PASS',
        `Exposure below ceiling and ${mandate.maxAdvPct}% of 20d ADV (multiplier x${pointValue}).`
      );
    }
  } else if (ind.avgDollarVolume20 === 0 && ind.assetClass !== 'FX_METAL') {
    sizeMultiplier = 0;
    qty = 0;
    posUsd = 0;
    add(
      'liquidity_adv',
      '20-Day Average Dollar Volume & Exposure Cap',
      'FAIL',
      'Zero 20-day average dollar volume (halted or illiquid); trade rejected.'
    );
  } else {
    sizeMultiplier *= 0.5;
    qty *= 0.5;
    posUsd = qty * notionalPerContractUsd;
    const fxNote = ind.assetClass === 'FX_METAL' ? ' (Yahoo FX feed omits interbank volume)' : '';
    add('liquidity_adv', '20-Day Average Dollar Volume & Exposure Cap', 'SHRINK', `Missing dollar volume history${fxNote}; size halved.`);
  }

  // 20. 2-ATR Gap Tail Loss Survival (whole contracts for FUTURES, 4-decimal precision for spot/FX; FAIL if rounded qty <= 0)
  const gapLossPerContractUsd = (riskPerUnit + mandate.gapAtr * atr) * pointValue;
  const maxGapLossUsd = (mandate.capitalUsd * mandate.maxGapLossPct) / 100;
  let gapShrunk = false;
  if (qty * gapLossPerContractUsd > maxGapLossUsd && gapLossPerContractUsd > 0) {
    sizeMultiplier *= maxGapLossUsd / (qty * gapLossPerContractUsd);
    qty = maxGapLossUsd / gapLossPerContractUsd;
    gapShrunk = true;
  }
  const preFloorQty = qty;
  let floorShrunk = false;
  if (ind.assetClass === 'FUTURES') {
    qty = Math.floor(qty);
    if (qty > 0 && preFloorQty > qty && qty / preFloorQty < 0.99) {
      sizeMultiplier *= qty / preFloorQty;
      floorShrunk = true;
    }
  } else {
    qty = floor4(qty);
    if (qty > 0 && preFloorQty > qty && qty / preFloorQty < 0.99) {
      sizeMultiplier *= qty / preFloorQty;
      floorShrunk = true;
    }
  }
  posUsd = round4(qty * notionalPerContractUsd);
  const roundedQtyValid = Number.isFinite(qty) && qty > 0;

  if (hardVeto && !roundedQtyValid) {
    add('gap_tail', '2-ATR Gap Tail Survival Limit', 'PASS', 'Position sizing skipped due to prior hard-veto law failure.');
  } else if (!roundedQtyValid && !hardVeto) {
    add(
      'gap_tail',
      '2-ATR Gap Tail Survival Limit',
      'FAIL',
      `Account risk/margin budget insufficient for minimum tradable unit (risk/unit=$${Math.round(riskPerContractUsd)}, multiplier x${pointValue}).`
    );
  } else if (gapShrunk || floorShrunk) {
    add(
      'gap_tail',
      '2-ATR Gap Tail Survival Limit',
      'SHRINK',
      floorShrunk && !gapShrunk
        ? ind.assetClass === 'FUTURES'
          ? `Futures whole-contract rounding reduced allocation from ${round4(preFloorQty)} to ${qty} contracts (x${pointValue}).`
          : `4-decimal unit rounding reduced allocation from ${preFloorQty.toFixed(6)} to ${qty} units (x${pointValue}).`
        : `Size reduced so ${mandate.gapAtr}-ATR gap past stop loses <= ${mandate.maxGapLossPct}% equity (x${pointValue}).`
    );
  } else {
    add('gap_tail', '2-ATR Gap Tail Survival Limit', 'PASS', `Survives ${mandate.gapAtr}-ATR gap within ${mandate.maxGapLossPct}% equity budget (x${pointValue}).`);
  }

  const finalDecision: 'long' | 'short' | 'no trade' = hardVeto || !roundedQtyValid ? 'no trade' : (proposal.decision as 'long' | 'short');
  const verdict: VerdictDecision =
    hardVeto || finalDecision === 'no trade'
      ? 'NO-GO'
      : sizeMultiplier < 0.99 || laws.some((l) => l.status === 'SHRINK')
        ? 'GO SMALLER'
        : 'GO';

  const sizing: ComputedPositionSizing | null =
    verdict === 'NO-GO' || entry === null
      ? null
      : {
          pointValue,
          riskUsd: round4(qty * riskPerContractUsd),
          riskPctCapital: round4(((qty * riskPerContractUsd) / mandate.capitalUsd) * 100),
          riskPerUnit: roundPriceAdaptive(riskPerUnit),
          riskPerContractUsd: round4(riskPerContractUsd),
          quantity: round4(qty),
          positionUsd: posUsd,
          positionPctCapital: round4((posUsd / mandate.capitalUsd) * 100),
          rewardRisk: round4(rewardRisk),
          stopInAtr: round4(stopInAtr),
          entryVsLastPct: round4(((entry / ind.lastClose) - 1) * 100),
          kellyFullFraction: round4(fullKelly),
          kellyAppliedFraction: round4(appliedKellyPct / 100),
          sizeMultiplierApplied: round4(sizeMultiplier)
        };

  return {
    verdict,
    decision: finalDecision,
    entry,
    stop,
    target1,
    target2,
    pWinCalibrated: pCalibrated,
    expectedValueR: evR,
    sizing,
    laws,
    allUnpaidRisks: mergedUnpaid
  };
}
