import { randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { formatOnlineLlmDisabledError, generateProposal, isOnlineLlmDisabled } from './adversarial.js';
import { buildVerifiedFactPack, EvidenceIndexer, estimateTokens } from './evidence.js';
import { applyDeterministicLaws, checkKillSwitchActive, DEFAULT_MANDATE } from './laws.js';
import { getSafeDataDir, QuantLedger } from './ledger.js';
import { evaluateMacroEnvironment } from './macro.js';
import { computeIndicators, fetchDailyBars, inferAssetClass, normalizeAndDedupeBars } from './market-data.js';
import { generatePineScript } from './pine.js';
import { redactSecretsString } from './redactor.js';
import { renderMarkdownReport } from './report.js';
import type { LookupFn } from './ssrf.js';
import type {
  CalibrationSummary,
  EvidenceDoc,
  FinalVerdict,
  LlmProvider,
  OhlcvBar,
  ProposalBrief,
  RuleMandate,
  WalkForwardConfig
} from './types.js';
import { runPurgedWalkForward } from './walkforward.js';

export interface BasePipelineOptions {
  symbol: string;
  days?: number;
  mandate?: Partial<RuleMandate>;
  walkForward?: Partial<WalkForwardConfig>;
  walkForwardPrecomputed?: ReturnType<typeof runPurgedWalkForward>;
  calibrationPrecomputed?: CalibrationSummary;
  evidenceDocs?: EvidenceDoc[];
  barsOverride?: OhlcvBar[];
  sourceOverride?: string;
  nowUtcMs?: number;
  timeoutMs?: number;
  ledger?: QuantLedger;
  dbPath?: string;
  persist?: boolean;
  fetchImpl?: typeof fetch;
  lookupFn?: LookupFn;
}

function validateMandate(mandate: RuleMandate): void {
  const positiveFields: Array<keyof RuleMandate> = [
    'capitalUsd',
    'maxRiskPct',
    'maxPositionPct',
    'maxLeverage',
    'minRewardRisk',
    'minStopAtr',
    'maxEntryGapPct',
    'maxDailyLossPct',
    'maxAdvPct',
    'gapAtr',
    'maxGapLossPct',
    'maxDataAgeDays',
    'kellyFraction',
    'unpaidRiskHaircut',
    'cooloffLosses'
  ];
  for (const field of positiveFields) {
    const val = mandate[field] as number;
    if (!Number.isFinite(val) || val <= 0) {
      throw new Error(`Invalid mandate.${field}: must be a finite positive number.`);
    }
  }
  const pctFields: Array<keyof RuleMandate> = ['maxRiskPct', 'maxPositionPct', 'maxDailyLossPct', 'maxAdvPct', 'maxGapLossPct'];
  for (const field of pctFields) {
    if ((mandate[field] as number) > 100) {
      throw new Error(`Invalid mandate.${field}: percentage must be <= 100.`);
    }
  }
  if (mandate.kellyFraction > 1 || mandate.unpaidRiskHaircut > 1) {
    throw new Error('Invalid mandate: kellyFraction and unpaidRiskHaircut must be in (0, 1].');
  }
  if (!Number.isInteger(mandate.cooloffLosses)) {
    throw new Error('Invalid mandate.cooloffLosses: must be a positive integer.');
  }
  if (!Number.isFinite(mandate.minOosTrades) || mandate.minOosTrades < 0) {
    throw new Error('Invalid mandate.minOosTrades: must be a finite non-negative number.');
  }
  if (!Number.isFinite(mandate.humilityMargin) || mandate.humilityMargin < 0 || mandate.humilityMargin >= 1) {
    throw new Error('Invalid mandate.humilityMargin: must be in [0, 1).');
  }
  if (!Number.isFinite(mandate.cooloffHours) || mandate.cooloffHours < 0) {
    throw new Error('Invalid mandate.cooloffHours: must be finite and non-negative.');
  }
}

export interface AnalyzeAssetOptions extends BasePipelineOptions {
  provider?: Exclude<LlmProvider, 'external'>;
  model?: string;
  apiKey?: string;
}

export interface AuditProposalOptions extends BasePipelineOptions {
  decision: 'long' | 'short' | 'no trade';
  entry: number | null;
  stop: number | null;
  target: number | null;
  pWin?: number | null;
  thesis: string;
  edge: string;
  otherSide: string;
  invalidation: string;
  paidRisks?: string[];
  unpaidRisks?: string[];
  sourceAgent?: string;
}

export interface WatchlistScanOptions extends Omit<AnalyzeAssetOptions, 'symbol' | 'barsOverride'> {
  symbols: string[];
  barsMapOverride?: Record<string, OhlcvBar[]>;
  timeoutMs?: number;
}

export interface WatchlistScanResult {
  scanned: number;
  preGatedSkipped: number;
  results: FinalVerdict[];
  errors: Array<{ symbol: string; error: string }>;
  totalInputTokens: number;
  totalOutputTokens: number;
  totalEstimatedCostUsd: number;
}

export interface BenchmarkAssetResult {
  symbol: string;
  verdict: FinalVerdict['verdict'];
  decision: FinalVerdict['decision'];
  oosTrades: number;
  embargoBars: number;
  compactBytes: number;
  compactEstimatedTokens: number;
  rawCorpusBytes: number;
  rawCorpusEstimatedTokens: number;
  llmTokens: number;
}

export interface BenchmarkReport {
  passed: boolean;
  timestampUtc: string;
  elapsedMs: number;
  ledgerChainValid: boolean;
  assets: BenchmarkAssetResult[];
}

function buildBuiltinEvidenceDocs(
  symbol: string,
  indicators: ReturnType<typeof computeIndicators>,
  bestStrategy: ReturnType<typeof runPurgedWalkForward>['best'],
  macro: ReturnType<typeof evaluateMacroEnvironment>,
  calibration: CalibrationSummary
): EvidenceDoc[] {
  return [
    {
      id: `${symbol.toLowerCase()}-technicals`,
      source: 'market-data',
      title: `${symbol} Technical Regime Snapshot`,
      publishedAt: indicators.asOfDate,
      text: `${symbol} (${indicators.assetClass}, x${indicators.pointValue}) closed at ${indicators.lastClose} on ${indicators.asOfDate}; SMA20=${indicators.sma20 ?? 'n/a'}, SMA50=${indicators.sma50 ?? 'n/a'}, SMA200=${indicators.sma200 ?? 'n/a'}, RSI14=${indicators.rsi14 ?? 'n/a'}, ATR14=${indicators.atr14 ?? 'n/a'} (${indicators.atrPct ?? 'n/a'}%), 20d avg dollar volume=$${indicators.avgDollarVolume20 ?? 'n/a'}.`
    },
    {
      id: `${symbol.toLowerCase()}-walkforward`,
      source: 'walk-forward',
      title: `${symbol} Purged Walk-Forward Baseline (${bestStrategy.strategy})`,
      publishedAt: bestStrategy.oosEndDate ?? indicators.asOfDate,
      text: `Strategy ${bestStrategy.strategy} tested with ${bestStrategy.embargoBars}-bar embargo (satisfied=${bestStrategy.embargoSatisfied}). OOS across ${bestStrategy.oosTrades} trades: win rate ${(bestStrategy.oosWinRate * 100).toFixed(1)}%, profit factor ${bestStrategy.oosProfitFactor}, Sharpe ${bestStrategy.oosSharpe}, max drawdown ${bestStrategy.oosMaxDrawdownPct}%, overfit decay ${bestStrategy.overfitDecayRatio}, current signal=${bestStrategy.activeSignalNow}.`
    },
    {
      id: `${symbol.toLowerCase()}-macro`,
      source: 'macro-calendar',
      title: 'US Macro Release & Calendar Check',
      publishedAt: macro.checkedUtc,
      text: `US/EU DST mismatch=${macro.usEuDstMismatchActive}${macro.dstNotice ? ` (${macro.dstNotice})` : ''}. CME maintenance=${macro.cmeMaintenanceActive}. Upcoming high-risk windows: ${macro.unpaidMacroRisks.length > 0 ? macro.unpaidMacroRisks.join('; ') : 'none within 72h'}.`
    },
    {
      id: `${symbol.toLowerCase()}-calibration`,
      source: 'brier-ledger',
      title: 'Historical Prediction Calibration State',
      publishedAt: macro.checkedUtc,
      text: `Recorded verdicts=${calibration.totalVerdicts}, resolved=${calibration.resolvedCount}, Brier=${calibration.brierScore ?? 'n/a'}, shrinkage=${calibration.shrinkageFactor}, consecutiveLosses=${calibration.consecutiveLosses}, todayLossR=${calibration.todayRealizedLossR}, chainValid=${calibration.ledgerChainValid}.`
    }
  ];
}

/** Shared context preparation & deterministic 20-law enforcement pipeline. */
async function runDeterministicPipeline(
  options: BasePipelineOptions,
  proposalProvider: (factpack: ReturnType<typeof buildVerifiedFactPack>) => Promise<ProposalBrief>
): Promise<FinalVerdict> {
  if (options.nowUtcMs !== undefined && (!Number.isFinite(options.nowUtcMs) || Math.abs(options.nowUtcMs) > 8.64e15)) {
    throw new Error(`Invalid nowUtcMs timestamp (${options.nowUtcMs}): must be a finite epoch millisecond value within valid JS Date bounds.`);
  }
  const nowUtcMs = options.nowUtcMs ?? Date.now();
  const createdUtc = new Date(nowUtcMs).toISOString().replace('.000Z', 'Z');
  const fullMandate: RuleMandate = { ...DEFAULT_MANDATE, ...(options.mandate ?? {}) };
  validateMandate(fullMandate);
  if (options.barsOverride && !options.ledger && !options.dbPath && options.persist === true) {
    throw new Error('Cannot persist verdicts from synthetic barsOverride without an explicit isolated ledger or dbPath.');
  }
  const effectivePersist =
    options.barsOverride && !options.ledger && !options.dbPath ? false : options.persist !== false;
  const info = inferAssetClass(options.symbol);

  let source = options.sourceOverride ?? 'override';
  let bars = options.barsOverride;
  let resolvedSymbol = info.symbol;
  let assetClass = info.assetClass;
  let pointValue = info.pointValue;
  const feedPointValue = info.feedPointValue;

  if (!bars) {
    const fetched = await fetchDailyBars(info.symbol, {
      days: options.days ?? 400,
      nowUtcMs,
      timeoutMs: options.timeoutMs,
      fetchImpl: options.fetchImpl,
      lookupFn: options.lookupFn
    });
    bars = fetched.bars;
    source = fetched.source;
    resolvedSymbol = fetched.symbol;
    assetClass = fetched.assetClass;
    pointValue = fetched.pointValue;
  }

  const indicators = computeIndicators(resolvedSymbol, assetClass, source, bars, nowUtcMs, pointValue, feedPointValue);
  const wf = options.walkForwardPrecomputed ?? runPurgedWalkForward(bars, options.walkForward, assetClass);
  const macro = evaluateMacroEnvironment(nowUtcMs, 14);

  // Even when effectivePersist === false, still read existing on-disk ledger calibration/cooloff/daily-loss unless explicitly ':memory:'
  const candidateDbPath = options.dbPath ?? join(getSafeDataDir(), 'ledger.sqlite');
  const readLedgerPath =
    effectivePersist
      ? options.dbPath
      : candidateDbPath !== ':memory:' && existsSync(candidateDbPath)
        ? candidateDbPath
        : ':memory:';

  const ownLedger =
    options.calibrationPrecomputed && !effectivePersist
      ? null
      : (options.ledger ??
        new QuantLedger({
          dbPath: readLedgerPath,
          readOnly: !effectivePersist && readLedgerPath !== ':memory:'
        }));

  try {
    const historicalCalibration = options.calibrationPrecomputed ?? ownLedger!.getCalibrationSummary(nowUtcMs);
    const corpus: EvidenceDoc[] = [
      ...buildBuiltinEvidenceDocs(resolvedSymbol, indicators, wf.best, macro, historicalCalibration),
      ...(options.evidenceDocs ?? [])
    ];
    const indexer = new EvidenceIndexer();
    indexer.index(corpus);
    const evidenceSnippets = indexer.retrieveTop(
      `${resolvedSymbol} ${wf.best.strategy} ${wf.best.activeSignalNow} macro drawdown embargo`,
      4,
      340
    );

    const factpack = buildVerifiedFactPack({
      indicators,
      bestStrategy: wf.best,
      allStrategies: wf.all,
      macro,
      evidenceSnippets,
      historicalCalibration,
      nowUtc: createdUtc
    });

    const proposal = await proposalProvider(factpack);
    const lawResult = applyDeterministicLaws(factpack, proposal, fullMandate, nowUtcMs);

    const baseVerdict: Omit<FinalVerdict, 'pineScript' | 'markdownReport'> = {
      id: `sq-${randomUUID().slice(0, 12)}`,
      createdUtc,
      symbol: resolvedSymbol,
      verdict: lawResult.verdict,
      decision: lawResult.decision,
      entry: lawResult.entry,
      stop: lawResult.stop,
      target1: lawResult.target1,
      target2: lawResult.target2,
      pWinRaw: proposal.pWin,
      pWinCalibrated: lawResult.pWinCalibrated,
      expectedValueR: lawResult.expectedValueR,
      sizing: lawResult.sizing,
      laws: lawResult.laws,
      allUnpaidRisks: lawResult.allUnpaidRisks,
      proposal,
      factpack
    };

    const pineScript = generatePineScript(baseVerdict);
    const partialForReport: Omit<FinalVerdict, 'markdownReport'> = {
      ...baseVerdict,
      pineScript
    };
    const markdownReport = renderMarkdownReport(partialForReport);
    const finalVerdict: FinalVerdict = {
      ...partialForReport,
      markdownReport
    };

    if (effectivePersist && ownLedger) {
      ownLedger.recordVerdict(finalVerdict);
    }

    return finalVerdict;
  } finally {
    if (!options.ledger && ownLedger) {
      ownLedger.close();
    }
  }
}

/** Runs the full deterministic + optional single-pass LLM audit pipeline for a single asset. */
export async function analyzeAsset(options: AnalyzeAssetOptions): Promise<FinalVerdict> {
  if ((options.provider ?? 'offline') !== 'offline' && isOnlineLlmDisabled()) {
    throw new Error(formatOnlineLlmDisabledError());
  }
  return runDeterministicPipeline(options, (factpack) =>
    generateProposal(factpack, {
      provider: options.provider ?? 'offline',
      model: options.model,
      apiKey: options.apiKey,
      minOosTrades: options.mandate?.minOosTrades ?? DEFAULT_MANDATE.minOosTrades,
      timeoutMs: options.timeoutMs,
      fetchImpl: options.fetchImpl,
      lookupFn: options.lookupFn
    })
  );
}

/**
 * Audits an arbitrary trade proposal submitted by an external AI agent or strategy script
 * against real market data, macro schedule, Brier calibration, and all 20 deterministic risk laws.
 */
export async function auditProposal(options: AuditProposalOptions): Promise<FinalVerdict> {
  if (
    options.pWin !== undefined &&
    options.pWin !== null &&
    (!Number.isFinite(options.pWin) || options.pWin < 0 || options.pWin > 1)
  ) {
    throw new Error(`Invalid pWin (${options.pWin}): must be a finite number in [0, 1] or null.`);
  }
  return runDeterministicPipeline(options, async (factpack) => ({
    mode: 'external',
    model: redactSecretsString(options.sourceAgent?.trim() || 'external-agent'),
    decision: options.decision,
    entry: options.entry,
    stop: options.stop,
    target: options.target,
    pWin: options.pWin ?? factpack.bestStrategy.baselinePWin,
    thesis: redactSecretsString(options.thesis),
    edge: redactSecretsString(options.edge),
    otherSide: redactSecretsString(options.otherSide),
    invalidation: redactSecretsString(options.invalidation),
    paidRisks: (options.paidRisks ?? []).map(redactSecretsString),
    unpaidRisks: (options.unpaidRisks ?? []).map(redactSecretsString),
    inputTokens: 0,
    outputTokens: 0,
    estimatedCostUsd: 0
  }));
}

/**
 * Screens multiple assets cleanly. When an online LLM provider is requested, symbols with flat
 * signals or insufficient OOS edge are resolved at 0 LLM tokens via deterministic pre-gating.
 */
export async function scanWatchlist(options: WatchlistScanOptions): Promise<WatchlistScanResult> {
  const uniqueSymbols = Array.from(
    new Set(
      options.symbols
        .map((s) => s.trim().toUpperCase())
        .filter(Boolean)
    )
  );
  if (options.nowUtcMs !== undefined && (!Number.isFinite(options.nowUtcMs) || Math.abs(options.nowUtcMs) > 8.64e15)) {
    throw new Error(`Invalid nowUtcMs timestamp (${options.nowUtcMs}): must be a finite epoch millisecond value within valid JS Date bounds.`);
  }
  const nowUtcMs = options.nowUtcMs ?? Date.now();
  const fullMandate: RuleMandate = { ...DEFAULT_MANDATE, ...(options.mandate ?? {}) };
  validateMandate(fullMandate);
  if ((options.provider ?? 'offline') !== 'offline' && isOnlineLlmDisabled()) {
    throw new Error(formatOnlineLlmDisabledError());
  }
  const hasBarsOverride = Boolean(options.barsMapOverride && Object.keys(options.barsMapOverride).length > 0);
  if (hasBarsOverride && !options.ledger && !options.dbPath && options.persist === true) {
    throw new Error('Cannot persist verdicts from synthetic barsMapOverride without an explicit isolated ledger or dbPath.');
  }
  const effectivePersist =
    hasBarsOverride && !options.ledger && !options.dbPath ? false : options.persist !== false;

  // Even when effectivePersist === false, still read existing on-disk ledger calibration/cooloff/daily-loss unless explicitly ':memory:'
  const candidateDbPath = options.dbPath ?? join(getSafeDataDir(), 'ledger.sqlite');
  const readLedgerPath =
    effectivePersist
      ? options.dbPath
      : candidateDbPath !== ':memory:' && existsSync(candidateDbPath)
        ? candidateDbPath
        : ':memory:';

  const ownLedger =
    options.ledger ??
    new QuantLedger({
      dbPath: readLedgerPath,
      readOnly: !effectivePersist && readLedgerPath !== ':memory:'
    });

  const results: FinalVerdict[] = [];
  const errors: Array<{ symbol: string; error: string }> = [];
  let preGatedSkipped = 0;
  let totalInputTokens = 0;
  let totalOutputTokens = 0;
  let totalEstimatedCostUsd = 0;

  const scanStartedMs = Date.now();
  const safeTimeoutMs = options.timeoutMs !== undefined && Number.isFinite(options.timeoutMs) ? options.timeoutMs : 120_000;
  const scanDeadlineMs = scanStartedMs + Math.max(1000, safeTimeoutMs);

  try {
    // Cache read-only calibration once outside the ticker loop to prevent 2N full-ledger SHA-256 passes
    const preScanCalibration = ownLedger.getCalibrationSummary(nowUtcMs);
    const cachedCalibration = !effectivePersist ? preScanCalibration : undefined;
    const lookupBarsOverride = (sym: string): OhlcvBar[] | undefined => {
      if (!options.barsMapOverride) return undefined;
      if (options.barsMapOverride[sym]) return options.barsMapOverride[sym];
      const upper = sym.toUpperCase();
      for (const [k, v] of Object.entries(options.barsMapOverride)) {
        if (k.trim().toUpperCase() === upper) return v;
      }
      return undefined;
    };

    for (const rawSym of uniqueSymbols) {
      if (Date.now() > scanDeadlineMs) {
        errors.push({ symbol: rawSym, error: 'Watchlist scan deadline exceeded before symbol evaluation.' });
        continue;
      }
      try {
        const barsOverride = lookupBarsOverride(rawSym);
        const info = inferAssetClass(rawSym);
        let bars = barsOverride ? normalizeAndDedupeBars(barsOverride) : undefined;
        let source = options.sourceOverride ?? 'override';
        if (!bars || bars.length === 0) {
          if (options.barsMapOverride || options.sourceOverride === 'bars-file') {
            errors.push({ symbol: rawSym, error: `No valid offline bars provided for "${info.symbol}".` });
            continue;
          }
          const remainingFetchMs = Math.max(1000, scanDeadlineMs - Date.now());
          const fetched = await fetchDailyBars(info.symbol, {
            days: options.days ?? 400,
            nowUtcMs,
            timeoutMs: Math.min(15_000, remainingFetchMs),
            fetchImpl: options.fetchImpl,
            lookupFn: options.lookupFn
          });
          bars = fetched.bars;
          source = fetched.source;
        }
        if (Date.now() > scanDeadlineMs) {
          errors.push({ symbol: rawSym, error: 'Watchlist scan deadline exceeded after market data fetch.' });
          continue;
        }

        const wfPre = runPurgedWalkForward(bars, options.walkForward, info.assetClass);
        const calPre = preScanCalibration;
        const dailyLossPre =
          Number.isFinite(calPre.todayRealizedLossPct) && Number.isFinite(calPre.todayFallbackLossR)
            ? calPre.todayRealizedLossPct + calPre.todayFallbackLossR * fullMandate.maxRiskPct
            : Number.POSITIVE_INFINITY;
        const cooloffPre =
          calPre.consecutiveLosses >= fullMandate.cooloffLosses &&
          (!calPre.lastLossUtc ||
            !Number.isFinite((nowUtcMs - Date.parse(calPre.lastLossUtc)) / 3_600_000) ||
            (nowUtcMs - Date.parse(calPre.lastLossUtc)) / 3_600_000 <= fullMandate.cooloffHours);
        const circuitHalted =
          checkKillSwitchActive(fullMandate.killSwitchPath) !== null ||
          !calPre.ledgerChainValid ||
          dailyLossPre >= fullMandate.maxDailyLossPct ||
          cooloffPre;

        let latestDate = '';
        for (const b of bars) {
          if (b.date > latestDate) latestDate = b.date;
        }
        const latestEpoch = latestDate ? Date.parse(`${latestDate}T00:00:00Z`) : Number.NaN;
        const effectiveMaxAge = info.assetClass.startsWith('CRYPTO')
          ? Math.min(fullMandate.maxDataAgeDays, 2.0)
          : fullMandate.maxDataAgeDays;
        const roundedBarAgeDays = Number.isFinite(latestEpoch)
          ? Math.max(0, Math.round(((nowUtcMs - latestEpoch) / 86_400_000) * 10) / 10)
          : 999;
        const barAgeOk =
          bars.length >= 90 &&
          Number.isFinite(latestEpoch) &&
          latestEpoch <= nowUtcMs + 86_400_000 &&
          roundedBarAgeDays <= effectiveMaxAge;

        const passesPreGate =
          barAgeOk &&
          !circuitHalted &&
          wfPre.best.activeSignalNow !== 'flat' &&
          wfPre.best.oosTrades >= fullMandate.minOosTrades &&
          wfPre.best.oosProfitFactor > 1.0 &&
          wfPre.best.oosSharpe > 0 &&
          wfPre.best.oosRecentReturnPct >= -15 &&
          wfPre.best.embargoSatisfied;

        const useProvider: Exclude<LlmProvider, 'external'> = passesPreGate ? (options.provider ?? 'offline') : 'offline';
        if (!passesPreGate && (options.provider ?? 'offline') !== 'offline') {
          preGatedSkipped += 1;
        }

        const verdict = await analyzeAsset({
          ...options,
          symbol: rawSym,
          provider: useProvider,
          barsOverride: bars,
          sourceOverride: source,
          walkForwardPrecomputed: wfPre,
          calibrationPrecomputed: cachedCalibration,
          persist: effectivePersist,
          nowUtcMs,
          timeoutMs: Math.max(1000, scanDeadlineMs - Date.now()),
          ledger: ownLedger
        });

        totalInputTokens += verdict.proposal.inputTokens;
        totalOutputTokens += verdict.proposal.outputTokens;
        totalEstimatedCostUsd += verdict.proposal.estimatedCostUsd;
        results.push(verdict);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        errors.push({ symbol: rawSym, error: redactSecretsString(msg) });
      }
    }

    return {
      scanned: uniqueSymbols.length,
      preGatedSkipped,
      results,
      errors,
      totalInputTokens,
      totalOutputTokens,
      totalEstimatedCostUsd: Math.round(totalEstimatedCostUsd * 1_000_000) / 1_000_000
    };
  } finally {
    if (!options.ledger) {
      ownLedger.close();
    }
  }
}

/** Deterministic PRNG (Mulberry32) for repeatable self-contained benchmark series. */
function makeSeededBars(seed: number, startPrice: number, count = 420): OhlcvBar[] {
  let state = seed >>> 0;
  const rand = (): number => {
    state = (state + 0x6d2b79f5) | 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4_294_967_296;
  };

  const bars: OhlcvBar[] = [];
  let price = startPrice;
  const startEpoch = Date.UTC(2025, 0, 2);

  for (let i = 0; i < count; i += 1) {
    const cycle = Math.sin(i / 28) * 0.008;
    const drift = 0.0012 + cycle;
    const noise = (rand() - 0.48) * 0.018;
    const open = price * (1 + (rand() - 0.5) * 0.003);
    const close = Math.max(1, open * (1 + drift + noise));
    const spread = Math.abs(close - open) + close * (0.005 + rand() * 0.006);
    const high = Math.max(open, close) + spread * 0.5;
    const low = Math.max(0.5, Math.min(open, close) - spread * 0.5);
    const volume = Math.round(1_500_000 + rand() * 900_000);

    const dayMs = startEpoch + i * 86_400_000;
    bars.push({
      date: new Date(dayMs).toISOString().slice(0, 10),
      open: Math.round(open * 100) / 100,
      high: Math.round(high * 100) / 100,
      low: Math.round(low * 100) / 100,
      close: Math.round(close * 100) / 100,
      volume
    });
    price = close;
  }
  return bars;
}

function makeLargeNoiseCorpus(symbol: string): EvidenceDoc[] {
  const filler =
    `${symbol} intraday liquidity report, sector rotation commentary, historical earnings footnotes, option implied volatility skew observations, and multi-session orderbook imbalance transcripts. `.repeat(8);
  const docs: EvidenceDoc[] = [];
  for (let i = 0; i < 12; i += 1) {
    docs.push({
      id: `corpus-${symbol}-${i}`,
      source: 'research-archive',
      title: `${symbol} Market Structure Note #${i + 1}`,
      publishedAt: '2026-02-15',
      text: `${filler}Embargo sensitivity and trend regime note ${i}: SMA crossover and ATR stop discipline reduce turnover drawdowns.`
    });
  }
  return docs;
}

/** Runs an in-memory deterministic benchmark across Equity, Crypto Spot, and Futures series. */
export async function runBenchmarkSuite(): Promise<BenchmarkReport> {
  const started = performance.now();
  const ledger = new QuantLedger({ dbPath: ':memory:' });
  const specs: Array<{ symbol: string; seed: number; price: number }> = [
    { symbol: 'SPY', seed: 101, price: 480 },
    { symbol: 'BTCUSDT', seed: 202, price: 62_000 },
    { symbol: 'ES', seed: 303, price: 5_200 }
  ];

  const assets: BenchmarkAssetResult[] = [];
  try {
    const fixedNowMs = Date.UTC(2026, 1, 25, 15, 0, 0);
    for (const item of specs) {
      const bars = makeSeededBars(item.seed, item.price, 420);
      const lastDateMs = fixedNowMs - 86_400_000;
      const rebasedBars = bars.map((b, idx) => ({
        ...b,
        date: new Date(lastDateMs - (bars.length - 1 - idx) * 86_400_000).toISOString().slice(0, 10)
      }));
      const rawCorpus = makeLargeNoiseCorpus(item.symbol);
      const rawCorpusBytes = Buffer.byteLength(JSON.stringify(rawCorpus), 'utf8');
      const rawCorpusEstimatedTokens = estimateTokens(rawCorpus);

      const v = await analyzeAsset({
        symbol: item.symbol,
        provider: 'offline',
        barsOverride: rebasedBars,
        sourceOverride: 'synthetic-benchmark',
        evidenceDocs: rawCorpus,
        nowUtcMs: fixedNowMs,
        ledger,
        persist: true
      });

      assets.push({
        symbol: v.symbol,
        verdict: v.verdict,
        decision: v.decision,
        oosTrades: v.factpack.bestStrategy.oosTrades,
        embargoBars: v.factpack.bestStrategy.embargoBars,
        compactBytes: v.factpack.compactBytes,
        compactEstimatedTokens: v.factpack.compactEstimatedTokens,
        rawCorpusBytes,
        rawCorpusEstimatedTokens,
        llmTokens: v.proposal.inputTokens + v.proposal.outputTokens
      });
    }

    const summary = ledger.getCalibrationSummary(fixedNowMs);
    const elapsedMs = Math.round((performance.now() - started) * 100) / 100;
    const passed =
      summary.ledgerChainValid &&
      assets.length === specs.length &&
      assets.every((a) => a.embargoBars >= 50 && a.compactEstimatedTokens < a.rawCorpusEstimatedTokens);

    return {
      passed,
      timestampUtc: new Date().toISOString().replace('.000Z', 'Z'),
      elapsedMs,
      ledgerChainValid: summary.ledgerChainValid,
      assets
    };
  } finally {
    ledger.close();
  }
}
