import { computeAtrSeries, computeRsiSeries, normalizeAndDedupeBars, sma } from './market-data.js';
import type { AssetClass, OhlcvBar, StrategyId, StrategyWalkForwardResult, WalkForwardConfig } from './types.js';

export const DEFAULT_WF_CONFIG: WalkForwardConfig = {
  lookbackBars: 50,
  holdBars: 10,
  embargoBars: 50,
  feeBps: 10,
  slippageAtr: 0.05,
  trainRatio: 0.45
};

interface SimTrade {
  entryIdx: number;
  exitIdx: number;
  dir: 'long' | 'short';
  netReturnPct: number;
  won: boolean;
}

function round3(n: number): number {
  return Math.round(n * 1000) / 1000;
}

function signalAtBar(
  strategy: StrategyId,
  bars: readonly OhlcvBar[],
  closes: readonly number[],
  rsiSeries: readonly (number | null)[],
  idx: number
): 'long' | 'short' | 'flat' {
  if (idx < 50) return 'flat';
  if (strategy === 'trend_sma_20_50') {
    const s20 = sma(closes.slice(Math.max(0, idx - 19), idx + 1), 20);
    const s50 = sma(closes.slice(Math.max(0, idx - 49), idx + 1), 50);
    if (s20 === null || s50 === null) return 'flat';
    if (s20 > s50 * 1.002) return 'long';
    if (s20 < s50 * 0.998) return 'short';
    return 'flat';
  }
  if (strategy === 'breakout_donchian_20') {
    const prev20 = bars.slice(idx - 20, idx);
    const hi = Math.max(...prev20.map((b) => b.high));
    const lo = Math.min(...prev20.map((b) => b.low));
    const curClose = bars[idx]!.close;
    if (curClose > hi) return 'long';
    if (curClose < lo) return 'short';
    return 'flat';
  }
  const rsi = rsiSeries[idx] ?? null;
  if (rsi === null) return 'flat';
  if (rsi <= 33) return 'long';
  if (rsi >= 67) return 'short';
  return 'flat';
}

/**
 * Simulates non-overlapping trades strictly using bar (i-1) close signal -> bar i open entry,
 * with a 1.5x ATR stop, 2.0R profit target (matching live laws & ledger resolution), and conservative
 * same-bar collision resolution (stop before target) within holdBars max holding period.
 */
function simulateTrades(
  strategy: StrategyId,
  bars: readonly OhlcvBar[],
  closes: readonly number[],
  rsiSeries: readonly (number | null)[],
  atrSeries: readonly (number | null)[],
  startIdx: number,
  endIdx: number,
  cfg: WalkForwardConfig
): SimTrade[] {
  const trades: SimTrade[] = [];
  let i = Math.max(51, startIdx);

  while (i + cfg.holdBars - 1 <= endIdx) {
    const sig = signalAtBar(strategy, bars, closes, rsiSeries, i - 1);
    if (sig === 'flat') {
      i += 1;
      continue;
    }

    const entryBar = bars[i]!;
    const atrVal = atrSeries[i - 1] ?? bars[i - 1]!.close * 0.015;
    const halfSlip = 0.5 * cfg.slippageAtr * atrVal;
    const entryPx =
      sig === 'long'
        ? entryBar.open + halfSlip
        : Math.max(1e-9, entryBar.open - halfSlip);

    const stopDist = Math.max(atrVal * 1.5, entryPx * 0.005);
    const targetDist = stopDist * 2.0; // Matches 2.0R target model in laws.ts and ledger.ts
    if ((sig === 'short' && targetDist >= entryPx * 0.99) || (sig === 'long' && stopDist >= entryPx * 0.99)) {
      i += 1;
      continue;
    }
    const stopPx = sig === 'long' ? Math.max(0, entryPx - stopDist) : entryPx + stopDist;
    const targetPx = sig === 'long' ? entryPx + targetDist : entryPx - targetDist;

    const horizonEnd = Math.min(endIdx, i + cfg.holdBars - 1);
    let exitIdx = horizonEnd;
    let exitPx = bars[horizonEnd]!.close;

    for (let k = i; k <= horizonEnd; k += 1) {
      const b = bars[k]!;
      if (sig === 'long') {
        const hitStop = b.low <= stopPx;
        const hitTarget = b.high >= targetPx;
        if (hitStop && hitTarget) {
          exitIdx = k;
          exitPx = Math.max(0, Math.min(b.open, stopPx) - halfSlip); // Conservative ambiguity -> worst of stop or gap open
          break;
        }
        if (hitStop) {
          exitIdx = k;
          exitPx = Math.max(0, Math.min(b.open, stopPx) - halfSlip);
          break;
        }
        if (hitTarget) {
          exitIdx = k;
          exitPx = targetPx;
          break;
        }
      } else {
        const hitStop = b.high >= stopPx;
        const hitTarget = b.low <= targetPx;
        if (hitStop && hitTarget) {
          exitIdx = k;
          exitPx = Math.max(b.open, stopPx) + halfSlip;
          break;
        }
        if (hitStop) {
          exitIdx = k;
          exitPx = Math.max(b.open, stopPx) + halfSlip;
          break;
        }
        if (hitTarget) {
          exitIdx = k;
          exitPx = targetPx;
          break;
        }
      }
      if (k === horizonEnd) {
        exitPx = Math.max(0, sig === 'long' ? b.close - halfSlip : b.close + halfSlip);
      }
    }

    const feeFrac = (cfg.feeBps * 2) / 10_000;
    const rawFrac =
      sig === 'long'
        ? (exitPx - entryPx) / Math.max(entryPx, 1e-9)
        : (entryPx - exitPx) / Math.max(entryPx, 1e-9);

    const netFrac = rawFrac - feeFrac;
    trades.push({
      entryIdx: i,
      exitIdx,
      dir: sig,
      netReturnPct: netFrac * 100,
      won: netFrac > 0
    });
    i = exitIdx + 1;
  }

  return trades;
}

function summarizeTrades(
  trades: readonly SimTrade[],
  spanBars: number,
  cfg: WalkForwardConfig,
  annDays: number
): { sharpe: number; winRate: number; pf: number; totalReturnPct: number; maxDdPct: number; wins: number; executed: number } {
  if (trades.length === 0) {
    return { sharpe: 0, winRate: 0, pf: 0, totalReturnPct: 0, maxDdPct: 0, wins: 0, executed: 0 };
  }

  let equity = 1.0;
  let peak = 1.0;
  let maxDd = 0;
  let wins = 0;
  let grossWin = 0;
  let grossLoss = 0;
  const rets: number[] = [];

  for (const t of trades) {
    const r = t.netReturnPct / 100;
    rets.push(r);
    equity *= Math.max(0, 1 + r);
    if (equity > peak) peak = equity;
    const dd = peak > 0 ? ((peak - equity) / peak) * 100 : 100;
    if (dd > maxDd) maxDd = dd;
    if (r > 0) {
      wins += 1;
      grossWin += r;
    } else {
      grossLoss += Math.abs(r);
    }
    if (equity <= 0) {
      equity = 0;
      break;
    }
  }

  const executed = rets.length;
  const mean = rets.reduce((a, b) => a + b, 0) / executed;
  const variance = executed > 1 ? rets.reduce((a, b) => a + (b - mean) ** 2, 0) / (executed - 1) : 0;
  const std = Math.sqrt(variance);
  const years = Math.max(spanBars / annDays, 0.25);
  const actualTradesPerYear = executed / years;
  const rawSharpe =
    executed >= 2
      ? std > 1e-9
        ? (mean / std) * Math.sqrt(actualTradesPerYear)
        : mean > 0
          ? 5.0
          : mean < 0
            ? -5.0
            : 0
      : 0;
  const sharpe = Math.max(-20, Math.min(20, rawSharpe));
  const pf = grossLoss > 1e-9 ? grossWin / grossLoss : grossWin > 0 ? 5.0 : 0;

  return {
    sharpe: round3(sharpe),
    winRate: round3(wins / executed),
    pf: round3(Math.min(pf, 20)),
    totalReturnPct: round3((equity - 1) * 100),
    maxDdPct: round3(maxDd),
    wins,
    executed
  };
}

/**
 * Runs purged & embargoed walk-forward validation.
 * Selects bestStrategy strictly from in-sample [51 .. baseSplit-1] (zero OOS selection bias)
 * and evaluates a continuous embargoed out-of-sample segment [baseSplit + embargoBars .. n-1].
 */
export function runPurgedWalkForward(
  bars: readonly OhlcvBar[],
  partialCfg: Partial<WalkForwardConfig> = {},
  assetClass: AssetClass = 'EQUITY'
): { best: StrategyWalkForwardResult; all: StrategyWalkForwardResult[] } {
  const cfg: WalkForwardConfig = { ...DEFAULT_WF_CONFIG, ...partialCfg };
  if (!Number.isInteger(cfg.holdBars) || cfg.holdBars < 1) {
    throw new Error(`Invalid walk-forward holdBars (${cfg.holdBars}): must be an integer >= 1.`);
  }
  if (!Number.isInteger(cfg.lookbackBars) || cfg.lookbackBars < 1) {
    throw new Error(`Invalid walk-forward lookbackBars (${cfg.lookbackBars}): must be an integer >= 1.`);
  }
  if (!Number.isInteger(cfg.embargoBars) || cfg.embargoBars < 0) {
    throw new Error(`Invalid walk-forward embargoBars (${cfg.embargoBars}): must be an integer >= 0.`);
  }
  if (!Number.isFinite(cfg.trainRatio) || cfg.trainRatio <= 0 || cfg.trainRatio >= 1) {
    throw new Error(`Invalid walk-forward trainRatio (${cfg.trainRatio}): must be strictly in (0, 1).`);
  }
  if (!Number.isFinite(cfg.feeBps) || cfg.feeBps < 0) {
    throw new Error(`Invalid walk-forward feeBps (${cfg.feeBps}): must be finite and >= 0.`);
  }
  if (!Number.isFinite(cfg.slippageAtr) || cfg.slippageAtr < 0) {
    throw new Error(`Invalid walk-forward slippageAtr (${cfg.slippageAtr}): must be finite and >= 0.`);
  }
  const sorted = normalizeAndDedupeBars(bars);
  const closes = sorted.map((b) => b.close);
  const rsiSeries = computeRsiSeries(closes, 14);
  const atrSeries = computeAtrSeries(sorted, 14);
  const n = sorted.length;
  const annDays = assetClass.startsWith('CRYPTO') ? 365 : 252;

  const minEmbargo = Math.max(50, cfg.lookbackBars, cfg.holdBars);
  const embargoSatisfied = cfg.embargoBars >= minEmbargo;
  const strategies: StrategyId[] = ['trend_sma_20_50', 'breakout_donchian_20', 'mean_reversion_rsi14'];

  if (n === 0) {
    const empty: StrategyWalkForwardResult[] = strategies.map((strat) => ({
      strategy: strat,
      directionHint: 'neutral',
      embargoBars: cfg.embargoBars,
      embargoSatisfied: false,
      inSampleTrades: 0,
      inSampleSharpe: 0,
      oosTrades: 0,
      oosStartDate: null,
      oosEndDate: null,
      oosWinRate: 0,
      oosProfitFactor: 0,
      oosSharpe: 0,
      oosTotalReturnPct: 0,
      oosAnnualizedReturnPct: 0,
      oosMaxDrawdownPct: 0,
      oosRecentReturnPct: 0,
      oosOlderReturnPct: 0,
      overfitDecayRatio: 0,
      baselinePWin: 0.48,
      activeSignalNow: 'flat'
    }));
    return { best: empty[0]!, all: empty };
  }

  const baseSplit = Math.floor(n * cfg.trainRatio);
  const isEnd = baseSplit - 1;
  const rawOosStart = baseSplit + cfg.embargoBars;
  const hasIs = isEnd >= 51;
  const hasOos = rawOosStart < n;
  const oosStart = Math.max(51, rawOosStart);
  const effectiveEmbargo = hasIs && hasOos ? Math.max(0, oosStart - (isEnd + 1)) : cfg.embargoBars;
  const enforcedEmbargoSatisfied = hasIs && hasOos && effectiveEmbargo >= minEmbargo && embargoSatisfied;

  const results: StrategyWalkForwardResult[] = [];

  for (const strat of strategies) {
    // Strictly in-sample only: never overlaps with [oosStart .. n-1]
    const isTrades = hasIs ? simulateTrades(strat, sorted, closes, rsiSeries, atrSeries, 51, isEnd, cfg) : [];
    const isSpan = hasIs ? Math.max(1, isEnd - 51 + 1) : 1;
    const isSummary = summarizeTrades(isTrades, isSpan, cfg, annDays);

    const oosTradesAll = hasOos ? simulateTrades(strat, sorted, closes, rsiSeries, atrSeries, oosStart, n - 1, cfg) : [];
    const oosEffectiveBars = hasOos ? Math.max(1, n - oosStart) : 0;
    const midOos = oosStart + Math.floor(oosEffectiveBars / 2);
    const tOlder = hasOos ? oosTradesAll.filter((t) => t.exitIdx < midOos) : [];
    const tRecent = hasOos ? oosTradesAll.filter((t) => t.exitIdx >= midOos) : [];
    const olderRet = hasOos ? summarizeTrades(tOlder, Math.max(1, midOos - oosStart), cfg, annDays).totalReturnPct : 0;
    const recentRet = hasOos ? summarizeTrades(tRecent, Math.max(1, n - midOos), cfg, annDays).totalReturnPct : 0;
    const oosRes = summarizeTrades(oosTradesAll, Math.max(1, oosEffectiveBars), cfg, annDays);
    const years = hasOos ? Math.max(oosEffectiveBars / annDays, 0.1) : 1;
    const annualRet = !hasOos
      ? 0
      : oosRes.totalReturnPct > -100
        ? round3((((1 + oosRes.totalReturnPct / 100) ** (1 / years)) - 1) * 100)
        : -100;

    const decayRatio =
      isSummary.sharpe > 1e-6
        ? round3(Math.max(0, Math.min(2.0, oosRes.sharpe / Math.max(isSummary.sharpe, 0.05))))
        : oosRes.sharpe > 0
          ? 1.0
          : 0;

    const activeSignalNow = n >= 51 ? signalAtBar(strat, sorted, closes, rsiSeries, n - 1) : 'flat';
    const directionHint: 'long' | 'short' | 'neutral' =
      activeSignalNow === 'long' ? 'long' : activeSignalNow === 'short' ? 'short' : 'neutral';

    // Exact Beta prior mean = 0.48 with equivalent sample size 12 -> prior wins = 12 * 0.48 = 5.76
    const baselinePWin = round3((oosRes.wins + 12 * 0.48) / (oosRes.executed + 12));

    results.push({
      strategy: strat,
      directionHint,
      embargoBars: cfg.embargoBars,
      embargoSatisfied: enforcedEmbargoSatisfied,
      inSampleTrades: isSummary.executed,
      inSampleSharpe: isSummary.sharpe,
      oosTrades: oosRes.executed,
      oosStartDate: hasOos && oosStart < n ? sorted[oosStart]!.date : null,
      oosEndDate: hasOos && n > 0 ? sorted[n - 1]!.date : null,
      oosWinRate: oosRes.winRate,
      oosProfitFactor: oosRes.pf,
      oosSharpe: oosRes.sharpe,
      oosTotalReturnPct: oosRes.totalReturnPct,
      oosAnnualizedReturnPct: annualRet,
      oosMaxDrawdownPct: oosRes.maxDdPct,
      oosRecentReturnPct: recentRet,
      oosOlderReturnPct: olderRet,
      overfitDecayRatio: decayRatio,
      baselinePWin,
      activeSignalNow
    });
  }

  // Strictly rank models by in-sample Sharpe requiring >= 5 IS trades before low-sample fallback
  const ranked = [...results].sort((a, b) => {
    const scoreA =
      a.inSampleTrades >= 5
        ? a.inSampleSharpe
        : -100 + a.inSampleTrades * 2 + Math.max(-1, Math.min(1, a.inSampleSharpe * 0.1));
    const scoreB =
      b.inSampleTrades >= 5
        ? b.inSampleSharpe
        : -100 + b.inSampleTrades * 2 + Math.max(-1, Math.min(1, b.inSampleSharpe * 0.1));
    return scoreB - scoreA;
  });

  return { best: ranked[0]!, all: results };
}
