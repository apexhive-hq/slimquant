import { safeFetchHttps, type LookupFn } from './ssrf.js';
import type { AssetClass, ContractSpec, MarketIndicators, OhlcvBar } from './types.js';

const USER_AGENT = 'ApexHive-SlimQuant/1.0 (https://github.com/apexhive-hq/slimquant)';

export const BUILTIN_CONTRACTS: Record<string, ContractSpec> = {
  ES: { symbol: 'ES', name: 'E-mini S&P 500', assetClass: 'FUTURES', tickSize: 0.25, pointValue: 50, yahooSymbol: 'ES=F' },
  MES: { symbol: 'MES', name: 'Micro E-mini S&P 500', assetClass: 'FUTURES', tickSize: 0.25, pointValue: 5, feedPointValue: 50, yahooSymbol: 'ES=F' },
  NQ: { symbol: 'NQ', name: 'E-mini Nasdaq-100', assetClass: 'FUTURES', tickSize: 0.25, pointValue: 20, yahooSymbol: 'NQ=F' },
  MNQ: { symbol: 'MNQ', name: 'Micro E-mini Nasdaq-100', assetClass: 'FUTURES', tickSize: 0.25, pointValue: 2, feedPointValue: 20, yahooSymbol: 'NQ=F' },
  GC: { symbol: 'GC', name: 'COMEX Gold', assetClass: 'FUTURES', tickSize: 0.1, pointValue: 100, yahooSymbol: 'GC=F' },
  MGC: { symbol: 'MGC', name: 'Micro Gold', assetClass: 'FUTURES', tickSize: 0.1, pointValue: 10, feedPointValue: 100, yahooSymbol: 'GC=F' },
  CL: { symbol: 'CL', name: 'WTI Crude Oil', assetClass: 'FUTURES', tickSize: 0.01, pointValue: 1000, yahooSymbol: 'CL=F' },
  MCL: { symbol: 'MCL', name: 'Micro WTI Crude Oil', assetClass: 'FUTURES', tickSize: 0.01, pointValue: 100, feedPointValue: 1000, yahooSymbol: 'CL=F' },
  XAUUSD: { symbol: 'XAUUSD', name: 'Spot Gold', assetClass: 'FX_METAL', tickSize: 0.01, pointValue: 100, yahooSymbol: 'GC=F' },
  EURUSD: { symbol: 'EURUSD', name: 'EUR/USD Spot FX', assetClass: 'FX_METAL', tickSize: 0.0001, pointValue: 100_000, yahooSymbol: 'EURUSD=X' },
  'BTC-PERP': { symbol: 'BTC-PERP', name: 'BTC Perpetual', assetClass: 'CRYPTO_PERP', tickSize: 1, pointValue: 1 },
  'ETH-PERP': { symbol: 'ETH-PERP', name: 'ETH Perpetual', assetClass: 'CRYPTO_PERP', tickSize: 0.1, pointValue: 1 },
  'SOL-PERP': { symbol: 'SOL-PERP', name: 'SOL Perpetual', assetClass: 'CRYPTO_PERP', tickSize: 0.01, pointValue: 1 }
};

/** Yahoo Finance symbol aliases mapped to built-in contract specs. */
const YAHOO_CONTRACT_ALIASES: Record<string, string> = {
  'ES=F': 'ES',
  'MES=F': 'MES',
  'NQ=F': 'NQ',
  'MNQ=F': 'MNQ',
  'GC=F': 'GC',
  'MGC=F': 'MGC',
  'CL=F': 'CL',
  'MCL=F': 'MCL',
  'EURUSD=X': 'EURUSD'
};

/** Returns built-in contract metadata if defined for the given ticker symbol or Yahoo alias. */
export function getContractSpec(rawSymbol: string): ContractSpec | null {
  const clean = rawSymbol.trim().toUpperCase();
  const canonical = YAHOO_CONTRACT_ALIASES[clean] ?? clean;
  return BUILTIN_CONTRACTS[canonical] ?? null;
}

/** Resolves asset class, point multiplier, and upstream feed symbol for a raw ticker. */
export function inferAssetClass(rawSymbol: string): {
  symbol: string;
  assetClass: AssetClass;
  pointValue: number;
  feedPointValue: number;
  fetchSymbol: string;
} {
  const clean = rawSymbol.trim().toUpperCase();
  if (!/^[A-Z0-9^][A-Z0-9._=-]{0,31}$/.test(clean) || clean.includes('..')) {
    throw new Error(`Invalid market symbol format: ${rawSymbol}`);
  }
  const canonicalKey = YAHOO_CONTRACT_ALIASES[clean] ?? clean;
  const builtin = BUILTIN_CONTRACTS[canonicalKey];
  if (builtin) {
    const directMicroYahoo = canonicalKey in BUILTIN_CONTRACTS && clean in YAHOO_CONTRACT_ALIASES && clean.endsWith('=F');
    const fetchSym = directMicroYahoo
      ? clean
      : builtin.assetClass === 'CRYPTO_PERP'
        ? `${canonicalKey.replace('-PERP', '')}USDT`
        : builtin.yahooSymbol ?? canonicalKey;
    return {
      symbol: clean,
      assetClass: builtin.assetClass,
      pointValue: builtin.pointValue,
      feedPointValue: directMicroYahoo ? builtin.pointValue : (builtin.feedPointValue ?? builtin.pointValue),
      fetchSymbol: fetchSym
    };
  }
  if ((clean.endsWith('USDT') && clean.length > 4) || (clean.endsWith('-USD') && clean.length > 4)) {
    const fetchSym = clean.endsWith('-USDT')
      ? clean.replace(/-USDT$/, 'USDT')
      : clean.replace(/-USD$/, 'USDT');
    return { symbol: clean, assetClass: 'CRYPTO_SPOT', pointValue: 1, feedPointValue: 1, fetchSymbol: fetchSym };
  }
  return { symbol: clean, assetClass: 'EQUITY', pointValue: 1, feedPointValue: 1, fetchSymbol: clean };
}

function roundNum(v: number, digits = 4): number {
  if (!Number.isFinite(v) || Math.abs(v) > 1e14) return Math.round(v);
  const f = 10 ** digits;
  const scaled = v * f;
  if (!Number.isFinite(scaled)) return v;
  return Math.round(scaled) / f;
}

/** Adaptive decimal precision supporting equities, 5-digit FX pipettes, and sub-cent crypto pairs. */
export function roundPriceAdaptive(v: number): number {
  if (!Number.isFinite(v)) return v;
  const abs = Math.abs(v);
  if (abs === 0) return 0;
  if (abs >= 100) return roundNum(v, 4);
  if (abs >= 1) return roundNum(v, 5);
  if (abs >= 0.0001) return roundNum(v, 8);
  return Number(v.toPrecision(6));
}

/** Shared display formatter preserving 5-digit FX pipettes and adaptive decimals across Pine and reports. */
export function formatDisplayPrice(val: number | null | undefined, fallback = 'n/a'): string {
  if (val === null || val === undefined || !Number.isFinite(val)) return fallback;
  const rounded = roundPriceAdaptive(val);
  const abs = Math.abs(rounded);
  if (abs === 0) return '0.00';
  if (abs >= 100) {
    return Math.abs(rounded * 100 - Math.round(rounded * 100)) < 1e-6 ? rounded.toFixed(2) : rounded.toFixed(4);
  }
  if (abs >= 1) {
    return Math.abs(rounded * 10_000 - Math.round(rounded * 10_000)) < 1e-6 ? rounded.toFixed(4) : rounded.toFixed(5);
  }
  if (abs >= 0.01) {
    return Math.abs(rounded * 100_000 - Math.round(rounded * 100_000)) < 1e-6
      ? rounded.toFixed(5)
      : rounded.toFixed(8).replace(/0+$/, '');
  }
  if (abs >= 0.0001) {
    return Math.abs(rounded * 1e7 - Math.round(rounded * 1e7)) < 1e-6
      ? rounded.toFixed(7)
      : rounded.toFixed(8);
  }
  const decimals = Math.min(14, Math.max(7, Math.ceil(-Math.log10(abs)) + 5));
  return rounded.toFixed(decimals);
}

export function sma(values: readonly number[], period: number): number | null {
  if (values.length < period || period <= 0) return null;
  let sum = 0;
  for (let i = values.length - period; i < values.length; i += 1) {
    sum += values[i]!;
  }
  return sum / period;
}

export function ema(values: readonly number[], period: number): number | null {
  if (values.length < period || period <= 0) return null;
  const k = 2 / (period + 1);
  let cur = sma(values.slice(0, period), period)!;
  for (let i = period; i < values.length; i += 1) {
    cur = values[i]! * k + cur * (1 - k);
  }
  return cur;
}

export function computeRsiSeries(closes: readonly number[], period = 14): Array<number | null> {
  const out: Array<number | null> = new Array(closes.length).fill(null);
  if (closes.length < period + 1 || period < 1) return out;
  let avgGain = 0;
  let avgLoss = 0;
  for (let i = 1; i <= period; i += 1) {
    const diff = closes[i]! - closes[i - 1]!;
    if (diff >= 0) avgGain += diff;
    else avgLoss += Math.abs(diff);
  }
  avgGain /= period;
  avgLoss /= period;
  const toRsi = (g: number, l: number): number => {
    if (g === 0 && l === 0) return 50;
    if (l === 0) return 100;
    return 100 - 100 / (1 + g / l);
  };
  out[period] = toRsi(avgGain, avgLoss);
  for (let i = period + 1; i < closes.length; i += 1) {
    const diff = closes[i]! - closes[i - 1]!;
    const gain = diff > 0 ? diff : 0;
    const loss = diff < 0 ? Math.abs(diff) : 0;
    avgGain = (avgGain * (period - 1) + gain) / period;
    avgLoss = (avgLoss * (period - 1) + loss) / period;
    out[i] = toRsi(avgGain, avgLoss);
  }
  return out;
}

export function computeRsi14(closes: readonly number[]): number | null {
  const series = computeRsiSeries(closes, 14);
  return series[series.length - 1] ?? null;
}

export function computeAtrSeries(bars: readonly OhlcvBar[], period = 14): Array<number | null> {
  const out: Array<number | null> = new Array(bars.length).fill(null);
  if (bars.length < period + 1) return out;
  const trs: number[] = [0];
  for (let i = 1; i < bars.length; i += 1) {
    const cur = bars[i]!;
    const prevClose = bars[i - 1]!.close;
    const tr = Math.max(cur.high - cur.low, Math.abs(cur.high - prevClose), Math.abs(cur.low - prevClose));
    trs.push(tr);
  }
  let sum = 0;
  for (let i = 1; i <= period; i += 1) sum += trs[i]!;
  let atr = sum / period;
  out[period] = atr;
  for (let i = period + 1; i < bars.length; i += 1) {
    atr = (atr * (period - 1) + trs[i]!) / period;
    out[i] = atr;
  }
  return out;
}

/** Computes technical regime indicators and contract-scaled dollar volume from daily OHLCV bars. */
export function computeIndicators(
  symbol: string,
  assetClass: AssetClass,
  source: string,
  bars: readonly OhlcvBar[],
  asOfNowMs = Date.now(),
  pointValue = getContractSpec(symbol)?.pointValue ?? 1,
  feedPointValue = inferAssetClass(symbol).feedPointValue
): MarketIndicators {
  const sorted = normalizeAndDedupeBars(bars);
  if (sorted.length < 2) {
    throw new Error(`Insufficient OHLCV history for ${symbol}: expected >=2 bars, got ${sorted.length}`);
  }
  const closes = sorted.map((b) => b.close);
  const last = sorted[sorted.length - 1]!;
  const prev = sorted[sorted.length - 2]!;

  const barEpochMs = Date.parse(`${last.date}T00:00:00Z`);
  const ageDays = Number.isFinite(barEpochMs)
    ? Math.max(0, Math.round(((asOfNowMs - barEpochMs) / 86_400_000) * 10) / 10)
    : 999;

  const sma20Val = sma(closes, 20);
  const sma50Val = sma(closes, 50);
  const sma200Val = sma(closes, 200);
  const ema20Val = ema(closes, 20);
  const rsi14Val = computeRsi14(closes);
  const atrSeries = computeAtrSeries(sorted, 14);
  const atr14Val = atrSeries[atrSeries.length - 1] ?? null;

  let annualizedVol20: number | null = null;
  if (closes.length >= 21) {
    const rets: number[] = [];
    for (let i = closes.length - 20; i < closes.length; i += 1) {
      const r = Math.log(closes[i]! / closes[i - 1]!);
      if (Number.isFinite(r)) rets.push(r);
    }
    if (rets.length >= 15) {
      const mean = rets.reduce((a, b) => a + b, 0) / rets.length;
      const variance = rets.reduce((a, b) => a + (b - mean) ** 2, 0) / (rets.length - 1);
      const annFactor = assetClass.startsWith('CRYPTO') ? 365 : 252;
      annualizedVol20 = Math.sqrt(variance * annFactor) * 100;
    }
  }

  let avgDollarVol20: number | null = null;
  if (sorted.length >= 20) {
    let totalDv = 0;
    let observedCount = 0;
    for (let i = sorted.length - 20; i < sorted.length; i += 1) {
      const b = sorted[i]!;
      if (b.volumeUnavailable) continue;
      const dv = b.close * feedPointValue * b.volume;
      if (Number.isFinite(dv) && dv >= 0) {
        totalDv += dv;
        observedCount += 1;
      }
    }
    avgDollarVol20 = observedCount >= 10 ? totalDv / observedCount : null;
  }

  const tailWindow = assetClass.startsWith('CRYPTO') ? 365 : 252;
  const tailBars = sorted.slice(-tailWindow);
  const high52w = Math.max(...tailBars.map((b) => b.high));
  const low52w = Math.min(...tailBars.map((b) => b.low));

  return {
    symbol,
    assetClass,
    pointValue,
    feedPointValue,
    source,
    asOfDate: last.date,
    latestBarAgeDays: ageDays,
    barCount: sorted.length,
    lastClose: roundPriceAdaptive(last.close),
    prevClose: roundPriceAdaptive(prev.close),
    change1dPct: prev.close > 0 ? roundNum(((last.close / prev.close) - 1) * 100, 3) : 0,
    sma20: sma20Val !== null ? roundPriceAdaptive(sma20Val) : null,
    sma50: sma50Val !== null ? roundPriceAdaptive(sma50Val) : null,
    sma200: sma200Val !== null ? roundPriceAdaptive(sma200Val) : null,
    ema20: ema20Val !== null ? roundPriceAdaptive(ema20Val) : null,
    rsi14: rsi14Val !== null ? roundNum(rsi14Val, 2) : null,
    atr14: atr14Val !== null ? roundPriceAdaptive(atr14Val) : null,
    atrPct: atr14Val !== null && last.close > 0 ? roundNum((atr14Val / last.close) * 100, 3) : null,
    annualizedVol20Pct: annualizedVol20 !== null ? roundNum(annualizedVol20, 2) : null,
    avgDollarVolume20: avgDollarVol20 !== null ? Math.round(avgDollarVol20) : null,
    high52w: roundPriceAdaptive(high52w),
    low52w: roundPriceAdaptive(low52w)
  };
}

function isValidOhlcvBar(b: OhlcvBar): boolean {
  return (
    Number.isFinite(b.open) &&
    Number.isFinite(b.high) &&
    Number.isFinite(b.low) &&
    Number.isFinite(b.close) &&
    Number.isFinite(b.volume) &&
    b.open > 0 &&
    b.high > 0 &&
    b.low > 0 &&
    b.close > 0 &&
    b.volume >= 0 &&
    b.high >= Math.max(b.open, b.close, b.low) &&
    b.low <= Math.min(b.open, b.close, b.high)
  );
}

export function isValidCalendarIsoDate(dateStr: string): boolean {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(dateStr);
  if (!m) return false;
  const y = Number(m[1]);
  const mo = Number(m[2]);
  const d = Number(m[3]);
  const dt = new Date(Date.UTC(y, mo - 1, d));
  return dt.getUTCFullYear() === y && dt.getUTCMonth() + 1 === mo && dt.getUTCDate() === d;
}

export function isValidOhlcvBarStrict(b: OhlcvBar): boolean {
  return Boolean(b && typeof b.date === 'string' && isValidCalendarIsoDate(b.date) && isValidOhlcvBar(b));
}

export function normalizeAndDedupeBars(rawBars: readonly OhlcvBar[]): OhlcvBar[] {
  const byDate = new Map<string, OhlcvBar>();
  for (const b of rawBars) {
    if (!isValidCalendarIsoDate(b.date) || !isValidOhlcvBar(b)) continue;
    const prev = byDate.get(b.date);
    if (!prev || b.volume > 0 || prev.volume === 0) {
      byDate.set(b.date, b);
    }
  }
  return Array.from(byDate.values()).sort((a, b) => (a.date < b.date ? -1 : a.date > b.date ? 1 : 0));
}

export interface FetchBarsOptions {
  days?: number;
  nowUtcMs?: number;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
  lookupFn?: LookupFn;
}

/** Fetches closed daily OHLCV bars via SSRF-guarded Binance or Yahoo Finance HTTPS feeds. */
export async function fetchDailyBars(
  rawSymbol: string,
  opts: FetchBarsOptions = {}
): Promise<{ symbol: string; assetClass: AssetClass; pointValue: number; feedPointValue: number; source: string; bars: OhlcvBar[] }> {
  const rawDays = opts.days ?? 400;
  const days = Number.isFinite(rawDays) ? Math.max(60, Math.min(Math.floor(rawDays), 1000)) : 400;
  const rawNowMs = opts.nowUtcMs ?? Date.now();
  const nowMs = Number.isFinite(rawNowMs) && Math.abs(rawNowMs) <= 8.64e15 ? rawNowMs : Date.now();
  const info = inferAssetClass(rawSymbol);

  if (info.assetClass === 'CRYPTO_SPOT' || info.assetClass === 'CRYPTO_PERP') {
    const requestLimit = Math.min(1000, days + 1);
    const urlStr = `https://data-api.binance.vision/api/v3/klines?symbol=${encodeURIComponent(info.fetchSymbol)}&interval=1d&limit=${requestLimit}`;
    const res = await safeFetchHttps(urlStr, {
      headers: { 'user-agent': USER_AGENT, accept: 'application/json' },
      timeoutMs: opts.timeoutMs ?? 15_000,
      maxBytes: 1_048_576,
      fetchImpl: opts.fetchImpl,
      lookupFn: opts.lookupFn
    });
    if (!res.ok) {
      throw new Error(`Binance klines request failed (${res.status}) for ${info.fetchSymbol}`);
    }
    let raw: Array<[number, string, string, string, string, string, number]>;
    try {
      raw = JSON.parse(res.text) as typeof raw;
    } catch (err) {
      throw new Error(`Binance klines JSON parse failed for ${info.fetchSymbol}: ${err instanceof Error ? err.message : String(err)}`);
    }
    if (!Array.isArray(raw)) {
      throw new Error(`Unexpected Binance klines payload for ${info.fetchSymbol}`);
    }
    const bars = normalizeAndDedupeBars(
      raw
        .filter(
          (row) =>
            Array.isArray(row) &&
            typeof row[0] === 'number' &&
            Number.isFinite(row[0]) &&
            Math.abs(row[0]) <= 8.64e15 &&
            typeof row[6] === 'number' &&
            Number.isFinite(row[6]) &&
            Math.abs(row[6]) <= 8.64e15 &&
            row[6] <= nowMs
        )
        .map((row) => ({
          date: new Date(row[0]).toISOString().slice(0, 10),
          open: Number(row[1]),
          high: Number(row[2]),
          low: Number(row[3]),
          close: Number(row[4]),
          volume: Number(row[5])
        }))
    );
    return {
      symbol: info.symbol,
      assetClass: info.assetClass,
      pointValue: info.pointValue,
      feedPointValue: info.feedPointValue,
      source: info.assetClass === 'CRYPTO_PERP' ? 'binance-vision-spot-ref' : 'binance-vision',
      bars: bars.slice(-days)
    };
  }

  const range = days > 500 ? '5y' : days > 250 ? '2y' : '1y';
  const urlStr = `https://query1.finance.yahoo.com/v8/finance/chart/${encodeURIComponent(info.fetchSymbol)}?range=${range}&interval=1d`;
  const res = await safeFetchHttps(urlStr, {
    headers: { 'user-agent': USER_AGENT, accept: 'application/json' },
    timeoutMs: opts.timeoutMs ?? 15_000,
    maxBytes: 1_048_576,
    fetchImpl: opts.fetchImpl,
    lookupFn: opts.lookupFn
  });
  if (!res.ok) {
    throw new Error(`Yahoo chart request failed (${res.status}) for ${info.fetchSymbol}`);
  }
  let json: {
    chart?: {
      result?: Array<{
        meta?: {
          currentTradingPeriod?: {
            regular?: { start?: number; end?: number };
          };
        };
        timestamp?: number[];
        indicators?: {
          quote?: Array<{ open?: Array<number | null>; high?: Array<number | null>; low?: Array<number | null>; close?: Array<number | null>; volume?: Array<number | null> }>;
          adjclose?: Array<{ adjclose?: Array<number | null> }>;
        };
      }>;
    };
  };
  try {
    json = JSON.parse(res.text) as typeof json;
  } catch (err) {
    throw new Error(`Yahoo chart JSON parse failed for ${info.fetchSymbol}: ${err instanceof Error ? err.message : String(err)}`);
  }
  const result = json.chart?.result?.[0];
  const tsList = result?.timestamp ?? [];
  const quote = result?.indicators?.quote?.[0];
  const adjList = result?.indicators?.adjclose?.[0]?.adjclose;
  const regPeriod = result?.meta?.currentTradingPeriod?.regular;
  const nowSec = Math.floor(nowMs / 1000);
  const todayUtc = new Date(nowMs).toISOString().slice(0, 10);
  if (!quote || tsList.length === 0) {
    throw new Error(`Empty chart data returned for ${info.fetchSymbol}`);
  }
  let initialAdjFactor = 1;
  if (adjList) {
    for (let i = 0; i < tsList.length; i += 1) {
      const c = quote.close?.[i];
      const a = adjList[i];
      if (typeof c === 'number' && Number.isFinite(c) && c > 0 && typeof a === 'number' && Number.isFinite(a) && a > 0) {
        initialAdjFactor = a / c;
        break;
      }
    }
  }
  let lastValidAdjFactor = initialAdjFactor;
  const bars: OhlcvBar[] = [];
  for (let i = 0; i < tsList.length; i += 1) {
    const tsSec = tsList[i];
    if (typeof tsSec !== 'number' || !Number.isFinite(tsSec) || tsSec > nowSec || Math.abs(tsSec * 1000) > 8.64e15) continue;
    const barDate = new Date(tsSec * 1000).toISOString().slice(0, 10);
    // Conservative anti-lookahead exclusion:
    // - Exclude active regular session bars (now < regular.end && ts >= regular.start)
    // - Exclude today's pre-market/00:00Z unclosed placeholder bar until today's regular session closes
    // - Preserve closed futures bars after CME 22:00 UTC rollover when regular period advances to tomorrow
    if (
      regPeriod &&
      typeof regPeriod.start === 'number' &&
      Number.isFinite(regPeriod.start) &&
      typeof regPeriod.end === 'number' &&
      Number.isFinite(regPeriod.end) &&
      Math.abs(regPeriod.end * 1000) <= 8.64e15
    ) {
      const regEndDate = new Date(regPeriod.end * 1000).toISOString().slice(0, 10);
      if (nowSec < regPeriod.end && tsSec >= regPeriod.start) {
        continue;
      }
      if (
        regEndDate > todayUtc &&
        nowSec < regPeriod.start &&
        (barDate > todayUtc || (barDate === todayUtc && new Date(tsSec * 1000).getUTCDay() === 0))
      ) {
        continue;
      }
      if (regEndDate < todayUtc && barDate >= todayUtc) {
        continue;
      }
      if (regEndDate === todayUtc && nowSec < regPeriod.end && barDate >= todayUtc) {
        continue;
      }
    } else if (barDate >= todayUtc) {
      continue;
    }

    const open = quote.open?.[i];
    const high = quote.high?.[i];
    const low = quote.low?.[i];
    const close = quote.close?.[i];
    const adjClose = adjList?.[i];
    const rawVol = quote.volume?.[i];
    const hasVolume = typeof rawVol === 'number' && Number.isFinite(rawVol) && rawVol >= 0;
    const volume = hasVolume ? rawVol : 0;
    if (
      typeof open === 'number' && Number.isFinite(open) && open > 0 &&
      typeof high === 'number' && Number.isFinite(high) && high > 0 &&
      typeof low === 'number' && Number.isFinite(low) && low > 0 &&
      typeof close === 'number' && Number.isFinite(close) && close > 0 &&
      high >= Math.max(open, close, low) &&
      low <= Math.min(open, close, high)
    ) {
      if (typeof adjClose === 'number' && Number.isFinite(adjClose) && adjClose > 0) {
        lastValidAdjFactor = adjClose / close;
      }
      const adjFactor = lastValidAdjFactor;
      bars.push({
        date: barDate,
        open: roundPriceAdaptive(open * adjFactor),
        high: roundPriceAdaptive(high * adjFactor),
        low: roundPriceAdaptive(low * adjFactor),
        close: roundPriceAdaptive(close * adjFactor),
        volume,
        ...(hasVolume ? {} : { volumeUnavailable: true })
      });
    }
  }
  return {
    symbol: info.symbol,
    assetClass: info.assetClass,
    pointValue: info.pointValue,
    feedPointValue: info.feedPointValue,
    source: 'yahoo-finance',
    bars: normalizeAndDedupeBars(bars).slice(-days)
  };
}
