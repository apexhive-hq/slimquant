export type AssetClass = 'EQUITY' | 'CRYPTO_SPOT' | 'CRYPTO_PERP' | 'FUTURES' | 'FX_METAL';
export type VerdictDecision = 'GO' | 'GO SMALLER' | 'NO-GO';
export type TradeDirection = 'long' | 'short' | 'no trade';
export type StrategyId = 'trend_sma_20_50' | 'breakout_donchian_20' | 'mean_reversion_rsi14';
export type LlmProvider = 'offline' | 'external' | 'gemini' | 'openai' | 'anthropic';

export interface OhlcvBar {
  date: string; // YYYY-MM-DD (UTC)
  open: number;
  high: number;
  low: number;
  close: number;
  volume: number;
  /** Optional feed hint indicating upstream source omitted volume (e.g., interbank FX null volume) rather than zero volume. */
  volumeUnavailable?: boolean;
}

export interface ContractSpec {
  symbol: string;
  name: string;
  assetClass: AssetClass;
  tickSize: number;
  pointValue: number;
  feedPointValue?: number;
  yahooSymbol?: string;
}

export interface MarketIndicators {
  symbol: string;
  assetClass: AssetClass;
  pointValue: number;
  feedPointValue?: number;
  source: string;
  asOfDate: string;
  latestBarAgeDays: number;
  barCount: number;
  lastClose: number;
  prevClose: number;
  change1dPct: number;
  sma20: number | null;
  sma50: number | null;
  sma200: number | null;
  ema20: number | null;
  rsi14: number | null;
  atr14: number | null;
  atrPct: number | null;
  annualizedVol20Pct: number | null;
  avgDollarVolume20: number | null;
  high52w: number;
  low52w: number;
}

export interface WalkForwardConfig {
  lookbackBars: number;
  holdBars: number;
  embargoBars: number;
  feeBps: number;
  slippageAtr: number;
  trainRatio: number;
}

export interface StrategyWalkForwardResult {
  strategy: StrategyId;
  directionHint: 'long' | 'short' | 'neutral';
  embargoBars: number;
  embargoSatisfied: boolean;
  inSampleTrades: number;
  inSampleSharpe: number;
  oosTrades: number;
  oosStartDate: string | null;
  oosEndDate: string | null;
  oosWinRate: number;
  oosProfitFactor: number;
  oosSharpe: number;
  oosTotalReturnPct: number;
  oosAnnualizedReturnPct: number;
  oosMaxDrawdownPct: number;
  oosRecentReturnPct: number;
  oosOlderReturnPct: number;
  overfitDecayRatio: number;
  baselinePWin: number;
  activeSignalNow: 'long' | 'short' | 'flat';
}

export interface MacroWindowNotice {
  id: string;
  name: string;
  category: 'FOMC' | 'CPI' | 'NFP' | 'DST_MISMATCH' | 'MAINTENANCE';
  scheduledUtc: string;
  hoursUntil: number;
  withinHorizon: boolean;
}

export interface MacroCheckResult {
  checkedUtc: string;
  usEuDstMismatchActive: boolean;
  dstNotice: string | null;
  cmeMaintenanceActive: boolean;
  upcomingEvents: MacroWindowNotice[];
  unpaidMacroRisks: string[];
}

export interface EvidenceDoc {
  id: string;
  source: string;
  title: string;
  publishedAt?: string;
  text: string;
}

export interface EvidenceSnippet {
  id: string;
  source: string;
  title: string;
  score: number;
  excerpt: string;
  bytes: number;
}

export interface VerifiedFactPack {
  schemaVersion: '1.0';
  generatedUtc: string;
  symbol: string;
  assetClass: AssetClass;
  indicators: MarketIndicators;
  bestStrategy: StrategyWalkForwardResult;
  allStrategies: StrategyWalkForwardResult[];
  macro: MacroCheckResult;
  evidenceSnippets: EvidenceSnippet[];
  historicalCalibration: CalibrationSummary;
  compactBytes: number;
  compactEstimatedTokens: number;
  factpackSha256: string;
}

export interface RuleMandate {
  capitalUsd: number;
  maxRiskPct: number;
  maxPositionPct: number;
  maxLeverage: number;
  minRewardRisk: number;
  minStopAtr: number;
  maxEntryGapPct: number;
  maxDailyLossPct: number;
  maxAdvPct: number;
  gapAtr: number;
  maxGapLossPct: number;
  maxDataAgeDays: number;
  minOosTrades: number;
  humilityMargin: number;
  kellyFraction: number;
  unpaidRiskHaircut: number;
  cooloffLosses: number;
  cooloffHours: number;
  killSwitchPath: string;
}

export interface ProposalBrief {
  mode: LlmProvider;
  model: string;
  decision: TradeDirection;
  entry: number | null;
  stop: number | null;
  target: number | null;
  pWin: number | null;
  thesis: string;
  edge: string;
  otherSide: string;
  invalidation: string;
  paidRisks: string[];
  unpaidRisks: string[];
  inputTokens: number;
  outputTokens: number;
  estimatedCostUsd: number;
  rawTextTruncated?: string;
}

export interface RuleCheckItem {
  id: string;
  name: string;
  status: 'PASS' | 'SHRINK' | 'FAIL';
  reason: string;
}

export interface ComputedPositionSizing {
  pointValue: number;
  riskUsd: number;
  riskPctCapital: number;
  riskPerUnit: number;
  riskPerContractUsd: number;
  quantity: number;
  positionUsd: number;
  positionPctCapital: number;
  rewardRisk: number;
  stopInAtr: number | null;
  entryVsLastPct: number;
  kellyFullFraction: number;
  kellyAppliedFraction: number;
  sizeMultiplierApplied: number;
}

export interface FinalVerdict {
  id: string;
  createdUtc: string;
  symbol: string;
  verdict: VerdictDecision;
  decision: TradeDirection;
  entry: number | null;
  stop: number | null;
  target1: number | null;
  target2: number | null;
  pWinRaw: number | null;
  pWinCalibrated: number | null;
  expectedValueR: number | null;
  sizing: ComputedPositionSizing | null;
  laws: RuleCheckItem[];
  allUnpaidRisks: string[];
  proposal: ProposalBrief;
  factpack: VerifiedFactPack;
  pineScript: string;
  markdownReport: string;
}

export interface CalibrationSummary {
  totalVerdicts: number;
  resolvedCount: number;
  expiredCount: number;
  wins: number;
  losses: number;
  hitRate: number | null;
  meanPredictedPWin: number | null;
  brierScore: number | null;
  calibrationBias: number;
  shrinkageFactor: number;
  consecutiveLosses: number;
  todayRealizedLossPct: number;
  todayFallbackLossR: number;
  todayRealizedLossR: number;
  lastLossUtc: string | null;
  ledgerChainValid: boolean;
  ledgerEntries: number;
  ledgerHeadSha256: string;
}
